import io
import os
import secrets
import tempfile
import unittest

from concurrent.futures import ThreadPoolExecutor
from unittest.mock import patch
from PIL import Image

os.environ.setdefault(
    "SECRET_KEY",
    secrets.token_hex(32)
)

from app import app
from tests.csrf_client import csrf_client
from auth import hash_password
from db import get_db, init_db, utcnow_str
from links import generate_token, hash_token, claim_link_view


class TestRecipientAccess(unittest.TestCase):

    def setUp(self):
        from ratelimit import limiter
        limiter.reset()
        self.addCleanup(limiter.reset)


        self.temp = tempfile.TemporaryDirectory()

        self.config = patch.dict(
            app.config,
            {
                "TESTING": True,
                "SECRET_KEY": secrets.token_hex(32),
                "DATABASE_PATH": os.path.join(
                    self.temp.name,
                    "recipient.db"
                )
            }
        )

        self.config.start()

        self.addCleanup(self.temp.cleanup)
        self.addCleanup(self.config.stop)

        self.original = b"synthetic-document-data"

        output = io.BytesIO()

        Image.new(
            "RGB",
            (100, 100),
            "blue"
        ).save(output, format="PNG")

        self.watermarked = output.getvalue()

        self.token = generate_token()
        self.url = f"/s/{self.token}"

        with app.app_context():

            init_db()

            db = get_db()

            db.execute(
                """
                INSERT INTO users (
                    username,
                    password_hash,
                    created_at
                )
                VALUES (?, ?, ?)
                """,
                (
                    "testowner",
                    "unused-test-hash",
                    utcnow_str()
                )
            )

            db.execute(
                """
                INSERT INTO documents (
                    owner_id,
                    original_name,
                    stored_name,
                    mime,
                    size_bytes,
                    created_at
                )
                VALUES (?, ?, ?, ?, ?, ?)
                """,
                (
                    1,
                    "sample.png",
                    secrets.token_hex(16) + ".bin",
                    "image/png",
                    len(self.original),
                    utcnow_str()
                )
            )

            db.execute(
                """
                INSERT INTO links (
                    public_id,
                    document_id,
                    token_hash,
                    recipient,
                    purpose,
                    expires_at,
                    max_views,
                    created_at
                )
                VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    "ABC123",
                    1,
                    hash_token(self.token),
                    "Test Recipient",
                    "University admission",
                    "2099-12-31 23:59:59",
                    1,
                    utcnow_str()
                )
            )

            db.commit()

        self.client = csrf_client(app)

        self.decrypt_mock = patch(
            "app.load_decrypted",
            return_value=self.original
        )

        self.watermark_mock = patch(
            "app.apply_watermark",
            return_value=(
                self.watermarked,
                "image/png"
            )
        )

        self.decrypt = self.decrypt_mock.start()
        self.watermark = self.watermark_mock.start()

        self.addCleanup(self.decrypt_mock.stop)
        self.addCleanup(self.watermark_mock.stop)

    def execute(self, sql, parameters=()):

        with app.app_context():

            db = get_db()

            db.execute(sql, parameters)
            db.commit()

    def get_view_count(self):

        with app.app_context():

            return get_db().execute(
                """
                SELECT view_count
                FROM links
                WHERE id = ?
                """,
                (1,)
            ).fetchone()["view_count"]

    def get_audit_events(self):

        with app.app_context():

            return get_db().execute(
                """
                SELECT *
                FROM audit_log
                ORDER BY id
                """
            ).fetchall()

    def test_successful_recipient_access(self):

        response = self.client.get(self.url)

        self.assertEqual(response.status_code, 200)

        self.assertEqual(
            response.data,
            self.watermarked
        )

        self.assertEqual(
            response.mimetype,
            "image/png"
        )

        self.assertEqual(
            response.headers["Cache-Control"],
            "no-store"
        )

        self.assertEqual(
            response.headers["X-Content-Type-Options"],
            "nosniff"
        )

        self.assertEqual(
            response.headers["Referrer-Policy"],
            "no-referrer"
        )

        self.assertEqual(self.get_view_count(), 1)

        args = self.watermark.call_args.args

        self.assertEqual(args[0], self.original)
        self.assertEqual(args[1], "image/png")

        self.assertEqual(
            set(args[2]),
            {
                "purpose",
                "recipient",
                "link_public_id",
                "viewed_at",
                "ip"
            }
        )

        self.assertEqual(
            args[2]["link_public_id"],
            "ABC123"
        )

        events = self.get_audit_events()

        self.assertEqual(events[-1]["action"], "VIEW")
        self.assertEqual(events[-1]["link_id"], 1)

        self.assertNotIn(
            self.token,
            str(dict(events[-1]))
        )

    def test_one_view_limit(self):

        self.assertEqual(
            self.client.get(self.url).status_code,
            200
        )

        self.assertEqual(
            self.client.get(self.url).status_code,
            410
        )

        self.assertEqual(self.get_view_count(), 1)

        self.assertEqual(self.decrypt.call_count, 1)

    def test_two_view_limit(self):

        self.execute(
            "UPDATE links SET max_views = ? WHERE id = ?",
            (2, 1)
        )

        statuses = [
            self.client.get(self.url).status_code
            for _ in range(3)
        ]

        self.assertEqual(statuses, [200, 200, 410])

        self.assertEqual(self.get_view_count(), 2)

    def test_unknown_token(self):

        response = self.client.get(
            "/s/" + generate_token()
        )

        self.assertEqual(response.status_code, 404)

        self.assertEqual(self.get_view_count(), 0)

        self.decrypt.assert_not_called()

        events = self.get_audit_events()

        self.assertEqual(events[-1]["action"], "FAILED")

        self.assertIsNone(events[-1]["link_id"])

    def test_expired_link(self):

        self.execute(
            "UPDATE links SET expires_at = ? WHERE id = ?",
            ("2000-01-01 00:00:00", 1)
        )

        self.assertEqual(
            self.client.get(self.url).status_code,
            410
        )

        self.assertEqual(self.get_view_count(), 0)

        self.decrypt.assert_not_called()

    def test_revoked_link(self):

        self.execute(
            "UPDATE links SET revoked = ? WHERE id = ?",
            (1, 1)
        )

        self.assertEqual(
            self.client.get(self.url).status_code,
            410
        )

        self.assertEqual(self.get_view_count(), 0)

        self.decrypt.assert_not_called()

    def test_password_form_does_not_consume_view(self):

        self.execute(
            "UPDATE links SET password_hash = ? WHERE id = ?",
            (hash_password("Secret123"), 1)
        )

        response = self.client.get(self.url)

        self.assertEqual(response.status_code, 200)

        self.assertIn(
            b"Password-Protected Document",
            response.data
        )

        self.assertEqual(self.get_view_count(), 0)

        self.decrypt.assert_not_called()
        self.watermark.assert_not_called()

    def test_watermark_failure(self):

        self.watermark.side_effect = NotImplementedError(
            "Simulated watermark failure"
        )

        response = self.client.get(self.url)

        self.assertEqual(response.status_code, 500)

        self.assertNotIn(
            self.original,
            response.data
        )

        events = self.get_audit_events()

        self.assertEqual(
            events[-1]["action"],
            "FAILED"
        )

        self.assertNotIn(
            "VIEW",
            [event["action"] for event in events]
        )

    def test_invalid_watermark_output(self):

        self.watermark.return_value = (
            self.original,
            "image/png"
        )

        response = self.client.get(self.url)

        self.assertEqual(response.status_code, 500)

        self.assertNotIn(
            self.original,
            response.data
        )

    def test_head_does_not_consume_view(self):

        response = self.client.head(self.url)

        self.assertEqual(response.status_code, 405)

        self.assertEqual(self.get_view_count(), 0)

        self.decrypt.assert_not_called()

    def test_atomic_concurrent_view_limit(self):

        def open_link(_):

            with csrf_client(app) as client:

                return client.get(
                    self.url
                ).status_code

        with ThreadPoolExecutor(max_workers=8) as pool:

            statuses = list(
                pool.map(open_link, range(8))
            )

        self.assertEqual(statuses.count(200), 1)
        self.assertEqual(statuses.count(410), 7)

        self.assertEqual(self.get_view_count(), 1)

    def test_wrong_link_password(self):

        self.execute(
            "UPDATE links SET password_hash = ? WHERE id = ?",
            (hash_password("Secret123"), 1)
        )

        response = self.client.post(
            self.url,
            data={"password": "WrongPassword"}
        )

        self.assertEqual(response.status_code, 401)

        self.assertEqual(self.get_view_count(), 0)

        self.decrypt.assert_not_called()

        events = self.get_audit_events()

        self.assertEqual(events[-1]["action"], "FAILED")

        self.assertIn(
            "reason=link password",
            events[-1]["detail"]
        )

    def test_correct_link_password(self):

        self.execute(
            "UPDATE links SET password_hash = ? WHERE id = ?",
            (hash_password("Secret123"), 1)
        )

        response = self.client.post(
            self.url,
            data={"password": "Secret123"}
        )

        self.assertEqual(response.status_code, 200)

        self.assertEqual(
            response.data,
            self.watermarked
        )

        self.assertEqual(self.get_view_count(), 1)

        self.assertEqual(
            self.get_audit_events()[-1]["action"],
            "VIEW"
        )

        second_response = self.client.post(
            self.url,
            data={"password": "Secret123"}
        )

        self.assertEqual(
            second_response.status_code,
            410
        )

        self.assertEqual(self.get_view_count(), 1)

    def test_expired_password_protected_link(self):

        self.execute(
            """
            UPDATE links
            SET password_hash = ?,
                expires_at = ?
            WHERE id = ?
            """,
            (
                hash_password("Secret123"),
                "2000-01-01 00:00:00",
                1
            )
        )

        self.assertEqual(
            self.client.get(self.url).status_code,
            410
        )

        self.assertEqual(
            self.client.post(
                self.url,
                data={"password": "Secret123"}
            ).status_code,
            410
        )

        self.assertEqual(self.get_view_count(), 0)

        self.decrypt.assert_not_called()

    def test_revoked_and_exhausted_protected_links(self):

        password_hash = hash_password("Secret123")

        cases = [
            (1, 0),
            (0, 1)
        ]

        for revoked, view_count in cases:

            with self.subTest(
                revoked=revoked,
                view_count=view_count
            ):

                self.execute(
                    """
                    UPDATE links
                    SET password_hash = ?,
                        revoked = ?,
                        view_count = ?
                    WHERE id = ?
                    """,
                    (
                        password_hash,
                        revoked,
                        view_count,
                        1
                    )
                )

                self.assertEqual(
                    self.client.get(self.url).status_code,
                    410
                )

                self.assertEqual(
                    self.client.post(
                        self.url,
                        data={"password": "Secret123"}
                    ).status_code,
                    410
                )

                self.assertEqual(
                    self.get_view_count(),
                    view_count
                )

        self.decrypt.assert_not_called()

    def test_invalid_password_lengths(self):

        self.execute(
            "UPDATE links SET password_hash = ? WHERE id = ?",
            (hash_password("Secret123"), 1)
        )

        for password in ("", "A" * 73, "é" * 37):

            with self.subTest(password=password):

                response = self.client.post(
                    self.url,
                    data={"password": password}
                )

                self.assertEqual(
                    response.status_code,
                    401
                )

        self.assertEqual(self.get_view_count(), 0)

        self.decrypt.assert_not_called()

    def test_password_hash_must_match_view_claim(self):

        self.execute(
            "UPDATE links SET password_hash = ? WHERE id = ?",
            ("current-password-hash", 1)
        )

        with app.app_context():

            db = get_db()

            claimed = claim_link_view(
                db,
                1,
                utcnow_str(),
                expected_password_hash="old-password-hash",
                expected_token_hash=hash_token(self.token)
            )
            self.assertFalse(claimed)

        self.assertEqual(self.get_view_count(), 0)

    def test_post_on_password_free_link(self):

        response = self.client.post(
            self.url,
            data={"password": "AnyPassword"}
        )

        self.assertEqual(response.status_code, 405)

        self.assertEqual(self.get_view_count(), 0)

        self.decrypt.assert_not_called()

    def test_token_hash_must_match_view_claim(self):

        with app.app_context():

            db = get_db()

            claimed = claim_link_view(
                db,
                1,
                utcnow_str(),
                expected_password_hash=None,
                expected_token_hash=hash_token(
                    generate_token()
                )
            )

            self.assertFalse(claimed)

        self.assertEqual(self.get_view_count(), 0)
if __name__ == "__main__":
    unittest.main()
