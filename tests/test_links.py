import os
import re
import secrets
import tempfile
import unittest

from unittest.mock import patch

os.environ.setdefault(
    "SECRET_KEY",
    secrets.token_hex(32)
)

from app import app
from tests.csrf_client import csrf_client
from auth import hash_password, check_password
from db import get_db, init_db, utcnow_str

from links import generate_token, hash_token


class TestSecureLinks(unittest.TestCase):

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
                    "test.db"
                )
            }
        )

        self.config.start()

        self.addCleanup(self.temp.cleanup)
        self.addCleanup(self.config.stop)

        with app.app_context():

            init_db()

            db = get_db()

            for username in ("owner", "other"):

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
                        username,
                        hash_password("TestPassword123"),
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
                    100,
                    utcnow_str()
                )
            )

            db.commit()

        self.client = csrf_client(app)

        with self.client.session_transaction() as session:
            session["user_id"] = 1

        self.url = "/documents/1/share"

        self.form = {
            "recipient": "Test Recipient",
            "purpose": "University admission",
            "expiry": "24",
            "max_views": "1",
            "password": ""
        }

    def submit(self, **changes):

        page = self.client.get(self.url)

        nonce = re.search(
            rb'name="form_nonce"\s+value="([^"]+)"',
            page.data
        ).group(1).decode()

        return self.client.post(
            self.url,
            data={
                **self.form,
                **changes,
                "form_nonce": nonce
            }
        )

    def get_links(self):

        with app.app_context():

            return get_db().execute(
                "SELECT * FROM links ORDER BY id"
            ).fetchall()

    def test_token_generation(self):

        first = generate_token()
        second = generate_token()

        self.assertNotEqual(first, second)
        self.assertEqual(len(hash_token(first)), 64)

    def test_create_link(self):

        response = self.submit()

        self.assertEqual(response.status_code, 200)

        token = re.search(
            rb"/s/([A-Za-z0-9_-]+)",
            response.data
        ).group(1).decode()

        rows = self.get_links()

        self.assertEqual(len(rows), 1)

        self.assertEqual(
            rows[0]["token_hash"],
            hash_token(token)
        )

        self.assertRegex(
            rows[0]["public_id"],
            r"^[0-9A-F]{6}$"
        )

        self.assertNotIn(token, str(dict(rows[0])))

        self.assertEqual(
            response.headers["Cache-Control"],
            "no-store"
        )

        listing = self.client.get(self.url)

        self.assertNotIn(token.encode(), listing.data)

        with app.app_context():

            audit = get_db().execute(
                """
                SELECT *
                FROM audit_log
                WHERE action = ?
                """,
                ("LINK_CREATE",)
            ).fetchone()

            self.assertIsNotNone(audit)
            self.assertEqual(audit["link_id"], rows[0]["id"])
            self.assertIn("owner_id=1", audit["detail"])
            self.assertNotIn(token, str(dict(audit)))

    def test_multiple_links(self):

        self.assertEqual(self.submit().status_code, 200)

        self.assertEqual(
            self.submit(
                recipient="Second Recipient",
                max_views="2"
            ).status_code,
            200
        )

        rows = self.get_links()

        self.assertEqual(len(rows), 2)

        self.assertNotEqual(
            rows[0]["token_hash"],
            rows[1]["token_hash"]
        )

    def test_password_protection(self):

        response = self.submit(
            password="Secret123"
        )

        self.assertEqual(response.status_code, 200)

        row = self.get_links()[0]

        self.assertNotEqual(
            row["password_hash"],
            "Secret123"
        )

        self.assertTrue(
            check_password(
                "Secret123",
                row["password_hash"]
            )
        )

    def test_invalid_form_values(self):

        invalid_cases = [
            {"recipient": ""},
            {"recipient": "A" * 61},
            {"purpose": "Unknown"},
            {"expiry": "99999"},
            {"max_views": "0"},
            {"max_views": "101"},
            {"max_views": "-1"},
            {"max_views": "1.5"},
            {"max_views": "1e2"},
            {"max_views": ""},
            {"max_views": "9" * 1000},
            {"purpose": "Other"},
            {"purpose": "Other", "custom_purpose": "   "},
            {"purpose": "Other", "custom_purpose": "A" * 61},
            {"purpose": "Other", "custom_purpose": "A\u202eB"},
            {"purpose": "Other", "custom_purpose": "\u200b"},
            {"purpose": "Other", "custom_purpose": "\ufb03" * 21},
            {"purpose": "University admission", "custom_purpose": "Unexpected"},
            {"password": "123"},
            {"password": "A" * 73}
        ]

        for values in invalid_cases:

            with self.subTest(values=values):

                response = self.submit(**values)

                self.assertEqual(
                    response.status_code,
                    400
                )

        self.assertEqual(len(self.get_links()), 0)

    def test_custom_purpose_and_extended_views(self):
        response = self.submit(purpose="Other", custom_purpose="  Scholarship verification  ", max_views="5")
        self.assertEqual(response.status_code, 200)
        row = self.get_links()[0]
        self.assertEqual(row["purpose"], "Scholarship verification")
        self.assertEqual(row["max_views"], 5)
        self.assertIn(b"Scholarship verification", response.data)
        self.assertIn(b"Scholarship verification", self.client.get(self.url).data)

    def test_upper_bound_and_custom_purpose_escaping(self):
        purpose = "<script>alert(1)</script>"
        response = self.submit(purpose="Other", custom_purpose=purpose, max_views="100")
        self.assertEqual(response.status_code, 200)
        row = self.get_links()[0]
        self.assertEqual(row["purpose"], purpose)
        self.assertEqual(row["max_views"], 100)
        for page in (response, self.client.get(self.url)):
            self.assertNotIn(purpose.encode(), page.data)
            self.assertIn(b"&lt;script&gt;", page.data)

    def test_ownership(self):

        with self.client.session_transaction() as session:
            session["user_id"] = 2

        self.assertEqual(
            self.client.get(self.url).status_code,
            404
        )

        self.assertEqual(
            self.client.post(
                self.url,
                data=self.form
            ).status_code,
            404
        )

    def test_guest_access(self):

        guest = csrf_client(app)

        self.assertEqual(
            guest.get(self.url).status_code,
            302
        )

    def test_duplicate_submission(self):

        page = self.client.get(self.url)

        nonce = re.search(
            rb'name="form_nonce"\s+value="([^"]+)"',
            page.data
        ).group(1).decode()

        data = {
            **self.form,
            "form_nonce": nonce
        }

        self.assertEqual(
            self.client.post(
                self.url, data=data
            ).status_code,
            200
        )

        self.assertEqual(
            self.client.post(
                self.url, data=data
            ).status_code,
            400
        )

        self.assertEqual(len(self.get_links()), 1)


if __name__ == "__main__":
    unittest.main()
