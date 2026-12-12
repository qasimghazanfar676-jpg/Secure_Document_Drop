import os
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
from db import get_db, init_db, utcnow_str
from links import generate_token, hash_token


class TestRevokeDelete(unittest.TestCase):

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
                    "management.db"
                )
            }
        )

        self.config.start()

        self.addCleanup(self.temp.cleanup)
        self.addCleanup(self.config.stop)

        self.stored_name = (
            secrets.token_hex(16) + ".bin"
        )

        self.storage_path = os.path.join(
            self.temp.name,
            self.stored_name
        )

        with open(self.storage_path, "wb") as file:

            file.write(b"synthetic-encrypted-document")

        self.tokens = [
            generate_token(),
            generate_token()
        ]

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
                    self.stored_name,
                    "image/png",
                    100,
                    utcnow_str()
                )
            )

            for index, token in enumerate(
                self.tokens,
                start=1
            ):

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
                        f"ABC12{index}",
                        1,
                        hash_token(token),
                        f"Recipient {index}",
                        "University admission",
                        "2099-12-31 23:59:59",
                        1,
                        utcnow_str()
                    )
                )

            db.execute(
                """
                INSERT INTO audit_log (
                    link_id,
                    action,
                    ip,
                    detail
                )
                VALUES (?, ?, ?, ?)
                """,
                (
                    1,
                    "LINK_CREATE",
                    "127.0.0.1",
                    "document_id=1; owner_id=1"
                )
            )

            db.commit()

        self.client = csrf_client(app)

        with self.client.session_transaction() as session:

            session["user_id"] = 1

        self.delete_mock = patch(
            "app.delete_file",
            side_effect=self.remove_test_file
        )

        self.delete_file = self.delete_mock.start()

        self.addCleanup(self.delete_mock.stop)

    def remove_test_file(self, stored_name):

        if stored_name != self.stored_name:

            raise ValueError("Unexpected storage filename")

        os.remove(self.storage_path)

    def fetch_all(self, sql, parameters=()):

        with app.app_context():

            return get_db().execute(
                sql,
                parameters
            ).fetchall()

    def get_audit_events(self):

        return self.fetch_all(
            """
            SELECT *
            FROM audit_log
            ORDER BY id
            """
        )

    def test_revoke_link(self):

        response = self.client.post(
            "/links/1/revoke"
        )

        self.assertEqual(response.status_code, 302)

        link = self.fetch_all(
            "SELECT * FROM links WHERE id = ?",
            (1,)
        )[0]

        self.assertEqual(link["revoked"], 1)

        response = self.client.get(
            f"/s/{self.tokens[0]}"
        )

        self.assertEqual(response.status_code, 410)

        events = self.get_audit_events()

        self.assertIn(
            "REVOKE",
            [event["action"] for event in events]
        )

    def test_revoke_get_not_allowed(self):

        response = self.client.get(
            "/links/1/revoke"
        )

        self.assertEqual(response.status_code, 405)

        link = self.fetch_all(
            "SELECT * FROM links WHERE id = ?",
            (1,)
        )[0]

        self.assertEqual(link["revoked"], 0)

    def test_repeated_revocation(self):

        for _ in range(2):

            response = self.client.post(
                "/links/1/revoke"
            )

            self.assertEqual(response.status_code, 302)

        events = self.get_audit_events()

        revoke_events = [
            event for event in events
            if event["action"] == "REVOKE"
        ]

        self.assertEqual(len(revoke_events), 1)

    def test_delete_confirmation_page(self):

        response = self.client.get(
            "/documents/1/delete"
        )

        self.assertEqual(response.status_code, 200)

        self.assertIn(
            b"Confirm Permanent Deletion",
            response.data
        )

        self.assertEqual(
            len(self.fetch_all("SELECT * FROM documents")),
            1
        )

        self.assertEqual(
            len(self.fetch_all("SELECT * FROM links")),
            2
        )

        self.assertTrue(
            os.path.exists(self.storage_path)
        )

        self.delete_file.assert_not_called()

    def test_delete_requires_confirmation(self):

        response = self.client.post(
            "/documents/1/delete",
            data={}
        )

        self.assertEqual(response.status_code, 302)

        self.assertEqual(
            len(self.fetch_all("SELECT * FROM documents")),
            1
        )

        self.delete_file.assert_not_called()

    def test_delete_document_and_links(self):

        response = self.client.post(
            "/documents/1/delete",
            data={"confirm": "yes"}
        )

        self.assertEqual(response.status_code, 302)

        self.assertEqual(
            len(self.fetch_all("SELECT * FROM documents")),
            0
        )

        self.assertEqual(
            len(self.fetch_all("SELECT * FROM links")),
            0
        )

        self.delete_file.assert_called_once_with(
            self.stored_name
        )

        self.assertFalse(
            os.path.exists(self.storage_path)
        )

        for token in self.tokens:

            response = self.client.get(
                f"/s/{token}"
            )

            self.assertEqual(response.status_code, 404)

        events = self.get_audit_events()

        actions = [
            event["action"]
            for event in events
        ]

        self.assertIn("LINK_CREATE", actions)
        self.assertIn("DELETE", actions)

    def test_cross_user_management_blocked(self):

        with self.client.session_transaction() as session:

            session["user_id"] = 2

        response = self.client.post(
            "/links/1/revoke"
        )

        self.assertEqual(response.status_code, 404)

        response = self.client.get(
            "/documents/1/delete"
        )

        self.assertEqual(response.status_code, 404)

        response = self.client.post(
            "/documents/1/delete",
            data={"confirm": "yes"}
        )

        self.assertEqual(response.status_code, 404)

        link = self.fetch_all(
            "SELECT * FROM links WHERE id = ?",
            (1,)
        )[0]

        self.assertEqual(link["revoked"], 0)

        self.assertEqual(
            len(self.fetch_all("SELECT * FROM documents")),
            1
        )

        self.delete_file.assert_not_called()

    def test_guest_management_blocked(self):

        guest = csrf_client(app)

        self.assertEqual(
            guest.post("/links/1/revoke").status_code,
            302
        )

        self.assertEqual(
            guest.get("/documents/1/delete").status_code,
            302
        )

        self.assertEqual(
            guest.post(
                "/documents/1/delete",
                data={"confirm": "yes"}
            ).status_code,
            302
        )

        self.delete_file.assert_not_called()

    def test_storage_cleanup_failure(self):

        self.delete_file.side_effect = OSError(
            "Simulated storage deletion failure"
        )

        response = self.client.post(
            "/documents/1/delete",
            data={"confirm": "yes"}
        )

        self.assertEqual(response.status_code, 500)

        self.assertEqual(
            len(self.fetch_all("SELECT * FROM documents")),
            0
        )

        self.assertEqual(
            len(self.fetch_all("SELECT * FROM links")),
            0
        )

        self.assertTrue(
            os.path.exists(self.storage_path)
        )

        events = self.get_audit_events()

        self.assertEqual(events[-1]["action"], "FAILED")

        self.assertNotIn(
            "DELETE",
            [event["action"] for event in events]
        )


if __name__ == "__main__":
    unittest.main()
