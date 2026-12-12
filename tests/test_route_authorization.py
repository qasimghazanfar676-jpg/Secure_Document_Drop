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


class TestRouteAuthorization(unittest.TestCase):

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
                    "authorization.db"
                )
            }
        )

        self.config.start()

        self.addCleanup(self.temp.cleanup)
        self.addCleanup(self.config.stop)

        with app.app_context():

            init_db()

            db = get_db()

            for username in ("owner_a", "owner_b"):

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

            for owner_id in (1, 2):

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
                        owner_id,
                        f"private-owner-{owner_id}.png",
                        secrets.token_hex(16) + ".bin",
                        "image/png",
                        100,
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
                        f"ABC12{owner_id}",
                        owner_id,
                        hash_token(generate_token()),
                        f"Recipient {owner_id}",
                        "University admission",
                        "2099-12-31 23:59:59",
                        2,
                        utcnow_str()
                    )
                )

            db.commit()

        self.owner_a = csrf_client(app)
        self.owner_b = csrf_client(app)
        self.guest = csrf_client(app)

        with self.owner_a.session_transaction() as session:

            session["user_id"] = 1

        with self.owner_b.session_transaction() as session:

            session["user_id"] = 2

        self.decrypt_patch = patch(
            "app.load_decrypted"
        )

        self.delete_patch = patch(
            "app.delete_file"
        )

        self.decrypt = self.decrypt_patch.start()
        self.delete_file = self.delete_patch.start()

        self.addCleanup(self.decrypt_patch.stop)
        self.addCleanup(self.delete_patch.stop)

    def snapshot(self):

        with app.app_context():

            db = get_db()

            return {
                "documents": [
                    dict(row)
                    for row in db.execute(
                        "SELECT * FROM documents ORDER BY id"
                    ).fetchall()
                ],
                "links": [
                    dict(row)
                    for row in db.execute(
                        "SELECT * FROM links ORDER BY id"
                    ).fetchall()
                ],
                "audit": [
                    dict(row)
                    for row in db.execute(
                        "SELECT * FROM audit_log ORDER BY id"
                    ).fetchall()
                ]
            }

    def protected_routes(self, resource_id):

        return [
            (
                "GET",
                f"/document/{resource_id}/preview",
                {}
            ),
            (
                "GET",
                f"/documents/{resource_id}/share",
                {}
            ),
            (
                "POST",
                f"/documents/{resource_id}/share",
                {
                    "recipient": "Unauthorized Recipient",
                    "purpose": "University admission",
                    "expiry": "24",
                    "max_views": "1"
                }
            ),
            (
                "GET",
                f"/documents/{resource_id}/delete",
                {}
            ),
            (
                "POST",
                f"/documents/{resource_id}/delete",
                {"confirm": "yes"}
            ),
            (
                "POST",
                f"/links/{resource_id}/revoke",
                {}
            )
        ]

    def test_owner_a_cannot_access_owner_b_resources(self):

        before = self.snapshot()

        for method, route, data in self.protected_routes(2):

            with self.subTest(method=method, route=route):

                response = self.owner_a.open(
                    route,
                    method=method,
                    data=data
                )

                self.assertEqual(
                    response.status_code,
                    404
                )

        self.assertEqual(before, self.snapshot())

        self.decrypt.assert_not_called()
        self.delete_file.assert_not_called()

    def test_owner_b_cannot_access_owner_a_resources(self):

        before = self.snapshot()

        for method, route, data in self.protected_routes(1):

            with self.subTest(method=method, route=route):

                response = self.owner_b.open(
                    route,
                    method=method,
                    data=data
                )

                self.assertEqual(
                    response.status_code,
                    404
                )

        self.assertEqual(before, self.snapshot())

        self.decrypt.assert_not_called()
        self.delete_file.assert_not_called()

    def test_guest_cannot_access_protected_routes(self):

        before = self.snapshot()

        routes = self.protected_routes(1) + [
            ("GET", "/dashboard", {}),
            ("GET", "/upload", {}),
            ("POST", "/upload", {})
        ]

        for method, route, data in routes:

            with self.subTest(method=method, route=route):

                response = self.guest.open(
                    route,
                    method=method,
                    data=data
                )

                self.assertEqual(
                    response.status_code,
                    302
                )

        self.assertEqual(before, self.snapshot())

        self.decrypt.assert_not_called()
        self.delete_file.assert_not_called()

    def test_nonexistent_resources(self):

        before = self.snapshot()

        for method, route, data in self.protected_routes(999999):

            with self.subTest(method=method, route=route):

                response = self.owner_a.open(
                    route,
                    method=method,
                    data=data
                )

                self.assertEqual(
                    response.status_code,
                    404
                )

        self.assertEqual(before, self.snapshot())

    def test_dashboard_document_isolation(self):

        response_a = self.owner_a.get("/dashboard")
        response_b = self.owner_b.get("/dashboard")

        self.assertEqual(response_a.status_code, 200)
        self.assertEqual(response_b.status_code, 200)

        self.assertIn(
            b"private-owner-1.png",
            response_a.data
        )

        self.assertNotIn(
            b"private-owner-2.png",
            response_a.data
        )

        self.assertIn(
            b"private-owner-2.png",
            response_b.data
        )

        self.assertNotIn(
            b"private-owner-1.png",
            response_b.data
        )

    def test_sharing_list_isolation(self):

        response_a = self.owner_a.get(
            "/documents/1/share"
        )

        response_b = self.owner_b.get(
            "/documents/2/share"
        )

        self.assertEqual(response_a.status_code, 200)
        self.assertEqual(response_b.status_code, 200)

        self.assertIn(b"ABC121", response_a.data)
        self.assertNotIn(b"ABC122", response_a.data)

        self.assertIn(b"ABC122", response_b.data)
        self.assertNotIn(b"ABC121", response_b.data)

    def test_get_requests_do_not_modify_documents(self):

        before = self.snapshot()

        for route in (
            "/dashboard",
            "/documents/1/share",
            "/documents/1/delete"
        ):

            with self.subTest(route=route):

                response = self.owner_a.get(route)

                self.assertEqual(
                    response.status_code,
                    200
                )

        self.assertEqual(before, self.snapshot())

        self.delete_file.assert_not_called()

    def test_destructive_routes_reject_get(self):

        before = self.snapshot()

        for route in (
            "/links/1/revoke",
            "/logout"
        ):

            with self.subTest(route=route):

                response = self.owner_a.get(route)

                self.assertEqual(
                    response.status_code,
                    405
                )

        self.assertEqual(before, self.snapshot())

        with self.owner_a.session_transaction() as session:

            self.assertEqual(
                session.get("user_id"),
                1
            )

    def test_unsupported_management_methods(self):

        before = self.snapshot()

        routes = [
            "/documents/1/share",
            "/documents/1/delete",
            "/links/1/revoke"
        ]

        for route in routes:

            for method in ("PUT", "PATCH", "DELETE"):

                with self.subTest(
                    route=route,
                    method=method
                ):

                    response = self.owner_a.open(
                        route,
                        method=method
                    )

                    self.assertEqual(
                        response.status_code,
                        405
                    )

        self.assertEqual(before, self.snapshot())

        self.delete_file.assert_not_called()


if __name__ == "__main__":
    unittest.main()
