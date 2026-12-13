"""Repeatable Week 1 application tests using isolated synthetic data."""

import io
import os
import secrets
import unittest

from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch

from PIL import Image
from pypdf import PdfWriter
from markupsafe import escape
from werkzeug.datastructures import FileStorage

from app import app
from tests.csrf_client import csrf_client
from db import init_db, get_db
from validation import validate_upload
from contextlib import closing
from werkzeug.test import EnvironBuilder


class Week1IntegrationTests(unittest.TestCase):

    def setUp(self):
        from ratelimit import limiter
        limiter.reset()
        self.addCleanup(limiter.reset)


        self.temp = TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)

        root = Path(self.temp.name)
        self.storage = root / "uploads"

        env = patch.dict(os.environ, {
            "DOC_KEY": secrets.token_hex(32),
            "UPLOAD_DIR": str(self.storage)
        })

        env.start()
        self.addCleanup(env.stop)

        config = patch.dict(app.config, {
            "DATABASE_PATH": str(root / "test.db"),
            "SECRET_KEY": secrets.token_hex(32),
            "TESTING": True,
            "PROPAGATE_EXCEPTIONS": False
        })

        config.start()
        self.addCleanup(config.stop)

        with app.app_context():
            init_db()

        self.owner = csrf_client(app)
        self.other = csrf_client(app)
        self.guest = csrf_client(app)

        self.password = "IntegrationTest123!"

    def login(self, client, name):

        response = client.post("/register", data={
            "username": name,
            "password": self.password,
            "confirm_password": self.password
        })

        self.assertEqual(response.status_code, 302)
        self.assertTrue(response.location.endswith("/login"))

        response = client.post("/login", data={
            "username": name,
            "password": self.password
        })

        self.assertEqual(response.status_code, 302)
        self.assertTrue(response.location.endswith("/dashboard"))

        self.assertIn(
            "HttpOnly",
            response.headers.get("Set-Cookie", "")
        )

        self.assertIn(
            "SameSite=Lax",
            response.headers.get("Set-Cookie", "")
        )

    @staticmethod
    def image(fmt="PNG"):

        buffer = io.BytesIO()

        Image.new(
            "RGB",
            (20, 20),
            "blue"
        ).save(buffer, fmt)

        return buffer.getvalue()

    @staticmethod
    def pdf():

        buffer = io.BytesIO()

        writer = PdfWriter()
        writer.add_blank_page(width=200, height=200)
        writer.write(buffer)

        return buffer.getvalue()

    def upload(self, client, name, data):
        with closing(io.BytesIO(data)) as stream:
            with closing(EnvironBuilder(
                path="/upload",
                method="POST",
                data={
                    "document": (stream, name)
                },
                content_type="multipart/form-data"
            )) as builder:
                environ = builder.get_environ()

                with closing(environ["wsgi.input"]):
                    return client.open(environ, buffered=True)

    def rows(self, table):

        queries = {
            "documents":
                "SELECT * FROM documents ORDER BY id",

            "audit_log":
                "SELECT * FROM audit_log ORDER BY id",

            "users":
                "SELECT * FROM users ORDER BY id"
        }

        with app.app_context():

            return get_db().execute(
                queries[table]
            ).fetchall()

    def create_document(self, client, name, data):

        response = self.upload(client, name, data)

        self.assertEqual(response.status_code, 302)

        self.assertTrue(
            response.location.endswith("/dashboard")
        )

        return next(
            document
            for document in self.rows("documents")
            if document["original_name"] == name
        )

    @staticmethod
    def url(document):

        return f"/document/{document['id']}/preview"

    def assert_empty(self):

        self.assertEqual(
            len(self.rows("documents")),
            0
        )

        self.assertFalse(
            any(
                row["action"] == "UPLOAD"
                for row in self.rows("audit_log")
            )
        )

        self.assertFalse(
            self.storage.exists()
            and any(self.storage.iterdir())
        )

    def assert_preview_headers(self, response):

        expected = {
            "Cache-Control": "no-store",
            "X-Content-Type-Options": "nosniff",
            "X-Frame-Options": "DENY",
            "Referrer-Policy": "no-referrer"
        }

        for key, value in expected.items():

            self.assertEqual(
                response.headers.get(key),
                value
            )

    def test_authentication_and_logout(self):

        self.assertEqual(
            self.guest.get("/").status_code,
            200
        )

        self.assertEqual(
            self.guest.get("/dashboard").status_code,
            302
        )

        self.login(self.owner, "owner_test")

        self.assertIn(
            b"Welcome, owner_test",
            self.owner.get("/dashboard").data
        )

        password_hash = self.rows("users")[0]["password_hash"]

        self.assertNotEqual(
            password_hash,
            self.password
        )

        self.assertTrue(
            password_hash.startswith("$2")
        )

        response = self.guest.post("/login", data={
            "username": "owner_test",
            "password": "wrong"
        })

        self.assertEqual(response.status_code, 401)

        self.assertEqual(
            self.owner.get("/logout").status_code,
            405
        )

        self.assertEqual(
            self.owner.post("/logout").status_code,
            302
        )

        self.assertEqual(
            self.owner.get("/dashboard").status_code,
            302
        )

    def test_guest_upload_blocked(self):

        responses = (
            self.guest.get("/upload"),

            self.upload(
                self.guest,
                "a.png",
                self.image()
            )
        )

        for response in responses:

            self.assertEqual(response.status_code, 302)

            self.assertTrue(
                response.location.endswith("/login")
            )

        self.assert_empty()

    def test_upload_preview_all_formats(self):

        self.login(self.owner, "owner_test")

        samples = [
            ("a.png", self.image(), "image/png"),

            (
                "b.jpg",
                self.image("JPEG"),
                "image/jpeg"
            ),

            ("c.pdf", self.pdf(), "application/pdf")
        ]

        for name, original, mime in samples:

            with self.subTest(name=name):

                ok, _, expected_data = validate_upload(
                    FileStorage(stream=io.BytesIO(original), filename=name)
                )
                self.assertTrue(ok)

                document = self.create_document(
                    self.owner,
                    name,
                    original
                )

                self.assertRegex(
                    document["stored_name"],
                    r"^[0-9a-f]{32}\.bin$"
                )

                self.assertEqual(
                    document["size_bytes"],
                    len(expected_data)
                )

                path = self.storage / document["stored_name"]

                raw = path.read_bytes()

                self.assertEqual(
                    len(raw),
                    len(expected_data) + 28
                )

                self.assertNotEqual(
                    raw[12:-16],
                    expected_data
                )

                before = {
                    p.name: p.read_bytes()
                    for p in self.storage.iterdir()
                }

                response = self.owner.get(
                    self.url(document)
                )

                self.assertEqual(response.status_code, 200)

                self.assertEqual(
                    response.data,
                    expected_data
                )

                self.assertEqual(
                    response.mimetype,
                    mime
                )

                self.assertEqual(
                    response.headers.get("Content-Disposition"),
                    "inline"
                )

                self.assert_preview_headers(response)

                self.assertIn(
                    "sandbox",
                    response.headers["Content-Security-Policy"]
                )

                after = {
                    p.name: p.read_bytes()
                    for p in self.storage.iterdir()
                }

                self.assertEqual(before, after)

        documents = self.rows("documents")

        logs = [
            row
            for row in self.rows("audit_log")
            if row["action"] == "UPLOAD"
        ]

        self.assertEqual(len(documents), 3)
        self.assertEqual(len(logs), 3)

        for document in documents:

            detail = (
                f"document_id={document['id']}; "
                f"owner_id={document['owner_id']}"
            )

            matching = [
                row
                for row in logs
                if row["detail"] == detail
            ]

            self.assertEqual(len(matching), 1)

            self.assertIsNone(
                matching[0]["link_id"]
            )

            self.assertEqual(
                matching[0]["ip"],
                "127.0.0.1"
            )

    def test_bidirectional_ownership(self):

        self.login(self.owner, "owner_test")
        self.login(self.other, "other_test")

        first = self.create_document(
            self.owner,
            "owner.png",
            self.image()
        )

        second = self.create_document(
            self.other,
            "other.png",
            self.image()
        )

        scenarios = (
            (self.owner, first, second),
            (self.other, second, first)
        )

        for client, own, denied in scenarios:

            html = client.get("/dashboard").data

            self.assertIn(
                own["original_name"].encode(),
                html
            )

            self.assertNotIn(
                denied["original_name"].encode(),
                html
            )

            self.assertIn(
                self.url(own).encode(),
                html
            )

            self.assertNotIn(
                self.url(denied).encode(),
                html
            )

            self.assertEqual(
                client.get(self.url(own)).status_code,
                200
            )

            with patch("app.load_decrypted") as decrypt:

                response = client.get(
                    self.url(denied)
                )

                self.assertEqual(
                    response.status_code,
                    404
                )

                self.assert_preview_headers(response)

                self.assertIn(
                    "style-src 'self'",
                    response.headers["Content-Security-Policy"]
                )

                decrypt.assert_not_called()

        self.assertEqual(
            self.owner.get(
                "/document/999999/preview"
            ).status_code,
            404
        )

        self.assertEqual(
            self.guest.get(
                self.url(first)
            ).status_code,
            302
        )

        self.owner.post("/logout")

        self.assertEqual(
            self.owner.get(
                self.url(first)
            ).status_code,
            302
        )

    def test_rejected_uploads_leave_no_files(self):

        self.login(self.owner, "owner_test")

        samples = (
            ("a.txt", b"text", 400),

            ("fake.pdf", b"text", 400),

            (
                "large.pdf",
                b"%PDF-" + b"0" * (5 * 1024 * 1024),
                400
            ),

            (
                "huge.pdf",
                b"0" * (7 * 1024 * 1024),
                413
            )
        )

        for name, data, status in samples:

            with self.subTest(name=name):

                response = self.upload(
                    self.owner,
                    name,
                    data
                )

                self.assertEqual(
                    response.status_code,
                    status
                )

                self.assert_empty()

    def test_upload_rollback(self):

        self.login(self.owner, "owner_test")

        with patch(
            "app.log_event",
            side_effect=RuntimeError(
                "Simulated audit failure"
            )
        ):

            response = self.upload(
                self.owner,
                "rollback.png",
                self.image()
            )

        self.assertEqual(response.status_code, 500)

        self.assertIn(
            b"Unable to upload document",
            response.data
        )

        self.assertNotIn(
            b"Simulated audit failure",
            response.data
        )

        self.assertTrue(
            self.storage.exists()
        )

        self.assert_empty()

    def test_filename_escaping(self):

        self.login(self.owner, "owner_test")

        name = "<img src=x onerror=alert(1)>.png"

        document = self.create_document(
            self.owner,
            name,
            self.image()
        )

        self.assertEqual(
            document["original_name"],
            name
        )

        html = self.owner.get("/dashboard").data

        self.assertNotIn(
            name.encode(),
            html
        )

        self.assertIn(
            str(escape(name)).encode(),
            html
        )

    def test_missing_and_tampered_storage(self):

        self.login(self.owner, "owner_test")

        original = self.image()
        ok, _, expected_data = validate_upload(
            FileStorage(stream=io.BytesIO(original), filename="a.png")
        )
        self.assertTrue(ok)

        document = self.create_document(
            self.owner,
            "a.png",
            original
        )

        path = self.storage / document["stored_name"]

        raw = path.read_bytes()

        try:

            modified = raw[:-1] + bytes([raw[-1] ^ 1])

            path.write_bytes(modified)

            for missing in (False, True):

                if missing:
                    path.unlink()

                response = self.owner.get(
                    self.url(document)
                )

                self.assertEqual(
                    response.status_code,
                    500
                )

                self.assertNotIn(
                    b"Authentication failed",
                    response.data
                )

                self.assertNotIn(
                    b"Traceback",
                    response.data
                )

                self.assert_preview_headers(response)

        finally:

            path.write_bytes(raw)

        self.assertEqual(
            self.owner.get(
                self.url(document)
            ).data,
            expected_data
        )

    def test_pdf_revalidation_failure(self):

        self.login(self.owner, "owner_test")

        document = self.create_document(
            self.owner,
            "a.pdf",
            self.pdf()
        )

        with patch(
            "app.validate_upload",
            return_value=(False, "Rejected PDF", None)
        ):

            response = self.owner.get(
                self.url(document)
            )

        self.assertEqual(
            response.status_code,
            400
        )

        self.assert_preview_headers(response)

        self.assertIn(
            "style-src 'self'",
            response.headers["Content-Security-Policy"]
        )


if __name__ == "__main__":
    unittest.main()
