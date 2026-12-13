"""W2-T6 integration tests: actual application, temporary data, real security modules."""
import io
import os
import re
import secrets
import sqlite3
import unittest
from contextlib import closing
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch

from PIL import Image, ImageChops
from pypdf import PdfWriter

from app import app
from tests.csrf_client import csrf_client
from auth import hash_password
from db import get_db, init_db, utcnow_str
from links import generate_token, hash_token
from ratelimit import limiter, register_failure, is_locked


class Week2SecurityIntegrationTests(unittest.TestCase):
    PASSWORD = "IntegrationTest123!"

    def setUp(self):
        temp = TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        root = Path(temp.name)
        self.database = str(root / "test.db")
        self.storage = root / "uploads"
        env = patch.dict(os.environ, {
            "DOC_KEY": secrets.token_hex(32),
            "UPLOAD_DIR": str(self.storage),
        })
        env.start()
        self.addCleanup(env.stop)
        config = patch.dict(app.config, {
            "TESTING": True,
            "PROPAGATE_EXCEPTIONS": False,
            "SECRET_KEY": secrets.token_hex(32),
            "DATABASE_PATH": self.database,
        })
        config.start()
        self.addCleanup(config.stop)
        limiter.reset()
        self.addCleanup(limiter.reset)
        with app.app_context():
            init_db()
            db = get_db()
            for name in ("owner_a", "owner_b"):
                db.execute(
                    "INSERT INTO users (username, password_hash, created_at) VALUES (?, ?, ?)",
                    (name, hash_password(self.PASSWORD), utcnow_str()),
                )
            db.commit()
        self.owner = csrf_client(app)
        self.other = csrf_client(app)
        self.guest = csrf_client(app)

    def login(self, client=None, username="owner_a", password=None):
        client = self.guest if client is None else client
        return client.post("/login", data={
            "username": username,
            "password": self.PASSWORD if password is None else password,
        })

    def rows(self, query, args=()):
        with app.app_context():
            return get_db().execute(query, args).fetchall()

    def execute(self, query, args=()):
        with app.app_context():
            db = get_db()
            db.execute(query, args)
            db.commit()

    def user(self, user_id=1):
        return self.rows("SELECT * FROM users WHERE id = ?", (user_id,))[0]

    def count(self, token):
        return self.rows("SELECT view_count FROM links WHERE token_hash = ?", (hash_token(token),))[0]["view_count"]

    @staticmethod
    def sample(fmt):
        buf = io.BytesIO()
        if fmt == "PDF":
            writer = PdfWriter()
            writer.add_blank_page(width=300, height=400)
            writer.write(buf)
        else:
            Image.new("RGB", (640, 400), "white").save(buf, fmt)
        return buf.getvalue()

    def make_share(self, client, name, data, password="", **share_options):
        response = client.post("/upload", data={"document": (io.BytesIO(data), name)},
                               content_type="multipart/form-data")
        self.assertEqual(response.status_code, 302)
        doc = self.rows("SELECT * FROM documents WHERE original_name = ?", (name,))[0]
        path = f"/documents/{doc['id']}/share"
        page = client.get(path)
        self.assertEqual(page.status_code, 200)
        nonce = re.search(rb'name="form_nonce"\s+value="([^"]+)"', page.data).group(1).decode()
        result = client.post(path, data={
            "recipient": "Synthetic Recipient",
            "purpose": "University admission",
            "expiry": "24", "max_views": "1", "password": password,
            "form_nonce": nonce, **share_options,
        })
        self.assertEqual(result.status_code, 200)
        token = re.search(rb"/s/([A-Za-z0-9_-]{43})", result.data).group(1).decode()
        return doc, token

    def test_real_watermark_delivery_all_formats(self):
        self.assertEqual(self.login(self.owner).status_code, 302)
        for fmt, name, password in (("PNG", "a.png", ""), ("JPEG", "b.jpg", "LinkPass123"),
                                    ("PDF", "c.pdf", "")):
            with self.subTest(fmt=fmt):
                original = self.sample(fmt)
                doc, token = self.make_share(self.owner, name, original, password)
                file = self.storage / doc["stored_name"]
                encrypted = file.read_bytes()
                path = "/s/" + token
                if password:
                    self.assertEqual(self.guest.get(path).status_code, 200)
                    self.assertEqual(self.guest.post(path, data={"password": "wrong"}).status_code, 401)
                    self.assertEqual(self.count(token), 0)
                    response = self.guest.post(path, data={"password": password})
                else:
                    response = self.guest.get(path)
                self.assertEqual(response.status_code, 200)
                self.assertEqual(response.mimetype, "image/png")
                self.assertEqual(response.headers["Cache-Control"], "no-store")
                self.assertNotEqual(response.data, original)
                with Image.open(io.BytesIO(response.data)) as image:
                    image.load()
                    self.assertEqual(image.format, "PNG")
                    if fmt == "PNG":
                        with Image.open(io.BytesIO(original)) as before:
                            self.assertIsNotNone(ImageChops.difference(before.convert("RGB"), image.convert("RGB")).getbbox())
                self.assertEqual(file.read_bytes(), encrypted)
                self.assertEqual(self.count(token), 1)
                self.assertEqual(self.guest.get(path).status_code, 410)
                events = self.rows("SELECT * FROM audit_log WHERE action = 'VIEW' AND detail = ?",
                                   (f"document_id={doc['id']}; owner_id=1",))
                self.assertEqual(len(events), 1)

    def test_custom_purpose_and_three_view_exhaustion(self):
        from watermark import apply_watermark
        self.assertEqual(self.login(self.owner).status_code, 302)
        purpose = "Scholarship verification"
        original = self.sample("PNG")
        doc, token = self.make_share(self.owner, "custom.png", original,
                                     purpose="Other", custom_purpose=purpose, max_views="3")
        path = "/s/" + token
        with patch("app.apply_watermark", wraps=apply_watermark) as stamp:
            for expected in range(1, 4):
                response = self.guest.get(path)
                self.assertEqual(response.status_code, 200)
                self.assertEqual(response.mimetype, "image/png")
                self.assertNotEqual(response.data, original)
                self.assertEqual(self.count(token), expected)
            self.assertEqual(self.guest.get(path).status_code, 410)
            self.assertEqual(stamp.call_count, 3)
            for call in stamp.call_args_list:
                self.assertEqual(call.args[2]["purpose"], purpose)
        self.assertEqual(self.count(token), 3)
        events = self.rows("SELECT id FROM audit_log WHERE action = 'VIEW' AND detail = ?",
                           (f"document_id={doc['id']}; owner_id=1",))
        self.assertEqual(len(events), 3)

    def test_real_missing_storage_fails_closed(self):
        self.assertEqual(self.login(self.owner).status_code, 302)
        doc, token = self.make_share(self.owner, "missing.png", self.sample("PNG"))
        (self.storage / doc["stored_name"]).unlink()
        response = self.guest.get("/s/" + token)
        self.assertEqual(response.status_code, 500)
        self.assertNotEqual(response.mimetype, "image/png")
        self.assertEqual(self.count(token), 1)
        self.assertEqual(self.rows("SELECT action FROM audit_log ORDER BY id DESC LIMIT 1")[0]["action"], "FAILED")

    def test_lockout_correct_password_and_expiry(self):
        for _ in range(4):
            self.assertEqual(self.login(password="wrong").status_code, 401)
        self.assertFalse(is_locked(self.user()))
        self.assertEqual(self.login(password="wrong").status_code, 401)
        locked = self.user()
        self.assertTrue(is_locked(locked))
        self.assertEqual(locked["failed_attempts"], 5)
        self.assertEqual(self.login().status_code, 401)
        self.assertEqual(self.user()["locked_until"], locked["locked_until"])
        with self.guest.session_transaction() as session:
            self.assertIsNone(session.get("user_id"))
        alerts = self.rows("SELECT detail FROM audit_log WHERE action = 'ALERT'")
        self.assertEqual(len(alerts), 1)
        self.assertTrue(alerts[0]["detail"].startswith("scope=global; failed_events="))
        self.execute("UPDATE users SET locked_until = ? WHERE id = 1", ("2000-01-01 00:00:00",))
        self.assertEqual(self.login().status_code, 302)
        self.assertEqual((self.user()["failed_attempts"], self.user()["locked_until"]), (0, None))
        with self.guest.session_transaction() as session:
            self.assertEqual(session.get("user_id"), 1)

    def test_successful_login_resets_partial_failures(self):
        self.assertEqual(self.login(password="wrong").status_code, 401)
        self.assertEqual(self.user()["failed_attempts"], 1)
        self.assertEqual(self.login().status_code, 302)
        self.assertEqual(self.user()["failed_attempts"], 0)

    def test_concurrent_lock_before_final_authorization(self):
        self.execute("UPDATE users SET failed_attempts = 4 WHERE id = 1")
        def lock_during_password_check(*args):
            with closing(sqlite3.connect(self.database)) as connection:
                register_failure(connection, 1)
            return True
        with patch("auth.check_password", side_effect=lock_during_password_check):
            response = self.login()
        self.assertEqual(response.status_code, 401)
        self.assertTrue(is_locked(self.user()))
        with self.guest.session_transaction() as session:
            self.assertIsNone(session.get("user_id"))
        self.assertFalse(self.rows("SELECT id FROM audit_log WHERE action = 'LOGIN'"))

    def test_authentication_audit_and_neutral_failure(self):
        for username in ("missing_user", "owner_a"):
            response = self.login(username=username, password="WrongSecret123!")
            self.assertEqual(response.status_code, 401)
            self.assertIn(b"Invalid credentials, or the account is temporarily locked.", response.data)
        self.assertEqual(self.login().status_code, 302)
        events = self.rows("SELECT * FROM audit_log ORDER BY id")
        self.assertEqual([row["action"] for row in events], ["FAILED", "FAILED", "LOGIN"])
        self.assertTrue(all(row["link_id"] is None for row in events))
        self.assertNotIn("WrongSecret123!", str([dict(row) for row in events]))
        self.assertNotIn(self.PASSWORD, str([dict(row) for row in events]))

    def test_audit_route_owner_isolation_and_deleted_history(self):
        self.assertEqual(self.guest.get("/audit").status_code, 302)
        self.assertEqual(self.login(self.owner).status_code, 302)
        self.assertEqual(self.login(self.other, username="owner_b").status_code, 302)
        a, token_a = self.make_share(self.owner, "owner-a.png", self.sample("PNG"))
        b, token_b = self.make_share(self.other, "owner-b.png", self.sample("PNG"))
        self.assertEqual(self.guest.get("/s/" + token_a).status_code, 200)
        self.assertEqual(self.owner.post(f"/documents/{a['id']}/delete", data={"confirm": "yes"}).status_code, 302)
        prefix_a = f"document_id={a['id']}; owner_id=1".encode()
        prefix_b = f"document_id={b['id']}; owner_id=2".encode()
        for client, own, foreign in ((self.owner, prefix_a, prefix_b), (self.other, prefix_b, prefix_a)):
            response = client.get("/audit?owner_id=999")
            self.assertEqual(response.status_code, 200)
            self.assertIn(own, response.data)
            self.assertNotIn(foreign, response.data)
            self.assertNotIn(b"login successful", response.data)
            self.assertNotIn(token_a.encode(), response.data)
            self.assertNotIn(token_b.encode(), response.data)
            self.assertEqual(response.headers["Cache-Control"], "no-store")
        self.assertIn(b"DELETE", self.owner.get("/audit").data)
        self.assertNotIn(b"DELETE", self.other.get("/audit").data)
        self.assertFalse((self.storage / a["stored_name"]).exists())
        with self.guest.session_transaction() as session:
            session["user_id"] = 999999
        self.assertEqual(self.guest.get("/audit").status_code, 302)

    def test_login_and_register_limits(self):
        for path, limit in (("/login", 10), ("/register", 5)):
            with self.subTest(path=path):
                for _ in range(limit):
                    self.assertEqual(self.guest.get(path).status_code, 200)
                response = self.guest.post(path, data={})
                self.assertEqual(response.status_code, 429)
                self.assertIn(b"Too Many Requests", response.data)
                self.assertEqual(response.headers["Cache-Control"], "no-store")
                self.assertEqual(self.guest.get(path, environ_overrides={"REMOTE_ADDR": "192.0.2.2"}).status_code, 200)
        self.assertEqual(self.user()["failed_attempts"], 0)

    def test_ten_synthetic_login_failures_then_429(self):
        statuses = [
            self.login(username="unknown_%02d" % index).status_code
            for index in range(10)
        ]
        blocked = self.login(username="unknown_10")
        self.assertEqual(statuses, [401] * 10)
        self.assertEqual(blocked.status_code, 429)
        self.assertEqual(
            len(self.rows("SELECT id FROM audit_log WHERE action = 'FAILED'")),
            10,
        )
        self.assertEqual(self.user()["failed_attempts"], 0)

    def test_recipient_rate_budget_shared_across_tokens_and_methods(self):
        for i in range(20):
            method = "GET" if i % 2 == 0 else "POST"
            response = self.guest.open("/s/" + generate_token(), method=method,
                                       headers={"X-Forwarded-For": f"203.0.113.{i+1}"})
            self.assertEqual(response.status_code, 404)
        response = self.guest.get("/s/" + generate_token(), headers={"X-Forwarded-For": "198.51.100.5"})
        self.assertEqual(response.status_code, 429)
        self.assertEqual(response.headers["Cache-Control"], "no-store")
        self.assertEqual(len(self.rows("SELECT id FROM audit_log WHERE action = 'FAILED'")), 20)
        self.assertEqual(self.guest.get("/s/" + generate_token(), environ_overrides={"REMOTE_ADDR": "192.0.2.2"}).status_code, 404)


if __name__ == "__main__":
    unittest.main()
