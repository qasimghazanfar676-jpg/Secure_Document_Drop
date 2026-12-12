"""W3-T2: real CSRF enforcement and response security policy."""
import os
import re
import secrets
import tempfile
import unittest
from unittest.mock import patch

os.environ.setdefault("SECRET_KEY", secrets.token_hex(32))
from app import app
from db import get_db, init_db
from ratelimit import limiter


class SecurityTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        config = patch.dict(app.config, {
            "TESTING": True, "SECRET_KEY": secrets.token_hex(32),
            "DATABASE_PATH": os.path.join(tmp.name, "test.db"),
            "SESSION_COOKIE_SECURE": False, "WTF_CSRF_ENABLED": True,
            "WTF_CSRF_CHECK_DEFAULT": True, "WTF_CSRF_SSL_STRICT": True,
            "WTF_CSRF_TIME_LIMIT": 3600,
        })
        config.start()
        self.addCleanup(config.stop)
        limiter.reset()
        self.addCleanup(limiter.reset)
        with app.app_context():
            init_db()
        self.client = app.test_client()

    def token(self, path="/register", client=None, **kwargs):
        response = (client or self.client).get(path, **kwargs)
        self.assertEqual(response.status_code, 200)
        return re.search(rb'name="csrf_token" value="([^"]+)"', response.data).group(1).decode()

    def register(self, **fields):
        return self.client.post("/register", data={
            "username": "test_user", "password": "Synthetic123!",
            "confirm_password": "Synthetic123!", **fields})

    def count_users(self):
        with app.app_context():
            return get_db().execute("SELECT COUNT(*) FROM users").fetchone()[0]

    def test_missing_token(self):
        response = self.register()
        self.assertEqual(response.status_code, 400)
        self.assertIn(b"Request Verification Failed", response.data)
        self.assertEqual(self.count_users(), 0)

    def test_invalid_token(self):
        self.token()
        self.assertEqual(self.register(csrf_token="invalid").status_code, 400)
        self.assertEqual(self.count_users(), 0)

    def test_valid_token(self):
        self.assertEqual(self.register(csrf_token=self.token()).status_code, 302)
        self.assertEqual(self.count_users(), 1)

    def test_cross_session_token(self):
        token = self.token()
        other = app.test_client()
        self.token(client=other)
        self.assertEqual(other.post("/register", data={"csrf_token": token}).status_code, 400)

    def test_expired_token(self):
        from itsdangerous import TimestampSigner
        with patch.object(TimestampSigner, "get_timestamp", return_value=1000):
            token = self.token()
        with patch.object(TimestampSigner, "get_timestamp", return_value=4601):
            self.assertEqual(self.register(csrf_token=token).status_code, 400)
        self.assertEqual(self.count_users(), 0)

    def test_all_post_routes_require_csrf(self):
        paths = ["/login", "/register", "/logout", "/upload", "/login/2fa",
                 "/2fa/setup", "/2fa/disable", "/documents/1/share",
                 "/documents/1/delete", "/links/1/revoke", "/s/synthetic"]
        for path in paths:
            with self.subTest(path=path):
                response = self.client.post(path)
                self.assertEqual(response.status_code, 400)
                self.assertIn(b"Request Verification Failed", response.data)

    def test_rejected_logout_preserves_session(self):
        with self.client.session_transaction() as saved:
            saved["user_id"] = 1
        self.assertEqual(self.client.post("/logout").status_code, 400)
        with self.client.session_transaction() as saved:
            self.assertEqual(saved["user_id"], 1)

    def test_headers_on_html_and_errors(self):
        for path in ("/", "/login", "/not-found"):
            with self.subTest(path=path):
                response = self.client.get(path)
                h = response.headers
                self.assertEqual(h["X-Frame-Options"], "DENY")
                self.assertEqual(h["X-Content-Type-Options"], "nosniff")
                self.assertEqual(h["Referrer-Policy"], "no-referrer")
                self.assertEqual(h["Cache-Control"], "no-store")
                self.assertIn("frame-ancestors 'none'", h["Content-Security-Policy"])
                self.assertIn("img-src 'self' data:", h["Content-Security-Policy"])
                self.assertNotIn("'unsafe-inline'", h["Content-Security-Policy"])
                self.assertNotIn("Strict-Transport-Security", h)

    def test_http_cookie_flags(self):
        cookie = self.client.get("/login").headers["Set-Cookie"]
        self.assertIn("HttpOnly", cookie)
        self.assertIn("SameSite=Lax", cookie)
        self.assertNotIn("; Secure", cookie)

    def test_https_cookie_and_hsts(self):
        with patch.dict(app.config, {"SESSION_COOKIE_SECURE": True}):
            response = self.client.get("/login", base_url="https://localhost")
            self.assertIn("; Secure", response.headers["Set-Cookie"])
            self.assertIn("HttpOnly", response.headers["Set-Cookie"])
            self.assertEqual(response.headers["Strict-Transport-Security"], "max-age=31536000")
            self.assertEqual(response.headers["Referrer-Policy"], "same-origin")

    def test_https_referrer_enforcement(self):
        token = self.token(base_url="https://localhost")
        data = {"csrf_token": token, "username": "test_user", "password": "Synthetic123!",
                "confirm_password": "Synthetic123!"}
        self.assertEqual(self.client.post("/register", base_url="https://localhost", data=data,
            headers={"Referer": "https://other.example/"}).status_code, 400)
        self.assertEqual(self.client.post("/register", base_url="https://localhost", data=data,
            headers={"Referer": "https://localhost/register"}).status_code, 302)
        self.assertEqual(self.count_users(), 1)
