"""Week 3 TOTP tests using isolated databases, synthetic accounts and a controlled clock."""
import hashlib
import secrets
import sqlite3
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch
from contextlib import closing

import pyotp
from app import app
from tests.csrf_client import csrf_client
from auth import build_totp_qr, generate_totp_secret, hash_password, verify_totp
from db import get_db, init_db, utcnow_str
from ratelimit import limiter


class TOTPTests(unittest.TestCase):
    PASSWORD = "Synthetic-pass-123!"
    NOW = 1800000000

    def setUp(self):
        tmp = TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.path = Path(tmp.name) / "totp.db"
        config = patch.dict(app.config, {"DATABASE_PATH": str(self.path),
            "SECRET_KEY": secrets.token_hex(32), "TESTING": True,
            "PROPAGATE_EXCEPTIONS": False})
        config.start()
        self.addCleanup(config.stop)
        limiter.reset()
        self.addCleanup(limiter.reset)
        clock = patch("auth.time", return_value=self.NOW)
        self.clock = clock.start()
        self.addCleanup(clock.stop)
        with app.app_context():
            init_db()
            db = get_db()
            db.execute("INSERT INTO users(username,password_hash,created_at) VALUES(?,?,?)",
                       ("totp_user", hash_password(self.PASSWORD), utcnow_str()))
            db.commit()
        self.client = csrf_client(app)
        self.secret = generate_totp_secret()

    def row(self):
        with app.app_context():
            return get_db().execute("SELECT * FROM users WHERE username='totp_user'").fetchone()

    def execute(self, sql, args=()):
        with app.app_context():
            db = get_db()
            db.execute(sql, args)
            db.commit()

    def count(self, sql, args=()):
        with app.app_context():
            return get_db().execute(sql, args).fetchone()[0]

    def enable_fixture(self):
        self.execute("UPDATE users SET totp_enabled=1, totp_secret=?", (self.secret,))

    def login(self, client=None):
        client = self.client if client is None else client
        return client.post("/login", data={"username":"totp_user", "password":self.PASSWORD})

    def code(self, secret=None, offset=0):
        return pyotp.TOTP(secret or self.secret).generate_otp(int(self.clock.return_value)//30 + offset)

    def wrong(self):
        valid = {self.code(offset=i) for i in (-1, 0, 1)}
        return next(f"{i:06d}" for i in range(1000000) if f"{i:06d}" not in valid)

    def post_code(self, code=None, client=None):
        client = self.client if client is None else client
        return client.post("/login/2fa", data={"code": self.code() if code is None else code})

    def assert_pending(self):
        with self.client.session_transaction() as s:
            self.assertNotIn("user_id", s)
            self.assertEqual(s["pending_user_id"], self.row()["id"])

    def start_setup(self):
        self.assertEqual(self.login().status_code, 302)
        r = self.client.get("/2fa/setup")
        self.assertEqual(r.status_code, 200)
        with self.client.session_transaction() as s:
            self.assertNotIn("totp_setup_secret", s)
            token = s["setup_challenge"]
        with app.app_context():
            challenge = get_db().execute("SELECT * FROM auth_challenges WHERE token_hash=?",
                (hashlib.sha256(token.encode()).hexdigest(),)).fetchone()
        self.assertIsNotNone(challenge)
        secret = challenge["enrollment_secret"]
        self.assertIn(secret, r.get_data(as_text=True))
        self.assertIn("data:image/png;base64,", r.get_data(as_text=True))
        self.assertEqual(r.headers["Cache-Control"], "no-store")
        return secret

    def test_qr_and_code_helpers(self):
        self.assertTrue(build_totp_qr(self.secret, "totp_user").startswith(b"\x89PNG\r\n\x1a\n"))
        for offset in (-1, 0, 1):
            self.assertTrue(verify_totp(self.secret, self.code(offset=offset)))
        for invalid in ("", "12345", "1234567", "abcdef", "１２３４５６", None):
            self.assertFalse(verify_totp(self.secret, invalid))

    def test_non_totp_login_still_works(self):
        self.assertTrue(self.login().location.endswith("/dashboard"))
        self.assertEqual(self.client.get("/dashboard").status_code, 200)
        self.assertEqual(self.count("SELECT COUNT(*) FROM audit_log WHERE action='LOGIN'"), 1)

    def test_pending_login_blocks_dashboard_and_logs_only_after_code(self):
        self.enable_fixture()
        self.assertTrue(self.login().location.endswith("/login/2fa"))
        self.assert_pending()
        self.assertEqual(self.client.get("/dashboard").status_code, 302)
        self.assertEqual(self.count("SELECT COUNT(*) FROM audit_log WHERE action='LOGIN'"), 0)
        r = self.post_code()
        self.assertTrue(r.location.endswith("/dashboard"))
        with self.client.session_transaction() as s:
            self.assertEqual(s["user_id"], self.row()["id"])
            self.assertNotIn("pending_user_id", s)
            self.assertNotIn("login_challenge", s)
        self.assertEqual(self.count("SELECT COUNT(*) FROM audit_log WHERE action='LOGIN'"), 1)

    def test_wrong_code_records_failure(self):
        self.enable_fixture()
        self.login()
        self.assertEqual(self.post_code(self.wrong()).status_code, 401)
        self.assert_pending()
        self.assertEqual(self.row()["failed_attempts"], 1)
        self.assertEqual(self.count("SELECT COUNT(*) FROM audit_log WHERE action='FAILED' AND detail='totp'"), 1)

    def test_five_wrong_codes_across_password_retries_lock_account(self):
        self.enable_fixture()
        for _ in range(5):
            self.assertTrue(self.login().location.endswith("/login/2fa"))
            self.assertEqual(self.post_code(self.wrong()).status_code, 401)
        self.assertEqual(self.row()["failed_attempts"], 5)
        self.assertIsNotNone(self.row()["locked_until"])
        self.assertEqual(self.login().status_code, 401)
        self.assertEqual(self.client.get("/dashboard").status_code, 302)

    def test_success_resets_failures_only_after_otp(self):
        self.enable_fixture()
        self.execute("UPDATE users SET failed_attempts=2")
        self.login()
        self.assertEqual(self.row()["failed_attempts"], 2)
        self.assertEqual(self.post_code().status_code, 302)
        self.assertEqual(self.row()["failed_attempts"], 0)

    def test_expiry_is_not_extended_by_get(self):
        self.enable_fixture()
        self.login()
        self.clock.return_value += 299
        self.assertEqual(self.client.get("/login/2fa").status_code, 200)
        self.clock.return_value += 1
        self.assertTrue(self.post_code().location.endswith("/login"))
        self.assertEqual(self.client.get("/dashboard").status_code, 302)

    def test_replay_rejected_across_logins(self):
        self.enable_fixture()
        self.login()
        self.assertEqual(self.post_code().status_code, 302)
        self.client.post("/logout")
        self.login()
        self.assertEqual(self.post_code().status_code, 401)
        self.clock.return_value += 30
        self.assertTrue(self.post_code().location.endswith("/dashboard"))

    def test_new_login_invalidates_old_challenge(self):
        self.enable_fixture()
        self.login()
        other = csrf_client(app)
        self.login(other)
        self.assertTrue(self.post_code().location.endswith("/login"))
        self.assertTrue(self.post_code(client=other).location.endswith("/dashboard"))

    def test_logout_cancels_pending_challenge(self):
        self.enable_fixture()
        self.login()
        self.client.post("/logout")
        self.assertTrue(self.post_code().location.endswith("/login"))
        self.assertEqual(self.count("SELECT COUNT(*) FROM auth_challenges"), 0)

    def test_secret_change_invalidates_challenge(self):
        self.enable_fixture()
        self.login()
        self.execute("UPDATE users SET totp_secret=?", (generate_totp_secret(),))
        self.assertTrue(self.post_code().location.endswith("/login"))

    def test_setup_requires_password_and_code(self):
        secret = self.start_setup()
        r = self.client.post("/2fa/setup", data={"password":"wrong", "code":self.code(secret)})
        self.assertEqual(r.status_code, 401)
        self.assertEqual(self.row()["totp_enabled"], 0)
        r = self.client.post("/2fa/setup", data={"password":self.PASSWORD, "code":self.code(secret)})
        self.assertTrue(r.location.endswith("/dashboard"))
        self.assertEqual(self.row()["totp_secret"], secret)
        self.assertEqual(self.row()["totp_enabled"], 1)
        self.assertEqual(self.count("SELECT COUNT(*) FROM auth_challenges"), 0)
        r = self.client.get("/dashboard")
        self.assertNotIn(secret, r.get_data(as_text=True))
        self.assertIn("Disable 2FA", r.get_data(as_text=True))
        self.assertEqual(self.client.get("/2fa/setup").status_code, 302)

    def test_expired_setup_cannot_be_confirmed(self):
        secret = self.start_setup()
        self.clock.return_value += 300
        r = self.client.post("/2fa/setup", data={"password":self.PASSWORD, "code":self.code(secret)})
        self.assertEqual(r.status_code, 302)
        self.assertEqual(self.row()["totp_enabled"], 0)

    def test_disable_requires_password_and_fresh_code(self):
        self.enable_fixture()
        self.login()
        self.post_code()
        self.assertEqual(self.client.post("/2fa/disable", data={"password":self.PASSWORD,
            "code":self.code()}).status_code, 401)
        self.clock.return_value += 30
        self.assertEqual(self.client.post("/2fa/disable", data={"password":"wrong",
            "code":self.code()}).status_code, 401)
        r = self.client.post("/2fa/disable", data={"password":self.PASSWORD, "code":self.code()})
        self.assertTrue(r.location.endswith("/dashboard"))
        self.assertEqual(self.row()["totp_enabled"], 0)
        self.assertIsNone(self.row()["totp_secret"])
        self.assertIsNone(self.row()["totp_last_step"])

    def test_guest_cannot_access_setup_or_disable(self):
        for route in ("/2fa/setup", "/2fa/disable"):
            self.assertEqual(self.client.get(route).status_code, 302)
            self.assertEqual(self.client.post(route, data={}).status_code, 302)

    def test_migration_preserves_legacy_account_and_is_idempotent(self):
        # Simulate the exact Week 2 users layout in a separate database.
        legacy = self.path.with_name("legacy.db")
        with closing(sqlite3.connect(legacy)) as db:
            db.execute("CREATE TABLE users(id INTEGER PRIMARY KEY, username TEXT UNIQUE NOT NULL, "
                       "password_hash TEXT NOT NULL, failed_attempts INTEGER NOT NULL DEFAULT 0, "
                       "locked_until TEXT, totp_secret TEXT, totp_enabled INTEGER NOT NULL DEFAULT 0, "
                       "created_at TEXT NOT NULL)")
            db.execute("INSERT INTO users(username,password_hash,created_at) VALUES('legacy','x','2026-01-01 00:00:00')")
            db.commit()
        with patch.dict(app.config, {"DATABASE_PATH":str(legacy)}):
            for _ in range(2):
                with app.app_context():
                    init_db()
                    db = get_db()
                    self.assertEqual(db.execute("SELECT username FROM users").fetchone()[0], "legacy")
                    self.assertIn("totp_last_step", {r["name"] for r in db.execute("PRAGMA table_info(users)")})
                    self.assertEqual(db.execute("SELECT COUNT(*) FROM auth_challenges").fetchone()[0], 0)
