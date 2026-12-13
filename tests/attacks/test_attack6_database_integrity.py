"""W3-T6 Step 61: CSRF protection preserves database state."""

import os
import secrets
import tempfile
import unittest
from unittest.mock import patch

os.environ.setdefault("SECRET_KEY", secrets.token_hex(32))

from app import app
from db import get_db, init_db
from ratelimit import limiter


class TestAttack6DatabaseIntegrity(unittest.TestCase):

    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)

        config = patch.dict(app.config, {
            "TESTING": True,
            "SECRET_KEY": secrets.token_hex(32),
            "DATABASE_PATH": os.path.join(temp.name, "test.db"),
            "SESSION_COOKIE_SECURE": False,
            "WTF_CSRF_ENABLED": True,
            "WTF_CSRF_CHECK_DEFAULT": True,
        })
        config.start()
        self.addCleanup(config.stop)

        limiter.reset()
        self.addCleanup(limiter.reset)

        with app.app_context():
            init_db()

        self.client = app.test_client()

    def test_missing_csrf_does_not_change_database(self):
        with app.app_context():
            before = get_db().execute(
                "SELECT COUNT(*) FROM links WHERE revoked = 1"
            ).fetchone()[0]

        response = self.client.post("/links/1/revoke")

        with app.app_context():
            after = get_db().execute(
                "SELECT COUNT(*) FROM links WHERE revoked = 1"
            ).fetchone()[0]

        self.assertEqual(response.status_code, 400)
        self.assertEqual(before, after)

        print("[SECURE] Missing CSRF token: HTTP 400")
        print("[SECURE] Revoked-link count unchanged")

    def test_invalid_csrf_does_not_change_database(self):
        with app.app_context():
            before = get_db().execute(
                "SELECT COUNT(*) FROM links WHERE revoked = 1"
            ).fetchone()[0]

        response = self.client.post(
            "/links/1/revoke",
            data={"csrf_token": "invalid"},
        )

        with app.app_context():
            after = get_db().execute(
                "SELECT COUNT(*) FROM links WHERE revoked = 1"
            ).fetchone()[0]

        self.assertEqual(response.status_code, 400)
        self.assertEqual(before, after)

        print("[SECURE] Invalid CSRF token: HTTP 400")
        print("[SECURE] Revoked-link count unchanged")


if __name__ == "__main__":
    unittest.main()
