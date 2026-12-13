"""Attack 2 secure-side lockout, rate-limit, token, and alert evidence."""

import os
import secrets
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from app import app
from auth import hash_password
from db import get_db, init_db, utcnow_str
from links import generate_token
from ratelimit import is_locked, limiter
from tests.csrf_client import csrf_client


class SecureAttack2Tests(unittest.TestCase):
    PASSWORD = "Synthetic-pass-123"

    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix="sdd-attack2-secure-")
        self.addCleanup(self.temp.cleanup)
        root = Path(self.temp.name)
        self.storage = root / "uploads"
        environment = patch.dict(os.environ, {
            "DOC_KEY": secrets.token_hex(32),
            "UPLOAD_DIR": str(self.storage),
        })
        environment.start()
        self.addCleanup(environment.stop)
        configuration = patch.dict(app.config, {
            "TESTING": True,
            "PROPAGATE_EXCEPTIONS": False,
            "SECRET_KEY": secrets.token_hex(32),
            "DATABASE_PATH": str(root / "test.db"),
        })
        configuration.start()
        self.addCleanup(configuration.stop)
        limiter.reset()
        self.addCleanup(limiter.reset)
        with app.app_context():
            init_db()
            db = get_db()
            db.execute(
                "INSERT INTO users (username, password_hash, created_at) VALUES (?, ?, ?)",
                ("synthetic_owner", hash_password(self.PASSWORD), utcnow_str()),
            )
            db.commit()
        self.client = csrf_client(app)

    def rows(self, query, args=()):
        with app.app_context():
            return get_db().execute(query, args).fetchall()

    def login(self, username, password):
        return self.client.post(
            "/login",
            data={"username": username, "password": password},
            environ_overrides={"REMOTE_ADDR": "192.0.2.44"},
        )

    def test_five_failures_lock_account_reject_correct_password_and_alert(self):
        failures = [
            self.login("synthetic_owner", "wrong-synthetic-password").status_code
            for _ in range(5)
        ]
        user = self.rows("SELECT * FROM users WHERE username = ?", ("synthetic_owner",))[0]
        self.assertEqual(failures, [401] * 5)
        self.assertEqual(user["failed_attempts"], 5)
        self.assertTrue(is_locked(user))
        locked_until = user["locked_until"]
        alerts = self.rows("SELECT action, detail FROM audit_log WHERE action = 'ALERT'")
        self.assertEqual(len(alerts), 1)
        self.assertEqual(alerts[0]["action"], "ALERT")
        self.assertTrue(alerts[0]["detail"].startswith("scope=global; failed_events=5;"))

        correct_while_locked = self.login("synthetic_owner", self.PASSWORD)
        self.assertEqual(correct_while_locked.status_code, 401)
        with self.client.session_transaction() as session:
            self.assertIsNone(session.get("user_id"))
        user = self.rows("SELECT * FROM users WHERE username = ?", ("synthetic_owner",))[0]
        self.assertEqual(user["locked_until"], locked_until)
        print(
            "OBSERVED secure lockout: wrong_statuses=%s correct_while_locked=%d "
            "failed_attempts=%d global_alerts=%d"
            % (failures, correct_while_locked.status_code, user["failed_attempts"], len(alerts))
        )

    def test_eleventh_failed_login_is_limited(self):
        statuses = [
            self.login("unknown_%02d" % index, "wrong-synthetic-password").status_code
            for index in range(10)
        ]
        blocked = self.login("unknown_10", "wrong-synthetic-password")
        self.assertEqual(statuses, [401] * 10)
        self.assertEqual(blocked.status_code, 429)
        self.assertEqual(
            len(self.rows("SELECT id FROM audit_log WHERE action = 'FAILED'")),
            10,
        )
        self.assertEqual(
            self.rows(
                "SELECT failed_attempts FROM users WHERE username = ?",
                ("synthetic_owner",),
            )[0]["failed_attempts"],
            0,
        )
        print(
            "OBSERVED secure login rate: ten_statuses=%s eleventh_status=%d failed_events=10"
            % (statuses, blocked.status_code)
        )

    def test_unknown_tokens_are_rejected_and_rate_limited(self):
        ip = "198.51.100.44"
        tokens = ["not-a-token"] + [generate_token() for _ in range(19)]
        statuses = []
        for index, token in enumerate(tokens):
            method = "GET" if index % 2 == 0 else "POST"
            response = self.client.open(
                "/s/" + token,
                method=method,
                environ_overrides={"REMOTE_ADDR": ip},
            )
            statuses.append(response.status_code)
        blocked = self.client.get(
            "/s/" + generate_token(),
            environ_overrides={"REMOTE_ADDR": ip},
        )
        self.assertEqual(statuses, [404] * 20)
        self.assertEqual(blocked.status_code, 429)
        self.assertEqual(
            len(self.rows("SELECT id FROM audit_log WHERE action = 'FAILED'")),
            20,
        )
        alerts = self.rows("SELECT detail FROM audit_log WHERE action = 'ALERT'")
        self.assertEqual(len(alerts), 1)
        self.assertTrue(alerts[0]["detail"].startswith("scope=global; failed_events="))
        print(
            "OBSERVED secure recipient rate: first_twenty_statuses=404 "
            "twenty_first_status=%d failed_events=20" % blocked.status_code
        )


if __name__ == "__main__":
    unittest.main()
