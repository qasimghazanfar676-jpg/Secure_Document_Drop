"""Checks my modules against the Technical Workplan interface contract."""
import inspect
import os
import tempfile
import unittest
from unittest import mock

from flask import Flask

import audit
import crypto_store
import ratelimit
import validation
import watermark
from db import close_db, init_db, get_db


def params(func):
    return [(p.name, p.default) for p in inspect.signature(func).parameters.values()]


class SignatureTests(unittest.TestCase):
    E = inspect.Parameter.empty

    def test_crypto_store(self):
        self.assertEqual(params(crypto_store.save_encrypted), [("data", self.E)])
        self.assertEqual(params(crypto_store.load_decrypted), [("stored_name", self.E)])
        self.assertEqual(params(crypto_store.delete_file), [("stored_name", self.E)])
        self.assertTrue(issubclass(crypto_store.TamperedFileError, Exception))

    def test_validation(self):
        self.assertEqual(params(validation.validate_upload), [("file_storage", self.E)])

    def test_audit(self):
        self.assertEqual(
            params(audit.log_event),
            [("link_id", self.E), ("action", self.E), ("ip", self.E), ("detail", None)],
        )

    def test_ratelimit(self):
        self.assertTrue(hasattr(ratelimit, "limiter"))
        self.assertEqual(params(ratelimit.init_limiter), [("app", self.E)])
        self.assertEqual(params(ratelimit.is_locked), [("user_row", self.E)])
        self.assertEqual(params(ratelimit.register_failure), [("db", self.E), ("user_id", self.E)])
        self.assertEqual(params(ratelimit.reset_failures), [("db", self.E), ("user_id", self.E)])

    def test_watermark(self):
        self.assertEqual(
            params(watermark.apply_watermark),
            [("data", self.E), ("mime", self.E), ("info", self.E)],
        )
        self.assertEqual(
            watermark.REQUIRED_INFO_KEYS,
            ("purpose", "recipient", "link_public_id", "viewed_at", "ip"),
        )


class AuditAndLimiterTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.app = Flask(__name__)
        self.app.config["DATABASE_PATH"] = os.path.join(self.tmp.name, "t.db")
        self.app.teardown_appcontext(close_db)
        with self.app.app_context():
            init_db()

    def test_log_event_writes_row_with_utc_time(self):
        with self.app.app_context():
            self.assertIsNone(audit.log_event(None, "UPLOAD", "127.0.0.1", "doc 1"))
            row = get_db().execute("SELECT * FROM audit_log").fetchone()
        self.assertEqual((row["link_id"], row["action"], row["ip"], row["detail"]),
                         (None, "UPLOAD", "127.0.0.1", "doc 1"))
        self.assertRegex(row["time"], r"^\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}$")

    def test_all_contract_actions_accepted(self):
        with self.app.app_context():
            for action in ("UPLOAD", "LINK_CREATE", "VIEW", "FAILED",
                           "REVOKE", "DELETE", "LOGIN", "ALERT"):
                audit.log_event(None, action, "127.0.0.1")
            count = get_db().execute("SELECT COUNT(*) FROM audit_log").fetchone()[0]
        self.assertEqual(count, 8)

    def test_unknown_action_rejected(self):
        with self.app.app_context():
            with self.assertRaises(ValueError):
                audit.log_event(None, "HACKED", "127.0.0.1")

    def test_failed_event_runs_alert_check(self):
        with self.app.app_context(), mock.patch.object(audit, "check_alert") as hook:
            audit.log_event(None, "FAILED", "10.0.0.5")
            audit.log_event(None, "LOGIN", "10.0.0.5")
        hook.assert_called_once_with("10.0.0.5")

    def test_limiter_initialises(self):
        ratelimit.init_limiter(self.app)  # must not raise


if __name__ == "__main__":
    unittest.main()
