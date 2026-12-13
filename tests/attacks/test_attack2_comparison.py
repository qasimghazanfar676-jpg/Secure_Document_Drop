"""One-control-at-a-time Attack 2 comparisons against disposable demo copies."""

import json
import os
import secrets
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path


ROOT = Path(__file__).resolve().parents[2]
DEMO_SOURCE = ROOT / "vulnerable_app"

PROBE = r"""
import json
import sqlite3
import sys

import run_vulnerable

variant = sys.argv[1]
app, _, _ = run_vulnerable.build_app()
app.config.update(TESTING=True, PROPAGATE_EXCEPTIONS=True)
from db import init_db
with app.app_context():
    init_db()

client = app.test_client()
ip = "192.0.2.44"

def post_login(username, password):
    return client.post("/login", data={"username": username, "password": password},
                       environ_overrides={"REMOTE_ADDR": ip}).status_code

if variant == "account_lockout_removed":
    password = "Synthetic-pass-123"
    registered = client.post("/register", data={
        "username": "lock_probe", "password": password, "confirm_password": password,
    })
    if registered.status_code not in (200, 302):
        raise AssertionError("synthetic account registration failed")
    failures = [post_login("lock_probe", "wrong-synthetic-password") for _ in range(5)]
    correct = post_login("lock_probe", password)
    with sqlite3.connect(app.config["DATABASE_PATH"]) as connection:
        row = connection.execute(
            "SELECT locked_until, failed_attempts FROM users WHERE username = ?",
            ("lock_probe",),
        ).fetchone()
        logins = connection.execute(
            "SELECT COUNT(*) FROM audit_log WHERE action = 'LOGIN'"
        ).fetchone()[0]
    result = {
        "variant": variant,
        "five_wrong_password_statuses": failures,
        "correct_password_while_locked": correct,
        "lock_timestamp_still_present": row[0] is not None,
        "failed_attempts": row[1],
        "login_events": logins,
    }
elif variant == "login_rate_limit_removed":
    statuses = [
        post_login("unknown_%02d" % index, "wrong-synthetic-password")
        for index in range(11)
    ]
    result = {"variant": variant, "eleven_distinct_unknown_user_statuses": statuses}
elif variant == "recipient_rate_limit_removed":
    import secrets

    statuses = [
        client.get("/s/" + secrets.token_urlsafe(32),
                   environ_overrides={"REMOTE_ADDR": ip}).status_code
        for _ in range(21)
    ]
    with sqlite3.connect(app.config["DATABASE_PATH"]) as connection:
        failures = connection.execute(
            "SELECT COUNT(*) FROM audit_log WHERE action = 'FAILED'"
        ).fetchone()[0]
    result = {"variant": variant, "twenty_one_unknown_token_statuses": statuses,
              "failed_audit_events": failures}
else:
    raise AssertionError("unknown variant")

print(json.dumps(result, sort_keys=True))
"""


class Attack2DemoComparisonTests(unittest.TestCase):
    def run_variant(self, variant, replacements):
        with tempfile.TemporaryDirectory(prefix="sdd-attack2-") as directory:
            demo = Path(directory) / "vulnerable_app"
            shutil.copytree(
                DEMO_SOURCE,
                demo,
                ignore=shutil.ignore_patterns("__pycache__", ".env", "instance", "uploads"),
            )
            (demo / ".env").write_text(
                "SECRET_KEY=%s\nDOC_KEY=%s\n"
                % (secrets.token_hex(32), secrets.token_hex(32)),
                encoding="utf-8",
            )
            for relative, old, new in replacements:
                target = demo / relative
                source = target.read_text(encoding="utf-8")
                if source.count(old) != 1:
                    self.fail("expected one mutation anchor in %s" % relative)
                target.write_text(source.replace(old, new), encoding="utf-8")

            environment = {
                key: value
                for key, value in os.environ.items()
                if key not in {
                    "SECRET_KEY", "DOC_KEY", "DATABASE_PATH", "UPLOAD_DIR",
                    "PYTHONPATH", "FLASK_APP", "FLASK_RUN_HOST", "FLASK_RUN_PORT",
                }
            }
            environment["PYTHONDONTWRITEBYTECODE"] = "1"
            completed = subprocess.run(
                [sys.executable, "-c", PROBE, variant],
                cwd=str(demo),
                env=environment,
                capture_output=True,
                text=True,
                timeout=180,
                check=False,
            )
            self.assertEqual(completed.returncode, 0, completed.stderr)
            lines = [line for line in completed.stdout.splitlines() if line.strip()]
            self.assertEqual(len(lines), 1, completed.stdout)
            result = json.loads(lines[0])
            print("OBSERVED " + json.dumps(result, sort_keys=True))
            return result

    def test_only_account_lockout_enforcement_is_removed(self):
        result = self.run_variant("account_lockout_removed", [
            ("auth.py", "if user is None or is_locked(user):", "if user is None:"),
            ("auth.py", "or is_locked(fresh)):", "or False):"),
        ])
        self.assertEqual(result["five_wrong_password_statuses"], [401] * 5)
        self.assertEqual(result["correct_password_while_locked"], 302)
        self.assertTrue(result["lock_timestamp_still_present"])
        self.assertEqual(result["failed_attempts"], 5)
        self.assertEqual(result["login_events"], 1)

    def test_only_login_rate_limit_is_removed(self):
        result = self.run_variant("login_rate_limit_removed", [
            (
                "auth.py",
                '@auth_bp.route("/login", methods=["GET", "POST"])\n'
                '@limiter.limit("10 per minute", per_method=False)\n'
                "def login():",
                '@auth_bp.route("/login", methods=["GET", "POST"])\n'
                "def login():",
            ),
        ])
        self.assertEqual(result["eleven_distinct_unknown_user_statuses"], [401] * 11)

    def test_only_recipient_rate_limit_is_removed(self):
        result = self.run_variant("recipient_rate_limit_removed", [
            (
                "app.py",
                '@app.route("/s/<token>", methods=["GET", "POST"])\n'
                '@limiter.limit("20 per minute", per_method=False)\n'
                "def recipient_access(token):",
                '@app.route("/s/<token>", methods=["GET", "POST"])\n'
                "def recipient_access(token):",
            ),
        ])
        self.assertEqual(result["twenty_one_unknown_token_statuses"], [404] * 21)
        self.assertEqual(result["failed_audit_events"], 21)


if __name__ == "__main__":
    unittest.main()
