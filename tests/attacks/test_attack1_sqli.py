"""Attack 1: isolated SQL query construction and secure login regression."""

import os
import secrets
import sqlite3
import tempfile
import unittest
from unittest.mock import patch

os.environ.setdefault("SECRET_KEY", secrets.token_hex(32))

from app import app
from auth import hash_password
from db import get_db, init_db, utcnow_str
from ratelimit import limiter
from tests.csrf_client import csrf_client


class TestAttack1SQLInjection(unittest.TestCase):

    def setUp(self):
        limiter.reset()
        self.addCleanup(limiter.reset)

        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)

        config = patch.dict(app.config, {
            "TESTING": True,
            "SECRET_KEY": secrets.token_hex(32),
            "DATABASE_PATH": os.path.join(
                self.temp.name, "attack1.db"
            ),
        })
        config.start()
        self.addCleanup(config.stop)

        self.username = "demo_owner"
        self.password = "SyntheticTestPassword123!"

        with app.app_context():
            init_db()
            db = get_db()
            db.execute(
                "INSERT INTO users "
                "(username, password_hash, created_at) "
                "VALUES (?, ?, ?)",
                (
                    self.username,
                    hash_password(self.password),
                    utcnow_str(),
                ),
            )
            db.commit()

        self.client = csrf_client(app)

    def test_vulnerable_query_construction(self):
        # Disposable teaching fixture, never a live application.
        with sqlite3.connect(":memory:") as db:
            db.execute(
                "CREATE TABLE users (username TEXT)"
            )
            db.execute(
                "INSERT INTO users VALUES (?)",
                (self.username,),
            )

            supplied = "demo_owner'"

            unsafe_query = (
                "SELECT username FROM users WHERE username = '"
                + supplied + "'"
            )

            with self.assertRaises(sqlite3.OperationalError):
                db.execute(unsafe_query).fetchall()

            safe_rows = db.execute(
                "SELECT username FROM users WHERE username = ?",
                (supplied,),
            ).fetchall()

            self.assertEqual(safe_rows, [])

        print("[VULNERABLE] SQL syntax altered by untrusted input")
        print("[VULNERABLE] SQLite rejected malformed query")
        print("[VULNERABLE] Authentication bypass not demonstrated")

    def test_secure_login_rejects_sql_metacharacter(self):
        response = self.client.post("/login", data={
            "username": "demo_owner'",
            "password": self.password,
        })

        self.assertEqual(response.status_code, 401)

        with self.client.session_transaction() as session:
            self.assertNotIn("user_id", session)
            self.assertNotIn("pending_user_id", session)

        with app.app_context():
            count = get_db().execute(
                "SELECT COUNT(*) FROM users"
            ).fetchone()[0]
            self.assertEqual(count, 1)

        print("[SECURE] HTTP", response.status_code)
        print("[SECURE] No authenticated session")
        print("[SECURE] Synthetic account preserved")

    def test_secure_login_security_controls(self):
        response = self.client.post("/login", data={
            "username": "demo_owner'",
            "password": self.password,
        })

        self.assertEqual(response.status_code, 401)
        self.assertEqual(response.headers["Cache-Control"], "no-store")

        with app.app_context():
            db = get_db()

            self.assertEqual(db.execute(
                "SELECT COUNT(*) FROM audit_log WHERE action = ?",
                ("LOGIN",),
            ).fetchone()[0], 0)

            self.assertGreaterEqual(db.execute(
                "SELECT COUNT(*) FROM audit_log WHERE action = ?",
                ("FAILED",),
            ).fetchone()[0], 1)

        response = self.client.get("/dashboard")
        self.assertEqual(response.status_code, 302)

        print("[SECURE] Unauthorized dashboard access blocked")
        print("[SECURE] Failed attempt recorded in audit log")
        print("[SECURE] No successful login event")
        print("[SECURE] Cache protection retained")

    def test_vulnerable_login_route(self):
        import shutil
        import subprocess
        import sys
        from pathlib import Path

        source = Path(__file__).resolve().parents[2] / "vulnerable_app"

        with tempfile.TemporaryDirectory() as tmp:
            demo = Path(tmp) / "vulnerable_app"

            shutil.copytree(
                source, demo,
                ignore=shutil.ignore_patterns(
                    ".env", "instance", "uploads", "__pycache__"
                ),
            )

            script = """
import sqlite3
import tempfile
from pathlib import Path
from unittest.mock import patch
from run_vulnerable import build_app

app, _, _ = build_app()

from db import init_db
from auth import hash_password
from db import get_db, utcnow_str
import auth

with tempfile.TemporaryDirectory() as tmp:
    app.config.update(
        DATABASE_PATH=str(Path(tmp) / "attack1.db"),
        TESTING=True,
        PROPAGATE_EXCEPTIONS=False,
    )

    with app.app_context():
        init_db()
        db = get_db()
        db.execute(
            "INSERT INTO users(username,password_hash,created_at) VALUES(?,?,?)",
            ("demo_owner", hash_password("SyntheticTestPassword123!"), utcnow_str()),
        )
        db.commit()

    class TeachingConnection:
        def __init__(self, connection):
            self.connection = connection

        def __getattr__(self, name):
            return getattr(self.connection, name)

        def execute(self, sql, args=()):
            if sql == "SELECT * FROM users WHERE username = ?":
                if args == ("demo_owner" + chr(39),):
                    raise sqlite3.OperationalError("Simulated malformed SQL")
            return self.connection.execute(sql, args)

    original_get_db = auth.get_db
    client = app.test_client()

    data = {
        "username": "demo_owner" + chr(39),
        "password": "SyntheticTestPassword123!",
    }

    baseline = client.post("/login", data=data)
    assert baseline.status_code == 401

    with patch.object(auth, "get_db",
                      side_effect=lambda: TeachingConnection(original_get_db())):
        response = client.post("/login", data=data)

    assert response.status_code == 500

    with client.session_transaction() as session:
        assert "user_id" not in session

    valid = client.post("/login", data={
        "username": "demo_owner",
        "password": "SyntheticTestPassword123!",
    })

    assert valid.status_code == 302

    print("[DEMO BASELINE] HTTP 401")
    print("[DEMO FAULT INJECTION] HTTP 500")
    print("[DEMO] No unauthorized session")
    print("[DEMO CONTROL] Valid login successful")
"""

            result = subprocess.run(
                [sys.executable, "-c", script],
                cwd=str(demo),
                capture_output=True,
                text=True,
                timeout=120,
            )

            self.assertEqual(
                result.returncode, 0,
                result.stdout + result.stderr,
            )

            print(result.stdout)

    def test_secure_valid_login_control(self):
        response = self.client.post("/login", data={
            "username": self.username,
            "password": self.password,
        })

        self.assertEqual(response.status_code, 302)

        with self.client.session_transaction() as session:
            self.assertIsNotNone(session.get("user_id"))

        print("[CONTROL] Valid credentials accepted")


if __name__ == "__main__":
    unittest.main()
