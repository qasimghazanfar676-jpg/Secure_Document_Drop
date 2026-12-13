"""W2-P2-T2: rate limiting and account lockout (isolated temp databases, synthetic data)."""
from contextlib import closing
import os
import sqlite3
import tempfile
import threading
import unittest
from unittest import mock

from flask import Flask

import ratelimit
from db import close_db, get_db, init_db

T0 = "2026-01-01 00:00:00"


class LockoutBase(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.path = os.path.join(self.tmp.name, "t.db")
        self.app = Flask(__name__)
        self.app.config["DATABASE_PATH"] = self.path
        self.app.teardown_appcontext(close_db)
        with self.app.app_context():
            init_db()
            db = get_db()
            for name in ("alice", "bob"):
                db.execute(
                    "INSERT INTO users (username, password_hash, created_at) VALUES (?, 'x', ?)",
                    (name, T0),
                )
            db.commit()
        self.alice, self.bob = 1, 2

    def clock(self, text):
        patcher = mock.patch.object(ratelimit, "utcnow_str", return_value=text)
        patcher.start()
        self.addCleanup(patcher.stop)
        return patcher

    def row(self, user_id, path=None):
        con = sqlite3.connect(path or self.path)
        con.row_factory = sqlite3.Row
        try:
            return con.execute("SELECT * FROM users WHERE id = ?", (user_id,)).fetchone()
        finally:
            con.close()

    def record_failures(self, user_id, times):
        with self.app.app_context():
            for _ in range(times):
                ratelimit.register_failure(get_db(), user_id)


class LockoutTests(LockoutBase):
    def test_four_failures_do_not_lock(self):
        self.record_failures(self.alice, 4)
        row = self.row(self.alice)
        self.assertEqual(row["failed_attempts"], 4)
        self.assertIsNone(row["locked_until"])
        self.assertFalse(ratelimit.is_locked(row))

    def test_fifth_failure_locks_for_exactly_fifteen_minutes(self):
        self.clock(T0)
        self.record_failures(self.alice, 5)
        row = self.row(self.alice)
        self.assertEqual(row["failed_attempts"], 5)
        self.assertEqual(row["locked_until"], "2026-01-01 00:15:00")
        self.assertTrue(ratelimit.is_locked(row))

    def test_attempts_during_a_lock_do_not_extend_it(self):
        self.clock(T0)
        self.record_failures(self.alice, 5)
        before = dict(self.row(self.alice))
        self.clock("2026-01-01 00:10:00")
        self.record_failures(self.alice, 3)
        self.assertEqual(dict(self.row(self.alice)), before)

    def test_lock_expires_and_a_new_cycle_starts_at_one(self):
        self.clock(T0)
        self.record_failures(self.alice, 5)
        self.clock("2026-01-01 00:15:01")
        self.assertFalse(ratelimit.is_locked(self.row(self.alice)))
        self.record_failures(self.alice, 1)
        row = self.row(self.alice)
        self.assertEqual(row["failed_attempts"], 1)
        self.assertIsNone(row["locked_until"])

    def test_second_cycle_locks_again_after_four_more_failures(self):
        self.clock(T0)
        self.record_failures(self.alice, 5)
        self.clock("2026-01-01 01:00:00")
        self.record_failures(self.alice, 4)
        self.assertFalse(ratelimit.is_locked(self.row(self.alice)))
        self.record_failures(self.alice, 1)
        row = self.row(self.alice)
        self.assertTrue(ratelimit.is_locked(row))
        self.assertEqual(row["locked_until"], "2026-01-01 01:15:00")

    def test_still_locked_at_the_last_second_and_free_at_expiry(self):
        self.clock(T0)
        self.record_failures(self.alice, 5)
        self.clock("2026-01-01 00:14:59")
        self.assertTrue(ratelimit.is_locked(self.row(self.alice)))
        self.clock("2026-01-01 00:15:00")
        self.assertFalse(ratelimit.is_locked(self.row(self.alice)))

    def reset(self, user_id):
        with self.app.app_context():
            ratelimit.reset_failures(get_db(), user_id)

    def test_reset_does_not_clear_an_active_lock(self):
        self.clock(T0)
        self.record_failures(self.alice, 5)
        before = dict(self.row(self.alice))
        self.clock("2026-01-01 00:10:00")
        self.reset(self.alice)
        self.assertEqual(dict(self.row(self.alice)), before)
        self.assertTrue(ratelimit.is_locked(self.row(self.alice)))

    def test_reset_clears_count_and_an_expired_lock(self):
        self.clock(T0)
        self.record_failures(self.alice, 5)
        self.clock("2026-01-01 00:15:00")
        self.reset(self.alice)
        row = self.row(self.alice)
        self.assertEqual((row["failed_attempts"], row["locked_until"]), (0, None))
        self.assertFalse(ratelimit.is_locked(row))

    def test_reset_unknown_user_changes_nothing(self):
        self.record_failures(self.alice, 2)
        self.reset(99)
        self.assertEqual(self.row(self.alice)["failed_attempts"], 2)

    def test_reset_after_partial_failures_starts_from_zero(self):
        self.record_failures(self.alice, 3)
        with self.app.app_context():
            ratelimit.reset_failures(get_db(), self.alice)
        self.record_failures(self.alice, 4)
        self.assertFalse(ratelimit.is_locked(self.row(self.alice)))

    def test_accounts_are_independent(self):
        self.record_failures(self.alice, 5)
        self.assertTrue(ratelimit.is_locked(self.row(self.alice)))
        other = self.row(self.bob)
        self.assertEqual((other["failed_attempts"], other["locked_until"]), (0, None))
        self.assertFalse(ratelimit.is_locked(other))
        with self.app.app_context():
            ratelimit.reset_failures(get_db(), self.bob)
        self.assertTrue(ratelimit.is_locked(self.row(self.alice)))

    def test_changes_are_committed_before_returning(self):
        self.record_failures(self.alice, 2)
        self.assertEqual(self.row(self.alice)["failed_attempts"], 2)  # read on a second connection
        with self.app.app_context():
            ratelimit.reset_failures(get_db(), self.alice)
        self.assertEqual(self.row(self.alice)["failed_attempts"], 0)

    def test_failure_is_one_atomic_statement(self):
        """One UPDATE and no SELECT: a read-then-write would lose increments under concurrency."""
        statements = []
        with self.app.app_context():
            db = get_db()
            db.set_trace_callback(statements.append)
            ratelimit.register_failure(db, self.alice)
            db.set_trace_callback(None)
        verbs = [s.strip().split()[0].upper() for s in statements if s.strip()]
        self.assertEqual([v for v in verbs if v in ("SELECT", "UPDATE", "INSERT")], ["UPDATE"])

    def test_concurrent_failures_are_all_counted(self):
        """12 threads, each with its own connection, hit one account. Exactly five count, then it locks."""
        errors = []

        def worker():
            try:
                with closing(sqlite3.connect(self.path, timeout=30)) as con:
                    ratelimit.register_failure(con, self.alice)
            except Exception as exc:
                errors.append(exc)

        threads = [threading.Thread(target=worker) for _ in range(12)]
        for t in threads:
            t.start()
        for t in threads:
            t.join()
        self.assertEqual(errors, [])
        row = self.row(self.alice)
        self.assertEqual(row["failed_attempts"], 5)
        self.assertTrue(ratelimit.is_locked(row))

    def test_concurrent_failures_below_threshold_do_not_lose_updates(self):
        errors = []

        def worker():
            try:
                with closing(sqlite3.connect(self.path, timeout=30)) as con:
                    ratelimit.register_failure(con, self.alice)
            except Exception as exc:
                errors.append(exc)

        threads = [threading.Thread(target=worker) for _ in range(4)]
        for t in threads:
            t.start()
        for t in threads:
            t.join()
        self.assertEqual(errors, [])
        self.assertEqual(self.row(self.alice)["failed_attempts"], 4)

    def test_unknown_user_changes_nothing(self):
        self.record_failures(99, 6)
        self.assertEqual(self.row(self.alice)["failed_attempts"], 0)
        self.assertEqual(self.row(self.bob)["failed_attempts"], 0)

    def test_user_id_must_be_a_real_integer(self):
        with self.app.app_context():
            db = get_db()
            for bad in ("1", "1; DROP TABLE users", None, 1.0, True, b"1"):
                for func in (ratelimit.register_failure, ratelimit.reset_failures):
                    with self.subTest(func=func.__name__, user_id=bad):
                        with self.assertRaises(TypeError):
                            func(db, bad)
        self.assertEqual(self.row(self.alice)["failed_attempts"], 0)

    def test_constants_match_the_contract(self):
        self.assertEqual(ratelimit.MAX_FAILURES, 5)
        self.assertEqual(ratelimit.LOCKOUT_SECONDS, 900)


class IsLockedTests(unittest.TestCase):
    def test_null_is_not_locked(self):
        self.assertFalse(ratelimit.is_locked({"locked_until": None}))

    def test_future_and_past(self):
        with mock.patch.object(ratelimit, "utcnow_str", return_value=T0):
            self.assertTrue(ratelimit.is_locked({"locked_until": "2026-01-01 00:00:01"}))
            self.assertFalse(ratelimit.is_locked({"locked_until": T0}))
            self.assertFalse(ratelimit.is_locked({"locked_until": "2025-12-31 23:59:59"}))

    def test_damaged_value_fails_closed(self):
        for bad in ("garbage", "", "2026-01-01", "2026-01-01T00:00:00", "2026-13-45 99:99:99", 12345):
            with self.subTest(value=bad):
                self.assertTrue(ratelimit.is_locked({"locked_until": bad}))

    def test_accepts_a_sqlite_row(self):
        with closing(sqlite3.connect(":memory:")) as con:
            con.row_factory = sqlite3.Row
            row = con.execute(
                "SELECT '2999-01-01 00:00:00' AS locked_until"
            ).fetchone()
            self.assertTrue(ratelimit.is_locked(row))

class LimiterTests(unittest.TestCase):
    def setUp(self):
        self.app = Flask(__name__)
        self.app.config["TESTING"] = True

        @self.app.route("/probe")
        @ratelimit.limiter.limit("3 per minute")
        def probe():
            return "ok"

        ratelimit.init_limiter(self.app)
        ratelimit.limiter.reset()
        self.addCleanup(ratelimit.limiter.reset)
        self.client = self.app.test_client()

    def hit(self, addr="10.0.0.1", **headers):
        return self.client.get("/probe", environ_overrides={"REMOTE_ADDR": addr}, headers=headers)

    def test_fourth_request_in_a_minute_gets_429(self):
        self.assertEqual([self.hit().status_code for _ in range(3)], [200, 200, 200])
        self.assertEqual(self.hit().status_code, 429)

    def test_forged_forwarded_for_header_does_not_evade_the_limit(self):
        for i in range(3):
            self.hit(**{"X-Forwarded-For": f"203.0.113.{i}"})
        self.assertEqual(self.hit(**{"X-Forwarded-For": "198.51.100.77"}).status_code, 429)

    def test_each_client_address_has_its_own_budget(self):
        for _ in range(3):
            self.hit("10.0.0.1")
        self.assertEqual(self.hit("10.0.0.1").status_code, 429)
        self.assertEqual(self.hit("10.0.0.2").status_code, 200)

    def test_limiter_object_and_init_signature(self):
        self.assertIs(type(ratelimit.limiter).__name__, "Limiter")
        self.assertEqual(ratelimit.limiter._key_func, ratelimit.get_remote_address)


if __name__ == "__main__":
    unittest.main()