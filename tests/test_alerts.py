"""W3-P2-T2: failed-attempt alerting and the owner alert query (synthetic data only).

Every test controls the clock through audit.utcnow_str, so window and cooldown edges are
exact and nothing sleeps.
"""

import inspect
import os
import sqlite3
import tempfile
import threading
import time
import unittest
from datetime import datetime, timedelta
from unittest import mock

from flask import Flask

import audit
from db import close_db, get_db, init_db

FMT = "%Y-%m-%d %H:%M:%S"
START = "2026-12-12 10:00:00"
IP = "10.0.0.5"
OTHER_IP = "10.0.0.6"
KEYS = {"id", "link_id", "action", "ip", "time", "detail"}


def meta(document_id, owner_id, reason=None):
    text = f"document_id={document_id}; owner_id={owner_id}"
    return text if reason is None else f"{text}; reason={reason}"


def owner_alert_detail(document_id, owner_id):
    return f"document_id={document_id}; owner_id={owner_id}; reason=repeated failed attempts from one IP"


class Clock:
    def __init__(self, start=START):
        self.moment = datetime.strptime(start, FMT)

    def now(self):
        return self.moment.strftime(FMT)

    def advance(self, seconds):
        self.moment += timedelta(seconds=seconds)

    def ago(self, seconds):
        return (self.moment - timedelta(seconds=seconds)).strftime(FMT)


class AlertBase(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.path = os.path.join(self.tmp.name, "t.db")
        self.app = Flask(__name__)
        self.app.config["DATABASE_PATH"] = self.path
        self.app.teardown_appcontext(close_db)
        with self.app.app_context():
            init_db()
        self.clock = Clock()
        patcher = mock.patch.object(audit, "utcnow_str", self.clock.now)
        patcher.start()
        self.addCleanup(patcher.stop)

    # -- actions through the public interface
    def log(self, action, ip=IP, detail=None, link_id=None, times=1):
        with self.app.app_context():
            for _ in range(times):
                audit.log_event(link_id, action, ip, detail)

    def failed(self, ip=IP, detail=None, times=1):
        self.log("FAILED", ip, detail, times=times)

    def check(self, ip=IP):
        with self.app.app_context():
            return audit.check_alert(ip)

    def owner_alerts(self, owner_id):
        with self.app.app_context():
            return audit.get_owner_alerts(owner_id)

    def owner_logs(self, owner_id):
        with self.app.app_context():
            return audit.get_owner_audit_logs(owner_id)

    # -- raw access, independent of audit.py
    def raw_insert(self, action, ip=IP, seconds_ago=0, detail=None, times=1):
        con = sqlite3.connect(self.path)
        try:
            for _ in range(times):
                con.execute("INSERT INTO audit_log (link_id, action, ip, time, detail) VALUES (NULL, ?, ?, ?, ?)",
                            (action, ip, self.clock.ago(seconds_ago), detail))
            con.commit()
        finally:
            con.close()

    def rows(self, action=None):
        con = sqlite3.connect(self.path)
        con.row_factory = sqlite3.Row
        try:
            sql = "SELECT * FROM audit_log" + (" WHERE action = ?" if action else "") + " ORDER BY id"
            return con.execute(sql, (action,) if action else ()).fetchall()
        finally:
            con.close()

    def alerts(self):
        return self.rows("ALERT")

    def global_alerts(self):
        return [r for r in self.alerts() if r["detail"].startswith("scope=global; ")]


class InterfaceTests(unittest.TestCase):
    def test_signatures_match_the_contract(self):
        self.assertEqual(list(inspect.signature(audit.check_alert).parameters), ["ip"])
        self.assertEqual(list(inspect.signature(audit.get_owner_alerts).parameters), ["owner_id"])
        self.assertEqual(list(inspect.signature(audit.log_event).parameters), ["link_id", "action", "ip", "detail"])

    def test_helpers_do_not_shadow_unittest_methods(self):
        # A helper named fail() once swallowed every failed list/string comparison.
        clashes = [name for name in vars(AlertBase)
                   if hasattr(unittest.TestCase, name) and name != "setUp" and not name.startswith("__")]
        self.assertEqual(clashes, [])

    def test_policy_constants_match_the_contract(self):
        self.assertEqual((audit.ALERT_THRESHOLD, audit.ALERT_WINDOW_SECONDS, audit.ALERT_COOLDOWN_SECONDS,
                          audit.OWNER_ALERT_LOOKBACK_SECONDS), (5, 600, 600, 86400))


class ThresholdAndWindowTests(AlertBase):
    def test_fourth_failure_is_quiet_and_the_fifth_raises_one_global_alert(self):
        self.failed(times=4)
        self.assertEqual(self.alerts(), [])
        self.failed()
        alert = self.alerts()
        self.assertEqual(len(alert), 1)
        row = alert[0]
        self.assertEqual((row["action"], row["ip"], row["link_id"], row["time"]), ("ALERT", IP, None, START))
        self.assertEqual(row["detail"], "scope=global; failed_events=5; window_minutes=10")

    def test_failures_from_different_addresses_do_not_add_up(self):
        self.failed(IP, times=3)
        self.failed(OTHER_IP, times=3)
        self.assertEqual(self.alerts(), [])
        self.failed(IP, times=2)                                   # the same address reaches five
        self.assertEqual([r["ip"] for r in self.alerts()], [IP])

    def test_only_failed_events_count(self):
        self.failed(times=4)
        for action in ("VIEW", "LOGIN", "UPLOAD", "LINK_CREATE", "REVOKE", "DELETE"):
            self.log(action, times=3)
        self.assertEqual(self.alerts(), [])
        self.failed()
        self.assertEqual(len(self.alerts()), 1)

    def test_events_exactly_ten_minutes_old_still_count_and_older_ones_do_not(self):
        self.raw_insert("FAILED", seconds_ago=600, times=4)
        self.failed()
        self.assertEqual(len(self.alerts()), 1)                  # 4 at the inclusive edge + 1 now

    def test_events_older_than_ten_minutes_do_not_count(self):
        self.raw_insert("FAILED", seconds_ago=601, times=4)
        self.failed()
        self.assertEqual(self.alerts(), [])
        self.raw_insert("FAILED", seconds_ago=3600, times=50)
        self.failed()
        self.assertEqual(self.alerts(), [])

    def test_the_window_slides(self):
        for _ in range(4):
            self.failed()
            self.clock.advance(100)                              # failures at +0, +100, +200, +300
        self.clock.advance(250)                                  # now +650: the first (age 650) has expired
        self.failed()
        self.assertEqual(self.alerts(), [])                      # only four are inside the window
        self.failed()
        self.assertEqual(len(self.alerts()), 1)


class CooldownTests(AlertBase):
    def test_a_burst_of_failures_raises_exactly_one_alert(self):
        self.failed(times=12)
        self.assertEqual(len(self.alerts()), 1)

    def test_cooldown_edge_is_inclusive(self):
        self.failed(times=5)
        self.assertEqual(len(self.alerts()), 1)
        self.clock.advance(600)                                  # the alert is exactly 600 s old
        self.failed()
        self.assertEqual(len(self.alerts()), 1)

    def test_a_new_alert_follows_once_the_cooldown_has_passed(self):
        self.failed(times=5)
        self.clock.advance(601)                                  # old failures and the old alert both expire
        self.failed(times=4)
        self.assertEqual(len(self.alerts()), 1)
        self.failed()
        alerts = self.alerts()
        self.assertEqual(len(alerts), 2)
        self.assertEqual(alerts[1]["time"], self.clock.now())

    def test_cooldown_is_per_address(self):
        self.failed(IP, times=5)
        self.failed(OTHER_IP, times=5)
        self.assertEqual(sorted(r["ip"] for r in self.alerts()), [IP, OTHER_IP])

    def test_alert_rows_are_not_failures_and_do_not_trigger_the_check(self):
        with mock.patch.object(audit, "check_alert") as hook:
            self.log("ALERT", detail="manual")
        hook.assert_not_called()
        self.raw_insert("ALERT", times=10)
        self.failed(times=4)
        self.assertEqual(len(self.alerts()), 11)                  # 1 manual + 10 raw; no new alert, ALERT rows are not FAILED

    def test_check_alert_never_calls_log_event(self):
        self.raw_insert("FAILED", times=5)
        with mock.patch.object(audit, "log_event", side_effect=AssertionError("recursive log_event")):
            self.check()
        self.assertEqual(len(self.alerts()), 1)


class OwnerAlertTests(AlertBase):
    def test_owner_with_a_related_failure_gets_an_alert_and_others_do_not(self):
        self.failed(detail="unknown token", times=3)
        self.failed(detail=meta(10, 1, "link password"), times=2)
        self.assertEqual(len(self.alerts()), 2)
        self.assertEqual(len(self.global_alerts()), 1)

        mine = self.owner_alerts(1)
        self.assertEqual(len(mine), 1)
        self.assertEqual(set(mine[0]), KEYS)
        self.assertEqual((mine[0]["action"], mine[0]["ip"], mine[0]["link_id"], mine[0]["time"]),
                         ("ALERT", IP, None, START))
        self.assertEqual(mine[0]["detail"], owner_alert_detail(10, 1))
        self.assertEqual(self.owner_alerts(2), [])

    def test_the_newest_related_document_is_named(self):
        self.failed(detail=meta(10, 1, "link password"), times=3)
        self.failed(detail=meta(11, 1, "unavailable link"), times=2)
        self.assertEqual([a["detail"] for a in self.owner_alerts(1)], [owner_alert_detail(11, 1)])

    def test_each_targeted_owner_gets_their_own_alert_and_sees_nothing_of_the_others(self):
        self.failed(detail=meta(10, 1, "link password"), times=2)
        self.failed(OTHER_IP, detail=meta(20, 2, "link password"), times=5)
        self.failed(detail=meta(10, 1, "link password"), times=3)
        one, two = self.owner_alerts(1), self.owner_alerts(2)
        self.assertEqual([(a["ip"], a["detail"]) for a in one], [(IP, owner_alert_detail(10, 1))])
        self.assertEqual([(a["ip"], a["detail"]) for a in two], [(OTHER_IP, owner_alert_detail(20, 2))])

    def test_one_address_hitting_two_owners_alerts_both(self):
        self.failed(detail=meta(10, 1, "x"), times=2)
        self.failed(detail=meta(20, 2, "x"), times=3)
        self.assertEqual([a["detail"] for a in self.owner_alerts(1)], [owner_alert_detail(10, 1)])
        self.assertEqual([a["detail"] for a in self.owner_alerts(2)], [owner_alert_detail(20, 2)])
        self.assertEqual(len(self.global_alerts()), 1)

    def test_owner_alert_is_deduplicated_per_owner_and_address_then_renewed(self):
        self.failed(detail=meta(10, 1, "x"), times=5)
        self.failed(detail=meta(10, 1, "x"), times=7)
        self.assertEqual(len(self.owner_alerts(1)), 1)
        self.clock.advance(601)
        self.failed(detail=meta(10, 1, "x"), times=5)
        self.assertEqual(len(self.owner_alerts(1)), 2)

    def test_an_active_global_cooldown_does_not_hide_a_later_owner_alert(self):
        self.failed(detail="unknown token", times=5)               # global alert only
        self.assertEqual((len(self.global_alerts()), self.owner_alerts(1)), (1, []))
        self.failed(detail=meta(10, 1, "link password"))
        self.assertEqual(len(self.owner_alerts(1)), 1)
        self.assertEqual(len(self.global_alerts()), 1)           # still just one global alert

    def test_owner_one_is_not_confused_with_owner_eleven(self):
        self.failed(detail=meta(40, 11, "x"), times=5)
        self.assertEqual(self.owner_alerts(1), [])
        self.assertEqual(len(self.owner_alerts(11)), 1)
        self.failed(OTHER_IP, detail=meta(41, 1, "x"), times=5)
        self.assertEqual([a["ip"] for a in self.owner_alerts(1)], [OTHER_IP])
        self.assertEqual([a["ip"] for a in self.owner_alerts(11)], [IP])

    def test_ownership_must_be_the_trusted_prefix(self):
        self.failed(detail=meta(10, 1, "x; document_id=5; owner_id=2"), times=2)    # forged inside the reason
        self.failed(detail="login rejected; document_id=5; owner_id=2")             # not at the start
        self.failed(detail="reason=document_id=5; owner_id=2")
        self.failed(detail="owner_id=2")
        self.assertEqual([a["detail"] for a in self.owner_alerts(1)], [owner_alert_detail(10, 1)])
        self.assertEqual(self.owner_alerts(2), [])
        self.assertTrue(all("owner_id=2" not in r["detail"] for r in self.alerts()))

    def test_malformed_ownership_numbers_never_name_an_owner(self):
        for bad in ("document_id=1; owner_id=01", "document_id=01; owner_id=1",
                    "document_id=1; owner_id=\u0661", "document_id=1; owner_id=1x", "document_id=1;owner_id=1"):
            with self.subTest(detail=bad):
                self.failed(IP, detail=bad, times=5)
                self.assertEqual(self.owner_alerts(1), [])
                self.clock.advance(601)

    def test_alert_text_is_fixed_whatever_the_failures_contained(self):
        hostile = meta(10, 1, "<script>alert(1)</script> " + "z" * 400)
        self.failed(detail=hostile, times=5)
        self.assertEqual([a["detail"] for a in self.owner_alerts(1)], [owner_alert_detail(10, 1)])
        self.assertEqual([r["detail"] for r in self.global_alerts()], ["scope=global; failed_events=5; window_minutes=10"])

    def test_global_failures_never_reach_any_owner(self):
        for detail in ("unknown token", "login rejected", "totp", "totp setup", "totp disable", None):
            self.failed(detail=detail)
        self.assertEqual(len(self.global_alerts()), 1)
        for owner in (1, 2, 3):
            self.assertEqual(self.owner_alerts(owner), [])
            self.assertEqual(self.owner_logs(owner), [])

    def test_owner_view_contains_no_global_alert_and_no_foreign_failure_text(self):
        self.failed(detail="unknown token", times=3)
        self.failed(detail=meta(10, 1, "link password"), times=2)
        for entry in self.owner_logs(1):
            self.assertNotIn("scope=global", entry["detail"] or "")
            self.assertNotIn("unknown token", entry["detail"] or "")
        for entry in self.owner_alerts(1):
            self.assertNotIn("failed_events", entry["detail"])

    def test_owner_alert_also_appears_in_the_owner_audit_history(self):
        self.failed(detail=meta(10, 1, "link password"), times=5)
        actions = [e["action"] for e in self.owner_logs(1)]
        self.assertEqual(actions.count("ALERT"), 1)
        self.assertEqual(actions.count("FAILED"), 5)


class GetOwnerAlertsTests(AlertBase):
    def test_only_alert_rows_with_the_exact_owner_are_returned(self):
        self.raw_insert("FAILED", detail=meta(1, 1, "x"))
        self.raw_insert("VIEW", detail=meta(1, 1))
        self.raw_insert("ALERT", detail=owner_alert_detail(1, 1))
        self.raw_insert("ALERT", detail=owner_alert_detail(2, 11))
        self.raw_insert("ALERT", detail="scope=global; reason=document_id=1; owner_id=1")
        self.raw_insert("ALERT", detail=None)
        self.assertEqual([a["detail"] for a in self.owner_alerts(1)], [owner_alert_detail(1, 1)])
        self.assertTrue(all(a["action"] == "ALERT" for a in self.owner_alerts(11)))

    def test_lookback_is_24_hours_inclusive(self):
        day = 24 * 3600
        self.raw_insert("ALERT", seconds_ago=day, detail=owner_alert_detail(1, 1))
        self.raw_insert("ALERT", seconds_ago=day + 1, detail=owner_alert_detail(2, 1))
        self.assertEqual([a["detail"] for a in self.owner_alerts(1)], [owner_alert_detail(1, 1)])

    def test_newest_first(self):
        for document in (1, 2, 3):
            self.raw_insert("ALERT", seconds_ago=10 - document, detail=owner_alert_detail(document, 1))
        self.assertEqual([a["detail"] for a in self.owner_alerts(1)],
                         [owner_alert_detail(d, 1) for d in (3, 2, 1)])

    def test_rows_are_plain_dicts_with_the_audit_shape(self):
        self.raw_insert("ALERT", detail=owner_alert_detail(1, 1))
        row = self.owner_alerts(1)[0]
        self.assertIs(type(row), dict)
        self.assertEqual(set(row), KEYS)

    def test_owner_id_must_be_an_integer(self):
        for bad in (None, True, "1", 1.0, b"1", [1]):
            with self.subTest(owner=bad):
                with self.assertRaises(TypeError):
                    self.owner_alerts(bad)

    def test_unknown_owner_gets_an_empty_list(self):
        self.assertEqual(self.owner_alerts(999), [])


class AtomicityAndConcurrencyTests(AlertBase):
    def test_a_failure_part_way_leaves_no_alert_at_all(self):
        self.raw_insert("FAILED", detail="unknown token", times=4)
        self.raw_insert("FAILED", detail=meta(7, 3, "x"))
        real = audit._insert_alert
        calls = []

        def flaky(*args, **kwargs):
            if calls:
                raise RuntimeError("disk full")
            calls.append(1)
            return real(*args, **kwargs)

        with mock.patch.object(audit, "_insert_alert", flaky):
            with self.app.app_context():
                with self.assertRaises(RuntimeError):
                    audit.check_alert(IP)
                self.assertFalse(get_db().in_transaction)
        self.assertEqual(calls, [1])                              # the first insert really ran
        self.assertEqual(self.alerts(), [])                       # ... and was rolled back
        self.check()                                              # the next call works normally
        self.assertEqual(len(self.alerts()), 2)

    def test_check_alert_commits_and_leaves_no_open_transaction(self):
        self.raw_insert("FAILED", times=5)
        with self.app.app_context():
            audit.check_alert(IP)
            self.assertFalse(get_db().in_transaction)
        self.assertEqual(len(self.alerts()), 1)                   # visible from a second connection

    def test_a_pending_transaction_on_the_shared_connection_is_committed_not_an_error(self):
        self.raw_insert("FAILED", times=4)
        with self.app.app_context():
            db = get_db()
            db.execute("INSERT INTO audit_log (link_id, action, ip, time, detail) VALUES (NULL, 'FAILED', ?, ?, NULL)",
                       (IP, self.clock.now()))
            self.assertTrue(db.in_transaction)
            audit.check_alert(IP)
            self.assertFalse(db.in_transaction)
        self.assertEqual(len(self.rows("FAILED")), 5)
        self.assertEqual(len(self.alerts()), 1)

    def run_threads(self, target, count=8):
        barrier = threading.Barrier(count)
        errors = []

        def worker():
            try:
                barrier.wait(timeout=10)
                with self.app.app_context():
                    target()
            except BaseException as exc:  # noqa: BLE001 - reported below
                errors.append(repr(exc))

        threads = [threading.Thread(target=worker) for _ in range(count)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join(timeout=30)
        self.assertEqual(errors, [])

    def test_a_second_check_waits_for_the_first_one_to_finish(self):
        """Deterministic interleaving: the first call is paused INSIDE its transaction."""
        self.raw_insert("FAILED", times=5)
        entered, release, errors = threading.Event(), threading.Event(), []
        real = audit._insert_alert

        def pausing(*args, **kwargs):
            if not entered.is_set():
                entered.set()
                release.wait(10)                                  # hold the transaction open
            return real(*args, **kwargs)

        def call():
            try:
                with self.app.app_context():
                    audit.check_alert(IP)
            except BaseException as exc:  # noqa: BLE001 - reported below
                errors.append(repr(exc))

        with mock.patch.object(audit, "_insert_alert", pausing):
            first = threading.Thread(target=call)
            first.start()
            self.assertTrue(entered.wait(10))
            second = threading.Thread(target=call)
            second.start()
            time.sleep(0.5)                                       # give the second call time to try
            release.set()
            first.join(30)
            second.join(30)
        self.assertEqual(errors, [])
        self.assertEqual(len(self.global_alerts()), 1)

    def test_concurrent_checks_raise_exactly_one_alert_per_target(self):
        for round_number in range(6):
            ip = f"10.1.0.{round_number}"
            self.raw_insert("FAILED", ip=ip, detail="unknown token", times=4)
            self.raw_insert("FAILED", ip=ip, detail=meta(9, 4, "x"))
            self.run_threads(lambda ip=ip: audit.check_alert(ip))
            rows = [r for r in self.alerts() if r["ip"] == ip]
            self.assertEqual(len([r for r in rows if r["detail"].startswith("scope=global")]), 1, ip)
            self.assertEqual(len([r for r in rows if r["detail"].startswith("document_id=9; owner_id=4")]), 1, ip)

    def test_concurrent_failed_events_still_give_one_alert(self):
        self.raw_insert("FAILED", times=2)
        self.run_threads(lambda: audit.log_event(None, "FAILED", IP, "unknown token"))
        self.assertEqual(len(self.rows("FAILED")), 10)
        self.assertEqual(len(self.global_alerts()), 1)


class LogEventIntegrationTests(AlertBase):
    def test_the_fifth_failed_log_event_raises_the_alert_in_the_same_call(self):
        self.failed(times=4)
        with self.app.app_context():
            self.assertIsNone(audit.log_event(None, "FAILED", IP, "unknown token"))
            self.assertEqual(len(get_db().execute("SELECT 1 FROM audit_log WHERE action = 'ALERT'").fetchall()), 1)

    def test_other_actions_never_raise_alerts(self):
        for action in ("VIEW", "LOGIN", "UPLOAD", "LINK_CREATE", "REVOKE", "DELETE"):
            self.log(action, times=10)
        self.assertEqual(self.alerts(), [])

    def test_an_alert_check_failure_never_breaks_the_failed_request(self):
        secret_ip = "10.9.9.9"
        with mock.patch.object(audit, "check_alert", side_effect=RuntimeError("secret " + secret_ip)):
            with self.assertLogs(self.app.logger, level="ERROR") as captured:
                self.assertIsNone(self.log("FAILED", secret_ip, "unknown token"))
        self.assertEqual(len(self.rows("FAILED")), 1)             # the FAILED row itself was kept
        message = "\n".join(captured.output)
        self.assertIn("RuntimeError", message)
        self.assertNotIn(secret_ip, message)
        self.assertNotIn("secret", message)

    def test_the_connection_is_usable_after_an_alert_check_failure(self):
        with mock.patch.object(audit, "check_alert", side_effect=sqlite3.OperationalError("locked")):
            with self.assertLogs(self.app.logger, level="ERROR"):
                self.failed()
        self.failed(times=4)
        self.assertEqual(len(self.alerts()), 1)


class InputSafetyTests(AlertBase):
    def test_bad_addresses_are_rejected_and_nothing_is_written(self):
        for bad in (None, "", "   ", 5, b"10.0.0.5", ["10.0.0.5"]):
            with self.subTest(ip=bad):
                with self.assertRaises(ValueError):
                    self.check(bad)
        self.assertEqual(self.rows(), [])

    def test_sql_metacharacters_in_the_address_are_plain_text(self):
        hostile = "1.1.1.1' OR '1'='1"
        self.failed(hostile, times=5)
        self.failed(OTHER_IP, times=2)
        self.assertEqual([r["ip"] for r in self.alerts()], [hostile])
        self.assertEqual(len(self.rows("FAILED")), 7)             # table intact, bystander untouched

    def test_control_characters_are_cleaned_the_same_way_as_in_log_event(self):
        self.failed("1.1.1.1\nforged", times=5)
        self.assertEqual(len(self.alerts()), 1)
        self.assertNotRegex(self.alerts()[0]["ip"], r"[\x00-\x1f]")
        self.check("1.1.1.1\nforged")                              # a direct call finds the same cooldown
        self.assertEqual(len(self.alerts()), 1)

    def test_alert_rows_carry_no_secret_like_text(self):
        token = "A" * 43
        self.failed(detail=meta(10, 1, "bad " + token), times=5)
        for row in self.rows():
            self.assertNotIn(token, row["detail"] or "")


if __name__ == "__main__":
    unittest.main()
