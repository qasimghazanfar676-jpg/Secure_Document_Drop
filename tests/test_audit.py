"""W2-P2-T3: audit logging, owner-filtered history and the audit template (synthetic data)."""

import os
import sqlite3
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from flask import Flask, render_template

import audit
from db import close_db, get_db, init_db

ROOT = Path(__file__).resolve().parents[1]
ALL_ACTIONS = ("UPLOAD", "LINK_CREATE", "VIEW", "FAILED", "REVOKE", "DELETE", "LOGIN", "ALERT")
KEYS = {"id", "link_id", "action", "ip", "time", "detail"}


def meta(document_id, owner_id, reason=None):
    text = f"document_id={document_id}; owner_id={owner_id}"
    return text if reason is None else f"{text}; reason={reason}"


class AuditBase(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.path = os.path.join(self.tmp.name, "t.db")
        self.app = Flask(__name__)
        self.app.config["DATABASE_PATH"] = self.path
        self.app.teardown_appcontext(close_db)
        with self.app.app_context():
            init_db()

    def log(self, *args, **kwargs):
        with self.app.app_context():
            return audit.log_event(*args, **kwargs)

    def owner_logs(self, owner_id):
        with self.app.app_context():
            return audit.get_owner_audit_logs(owner_id)

    def rows(self):
        con = sqlite3.connect(self.path)
        con.row_factory = sqlite3.Row
        try:
            return con.execute("SELECT * FROM audit_log ORDER BY id").fetchall()
        finally:
            con.close()


class LogEventTests(AuditBase):
    def test_every_contract_action_is_accepted_and_stored(self):
        for action in ALL_ACTIONS:
            self.assertIsNone(self.log(None, action, "127.0.0.1"))
        self.assertEqual([r["action"] for r in self.rows()], list(ALL_ACTIONS))

    def test_unknown_or_lowercase_action_is_rejected_and_nothing_is_written(self):
        for bad in ("HACKED", "view", "", None, "VIEW; DROP TABLE audit_log"):
            with self.subTest(action=bad):
                with self.assertRaises(ValueError):
                    self.log(None, bad, "127.0.0.1")
        self.assertEqual(self.rows(), [])

    def test_row_has_utc_timestamp_and_all_fields(self):
        self.log(7, "VIEW", "10.1.2.3", meta(4, 2))
        row = self.rows()[0]
        self.assertEqual((row["link_id"], row["action"], row["ip"], row["detail"]),
                         (7, "VIEW", "10.1.2.3", "document_id=4; owner_id=2"))
        self.assertRegex(row["time"], r"^\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}$")

    def test_row_is_committed_before_returning(self):
        self.log(None, "LOGIN", "127.0.0.1")
        self.assertEqual(len(self.rows()), 1)  # read through a second connection

    def test_failed_event_runs_the_alert_check_and_others_do_not(self):
        with mock.patch.object(audit, "check_alert") as hook:
            self.log(None, "FAILED", "10.0.0.5")
            self.log(None, "LOGIN", "10.0.0.5")
            self.log(None, "VIEW", "10.0.0.5")
        hook.assert_called_once_with("10.0.0.5")

    def test_check_alert_below_the_threshold_does_nothing(self):
        # Week 3 replaced the stub; the full alert behaviour is tested in tests/test_alerts.py.
        with self.app.app_context():
            self.assertIsNone(audit.check_alert("10.0.0.5"))
        self.log(None, "FAILED", "10.0.0.5")
        self.assertEqual([r["action"] for r in self.rows()], ["FAILED"])  # one failure: no ALERT row

    def test_malformed_arguments_are_rejected(self):
        cases = [
            ("1", "VIEW", "127.0.0.1", None),
            (True, "VIEW", "127.0.0.1", None),
            (1.5, "VIEW", "127.0.0.1", None),
            (None, "VIEW", "", None),
            (None, "VIEW", "   ", None),
            (None, "VIEW", None, None),
            (None, "VIEW", b"127.0.0.1", None),
            (None, "VIEW", "127.0.0.1", 123),
            (None, "VIEW", "127.0.0.1", b"x"),
        ]
        for case in cases:
            with self.subTest(case=case):
                with self.assertRaises(ValueError):
                    self.log(*case)
        self.assertEqual(self.rows(), [])

    def test_sql_metacharacters_are_stored_as_plain_text(self):
        payload = "'); DROP TABLE audit_log;--"
        self.log(None, "FAILED", "127.0.0.1", payload)
        self.assertEqual(self.rows()[0]["detail"], payload)

    def test_tokens_hashes_and_keys_are_redacted(self):
        token = "A" * 43                      # shape of secrets.token_urlsafe(32)
        digest = "ab12" * 16                  # shape of a SHA-256 hex digest
        bcrypt_hash = "$2b$12$" + "x" * 53
        for secret in (token, digest, bcrypt_hash):
            with self.subTest(secret=secret[:6]):
                self.log(None, "FAILED", "127.0.0.1", f"{meta(1, 1)}; reason=bad {secret} end")
        for row in self.rows():
            self.assertIn("[redacted]", row["detail"])
            for secret in (token, digest, "x" * 20):
                self.assertNotIn(secret, row["detail"])
            self.assertTrue(row["detail"].startswith("document_id=1; owner_id=1; reason=bad "))

    def test_ordinary_text_is_not_mangled(self):
        text = meta(12, 3, "wrong link password")
        self.log(None, "FAILED", "127.0.0.1", text)
        self.assertEqual(self.rows()[0]["detail"], text)

    def test_control_characters_are_removed_and_length_is_capped(self):
        self.log(None, "FAILED", "127.0.0.1", "line1\r\nFORGED\tentry\x00" + "z " * 1000)
        detail = self.rows()[0]["detail"]
        self.assertNotRegex(detail, r"[\x00-\x1f\x7f]")
        self.assertEqual(len(detail), audit.MAX_DETAIL_LENGTH)
        self.log(None, "FAILED", "1.2.3.4\nforged", None)
        self.assertNotIn("\n", self.rows()[1]["ip"])

    def test_ip_length_is_capped(self):
        self.log(None, "FAILED", "9." * 300)
        self.assertEqual(len(self.rows()[0]["ip"]), audit.MAX_IP_LENGTH)


class OwnerQueryTests(AuditBase):
    def test_returns_dicts_with_exactly_the_contract_keys_newest_first(self):
        self.log(None, "UPLOAD", "10.0.0.1", meta(1, 5))
        self.log(3, "LINK_CREATE", "10.0.0.1", meta(1, 5))
        logs = self.owner_logs(5)
        self.assertIsInstance(logs, list)
        self.assertTrue(all(type(item) is dict and set(item) == KEYS for item in logs))
        self.assertEqual([item["action"] for item in logs], ["LINK_CREATE", "UPLOAD"])
        self.assertEqual(logs[0]["link_id"], 3)

    def test_owner_ids_one_and_eleven_do_not_leak_into_each_other(self):
        self.log(None, "UPLOAD", "10.0.0.1", meta(1, 1))
        self.log(None, "UPLOAD", "10.0.0.2", meta(2, 11))
        self.log(None, "UPLOAD", "10.0.0.3", meta(3, 111))
        self.log(None, "UPLOAD", "10.0.0.4", meta(4, 21))
        self.assertEqual([x["ip"] for x in self.owner_logs(1)], ["10.0.0.1"])
        self.assertEqual([x["ip"] for x in self.owner_logs(11)], ["10.0.0.2"])
        self.assertEqual([x["ip"] for x in self.owner_logs(111)], ["10.0.0.3"])
        self.assertEqual(self.owner_logs(2), [])

    def test_forged_or_malformed_ownership_text_is_ignored(self):
        forged = [
            meta(5, 2, "owner_id=1"),                       # owner 2's own row, with a forged reason
            "reason=x; document_id=5; owner_id=1",          # metadata not at the start
            "note document_id=5; owner_id=1",               # prefix text
            "document_id=5; owner_id=01",                   # leading zero
            "document_id=5; owner_id=1x",                   # trailing junk
            "document_id=5; owner_id=1.0",
            "document_id=5; owner_id= 1",
            "document_id=5;owner_id=1",                     # wrong separator
            "document_id=5; owner_id=\uff11",               # full-width digit one
            "document_id=5; owner_id=-1",
            "owner_id=1; document_id=5",                    # wrong order
            "owner_id=1",
        ]
        for text in forged:
            self.log(None, "VIEW", "10.9.9.9", text)
        self.assertEqual(self.owner_logs(1), [])
        self.assertEqual(len(self.owner_logs(2)), 1)

    def test_free_text_after_the_metadata_is_allowed(self):
        self.log(None, "FAILED", "10.0.0.1", meta(5, 1, "wrong link password"))
        self.assertEqual(len(self.owner_logs(1)), 1)

    def test_unattributed_global_events_are_excluded(self):
        self.log(None, "FAILED", "10.0.0.1", "invalid login")
        self.log(None, "FAILED", "10.0.0.1")                      # unknown token
        self.log(None, "LOGIN", "10.0.0.1", "user_id=1")
        self.log(None, "LOGIN", "10.0.0.1")
        self.log(None, "ALERT", "10.0.0.1")
        self.assertEqual(self.owner_logs(1), [])

    def test_history_survives_deleting_the_document_and_link(self):
        with self.app.app_context():
            db = get_db()
            db.execute("INSERT INTO users (username, password_hash, created_at) VALUES ('o', 'x', 't')")
            db.execute("INSERT INTO documents (owner_id, original_name, stored_name, mime, size_bytes, created_at) "
                       "VALUES (1, 'a.png', 's1', 'image/png', 1, 't')")
            db.execute("INSERT INTO links (public_id, document_id, token_hash, recipient, purpose, expires_at, "
                       "max_views, created_at) VALUES ('AAAAAA', 1, 'h', 'r', 'Other', 't', 1, 't')")
            db.commit()
            audit.log_event(1, "LINK_CREATE", "10.0.0.1", meta(1, 1))
            audit.log_event(1, "VIEW", "10.0.0.9", meta(1, 1))
            db.execute("DELETE FROM links")
            db.execute("DELETE FROM documents")
            db.commit()
            audit.log_event(None, "DELETE", "10.0.0.1", meta(1, 1))
            logs = audit.get_owner_audit_logs(1)
        self.assertEqual([x["action"] for x in logs], ["DELETE", "VIEW", "LINK_CREATE"])
        self.assertEqual(logs[2]["link_id"], 1)  # dangling link_id is kept as history

    def test_reused_link_ids_never_mix_owners(self):
        """SQLite re-issues the highest rowid after a delete, so link_id 1 can belong to two owners over time."""
        with self.app.app_context():
            db = get_db()
            for name in ("a", "b"):
                db.execute("INSERT INTO users (username, password_hash, created_at) VALUES (?, 'x', 't')", (name,))
            for owner in (1, 2):
                db.execute("INSERT INTO documents (owner_id, original_name, stored_name, mime, size_bytes, created_at) "
                           "VALUES (?, 'f', ?, 'image/png', 1, 't')", (owner, f"s{owner}"))

            def new_link(document_id, public_id):
                return db.execute(
                    "INSERT INTO links (public_id, document_id, token_hash, recipient, purpose, expires_at, "
                    "max_views, created_at) VALUES (?, ?, ?, 'r', 'Other', 't', 1, 't')",
                    (public_id, document_id, public_id)).lastrowid

            first = new_link(1, "AAAAAA")
            audit.log_event(first, "VIEW", "10.0.0.1", meta(1, 1))
            db.execute("DELETE FROM links WHERE id = ?", (first,))
            db.commit()
            second = new_link(2, "BBBBBB")
            db.commit()
            self.assertEqual(first, second)  # the id really was reused
            audit.log_event(second, "VIEW", "10.0.0.2", meta(2, 2))
            owner_one = audit.get_owner_audit_logs(1)
            owner_two = audit.get_owner_audit_logs(2)
        self.assertEqual([x["ip"] for x in owner_one], ["10.0.0.1"])
        self.assertEqual([x["ip"] for x in owner_two], ["10.0.0.2"])

    def test_owner_with_no_events_gets_an_empty_list(self):
        self.assertEqual(self.owner_logs(42), [])

    def test_owner_id_must_be_a_real_integer(self):
        for bad in ("1", None, True, 1.0, "1' OR '1'='1", b"1"):
            with self.subTest(owner_id=bad):
                with self.assertRaises(TypeError):
                    self.owner_logs(bad)

    def test_query_uses_a_bound_parameter(self):
        """A hostile id string never reaches SQL (type check) and a normal one is bound, not formatted."""
        statements = []
        with self.app.app_context():
            db = get_db()
            db.set_trace_callback(statements.append)
            audit.get_owner_audit_logs(7)
            db.set_trace_callback(None)
        select = [s for s in statements if "audit_log" in s][0]
        self.assertIn("owner_id=7", select)  # sqlite expands the bound value in the trace only
        import inspect
        source = inspect.getsource(audit.get_owner_audit_logs)
        self.assertNotIn('f"SELECT', source)
        self.assertIn("(f\"owner_id={owner_id}\",)", source)


class OwnershipParserTests(unittest.TestCase):
    """The parser itself, without the SQL pre-filter that would hide some mistakes."""

    def test_only_the_exact_leading_metadata_counts(self):
        cases = {
            "document_id=5; owner_id=1": 1,
            "document_id=5; owner_id=1; reason=x": 1,
            "document_id=0; owner_id=0": 0,
            "document_id=12; owner_id=345": 345,
            "document_id=5; owner_id=2; reason=owner_id=1": 2,
            "document_id=5; owner_id=01": None,
            "document_id=05; owner_id=1": None,
            "document_id=5; owner_id=1x": None,
            "document_id=5; owner_id=\uff11": None,
            "x document_id=5; owner_id=1": None,
            "owner_id=1; document_id=5": None,
            "document_id=5;owner_id=1": None,
            "": None,
            None: None,
            12345: None,
        }
        for text, expected in cases.items():
            with self.subTest(detail=text):
                self.assertEqual(audit._owner_of(text), expected)


class AuditTemplateTests(unittest.TestCase):
    """templates/audit.html must extend base.html and escape every value."""

    def setUp(self):
        self.app = Flask("audit_template_test", root_path=str(ROOT))
        self.app.config["SECRET_KEY"] = "test-only"

        @self.app.route("/")
        def home():  # base.html links to it
            return ""

    def render(self, logs):
        with self.app.test_request_context("/"):
            return render_template("audit.html", logs=logs)

    @staticmethod
    def row(**overrides):
        data = {"id": 1, "link_id": 3, "action": "VIEW", "ip": "10.0.0.1",
                "time": "2026-01-01 00:00:00", "detail": "document_id=1; owner_id=1"}
        data.update(overrides)
        return data

    def test_extends_base_and_shows_rows(self):
        html = self.render([self.row()])
        self.assertIn("Secure Document Drop", html)        # from base.html
        self.assertIn("2026-01-01 00:00:00", html)
        self.assertIn("VIEW", html)
        self.assertIn("10.0.0.1", html)
        self.assertIn("document_id=1; owner_id=1", html)

    def test_hostile_values_are_escaped(self):
        payload = "<script>alert(1)</script>"
        html = self.render([self.row(action=payload, ip=payload, detail=payload, time=payload)])
        self.assertNotIn("<script>alert(1)</script>", html)
        self.assertIn("&lt;script&gt;alert(1)&lt;/script&gt;", html)

    def test_attribute_breaking_values_are_escaped(self):
        html = self.render([self.row(detail='"><img src=x onerror=alert(1)>')])
        self.assertNotIn("<img src=x", html)
        self.assertIn("&#34;&gt;&lt;img src=x onerror=alert(1)&gt;", html)

    def test_empty_state_and_missing_values(self):
        self.assertIn("No activity has been recorded", self.render([]))
        html = self.render([self.row(link_id=None, detail=None)])
        self.assertNotIn("None", html)

    def test_template_never_disables_escaping(self):
        source = (ROOT / "templates" / "audit.html").read_text(encoding="utf-8")
        for forbidden in ("|safe", "| safe", "autoescape", "Markup"):
            self.assertNotIn(forbidden, source)


if __name__ == "__main__":
    unittest.main()