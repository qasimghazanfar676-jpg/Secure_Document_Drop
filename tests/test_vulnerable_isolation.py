"""The vulnerable demo copy must always use its OWN configuration.

Each test runs vulnerable_app/run_vulnerable.py --check-config in a subprocess, from a temporary
copy of the folder, with synthetic "inherited" environment variables that imitate the secure
application's settings. Nothing in the real project folder is created or modified.
"""

import ast
import hashlib
import json
import os
import shutil
import subprocess
import sys
import tempfile
import textwrap
import unittest
from pathlib import Path

from dotenv import dotenv_values

PROJECT_ROOT = Path(__file__).resolve().parent.parent
SOURCE = PROJECT_ROOT / "vulnerable_app"

INHERITED_SECRET = "inherited-secure-app-secret-" + "x" * 20
INHERITED_DOC_KEY = "ab" * 32

# Every module of the Week 2 baseline. The runner must load and verify all of them from the demo folder.
WEEK2_MODULES = ("auth", "audit", "links", "ratelimit", "watermark")
ALL_MODULES = ("app", "db", "crypto_store", "validation") + WEEK2_MODULES


def fp(value):
    return hashlib.sha256(value.encode("utf-8")).hexdigest()[:12]


class IsolationBase(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        base = Path(self.tmp.name)
        self.copy = base / "vulnerable_app"
        shutil.copytree(SOURCE, self.copy,
                        ignore=shutil.ignore_patterns("__pycache__", ".env", "instance", "uploads"))
        self.secure_side = base / "secure_side"          # where the "secure app" keeps its data
        self.secure_side.mkdir()
        self.decoy = base / "decoy"                       # a hostile working directory / PYTHONPATH entry
        self.decoy.mkdir()
        for name in ALL_MODULES:
            (self.decoy / f"{name}.py").write_text("raise SystemExit('WRONG MODULE LOADED')\n")

    def run_runner(self, extra_env=None, cwd=None):
        env = dict(os.environ)
        env.update({
            # synthetic inherited configuration, as if the secure app's shell were reused
            "SECRET_KEY": INHERITED_SECRET,
            "DOC_KEY": INHERITED_DOC_KEY,
            "DATABASE_PATH": str(self.secure_side / "secure.db"),
            "UPLOAD_DIR": str(self.secure_side / "uploads"),
            "FLASK_RUN_HOST": "0.0.0.0",
            "FLASK_RUN_PORT": "5000",
            "FLASK_DEBUG": "1",
            "PYTHONPATH": str(self.decoy),
        })
        env.update(extra_env or {})
        return subprocess.run(
            [sys.executable, str(self.copy / "run_vulnerable.py"), "--check-config"],
            cwd=cwd or self.decoy, env=env, capture_output=True, text=True, timeout=120,
        )

    def write_env(self, text):
        (self.copy / ".env").write_text(text, encoding="utf-8")


class InheritedEnvironmentTests(IsolationBase):
    @classmethod
    def setUpClass(cls):
        super().setUpClass()

    def setUp(self):
        super().setUp()
        self.own_secret = "own-vulnerable-secret-" + "y" * 24
        self.own_doc = "cd" * 32
        self.write_env(f"SECRET_KEY={self.own_secret}\nDOC_KEY={self.own_doc}\n")
        result = self.run_runner()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.config = json.loads(result.stdout)

    def test_keys_come_from_own_env_file_not_inherited(self):
        self.assertEqual(self.config["secret_fingerprint"], fp(self.own_secret))
        self.assertEqual(self.config["doc_key_fingerprint"], fp(self.own_doc))
        self.assertNotEqual(self.config["secret_fingerprint"], fp(INHERITED_SECRET))
        self.assertNotEqual(self.config["doc_key_fingerprint"], fp(INHERITED_DOC_KEY))

    def test_database_and_upload_paths_are_its_own(self):
        self.assertEqual(Path(self.config["database_path"]),
                         (self.copy / "instance" / "vulnerable.db").resolve())
        self.assertEqual(Path(self.config["upload_dir"]), (self.copy / "uploads").resolve())

    def test_inherited_secure_paths_are_never_touched(self):
        self.assertEqual(list(self.secure_side.iterdir()), [])

    def test_session_cookie_is_separate(self):
        self.assertEqual(self.config["session_cookie_name"], "vulnerable_session")
        self.assertEqual(self.config["cookie_names_set_by_login"], ["vulnerable_session"])

    def test_host_and_port_are_fixed(self):
        self.assertEqual((self.config["host"], self.config["port"]), ("127.0.0.1", 5001))

    def test_modules_are_loaded_from_the_demo_folder(self):
        # the decoy folder is both the working directory and on PYTHONPATH and would exit if imported
        self.assertEqual(Path(self.config["modules_from"]), self.copy.resolve())


class OwnEnvFileTests(IsolationBase):
    def test_first_run_creates_valid_random_keys(self):
        result = self.run_runner()
        self.assertEqual(result.returncode, 0, result.stderr)
        values = dotenv_values(self.copy / ".env")
        self.assertGreaterEqual(len(values["SECRET_KEY"]), 32)
        self.assertRegex(values["DOC_KEY"], r"^[0-9a-f]{64}$")
        config = json.loads(result.stdout)
        self.assertEqual(config["secret_fingerprint"], fp(values["SECRET_KEY"]))
        self.assertNotEqual(config["secret_fingerprint"], fp(INHERITED_SECRET))

    def test_invalid_doc_key_stops_startup_even_with_valid_inherited_key(self):
        self.write_env("SECRET_KEY=" + "s" * 40 + "\nDOC_KEY=" + "ab" * 31 + "\n")   # 62 chars
        result = self.run_runner()
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("DOC_KEY", result.stderr)
        self.assertEqual(result.stdout.strip(), "")

    def test_non_hex_doc_key_stops_startup(self):
        self.write_env("SECRET_KEY=" + "s" * 40 + "\nDOC_KEY=" + "zz" * 32 + "\n")
        self.assertNotEqual(self.run_runner().returncode, 0)

    def test_missing_secret_key_stops_startup_even_with_valid_inherited_secret(self):
        self.write_env("DOC_KEY=" + "cd" * 32 + "\n")
        result = self.run_runner()
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("SECRET_KEY", result.stderr)

    def test_short_secret_key_stops_startup(self):
        self.write_env("SECRET_KEY=short\nDOC_KEY=" + "cd" * 32 + "\n")
        self.assertNotEqual(self.run_runner().returncode, 0)

    def test_inherited_keys_alone_are_not_enough_when_own_env_is_empty(self):
        self.write_env("# no keys here\n")
        self.assertNotEqual(self.run_runner().returncode, 0)


class RunnerSourceTests(unittest.TestCase):
    def test_runner_does_not_call_setdefault(self):
        # the behavioural tests above are the real proof; this catches the exact mistake early
        tree = ast.parse((SOURCE / "run_vulnerable.py").read_text(encoding="utf-8"))
        calls = [n for n in ast.walk(tree)
                 if isinstance(n, ast.Call) and isinstance(n.func, ast.Attribute) and n.func.attr == "setdefault"]
        self.assertEqual(calls, [])

    def test_dotenv_values_is_called_with_interpolation_disabled(self):
        tree = ast.parse((SOURCE / "run_vulnerable.py").read_text(encoding="utf-8"))
        calls = [n for n in ast.walk(tree)
                 if isinstance(n, ast.Call) and getattr(n.func, "id", None) == "dotenv_values"]
        self.assertEqual(len(calls), 1)
        flags = {k.arg: getattr(k.value, "value", None) for k in calls[0].keywords}
        self.assertIs(flags.get("interpolate"), False)

    def test_secure_and_demo_cookie_names_differ(self):
        runner = (SOURCE / "run_vulnerable.py").read_text(encoding="utf-8")
        self.assertIn('COOKIE_NAME = "vulnerable_session"', runner)


class DotenvInterpolationTests(IsolationBase):
    """A ${NAME} reference in the demo .env must stay literal text (dotenv_values(..., interpolate=False))."""

    def test_secret_key_reference_is_not_expanded_from_inherited_environment(self):
        literal = "demo-${LEAKED_SECURE_SECRET}-" + "z" * 24
        self.write_env(f"SECRET_KEY={literal}\nDOC_KEY={'cd' * 32}\n")
        result = self.run_runner({"LEAKED_SECURE_SECRET": INHERITED_SECRET})
        self.assertEqual(result.returncode, 0, result.stderr)
        config = json.loads(result.stdout)
        expanded = literal.replace("${LEAKED_SECURE_SECRET}", INHERITED_SECRET)
        self.assertEqual(config["secret_fingerprint"], fp(literal))
        self.assertNotEqual(config["secret_fingerprint"], fp(expanded))
        self.assertNotEqual(config["secret_fingerprint"], fp(INHERITED_SECRET))

    def test_doc_key_reference_cannot_pull_in_a_valid_inherited_key(self):
        # With interpolation this reference would expand to a valid 64-hex key and start up silently
        # using the secure application's document key.
        self.write_env("SECRET_KEY=" + "s" * 40 + "\nDOC_KEY=${LEAKED_SECURE_DOC_KEY}\n")
        result = self.run_runner({"LEAKED_SECURE_DOC_KEY": INHERITED_DOC_KEY})
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("DOC_KEY", result.stderr)
        self.assertEqual(result.stdout.strip(), "")

    def test_default_value_syntax_stays_literal(self):
        self.write_env("SECRET_KEY=${MISSING_VAR:-" + "d" * 40 + "}\nDOC_KEY=" + "cd" * 32 + "\n")
        result = self.run_runner()
        self.assertEqual(result.returncode, 0, result.stderr)
        literal = "${MISSING_VAR:-" + "d" * 40 + "}"
        self.assertEqual(json.loads(result.stdout)["secret_fingerprint"], fp(literal))

    def test_doc_key_self_reference_is_rejected_even_with_valid_inherited_key(self):
        # run_runner() sets an inherited DOC_KEY that is a valid 64-hex key. If ${DOC_KEY} were expanded,
        # the demo copy would silently start with the secure application's document key.
        self.write_env("SECRET_KEY=" + "s" * 40 + "\nDOC_KEY=${DOC_KEY}\n")
        result = self.run_runner()
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("DOC_KEY", result.stderr)
        self.assertEqual(result.stdout.strip(), "")

    def test_secret_key_self_reference_does_not_resolve_to_inherited_secret(self):
        # The inherited SECRET_KEY is longer than 32 characters, so expansion would pass validation.
        # The literal text "${SECRET_KEY}" is only 13 characters and must fail startup validation.
        self.write_env("SECRET_KEY=${SECRET_KEY}\nDOC_KEY=" + "cd" * 32 + "\n")
        result = self.run_runner()
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("SECRET_KEY", result.stderr)
        self.assertEqual(result.stdout.strip(), "")


class Week2ModuleOriginTests(IsolationBase):
    """auth, audit, links, ratelimit and watermark must come from the demo folder, like the older modules."""

    def setUp(self):
        super().setUp()
        self.write_env(f"SECRET_KEY={'o' * 40}\nDOC_KEY={'cd' * 32}\n")

    def test_demo_folder_contains_every_week2_module(self):
        for name in ALL_MODULES:
            self.assertTrue((self.copy / f"{name}.py").is_file(), name)

    def test_startup_succeeds_with_decoys_for_every_module_on_pythonpath_and_cwd(self):
        result = self.run_runner()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertNotIn("WRONG MODULE LOADED", result.stdout + result.stderr)
        self.assertEqual(Path(json.loads(result.stdout)["modules_from"]), self.copy.resolve())

    def test_each_week2_module_is_really_imported_from_the_demo_folder(self):
        # Remove one real module at a time: the decoy of the same name must then be what Python finds,
        # which proves that the module is imported, and that only the demo folder's copy satisfies it.
        for name in WEEK2_MODULES:
            with self.subTest(module=name):
                (self.copy / f"{name}.py").rename(self.copy / f"{name}.py.off")
                try:
                    result = self.run_runner()
                finally:
                    (self.copy / f"{name}.py.off").rename(self.copy / f"{name}.py")
                self.assertNotEqual(result.returncode, 0)

    def test_runner_checks_origin_of_all_nine_application_modules(self):
        tree = ast.parse((SOURCE / "run_vulnerable.py").read_text(encoding="utf-8"))
        build_app = next(n for n in ast.walk(tree) if isinstance(n, ast.FunctionDef) and n.name == "build_app")
        # local variable name -> real module name, e.g. vulnerable_module -> app
        local_to_module = {}
        for node in ast.walk(build_app):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    local_to_module[alias.asname or alias.name] = alias.name
        checked = set()
        for node in ast.walk(build_app):
            if isinstance(node, ast.For) and isinstance(node.iter, ast.Tuple):
                checked |= {local_to_module.get(e.id) for e in node.iter.elts if isinstance(e, ast.Name)}
        self.assertEqual(len(ALL_MODULES), 9)
        self.assertEqual(set(ALL_MODULES), {"app", "auth", "audit", "crypto_store", "db", "links",
                                            "ratelimit", "validation", "watermark"})
        self.assertEqual(checked, set(ALL_MODULES))

    def test_runner_verifies_origin_of_every_module(self):
        tree = ast.parse((SOURCE / "run_vulnerable.py").read_text(encoding="utf-8"))
        build_app = next(n for n in ast.walk(tree) if isinstance(n, ast.FunctionDef) and n.name == "build_app")
        imported = {a.name for n in ast.walk(build_app) if isinstance(n, ast.Import) for a in n.names}
        checked = set()
        for node in ast.walk(build_app):
            if isinstance(node, ast.For) and isinstance(node.iter, ast.Tuple):
                checked = {e.id for e in node.iter.elts if isinstance(e, ast.Name)}
        for name in WEEK2_MODULES:
            with self.subTest(module=name):
                self.assertIn(name, imported)
                self.assertIn(name, checked)


class Week2BaselineIntegrationTests(IsolationBase):
    """The demo copy carries the Week 2 baseline, with only the demo-specific differences."""

    def read(self, relative):
        return (SOURCE / relative).read_text(encoding="utf-8")

    def test_app_py_is_utf8_without_bom_and_keeps_port_5001_in_sharing_urls(self):
        raw = (SOURCE / "app.py").read_bytes()
        self.assertFalse(raw.startswith(b"\xef\xbb\xbf"))
        raw.decode("utf-8")
        text = raw.decode("utf-8")
        self.assertIn("http://127.0.0.1:5001/s/", text)
        self.assertNotIn("127.0.0.1:5000", text)

    def test_auth_integrates_rate_limit_lockout_and_audit(self):
        text = self.read("auth.py")
        for needle in ("from audit import log_event",
                       "from ratelimit import limiter, is_locked, register_failure, reset_failures",
                       '@limiter.limit("5 per minute", per_method=False)',
                       '@limiter.limit("10 per minute", per_method=False)',
                       "is_locked(", "register_failure(", "reset_failures(", 'log_event(None, "LOGIN"'):
            self.assertIn(needle, text)

    def test_dashboard_has_week2_actions(self):
        text = self.read("templates/dashboard.html")
        for needle in ("Share", "Delete", "Manage Sharing", "Activity Log", "url_for('share_document'",
                       "url_for('delete_document'", "url_for('activity_log')"):
            self.assertIn(needle, text)

    def test_base_has_activity_log_link_and_keeps_demo_markers(self):
        text = self.read("templates/base.html")
        self.assertIn('<a href="/audit">Activity Log</a>', text)
        self.assertIn("VULNERABLE DEMO COPY - LOCAL TESTING ONLY - SYNTHETIC DATA ONLY", text)
        self.assertIn("{% endblock %} [VULNERABLE DEMO]</title>", text)

    def test_stylesheet_has_week2_rules(self):
        text = self.read("static/style.css")
        for needle in (".share-url", ".link-status", ".status-revoked", ".document-actions"):
            self.assertIn(needle, text)

    def test_integrated_login_lockout_and_audit_logging_work_in_the_demo_copy(self):
        self.write_env(f"SECRET_KEY={'o' * 40}\nDOC_KEY={'cd' * 32}\n")
        script = textwrap.dedent("""
            import json, sqlite3, sys, tempfile
            from pathlib import Path
            sys.path.insert(0, sys.argv[1])
            import run_vulnerable as rv
            flask_app, _, _ = rv.build_app()
            with tempfile.TemporaryDirectory() as tmp:
                flask_app.config["DATABASE_PATH"] = str(Path(tmp) / "t.db")
                from db import init_db
                with flask_app.app_context():
                    init_db()
                c = flask_app.test_client()
                pw = "Correct-pass-123"
                out = {}
                out["register"] = c.post("/register", data={"username": "locky", "password": pw,
                                                            "confirm_password": pw}).status_code
                out["login_ok"] = c.post("/login", data={"username": "locky", "password": pw}).status_code
                page = c.get("/dashboard").get_data(as_text=True)
                out["dash_activity"] = "Activity Log" in page
                out["dash_banner"] = "VULNERABLE DEMO COPY" in page and "[VULNERABLE DEMO]" in page
                c.post("/logout")
                out["bad"] = [c.post("/login", data={"username": "locky", "password": "wrong-pass"}).status_code
                              for _ in range(5)]
                out["locked_good_login"] = c.post("/login", data={"username": "locky", "password": pw}).status_code
                con = sqlite3.connect(flask_app.config["DATABASE_PATH"])
                out["locked_until"] = con.execute("SELECT locked_until FROM users").fetchone()[0] is not None
                out["failed_events"] = con.execute("SELECT COUNT(*) FROM audit_log WHERE action='FAILED'").fetchone()[0]
                out["login_events"] = con.execute("SELECT COUNT(*) FROM audit_log WHERE action='LOGIN'").fetchone()[0]
                con.close()
                print("RESULT" + json.dumps(out))
        """)
        env = dict(os.environ, PYTHONPATH=str(self.decoy), SECRET_KEY=INHERITED_SECRET, DOC_KEY=INHERITED_DOC_KEY)
        result = subprocess.run([sys.executable, "-c", script, str(self.copy)], cwd=self.decoy, env=env,
                                capture_output=True, text=True, timeout=180)
        self.assertEqual(result.returncode, 0, result.stderr)
        out = json.loads(result.stdout.split("RESULT", 1)[1])
        self.assertIn(out["register"], (200, 302))
        self.assertEqual(out["login_ok"], 302)
        self.assertTrue(out["dash_activity"])
        self.assertTrue(out["dash_banner"])
        self.assertEqual(out["bad"], [401] * 5)
        self.assertEqual(out["locked_good_login"], 401)      # correct password refused while locked
        self.assertTrue(out["locked_until"])
        self.assertGreaterEqual(out["failed_events"], 6)
        self.assertEqual(out["login_events"], 1)


if __name__ == "__main__":
    unittest.main()
    