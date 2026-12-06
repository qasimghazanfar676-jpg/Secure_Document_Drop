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
import unittest
from pathlib import Path

from dotenv import dotenv_values

PROJECT_ROOT = Path(__file__).resolve().parent.parent
SOURCE = PROJECT_ROOT / "vulnerable_app"

INHERITED_SECRET = "inherited-secure-app-secret-" + "x" * 20
INHERITED_DOC_KEY = "ab" * 32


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
        for name in ("app", "db", "crypto_store", "validation"):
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

    def test_secure_and_demo_cookie_names_differ(self):
        runner = (SOURCE / "run_vulnerable.py").read_text(encoding="utf-8")
        self.assertIn('COOKIE_NAME = "vulnerable_session"', runner)


if __name__ == "__main__":
    unittest.main()