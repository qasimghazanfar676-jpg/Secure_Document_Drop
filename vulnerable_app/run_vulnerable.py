"""Run the deliberately insecure demo copy of Secure Document Drop.

LOCAL TESTING ONLY. This copy is used to show attacks before and after the fixes.

Isolation rules enforced here (the demo must never share state with the real application):
  * Keys come ONLY from vulnerable_app/.env (created with random keys on first run). Keys already
    present in the shell environment, or in the real application's .env, are ignored.
  * Database and upload folder are absolute paths inside this folder and are assigned
    unconditionally. An inherited DATABASE_PATH or UPLOAD_DIR can never win.
  * The session cookie is named "vulnerable_session". Browsers share cookies between ports on the
    same host, so the secure app (port 5000) and this copy (port 5001) must not use the same name.
  * It always binds to 127.0.0.1:5001, whatever FLASK_RUN_HOST or FLASK_RUN_PORT say.
  * The configuration is checked before the first request; any mismatch stops the program.

    python vulnerable_app\\run_vulnerable.py                 run the demo copy
    python vulnerable_app\\run_vulnerable.py --check-config  print the selected configuration and exit
"""

import argparse
import hashlib
import json
import os
import re
import secrets
import sys
import tempfile
from pathlib import Path

from dotenv import dotenv_values

HERE = Path(__file__).resolve().parent
HOST = "127.0.0.1"                 # fixed on purpose: never listen on other interfaces
PORT = 5001
COOKIE_NAME = "vulnerable_session"
ENV_FILE = HERE / ".env"
DB_PATH = HERE / "instance" / "vulnerable.db"
UPLOAD_DIR = HERE / "uploads"

_HEX64 = re.compile(r"[0-9a-fA-F]{64}")


class ConfigError(Exception):
    """The demo copy's own configuration is missing or invalid."""


def fingerprint(value):
    """Short SHA-256 fingerprint, so tests can compare keys without printing them."""
    return hashlib.sha256(value.encode("utf-8")).hexdigest()[:12]


def load_own_keys():
    """Read and validate the keys from THIS folder's .env only (never from os.environ)."""
    if not ENV_FILE.exists():
        ENV_FILE.write_text(
            f"SECRET_KEY={secrets.token_hex(32)}\nDOC_KEY={secrets.token_hex(32)}\n",
            encoding="utf-8",
        )
    # interpolate=False: a ${NAME} reference in this .env must stay literal text. With interpolation
    # python-dotenv would expand it from the inherited environment and leak the secure app's keys in.
    values = dotenv_values(ENV_FILE, interpolate=False)
    secret = values.get("SECRET_KEY") or ""
    doc = values.get("DOC_KEY") or ""
    if len(secret) < 32:
        raise ConfigError(f"SECRET_KEY in {ENV_FILE} is missing or shorter than 32 characters")
    if not _HEX64.fullmatch(doc):
        raise ConfigError(f"DOC_KEY in {ENV_FILE} must be exactly 64 hexadecimal characters")
    return secret, doc


def apply_configuration():
    secret, doc = load_own_keys()
    # Plain assignment, never setdefault(): an inherited value must not be able to win.
    os.environ["SECRET_KEY"] = secret
    os.environ["DOC_KEY"] = doc
    os.environ["DATABASE_PATH"] = str(DB_PATH)
    os.environ["UPLOAD_DIR"] = str(UPLOAD_DIR)
    return secret, doc


def build_app():
    """Configure, import and verify the demo application. Returns (flask_app, secret, doc_key)."""
    secret, doc = apply_configuration()
    sys.path.insert(0, str(HERE))  # this folder's modules win over any PYTHONPATH or working directory
    os.chdir(HERE)

    import app as vulnerable_module
    import audit
    import auth
    import crypto_store
    import db
    import links
    import ratelimit
    import validation
    import watermark

    flask_app = vulnerable_module.app
    flask_app.config["SECRET_KEY"] = secret
    flask_app.config["DATABASE_PATH"] = str(DB_PATH)
    flask_app.config["SESSION_COOKIE_NAME"] = COOKIE_NAME   # set before the first request

    problems = []
    for module in (vulnerable_module, auth, audit, crypto_store, db, links, ratelimit,
                   validation, watermark):
        if Path(module.__file__).resolve().parent != HERE:
            problems.append(f"module {module.__name__} was loaded from outside the demo folder")
    if flask_app.config["SECRET_KEY"] != secret or flask_app.secret_key != secret:
        problems.append("the Flask secret key is not the demo copy's own key")
    if Path(flask_app.config["DATABASE_PATH"]).resolve() != DB_PATH.resolve():
        problems.append("the database path is not the demo copy's own database")
    if Path(os.environ["UPLOAD_DIR"]).resolve() != UPLOAD_DIR.resolve() or \
            Path(crypto_store._upload_dir()).resolve() != UPLOAD_DIR.resolve():
        problems.append("the upload folder is not the demo copy's own folder")
    if crypto_store._get_key().hex() != doc.lower():
        problems.append("the document key is not the demo copy's own key")
    if flask_app.config["SESSION_COOKIE_NAME"] != COOKIE_NAME:
        problems.append("the session cookie name is not the demo copy's own name")
    if problems:
        raise ConfigError("; ".join(problems))
    return flask_app, secret, doc


def probe_cookie_names(flask_app):
    """Register and log in a throw-away user against a TEMPORARY database; return Set-Cookie names."""
    real_db = flask_app.config["DATABASE_PATH"]
    with tempfile.TemporaryDirectory() as tmp:
        flask_app.config["DATABASE_PATH"] = str(Path(tmp) / "probe.db")
        try:
            from db import init_db
            with flask_app.app_context():
                init_db()
            client = flask_app.test_client()
            names = set()
            password = "Probe-pass-123"
            for path, data in (("/register", {"username": "cookie_probe", "password": password,
                                              "confirm_password": password}),
                               ("/login", {"username": "cookie_probe", "password": password})):
                response = client.post(path, data=data)
                for header in response.headers.getlist("Set-Cookie"):
                    names.add(header.split("=", 1)[0])
            return sorted(names)
        finally:
            flask_app.config["DATABASE_PATH"] = real_db


def describe(flask_app, secret, doc):
    import crypto_store
    return {
        "host": HOST,
        "port": PORT,
        "secret_fingerprint": fingerprint(secret),
        "doc_key_fingerprint": fingerprint(doc.lower()),
        "database_path": str(Path(flask_app.config["DATABASE_PATH"]).resolve()),
        "upload_dir": str(Path(crypto_store._upload_dir()).resolve()),
        "session_cookie_name": flask_app.config["SESSION_COOKIE_NAME"],
        "cookie_names_set_by_login": probe_cookie_names(flask_app),
        "modules_from": str(HERE),
    }


def main():
    parser = argparse.ArgumentParser(description="Run the deliberately insecure demo copy (local only).")
    parser.add_argument("--check-config", action="store_true",
                        help="print the selected configuration as JSON and exit without serving")
    args = parser.parse_args()

    try:
        flask_app, secret, doc = build_app()
    except ConfigError as exc:
        print(f"Refusing to start: {exc}", file=sys.stderr)
        return 2

    if args.check_config:
        print(json.dumps(describe(flask_app, secret, doc)))
        return 0

    db_file = Path(flask_app.config["DATABASE_PATH"])
    if not db_file.exists():
        from db import init_db
        with flask_app.app_context():
            init_db()

    print("=" * 66)
    print(" VULNERABLE DEMO COPY - local testing only - http://127.0.0.1:%d" % PORT)
    print(" Use synthetic data only. Never expose this server to a network.")
    print("=" * 66)
    flask_app.run(host=HOST, port=PORT, debug=False)
    return 0


if __name__ == "__main__":
    sys.exit(main())