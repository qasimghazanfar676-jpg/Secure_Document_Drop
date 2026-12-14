"""Attack 4 upload-validation checks and an isolated validator-removal comparison."""

import io
import json
import os
import re
import secrets
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from PIL import Image
from werkzeug.datastructures import FileStorage

import app as app_module
from app import app
from auth import hash_password
from db import get_db, init_db, utcnow_str
from ratelimit import limiter
from tests.csrf_client import csrf_client
from validation import MAX_SIZE, validate_upload


ROOT = Path(__file__).resolve().parents[2]
DEMO_SOURCE = ROOT / "vulnerable_app"


PROBE = r"""
import io
import json
import re
import sys

import run_vulnerable

flask_app, _, _ = run_vulnerable.build_app()
flask_app.config.update(TESTING=True, PROPAGATE_EXCEPTIONS=True)
import app as app_module
app_module.validate_upload = lambda file_storage: (True, "png", file_storage.read())

from auth import hash_password
from db import get_db, init_db, utcnow_str
with flask_app.app_context():
    init_db()
    db = get_db()
    db.execute(
        "INSERT INTO users (username, password_hash, created_at) VALUES (?, ?, ?)",
        ("synthetic_owner", hash_password("Synthetic-pass-123"), utcnow_str()),
    )
    db.commit()

client = flask_app.test_client()
login = client.post("/login", data={
    "username": "synthetic_owner", "password": "Synthetic-pass-123",
})
response = client.post(
    "/upload",
    data={"document": (io.BytesIO(b"harmless invalid-format bytes"), "sample.exe")},
    content_type="multipart/form-data",
)

with flask_app.app_context():
    row = get_db().execute(
        "SELECT original_name, stored_name, mime FROM documents"
    ).fetchone()
    events = get_db().execute(
        "SELECT COUNT(*) FROM audit_log WHERE action = 'UPLOAD'"
    ).fetchone()[0]
from crypto_store import load_decrypted
result = {
    "login_status": login.status_code,
    "invalid_upload_status": response.status_code,
    "original_name": row["original_name"] if row else None,
    "stored_name_is_random_bin": bool(row and re.fullmatch(r"[0-9a-f]{32}\.bin", row["stored_name"])),
    "mime": row["mime"] if row else None,
    "encrypted_storage_decrypts_to_fixture": bool(
        row and load_decrypted(row["stored_name"]) == b"harmless invalid-format bytes"
    ),
    "upload_events": events,
}
print(json.dumps(result, sort_keys=True))
"""


def png_bytes():
    output = io.BytesIO()
    Image.new("RGB", (4, 4), "white").save(output, "PNG")
    return output.getvalue()


class SecureUploadEvidenceTests(unittest.TestCase):
    PASSWORD = "Synthetic-pass-123"

    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix="sdd-attack4-")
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
        self.assertEqual(self.client.post("/login", data={
            "username": "synthetic_owner",
            "password": self.PASSWORD,
        }).status_code, 302)

    def upload(self, name, data):
        return self.client.post(
            "/upload",
            data={"document": (io.BytesIO(data), name)},
            content_type="multipart/form-data",
        )

    def rows(self, query, args=()):
        with app.app_context():
            return get_db().execute(query, args).fetchall()

    def assert_no_upload_side_effects(self):
        self.assertEqual(self.rows("SELECT id FROM documents"), [])
        self.assertEqual(self.rows("SELECT id FROM audit_log WHERE action = 'UPLOAD'"), [])
        self.assertFalse(self.storage.exists() and any(self.storage.iterdir()))

    def test_invalid_uploads_are_rejected_without_storage_or_database_rows(self):
        good_png = png_bytes()
        fixtures = [
            ("script.exe", good_png, b"File type not allowed"),
            ("mismatch.jpg", good_png, b"File content does not match its extension"),
            ("oversized.png", good_png + b"x" * (MAX_SIZE + 1), b"File too large"),
            ("empty.png", b"", b"File is empty"),
            ("corrupt.png", b"\x89PNG\r\n\x1a\nnot a valid PNG", b"Corrupt or invalid image"),
            ("../../evil.png", good_png, b"Invalid file name"),
            ("no_extension", good_png, b"File type not allowed"),
            ("trailing.png.", good_png, b"File type not allowed"),
        ]
        with patch("app.save_encrypted", wraps=app_module.save_encrypted) as save_spy:
            for name, data, expected_error in fixtures:
                with self.subTest(filename=name):
                    response = self.upload(name, data)
                    self.assertEqual(response.status_code, 400)
                    self.assertIn(expected_error, response.data)
                    self.assert_no_upload_side_effects()
            self.assertEqual(save_spy.call_count, 0)

    def test_filename_length_is_rejected_before_storage(self):
        good_png = png_bytes()
        self.assertEqual(self.upload("valid.png", good_png).status_code, 302)
        self.assertEqual(len(self.rows("SELECT id FROM documents")), 1)

        long_name = "a" * 296 + ".png"
        direct_result = validate_upload(FileStorage(
            stream=io.BytesIO(good_png),
            filename=long_name,
        ))
        self.assertTrue(direct_result[0])

        with patch("app.save_encrypted", wraps=app_module.save_encrypted) as save_spy:
            response = self.upload(long_name, good_png)
            self.assertEqual(response.status_code, 400)
            self.assertIn(b"Invalid document filename.", response.data)
            self.assertEqual(save_spy.call_count, 0)

        self.assertEqual(len(self.rows("SELECT id FROM documents")), 1)
        self.assertEqual(len(self.rows("SELECT id FROM audit_log WHERE action = 'UPLOAD'")), 1)
        self.assertEqual(len(list(self.storage.iterdir())), 1)

    def test_windows_special_and_double_extension_names_are_metadata_only(self):
        data = png_bytes()
        names = [
            "sample.php.png",
            "tax.return.png",
            "CON.png",
            "C:foo.png",
            "trailing-space.png ",
            "PHOTO.PNG",
        ]
        for name in names:
            with self.subTest(filename=name):
                response = self.upload(name, data)
                self.assertEqual(response.status_code, 302)
                row = self.rows(
                    "SELECT original_name, stored_name, mime, size_bytes FROM documents "
                    "WHERE original_name = ?",
                    (name,),
                )[0]
                self.assertEqual(row["original_name"], name)
                self.assertRegex(row["stored_name"], r"^[0-9a-f]{32}\.bin$")
                self.assertEqual(row["mime"], "image/png")
                expected_ok, expected_type, expected_data = validate_upload(
                    FileStorage(stream=io.BytesIO(data), filename=name)
                )
                self.assertTrue(expected_ok)
                self.assertEqual(expected_type, "png")
                self.assertEqual(row["size_bytes"], len(expected_data))
                stored_path = self.storage / row["stored_name"]
                self.assertTrue(stored_path.is_file())
                from crypto_store import load_decrypted
                self.assertEqual(load_decrypted(row["stored_name"]), expected_data)
                print(
                    "OBSERVED filename=%r status=%d random_storage_name=true"
                    % (name, response.status_code)
                )

    def test_windows_backslash_path_looking_name_cannot_choose_storage_path(self):
        data = png_bytes()
        submitted_name = r"..\..\evil.png"
        direct_ok, direct_error, direct_data = validate_upload(FileStorage(
            stream=io.BytesIO(data),
            filename=submitted_name,
        ))
        self.assertFalse(direct_ok)
        self.assertIn("Invalid file name", direct_error)
        self.assertIsNone(direct_data)
        response = self.upload(submitted_name, data)
        self.assertEqual(response.status_code, 302)
        row = self.rows(
            "SELECT original_name, stored_name FROM documents ORDER BY id DESC LIMIT 1"
        )[0]
        self.assertRegex(row["stored_name"], r"^[0-9a-f]{32}\.bin$")
        stored_path = self.storage / row["stored_name"]
        self.assertTrue(stored_path.is_file())
        from crypto_store import load_decrypted
        expected_ok, expected_type, expected_data = validate_upload(
            FileStorage(
                stream=io.BytesIO(data),
                filename=row["original_name"],
            )
        )
        self.assertTrue(expected_ok)
        self.assertEqual(expected_type, "png")
        self.assertEqual(load_decrypted(row["stored_name"]), expected_data)
        print(
            "OBSERVED submitted_filename=%r persisted_metadata=%r random_storage_name=true"
            % (submitted_name, row["original_name"])
        )

    def test_content_extension_mismatch_is_rejected_independently(self):
        data = png_bytes()
        result = validate_upload(FileStorage(
            stream=io.BytesIO(data),
            filename="mismatch.jpg",
        ))
        self.assertFalse(result[0])
        self.assertIsNone(result[2])

    def test_direct_validator_rejects_nul_filename(self):
        ok, error, returned = validate_upload(FileStorage(
            stream=io.BytesIO(png_bytes()),
            filename="bad\x00.png",
        ))
        self.assertFalse(ok)
        self.assertEqual(error, "Invalid file name")
        self.assertIsNone(returned)
        print("OBSERVED direct validator: NUL filename rejected")


class DisposableDemoComparisonTests(unittest.TestCase):
    def test_bypassing_only_validate_upload_accepts_invalid_bytes_but_keeps_encryption(self):
        with tempfile.TemporaryDirectory(prefix="sdd-attack4-demo-") as directory:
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
                [sys.executable, "-c", PROBE],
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
            self.assertEqual(result["login_status"], 302)
            self.assertEqual(result["invalid_upload_status"], 302)
            self.assertEqual(result["original_name"], "sample.exe")
            self.assertTrue(result["stored_name_is_random_bin"])
            self.assertEqual(result["mime"], "image/png")
            self.assertTrue(result["encrypted_storage_decrypts_to_fixture"])
            self.assertEqual(result["upload_events"], 1)
            print("OBSERVED " + json.dumps(result, sort_keys=True))


if __name__ == "__main__":
    unittest.main()
