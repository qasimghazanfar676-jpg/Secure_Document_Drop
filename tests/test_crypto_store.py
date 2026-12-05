import os
import tempfile
import unittest
from pathlib import Path
from unittest import mock

import crypto_store
from crypto_store import (
    CryptoConfigError,
    TamperedFileError,
    delete_file,
    load_decrypted,
    save_encrypted,
)

KEY_A = "11" * 32
KEY_B = "22" * 32


class CryptoStoreTests(unittest.TestCase):
    def setUp(self):
        # Isolated key and folder: the personal .env is never used.
        self.tmp = tempfile.TemporaryDirectory()
        patcher = mock.patch.dict(
            os.environ, {"DOC_KEY": KEY_A, "UPLOAD_DIR": self.tmp.name}
        )
        patcher.start()
        self.addCleanup(patcher.stop)
        self.addCleanup(self.tmp.cleanup)
        self.dir = Path(self.tmp.name)

    def test_roundtrip(self):
        name = save_encrypted(b"top secret document")
        self.assertEqual(load_decrypted(name), b"top secret document")

    def test_roundtrip_empty_and_large(self):
        self.assertEqual(load_decrypted(save_encrypted(b"")), b"")
        big = os.urandom(1024 * 1024)
        self.assertEqual(load_decrypted(save_encrypted(big)), big)

    def test_random_stored_name_format(self):
        name = save_encrypted(b"x")
        self.assertRegex(name, r"^[0-9a-f]{32}\.bin$")

    def test_file_on_disk_is_encrypted(self):
        plaintext = b"CONFIDENTIAL-MARKER-" * 20
        name = save_encrypted(plaintext)
        raw = (self.dir / name).read_bytes()
        self.assertNotIn(b"CONFIDENTIAL-MARKER", raw)
        self.assertEqual(len(raw), 12 + len(plaintext) + 16)

    def test_nonce_and_name_uniqueness(self):
        names = [save_encrypted(b"same data") for _ in range(50)]
        self.assertEqual(len(set(names)), 50)
        nonces = {(self.dir / n).read_bytes()[:12] for n in names}
        self.assertEqual(len(nonces), 50)
        blobs = {(self.dir / n).read_bytes() for n in names}
        self.assertEqual(len(blobs), 50)  # same plaintext never gives same file

    def test_wrong_key_rejected(self):
        name = save_encrypted(b"secret")
        with mock.patch.dict(os.environ, {"DOC_KEY": KEY_B}):
            with self.assertRaises(TamperedFileError):
                load_decrypted(name)

    def test_tampered_ciphertext_rejected(self):
        name = save_encrypted(b"secret data")
        path = self.dir / name
        blob = bytearray(path.read_bytes())
        blob[20] ^= 0x01
        path.write_bytes(bytes(blob))
        with self.assertRaises(TamperedFileError):
            load_decrypted(name)

    def test_tampered_nonce_rejected(self):
        name = save_encrypted(b"secret data")
        path = self.dir / name
        blob = bytearray(path.read_bytes())
        blob[0] ^= 0x01
        path.write_bytes(bytes(blob))
        with self.assertRaises(TamperedFileError):
            load_decrypted(name)

    def test_truncated_ciphertext_rejected(self):
        name = save_encrypted(b"secret data that is long enough")
        path = self.dir / name
        full = path.read_bytes()
        for cut in (0, 5, 12, 27, len(full) - 1):
            path.write_bytes(full[:cut])
            with self.assertRaises(TamperedFileError, msg=f"cut={cut}"):
                load_decrypted(name)

    def test_file_swap_rejected_by_aad(self):
        name_a = save_encrypted(b"document A")
        name_b = save_encrypted(b"document B")
        # Attacker replaces A's file with B's valid encrypted file.
        (self.dir / name_a).write_bytes((self.dir / name_b).read_bytes())
        with self.assertRaises(TamperedFileError):
            load_decrypted(name_a)
        # B itself is still fine.
        self.assertEqual(load_decrypted(name_b), b"document B")

    def test_renamed_file_rejected_by_aad(self):
        name = save_encrypted(b"document")
        other = "a" * 32 + ".bin"
        (self.dir / other).write_bytes((self.dir / name).read_bytes())
        with self.assertRaises(TamperedFileError):
            load_decrypted(other)

    def test_delete_file_returns_none(self):
        name = save_encrypted(b"bye")
        self.assertIsNone(delete_file(name))
        self.assertFalse((self.dir / name).exists())
        self.assertIsNone(delete_file(name))  # already gone: not an error

    def test_missing_file_raises_tampered(self):
        name = save_encrypted(b"bye")
        delete_file(name)
        with self.assertRaises(TamperedFileError):
            load_decrypted(name)
        with self.assertRaises(TamperedFileError):
            load_decrypted("f" * 32 + ".bin")  # never existed

    def test_default_upload_dir_is_uploads_folder(self):
        self.assertEqual(crypto_store.DEFAULT_UPLOAD_DIR.name, "uploads")
        self.assertEqual(
            crypto_store.DEFAULT_UPLOAD_DIR.parent, Path(crypto_store.__file__).resolve().parent
        )

    def test_path_traversal_stored_names_rejected(self):
        bad = ["../../app.py", "..\\..\\app.py", "abc.bin", "a" * 32, "A" * 32 + ".bin",
               "a" * 32 + ".bin/../x", "", "/etc/passwd"]
        for name in bad:
            with self.assertRaises(TamperedFileError, msg=name):
                load_decrypted(name)
            with self.assertRaises(ValueError, msg=name):
                delete_file(name)

    def test_bad_key_configuration(self):
        for bad in ("", "zz" * 32, "11" * 16, "11" * 33):
            with mock.patch.dict(os.environ, {"DOC_KEY": bad}):
                with self.assertRaises(CryptoConfigError, msg=bad):
                    save_encrypted(b"x")

    def test_save_requires_bytes(self):
        with self.assertRaises(TypeError):
            save_encrypted("not bytes")

    def test_nothing_written_outside_upload_dir(self):
        save_encrypted(b"x")
        self.assertEqual(len(list(self.dir.iterdir())), 1)


if __name__ == "__main__":
    unittest.main()
