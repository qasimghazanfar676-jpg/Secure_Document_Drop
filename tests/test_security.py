import io, unittest
from werkzeug.datastructures import FileStorage
from security.crypto import encrypt_bytes, decrypt_bytes, CryptoError
from security.validation import validate_upload, UploadValidationError


class TestCrypto(unittest.TestCase):
    def test_roundtrip(self):
        self.assertEqual(decrypt_bytes(encrypt_bytes(b"secret")), b"secret")

    def test_tamper_detected(self):
        blob = bytearray(encrypt_bytes(b"secret"))
        blob[-1] ^= 1
        with self.assertRaises(CryptoError):
            decrypt_bytes(bytes(blob))


class TestValidation(unittest.TestCase):
    def up(self, name, data):
        return FileStorage(stream=io.BytesIO(data), filename=name)

    def test_fake_exe(self):
        with self.assertRaises(UploadValidationError):
            validate_upload(self.up("evil.jpg", b"MZ\x90\x00 fake"))

    def test_traversal(self):
        with self.assertRaises(UploadValidationError):
            validate_upload(self.up("../../app.py", b"print('x')"))

    def test_script_as_pdf(self):
        with self.assertRaises(UploadValidationError):
            validate_upload(self.up("note.pdf", b"<script>alert(1)</script>"))

    def test_good_pdf(self):
        self.assertEqual(validate_upload(self.up("a.pdf", b"%PDF-1.4 x")).ext, "pdf")


if __name__ == "__main__":
    unittest.main()