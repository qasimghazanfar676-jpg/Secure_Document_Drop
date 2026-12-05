import io
import secrets
from dataclasses import dataclass
from PIL import Image
from werkzeug.utils import secure_filename

MAX_SIZE = 10 * 1024 * 1024  # 10 MB
ALLOWED = {
    "png": ("image/png", b"\x89PNG\r\n\x1a\n"),
    "jpg": ("image/jpeg", b"\xff\xd8\xff"),
    "jpeg": ("image/jpeg", b"\xff\xd8\xff"),
    "pdf": ("application/pdf", b"%PDF-"),
}


class UploadValidationError(Exception):
    pass


@dataclass
class ValidatedUpload:
    data: bytes
    ext: str
    mime: str
    original_name: str


def random_storage_name() -> str:
    return secrets.token_hex(16) + ".bin"


def validate_upload(file_storage) -> ValidatedUpload:
    raw_name = file_storage.filename or ""
    if not raw_name:
        raise UploadValidationError("No file selected")
    if "/" in raw_name or "\\" in raw_name or ".." in raw_name:
        raise UploadValidationError("Invalid file name")

    name = secure_filename(raw_name)
    ext = name.rsplit(".", 1)[-1].lower() if "." in name else ""
    if ext not in ALLOWED:
        raise UploadValidationError("File type not allowed")

    data = file_storage.read(MAX_SIZE + 1)
    if len(data) > MAX_SIZE:
        raise UploadValidationError("File too large")
    if not data:
        raise UploadValidationError("File is empty")

    mime, magic = ALLOWED[ext]
    if not data.startswith(magic):
        raise UploadValidationError("File content does not match its extension")

    if ext in ("png", "jpg", "jpeg"):
        try:
            Image.open(io.BytesIO(data)).verify()
        except Exception:
            raise UploadValidationError("Corrupt or fake image")

    return ValidatedUpload(data=data, ext=ext, mime=mime, original_name=name)