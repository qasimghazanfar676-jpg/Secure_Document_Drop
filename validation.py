"""Upload validation (Person 2).

Public interface (agreed contract):
    validate_upload(file_storage) -> (ok, ext_or_error, data)

    success: (True,  "png" | "jpg" | "pdf", file_bytes)
    failure: (False, "human readable error message", None)

Nothing here raises for bad user input. The user's filename is only used to
read the extension; it is never used as a path.
"""

import io
import re

from PIL import Image

MAX_SIZE = 5 * 1024 * 1024        # 5 MB agreed project limit
MAX_PIXELS = 25_000_000           # width * height (about 5000 x 5000)
MAX_DIMENSION = 10_000            # longest side, in pixels
MAX_XREF_ENTRIES = 200_000        # bound the PDF structure check

ALLOWED_EXTENSIONS = {"png", "jpg", "pdf"}
MIME_TYPES = {"png": "image/png", "jpg": "image/jpeg", "pdf": "application/pdf"}
_PIL_FORMAT = {"png": "PNG", "jpg": "JPEG"}
_EXT_ALIASES = {"jpeg": "jpg"}

_MAGIC = {
    "png": b"\x89PNG\r\n\x1a\n",
    "jpg": b"\xff\xd8\xff",
    "pdf": b"%PDF-",
}

# PDF features that run code or hide payloads.
_PDF_FORBIDDEN = (b"/JavaScript", b"/JS", b"/Launch", b"/EmbeddedFile", b"/RichMedia")


def _fail(message):
    return False, message, None


def validate_upload(file_storage):
    """Validate an uploaded werkzeug FileStorage. See module docstring."""
    try:
        if file_storage is None:
            return _fail("No file selected")

        name = file_storage.filename or ""
        if not name:
            return _fail("No file selected")
        if "/" in name or "\\" in name or "\x00" in name:
            return _fail("Invalid file name")
        if "." not in name:
            return _fail("File type not allowed")

        ext = name.rsplit(".", 1)[-1].strip().lower()
        ext = _EXT_ALIASES.get(ext, ext)
        if ext not in ALLOWED_EXTENSIONS:
            return _fail("File type not allowed (PNG, JPG or PDF only)")

        data = file_storage.read(MAX_SIZE + 1)
        if not data:
            return _fail("File is empty")
        if len(data) > MAX_SIZE:
            return _fail("File too large (maximum 5 MB)")

        if not data.startswith(_MAGIC[ext]):
            return _fail("File content does not match its extension")

        if ext == "pdf":
            error = _check_pdf(data)
        else:
            error = _check_image(data, ext)
        if error:
            return _fail(error)

        return True, ext, data
    except Exception:
        # Never leak internals; an unexpected parser failure is a rejection.
        return _fail("File could not be validated")


# ---------------------------------------------------------------- images ---

def _check_image(data, ext):
    """Return an error string, or None if the image is acceptable."""
    try:
        with Image.open(io.BytesIO(data)) as img:
            if img.format != _PIL_FORMAT[ext]:
                return "File content does not match its extension"
            width, height = img.size
            # Check size from the header BEFORE decoding any pixels.
            if width < 1 or height < 1:
                return "Invalid image dimensions"
            if width > MAX_DIMENSION or height > MAX_DIMENSION:
                return "Image dimensions too large"
            if width * height > MAX_PIXELS:
                return "Image has too many pixels"
            img.verify()
        # verify() does not decode; decode once (bounded by the pixel limit above)
        # to catch corrupt or truncated image data.
        with Image.open(io.BytesIO(data)) as img:
            img.load()
    except Image.DecompressionBombError:
        return "Image has too many pixels"
    except Exception:
        return "Corrupt or invalid image"
    return None


# ------------------------------------------------------------------ PDFs ---

_HEADER_RE = re.compile(rb"%PDF-(1\.[0-7]|2\.0)")
_STARTXREF_RE = re.compile(rb"startxref\s*(\d+)\s*%%EOF")
_OBJ_RE = re.compile(rb"\s*(\d+)\s+(\d+)\s+obj\b")
_SUBSECTION_RE = re.compile(rb"\s*(\d+)\s+(\d+)\s*")
_ENTRY_RE = re.compile(rb"(\d{10}) (\d{5}) ([nf])[ \r\n]{1,2}")
_NAME_ESCAPE_RE = re.compile(rb"#([0-9A-Fa-f]{2})")


def _check_pdf(data):
    """Structural PDF check without external libraries. Returns error or None.

    Verifies: header version, %%EOF near the end, startxref -> a real xref
    table (or xref stream), trailer with /Root and /Size, and that every in-use
    xref entry points at the matching "N G obj". Also rejects active content.
    """
    if not _HEADER_RE.match(data):
        return "Invalid PDF header"

    tail = data[-1024:]
    marker = tail.rfind(b"startxref")
    if marker == -1:
        return "Malformed PDF: missing startxref"
    match = _STARTXREF_RE.match(tail, marker)
    if not match:
        return "Malformed PDF: missing end-of-file marker"
    xref_offset = int(match.group(1))
    if xref_offset <= 0 or xref_offset >= len(data):
        return "Malformed PDF: invalid xref offset"

    if data[xref_offset:xref_offset + 4] == b"xref":
        error = _check_xref_table(data, xref_offset)
    else:
        error = _check_xref_stream(data, xref_offset)
    if error:
        return error

    # Normalise #xx name escapes so "/J#61vaScript" cannot hide from the scan.
    scan = _NAME_ESCAPE_RE.sub(lambda m: bytes([int(m.group(1), 16)]), data)
    for token in _PDF_FORBIDDEN:
        if re.search(re.escape(token) + rb"(?![A-Za-z0-9])", scan):
            return "PDF contains active or embedded content that is not allowed"
    return None


def _check_xref_table(data, offset):
    pos = offset + 4
    entries = {}  # object number -> (offset, generation)
    while True:
        sub = _SUBSECTION_RE.match(data, pos)
        if not sub:
            break
        first, count = int(sub.group(1)), int(sub.group(2))
        pos = sub.end()
        if len(entries) + count > MAX_XREF_ENTRIES:
            return "PDF has too many objects"
        for i in range(count):
            entry = _ENTRY_RE.match(data, pos)
            if not entry:
                return "Malformed PDF: broken xref table"
            pos = entry.end()
            if entry.group(3) == b"n":
                entries[first + i] = (int(entry.group(1)), int(entry.group(2)))

    if not entries:
        return "Malformed PDF: empty xref table"

    trailer = re.match(rb"\s*trailer\s*<<", data[pos:pos + 40])
    if not trailer:
        return "Malformed PDF: missing trailer"
    trailer_dict = data[pos:pos + 2048]
    if b"/Root" not in trailer_dict or b"/Size" not in trailer_dict:
        return "Malformed PDF: trailer is missing /Root or /Size"

    for number, (obj_offset, generation) in entries.items():
        if obj_offset <= 0 or obj_offset >= len(data):
            return "Malformed PDF: object offset out of range"
        head = _OBJ_RE.match(data, obj_offset)
        if not head or int(head.group(1)) != number or int(head.group(2)) != generation:
            return "Malformed PDF: xref entry does not match object"
    return None


def _check_xref_stream(data, offset):
    head = _OBJ_RE.match(data, offset)
    if not head:
        return "Malformed PDF: xref offset does not point to an object"
    body = data[head.end():head.end() + 1024]
    if b"/XRef" not in body or b"/Root" not in body or b"/Size" not in body:
        return "Malformed PDF: invalid cross-reference stream"
    if b"stream" not in data[head.end():head.end() + 4096]:
        return "Malformed PDF: cross-reference stream has no data"
    return None
