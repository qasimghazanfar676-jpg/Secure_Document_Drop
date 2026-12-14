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
import time

from PIL import Image, ImageOps
from pypdf import PasswordType, PdfReader, apply_configuration
from pypdf.generic import ArrayObject, DictionaryObject, IndirectObject, NameObject

MAX_SIZE = 5 * 1024 * 1024        # 5 MB agreed project limit
MAX_PIXELS = 25_000_000           # width * height (about 5000 x 5000)
MAX_DIMENSION = 10_000            # longest side, in pixels
MAX_PDF_PAGES = 200               # PDF resource limits
MAX_PDF_OBJECTS = 50_000
MAX_PDF_DEPTH = 40                # nesting depth of one PDF object
MAX_PDF_SECONDS = 5.0             # wall-clock budget for the whole PDF check
MAX_PDF_INFLATED = 16 * 1024 * 1024  # largest decompressed stream (object streams, xref)

ALLOWED_EXTENSIONS = {"png", "jpg", "pdf"}
MIME_TYPES = {"png": "image/png", "jpg": "image/jpeg", "pdf": "application/pdf"}
_PIL_FORMAT = {"png": "PNG", "jpg": "JPEG"}
_EXT_ALIASES = {"jpeg": "jpg"}

_MAGIC = {
    "png": b"\x89PNG\r\n\x1a\n",
    "jpg": b"\xff\xd8\xff",
    "pdf": b"%PDF-",
}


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

        if ext != "pdf":
            data, error = _sanitize_image(data, ext)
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


def _sanitize_image(data, ext):
    """Apply EXIF orientation and re-encode an image without carrying metadata."""
    try:
        with Image.open(io.BytesIO(data)) as source:
            if source.format != _PIL_FORMAT[ext]:
                return None, "File content does not match its extension"
            source.load()
            image = ImageOps.exif_transpose(source)
            width, height = image.size
            if width < 1 or height < 1:
                return None, "Invalid image dimensions"
            if width > MAX_DIMENSION or height > MAX_DIMENSION:
                return None, "Image dimensions too large"
            if width * height > MAX_PIXELS:
                return None, "Image has too many pixels"

            output = io.BytesIO()
            if ext == "jpg":
                if image.mode not in ("L", "RGB", "CMYK"):
                    image = image.convert("RGB")
                image.save(
                    output,
                    format="JPEG",
                    quality=95,
                    optimize=True,
                )
            else:
                if image.mode in ("RGBA", "LA", "PA") or "transparency" in image.info:
                    image = image.convert("RGBA")
                image.save(output, format="PNG", optimize=True)
            clean_data = output.getvalue()
    except Exception:
        return None, "Image could not be sanitized"

    if len(clean_data) > MAX_SIZE:
        return None, "Processed image too large (maximum 5 MB)"
    error = _check_image(clean_data, ext)
    if error:
        return None, "Image could not be sanitized"
    try:
        with Image.open(io.BytesIO(clean_data)) as image:
            if image.getexif() or "exif" in image.info or "icc_profile" in image.info:
                return None, "Image metadata could not be removed"
    except Exception:
        return None, "Image could not be sanitized"
    return clean_data, None


# ------------------------------------------------------------------ PDFs ---
#
# PDFs are parsed with pypdf in strict mode. Every object listed in the
# cross-reference data is loaded and inspected, including objects stored inside
# compressed object streams, which a plain byte scan cannot see.

_HEADER_RE = re.compile(rb"%PDF-(1\.[0-7]|2\.0)")

# Keys that carry scripts, embedded files or external content.
_PDF_FORBIDDEN_KEYS = frozenset({
    "/JS", "/JavaScript", "/Launch", "/EF", "/EmbeddedFile", "/EmbeddedFiles",
    "/RichMedia", "/XFA", "/Rendition",
})
# Names that mark an unsafe action or annotation type (for example /S /JavaScript).
_PDF_FORBIDDEN_NAMES = frozenset({
    "/JavaScript", "/Launch", "/SubmitForm", "/ImportData", "/GoToR", "/GoToE",
    "/Rendition", "/Movie", "/Sound", "/Screen", "/RichMedia", "/3D",
    "/FileAttachment", "/EmbeddedFile",
})
_PDF_UNSAFE = "PDF contains scripts, embedded files or other active content that is not allowed"


def _check_pdf(data):
    """Return an error string, or None if the PDF is acceptable."""
    if not _HEADER_RE.match(data):
        return "Invalid PDF header"
    deadline = time.monotonic() + MAX_PDF_SECONDS
    try:
        # Tighter pypdf limits, applied only inside this block (context-local, so
        # they do not affect any other use of pypdf in the process).
        with apply_configuration(
            zlib_maximum_output_length=MAX_PDF_INFLATED,
            array_based_stream_maximum_output_length=MAX_PDF_INFLATED,
            maximum_declared_stream_length=MAX_SIZE,
            stream_decoding_work_maximum_length=4 * MAX_PDF_INFLATED,
            array_maximum_element_count=10_000,
            dictionary_maximum_element_count=10_000,
        ):
            return _inspect_pdf(data, deadline)
    except _PdfLimitError as exc:
        return str(exc)
    except Exception:
        # Malformed structure, bad xref, unsupported encryption, parser errors,
        # recursion or memory errors: anything we cannot parse is rejected.
        return "Malformed or unreadable PDF"


class _PdfLimitError(Exception):
    pass


def _inspect_pdf(data, deadline):
    reader = PdfReader(
        io.BytesIO(data),
        strict=True,
        xref_stream_maximum_entries=MAX_PDF_OBJECTS * 2,
        xref_rebuild_maximum_entries=MAX_PDF_OBJECTS * 2,
    )

    if reader.is_encrypted:
        # Only PDFs that open with an empty password can be inspected.
        if reader.decrypt("") == PasswordType.NOT_DECRYPTED:
            return "Password-protected PDFs are not allowed"

    if "/Root" not in reader.trailer:
        return "Malformed PDF: no document catalog"

    pages = len(reader.pages)
    if pages < 1:
        return "PDF has no pages"
    if pages > MAX_PDF_PAGES:
        return "PDF has too many pages"
    for index in range(pages):
        _ = reader.pages[index]          # forces the page tree to parse
        _check_deadline(deadline)

    # Every object in the xref data: normal objects and objects inside object streams.
    refs = set()
    for generation, entries in reader.xref.items():
        for number in entries:
            if number != 0 and generation != 65535:
                refs.add((number, generation))
    for number in reader.xref_objStm:
        refs.add((number, 0))
    if len(refs) > MAX_PDF_OBJECTS:
        return "PDF has too many objects"

    for number, generation in sorted(refs):
        _check_deadline(deadline)
        obj = reader.get_object(IndirectObject(number, generation, reader))
        if _is_unsafe(obj, deadline):
            return _PDF_UNSAFE
    if _is_unsafe(reader.trailer, deadline):
        return _PDF_UNSAFE
    return None


def _check_deadline(deadline):
    if time.monotonic() > deadline:
        raise _PdfLimitError("PDF is too complex to check")


def _is_unsafe(root, deadline):
    """Walk one parsed object (not following references) looking for unsafe features."""
    stack = [(root, 0)]
    visited = 0
    while stack:
        obj, depth = stack.pop()
        visited += 1
        if visited % 1000 == 0:
            _check_deadline(deadline)
        if depth > MAX_PDF_DEPTH:
            raise _PdfLimitError("PDF objects are nested too deeply")
        if isinstance(obj, DictionaryObject):
            for key, value in dict.items(obj):      # raw values, references not resolved
                if key in _PDF_FORBIDDEN_KEYS:
                    return True
                stack.append((value, depth + 1))
        elif isinstance(obj, ArrayObject):
            stack.extend((item, depth + 1) for item in obj)
        elif isinstance(obj, NameObject):
            if obj in _PDF_FORBIDDEN_NAMES:
                return True
    return False
