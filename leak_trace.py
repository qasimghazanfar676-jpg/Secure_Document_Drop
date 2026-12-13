"""Leak tracing: read the hidden mark of a leaked copy and name the matching link (Person 2, W3-P2-T3).

Public interface (fixed by the Week 3 contract):
    trace_leak(file_storage, owner_id: int) -> dict
        {"status": "matched" | "untraceable" | "invalid",
         "link_public_id": str | None,
         "recipient": str | None}

Status meaning
    invalid      the upload is not usable: not a PNG, empty, over 5 MiB, dimensions or pixel
                 count above the project limits, or corrupt. Nothing was looked up.
    untraceable  a usable PNG, but no mark, a malformed mark, or a mark that does not match
                 a link of THIS owner. The three cases are deliberately indistinguishable, so
                 the answer never reveals whether another owner's link exists.
    matched      the mark names a link that belongs to a document of owner_id and whose
                 stored recipient is exactly the recipient in the mark.

Rules this module follows
    * only PNG is accepted, judged by the file CONTENT (signature and the PNG decoder); the
      file name is never read and never used as a path
    * size and dimension limits come from validation.py and are checked from the header
      before any pixel is decoded
    * everything happens in memory: no file, no encryption write, no temporary file
    * nothing is logged: not the pixels, not the hidden text, not the match
    * the lookup is one parameterised join of links and documents, scoped to owner_id,
      comparing public_id and recipient for exact (binary, case-sensitive) equality
    * only the matched link's public ID and recipient are returned, never an ID or a token

What a match means, and does not mean (say so honestly)
    A match is a CANDIDATE, not proof of who leaked the file. The mark is plain LSB data with
    a CRC that anyone can recompute, so a person who knows the format can forge one for a link
    of the same owner. Public IDs can be reused after a link is deleted (the owner and
    recipient checks reduce, but do not remove, that risk). Screenshots, substantial
    resizing, cropping off the top rows, JPEG or other lossy copies, and deliberate editing
    may destroy the mark, and then the result is "untraceable", which proves nothing about
    who leaked the file. Small transformations can preserve enough bits to remain
    traceable; the mark is not tamper-proof.
"""

import io

from PIL import Image

import stego
from db import get_db
from validation import MAX_DIMENSION, MAX_PIXELS, MAX_SIZE

MAX_UPLOAD_BYTES = MAX_SIZE  # 5 MiB, the project's upload limit
_PNG_SIGNATURE = b"\x89PNG\r\n\x1a\n"

MATCHED = "matched"
UNTRACEABLE = "untraceable"
INVALID = "invalid"


def _result(status, link_public_id=None, recipient=None):
    return {"status": status, "link_public_id": link_public_id, "recipient": recipient}


def _load_png(file_storage):
    """The decoded PNG as a PIL image, or None if the upload is not an acceptable PNG."""
    try:
        data = file_storage.read(MAX_UPLOAD_BYTES + 1)
    except Exception:
        return None
    if not isinstance(data, bytes) or not 0 < len(data) <= MAX_UPLOAD_BYTES:
        return None
    if not data.startswith(_PNG_SIGNATURE):
        return None
    try:
        image = Image.open(io.BytesIO(data), formats=["PNG"])
        width, height = image.size  # header only: nothing is decoded yet
        if (
            width < 1 or height < 1
            or width > MAX_DIMENSION or height > MAX_DIMENSION
            or width * height > MAX_PIXELS
        ):
            return None
        image.load()
        return image
    except Exception:  # corrupt or truncated data, decompression-bomb errors, ...
        return None


def trace_leak(file_storage, owner_id):
    """Trace an uploaded PNG to one of owner_id's links. See the module docstring."""
    if isinstance(owner_id, bool) or not isinstance(owner_id, int):
        raise TypeError("owner_id must be an integer")
    if file_storage is None:
        return _result(INVALID)

    image = _load_png(file_storage)
    if image is None:
        return _result(INVALID)
    try:
        text = stego.extract(image)
    finally:
        image.close()
    parsed = stego.parse_trace_payload(text) if text is not None else None
    if parsed is None:
        return _result(UNTRACEABLE)

    link_public_id, recipient = parsed
    row = get_db().execute(
        "SELECT l.public_id, l.recipient FROM links AS l "
        "JOIN documents AS d ON d.id = l.document_id "
        "WHERE l.public_id = ? AND d.owner_id = ? AND l.recipient = ?",
        (link_public_id, owner_id, recipient),
    ).fetchone()
    if row is None:
        return _result(UNTRACEABLE)
    return _result(MATCHED, row["public_id"], row["recipient"])
