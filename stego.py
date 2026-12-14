"""Hidden watermark: least-significant-bit steganography in RGB images (Person 2, W3-P2-T1).

Public interface (fixed by the Week 3 contract):
    embed(img: PIL.Image.Image, text: str) -> PIL.Image.Image
    extract(img: PIL.Image.Image) -> str | None
    class StegoError(ValueError)

Two small helpers are added for the leak-trace flow (additive, no contract signature
changes). They keep the hidden payload schema in ONE place, so the writer
(watermark.py) and the reader (leak_trace.py) cannot drift apart:
    build_trace_payload(link_public_id, recipient) -> str
    parse_trace_payload(text) -> (link_public_id, recipient) | None

Frame layout (fixed by the contract), written MSB-first, one bit per colour channel in
row-major order (R, G, B of pixel 0, then pixel 1, ...):

    magic    4 bytes   b"SDD3"
    length   2 bytes   payload length, big-endian
    payload  length bytes of UTF-8 (1 to 512 bytes)
    crc32    4 bytes   big-endian CRC-32 of magic + length + payload

Rules this module follows:
    * the input image is never modified; embed returns a new RGB image
    * capacity is checked before any pixel is read or written
    * extract returns None for anything that is not a well-formed frame (no marker, bad
      length, truncated, CRC mismatch, invalid UTF-8) and never raises for such input
    * only the first few rows are read or written, so cost does not grow with image size
    * nothing is written to disk and nothing is logged

What this does NOT give you (say so honestly):
    * The CRC detects accidental corruption only. Anyone can write a frame with a valid
      CRC, so the payload is not authenticated. Callers must validate it against trusted
      data (leak_trace.py checks link, owner and recipient against the database).
    * The mark lives in pixel LSBs of the first rows. Screenshots, substantial resizing,
      cropping off the top rows, JPEG or other lossy re-encoding, colour-mode conversion
      and deliberate editing may destroy or forge it. Small transformations can preserve
      enough bits to remain traceable, so they are not a reliable way to remove the mark.
"""

import json
import math
import re
import struct
import zlib

from PIL import Image

MAGIC = b"SDD3"
MAX_PAYLOAD_BYTES = 512
_HEADER_BYTES = len(MAGIC) + 2
_CRC_BYTES = 4

TRACE_VERSION = 1
MAX_RECIPIENT_CHARS = 60
_LINK_ID = re.compile(r"[0-9A-F]{6}")


class StegoError(ValueError):
    """Embedding failed. Messages never contain the text or any pixel data."""


# ------------------------------------------------------------------ framing ---

def _frame(payload):
    head = MAGIC + struct.pack(">H", len(payload))
    return head + payload + struct.pack(">I", zlib.crc32(head + payload) & 0xFFFFFFFF)


def _rows_needed(nbits, width):
    return math.ceil(math.ceil(nbits / 3) / width)


def _read_bytes(img, nbytes):
    """The first nbytes bytes hidden in img's LSBs. Caller has checked the capacity."""
    width = img.size[0]
    nbits = nbytes * 8
    region = img.crop((0, 0, width, _rows_needed(nbits, width)))
    if region.mode == "RGBA":
        region = region.convert("RGB")  # drops alpha, RGB values are unchanged
    raw = region.tobytes()
    out = bytearray(nbytes)
    for i in range(nbytes):
        value = 0
        for bit in raw[i * 8:i * 8 + 8]:
            value = (value << 1) | (bit & 1)
        out[i] = value
    return bytes(out)


# ------------------------------------------------------------------- public ---

def embed(img, text):
    """Return a copy of img (mode RGB) with text hidden in its pixel LSBs.

    Raises StegoError for a non-image, a mode other than RGB, a non-str or empty text,
    text that is not encodable as UTF-8, more than 512 payload bytes, or an image that
    is too small. The input image is never modified.
    """
    if not isinstance(img, Image.Image):
        raise StegoError("img must be a PIL image")
    if img.mode != "RGB":
        raise StegoError("img must be in RGB mode")
    if not isinstance(text, str):
        raise StegoError("text must be a string")
    try:
        payload = text.encode("utf-8")
    except UnicodeEncodeError as exc:
        raise StegoError("text is not valid UTF-8") from exc
    if not 1 <= len(payload) <= MAX_PAYLOAD_BYTES:
        raise StegoError("payload must be 1 to 512 bytes")

    width, height = img.size
    frame = _frame(payload)
    nbits = len(frame) * 8
    if width < 1 or height < 1 or nbits > width * height * 3:  # before touching any pixel
        raise StegoError("image is too small for the payload")

    rows = _rows_needed(nbits, width)
    buffer = bytearray(img.crop((0, 0, width, rows)).tobytes())
    for i in range(nbits):
        bit = (frame[i >> 3] >> (7 - (i & 7))) & 1
        buffer[i] = (buffer[i] & 0xFE) | bit

    marked = img.copy()
    marked.paste(Image.frombytes("RGB", (width, rows), bytes(buffer)), (0, 0))
    return marked


def extract(img):
    """Return the hidden text, or None if img carries no well-formed frame.

    Accepts RGB and RGBA images (alpha is ignored); any other mode has no marker and
    returns None. Raises StegoError only when img is not a PIL image at all.
    """
    if not isinstance(img, Image.Image):
        raise StegoError("img must be a PIL image")
    if img.mode not in ("RGB", "RGBA"):
        return None
    width, height = img.size
    capacity = width * height * 3
    if width < 1 or height < 1 or _HEADER_BYTES * 8 > capacity:
        return None

    header = _read_bytes(img, _HEADER_BYTES)
    if header[:len(MAGIC)] != MAGIC:
        return None
    (length,) = struct.unpack(">H", header[len(MAGIC):])
    if not 1 <= length <= MAX_PAYLOAD_BYTES:
        return None
    total = _HEADER_BYTES + length + _CRC_BYTES
    if total * 8 > capacity:
        return None

    frame = _read_bytes(img, total)
    body, crc = frame[:-_CRC_BYTES], frame[-_CRC_BYTES:]
    if struct.pack(">I", zlib.crc32(body) & 0xFFFFFFFF) != crc:
        return None
    try:
        return body[_HEADER_BYTES:].decode("utf-8")  # strict: invalid UTF-8 is not a mark
    except UnicodeDecodeError:
        return None


# ------------------------------------------------------- leak-trace payload ---

def _reject_duplicate_keys(pairs):
    keys = [key for key, _ in pairs]
    if len(keys) != len(set(keys)):
        raise ValueError("duplicate key")
    return dict(pairs)


def _canonical(link_public_id, recipient):
    return json.dumps(
        {"v": TRACE_VERSION, "link": link_public_id, "recipient": recipient},
        separators=(",", ":"), ensure_ascii=False,
    )


def _valid_link_id(value):
    return isinstance(value, str) and _LINK_ID.fullmatch(value) is not None


def _valid_recipient(value):
    return isinstance(value, str) and 1 <= len(value) <= MAX_RECIPIENT_CHARS


def build_trace_payload(link_public_id, recipient):
    """The compact JSON payload {"v":1,"link":"A7F3C2","recipient":"..."}.

    link_public_id must be six uppercase hex characters and recipient 1 to 60 characters
    (the values links.py already enforces). Anything else raises StegoError. No token,
    password, key, filename or IP address can be passed in: there is no parameter for one.
    """
    if not _valid_link_id(link_public_id):
        raise StegoError("link_public_id must be six uppercase hex characters")
    if not _valid_recipient(recipient):
        raise StegoError("recipient must be 1 to 60 characters")
    return _canonical(link_public_id, recipient)


def parse_trace_payload(text):
    """(link_public_id, recipient) for an exactly well-formed payload, else None.

    Strict on purpose: exactly the keys v, link and recipient, v equal to the integer 1,
    no duplicate keys, and the text must be byte-for-byte the canonical form that
    build_trace_payload produces (no extra spaces, no other key order).
    """
    if not isinstance(text, str):
        return None
    try:
        data = json.loads(text, object_pairs_hook=_reject_duplicate_keys)
    except (ValueError, RecursionError):
        return None
    if not isinstance(data, dict) or set(data) != {"v", "link", "recipient"}:
        return None
    if type(data["v"]) is not int or data["v"] != TRACE_VERSION:
        return None
    if not _valid_link_id(data["link"]) or not _valid_recipient(data["recipient"]):
        return None
    if _canonical(data["link"], data["recipient"]) != text:
        return None
    return data["link"], data["recipient"]
