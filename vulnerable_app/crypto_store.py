"""Encrypted document storage (Person 2).

Public interface (agreed contract):
    save_encrypted(data: bytes) -> str       returns the random stored_name
    load_decrypted(stored_name: str) -> bytes
    delete_file(stored_name: str) -> None
    TamperedFileError                         raised if a file was changed or is missing

Design:
    * ChaCha20-Poly1305 (authenticated encryption) with a 256-bit key from DOC_KEY.
    * A fresh random 96-bit nonce is generated for every file.
    * The stored filename is used as Associated Authenticated Data (AAD), so an
      encrypted file copied or renamed to another stored_name fails to decrypt.
    * Files are written to uploads/ under random names (32 hex chars + ".bin"). The user's
      original filename is never used on disk.
    * Plaintext is only ever held in memory.

On-disk format: nonce (12 bytes) || ciphertext || Poly1305 tag (16 bytes)
"""

import os
import re
import secrets
from pathlib import Path

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305
from dotenv import load_dotenv

# Does not override variables that are already set (for example by tests).
load_dotenv()

NONCE_SIZE = 12
TAG_SIZE = 16
KEY_SIZE = 32

_STORED_NAME_RE = re.compile(r"[0-9a-f]{32}\.bin")
_DOC_KEY_RE = re.compile(r"[0-9a-fA-F]{64}")
_PROJECT_ROOT = Path(__file__).resolve().parent
DEFAULT_UPLOAD_DIR = _PROJECT_ROOT / "uploads"  # git-ignored, per the contract


class TamperedFileError(Exception):
    """The stored file was changed, truncated, swapped, is missing, or the name is invalid."""


class CryptoConfigError(RuntimeError):
    """DOC_KEY is missing or malformed (a configuration problem, not tampering)."""


def _get_key() -> bytes:
    raw = os.environ.get("DOC_KEY")
    if not raw:
        raise CryptoConfigError("DOC_KEY is not set")
    # Exactly 64 hex characters: no spaces, no prefix, no extra characters.
    if not _DOC_KEY_RE.fullmatch(raw):
        raise CryptoConfigError("DOC_KEY must be exactly 64 hexadecimal characters")
    return bytes.fromhex(raw)


def _upload_dir() -> Path:
    # Read at call time so tests can point this at a temporary folder.
    configured = os.environ.get("UPLOAD_DIR")
    folder = Path(configured) if configured else DEFAULT_UPLOAD_DIR
    folder.mkdir(parents=True, exist_ok=True)
    return folder


def _check_name(stored_name) -> None:
    # Strict allow-list: blocks path traversal such as "../../app.py".
    if not isinstance(stored_name, str) or not _STORED_NAME_RE.fullmatch(stored_name):
        raise ValueError("Invalid stored_name")


def _path_for(stored_name: str) -> Path:
    _check_name(stored_name)
    return _upload_dir() / stored_name


def save_encrypted(data: bytes) -> str:
    """Encrypt data and store it under a random name. Returns the stored_name."""
    if not isinstance(data, (bytes, bytearray)):
        raise TypeError("data must be bytes")
    cipher = ChaCha20Poly1305(_get_key())
    folder = _upload_dir()

    while True:
        stored_name = secrets.token_hex(16) + ".bin"
        path = folder / stored_name
        nonce = os.urandom(NONCE_SIZE)
        blob = nonce + cipher.encrypt(nonce, bytes(data), stored_name.encode("ascii"))
        try:
            f = open(path, "xb")  # "x" refuses to touch an existing file
        except FileExistsError:
            continue  # name collision (astronomically unlikely): try another name
        # From here on the file exists and was created by THIS call, so it is
        # the only file that may be removed if writing fails.
        try:
            with f:
                f.write(blob)
        except BaseException:
            path.unlink(missing_ok=True)
            raise
        return stored_name


def load_decrypted(stored_name: str) -> bytes:
    """Read, authenticate and decrypt a stored file. Plaintext stays in memory.

    Raises:
        TamperedFileError: file changed, swapped, truncated, missing, or the
            stored_name is not a valid random name. One exception, so callers
            can show a single generic error.
    """
    try:
        path = _path_for(stored_name)
    except ValueError:
        raise TamperedFileError("Invalid stored file name") from None
    try:
        blob = path.read_bytes()
    except FileNotFoundError:
        raise TamperedFileError("Stored file is missing") from None
    if len(blob) < NONCE_SIZE + TAG_SIZE:
        raise TamperedFileError("Encrypted file is too short")
    nonce, ciphertext = blob[:NONCE_SIZE], blob[NONCE_SIZE:]
    try:
        return ChaCha20Poly1305(_get_key()).decrypt(
            nonce, ciphertext, stored_name.encode("ascii")
        )
    except InvalidTag:
        raise TamperedFileError(
            "Authentication failed: file was modified, swapped or the key is wrong"
        ) from None


def delete_file(stored_name: str) -> None:
    """Delete a stored file. Deleting a file that is already gone is not an error.

    Raises:
        ValueError: stored_name is not a valid random name (never deletes outside uploads/).
    """
    _path_for(stored_name).unlink(missing_ok=True)
