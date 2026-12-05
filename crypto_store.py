"""Encrypted document storage (Person 2).

Public interface (agreed contract):
    save_encrypted(data: bytes) -> str       returns the random stored_name
    load_decrypted(stored_name: str) -> bytes
    delete_file(stored_name: str) -> bool
    TamperedFileError                         raised when a file fails authentication

Design:
    * ChaCha20-Poly1305 (authenticated encryption) with a 256-bit key from DOC_KEY.
    * A fresh random 96-bit nonce is generated for every file.
    * The stored filename is used as Associated Authenticated Data (AAD), so an
      encrypted file copied or renamed to another stored_name fails to decrypt.
    * Files are stored under random names (32 hex chars + ".bin"). The user's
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

_STORED_NAME_RE = re.compile(r"^[0-9a-f]{32}\.bin$")
_PROJECT_ROOT = Path(__file__).resolve().parent


class TamperedFileError(Exception):
    """The stored file is corrupt, truncated, swapped or was encrypted with another key."""


class CryptoConfigError(RuntimeError):
    """DOC_KEY is missing or malformed (a configuration problem, not tampering)."""


def _get_key() -> bytes:
    raw = os.environ.get("DOC_KEY", "").strip()
    if not raw:
        raise CryptoConfigError("DOC_KEY is not set")
    try:
        key = bytes.fromhex(raw)
    except ValueError:
        raise CryptoConfigError("DOC_KEY must be a hexadecimal string") from None
    if len(key) != KEY_SIZE:
        raise CryptoConfigError("DOC_KEY must be 32 bytes (64 hex characters)")
    return key


def _upload_dir() -> Path:
    # Read at call time so tests can point this at a temporary folder.
    configured = os.environ.get("UPLOAD_DIR")
    folder = Path(configured) if configured else _PROJECT_ROOT / "instance" / "uploads"
    folder.mkdir(parents=True, exist_ok=True)
    return folder


def _path_for(stored_name: str) -> Path:
    # Strict allow-list: blocks path traversal such as "../../app.py".
    if not isinstance(stored_name, str) or not _STORED_NAME_RE.match(stored_name):
        raise ValueError("Invalid stored_name")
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
            with open(path, "xb") as f:  # "x" refuses to overwrite an existing file
                f.write(blob)
        except FileExistsError:
            continue  # astronomically unlikely name collision: try another name
        except Exception:
            path.unlink(missing_ok=True)
            raise
        return stored_name


def load_decrypted(stored_name: str) -> bytes:
    """Read, authenticate and decrypt a stored file. Plaintext stays in memory.

    Raises:
        ValueError: stored_name has an invalid format.
        FileNotFoundError: no such file.
        TamperedFileError: authentication failed.
    """
    path = _path_for(stored_name)
    blob = path.read_bytes()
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


def delete_file(stored_name: str) -> bool:
    """Delete a stored file. Returns True if it existed, False if it was already gone."""
    path = _path_for(stored_name)
    try:
        path.unlink()
        return True
    except FileNotFoundError:
        return False
