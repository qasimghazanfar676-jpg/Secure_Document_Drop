import os
from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305
from dotenv import load_dotenv

load_dotenv()
NONCE_SIZE = 12
TAG_SIZE = 16


class CryptoError(Exception):
    pass


def _get_key() -> bytes:
    raw = os.environ.get("DOC_KEY")
    if not raw:
        raise CryptoError("DOC_KEY is not set")
    try:
        key = bytes.fromhex(raw)
    except ValueError:
        raise CryptoError("DOC_KEY must be hex")
    if len(key) != 32:
        raise CryptoError("DOC_KEY must be 32 bytes (64 hex characters)")
    return key


def encrypt_bytes(plaintext: bytes) -> bytes:
    nonce = os.urandom(NONCE_SIZE)          # fresh nonce every time
    ct = ChaCha20Poly1305(_get_key()).encrypt(nonce, plaintext, None)
    return nonce + ct


def decrypt_bytes(blob: bytes) -> bytes:
    if len(blob) < NONCE_SIZE + TAG_SIZE:
        raise CryptoError("Encrypted data is too short")
    nonce, ct = blob[:NONCE_SIZE], blob[NONCE_SIZE:]
    try:
        return ChaCha20Poly1305(_get_key()).decrypt(nonce, ct, None)
    except InvalidTag:
        raise CryptoError("Decryption failed: wrong key or tampered file")