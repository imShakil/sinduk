"""Encrypted bundle encode/decode primitives for sinduk (no Click, Flask, or network imports)."""

import os
from .crypto import derive_fernet

BUNDLE_MAGIC = b"SINDUK1"
BUNDLE_SALT_SIZE = 16


def encode_bundle(payload: bytes, password: str, salt: bytes | None = None) -> bytes:
    """Encrypt a payload with a password-derived key and prepend SINDUK1 magic + salt."""
    bundle_salt = salt if salt is not None else os.urandom(BUNDLE_SALT_SIZE)
    bundle_fernet = derive_fernet(password, bundle_salt)
    encrypted = bundle_fernet.encrypt(payload)
    return BUNDLE_MAGIC + bundle_salt + encrypted


def decode_bundle(blob: bytes, password: str, fallback_salt: bytes | None = None) -> bytes:
    """Decrypt a SINDUK1 bundle (or legacy raw Fernet blob using fallback_salt)."""
    if blob.startswith(BUNDLE_MAGIC) and len(blob) > len(BUNDLE_MAGIC) + BUNDLE_SALT_SIZE:
        salt = blob[len(BUNDLE_MAGIC) : len(BUNDLE_MAGIC) + BUNDLE_SALT_SIZE]
        ciphertext = blob[len(BUNDLE_MAGIC) + BUNDLE_SALT_SIZE :]
    else:
        if fallback_salt is None:
            raise ValueError("Invalid bundle format: missing SINDUK1 header and no fallback salt provided.")
        salt = fallback_salt
        ciphertext = blob

    bundle_fernet = derive_fernet(password, salt)
    try:
        return bundle_fernet.decrypt(ciphertext)
    except Exception as exc:
        raise ValueError("Wrong backup password or corrupted file.") from exc
