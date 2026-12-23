"""Core cryptographic and bundle primitives for sinduk (no UI, CLI, or network dependencies)."""

from .crypto import (
    PBKDF2_ITERATIONS,
    X25519_WRAP_PREFIX,
    derive_fernet_key,
    derive_fernet,
    wrap_vault_key_for_public_key,
    unwrap_vault_key_with_private_key,
)
from .bundle import (
    BUNDLE_MAGIC,
    BUNDLE_SALT_SIZE,
    encode_bundle,
    decode_bundle,
)

__all__ = [
    "PBKDF2_ITERATIONS",
    "X25519_WRAP_PREFIX",
    "derive_fernet_key",
    "derive_fernet",
    "wrap_vault_key_for_public_key",
    "unwrap_vault_key_with_private_key",
    "BUNDLE_MAGIC",
    "BUNDLE_SALT_SIZE",
    "encode_bundle",
    "decode_bundle",
]
