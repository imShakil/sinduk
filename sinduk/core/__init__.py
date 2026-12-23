"""Core cryptographic and bundle primitives for sinduk (no UI, CLI, or network dependencies)."""

from .crypto import (
    PBKDF2_ITERATIONS,
    X25519_WRAP_PREFIX,
    derive_fernet_key,
    derive_fernet,
    wrap_vault_key_for_public_key,
    unwrap_vault_key_with_private_key,
    generate_vault_aead_key,
    build_record_aad,
    encrypt_record_aead,
    decrypt_record_aead,
)
from .bundle import (
    BUNDLE_MAGIC,
    BUNDLE_SALT_SIZE,
    encode_bundle,
    decode_bundle,
)
from .identity import (
    PublicIdentity,
    encode_sinduk_id,
    decode_sinduk_id,
    compute_safety_code,
    generate_device_identity,
    load_device_keys,
)
from .membership import (
    MembershipError,
    ForkError,
    MembershipState,
    create_signed_op,
    replay_membership_log,
    materialize_members_db,
)

__all__ = [
    "PBKDF2_ITERATIONS",
    "X25519_WRAP_PREFIX",
    "derive_fernet_key",
    "derive_fernet",
    "wrap_vault_key_for_public_key",
    "unwrap_vault_key_with_private_key",
    "generate_vault_aead_key",
    "build_record_aad",
    "encrypt_record_aead",
    "decrypt_record_aead",
    "BUNDLE_MAGIC",
    "BUNDLE_SALT_SIZE",
    "encode_bundle",
    "decode_bundle",
    "PublicIdentity",
    "encode_sinduk_id",
    "decode_sinduk_id",
    "compute_safety_code",
    "generate_device_identity",
    "load_device_keys",
    "MembershipError",
    "ForkError",
    "MembershipState",
    "create_signed_op",
    "replay_membership_log",
    "materialize_members_db",
]
