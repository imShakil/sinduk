"""Pure cryptographic primitives for sinduk (no Click, Flask, or network imports)."""

import base64
from cryptography.fernet import Fernet
from cryptography.hazmat.backends import default_backend
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import x25519
from cryptography.hazmat.primitives.kdf.argon2 import Argon2id
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC

PBKDF2_ITERATIONS = 390000
ARGON2_ITERATIONS = 3
ARGON2_LANES = 4
ARGON2_MEMORY_COST = 65536
X25519_WRAP_PREFIX = b"X25519:"
X25519_WRAP_INFO = b"sinduk-vault-wrap"


def default_argon2id_params() -> dict:
    """Return default Argon2id KDF parameters."""
    return {
        "kdf": "argon2id",
        "iterations": ARGON2_ITERATIONS,
        "lanes": ARGON2_LANES,
        "memory_cost": ARGON2_MEMORY_COST,
    }


def derive_argon2id_fernet_key(
    password: str,
    salt: bytes,
    iterations: int = ARGON2_ITERATIONS,
    lanes: int = ARGON2_LANES,
    memory_cost: int = ARGON2_MEMORY_COST,
) -> bytes:
    """Derive a URL-safe base64 32-byte Fernet key using Argon2id."""
    kdf = Argon2id(
        salt=salt,
        length=32,
        iterations=iterations,
        lanes=lanes,
        memory_cost=memory_cost,
    )
    return base64.urlsafe_b64encode(kdf.derive(password.encode()))


def derive_fernet_key(password: str, salt: bytes, iterations: int = PBKDF2_ITERATIONS) -> bytes:
    """Derive a URL-safe base64 32-byte Fernet key using PBKDF2-HMAC-SHA256."""
    kdf = PBKDF2HMAC(
        algorithm=hashes.SHA256(),
        length=32,
        salt=salt,
        iterations=iterations,
        backend=default_backend(),
    )
    return base64.urlsafe_b64encode(kdf.derive(password.encode()))


def derive_fernet(password: str, salt: bytes, iterations: int = PBKDF2_ITERATIONS) -> Fernet:
    """Derive a Fernet instance from a password and salt using PBKDF2."""
    return Fernet(derive_fernet_key(password, salt, iterations=iterations))


def derive_fernet_from_kdf(password: str, salt: bytes, kdf_meta: dict | None = None) -> Fernet:
    """Derive a Fernet instance using the KDF specified in kdf_meta (Argon2id or PBKDF2)."""
    meta = kdf_meta or {"kdf": "pbkdf2", "iterations": PBKDF2_ITERATIONS}
    kdf_name = meta.get("kdf", "pbkdf2")
    if kdf_name == "argon2id":
        key = derive_argon2id_fernet_key(
            password,
            salt,
            iterations=int(meta.get("iterations", ARGON2_ITERATIONS)),
            lanes=int(meta.get("lanes", ARGON2_LANES)),
            memory_cost=int(meta.get("memory_cost", ARGON2_MEMORY_COST)),
        )
        return Fernet(key)
    if kdf_name == "pbkdf2":
        return derive_fernet(password, salt, iterations=int(meta.get("iterations", PBKDF2_ITERATIONS)))
    raise ValueError(f"Unsupported KDF: {kdf_name}")


def wrap_vault_key_for_public_key(
    raw_vault_key: bytes,
    recipient_pub: x25519.X25519PublicKey,
    ephemeral_priv: x25519.X25519PrivateKey | None = None,
) -> bytes:
    """
    Wrap a 32-byte symmetric vault key for a recipient's X25519 public key.

    Uses ephemeral ECDH key agreement, derives an encryption key with HKDF-SHA256,
    and encrypts the vault key with Fernet.
    """
    eph_priv = ephemeral_priv or x25519.X25519PrivateKey.generate()
    eph_pub_bytes = eph_priv.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    shared = eph_priv.exchange(recipient_pub)
    derived = HKDF(
        algorithm=hashes.SHA256(),
        length=32,
        salt=None,
        info=X25519_WRAP_INFO,
        backend=default_backend(),
    ).derive(shared)
    wrap_fernet = Fernet(base64.urlsafe_b64encode(derived))
    ciphertext = wrap_fernet.encrypt(raw_vault_key)
    return X25519_WRAP_PREFIX + eph_pub_bytes + ciphertext


def unwrap_vault_key_with_private_key(wrapped_blob: bytes, recipient_priv: x25519.X25519PrivateKey) -> bytes:
    """Unwrap a symmetric vault key using the recipient's X25519 private key."""
    if not wrapped_blob.startswith(X25519_WRAP_PREFIX):
        raise ValueError("Invalid asymmetric wrapped key format")
    prefix_len = len(X25519_WRAP_PREFIX)
    eph_pub_bytes = wrapped_blob[prefix_len : prefix_len + 32]
    ciphertext = wrapped_blob[prefix_len + 32 :]
    eph_pub = x25519.X25519PublicKey.from_public_bytes(eph_pub_bytes)
    shared = recipient_priv.exchange(eph_pub)
    derived = HKDF(
        algorithm=hashes.SHA256(),
        length=32,
        salt=None,
        info=X25519_WRAP_INFO,
        backend=default_backend(),
    ).derive(shared)
    wrap_fernet = Fernet(base64.urlsafe_b64encode(derived))
    return wrap_fernet.decrypt(ciphertext)
