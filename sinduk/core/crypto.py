"""Pure cryptographic primitives for sinduk (no Click, Flask, or network imports)."""

import base64
import json
import os
from cryptography.fernet import Fernet
from cryptography.hazmat.backends import default_backend
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import x25519
from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305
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


# ----------------------------------------------------------------------
# AEAD Record Encryption (ChaCha20-Poly1305 + Associated Data)
# ----------------------------------------------------------------------


def generate_vault_aead_key() -> bytes:
    """Generate a 32-byte symmetric key for ChaCha20-Poly1305 vault records."""
    return ChaCha20Poly1305.generate_key()


def build_record_aad(vault_id: str, record_id: str, rev: int, key_epoch: int) -> bytes:
    """Build deterministic associated data binding ciphertext to vault, record, rev, and epoch."""
    return f"{vault_id}|{record_id}|{rev}|{key_epoch}".encode("utf-8")


def encrypt_record_aead(
    key: bytes,
    vault_id: str,
    record_id: str,
    rev: int,
    key_epoch: int,
    label: str,
    secret_type: str,
    value: str,
    nonce: bytes | None = None,
) -> tuple[str, str]:
    """Encrypt label, type, and value with ChaCha20-Poly1305 and AAD. Returns (ct_b64, nonce_b64)."""
    aead = ChaCha20Poly1305(key)
    nonce_bytes = nonce if nonce is not None else os.urandom(12)
    aad = build_record_aad(vault_id, record_id, rev, key_epoch)
    plaintext = json.dumps(
        {"label": label, "type": secret_type, "value": value},
        separators=(",", ":"),
        ensure_ascii=False,
    ).encode("utf-8")
    ct = aead.encrypt(nonce_bytes, plaintext, aad)
    return (
        base64.urlsafe_b64encode(ct).decode("ascii").rstrip("="),
        base64.urlsafe_b64encode(nonce_bytes).decode("ascii").rstrip("="),
    )


def _b64u_pad_decode(text: str) -> bytes:
    pad = len(text) % 4
    if pad:
        text += "=" * (4 - pad)
    return base64.urlsafe_b64decode(text.encode("ascii"))


def decrypt_record_aead(
    key: bytes,
    vault_id: str,
    record_id: str,
    rev: int,
    key_epoch: int,
    ciphertext_b64: str,
    nonce_b64: str,
) -> dict[str, str]:
    """Decrypt and authenticate a record ciphertext + nonce against its AAD."""
    aead = ChaCha20Poly1305(key)
    aad = build_record_aad(vault_id, record_id, rev, key_epoch)
    ct = _b64u_pad_decode(ciphertext_b64)
    nonce_bytes = _b64u_pad_decode(nonce_b64)
    plaintext = aead.decrypt(nonce_bytes, ct, aad)
    return json.loads(plaintext.decode("utf-8"))
