"""Device and user cryptographic identity (Ed25519 signing + X25519 encryption)."""

import base64
import hashlib
import json
import time
from dataclasses import dataclass
from typing import Any, Optional
from cryptography.exceptions import InvalidSignature
from cryptography.fernet import Fernet
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ed25519, x25519

SINDUK_ID_PREFIX = "sinduk_id_"
USER_ID_PREFIX = "sdk_"
DEVICE_ID_PREFIX = "dev_"
_SAFETY_CONTEXT = b"sinduk-safety-v1"


def canonical_json(obj: Any) -> bytes:
    """Serialize obj deterministically for cryptographic hashing and signing."""
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def _b64u_encode(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=")


def _b64u_decode(text: str) -> bytes:
    pad = len(text) % 4
    if pad:
        text += "=" * (4 - pad)
    return base64.urlsafe_b64decode(text.encode("ascii"))


def derive_user_id(ed25519_pk_raw: bytes) -> str:
    """Derive a stable user_id fingerprint from a root Ed25519 public key."""
    digest = hashlib.sha256(ed25519_pk_raw).hexdigest()[:16]
    return f"{USER_ID_PREFIX}{digest}"


def derive_device_id(device_ed25519_pk_raw: bytes) -> str:
    """Derive a stable device_id fingerprint from a device Ed25519 public key."""
    digest = hashlib.sha256(device_ed25519_pk_raw).hexdigest()[:16]
    return f"{DEVICE_ID_PREFIX}{digest}"


def compute_safety_code(ed25519_pk_raw: bytes, x25519_pk_raw: bytes) -> str:
    """Compute a 30-digit Signal-style safety code from public keys."""
    digest = hashlib.sha256(_SAFETY_CONTEXT + ed25519_pk_raw + x25519_pk_raw).digest()
    groups = []
    for idx in range(6):
        chunk = int.from_bytes(digest[idx * 4 : (idx + 1) * 4], "big") % 100000
        groups.append(f"{chunk:05d}")
    return " ".join(groups)


@dataclass(frozen=True)
class PublicIdentity:
    user_id: str
    name: str
    ed25519_pk: bytes
    x25519_pk: bytes
    safety_code: str


def encode_sinduk_id(ed25519_pk_raw: bytes, x25519_pk_raw: bytes, name: str) -> str:
    """Encode public identity into a shareable 'sinduk_id_…' string."""
    if len(ed25519_pk_raw) != 32 or len(x25519_pk_raw) != 32:
        raise ValueError("Ed25519 and X25519 public keys must each be 32 raw bytes.")
    clean_name = name.strip()
    if not clean_name:
        raise ValueError("Display name cannot be empty.")
    payload = ed25519_pk_raw + x25519_pk_raw + clean_name.encode("utf-8")
    return SINDUK_ID_PREFIX + _b64u_encode(payload)


def decode_sinduk_id(token: str) -> PublicIdentity:
    """Decode and validate a 'sinduk_id_…' string."""
    clean = (token or "").strip()
    if not clean.startswith(SINDUK_ID_PREFIX):
        raise ValueError("Invalid sinduk ID format: missing 'sinduk_id_' prefix.")
    raw = _b64u_decode(clean[len(SINDUK_ID_PREFIX) :])
    if len(raw) <= 64:
        raise ValueError("Invalid sinduk ID payload: truncated keys or missing name.")
    ed_pk = raw[:32]
    x_pk = raw[32:64]
    name = raw[64:].decode("utf-8").strip()
    if not name:
        raise ValueError("Invalid sinduk ID payload: empty name.")
    return PublicIdentity(
        user_id=derive_user_id(ed_pk),
        name=name,
        ed25519_pk=ed_pk,
        x25519_pk=x_pk,
        safety_code=compute_safety_code(ed_pk, x_pk),
    )


def sign_bytes(ed_priv: ed25519.Ed25519PrivateKey, data: bytes) -> str:
    """Sign raw bytes with Ed25519 and return base64url signature."""
    return _b64u_encode(ed_priv.sign(data))


def verify_signature(ed_pk_raw: bytes, data: bytes, sig_b64: str) -> bool:
    """Verify an Ed25519 base64url signature against raw 32-byte public key."""
    try:
        pub = ed25519.Ed25519PublicKey.from_public_bytes(ed_pk_raw)
        pub.verify(_b64u_decode(sig_b64), data)
        return True
    except (InvalidSignature, ValueError):
        return False


def generate_device_identity(
    name: str,
    master_fernet: Fernet,
    idp_binding: Optional[dict] = None,
) -> dict:
    """Generate an Ed25519 + X25519 device identity encrypted under master_fernet."""
    ed_priv = ed25519.Ed25519PrivateKey.generate()
    x_priv = x25519.X25519PrivateKey.generate()

    ed_pk_raw = ed_priv.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    x_pk_raw = x_priv.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)

    ed_priv_raw = ed_priv.private_bytes(
        serialization.Encoding.Raw, serialization.PrivateFormat.Raw, serialization.NoEncryption()
    )
    x_priv_raw = x_priv.private_bytes(
        serialization.Encoding.Raw, serialization.PrivateFormat.Raw, serialization.NoEncryption()
    )

    user_id = derive_user_id(ed_pk_raw)
    device_id = derive_device_id(ed_pk_raw)
    sinduk_id = encode_sinduk_id(ed_pk_raw, x_pk_raw, name)
    safety_code = compute_safety_code(ed_pk_raw, x_pk_raw)

    record: dict[str, Any] = {
        "user_id": user_id,
        "device_id": device_id,
        "user_name": name.strip(),
        "ed25519_pk": _b64u_encode(ed_pk_raw),
        "x25519_pk": _b64u_encode(x_pk_raw),
        "encrypted_ed25519_sk": master_fernet.encrypt(ed_priv_raw).decode("ascii"),
        "encrypted_x25519_sk": master_fernet.encrypt(x_priv_raw).decode("ascii"),
        "sinduk_id": sinduk_id,
        "safety_code": safety_code,
        "created_at": int(time.time()),
    }
    if idp_binding is not None:
        binding_sig = sign_bytes(ed_priv, canonical_json(idp_binding))
        record["idp_binding"] = {**idp_binding, "sig": binding_sig}
    return record


def load_device_keys(
    identity: dict, master_fernet: Fernet
) -> tuple[ed25519.Ed25519PrivateKey, x25519.X25519PrivateKey]:
    """Decrypt Ed25519 and X25519 private keys from an identity dict using master_fernet."""
    ed_raw = master_fernet.decrypt(identity["encrypted_ed25519_sk"].encode("ascii"))
    x_raw = master_fernet.decrypt(identity["encrypted_x25519_sk"].encode("ascii"))
    return (
        ed25519.Ed25519PrivateKey.from_private_bytes(ed_raw),
        x25519.X25519PrivateKey.from_private_bytes(x_raw),
    )
