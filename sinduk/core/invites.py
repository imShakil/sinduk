"""Join-request invite token encode/decode primitives (sinduk_inv_...)."""

from __future__ import annotations

import base64
import hashlib
import json
import secrets
import time
from dataclasses import dataclass

INVITE_PREFIX = "sinduk_inv_"
DEFAULT_INVITE_TTL_SECONDS = 24 * 3600


@dataclass(frozen=True)
class InvitePayload:
    """Decoded join-request invite payload (contains no vault keys)."""

    server_url: str
    vault_id: str
    invite_id: str
    secret: str
    inviter_fingerprint: str
    expires_at: int


def _b64u_encode(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _b64u_decode(text: str) -> bytes:
    padding = "=" * ((4 - len(text) % 4) % 4)
    return base64.urlsafe_b64decode(text + padding)


def generate_invite_secret() -> tuple[str, str]:
    """Return (raw_secret, sha256_hex_hash) for a one-time join-request invite."""
    raw_secret = secrets.token_urlsafe(24)
    secret_hash = hashlib.sha256(raw_secret.encode("utf-8")).hexdigest()
    return raw_secret, secret_hash


def encode_invite_token(
    server_url: str,
    vault_id: str,
    invite_id: str,
    secret: str,
    inviter_fingerprint: str,
    expires_at: int | None = None,
) -> str:
    """Encode an invite payload into a shareable `sinduk_inv_...` string (no vault key)."""
    exp = expires_at if expires_at is not None else int(time.time()) + DEFAULT_INVITE_TTL_SECONDS
    payload = {
        "v": 1,
        "server": server_url.rstrip("/"),
        "vault_id": vault_id,
        "invite_id": invite_id,
        "secret": secret,
        "fp": inviter_fingerprint,
        "exp": int(exp),
    }
    raw = json.dumps(payload, separators=(",", ":"), sort_keys=True).encode("utf-8")
    return INVITE_PREFIX + _b64u_encode(raw)


def decode_invite_token(token: str) -> InvitePayload:
    """Decode and validate a `sinduk_inv_...` token."""
    clean = (token or "").strip()
    if not clean.startswith(INVITE_PREFIX):
        raise ValueError("Invalid invite token: missing 'sinduk_inv_' prefix")

    try:
        raw = _b64u_decode(clean[len(INVITE_PREFIX) :])
        data = json.loads(raw.decode("utf-8"))
    except Exception as exc:
        raise ValueError("Malformed invite token payload") from exc

    required = ("server", "vault_id", "invite_id", "secret", "fp", "exp")
    if not isinstance(data, dict) or any(not data.get(k) for k in required):
        raise ValueError("Incomplete invite token payload")

    return InvitePayload(
        server_url=str(data["server"]).rstrip("/"),
        vault_id=str(data["vault_id"]),
        invite_id=str(data["invite_id"]),
        secret=str(data["secret"]),
        inviter_fingerprint=str(data["fp"]),
        expires_at=int(data["exp"]),
    )
