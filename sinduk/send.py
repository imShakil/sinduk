"""Zero-knowledge ephemeral secret sharing (`sinduk send`) with URL #fragment AES-256-GCM encryption."""

from __future__ import annotations

import base64
import json
import os
from typing import Any
from urllib.parse import urlparse

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

SEND_AAD = b"sinduk-send-v1"
SEND_KEY_BYTES = 32
SEND_NONCE_BYTES = 12


def _b64u_encode(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=")


def _b64u_decode(text: str) -> bytes:
    clean = (text or "").strip()
    pad = (-len(clean)) % 4
    if pad:
        clean += "=" * pad
    return base64.urlsafe_b64decode(clean.encode("ascii"))


def encrypt_send_payload(text: str, name: str = "") -> dict[str, str]:
    """Encrypt secret text locally with a random 256-bit key (never sent to the relay)."""
    if text is None or text == "":
        raise ValueError("Secret text to share cannot be empty.")
    raw_key = os.urandom(SEND_KEY_BYTES)
    nonce = os.urandom(SEND_NONCE_BYTES)
    plaintext = json.dumps(
        {"text": str(text), "name": (name or "").strip()},
        separators=(",", ":"),
        ensure_ascii=False,
    ).encode("utf-8")
    ct = AESGCM(raw_key).encrypt(nonce, plaintext, SEND_AAD)
    return {
        "key_b64": _b64u_encode(raw_key),
        "ciphertext": _b64u_encode(ct),
        "nonce": _b64u_encode(nonce),
    }


def decrypt_send_payload(ciphertext_b64: str, nonce_b64: str, key_b64: str) -> dict[str, Any]:
    """Decrypt a Send payload locally using the key from the URL #fragment."""
    try:
        key = _b64u_decode(key_b64)
        nonce = _b64u_decode(nonce_b64)
        ct = _b64u_decode(ciphertext_b64)
    except Exception as exc:
        raise ValueError("Invalid key or malformed Send encoding.") from exc
    if len(key) != SEND_KEY_BYTES or len(nonce) != SEND_NONCE_BYTES:
        raise ValueError("Invalid Send key or nonce length.")
    try:
        plaintext = AESGCM(key).decrypt(nonce, ct, SEND_AAD)
        obj = json.loads(plaintext.decode("utf-8"))
    except (InvalidTag, ValueError) as exc:
        raise ValueError("Failed to decrypt Send payload: wrong key or corrupted ciphertext.") from exc
    if not isinstance(obj, dict) or "text" not in obj:
        raise ValueError("Malformed decrypted Send payload.")
    return obj


def build_send_url(server_url: str, send_id: str, key_b64: str) -> str:
    """Build shareable URL placing the decryption key exclusively inside the URL #fragment."""
    base = server_url.rstrip("/")
    return f"{base}/send/{send_id}#{key_b64}"


def parse_send_url(raw_url: str) -> tuple[str, str, str]:
    """Extract (server_base_url, send_id, key_b64) from a Send share URL."""
    parsed = urlparse((raw_url or "").strip())
    if parsed.scheme not in ("http", "https") or not parsed.netloc or not parsed.fragment:
        raise ValueError("Send URL must include http(s)://host/send/<id>#<key>.")
    parts = [p for p in parsed.path.split("/") if p]
    if len(parts) < 2 or parts[-2] != "send":
        raise ValueError("Invalid Send URL path (expected /send/<id>).")
    send_id = parts[-1]
    prefix_parts = parts[:-2]
    prefix_path = ("/" + "/".join(prefix_parts)) if prefix_parts else ""
    base_url = f"{parsed.scheme}://{parsed.netloc}{prefix_path}"
    return base_url, send_id, parsed.fragment
