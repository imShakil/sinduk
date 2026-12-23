"""Optional OS keychain unlock cache for sinduk (macOS Keychain, Windows Credential Manager, Linux Secret Service)."""

import json
import re
import time
from typing import Optional
from .log import get_logger

logger = get_logger("sinduk.keychain")

KEYCHAIN_SERVICE = "sinduk"
KEYCHAIN_ACCOUNT = "master_key_cache"

_DURATION_RE = re.compile(r"^(\d+)([smhd])?$")
_UNIT_SECONDS = {
    "": 1,
    "s": 1,
    "m": 60,
    "h": 3600,
    "d": 86400,
}


def parse_duration(spec: str) -> int:
    """Parse a duration string such as '30m', '1h', '2d', or '300' into seconds."""
    cleaned = (spec or "").strip().lower()
    match = _DURATION_RE.match(cleaned)
    if not match:
        raise ValueError(f"Invalid duration '{spec}'. Use e.g. '30m', '1h', '2d', or seconds.")
    amount = int(match.group(1))
    unit = match.group(2) or ""
    seconds = amount * _UNIT_SECONDS[unit]
    if seconds <= 0:
        raise ValueError("Duration must be greater than zero.")
    return seconds


def _get_keyring():
    try:
        import keyring  # type: ignore

        return keyring
    except ImportError:
        return None


def store_cached_key(fernet_key: bytes, ttl_seconds: int) -> None:
    """Store a derived Fernet key in the OS keychain with an expiration timestamp."""
    if ttl_seconds <= 0:
        raise ValueError("ttl_seconds must be positive")
    kr = _get_keyring()
    if kr is None:
        raise RuntimeError("The 'keyring' package is required for --remember.")
    payload = json.dumps(
        {
            "key": fernet_key.decode("ascii"),
            "expires_at": int(time.time()) + ttl_seconds,
        }
    )
    kr.set_password(KEYCHAIN_SERVICE, KEYCHAIN_ACCOUNT, payload)


def load_cached_key() -> Optional[bytes]:
    """Load the cached derived Fernet key from the OS keychain if present and unexpired."""
    kr = _get_keyring()
    if kr is None:
        return None
    try:
        raw = kr.get_password(KEYCHAIN_SERVICE, KEYCHAIN_ACCOUNT)
    except Exception as e:
        logger.debug(f"Keychain read failed: {e}")
        return None
    if not raw:
        return None

    try:
        data = json.loads(raw)
        expires_at = int(data.get("expires_at", 0))
        key_str = data.get("key", "")
        if not key_str or time.time() >= expires_at:
            clear_cached_key()
            return None
        return key_str.encode("ascii")
    except (ValueError, TypeError):
        clear_cached_key()
        return None


def clear_cached_key() -> bool:
    """Remove any cached master key from the OS keychain. Returns True if cleared."""
    kr = _get_keyring()
    if kr is None:
        return False
    try:
        existing = kr.get_password(KEYCHAIN_SERVICE, KEYCHAIN_ACCOUNT)
        if existing is None:
            return False
        kr.delete_password(KEYCHAIN_SERVICE, KEYCHAIN_ACCOUNT)
        return True
    except Exception as e:
        logger.debug(f"Keychain clear skipped: {e}")
        return False
