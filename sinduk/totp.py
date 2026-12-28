"""Pure-Python RFC 6238 TOTP generator and otpauth:// parser (zero runtime deps)."""

from __future__ import annotations

import base64
import hmac
import time
from dataclasses import dataclass
from typing import Any
from urllib.parse import parse_qs, quote, unquote, urlparse

DEFAULT_TOTP_DIGITS = 6
DEFAULT_TOTP_PERIOD = 30
DEFAULT_TOTP_ALGORITHM = "SHA1"

_DIGEST_ALGORITHMS = {
    "SHA1": "sha1",  # NOSONAR — RFC 6238 HMAC-SHA1 required for standard 2FA tokens
    "SHA256": "sha256",
    "SHA512": "sha512",
}


@dataclass(frozen=True)
class TOTPConfig:
    """Normalized configuration for generating RFC 6238 TOTP codes."""

    secret: str
    digits: int = DEFAULT_TOTP_DIGITS
    period: int = DEFAULT_TOTP_PERIOD
    algorithm: str = DEFAULT_TOTP_ALGORITHM
    issuer: str = ""
    account: str = ""


def _normalize_base32_secret(secret: str) -> str:
    """Normalize and validate a base32-encoded TOTP shared secret."""
    cleaned = "".join(ch for ch in (secret or "").strip() if ch not in (" ", "-", "\t", "\n", "\r")).upper()
    if not cleaned:
        raise ValueError("TOTP secret cannot be empty.")
    padding = (-len(cleaned)) % 8
    padded = cleaned + ("=" * padding)
    try:
        raw_bytes = base64.b32decode(padded, casefold=True)
    except ValueError as exc:
        raise ValueError("Invalid base32 TOTP secret.") from exc
    if not raw_bytes:
        raise ValueError("TOTP secret cannot be empty.")
    return cleaned


def _parse_int_param(params: dict[str, list[str]], key: str, default: int, allowed: set[int] | None = None) -> int:
    raw = (params.get(key) or [str(default)])[0].strip()
    try:
        val = int(raw)
    except ValueError as exc:
        raise ValueError(f"Invalid TOTP {key}: {raw}") from exc
    if allowed is not None and val not in allowed:
        raise ValueError(f"Unsupported TOTP {key}: {val}")
    if val <= 0:
        raise ValueError(f"TOTP {key} must be positive.")
    return val


def _parse_otpauth_uri(raw: str) -> TOTPConfig:
    parsed = urlparse(raw.strip())
    if parsed.scheme.lower() != "otpauth" or parsed.netloc.lower() != "totp":
        raise ValueError("Only otpauth://totp URIs are supported.")
    params = parse_qs(parsed.query, keep_blank_values=False)
    raw_secret = (params.get("secret") or [""])[0]
    secret = _normalize_base32_secret(raw_secret)
    digits = _parse_int_param(params, "digits", DEFAULT_TOTP_DIGITS, allowed={6, 8})
    period = _parse_int_param(params, "period", DEFAULT_TOTP_PERIOD)
    algorithm = (params.get("algorithm") or [DEFAULT_TOTP_ALGORITHM])[0].strip().upper()
    if algorithm not in _DIGEST_ALGORITHMS:
        raise ValueError(f"Unsupported TOTP algorithm: {algorithm}")

    path_label = unquote(parsed.path.lstrip("/"))
    issuer = (params.get("issuer") or [""])[0].strip()
    account = path_label
    if ":" in path_label:
        label_issuer, label_account = path_label.split(":", 1)
        if not issuer:
            issuer = label_issuer.strip()
        account = label_account.strip()

    return TOTPConfig(
        secret=secret,
        digits=digits,
        period=period,
        algorithm=algorithm,
        issuer=issuer,
        account=account,
    )


def parse_totp_input(raw: str) -> TOTPConfig:
    """Parse either an otpauth://totp/... URI or a raw base32 secret string."""
    text = (raw or "").strip()
    if not text:
        raise ValueError("TOTP seed cannot be empty.")
    if text.lower().startswith("otpauth://"):
        return _parse_otpauth_uri(text)
    return TOTPConfig(secret=_normalize_base32_secret(text))


def is_valid_totp_input(raw: str) -> bool:
    """Return True when raw parses cleanly as a TOTP secret or otpauth URI."""
    try:
        parse_totp_input(raw)
        return True
    except ValueError:
        return False


def format_otpauth_uri(config: TOTPConfig, label: str = "") -> str:
    """Serialize a TOTPConfig back into a canonical otpauth://totp URI."""
    account = config.account or label or "account"
    path = f"{quote(config.issuer)}:{quote(account)}" if config.issuer else quote(account)
    query = [
        f"secret={quote(config.secret)}",
        f"digits={config.digits}",
        f"period={config.period}",
        f"algorithm={config.algorithm}",
    ]
    if config.issuer:
        query.append(f"issuer={quote(config.issuer)}")
    return f"otpauth://totp/{path}?{'&'.join(query)}"


def generate_totp(raw_or_config: str | TOTPConfig, for_time: int | float | None = None) -> dict[str, Any]:
    """Generate the current RFC 6238 TOTP code and timing metadata."""
    cfg = raw_or_config if isinstance(raw_or_config, TOTPConfig) else parse_totp_input(raw_or_config)
    now = int(time.time()) if for_time is None else int(for_time)
    if now < 0:
        raise ValueError("Timestamp cannot be negative.")

    counter = now // cfg.period
    remaining = cfg.period - (now % cfg.period)
    padding = (-len(cfg.secret)) % 8
    key = base64.b32decode(cfg.secret + ("=" * padding), casefold=True)
    digestmod = _DIGEST_ALGORITHMS[cfg.algorithm]

    mac = hmac.new(key, counter.to_bytes(8, "big"), digestmod).digest()
    offset = mac[-1] & 0x0F
    code_int = int.from_bytes(mac[offset : offset + 4], "big") & 0x7FFFFFFF
    code = f"{code_int % (10 ** cfg.digits):0{cfg.digits}d}"
    return {
        "code": code,
        "remaining": remaining,
        "period": cfg.period,
        "digits": cfg.digits,
        "algorithm": cfg.algorithm,
        "issuer": cfg.issuer,
        "account": cfg.account,
    }


def extract_totp_seed(parsed_payload: Any) -> str:
    """Extract a TOTP seed/URI from a parsed secret payload dict if present."""
    if isinstance(parsed_payload, dict):
        return str(parsed_payload.get("totp") or "").strip()
    return ""
