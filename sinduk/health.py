"""Passphrase generation, vault health auditing, and opt-in HIBP k-anonymity checks."""

from __future__ import annotations

import datetime
import hashlib
import secrets
from typing import Any, Callable, Iterable

from .strength import StrengthLabel, evaluate

HIBP_RANGE_URL = "https://api.pwnedpasswords.com/range/"
EXPIRING_SOON_SECONDS = 30 * 86400
_MIN_PASSPHRASE_WORDS = 3
_MAX_PASSPHRASE_WORDS = 20
_K_COUNT = "count"
_K_SECRET_TYPE = "secret_type"
_K_EXPIRES_AT = "expires_at"

# 256 distinct, easy-to-type lowercase English words for Diceware-style passphrases.
_WORDLIST: tuple[str, ...] = (
    "acorn",
    "agate",
    "alder",
    "amber",
    "anchor",
    "anise",
    "apple",
    "apron",
    "arbor",
    "arena",
    "armor",
    "arrow",
    "aspen",
    "atlas",
    "attic",
    "audio",
    "azure",
    "badge",
    "bagel",
    "balsa",
    "bamboo",
    "banjo",
    "baron",
    "basalt",
    "basil",
    "basin",
    "batch",
    "baton",
    "beacon",
    "beaver",
    "beech",
    "berry",
    "bevel",
    "bison",
    "blade",
    "blaze",
    "bloom",
    "bluff",
    "board",
    "bonnet",
    "bonus",
    "boots",
    "bound",
    "boxer",
    "brace",
    "braid",
    "brake",
    "branch",
    "brass",
    "brave",
    "bread",
    "brick",
    "bride",
    "brief",
    "brine",
    "brisk",
    "broad",
    "brook",
    "broom",
    "brush",
    "bucket",
    "buddy",
    "bugle",
    "build",
    "bulge",
    "cabin",
    "cable",
    "cacao",
    "cache",
    "cactus",
    "caddy",
    "cadet",
    "camel",
    "cameo",
    "canal",
    "candy",
    "canoe",
    "canon",
    "canyon",
    "caper",
    "cargo",
    "carob",
    "carol",
    "carry",
    "carve",
    "cedar",
    "cello",
    "chafe",
    "chain",
    "chair",
    "chalk",
    "champ",
    "chant",
    "charm",
    "chart",
    "chase",
    "cheap",
    "check",
    "cheek",
    "cheer",
    "chess",
    "chest",
    "chick",
    "chief",
    "child",
    "chili",
    "chime",
    "china",
    "chirp",
    "chord",
    "chore",
    "cider",
    "cigar",
    "cinch",
    "circa",
    "civic",
    "civil",
    "claim",
    "clamp",
    "clang",
    "clasp",
    "clean",
    "clear",
    "clerk",
    "click",
    "cliff",
    "climb",
    "cling",
    "cloak",
    "clock",
    "clone",
    "close",
    "cloth",
    "cloud",
    "clove",
    "clown",
    "coach",
    "coast",
    "cobra",
    "cocoa",
    "comet",
    "comic",
    "comma",
    "conch",
    "coral",
    "cornet",
    "costume",
    "couch",
    "cough",
    "count",
    "court",
    "cover",
    "craft",
    "crane",
    "crate",
    "craze",
    "creek",
    "creed",
    "crest",
    "crisp",
    "crook",
    "cross",
    "crowd",
    "crown",
    "crude",
    "cruet",
    "crumb",
    "crush",
    "crust",
    "crypt",
    "cubic",
    "curry",
    "curve",
    "cycle",
    "cypress",
    "dagger",
    "dairy",
    "daisy",
    "dance",
    "dandy",
    "datum",
    "dawn",
    "dealt",
    "decal",
    "decay",
    "decor",
    "decoy",
    "delta",
    "delve",
    "demon",
    "denim",
    "dense",
    "depot",
    "depth",
    "derby",
    "desk",
    "dial",
    "diary",
    "dice",
    "diner",
    "dingo",
    "disco",
    "ditch",
    "diver",
    "dizzy",
    "dodge",
    "donor",
    "donut",
    "doubt",
    "dough",
    "dowel",
    "dozen",
    "draft",
    "drain",
    "drake",
    "drama",
    "drape",
    "drawl",
    "drawn",
    "dream",
    "dress",
    "drift",
    "drill",
    "drink",
    "drive",
    "drone",
    "drool",
    "drove",
    "druid",
    "drum",
    "dryer",
    "ducat",
    "duchy",
    "duck",
    "duet",
    "dune",
    "duvet",
    "dwarf",
    "dwell",
    "eagle",
    "easel",
    "ebony",
    "eclat",
    "eddy",
    "edged",
    "edict",
    "eerie",
    "eight",
    "elbow",
    "elder",
    "elect",
    "elfin",
    "elite",
    "elope",
    "elude",
    "ember",
    "emcee",
    "emery",
    "emoji",
    "emote",
    "empty",
    "enact",
    "endow",
    "envoy",
)


def generate_passphrase(
    words: int = 5,
    separator: str = "-",
    capitalize: bool = False,
    include_number: bool = False,
) -> str:
    """Generate a Diceware-style passphrase using cryptographically random word selection."""
    if words < _MIN_PASSPHRASE_WORDS or words > _MAX_PASSPHRASE_WORDS:
        raise ValueError(f"Passphrase word count must be between {_MIN_PASSPHRASE_WORDS} and {_MAX_PASSPHRASE_WORDS}.")
    sep = "-" if separator is None else separator
    chosen = [secrets.choice(_WORDLIST) for _ in range(words)]
    if capitalize:
        chosen = [word.capitalize() for word in chosen]
    if include_number and chosen:
        chosen[-1] = f"{chosen[-1]}{secrets.randbelow(90) + 10}"
    return sep.join(chosen)


def _parse_relative_expiry(text: str, now: int | None) -> int | None:
    unit_multipliers = {"h": 3600, "d": 86400, "w": 7 * 86400, "y": 365 * 86400}
    unit = text[-1].lower()
    if len(text) <= 1 or unit not in unit_multipliers or not text[:-1].isdigit():
        return None
    amount = int(text[:-1])
    if amount <= 0:
        raise ValueError("Expiration duration must be positive.")
    base_now = int(datetime.datetime.now(datetime.timezone.utc).timestamp()) if now is None else now
    return base_now + amount * unit_multipliers[unit]


def _parse_iso_expiry(text: str, raw: Any) -> int:
    try:
        parsed_dt = datetime.datetime.fromisoformat(text.replace("Z", "+00:00"))
    except ValueError as exc:
        raise ValueError(f"Invalid expiration format '{raw}'. Use YYYY-MM-DD, ISO-8601, or e.g. 90d.") from exc
    if len(text) == 10 and "T" not in text and " " not in text:
        parsed_dt = parsed_dt.replace(hour=23, minute=59, second=59)
    if parsed_dt.tzinfo is None:
        parsed_dt = parsed_dt.replace(tzinfo=datetime.timezone.utc)
    return int(parsed_dt.timestamp())


def parse_expiry_input(raw: Any, now: int | None = None) -> int | None:
    """Parse an expiry date/timestamp/duration string into a UNIX epoch integer."""
    if raw is None or raw == "":
        return None
    if isinstance(raw, (int, float)):
        ts = int(raw)
        if ts <= 0:
            raise ValueError("Expiration timestamp must be positive.")
        return ts

    text = str(raw).strip()
    if not text:
        return None
    if text.isdigit():
        return int(text)

    relative = _parse_relative_expiry(text, now)
    if relative is not None:
        return relative
    return _parse_iso_expiry(text, raw)


def hibp_pwned_count(
    secret: str,
    http_get: Callable[..., Any] | None = None,
    timeout: int = 10,
) -> int:
    """Check HIBP k-anonymity range API using only the first 5 hex chars of SHA-1."""
    if not secret:
        return 0
    digest = hashlib.sha1(secret.encode("utf-8"), usedforsecurity=False).hexdigest().upper()
    prefix, suffix = digest[:5], digest[5:]

    getter = http_get
    if getter is None:
        import requests

        getter = requests.get

    response = getter(
        f"{HIBP_RANGE_URL}{prefix}",
        headers={"Add-Padding": "true", "User-Agent": "sinduk-vault-health"},
        timeout=timeout,
    )
    response.raise_for_status()

    for line in response.text.splitlines():
        line_suffix, sep, count_str = line.strip().partition(":")
        if sep and line_suffix.upper() == suffix:
            try:
                return int(count_str)
            except ValueError:
                return 1
    return 0


def _summarize_entry_meta(item: dict[str, Any]) -> dict[str, Any]:
    return {
        "id": item.get("id", ""),
        "label": item.get("label", ""),
        _K_SECRET_TYPE: item.get(_K_SECRET_TYPE, "password"),
        "source": item.get("source", "personal"),
        "folder": item.get("folder", ""),
    }


def _audit_single_item(
    item: dict[str, Any],
    now_ts: int,
    weak: list[dict[str, Any]],
    expired: list[dict[str, Any]],
    expiring_soon: list[dict[str, Any]],
    needs_rotation: list[dict[str, Any]],
    by_digest: dict[str, list[dict[str, Any]]],
    unique_secrets: dict[str, str],
) -> bool:
    """Evaluate strength, expiry, rotation, and reuse fingerprint for one vault item."""
    meta = _summarize_entry_meta(item)
    stype = meta[_K_SECRET_TYPE]
    secret_val = str(item.get("secret") or "")

    expires_at = item.get(_K_EXPIRES_AT)
    if isinstance(expires_at, (int, float)) and expires_at > 0:
        exp_ts = int(expires_at)
        if exp_ts <= now_ts:
            expired.append({**meta, _K_EXPIRES_AT: exp_ts})
        elif exp_ts - now_ts <= EXPIRING_SOON_SECONDS:
            days_left = max(1, (exp_ts - now_ts + 86399) // 86400)
            expiring_soon.append({**meta, _K_EXPIRES_AT: exp_ts, "days_left": days_left})

    if item.get("needs_rotation"):
        needs_rotation.append(meta)

    if stype == "note" or not secret_val:
        return False

    strength = evaluate(secret_val, "token" if stype == "token" else "password")
    if strength.label in (StrengthLabel.VERY_WEAK, StrengthLabel.WEAK):
        weak.append(
            {
                **meta,
                "score": strength.score,
                "strength_label": strength.label.value,
                "feedback": strength.feedback,
            }
        )

    digest = hashlib.sha256(secret_val.encode("utf-8")).hexdigest()
    by_digest.setdefault(digest, []).append(meta)
    unique_secrets.setdefault(digest, secret_val)
    return True


def _check_hibp_digests(
    unique_secrets: dict[str, str],
    by_digest: dict[str, list[dict[str, Any]]],
    http_get: Callable[..., Any] | None,
) -> tuple[list[dict[str, Any]], list[str]]:
    """Run opt-in k-anonymity lookup once per unique credential digest."""
    pwned: list[dict[str, Any]] = []
    errors: list[str] = []
    for digest, secret_val in unique_secrets.items():
        try:
            count = hibp_pwned_count(secret_val, http_get=http_get)
        except Exception as exc:
            errors.append(str(exc))
            if len(errors) >= 3:
                break
            continue
        if count > 0:
            for meta in by_digest.get(digest, []):
                pwned.append({**meta, _K_COUNT: count})
    return pwned, errors


def _compute_health_score(
    total_checked: int,
    weak_count: int,
    reused_item_count: int,
    expired_count: int,
    pwned_count: int,
) -> int:
    if total_checked == 0 and expired_count == 0:
        return 100
    penalty = (weak_count * 12) + (reused_item_count * 10) + (expired_count * 15) + (pwned_count * 25)
    return max(0, 100 - penalty)


def _collect_reused_and_pwned(
    by_digest: dict[str, list[dict[str, Any]]],
    unique_secrets: dict[str, str],
    check_hibp: bool,
    http_get: Callable[..., Any] | None,
) -> tuple[list[dict[str, Any]], int, list[dict[str, Any]], list[str]]:
    reused_groups = [group for group in by_digest.values() if len(group) > 1]
    reused: list[dict[str, Any]] = [{_K_COUNT: len(group), "items": group} for group in reused_groups]
    reused_item_count = sum(len(group) for group in reused_groups)

    pwned: list[dict[str, Any]] = []
    hibp_errors: list[str] = []
    if check_hibp and unique_secrets:
        pwned, hibp_errors = _check_hibp_digests(unique_secrets, by_digest, http_get)
    return reused, reused_item_count, pwned, hibp_errors


def analyze_vault_health(
    items: Iterable[dict[str, Any]],
    *,
    check_hibp: bool = False,
    http_get: Callable[..., Any] | None = None,
    now: int | None = None,
) -> dict[str, Any]:
    """Analyze decrypted vault entries for weak, reused, expired, rotation-needed, and pwned secrets."""
    now_ts = int(datetime.datetime.now(datetime.timezone.utc).timestamp()) if now is None else now
    weak: list[dict[str, Any]] = []
    expired: list[dict[str, Any]] = []
    expiring_soon: list[dict[str, Any]] = []
    needs_rotation: list[dict[str, Any]] = []
    by_digest: dict[str, list[dict[str, Any]]] = {}
    unique_secrets: dict[str, str] = {}

    item_list = list(items)
    checked_secrets = sum(
        1
        for item in item_list
        if _audit_single_item(
            item,
            now_ts,
            weak,
            expired,
            expiring_soon,
            needs_rotation,
            by_digest,
            unique_secrets,
        )
    )

    reused, reused_item_count, pwned, hibp_errors = _collect_reused_and_pwned(
        by_digest,
        unique_secrets,
        check_hibp,
        http_get,
    )

    score = _compute_health_score(
        checked_secrets,
        len(weak),
        reused_item_count,
        len(expired),
        len(pwned),
    )

    return {
        "total_items": len(item_list),
        "checked_secrets": checked_secrets,
        "score": score,
        "weak": weak,
        "reused": reused,
        "expired": expired,
        "expiring_soon": expiring_soon,
        "needs_rotation": needs_rotation,
        "pwned": pwned,
        "hibp_checked": check_hibp,
        "hibp_errors": hibp_errors,
    }
