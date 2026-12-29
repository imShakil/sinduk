import click
import datetime
import hashlib
import hmac
import json
import os
import secrets
import string
import subprocess  # nosec B404
import sys
from typing import Any
import pyperclip
from .log import get_logger

DEFAULT_CLIP_CLEAR_SECONDS = 30

logger = get_logger("sinduk.helpers")


def choice_one(label, matches):
    """Helper function to select one secret from multiple matches."""
    click.echo(f"Multiple secrets found for label '{label}':")
    for idx, s in enumerate(matches, 1):
        cstr = (
            datetime.datetime.fromtimestamp(s["creation_time"]).strftime("%Y-%m-%d %H:%M:%S")
            if s["creation_time"]
            else ""
        )
        ustr = (
            datetime.datetime.fromtimestamp(s["update_time"]).strftime("%Y-%m-%d %H:%M:%S") if s["update_time"] else ""
        )
        click.echo(f"[{idx}] ID: {s['id']}  Type: {s['type']}  Created: {cstr}  Updated: {ustr}")
    while True:
        choice = click.prompt("Select which secret to retrieve (number)", type=int)
        if 1 <= choice <= len(matches):
            selected = matches[choice - 1]
            break
        click.echo("Invalid selection. Try again.")
    return selected


def clear_clipboard_if_unchanged(expected_hash: str) -> bool:
    """Clear the clipboard only if its current content matches expected_hash."""
    try:
        current = pyperclip.paste()
        current_hash = hashlib.sha256(current.encode()).hexdigest()
        if hmac.compare_digest(current_hash, expected_hash):
            pyperclip.copy("")
            return True
    except Exception as e:
        logger.debug(f"Clipboard auto-clear skipped: {e}")
    return False


def _schedule_clipboard_clear(secret: str, delay_seconds: int) -> None:
    """Spawn a detached helper process to clear the clipboard after delay_seconds."""
    expected_hash = hashlib.sha256(secret.encode()).hexdigest()
    env = os.environ.copy()
    env["SINDUK_CLIP_HASH"] = expected_hash
    env["SINDUK_CLIP_DELAY"] = str(delay_seconds)
    script = (
        "import os, time; "
        "from sinduk.helpers import clear_clipboard_if_unchanged; "
        "time.sleep(int(os.environ['SINDUK_CLIP_DELAY'])); "
        "clear_clipboard_if_unchanged(os.environ['SINDUK_CLIP_HASH'])"
    )
    subprocess.Popen(  # nosec B603
        [sys.executable, "-c", script],
        env=env,
        stdin=subprocess.DEVNULL,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
        close_fds=True,
        start_new_session=True,
    )


def copy_to_clipboard(secret, clear_after: int | None = None):
    """Copy text to clipboard, optionally scheduling auto-clear after clear_after seconds."""
    try:
        pyperclip.copy(secret)
        if clear_after is not None and clear_after > 0:
            _schedule_clipboard_clear(secret, clear_after)
            click.echo(f"📋 Secret copied to clipboard (auto-clearing in {clear_after}s).")
        else:
            click.echo("📋 Secret copied to clipboard.")
    except ImportError:
        click.echo("❌ pyperclip is not installed. Run 'pip install pyperclip' to enable clipboard support.")
    except Exception as e:
        click.echo(f"❌ Failed to copy to clipboard: {e}")


_PASSWORD_SPECIAL_CHARS = "!@#$%^&*()-_=+[]{}<>?"
_AMBIGUOUS_PASSWORD_CHARS = frozenset("O0oIl1|")


def generate_secure_password(
    length: int = 20,
    *,
    uppercase: bool = True,
    lowercase: bool = True,
    digits: bool = True,
    special: bool = True,
    avoid_ambiguous: bool = False,
) -> str:
    """Generate a cryptographically secure random password matching enabled character sets."""
    if length < 8:
        length = 8
    groups = [
        charset
        for enabled, charset in (
            (lowercase, string.ascii_lowercase),
            (uppercase, string.ascii_uppercase),
            (digits, string.digits),
            (special, _PASSWORD_SPECIAL_CHARS),
        )
        if enabled
    ]
    if not groups:
        raise ValueError("Select at least one character type (uppercase, lowercase, digits, or special).")
    if avoid_ambiguous:
        groups = ["".join(ch for ch in g if ch not in _AMBIGUOUS_PASSWORD_CHARS) for g in groups]
    alphabet = "".join(groups)
    chars = [secrets.choice(g) for g in groups]
    chars.extend(secrets.choice(alphabet) for _ in range(length - len(chars)))
    for i in range(len(chars) - 1, 0, -1):
        j = secrets.randbelow(i + 1)
        chars[i], chars[j] = chars[j], chars[i]
    return "".join(chars)


def _parse_legacy_password(raw_str: str) -> dict:
    """Parse legacy password format: username:password or username:password|domain:example.com."""
    domain = ""
    user_pass = raw_str
    if "|domain:" in raw_str:
        parts = raw_str.split("|domain:", 1)
        user_pass = parts[0]
        domain = parts[1].strip()

    if ":" in user_pass:
        parts = user_pass.split(":", 1)
        return {
            "username": parts[0],
            "password": parts[1],
            "domain": domain,
        }
    return {
        "username": "",
        "password": user_pass,
        "domain": domain,
    }


def _parse_legacy_ssh(raw_str: str) -> dict:
    """Parse legacy SSH format: user:host|key:path|port:22|opts:-o..."""
    parts = raw_str.split("|")
    user_host = parts[0]
    user, host = "", user_host
    if ":" in user_host:
        u_parts = user_host.split(":", 1)
        user, host = u_parts[0], u_parts[1]
    elif "@" in user_host:
        u_parts = user_host.split("@", 1)
        user, host = u_parts[0], u_parts[1]

    port = 22
    key_path = ""
    opts = ""
    password = ""

    for part in parts[1:]:
        if part.startswith("key:"):
            key_path = part[4:]
        elif part.startswith("port:"):
            try:
                port = int(part[5:])
            except ValueError:
                port = 22
        elif part.startswith("opts:"):
            opts = part[5:]
        elif part.startswith("pass:"):
            password = part[5:]

    return {
        "user": user,
        "host": host,
        "port": port,
        "key_path": key_path,
        "opts": opts,
        "password": password,
    }


def parse_secret_payload(raw: str, secret_type: str = "password") -> dict:  # nosec B107
    """
    Parse a raw secret payload into a structured dictionary.
    Handles both modern JSON serialization and legacy delimited formats.
    """
    if not raw:
        return {}

    raw_str = raw.strip()

    # Try JSON parsing first
    if raw_str.startswith("{") and raw_str.endswith("}"):
        try:
            data = json.loads(raw_str)
            if isinstance(data, dict):
                return data
        except (ValueError, TypeError):
            pass

    if secret_type == "password":
        return _parse_legacy_password(raw_str)

    if secret_type == "ssh":
        return _parse_legacy_ssh(raw_str)

    # Default / token type
    return {"token": raw_str}


def _normalize_str_list(values) -> list[str]:
    """Normalize comma-separated strings or iterables into a deduplicated list."""
    if not values:
        return []
    raw_items = values.split(",") if isinstance(values, str) else list(values)
    result: list[str] = []
    for item in raw_items:
        cleaned = item.strip()
        if cleaned and cleaned not in result:
            result.append(cleaned)
    return result


def _parse_json_object(raw: str) -> dict[str, Any] | None:
    stripped = raw.strip()
    if not (stripped.startswith("{") and stripped.endswith("}")):
        return None
    try:
        parsed = json.loads(stripped)
    except ValueError:
        return None
    return parsed if isinstance(parsed, dict) else None


def _coerce_payload_dict(base_payload: Any, secret_type: str, has_meta: bool) -> dict[str, Any] | None:
    if isinstance(base_payload, dict):
        return dict(base_payload)
    if isinstance(base_payload, str):
        parsed = _parse_json_object(base_payload)
        if parsed is not None:
            return parsed
    if not has_meta:
        return None
    key_map = {"password": "password", "token": "token", "ssh": "ssh", "note": "note"}
    return {key_map.get(secret_type, "value"): str(base_payload)}


def _apply_optional_meta(
    obj: dict[str, Any],
    secret_type: str,
    *,
    notes: str,
    folder: str,
    totp: str,
    tags: list[str],
    uris: list[str],
    expires_at: int | None,
) -> None:
    scalar_fields = {"notes": notes, "folder": folder, "totp": totp}
    for key, val in scalar_fields.items():
        if val:
            obj[key] = val
    if tags:
        obj["tags"] = tags
    if uris:
        obj["uris"] = uris
        if secret_type == "password" and not obj.get("domain"):
            obj["domain"] = uris[0]
    if expires_at:
        obj["expires_at"] = expires_at


def merge_secret_metadata(
    base_payload,
    item_type: str | None = None,
    *,
    notes: str = "",
    tags=None,
    folder: str = "",
    uris=None,
    expires_at=None,
    totp: str = "",
) -> str:
    """Attach optional rich metadata fields to an encrypted secret JSON payload."""
    secret_type = item_type or "password"
    clean_tags = _normalize_str_list(tags)
    clean_uris = _normalize_str_list(uris)
    clean_notes = notes.strip() if notes else ""
    clean_folder = folder.strip() if folder else ""
    clean_totp = totp.strip() if totp else ""
    clean_exp = int(expires_at) if expires_at else None

    has_meta = any((clean_tags, clean_uris, clean_notes, clean_folder, clean_totp, clean_exp))
    obj = _coerce_payload_dict(base_payload, secret_type, has_meta)
    if obj is None:
        return str(base_payload)

    _apply_optional_meta(
        obj,
        secret_type,
        notes=clean_notes,
        folder=clean_folder,
        totp=clean_totp,
        tags=clean_tags,
        uris=clean_uris,
        expires_at=clean_exp,
    )
    return json.dumps(obj)


_PRIMARY_FIELD_CANDIDATES: dict[str, tuple[str, ...]] = {
    "password": ("password", "pass"),
    "token": ("token", "token_secret", "secret"),
    "ssh": ("password",),
}


def _extract_primary_value(obj: dict[str, Any], secret_type: str) -> str:
    if secret_type == "note":
        return ""
    candidates = _PRIMARY_FIELD_CANDIDATES.get(secret_type, ("password", "token", "secret"))
    for key in candidates:
        if obj.get(key):
            return str(obj[key])
    return ""


def _parse_optional_int(raw_val: Any) -> int | None:
    if not raw_val:
        return None
    try:
        return int(raw_val)
    except (TypeError, ValueError):
        return None


def extract_secret_metadata(raw: str, item_type: str | None = None) -> dict[str, Any]:
    """Extract primary value and safe non-secret/rich metadata from a decrypted payload."""
    secret_type = item_type or ""
    text = raw or ""
    obj = _parse_json_object(text)

    if obj is None:
        primary = "" if secret_type == "note" else text
        note_fallback = text if secret_type == "note" else ""
        return {
            "primary": primary,
            "note": note_fallback,
            "notes": note_fallback,
            "folder": "",
            "tags": [],
            "uris": [],
            "expires_at": None,
            "totp": "",
            "has_totp": False,
            "needs_rotation": False,
            "raw_dict": None,
        }

    uris = _normalize_str_list(obj.get("uris"))
    domain = str(obj.get("domain") or obj.get("url") or "").strip()
    if domain and domain not in uris:
        uris.insert(0, domain)

    totp = str(obj.get("totp") or "").strip()
    return {
        "primary": _extract_primary_value(obj, secret_type),
        "note": str(obj.get("note") or obj.get("notes") or ""),
        "notes": str(obj.get("notes") or ""),
        "folder": str(obj.get("folder") or ""),
        "tags": _normalize_str_list(obj.get("tags")),
        "uris": uris,
        "expires_at": _parse_optional_int(obj.get("expires_at")),
        "totp": totp,
        "has_totp": bool(totp),
        "needs_rotation": bool(obj.get("needs_rotation")),
        "raw_dict": obj,
    }


def serialize_note_secret(
    note: str,
    *,
    tags=None,
    folder: str = "",
    expires_at=None,
) -> str:
    """Serialize a secure note with optional folder, tags, and expiration."""
    return merge_secret_metadata(
        note.strip(),
        "note",
        tags=tags,
        folder=folder,
        expires_at=expires_at,
    )


def serialize_password_secret(
    username: str,
    password: str,
    domain: str = "",
    *,
    notes: str = "",
    tags=None,
    folder: str = "",
    uris=None,
    expires_at=None,
    totp: str = "",
) -> str:
    """Serialize password credentials into a structured JSON string."""
    payload = {
        "username": username.strip() if username else "",
        "password": password,
        "domain": domain.strip() if domain else "",
    }
    return merge_secret_metadata(
        payload,
        "password",
        notes=notes,
        tags=tags,
        folder=folder,
        uris=uris,
        expires_at=expires_at,
        totp=totp,
    )


def serialize_ssh_secret(
    user: str,
    host: str,
    port: int = 22,
    key_path: str = "",
    opts: str = "",
    password: str = "",  # nosec B107
) -> str:
    """Serialize SSH connection information into a structured JSON string."""
    return json.dumps(
        {
            "user": user.strip() if user else "",
            "host": host.strip() if host else "",
            "port": port,
            "key_path": key_path.strip() if key_path else "",
            "opts": opts.strip() if opts else "",
            "password": password if password else "",
        }
    )


def serialize_token_secret(token: str, token_id: str = "") -> str:  # nosec B107
    """Serialize token credentials into a string or structured JSON string."""
    if not token_id:
        return token.strip()
    return json.dumps(
        {
            "token_id": token_id.strip(),
            "token_secret": token.strip(),
            "token": token.strip(),
        }
    )


def resolve_vault_target(vault_name: str | None, project: str | None, env: str | None) -> str | None:
    """Resolve --vault or (--project, --env) into a canonical vault name."""
    if vault_name and (project or env):
        raise click.ClickException("Cannot combine --vault with --project/--env.")
    if bool(project) != bool(env):
        raise click.ClickException("Both --project and --env must be provided together.")
    if project and env:
        return f"{project.strip().lower()}/{env.strip().lower()}"
    return vault_name
