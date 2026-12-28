"""Multi-format secret importers (.env, 1Password, Bitwarden, Infisical/Doppler, Vault KV)."""

import csv
import io
import json
import shlex
from dataclasses import dataclass
from typing import Any

IMPORT_FORMATS = (
    "auto",
    "env",
    "1password-csv",
    "bitwarden-csv",
    "bitwarden-json",
    "infisical-json",
    "doppler-json",
    "vault-kv-json",
)


@dataclass(frozen=True)
class ImportedEntry:
    label: str
    secret: str
    secret_type: str = "token"
    folder: str = ""
    tags: tuple[str, ...] = ()
    notes: str = ""
    uris: tuple[str, ...] = ()
    totp: str = ""


def _format_note_payload(note_text: str, folder: str = "") -> tuple[str, str]:
    clean_note = note_text.strip()
    if folder:
        return json.dumps({"note": clean_note, "folder": folder}), "note"
    return clean_note, "note"


def _strip_env_quotes(raw_val: str) -> str:
    val = raw_val.strip()
    if len(val) >= 2 and val[0] == val[-1] and val[0] in ('"', "'"):
        inner = val[1:-1]
        if val[0] == '"':
            return inner.replace("\\n", "\n").replace('\\"', '"').replace("\\\\", "\\")
        return inner
    return val


def parse_env(content: str) -> list[ImportedEntry]:
    """Parse .env files supporting KEY=value, quotes, comments, and 'export ' prefixes."""
    entries: list[ImportedEntry] = []
    for raw_line in content.splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        if line.startswith("export "):
            line = line[len("export ") :].lstrip()
        if "=" not in line:
            continue
        key, val = line.split("=", 1)
        key = key.strip()
        if not key:
            continue
        entries.append(ImportedEntry(key, _strip_env_quotes(val)))
    return entries


def _format_login_payload(
    username: str,
    password: str,
    domain: str = "",
    *,
    notes: str = "",
    folder: str = "",
    uris: tuple[str, ...] | list[str] = (),
    totp: str = "",
) -> tuple[str, str]:
    if username or domain or notes or folder or uris or totp:
        payload: dict[str, Any] = {"username": username, "password": password, "domain": domain}
        if notes:
            payload["notes"] = notes
        if folder:
            payload["folder"] = folder
        if uris:
            payload["uris"] = list(uris)
        if totp:
            payload["totp"] = totp
        return json.dumps(payload), "password"
    return password, "password"


def parse_1password_csv(content: str) -> list[ImportedEntry]:
    """Parse 1Password CSV export."""
    reader = csv.DictReader(io.StringIO(content))
    entries: list[ImportedEntry] = []
    for row in reader:
        lower = {k.strip().lower(): (v or "").strip() for k, v in row.items() if k}
        title = lower.get("title") or lower.get("name")
        if not title:
            continue
        password = lower.get("password") or lower.get("secret") or lower.get("notes") or ""
        username = lower.get("username") or lower.get("user") or ""
        url = lower.get("url") or lower.get("website") or ""
        if not password and not username:
            continue
        val, stype = _format_login_payload(username, password, url)
        entries.append(ImportedEntry(label=title, secret=val, secret_type=stype))
    return entries


def _build_bw_csv_note(name: str, notes: str, folder: str) -> ImportedEntry | None:
    if not notes:
        return None
    val, stype = _format_note_payload(notes, folder=folder)
    return ImportedEntry(label=name, secret=val, secret_type=stype, folder=folder, notes=notes)


def _parse_bitwarden_csv_row(row: dict[str, Any]) -> ImportedEntry | None:
    lower = {k.strip().lower(): (v or "").strip() for k, v in row.items() if k}
    name = lower.get("name", "")
    if not name:
        return None
    bw_type = lower.get("type", "").lower()
    folder = lower.get("folder", "")
    notes = lower.get("notes", "")
    totp = lower.get("login_totp", "")
    uris = tuple(u.strip() for u in lower.get("login_uri", "").split(",") if u.strip())
    password = lower.get("login_password", "")
    username = lower.get("login_username", "")
    has_login = bool(password or username or totp)

    if bw_type == "note" or not has_login:
        return _build_bw_csv_note(name, notes, folder) if (bw_type == "note" or notes) else None

    val, stype = _format_login_payload(
        username,
        password,
        uris[0] if uris else "",
        notes=notes,
        folder=folder,
        uris=uris,
        totp=totp,
    )
    return ImportedEntry(
        label=name,
        secret=val,
        secret_type=stype,
        folder=folder,
        notes=notes,
        uris=uris,
        totp=totp,
    )


def parse_bitwarden_csv(content: str) -> list[ImportedEntry]:
    """Parse Bitwarden CSV export preserving folders, secure notes, multiple URIs, and TOTP seeds."""
    reader = csv.DictReader(io.StringIO(content))
    entries = [_parse_bitwarden_csv_row(row) for row in reader]
    return [entry for entry in entries if entry is not None]


def _extract_bitwarden_uris(login: dict[str, Any]) -> tuple[str, ...]:
    uris_raw = login.get("uris") or []
    result: list[str] = []
    for u in uris_raw:
        if isinstance(u, dict):
            uri = str(u.get("uri") or "").strip()
            if uri and uri not in result:
                result.append(uri)
    return tuple(result)


def _parse_bitwarden_item(item: Any, folder_map: dict[str, str] | None = None) -> ImportedEntry | None:
    if not isinstance(item, dict):
        return None
    name = (item.get("name") or "").strip()
    if not name:
        return None
    folder = (folder_map or {}).get(str(item.get("folderId") or ""), "")
    notes = str(item.get("notes") or "").strip()
    login = item.get("login")
    if isinstance(login, dict) and (login.get("password") or login.get("username") or login.get("totp")):
        username = (login.get("username") or "").strip()
        password = login.get("password") or ""
        totp = str(login.get("totp") or "").strip()
        uris = _extract_bitwarden_uris(login)
        domain = uris[0] if uris else ""
        val, stype = _format_login_payload(
            username,
            password,
            domain,
            notes=notes,
            folder=folder,
            uris=uris,
            totp=totp,
        )
        return ImportedEntry(
            label=name,
            secret=val,
            secret_type=stype,
            folder=folder,
            notes=notes,
            uris=uris,
            totp=totp,
        )
    if notes:
        val, stype = _format_note_payload(notes, folder=folder)
        return ImportedEntry(label=name, secret=val, secret_type=stype, folder=folder, notes=notes)
    return None


def parse_bitwarden_json(content: str) -> list[ImportedEntry]:
    """Parse Bitwarden unencrypted JSON export."""
    data = json.loads(content)
    if not isinstance(data, dict):
        return []
    raw_folders = data.get("folders") or []
    folder_map = {
        str(f["id"]): str(f.get("name") or "").strip() for f in raw_folders if isinstance(f, dict) and f.get("id")
    }
    items = data.get("items", [])
    parsed = [_parse_bitwarden_item(item, folder_map=folder_map) for item in items]
    return [entry for entry in parsed if entry is not None]


def _parse_secret_list_item(item: Any) -> ImportedEntry | None:
    if not isinstance(item, dict):
        return None
    key = item.get("secretKey") or item.get("key") or item.get("name")
    val = item.get("secretValue") if "secretValue" in item else item.get("value")
    if key and val is not None:
        return ImportedEntry(str(key), str(val))
    return None


def parse_infisical_or_doppler_json(content: str) -> list[ImportedEntry]:
    """Parse Infisical or Doppler JSON export (flat dict or list of secret objects)."""
    data: Any = json.loads(content)
    if isinstance(data, dict):
        secrets_list = data.get("secrets")
        if isinstance(secrets_list, list):
            data = secrets_list
        else:
            return [ImportedEntry(str(k), str(v)) for k, v in data.items() if v is not None]

    if isinstance(data, list):
        parsed = [_parse_secret_list_item(item) for item in data]
        return [entry for entry in parsed if entry is not None]
    return []


def parse_vault_kv_json(content: str) -> list[ImportedEntry]:
    """Parse HashiCorp Vault KV JSON (`vault kv get -format=json`), v1 or v2."""
    data = json.loads(content)
    if not isinstance(data, dict):
        raise ValueError("Invalid Vault KV JSON: expected object")
    kv_data = data.get("data")
    if isinstance(kv_data, dict) and "data" in kv_data and isinstance(kv_data["data"], dict):
        kv_data = kv_data["data"]
    if not isinstance(kv_data, dict):
        raise ValueError("Invalid Vault KV JSON: missing 'data' object")
    return [ImportedEntry(str(k), str(v)) for k, v in kv_data.items() if v is not None]


def _detect_json_format(content: str) -> str:
    try:
        data = json.loads(content)
    except json.JSONDecodeError:
        return "env"
    if isinstance(data, dict):
        if isinstance(data.get("items"), list):
            return "bitwarden-json"
        inner = data.get("data")
        if isinstance(inner, dict) and ("request_id" in data or "data" in inner):
            return "vault-kv-json"
    return "infisical-json"


def detect_import_format(content: str, filename: str = "") -> str:
    """Auto-detect import format from file contents and optional filename."""
    stripped = content.lstrip()
    if stripped.startswith(("{", "[")):
        return _detect_json_format(content)

    first_line = stripped.splitlines()[0].lower() if stripped else ""
    if "login_username" in first_line or "login_password" in first_line:
        return "bitwarden-csv"
    if filename.lower().endswith(".csv") or ("title" in first_line and "password" in first_line):
        return "1password-csv"
    return "env"


def parse_import_content(content: str, fmt: str = "auto", filename: str = "") -> tuple[str, list[ImportedEntry]]:
    """Parse import content using explicit or auto-detected format."""
    resolved = detect_import_format(content, filename=filename) if fmt == "auto" else fmt
    parsers = {
        "env": parse_env,
        "1password-csv": parse_1password_csv,
        "bitwarden-csv": parse_bitwarden_csv,
        "bitwarden-json": parse_bitwarden_json,
        "infisical-json": parse_infisical_or_doppler_json,
        "doppler-json": parse_infisical_or_doppler_json,
        "vault-kv-json": parse_vault_kv_json,
    }
    if resolved not in parsers:
        raise ValueError(f"Unsupported import format: {resolved}")
    return resolved, parsers[resolved](content)


def format_env_line(label: str, value: str) -> str:
    """Format a single .env line with shell-safe quoting."""
    return f"{label}={shlex.quote(value)}"
