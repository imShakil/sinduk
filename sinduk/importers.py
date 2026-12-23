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


def _format_login_payload(username: str, password: str, domain: str = "") -> tuple[str, str]:
    if username or domain:
        payload = json.dumps({"username": username, "password": password, "domain": domain})
        return payload, "password"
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


def parse_bitwarden_csv(content: str) -> list[ImportedEntry]:
    """Parse Bitwarden CSV export."""
    reader = csv.DictReader(io.StringIO(content))
    entries: list[ImportedEntry] = []
    for row in reader:
        lower = {k.strip().lower(): (v or "").strip() for k, v in row.items() if k}
        name = lower.get("name")
        if not name:
            continue
        password = lower.get("login_password") or lower.get("notes") or ""
        username = lower.get("login_username") or ""
        uri = lower.get("login_uri") or ""
        if not password and not username:
            continue
        val, stype = _format_login_payload(username, password, uri)
        entries.append(ImportedEntry(label=name, secret=val, secret_type=stype))
    return entries


def _parse_bitwarden_item(item: Any) -> ImportedEntry | None:
    if not isinstance(item, dict):
        return None
    name = (item.get("name") or "").strip()
    if not name:
        return None
    login = item.get("login")
    if isinstance(login, dict) and (login.get("password") or login.get("username")):
        username = (login.get("username") or "").strip()
        password = login.get("password") or ""
        uris = login.get("uris") or []
        first_uri = uris[0] if uris and isinstance(uris[0], dict) else {}
        domain = (first_uri.get("uri") or "").strip()
        val, stype = _format_login_payload(username, password, domain)
        return ImportedEntry(label=name, secret=val, secret_type=stype)
    if item.get("notes"):
        return ImportedEntry(name, str(item["notes"]))
    return None


def parse_bitwarden_json(content: str) -> list[ImportedEntry]:
    """Parse Bitwarden unencrypted JSON export."""
    data = json.loads(content)
    items = data.get("items", []) if isinstance(data, dict) else []
    parsed = [_parse_bitwarden_item(item) for item in items]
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
