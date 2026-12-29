"""Native Messaging host (`sinduk-nm`) for the Sinduk MV3 browser extension."""

from __future__ import annotations

import ipaddress
import json
import os
import socket
import struct
import subprocess  # nosec B404
import sys
import time
from collections.abc import Callable
from typing import Any
from urllib.parse import urlparse, urlunparse

from cryptography.fernet import Fernet

from .health import generate_passphrase
from .helpers import (
    _parse_legacy_ssh,
    extract_secret_metadata,
    generate_secure_password,
    merge_secret_metadata,
    parse_secret_payload,
    serialize_note_secret,
    serialize_password_secret,
    serialize_ssh_secret,
    serialize_token_secret,
)
from .keychain import clear_cached_key, load_cached_key
from .log import get_logger
from .store import MasterKeyError, SecretStore
from .sync_client import auto_push_vault
from .totp import generate_totp
from .vault import VaultManager, get_user_identity

HOST_NAME = "com.sinduk.host"
DEFAULT_IDLE_LOCK_SECONDS = 900
MAX_NATIVE_MESSAGE_BYTES = 1024 * 1024
_WRITABLE_ROLES = frozenset({"admin", "editor"})
_ERR_ITEM_ID_REQUIRED = "Item id is required."
_LOCAL_WEB_SCHEME = "http"
_TWO_PART_TLDS = frozenset(
    {
        "co.uk",
        "org.uk",
        "ac.uk",
        "gov.uk",
        "com.au",
        "net.au",
        "org.au",
        "co.jp",
        "co.nz",
        "com.br",
        "co.in",
        "com.sg",
    }
)
logger = get_logger("sinduk.browser_host")


def _is_ip_literal(host: str) -> bool:
    try:
        ipaddress.ip_address(host)
        return True
    except ValueError:
        return False


def _is_tcp_port_open(host: str, port: int, timeout: float = 0.25) -> bool:
    try:
        with socket.create_connection((host, int(port)), timeout=timeout):
            return True
    except OSError:
        return False


def registrable_domain(host: str) -> str:
    """Return eTLD+1 for hostnames (or host itself for localhost / IP literals)."""
    clean = (host or "").strip().lower().rstrip(".")
    if not clean or clean == "localhost" or _is_ip_literal(clean):
        return clean
    parts = [p for p in clean.split(".") if p]
    if len(parts) <= 2:
        return ".".join(parts)
    tail2 = ".".join(parts[-2:])
    if tail2 in _TWO_PART_TLDS and len(parts) >= 3:
        return ".".join(parts[-3:])
    return tail2


def _parse_tab_origin(tab_url: str) -> tuple[str, str] | None:
    parsed = urlparse((tab_url or "").strip())
    scheme = parsed.scheme.lower()
    if scheme not in ("http", "https") or not parsed.hostname:
        return None
    return scheme, parsed.hostname.lower().rstrip(".")


def _parse_stored_uri(raw_uri: str) -> tuple[str, str] | None:
    cleaned = (raw_uri or "").strip()
    if not cleaned:
        return None
    if "://" in cleaned:
        parsed = urlparse(cleaned)
        if not parsed.hostname:
            return None
        return parsed.scheme.lower(), parsed.hostname.lower().rstrip(".")
    host_only = cleaned.split("/", 1)[0].split(":", 1)[0].lower().rstrip(".")
    return ("", host_only) if host_only else None


def match_tab_uris(tab_url: str, uris: list[str]) -> str | None:
    """Return 'exact', 'domain', or None; blocks https:// -> http:// downgrades."""
    origin = _parse_tab_origin(tab_url)
    if origin is None:
        return None
    tab_scheme, tab_host = origin
    best: str | None = None
    tab_reg = registrable_domain(tab_host)

    for raw_uri in uris:
        parsed = _parse_stored_uri(raw_uri)
        if parsed is None:
            continue
        stored_scheme, stored_host = parsed
        if stored_scheme == "https" and tab_scheme != "https":
            continue
        if tab_host == stored_host:
            return "exact"
        if not _is_ip_literal(tab_host) and not _is_ip_literal(stored_host):
            if tab_reg == registrable_domain(stored_host):
                best = "domain"
    return best


def _safe_totp_info(totp_raw: str) -> tuple[bool, str, int]:
    if not totp_raw:
        return False, "", 0
    try:
        res = generate_totp(totp_raw)
        return True, str(res["code"]), int(res["remaining"])
    except Exception:
        return True, "", 0


def _build_ssh_fields(raw_secret: str, raw_dict: dict[str, Any] | None) -> dict[str, Any]:
    if raw_dict is not None:
        return {
            "ssh_user": str(raw_dict.get("user") or ""),
            "ssh_host": str(raw_dict.get("host") or ""),
            "ssh_port": int(raw_dict.get("port") or 22),
            "ssh_key_path": str(raw_dict.get("key_path") or ""),
            "ssh_opts": str(raw_dict.get("opts") or ""),
        }
    parsed = _parse_legacy_ssh(raw_secret)
    return {
        "ssh_user": str(parsed.get("user") or ""),
        "ssh_host": str(parsed.get("host") or ""),
        "ssh_port": int(parsed.get("port") or 22),
        "ssh_key_path": str(parsed.get("key_path") or ""),
        "ssh_opts": str(parsed.get("opts") or ""),
    }


def _str_opt(req: dict[str, Any], *keys: str) -> str:
    for key in keys:
        val = req.get(key)
        if val is not None and val != "":
            return str(val)
    return ""


def _build_ssh_payload(req: dict[str, Any], meta: dict[str, Any]) -> str:
    base_ssh = serialize_ssh_secret(
        _str_opt(req, "ssh_user"),
        _str_opt(req, "ssh_host"),
        int(req.get("ssh_port") or 22),
        _str_opt(req, "ssh_key_path"),
        _str_opt(req, "ssh_opts"),
        _str_opt(req, "password", "secret"),
    )
    return merge_secret_metadata(
        base_ssh,
        "ssh",
        notes=meta["notes"],
        tags=meta["tags"],
        folder=meta["folder"],
        uris=meta["uris"],
        expires_at=meta["expires_at"],
    )


def _serialize_item_fields(req: dict[str, Any]) -> tuple[str, str]:
    item_type = _str_opt(req, "type").strip().lower() or "password"
    if item_type not in ("password", "token", "ssh", "note"):
        raise ValueError(f"Unsupported secret type: {item_type!r}")

    domain = _str_opt(req, "domain")
    meta: dict[str, Any] = {
        "notes": _str_opt(req, "notes"),
        "tags": req.get("tags") or [],
        "folder": _str_opt(req, "folder"),
        "uris": req.get("uris") or ([domain] if domain else []),
        "totp": _str_opt(req, "totp"),
        "expires_at": req.get("expires_at"),
    }

    if item_type == "password":
        payload = serialize_password_secret(
            _str_opt(req, "username"),
            _str_opt(req, "password", "secret"),
            domain,
            **meta,
        )
        return payload, "password"

    if item_type == "note":
        payload = serialize_note_secret(
            _str_opt(req, "notes", "secret"),
            tags=meta["tags"],
            folder=meta["folder"],
            expires_at=meta["expires_at"],
        )
        return payload, "note"

    if item_type == "ssh":
        return _build_ssh_payload(req, meta), "ssh"

    base_tok = serialize_token_secret(_str_opt(req, "secret", "token"), _str_opt(req, "token_id"))
    return (
        merge_secret_metadata(
            base_tok,
            "token",
            notes=meta["notes"],
            tags=meta["tags"],
            folder=meta["folder"],
            uris=meta["uris"],
            expires_at=meta["expires_at"],
            totp=meta["totp"],
        ),
        "token",
    )


def _format_entry(
    *,
    item_id: str,
    vault_name: str,
    label: str,
    item_type: str,
    raw_secret: str,
    writable: bool,
    include_secrets: bool = True,
) -> dict[str, Any]:
    meta = extract_secret_metadata(raw_secret, item_type=item_type)
    raw_dict = meta["raw_dict"]
    has_totp, totp_code, totp_remaining = _safe_totp_info(meta["totp"])

    username = ""
    if item_type == "password":
        parsed_pw = parse_secret_payload(raw_secret, "password")
        username = str(parsed_pw.get("username") or "")

    entry: dict[str, Any] = {
        "id": item_id,
        "vault": vault_name,
        "label": label,
        "type": item_type,
        "writable": writable,
        "username": username,
        "domain": (meta["uris"][0] if meta["uris"] else ""),
        "uris": meta["uris"],
        "folder": meta["folder"],
        "tags": meta["tags"],
        "notes": meta["notes"],
        "has_totp": has_totp,
        "totp_remaining": totp_remaining,
    }
    if include_secrets:
        entry["password"] = meta["primary"] if item_type in ("password", "ssh") else ""
        entry["secret"] = meta["primary"] if item_type != "note" else meta["note"]
        entry["totp_code"] = totp_code
        entry["totp"] = meta["totp"]
        if item_type == "ssh":
            entry.update(_build_ssh_fields(raw_secret, raw_dict))
    return entry


class BrowserHost:
    """Stateful in-memory Native Messaging host for Sinduk browser extensions."""

    def __init__(
        self,
        *,
        store_factory: Callable[[], SecretStore] = SecretStore,
        vault_factory: Callable[[], VaultManager] = VaultManager,
        idle_timeout_seconds: int = DEFAULT_IDLE_LOCK_SECONDS,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        self._store_factory = store_factory
        self._vault_factory = vault_factory
        self._clock = clock
        self.idle_timeout_seconds = max(30, int(idle_timeout_seconds))
        self._fernet: Fernet | None = None
        self._last_activity: float = 0.0
        self._handlers: dict[str, Callable[[dict[str, Any]], dict[str, Any]]] = {
            "ping": self._cmd_status,
            "status": self._cmd_status,
            "unlock": self._cmd_unlock,
            "lock": self._cmd_lock,
            "set_idle_timeout": self._cmd_set_idle_timeout,
            "match_tab": self._cmd_match_tab,
            "list_items": self._cmd_list_items,
            "save_item": self._cmd_save_item,
            "update_item": self._cmd_update_item,
            "delete_item": self._cmd_delete_item,
            "get_totp": self._cmd_get_totp,
            "generate_password": self._cmd_generate_password,
            "start_web_ui": self._cmd_start_web_ui,
        }

    def _enforce_idle_lock(self) -> None:
        if self._fernet is not None and (self._clock() - self._last_activity) >= self.idle_timeout_seconds:
            self._fernet = None

    def _touch(self) -> None:
        self._last_activity = self._clock()

    def _require_unlocked(self) -> tuple[SecretStore, Fernet]:
        self._enforce_idle_lock()
        if self._fernet is None:
            cached = load_cached_key()
            if cached is not None:
                store = self._store_factory()
                store._set_key(cached)
                self._fernet = store.fernet
                self._touch()
                if self._fernet is not None:
                    return store, self._fernet
            raise PermissionError("Vault is locked. Unlock with your master password.")
        store = self._store_factory()
        store.fernet = self._fernet
        self._touch()
        return store, self._fernet

    def _vault_descriptors(self) -> list[dict[str, Any]]:
        vaults: list[dict[str, Any]] = [{"name": "personal", "role": "owner", "writable": True}]
        if not get_user_identity():
            return vaults
        vm = self._vault_factory()
        for v in vm.list_vaults():
            role = str(v.get("role") or "viewer")
            vaults.append({"name": v["name"], "role": role, "writable": role in _WRITABLE_ROLES})
        return vaults

    def _cmd_status(self, _req: dict[str, Any]) -> dict[str, Any]:
        self._enforce_idle_lock()
        store = self._store_factory()
        if self._fernet is None:
            cached = load_cached_key()
            if cached is not None and store.is_master_set():
                store._set_key(cached)
                self._fernet = store.fernet
                self._touch()
        return {
            "unlocked": self._fernet is not None,
            "master_set": store.is_master_set(),
            "idle_timeout_seconds": self.idle_timeout_seconds,
            "vaults": self._vault_descriptors() if self._fernet is not None else [],
        }

    def _cmd_unlock(self, req: dict[str, Any]) -> dict[str, Any]:
        store = self._store_factory()
        if not store.is_master_set():
            raise RuntimeError("Master password is not set. Run 'sinduk init' first.")
        password = req.get("password")
        if password is not None:
            password = str(password)
        try:
            fernet = store.require_fernet(password=password, interactive=False)
        except MasterKeyError as exc:
            raise PermissionError(str(exc)) from exc

        remember_ttl = req.get("remember_ttl")
        if remember_ttl and password:
            ttl = int(remember_ttl)
            if ttl > 0:
                store.cache_key_in_keychain(password, ttl)
        if req.get("idle_timeout_seconds"):
            self.idle_timeout_seconds = max(30, int(req["idle_timeout_seconds"]))

        self._fernet = fernet
        self._touch()
        return self._cmd_status({})

    def _cmd_lock(self, req: dict[str, Any]) -> dict[str, Any]:
        self._fernet = None
        if req.get("clear_keychain"):
            clear_cached_key()
        return {"unlocked": False}

    def _cmd_set_idle_timeout(self, req: dict[str, Any]) -> dict[str, Any]:
        seconds = int(req.get("seconds") or DEFAULT_IDLE_LOCK_SECONDS)
        if seconds < 30:
            raise ValueError("idle_timeout_seconds must be at least 30")
        self.idle_timeout_seconds = seconds
        return {"idle_timeout_seconds": self.idle_timeout_seconds}

    def _collect_all_entries(
        self,
        store: SecretStore,
        fernet: Fernet,
        *,
        vault_filter: str | None = None,
    ) -> list[dict[str, Any]]:
        entries: list[dict[str, Any]] = []
        if not vault_filter or vault_filter == "personal":
            for item in store.list_secrets_decrypted():
                entries.append(
                    _format_entry(
                        item_id=str(item["id"]),
                        vault_name="personal",
                        label=str(item["label"]),
                        item_type=str(item["type"]),
                        raw_secret=str(item["secret"]),
                        writable=True,
                    )
                )

        if not get_user_identity():
            return entries
        vm = self._vault_factory()
        for v in vm.list_vaults():
            vname = str(v["name"])
            if vault_filter and vault_filter != vname:
                continue
            writable = str(v.get("role") or "") in _WRITABLE_ROLES
            for sid, label, stype, _by, _c, _u in vm.list_secrets(vname):
                sec = vm.get_secret_by_id(vname, sid, fernet)
                if sec is not None:
                    entries.append(
                        _format_entry(
                            item_id=str(sid),
                            vault_name=vname,
                            label=str(label),
                            item_type=str(stype),
                            raw_secret=str(sec["secret"]),
                            writable=writable,
                        )
                    )
        return entries

    def _cmd_match_tab(self, req: dict[str, Any]) -> dict[str, Any]:
        store, fernet = self._require_unlocked()
        tab_url = str(req.get("url") or "")
        matches: list[dict[str, Any]] = []
        for entry in self._collect_all_entries(store, fernet):
            if entry["type"] != "password":
                continue
            kind = match_tab_uris(tab_url, entry["uris"])
            if kind is None:
                continue
            entry["match_kind"] = kind
            matches.append(entry)
        matches.sort(key=lambda e: (0 if e["match_kind"] == "exact" else 1, e["label"].lower()))
        return {"matches": matches}

    def _cmd_list_items(self, req: dict[str, Any]) -> dict[str, Any]:
        store, fernet = self._require_unlocked()
        vault_filter = str(req.get("vault") or "").strip() or None
        item_type = str(req.get("item_type") or "").strip().lower() or None
        query = str(req.get("query") or "").strip().lower()
        entries = self._collect_all_entries(store, fernet, vault_filter=vault_filter)
        filtered: list[dict[str, Any]] = []
        for entry in entries:
            if item_type and entry["type"] != item_type:
                continue
            if query:
                haystack = " ".join(
                    [entry["label"], entry["username"], entry["domain"], entry["folder"], " ".join(entry["tags"])]
                ).lower()
                if query not in haystack:
                    continue
            filtered.append(entry)
        return {"items": filtered}

    def _maybe_auto_push(self, vault_name: str, fernet: Fernet, auto_push: bool) -> dict[str, Any]:
        if vault_name == "personal" or not auto_push:
            return {"pushed": False}
        try:
            res = auto_push_vault(vault_name, fernet)
            return {"pushed": bool(res.get("pushed")), "sync_status": res.get("reason") or "ok"}
        except Exception as exc:
            return {"pushed": False, "sync_warning": str(exc)}

    def _cmd_save_item(self, req: dict[str, Any]) -> dict[str, Any]:
        store, fernet = self._require_unlocked()
        vault_name = str(req.get("vault") or "personal").strip() or "personal"
        label = str(req.get("label") or "").strip()
        if not label:
            raise ValueError("Item label is required.")
        payload, item_type = _serialize_item_fields(req)
        auto_push = bool(req.get("auto_push", True))

        if vault_name == "personal":
            new_id = store.save_secret(label, payload, item_type)
            return {"id": new_id, "vault": "personal", "label": label, "type": item_type, "pushed": False}

        vm = self._vault_factory()
        new_id = vm.save_secret(vault_name, label, payload, item_type, fernet)
        sync_info = self._maybe_auto_push(vault_name, fernet, auto_push)
        return {"id": new_id, "vault": vault_name, "label": label, "type": item_type, **sync_info}

    def _cmd_update_item(self, req: dict[str, Any]) -> dict[str, Any]:
        store, fernet = self._require_unlocked()
        vault_name = str(req.get("vault") or "personal").strip() or "personal"
        item_id = str(req.get("id") or "").strip()
        if not item_id:
            raise ValueError(_ERR_ITEM_ID_REQUIRED)
        payload, item_type = _serialize_item_fields(req)
        auto_push = bool(req.get("auto_push", True))

        if vault_name == "personal":
            store.update_secret(item_id, payload)
            return {"id": item_id, "vault": "personal", "type": item_type, "pushed": False}

        vm = self._vault_factory()
        vm.update_secret(vault_name, item_id, payload, fernet)
        sync_info = self._maybe_auto_push(vault_name, fernet, auto_push)
        return {"id": item_id, "vault": vault_name, "type": item_type, **sync_info}

    def _cmd_delete_item(self, req: dict[str, Any]) -> dict[str, Any]:
        store, fernet = self._require_unlocked()
        vault_name = str(req.get("vault") or "personal").strip() or "personal"
        item_id = str(req.get("id") or "").strip()
        if not item_id:
            raise ValueError(_ERR_ITEM_ID_REQUIRED)
        auto_push = bool(req.get("auto_push", True))

        if vault_name == "personal":
            store.delete_secret(item_id)
            return {"deleted": True, "id": item_id, "vault": "personal", "pushed": False}

        vm = self._vault_factory()
        vm.delete_secret(vault_name, item_id, fernet)
        sync_info = self._maybe_auto_push(vault_name, fernet, auto_push)
        return {"deleted": True, "id": item_id, "vault": vault_name, **sync_info}

    def _cmd_get_totp(self, req: dict[str, Any]) -> dict[str, Any]:
        store, fernet = self._require_unlocked()
        vault_name = str(req.get("vault") or "personal").strip() or "personal"
        item_id = str(req.get("id") or "").strip()
        if not item_id:
            raise ValueError(_ERR_ITEM_ID_REQUIRED)
        if vault_name == "personal":
            item = store.get_secret_by_id(item_id)
        else:
            item = self._vault_factory().get_secret_by_id(vault_name, item_id, fernet)
        if not item:
            raise LookupError(f"Secret not found: {item_id}")
        meta = extract_secret_metadata(str(item["secret"]), item_type=str(item.get("type") or ""))
        if not meta["totp"]:
            raise ValueError("This item has no TOTP secret configured.")
        return generate_totp(meta["totp"])

    def _cmd_generate_password(self, req: dict[str, Any]) -> dict[str, Any]:
        if req.get("passphrase"):
            words = max(3, min(12, int(req.get("words") or 4)))
            raw_sep = req.get("separator")
            sep = "-" if raw_sep is None else str(raw_sep)[:3]
            val = generate_passphrase(
                words=words,
                separator=sep,
                capitalize=bool(req.get("capitalize", True)),
                include_number=bool(req.get("include_number", True)),
            )
            return {"value": val, "kind": "passphrase"}
        length = max(8, min(128, int(req.get("length") or 20)))
        val = generate_secure_password(
            length=length,
            uppercase=bool(req.get("uppercase", True)),
            lowercase=bool(req.get("lowercase", True)),
            digits=bool(req.get("digits", True)),
            special=bool(req.get("special", True)),
            avoid_ambiguous=bool(req.get("avoid_ambiguous", False)),
        )
        return {"value": val, "kind": "password"}

    def _cmd_start_web_ui(self, req: dict[str, Any]) -> dict[str, Any]:
        from .commands import web as web_cmd

        default_url = urlunparse((_LOCAL_WEB_SCHEME, f"127.0.0.1:{web_cmd.WEB_DEFAULT_PORT}", "", "", "", ""))
        raw_url = str(req.get("url") or "").strip() or default_url
        parsed = urlparse(raw_url)
        host = (parsed.hostname or "").strip()
        port = parsed.port or web_cmd.WEB_DEFAULT_PORT
        if parsed.scheme != _LOCAL_WEB_SCHEME or not host or not web_cmd._is_loopback_host(host):
            return {"url": raw_url, "started": False, "running": False, "reason": "external_url"}

        host_fmt = f"[{host}]" if ":" in host else host
        target_url = urlunparse((_LOCAL_WEB_SCHEME, f"{host_fmt}:{port}", "", "", "", ""))
        if _is_tcp_port_open(host, port):
            return {"url": target_url, "started": False, "running": True}

        if web_cmd.create_app is None:
            raise RuntimeError("Sinduk Web UI extra is not installed. Run: pip install 'sinduk[web]'")

        os.makedirs(web_cmd.WEB_STATE_DIR, exist_ok=True)
        runner = f"from sinduk.commands.web import _run_server; _run_server({host!r}, {int(port)}, True, False)"
        with open(web_cmd.WEB_LOG_PATH, "a", encoding="utf-8") as lf:
            proc = subprocess.Popen(
                [sys.executable, "-c", runner],
                stdout=lf,
                stderr=lf,
                stdin=subprocess.DEVNULL,
                close_fds=True,
                start_new_session=True,
            )  # nosec B603

        web_cmd._save_state(proc.pid, host, port, web_cmd.WEB_LOG_PATH)
        deadline = self._clock() + 3.0
        while self._clock() < deadline:
            if _is_tcp_port_open(host, port, timeout=0.15):
                return {"url": target_url, "started": True, "running": True, "pid": proc.pid}
            if proc.poll() is not None:
                web_cmd._clear_state_files()
                raise RuntimeError("Web UI process exited early; check ~/.config/sinduk/webui.log.")
            time.sleep(0.1)

        return {"url": target_url, "started": True, "running": False, "pid": proc.pid}

    def handle_request(self, req: dict[str, Any]) -> dict[str, Any]:
        """Dispatch a single Native Messaging JSON request and return a response dict."""
        action = str(req.get("action") or "").strip()
        req_id = req.get("request_id")
        handler = self._handlers.get(action)
        if handler is None:
            return {"ok": False, "request_id": req_id, "error": f"Unknown action: {action!r}"}
        try:
            data = handler(req)
            return {"ok": True, "request_id": req_id, **data}
        except Exception as exc:
            return {"ok": False, "request_id": req_id, "error": str(exc)}


def read_native_message(stream: Any) -> dict[str, Any] | None:
    """Read a length-prefixed Native Messaging JSON object from binary stdin."""
    raw_len = stream.read(4)
    if not raw_len:
        return None
    if len(raw_len) < 4:
        raise EOFError("Truncated native message length header")
    msg_len = struct.unpack("<I", raw_len)[0]
    if msg_len == 0 or msg_len > MAX_NATIVE_MESSAGE_BYTES:
        raise ValueError(f"Invalid native message length: {msg_len}")
    payload = stream.read(msg_len)
    if len(payload) < msg_len:
        raise EOFError("Truncated native message body")
    parsed = json.loads(payload.decode("utf-8"))
    if not isinstance(parsed, dict):
        raise ValueError("Native message payload must be a JSON object")
    return parsed


def write_native_message(stream: Any, message: dict[str, Any]) -> None:
    """Write a length-prefixed Native Messaging JSON object to binary stdout."""
    encoded = json.dumps(message, separators=(",", ":")).encode("utf-8")
    stream.write(struct.pack("<I", len(encoded)))
    stream.write(encoded)
    stream.flush()


def serve_stdio(host: BrowserHost | None = None, stdin: Any = None, stdout: Any = None) -> int:
    """Run the stdio Native Messaging event loop until stdin closes."""
    in_stream = stdin or sys.stdin.buffer
    out_stream = stdout or sys.stdout.buffer
    active_host = host or BrowserHost()
    while True:
        try:
            req = read_native_message(in_stream)
        except EOFError:
            break
        if req is None:
            break
        resp = active_host.handle_request(req)
        write_native_message(out_stream, resp)
    return 0


def main() -> int:
    """Console entry point for `sinduk-nm`."""
    os.environ.setdefault("SINDUK_LOG_TO_STDERR", "1")
    return serve_stdio()


if __name__ == "__main__":
    raise SystemExit(main())
