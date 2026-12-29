"""
Client helpers for syncing Bundle v2 vaults with a self-hosted sinduk relay (/api/v2).
"""

import os
import ipaddress
import json
import time
import urllib.parse
import requests  # type: ignore
from .log import get_logger
from .private_files import write_private

logger = get_logger("sinduk.sync_client")

_CONFIG_DIR = os.path.expanduser((os.environ.get("SINDUK_CONFIG_DIR") or "~/.config/sinduk").strip())
SYNC_CONFIG_PATH = os.path.join(_CONFIG_DIR, "sync_config.json")


def get_sync_config() -> dict:
    """Read local sync configuration (default server URL and token)."""
    if os.path.exists(SYNC_CONFIG_PATH):
        try:
            with open(SYNC_CONFIG_PATH, "r") as f:
                return json.load(f)
        except Exception as e:
            logger.debug(f"Failed to read sync config: {e}")
    return {}


def set_sync_config(server_url: str | None = None, token: str | None = None) -> dict:
    """Save local sync configuration."""
    config = get_sync_config()
    if server_url is not None:
        config["server_url"] = server_url.rstrip("/")
    if token is not None:
        config["token"] = token

    write_private(SYNC_CONFIG_PATH, json.dumps(config, indent=2))  # holds the relay token
    return config


def clear_sync_token() -> bool:
    """Remove saved bearer token from sync_config.json while preserving server_url."""
    config = get_sync_config()
    if not isinstance(config, dict) or "token" not in config:
        return False
    config.pop("token", None)
    write_private(SYNC_CONFIG_PATH, json.dumps(config, indent=2))
    return True


def resolve_server_params(server_url: str | None = None, token: str | None = None) -> tuple[str | None, str | None]:
    """
    Resolve server_url and token using:
    1. Explicit arguments
    2. Environment variables (SINDUK_SYNC_SERVER/PACLI_SYNC_SERVER, SINDUK_SYNC_TOKEN/PACLI_SYNC_TOKEN)
    3. Saved config (~/.config/sinduk/sync_config.json)
    """
    config = get_sync_config()

    res_server: str | None = server_url
    res_token: str | None = token

    if not res_server:
        server_env = os.environ.get("SINDUK_SYNC_SERVER") or os.environ.get("PACLI_SYNC_SERVER")
        res_server = server_env or config.get("server_url")
    if not res_token:
        token_env = os.environ.get("SINDUK_SYNC_TOKEN") or os.environ.get("PACLI_SYNC_TOKEN")
        res_token = token_env or config.get("token")

    if res_server:
        res_server = res_server.rstrip("/")

    return res_server, res_token


def _http_allowed() -> bool:
    return os.environ.get("SINDUK_ALLOW_HTTP") == "1"


def _is_local_host(host: str) -> bool:
    if host == "localhost" or host.endswith(".localhost"):
        return True
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


def _normalize_and_validate_server_url(server_url: str) -> tuple[str | None, str | None]:
    """Validate server URL format and return the normalized base URL or an error message."""
    if not server_url:
        return None, "Server URL is required."
    parsed = urllib.parse.urlparse(server_url)
    if parsed.scheme not in ("http", "https") or not parsed.netloc:
        return (
            None,
            f"Invalid URL format: '{server_url}'. It must look like https://sinduk.example.com",
        )
    if parsed.scheme == "http" and not _is_local_host(parsed.hostname or "") and not _http_allowed():
        return (
            None,
            f"Refusing to use {server_url}: over plain http:// anyone on the network can read your access token. "
            "Put the relay behind HTTPS, or set SINDUK_ALLOW_HTTP=1 if the network itself is encrypted (e.g. a VPN).",
        )
    return f"{parsed.scheme}://{parsed.netloc}{parsed.path.rstrip('/')}", None


def _extract_html_title(text: str) -> str:
    lower = text.lower()
    start = lower.find("<title>")
    if start == -1:
        return ""
    end = lower.find("</title>", start + 7)
    if end == -1:
        return ""
    return " ".join(text[start + 7 : end].split())[:120]


def summarize_http_response(resp: requests.Response) -> str:
    """Return a concise single-line message from JSON, HTML, or plain-text relay responses."""
    try:
        data = resp.json()
        if isinstance(data, dict) and data.get("error"):
            return str(data["error"])
    except ValueError:
        pass
    text = (resp.text or "").strip()
    ctype = str(resp.headers.get("Content-Type") or "").lower()
    if "html" in ctype or text.lower().startswith(("<!doctype", "<html")):
        title = _extract_html_title(text)
        hint = "server returned HTML instead of Sinduk Relay API — check your Sync Server URL"
        return f"{title} ({hint})" if title else hint
    compact = " ".join(text.split())
    return compact[:200] if compact else f"HTTP {resp.status_code}"


def _check_server_connectivity(base_url: str, timeout: int) -> str | None:
    """Perform health check on server. Returns error string if unsuccessful, None if connected."""
    try:
        resp = requests.get(f"{base_url}/health", timeout=timeout)
        if resp.status_code != 200:
            return (
                f"Server responded with HTTP {resp.status_code} at {base_url}/health: {summarize_http_response(resp)}"
            )
        ctype = str(getattr(resp, "headers", {}).get("Content-Type") or "").lower()
        body = (getattr(resp, "text", "") or "").strip().lower()
        if "html" in ctype or body.startswith(("<!doctype", "<html")):
            return f"Server at {base_url}/health returned HTML instead of Sinduk Relay API."
        return None
    except requests.exceptions.RequestException as e:
        return f"Could not connect to sync server at {base_url}: {e}"


def _verify_server_token(base_url: str, token: str, timeout: int) -> tuple[bool, dict | None, str | None]:
    """
    Verify the bearer token against the relay's v2 API, which is what sync uses (#146).
    Returns (token_valid, token_info, error_message).
    """
    try:
        auth_resp = requests.get(
            f"{base_url}/api/v2/auth/verify",
            headers={"Authorization": f"Bearer {token}"},
            timeout=timeout,
        )
        if auth_resp.status_code == 200:
            return True, auth_resp.json(), None
        if auth_resp.status_code in (401, 403):
            return False, None, "Server connected, but the relay rejected the token (invalid or revoked)."
        if auth_resp.status_code == 404:
            return False, None, "Server connected, but it has no Relay v2 API (/api/v2). Upgrade sinduk-server."
        return True, None, None
    except requests.exceptions.RequestException as e:
        logger.debug(f"Auth verify request failed: {e}")
        return True, None, None


def validate_sync_server(server_url: str, token: str | None = None, timeout: int = 4) -> dict:
    """
    Actively validate server connectivity and bearer token.

    Returns:
        {
            "ok": bool,
            "connected": bool,
            "token_valid": bool | None,
            "token_info": dict | None,
            "error": str | None,
        }
    """
    base, err = _normalize_and_validate_server_url(server_url)
    if err or not base:
        return {"ok": False, "connected": False, "error": err or "Server URL is required."}

    conn_err = _check_server_connectivity(base, timeout=timeout)
    if conn_err:
        return {"ok": False, "connected": False, "error": conn_err}

    token_info = None
    token_valid = None
    if token:
        token_valid, token_info, token_err = _verify_server_token(base, token, timeout=timeout)
        if token_err:
            return {
                "ok": False,
                "connected": True,
                "token_valid": False,
                "error": token_err,
            }

    return {
        "ok": True,
        "connected": True,
        "token_valid": token_valid,
        "token_info": token_info,
        "error": None,
    }


def get_relay_bundle_status(vault_name: str, server_url: str, token: str) -> dict | None:
    """The relay's current Bundle v2 for the vault: its signed header fields (unverified), or None."""
    from .v2_sync import bundle_header

    current = RelayTransport(server_url, token).read(vault_name)
    if current is None:
        return None
    blob, etag = current
    header = bundle_header(blob)
    return {
        "version": header.get("bundle_seq"),
        "key_epoch": header.get("key_epoch"),
        "author": header.get("author"),
        "size": len(blob),
        "etag": etag,
    }


def auto_push_vault(vault_name: str, store_fernet) -> dict:
    """
    Push the vault's signed Bundle v2 to the configured relay (web UI auto-sync, #146).

    Returns:
        {"synced": True, "version": int, "updated": bool}
        or {"synced": False, "reason": "no_config" | "error", "error": str}
    """
    server_url, token = resolve_server_params()
    if not server_url or not token:
        return {"synced": False, "reason": "no_config"}

    from .v2_sync import push_v2
    from .vault import VaultManager

    try:
        res = push_v2(vault_name, RelayTransport(server_url, token), store_fernet)
        VaultManager().update_sync_status(
            vault_name, last_push_at=int(time.time()), last_push_version=res.bundle_seq, server_url=server_url
        )
        return {"synced": True, "version": res.bundle_seq, "updated": res.updated}
    except Exception as e:
        logger.warning(f"Auto-push failed for vault '{vault_name}': {e}")
        return {"synced": False, "reason": "error", "error": str(e)}


def auto_pull_vault(vault_name: str, store_fernet) -> dict:
    """
    Pull, verify and merge the vault's Bundle v2 from the configured relay.

    Returns:
        {"synced": True, "records": int, "version": int, "up_to_date": bool}
        or {"synced": False, "reason": "no_config" | "not_found" | "error", "error": str}
    """
    server_url, token = resolve_server_params()
    if not server_url or not token:
        return {"synced": False, "reason": "no_config"}

    from .v2_sync import pull_v2
    from .vault import VaultManager

    try:
        res = pull_v2(vault_name, RelayTransport(server_url, token), store_fernet)
        if res is None:
            return {"synced": False, "reason": "not_found"}
        VaultManager().update_sync_status(
            vault_name, last_pull_at=int(time.time()), last_pull_version=res.bundle_seq, server_url=server_url
        )
        return {"synced": True, "records": res.records, "version": res.bundle_seq, "up_to_date": res.up_to_date}
    except Exception as e:
        logger.warning(f"Auto-pull failed for vault '{vault_name}': {e}")
        return {"synced": False, "reason": "error", "error": str(e)}


class RelayTransport:
    """HTTP Relay v2 Transport backed by `/api/v2/vaults/<vault_id>/bundle`."""

    def __init__(self, server_url: str, token: str, timeout: int = 15) -> None:
        base_url, err = _normalize_and_validate_server_url(server_url)
        if err or not base_url:
            raise ValueError(err or "Invalid server URL")
        if not token:
            raise ValueError("Bearer token is required")
        self.base_url = base_url
        self.token = token
        self.timeout = timeout

    def _headers(self, extra: dict[str, str] | None = None) -> dict[str, str]:
        headers = {"Authorization": f"Bearer {self.token}"}
        if extra:
            headers.update(extra)
        return headers

    def read(self, vault_id: str) -> tuple[bytes, str] | None:
        from .core.transport import (
            TransportError,
            TransportForbiddenError,
            validate_vault_id,
        )

        safe_id = validate_vault_id(vault_id)
        url = f"{self.base_url}/api/v2/vaults/{urllib.parse.quote(safe_id, safe='')}/bundle"
        try:
            resp = requests.get(url, headers=self._headers(), timeout=self.timeout)
        except requests.exceptions.RequestException as e:
            raise TransportError(f"Relay read failed for {safe_id}: {e}") from e

        if resp.status_code == 404:
            return None
        if resp.status_code == 403:
            raise TransportForbiddenError(f"Access denied reading vault {safe_id}")
        if resp.status_code != 200:
            raise TransportError(f"Relay read failed ({resp.status_code}): {summarize_http_response(resp)}")

        etag = (resp.headers.get("ETag") or "").strip('"')
        return resp.content, etag

    def write(
        self,
        vault_id: str,
        blob: bytes,
        if_match: str | None = None,
        if_none_match: str | None = None,
    ) -> str:
        from .core.transport import (
            TransportConflictError,
            TransportError,
            TransportForbiddenError,
            TransportNotFoundError,
            validate_vault_id,
        )

        safe_id = validate_vault_id(vault_id)
        url = f"{self.base_url}/api/v2/vaults/{urllib.parse.quote(safe_id, safe='')}/bundle"
        extra: dict[str, str] = {"Content-Type": "application/octet-stream"}
        if if_match is not None:
            extra["If-Match"] = f'"{if_match.strip(chr(34))}"'
        if if_none_match is not None:
            extra["If-None-Match"] = if_none_match

        try:
            resp = requests.put(url, data=blob, headers=self._headers(extra), timeout=self.timeout)
        except requests.exceptions.RequestException as e:
            raise TransportError(f"Relay write failed for {safe_id}: {e}") from e

        if resp.status_code in (409, 412):
            raise TransportConflictError(f"Relay write conflict for {safe_id}: {summarize_http_response(resp)}")
        if resp.status_code == 403:
            raise TransportForbiddenError(f"Access denied writing vault {safe_id}")
        if resp.status_code == 404:
            raise TransportNotFoundError(f"Vault {safe_id} not found on relay")
        if resp.status_code not in (200, 201):
            raise TransportError(f"Relay write failed ({resp.status_code}): {summarize_http_response(resp)}")

        etag = (resp.headers.get("ETag") or "").strip('"')
        if not etag:
            try:
                etag = str(resp.json().get("etag", ""))
            except Exception:
                etag = ""
        return etag


def push_with_retry(
    transport,
    vault_id: str,
    build_bundle_fn,
    max_retries: int = 3,
) -> tuple[str, int]:
    """
    Push a Bundle v2 using optimistic concurrency (`If-Match` / `If-None-Match`).

    On `TransportConflictError` (409), pulls the latest remote bundle, invokes
    `build_bundle_fn(remote_blob)` to merge + re-sign, and retries up to `max_retries`
    times before raising `TransportConflictError`.

    Returns:
        (new_etag, attempts_used)
    """
    from .core.transport import TransportConflictError

    last_exc: TransportConflictError | None = None
    for attempt in range(1, max_retries + 2):
        current = transport.read(vault_id)
        remote_blob = current[0] if current is not None else None
        current_etag = current[1] if current is not None else None

        new_blob = build_bundle_fn(remote_blob)
        try:
            new_etag = transport.write(
                vault_id,
                new_blob,
                if_match=current_etag if current_etag is not None else None,
                if_none_match="*" if current_etag is None else None,
            )
            return new_etag, attempt
        except TransportConflictError as exc:
            last_exc = exc
            if attempt > max_retries:
                raise

    if last_exc is not None:
        raise last_exc
    raise RuntimeError("push_with_retry exhausted without result")
