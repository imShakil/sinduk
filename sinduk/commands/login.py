"""CLI commands for authenticating to a Relay v2 server (`sinduk login` / `sinduk logout`)."""

from __future__ import annotations

import html
import json
import os
import threading
import time
import urllib.parse
import webbrowser
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any

import click
import requests  # type: ignore

from .. import sync_client


def _resolve_relay_url(server_url: str | None) -> str:
    """Resolve and validate the target relay server base URL."""
    res_url, _ = sync_client.resolve_server_params(server_url, None)
    if not res_url:
        raise click.ClickException(
            "Relay server URL is required (pass --server, set SINDUK_SYNC_SERVER, or run 'sinduk sync config set')."
        )
    clean_url, err = sync_client._normalize_and_validate_server_url(res_url)
    if err or not clean_url:
        raise click.ClickException(err or "Invalid relay server URL.")
    return clean_url


def _parse_json_or_raise(resp: requests.Response) -> dict[str, Any]:
    """Parse a relay HTTP JSON response and raise ClickException on error status."""
    try:
        data = resp.json()
    except Exception:
        data = {"error": resp.text}
    if resp.status_code >= 400:
        msg = data.get("error_description") or data.get("error") or resp.text
        raise click.ClickException(f"Relay authentication error ({resp.status_code}): {msg}")
    return data


def _save_session(base_url: str, data: dict[str, Any]) -> None:
    """Persist short-lived bearer token via sync_client config and echo session details."""
    token = str(data.get("token") or "").strip()
    if not token:
        raise click.ClickException("Relay server response did not contain a bearer token.")
    sync_client.set_sync_config(server_url=base_url, token=token)

    principal = data.get("principal") or {}
    who = principal.get("email") or principal.get("name") or principal.get("id") or "principal"
    role = principal.get("org_role") or "member"
    method = data.get("auth_method") or "token"
    click.echo(f"Signed in as {who} ({role}) via {method}.")

    expires_at = data.get("expires_at")
    if isinstance(expires_at, (int, float)) and expires_at > 0:
        exp_iso = datetime.fromtimestamp(float(expires_at), tz=timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
        click.echo(f"Session token expires at {exp_iso}.")


def _clear_saved_token() -> bool:
    """Remove saved bearer token from sync_config.json while preserving server_url."""
    path = sync_client.SYNC_CONFIG_PATH
    if not os.path.exists(path):
        return False
    try:
        with open(path, "r", encoding="utf-8") as fh:
            cfg = json.load(fh)
    except Exception:
        cfg = {}
    if not isinstance(cfg, dict) or "token" not in cfg:
        return False
    cfg.pop("token", None)
    tmp_path = f"{path}.tmp.{os.getpid()}"
    fd = os.open(tmp_path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            json.dump(cfg, fh, indent=2)
    except Exception:
        if os.path.exists(tmp_path):
            os.unlink(tmp_path)
        raise
    os.chmod(tmp_path, 0o600)
    os.replace(tmp_path, path)
    os.chmod(path, 0o600)
    return True


def _password_login(base_url: str, identifier: str | None, password_opt: str | None) -> dict[str, Any]:
    """Authenticate using email/username and relay password."""
    ident = (identifier or "").strip() or click.prompt("Email or username").strip()
    pw = password_opt if password_opt is not None else click.prompt("Relay password", hide_input=True)
    resp = requests.post(
        f"{base_url}/api/v2/auth/login",
        json={"identifier": ident, "password": pw},
        timeout=15,
    )
    return _parse_json_or_raise(resp)


def _start_loopback_server() -> tuple[ThreadingHTTPServer, str, dict[str, str], threading.Event]:
    """Start an ephemeral localhost HTTP callback listener for CLI browser SSO."""
    result: dict[str, str] = {}
    done = threading.Event()

    class _CallbackHandler(BaseHTTPRequestHandler):
        def do_GET(self):  # noqa: N802
            parsed = urllib.parse.urlparse(self.path)
            if parsed.path != "/callback":
                self.send_response(404)
                self.end_headers()
                return
            qs = urllib.parse.parse_qs(parsed.query)
            if not done.is_set():
                if qs.get("error"):
                    result["error"] = qs["error"][0]
                elif qs.get("code"):
                    result["code"] = qs["code"][0]
                else:
                    result["error"] = "Missing authorization exchange code in callback."
                done.set()

            err_msg = result.get("error")
            body_text = (
                f"Sign-in failed: {html.escape(err_msg)}" if err_msg else "Sign-in complete. You may close this window."
            )
            page = (
                "<!doctype html><html><body style='font-family:sans-serif;padding:2rem'>"
                f"<h2>Sinduk CLI</h2><p>{body_text}</p></body></html>"
            ).encode("utf-8")
            self.send_response(200 if not err_msg else 400)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(page)))
            self.end_headers()
            self.wfile.write(page)

        def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
            return

    server = ThreadingHTTPServer(("127.0.0.1", 0), _CallbackHandler)
    port = server.server_address[1]
    callback_url = f"http://127.0.0.1:{port}/callback"
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    return server, callback_url, result, done


def _sso_browser_login(base_url: str, no_browser: bool, timeout_sec: int) -> dict[str, Any]:
    """Run browser-based OIDC SSO flow using an ephemeral loopback callback."""
    server, callback_url, result, done = _start_loopback_server()
    try:
        start_url = f"{base_url}/api/v2/auth/oidc/start?cli_callback={urllib.parse.quote(callback_url, safe='')}"
        click.echo(f"Open this URL in your browser to sign in:\n  {start_url}")
        if not no_browser:
            try:
                webbrowser.open(start_url)
            except Exception as exc:
                click.echo(f"Note: could not open browser automatically ({exc}).", err=True)

        deadline = time.monotonic() + max(timeout_sec, 10)
        while not done.is_set():
            if time.monotonic() >= deadline:
                raise click.ClickException("Timed out waiting for browser SSO callback.")
            done.wait(timeout=0.25)

        if result.get("error"):
            raise click.ClickException(f"SSO login failed: {result['error']}")
        code = result.get("code")
        if not code:
            raise click.ClickException("Did not receive an OIDC exchange code.")

        resp = requests.post(
            f"{base_url}/api/v2/auth/oidc/exchange",
            json={"code": code},
            timeout=15,
        )
        return _parse_json_or_raise(resp)
    finally:
        server.shutdown()
        server.server_close()


def _sso_device_login(base_url: str, timeout_sec: int) -> dict[str, Any]:
    """Run relay-hosted OIDC device-code flow for headless shells."""
    start_resp = requests.post(f"{base_url}/api/v2/auth/oidc/device/start", json={}, timeout=15)
    start_data = _parse_json_or_raise(start_resp)
    device_code = start_data["device_code"]
    user_code = start_data["user_code"]
    verification_uri = start_data["verification_uri"]
    verification_complete = start_data.get("verification_uri_complete") or verification_uri
    interval = max(float(start_data.get("interval", 2)), 0.01)
    expires_in = float(start_data.get("expires_in", timeout_sec))

    click.echo(f"Open {verification_uri} in a browser and enter code: {user_code}")
    click.echo(f"Direct verification URL: {verification_complete}")

    deadline = time.monotonic() + min(float(timeout_sec), expires_in + 5.0)
    while True:
        if time.monotonic() >= deadline:
            raise click.ClickException("Timed out waiting for device-code authorization.")
        poll_resp = requests.post(
            f"{base_url}/api/v2/auth/oidc/device/token",
            json={"device_code": device_code},
            timeout=15,
        )
        if poll_resp.status_code == 200:
            return _parse_json_or_raise(poll_resp)
        try:
            err_data = poll_resp.json()
        except Exception:
            err_data = {"error": poll_resp.text}
        err_code = err_data.get("error")
        if err_code == "authorization_pending":
            time.sleep(interval)
            continue
        if err_code == "slow_down":
            interval += 2.0
            time.sleep(interval)
            continue
        raise click.ClickException(
            f"Device authorization failed: {err_data.get('error_description') or err_code or poll_resp.text}"
        )


@click.command("login")
@click.option("--server", "server_url", default=None, help="Relay server URL.")
@click.option("--sso", is_flag=True, help="Authenticate via relay OIDC/Google SSO.")
@click.option("--device", is_flag=True, help="Use device-code authorization flow (for headless shells with --sso).")
@click.option("--no-browser", is_flag=True, help="Print SSO login URL instead of opening a browser window.")
@click.option(
    "--email", "--identifier", "identifier", default=None, help="Email address or principal username (password login)."
)
@click.option("--password", "password_opt", default=None, help="Relay password (password login).")
@click.option(
    "--timeout", "timeout_sec", default=180, show_default=True, help="SSO authorization wait timeout in seconds."
)
def login(
    server_url: str | None,
    sso: bool,
    device: bool,
    no_browser: bool,
    identifier: str | None,
    password_opt: str | None,
    timeout_sec: int,
):
    """Sign in to a Sinduk Relay v2 server via password or invite-only SSO."""
    base_url = _resolve_relay_url(server_url)
    if device and not sso:
        sso = True
    if sso:
        data = (
            _sso_device_login(base_url, timeout_sec)
            if device
            else _sso_browser_login(base_url, no_browser, timeout_sec)
        )
    else:
        data = _password_login(base_url, identifier, password_opt)
    _save_session(base_url, data)


@click.command("logout")
@click.option("--server", "server_url", default=None, help="Relay server URL.")
@click.option("--token", default=None, help="Bearer token to revoke.")
def logout(server_url: str | None, token: str | None):
    """Revoke the current relay session token and clear it from local sync config."""
    res_url, res_token = sync_client.resolve_server_params(server_url, token)
    if res_url and res_token:
        clean_url, err = sync_client._normalize_and_validate_server_url(res_url)
        if clean_url and not err:
            try:
                requests.post(
                    f"{clean_url}/api/v2/auth/logout",
                    headers={"Authorization": f"Bearer {res_token}"},
                    timeout=10,
                )
            except requests.RequestException as exc:
                click.echo(f"Warning: could not reach relay to revoke token ({exc}); clearing local config.", err=True)

    cleared = _clear_saved_token()
    if cleared:
        click.echo("Signed out and cleared saved relay token.")
    else:
        click.echo("Signed out (no local saved relay token to clear).")
