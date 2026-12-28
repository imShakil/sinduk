"""CLI commands for zero-knowledge ephemeral secret sharing (`sinduk send`)."""

from __future__ import annotations

import json
import sys
import urllib.parse
from pathlib import Path

import click
import requests  # type: ignore

from ..helpers import copy_to_clipboard, extract_secret_metadata, resolve_vault_target
from ..keychain import parse_duration
from ..send import build_send_url, decrypt_send_payload, encrypt_send_payload, parse_send_url
from ..store import SecretStore
from ..sync_client import _normalize_and_validate_server_url, resolve_server_params
from ..vault import VaultManager, get_user_identity


def _resolve_relay(server_url: str | None, token: str | None, *, require_token: bool) -> tuple[str, dict[str, str]]:
    res_url, res_token = resolve_server_params(server_url, token)
    if not res_url:
        raise click.ClickException("Relay server URL is required (pass --server or configure sync).")
    clean_url, err = _normalize_and_validate_server_url(res_url)
    if err or not clean_url:
        raise click.ClickException(err or "Invalid relay server URL.")
    if require_token and not res_token:
        raise click.ClickException("Relay bearer token is required (pass --token or configure sync).")
    headers = {"Authorization": f"Bearer {res_token}"} if res_token else {}
    return clean_url, headers


def _load_secret_text_from_store(
    *,
    label: str,
    target_vault: str | None,
) -> tuple[str, str]:
    store = SecretStore()
    if not store.is_master_set():
        raise click.ClickException("Master password not set. Run 'sinduk init' first.")
    fernet = store.require_fernet()
    if target_vault:
        if not get_user_identity():
            raise click.ClickException("No identity configured. Run 'sinduk team init' first.")
        vm = VaultManager()
        matches = vm.get_secrets_by_label(target_vault, label, fernet)
        if not matches:
            raise click.ClickException(f"Secret '{label}' not found in vault '{target_vault}'.")
        item = matches[0]
    else:
        matches = store.get_secrets_by_label(label)
        if not matches:
            raise click.ClickException(f"Secret '{label}' not found in Personal Store.")
        item = matches[0]
    meta = extract_secret_metadata(str(item["secret"]), item_type=str(item.get("type") or ""))
    val = meta["primary"] or meta["note"] or str(item["secret"])
    return val, label


def _resolve_plaintext_input(
    text: str | None,
    file_path: str | None,
    secret_label: str | None,
    target_vault: str | None,
    name: str,
) -> tuple[str, str]:
    sources = sum(bool(x) for x in (text is not None, file_path is not None, secret_label is not None))
    if sources > 1:
        raise click.ClickException("Specify only one of TEXT, --file, or --secret.")
    if secret_label:
        val, resolved_name = _load_secret_text_from_store(label=secret_label, target_vault=target_vault)
        return val, name or resolved_name
    if file_path:
        src = Path(file_path)
        if not src.is_file():
            raise click.ClickException(f"File not found: {file_path}")
        return src.read_text(encoding="utf-8"), name or src.name
    if text is not None:
        return text, name
    if not sys.stdin.isatty():
        return sys.stdin.read(), name
    return click.prompt("Secret text to share", hide_input=True), name


def _handle_send_http_error(resp: requests.Response) -> dict:
    try:
        data = resp.json()
    except Exception:
        data = {"error": resp.text}
    if resp.status_code >= 400:
        raise click.ClickException(f"Server error ({resp.status_code}): {data.get('error', resp.text)}")
    return data


@click.group()
def send():
    """📤 Zero-knowledge ephemeral one-time secret sharing (URL #fragment key)."""


@send.command("create")
@click.argument("text", required=False, default=None)
@click.option("--secret", "secret_label", default=None, help="Share an existing secret label from your store/vault.")
@click.option("--vault", "-v", "vault_name", default=None, help="Vault containing --secret.")
@click.option("--project", default=None, help="Project name (use with --env).")
@click.option("--env", "env_name", default=None, help="Environment name (use with --project).")
@click.option("--file", "-f", "file_path", default=None, help="Read plaintext content from a file.")
@click.option("--name", default="", help="Optional title embedded inside the encrypted payload.")
@click.option("--ttl", default="1h", show_default=True, help="Expiration lifetime (e.g. 15m, 1h, 7d).")
@click.option("--max-views", type=int, default=1, show_default=True, help="Maximum views before automatic deletion.")
@click.option("--server", "server_url", default=None, help="Relay server URL.")
@click.option("--token", default=None, help="Relay bearer token.")
@click.option("--clip", "-c", is_flag=True, default=False, help="Copy the share URL to clipboard.")
@click.option("--json", "as_json", is_flag=True, default=False, help="Output share metadata as JSON.")
def send_create(
    text: str | None,
    secret_label: str | None,
    vault_name: str | None,
    project: str | None,
    env_name: str | None,
    file_path: str | None,
    name: str,
    ttl: str,
    max_views: int,
    server_url: str | None,
    token: str | None,
    clip: bool,
    as_json: bool,
):
    """Encrypt a secret locally and upload ciphertext to a Sinduk Relay for ephemeral sharing."""
    target_vault = resolve_vault_target(vault_name, project, env_name)
    try:
        ttl_seconds = parse_duration(ttl)
    except ValueError as e:
        raise click.ClickException(str(e))
    if max_views < 1:
        raise click.ClickException("--max-views must be at least 1.")

    plain_text, title = _resolve_plaintext_input(text, file_path, secret_label, target_vault, name)
    try:
        enc = encrypt_send_payload(plain_text, name=title)
    except ValueError as e:
        raise click.ClickException(str(e))

    base_url, headers = _resolve_relay(server_url, token, require_token=True)
    resp = requests.post(
        f"{base_url}/api/v2/sends",
        json={
            "ciphertext": enc["ciphertext"],
            "nonce": enc["nonce"],
            "ttl_seconds": ttl_seconds,
            "max_views": max_views,
        },
        headers=headers,
        timeout=15,
    )
    data = _handle_send_http_error(resp)
    share_url = build_send_url(base_url, data["id"], enc["key_b64"])

    if as_json:
        click.echo(
            json.dumps(
                {
                    "id": data["id"],
                    "url": share_url,
                    "expires_at": data["expires_at"],
                    "max_views": data["max_views"],
                },
                indent=2,
            )
        )
        return

    click.echo(f"🔐 Ephemeral Send created (id={data['id']}, max_views={data['max_views']}):")
    click.echo(f"   {share_url}")
    if clip:
        copy_to_clipboard(share_url)


@send.command("receive")
@click.argument("url")
@click.option("--output", "-o", "output_path", default=None, help="Write decrypted secret to file (mode 0600).")
@click.option("--clip", "-c", is_flag=True, default=False, help="Copy decrypted secret to clipboard.")
def send_receive(url: str, output_path: str | None, clip: bool):
    """Fetch and decrypt a Sinduk Send URL locally (consumes 1 view)."""
    try:
        base_url, send_id, key_b64 = parse_send_url(url)
    except ValueError as e:
        raise click.ClickException(str(e))

    clean_url, err = _normalize_and_validate_server_url(base_url)
    if err or not clean_url:
        raise click.ClickException(err or "Invalid Send server URL.")

    s_q = urllib.parse.quote(send_id, safe="")
    resp = requests.get(f"{clean_url}/api/v2/sends/{s_q}", timeout=15)
    data = _handle_send_http_error(resp)
    try:
        decrypted = decrypt_send_payload(data["ciphertext"], data["nonce"], key_b64)
    except ValueError as e:
        raise click.ClickException(str(e))

    secret_val = str(decrypted["text"])
    if output_path:
        from ..exporters import write_secret_file_0600

        write_secret_file_0600(output_path, secret_val)
        click.echo(f"✅ Decrypted secret written to {output_path} (mode 0600)")
        return
    if clip:
        copy_to_clipboard(secret_val)
        return
    if decrypted.get("name"):
        click.echo(f"# {decrypted['name']}", err=True)
    click.echo(secret_val)


@send.command("delete")
@click.argument("send_id")
@click.option("--server", "server_url", default=None, help="Relay server URL.")
@click.option("--token", default=None, help="Relay bearer token.")
def send_delete(send_id: str, server_url: str | None, token: str | None):
    """Revoke an active ephemeral Send early."""
    base_url, headers = _resolve_relay(server_url, token, require_token=True)
    s_q = urllib.parse.quote(send_id, safe="")
    resp = requests.delete(f"{base_url}/api/v2/sends/{s_q}", headers=headers, timeout=15)
    _handle_send_http_error(resp)
    click.echo(f"🗑️ Deleted ephemeral Send {send_id}.")
