"""CLI commands for organization principals, roles, vault ACLs, and audit logs."""

from __future__ import annotations

import os
import urllib.parse
import requests  # type: ignore
import click

from ..server_storage import ACL_PERMS, ORG_ROLES, PRINCIPAL_KINDS
from ..sync_client import _normalize_and_validate_server_url, resolve_server_params

_CONFIG_DIR = os.path.expanduser((os.environ.get("SINDUK_CONFIG_DIR") or "~/.config/sinduk").strip())
_SERVER_DIR = os.path.expanduser((os.environ.get("SINDUK_SERVER_DIR") or os.path.join(_CONFIG_DIR, "server")).strip())
_DEFAULT_SERVER_DB = os.path.join(_SERVER_DIR, "server.db")


def _resolve_db_path(db_path: str | None) -> str:
    if db_path:
        return db_path
    env_db = os.environ.get("SINDUK_SERVER_DB", "").strip()
    return os.path.expanduser(env_db) if env_db else _DEFAULT_SERVER_DB


def _resolve_relay_client(server_url: str | None, token: str | None) -> tuple[str, dict[str, str]]:
    res_url, res_token = resolve_server_params(server_url, token)
    if not res_url or not res_token:
        raise click.ClickException("Relay server URL and token are required (pass --server/--token or configure sync).")
    clean_url, err = _normalize_and_validate_server_url(res_url)
    if err or not clean_url:
        raise click.ClickException(err or "Invalid relay server URL.")
    return clean_url, {"Authorization": f"Bearer {res_token}"}


def _handle_response(resp: requests.Response) -> dict:
    try:
        data = resp.json()
    except Exception:
        data = {"error": resp.text}
    if resp.status_code >= 400:
        raise click.ClickException(f"Server error ({resp.status_code}): {data.get('error', resp.text)}")
    return data


@click.group()
def org():
    """Manage organization principals, roles, vault ACLs, and audit logs."""


@org.command("bootstrap")
@click.option("--name", required=True, help="Display name of the initial organization owner.")
@click.option(
    "--db",
    "db_path",
    default=None,
    help="Path to sync server SQLite DB (defaults to SINDUK_SERVER_DB or ~/.config/sinduk/server/server.db).",
)
@click.option("--label", default="bootstrap-owner", show_default=True, help="Bearer token label.")
def org_bootstrap(name: str, db_path: str | None, label: str):
    """Bootstrap the first organization owner principal on the local server DB."""
    try:
        from ..server import SyncServerDB
        from ..server_v2 import SyncServerV2Store
    except ImportError as exc:
        raise click.ClickException("Server DB bootstrap requires [server] extra: pip install 'sinduk[server]'") from exc

    db = SyncServerDB(db_path=_resolve_db_path(db_path))
    store = SyncServerV2Store(db)
    try:
        res = store.bootstrap_owner(name=name, token_label=label)
    except ValueError as e:
        raise click.ClickException(str(e)) from e

    p = res["principal"]
    click.echo(f"Bootstrapped org owner: {p['name']} ({p['id']})")
    click.echo(f"Bearer token (save securely, shown once): {res['token']}")


@org.command("recover-owner")
@click.option(
    "--db",
    "db_path",
    default=None,
    help="Path to sync server SQLite DB (defaults to SINDUK_SERVER_DB or ~/.config/sinduk/server/server.db).",
)
@click.option("--label", default="recovered-owner", show_default=True, help="Bearer token label.")
def org_recover_owner(db_path: str | None, label: str):
    """Issue a new bearer token for the existing active org owner without losing org data."""
    try:
        from ..server import SyncServerDB
        from ..server_v2 import SyncServerV2Store
    except ImportError as exc:
        raise click.ClickException("Server DB access requires [server] extra: pip install 'sinduk[server]'") from exc

    db = SyncServerDB(db_path=_resolve_db_path(db_path))
    store = SyncServerV2Store(db)
    try:
        res = store.recover_owner_token(token_label=label)
    except LookupError as e:
        raise click.ClickException(str(e)) from e

    p = res["principal"]
    click.echo(f"Recovered token for org owner: {p['name']} ({p['id']})")
    click.echo(f"New bearer token (save securely, shown once): {res['token']}")


@org.command("add-principal")
@click.option("--name", required=True, help="Principal display name.")
@click.option("--kind", type=click.Choice(PRINCIPAL_KINDS), default="person", show_default=True)
@click.option("--role", "org_role", type=click.Choice(ORG_ROLES), default="member", show_default=True)
@click.option("--server", "server_url", default=None, help="Relay server URL.")
@click.option("--token", default=None, help="Bearer token.")
def org_add_principal(name: str, kind: str, org_role: str, server_url: str | None, token: str | None):
    """Create a person or machine principal on the Relay v2 server."""
    base_url, headers = _resolve_relay_client(server_url, token)
    resp = requests.post(
        f"{base_url}/api/v2/org/principals",
        json={"kind": kind, "name": name, "org_role": org_role},
        headers=headers,
        timeout=15,
    )
    data = _handle_response(resp)
    p = data["principal"]
    click.echo(f"Created {p['kind']} principal '{p['name']}' ({p['id']}) with role '{p['org_role']}'.")
    if data.get("token"):
        click.echo(f"Bearer token (shown once): {data['token']}")


@org.command("list-principals")
@click.option("--server", "server_url", default=None, help="Relay server URL.")
@click.option("--token", default=None, help="Bearer token.")
def org_list_principals(server_url: str | None, token: str | None):
    """List organization principals."""
    base_url, headers = _resolve_relay_client(server_url, token)
    resp = requests.get(f"{base_url}/api/v2/org/principals", headers=headers, timeout=15)
    data = _handle_response(resp)
    for p in data.get("principals", []):
        status = "active" if p.get("active") else "inactive"
        click.echo(f"{p['id']}  {p['kind']:7s}  {p['org_role']:10s}  {status:8s}  {p['name']}")


@org.command("set-role")
@click.argument("principal_id")
@click.argument("org_role", type=click.Choice(ORG_ROLES))
@click.option("--server", "server_url", default=None, help="Relay server URL.")
@click.option("--token", default=None, help="Bearer token.")
def org_set_role(principal_id: str, org_role: str, server_url: str | None, token: str | None):
    """Update a principal's organization role."""
    base_url, headers = _resolve_relay_client(server_url, token)
    resp = requests.patch(
        f"{base_url}/api/v2/org/principals/{urllib.parse.quote(principal_id, safe='')}",
        json={"org_role": org_role},
        headers=headers,
        timeout=15,
    )
    data = _handle_response(resp)
    p = data["principal"]
    click.echo(f"Updated {p['name']} ({p['id']}) -> role '{p['org_role']}'.")


@org.command("grant-acl")
@click.argument("vault_id")
@click.argument("principal_id")
@click.argument("perm", type=click.Choice(ACL_PERMS))
@click.option("--server", "server_url", default=None, help="Relay server URL.")
@click.option("--token", default=None, help="Bearer token.")
def org_grant_acl(vault_id: str, principal_id: str, perm: str, server_url: str | None, token: str | None):
    """Grant a principal read, write, or owner permission on a vault_id."""
    base_url, headers = _resolve_relay_client(server_url, token)
    resp = requests.post(
        f"{base_url}/api/v2/vaults/{urllib.parse.quote(vault_id, safe='')}/acl",
        json={"principal_id": principal_id, "perm": perm},
        headers=headers,
        timeout=15,
    )
    data = _handle_response(resp)
    click.echo(f"Granted '{data['perm']}' on vault '{data['vault_id']}' to {data['principal_id']}.")


@org.command("revoke-acl")
@click.argument("vault_id")
@click.argument("principal_id")
@click.option("--server", "server_url", default=None, help="Relay server URL.")
@click.option("--token", default=None, help="Bearer token.")
def org_revoke_acl(vault_id: str, principal_id: str, server_url: str | None, token: str | None):
    """Revoke a principal's ACL entry on a vault_id."""
    base_url, headers = _resolve_relay_client(server_url, token)
    v_q = urllib.parse.quote(vault_id, safe="")
    p_q = urllib.parse.quote(principal_id, safe="")
    resp = requests.delete(
        f"{base_url}/api/v2/vaults/{v_q}/acl/{p_q}",
        headers=headers,
        timeout=15,
    )
    _handle_response(resp)
    click.echo(f"Revoked ACL for {principal_id} on vault '{vault_id}'.")


@org.command("audit")
@click.option("--limit", default=50, show_default=True, help="Maximum audit entries to show.")
@click.option("--server", "server_url", default=None, help="Relay server URL.")
@click.option("--token", default=None, help="Bearer token.")
def org_audit(limit: int, server_url: str | None, token: str | None):
    """Show Relay v2 ciphertext access and admin audit entries."""
    base_url, headers = _resolve_relay_client(server_url, token)
    resp = requests.get(
        f"{base_url}/api/v2/org/audit",
        params={"limit": limit},
        headers=headers,
        timeout=15,
    )
    data = _handle_response(resp)
    for entry in data.get("audit", []):
        click.echo(
            f"[{entry['timestamp']}] {entry['action']} vault={entry['vault_name']} "
            f"principal={entry.get('principal_id') or '-'} label={entry['token_label']} {entry.get('detail', '')}"
        )


@org.command("offboard")
@click.argument("principal_id")
@click.option("--vaults", default="", help="Comma-separated vault IDs to queue remove_member requests for.")
@click.option(
    "--user-id",
    "sinduk_user_id",
    default="",
    help="The person's vault identity (sdk_…). Offboarding completes only once each vault's bundle "
    "carries a signed removal of this identity followed by a key rotation.",
)
@click.option("--server", "server_url", default=None, help="Relay server URL.")
@click.option("--token", default=None, help="Bearer token.")
def org_offboard(principal_id: str, vaults: str, sinduk_user_id: str, server_url: str | None, token: str | None):
    """Immediately revoke relay access for PRINCIPAL_ID and queue vault offboarding."""
    base_url, headers = _resolve_relay_client(server_url, token)
    p_q = urllib.parse.quote(principal_id, safe="")
    payload: dict = {}
    if sinduk_user_id.strip():
        payload["sinduk_user_id"] = sinduk_user_id.strip()
    if vaults.strip():
        payload["vault_ids"] = [v.strip() for v in vaults.split(",") if v.strip()]
    resp = requests.post(
        f"{base_url}/api/v2/org/principals/{p_q}/offboard",
        json=payload,
        headers=headers,
        timeout=15,
    )
    data = _handle_response(resp)
    off = data.get("offboarding", {})
    click.echo(
        f"🚫 Offboarding '{principal_id}': status={off.get('status')}, "
        f"pending_vault_requests={len(off.get('vault_requests', []))}"
    )
    click.echo(
        "   Completes when each vault's admin pushes a signed removal + key rotation "
        "('sinduk team remove-member' then 'sinduk sync push')."
    )
