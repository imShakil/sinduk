"""`sinduk join <link>`: accept an invite from a relay admin (#239)."""

from __future__ import annotations

import os
import urllib.parse
from datetime import datetime
from typing import Any

import click
import requests  # type: ignore

from .. import sync_client
from ..store import SecretStore
from ..vault import get_user_identity, set_user_identity
from .admin import init


def _parse_link(link: str) -> tuple[str, str, str]:
    """Split https://relay/join/<id>#<secret> into (relay URL, invite ID, secret)."""
    parsed = urllib.parse.urlparse(link.strip())
    base_path, found, invite_id = parsed.path.rstrip("/").rpartition("/join/")
    if not found or not invite_id or not parsed.fragment:
        raise click.ClickException(
            "This is not a complete invite link. It looks like https://relay.example.com/join/inv_…#… "
            "Copy all of it, and keep the quotes around it."
        )
    base, err = sync_client._normalize_and_validate_server_url(f"{parsed.scheme}://{parsed.netloc}{base_path}")
    if err or not base:
        raise click.ClickException(err or "Invalid relay address in the link.")
    return base, invite_id, parsed.fragment


def _post(base: str, path: str, body: dict[str, Any], token: str | None = None) -> dict[str, Any]:
    headers = {"Authorization": f"Bearer {token}"} if token else {}
    try:
        resp = requests.post(base + path, json=body, headers=headers, timeout=15)  # NOSONAR - validated relay URL
    except requests.exceptions.RequestException as exc:
        raise click.ClickException(f"Could not reach {base}. Check your connection and try again.") from exc
    try:
        data = resp.json()
    except ValueError:
        data = {}
    if resp.status_code >= 400:
        raise click.ClickException(data.get("error") or f"The relay answered with HTTP {resp.status_code}.")
    return data


def _confirm_connection(base: str, info: dict[str, Any], yes: bool) -> None:
    click.echo(f"{info['invited_by']} invited you ({info['name']}) to the relay at {base}")
    if info["vaults"]:
        click.echo(f"Vaults: {', '.join(info['vaults'])}")
    if os.environ.get("SINDUK_SYNC_TOKEN") or os.environ.get("SINDUK_SYNC_SERVER"):
        raise click.ClickException(
            "SINDUK_SYNC_SERVER or SINDUK_SYNC_TOKEN is set here and would override this connection. "
            "Unset them and try again."
        )
    saved = sync_client.get_sync_config()
    if saved.get("token"):
        # Never replaced by --yes: losing a working connection should be a decision
        click.echo(f"\n⚠️  This computer is already connected to {saved.get('server_url')}.")
        click.confirm("Replace that connection?", abort=True)
    elif not yes:
        click.confirm("Connect this computer?", default=True, abort=True)


def _ensure_identity(ctx: click.Context, name: str) -> dict[str, Any]:
    """Run first-time setup if needed, and return this computer's identity with its sinduk_id."""
    if not SecretStore().is_master_set():
        click.echo("\nFirst, choose a master password. It protects your secrets on this computer.")
        ctx.invoke(init, no_recovery=False)
    identity = get_user_identity()
    if not identity.get("sinduk_id"):
        identity = set_user_identity(identity.get("user_name") or name, master_fernet=SecretStore().require_fernet())
    return identity


def _explain_sso(res: dict[str, Any]) -> None:
    until = datetime.fromtimestamp(res["expires_at"]).strftime("%Y-%m-%d %H:%M")
    click.echo(f"\nYou stay connected until {until}. After that, sign in again with: sinduk login --sso")


def _offer_password(base: str, res: dict[str, Any]) -> None:
    until = datetime.fromtimestamp(res["expires_at"]).strftime("%Y-%m-%d")
    click.echo(f"\nYou stay connected until {until}. A relay password lets you sign in again after that.")
    if not click.confirm("Set one now?", default=True):
        return
    password = click.prompt("Relay password (at least 8 characters)", hide_input=True, confirmation_prompt=True)
    try:
        _post(base, f"/api/v2/org/principals/{res['principal']['id']}/password", {"password": password}, res["token"])
        click.echo("✅ Relay password set. Use it with 'sinduk login'.")
    except click.ClickException as exc:
        # Already connected, so this must not look like the join failed
        click.echo(f"⚠️  The password was not set: {exc.message}")


@click.command("join")
@click.argument("link")
@click.option("--yes", "-y", is_flag=True, help="Connect without asking, unless another relay is already set up.")
@click.pass_context
def join(ctx: click.Context, link: str, yes: bool):
    """Accept an invite link: set up this computer, connect it and ask for your vaults."""
    base, invite_id, secret = _parse_link(link)
    invite = {"invite_id": invite_id, "secret": secret}
    info = _post(base, "/api/v2/join/info", invite)
    _confirm_connection(base, info, yes)
    # Everything that can fail here comes before the link is used up
    identity = _ensure_identity(ctx, info["name"])
    res = _post(base, "/api/v2/join/redeem", {**invite, "sinduk_id": identity["sinduk_id"]})
    sync_client.set_sync_config(server_url=base, token=res["token"])

    click.echo(f"\n✅ Connected to {base} as {res['principal']['name']}.")
    if res.get("sso"):
        _explain_sso(res)
    elif info.get("password_login") and not yes:
        _offer_password(base, res)
    if res["join_requests"]:
        names = [r["vault_id"] for r in res["join_requests"]]
        click.echo(f"\n🔒 Your safety code: {identity['safety_code']}")
        click.echo(f"A vault admin has to approve you for: {', '.join(names)}")
        click.echo("Tell them this code in person or on a call. Once they approve, run:")
        for name in names:
            click.echo(f"   sinduk sync pull {name}")
