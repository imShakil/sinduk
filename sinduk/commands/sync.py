"""
CLI commands for vault sync — push/pull signed Bundle v2 vaults via a relay, shared folder or S3.
"""

import os
import time
import click
from ..store import SecretStore
from ..vault import VaultManager
from ..sync_client import (
    get_sync_config,
    set_sync_config,
    resolve_server_params,
    validate_sync_server,
)
from ..log import get_logger
from ..decorators import master_password_required

logger = get_logger("sinduk.commands.sync")
NO_TOKEN_MSG = "❌ Server URL configured but no access token provided."
NO_MASTER_KEY_MSG = "❌ Master key is not loaded."


@click.group()
def sync():
    """🔄 Sync vaults — push and pull signed, end-to-end encrypted bundles (relay, folder or S3)."""
    pass


# ------------------------------------------------------------------
# Config Subgroup
# ------------------------------------------------------------------


@sync.group("config")
def config_group():
    """Configure default sync server settings."""
    pass


@config_group.command("set")
@click.option("--server", "-s", "server_url", help="Sync server URL (e.g. https://sinduk.example.com:58380).")
@click.option("--token", "-t", "token", help="Bearer token for the sync server.")
@click.option("--no-test", "--force", is_flag=True, help="Skip active network connectivity test.")
def sync_config_set(server_url, token, no_test):
    """Save default sync server URL and token with active connection verification."""
    if not server_url and not token:
        click.echo("❌ Please provide at least one of --server or --token.")
        return

    current_cfg = get_sync_config()
    target_server = (server_url or current_cfg.get("server_url") or "").rstrip("/")
    target_token = token or current_cfg.get("token") or ""

    if not no_test and target_server:
        click.echo(f"🔍 Testing connection to {target_server}...")
        test_res = validate_sync_server(target_server, target_token or None)
        if not test_res.get("ok"):
            click.echo(f"\n❌ Connection test failed:\n   {test_res.get('error')}")
            click.echo("\n⚠️ Configuration was NOT saved.")
            click.echo("   Check the server IP/port or use --force to save anyway.")
            return

    cfg = set_sync_config(server_url=server_url, token=token)
    click.echo("\n✅ Sync configuration updated & verified!")
    if cfg.get("server_url"):
        click.echo(f"   Server: {cfg['server_url']}")
    if cfg.get("token"):
        masked = cfg["token"][:8] + "…" if len(cfg["token"]) > 8 else "…"
        click.echo(f"   Token:  {masked}")
    if not no_test and target_server:
        click.echo("🟢 Sync server connected successfully.")


@config_group.command("show")
def sync_config_show():
    """Display the currently saved sync configuration."""
    cfg = get_sync_config()
    if not cfg:
        click.echo("📭 No sync configuration saved. Use 'sinduk sync config set --server ... --token ...'")
        return

    click.echo("📋 Saved Sync Configuration:")
    click.echo(f"   Server: {cfg.get('server_url', '—')}")
    token = cfg.get("token", "")
    if len(token) > 16:
        masked = token[:12] + "..."
    elif token:
        masked = "(set)"
    else:
        masked = "—"
    click.echo(f"   Token:  {masked}")


# ------------------------------------------------------------------
# Push / Pull / Status Helpers
#
# Every write goes through Bundle v2 over a Transport (relay /api/v2, folder or S3): bundles are
# signed and end-to-end encrypted under the vault key, never under a token (#146).
# ------------------------------------------------------------------


def _parse_s3_url(s3_url: str) -> tuple[str, str]:
    """Split ``s3://bucket/prefix`` into (bucket, prefix)."""
    if not s3_url.startswith("s3://") or not s3_url[5:].strip("/"):
        raise click.BadParameter("Use the form s3://bucket[/prefix].", param_hint="--s3")
    bucket, _, prefix = s3_url[5:].partition("/")
    return bucket, prefix


def _resolve_transport(path: str | None, server_url: str | None, token: str | None, s3_url: str | None):
    """Pick the transport: an explicit folder or S3 target wins over the configured relay.

    Returns (transport, description, server_url_for_status) or None after printing why not.
    """
    from ..core.transport import FolderTransport
    from ..sync_client import RelayTransport

    if path:
        folder = os.path.expanduser(path)
        return FolderTransport(folder), folder, None
    if s3_url:
        from ..s3_transport import S3Transport

        bucket, prefix = _parse_s3_url(s3_url)
        return S3Transport(bucket, prefix), s3_url, None
    if server_url:
        if not token:
            click.echo(NO_TOKEN_MSG)
            click.echo("   Use --token <tok> or 'sinduk sync config set --token <tok>'.")
            return None
        return RelayTransport(server_url, token), server_url, server_url
    click.echo(
        "❌ Please specify --to/--from <directory_path>, --s3 s3://bucket/prefix, "
        "or configure a sync server with 'sinduk sync config set'."
    )
    return None


def _report_pull(vault_name: str, res) -> None:
    if res.up_to_date:
        click.echo(f"✅ Vault '{vault_name}' is already up to date (seq {res.bundle_seq}).")
    else:
        click.echo(f"✅ Pulled Bundle v2 for '{vault_name}' (seq {res.bundle_seq}, {res.records} records).")
    if res.conflicts:
        click.echo(f"⚠️  Conflicts resolved deterministically for: {', '.join(res.conflicts)}")
    if res.set_aside:
        click.echo(
            f"⚠️  Local changes no longer valid under the team's current key were set aside: {', '.join(res.set_aside)}"
        )


def _push_handler(
    vault_name: str, transport, where: str, store_fernet, server_url: str | None, replace_older: bool = False
) -> None:
    from ..core.trust import BundleRollbackError, MembershipRollbackError
    from ..v2_sync import push_v2

    click.echo(f"☁️ Pushing vault '{vault_name}' to {where}...")
    try:
        res = push_v2(vault_name, transport, store_fernet, replace_older=replace_older)
    except (BundleRollbackError, MembershipRollbackError) as e:
        click.echo(f"❌ Push failed: {e}")
        click.echo(f"   The copy at {where} is older than one you already had. If it was restored from a backup,")
        click.echo(f"   put your newer copy back with: sinduk sync push {vault_name} --replace-older")
        return
    except click.ClickException:
        raise
    except Exception as e:
        click.echo(f"❌ Push failed: {e}")
        logger.error(f"Sync push error for '{vault_name}': {e}")
        return
    VaultManager().update_sync_status(
        vault_name, last_push_at=int(time.time()), last_push_version=res.bundle_seq, server_url=server_url
    )
    if not res.updated:
        click.echo(f"ℹ️ Vault '{vault_name}' is already up to date at {where} (seq {res.bundle_seq}).")
        return
    merged = " (merged newer changes from the shared copy first)" if res.merged_remote else ""
    click.echo(f"✅ Pushed Bundle v2 '{vault_name}' (seq {res.bundle_seq}) to {where}{merged}.")
    logger.info(f"Pushed vault '{vault_name}' seq {res.bundle_seq} to {where}")


def _pull_handler(vault_name: str, transport, where: str, store_fernet, server_url: str | None) -> None:
    from ..v2_sync import pull_v2

    click.echo(f"☁️ Pulling vault '{vault_name}' from {where}...")
    try:
        res = pull_v2(vault_name, transport, store_fernet)
    except click.ClickException:
        raise
    except Exception as e:
        click.echo(f"❌ Pull failed: {e}")
        logger.error(f"Sync pull error for '{vault_name}': {e}")
        return
    if res is None:
        click.echo(f"📭 No Bundle v2 for vault '{vault_name}' at {where}.")
        return
    VaultManager().update_sync_status(
        vault_name, last_pull_at=int(time.time()), last_pull_version=res.bundle_seq, server_url=server_url
    )
    _report_pull(vault_name, res)


def _print_local_status(vault_name: str) -> None:
    local_st = VaultManager().get_sync_status(vault_name)
    if not local_st:
        return
    click.echo(f"🏠 Local status for '{vault_name}':")
    for key, label, ver in (
        ("last_push_at", "Last pushed", "last_push_version"),
        ("last_pull_at", "Last pulled", "last_pull_version"),
    ):
        if local_st.get(key):
            when = time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(local_st[key]))
            v_str = f" (seq {local_st[ver]})" if local_st.get(ver) else ""
            click.echo(f"   {label}: {when}{v_str}")


def _status_handler(vault_name: str, transport, where: str) -> None:
    from ..v2_sync import bundle_header

    try:
        current = transport.read(vault_name)
    except Exception as e:
        click.echo(f"❌ Status check failed: {e}")
        return
    if current is None:
        click.echo(f"📭 No sync file found for vault '{vault_name}' at {where}")
        return

    _print_local_status(vault_name)
    blob, _etag = current
    header = bundle_header(blob)
    click.echo(f"\n📦 Bundle v2 for vault '{vault_name}':")
    click.echo(f"   Location:   {where}")
    click.echo(f"   Sequence:   {header.get('bundle_seq', '—')}")
    click.echo(f"   Key epoch:  {header.get('key_epoch', '—')}")
    click.echo(f"   Signed by:  {header.get('author', '—')}")
    click.echo(f"   Size:       {len(blob) / 1024:.1f} KB")


def _load_fernet():
    store = SecretStore()
    store.require_fernet()
    if store.fernet is None:
        click.echo(NO_MASTER_KEY_MSG)
    return store.fernet


# ------------------------------------------------------------------
# Push / Pull / Status Commands
# ------------------------------------------------------------------

_S3_OPTION = click.option("--s3", "s3_url", default=None, help="S3 location, e.g. s3://bucket/prefix (needs [s3]).")


@sync.command("push")
@click.argument("vault_name")
@click.option("--to", "-t", "target_path", default=None, help="Destination directory path (e.g. ~/Dropbox/sinduk/).")
@_S3_OPTION
@click.option("--server", "-s", "server_url", default=None, help="Sync server URL (overrides saved config).")
@click.option("--token", "token", default=None, help="Sync server token (overrides saved config).")
@click.option(
    "--replace-older",
    is_flag=True,
    help="Overwrite a shared copy older than yours, e.g. after the relay was restored from a backup.",
)
@master_password_required
def sync_push(vault_name, target_path, s3_url, server_url, token, replace_older):
    """
    Push a vault's signed, end-to-end encrypted Bundle v2 to a relay, folder or S3.

    If the shared copy has newer changes, they are verified and merged before pushing.

    Examples:
        # Push to the configured relay
        sinduk sync push team-infra

        # Push to a specific relay with a token
        sinduk sync push team-infra --server https://relay.example.com --token <tok>

        # Push to a shared folder or an S3 bucket
        sinduk sync push team-infra --to ~/Dropbox/sinduk/
        sinduk sync push team-infra --s3 s3://my-bucket/sinduk
    """
    fernet = _load_fernet()
    if fernet is None:
        return
    server_url, token = resolve_server_params(server_url, token)
    resolved = _resolve_transport(target_path, server_url, token, s3_url)
    if resolved is None:
        return
    transport, where, status_url = resolved
    _push_handler(vault_name, transport, where, fernet, status_url, replace_older)


@sync.command("pull")
@click.argument("vault_name")
@click.option("--from", "-f", "source_path", default=None, help="Source directory containing the .sinduk2 file.")
@_S3_OPTION
@click.option("--server", "-s", "server_url", default=None, help="Sync server URL (overrides saved config).")
@click.option("--token", "token", default=None, help="Sync server token (overrides saved config).")
@master_password_required
def sync_pull(vault_name, source_path, s3_url, server_url, token):
    """
    Pull a vault's Bundle v2 from a relay, folder or S3, verify it and merge it locally.

    Examples:
        # Pull from the configured relay
        sinduk sync pull team-infra

        # Pull from a shared folder or an S3 bucket
        sinduk sync pull team-infra --from ~/Dropbox/sinduk/
        sinduk sync pull team-infra --s3 s3://my-bucket/sinduk
    """
    fernet = _load_fernet()
    if fernet is None:
        return
    server_url, token = resolve_server_params(server_url, token)
    resolved = _resolve_transport(source_path, server_url, token, s3_url)
    if resolved is None:
        return
    transport, where, status_url = resolved
    _pull_handler(vault_name, transport, where, fernet, status_url)


@sync.command("status")
@click.argument("vault_name")
@click.option("--path", "-p", "sync_path", default=None, help="Sync directory path.")
@_S3_OPTION
@click.option("--server", "-s", "server_url", default=None, help="Sync server URL.")
@click.option("--token", "token", default=None, help="Sync server token.")
def sync_status(vault_name, sync_path, s3_url, server_url, token):
    """Show the shared Bundle v2 for a vault at the relay, folder or S3 location."""
    server_url, token = resolve_server_params(server_url, token)
    resolved = _resolve_transport(sync_path, server_url, token, s3_url)
    if resolved is None:
        return
    transport, where, _ = resolved
    _status_handler(vault_name, transport, where)
