"""
CLI commands for vault sync — push/pull encrypted vault data to shared locations or a self-hosted sinduk server.
"""

import os
import time
import click
from getpass import getpass
from ..store import SecretStore
from ..vault import VaultManager, get_user_identity, linked_device_id
from ..sync_client import (
    get_sync_config,
    set_sync_config,
    resolve_server_params,
    push_to_server,
    pull_from_server,
    get_server_status,
    validate_sync_server,
)
from ..log import get_logger
from ..decorators import master_password_required

logger = get_logger("sinduk.commands.sync")
NO_TOKEN_MSG = "❌ Server URL configured but no access token provided."
NO_MASTER_KEY_MSG = "❌ Master key is not loaded."


@click.group()
def sync():
    """🔄 Sync vaults — push and pull encrypted vault backups to shared paths or a self-hosted server."""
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
# ------------------------------------------------------------------


def _pull_from_server_handler(vault_name: str, server_url: str, token: str, store_fernet, overwrite: bool):
    """Handle pulling and importing a vault from a sync server."""
    click.echo(f"☁️ Pulling vault '{vault_name}' from {server_url}...")
    try:
        blob, meta = pull_from_server(vault_name, server_url, token)
        if meta.get("not_modified") or blob is None:
            click.echo("✅ Vault is already up-to-date (no changes on server).")
            return

        vm = VaultManager()
        stats = vm.import_vault_backup(vault_name, blob, token, store_fernet, merge=not overwrite)
        vm.update_sync_status(
            vault_name,
            last_pull_at=int(time.time()),
            last_pull_version=meta.get("version"),
            last_pull_checksum=meta.get("checksum"),
            server_url=server_url,
        )

        v_str = f"v{meta['version']}" if meta.get("version") else ""
        by_str = f"by {meta['updated_by']}" if meta.get("updated_by") else ""
        click.echo(
            f"✅ Pulled vault '{vault_name}' {v_str} {by_str}: "
            f"{stats['imported']} imported, {stats['skipped']} skipped."
        )
        logger.info(f"Pulled vault '{vault_name}' from server: {stats}")
    except Exception as e:
        click.echo(f"❌ Server pull failed: {e}")
        logger.error(f"Server pull error: {e}")


def _pull_v2_folder_if_present(vault_name: str, source_path: str, store_fernet=None) -> bool:
    """
    If a Bundle v2 (.sinduk2) exists in source_path, verify it, merge it into the local v2
    state and rebuild the vault's SQLite view. Returns True if handled.
    """
    from ..core.folder_sync import folder_bundle_path
    from ..v2_vault import is_v2, state_path

    if not os.path.exists(folder_bundle_path(source_path, vault_name)):
        return False

    vm = VaultManager()
    vault_dir = vm._get_vault_dir(vault_name)
    os.makedirs(vault_dir, mode=0o700, exist_ok=True)
    first_contact = not is_v2(vault_dir)
    if first_contact:
        with open(state_path(vault_dir), "x", encoding="utf-8") as f:
            f.write("{}")
    try:
        res = _merge_pulled_bundle(vault_name, source_path, vault_dir)
    except BaseException:
        if first_contact:
            os.remove(state_path(vault_dir))
        raise
    if res is None:
        return True

    genesis = res.membership_log[0]
    vm.adopt_v2_vault(vault_name, genesis["vault_id"], genesis["author"])
    if store_fernet is not None:
        vm.refresh_v2_view(vault_name, store_fernet)

    click.echo(f"✅ Pulled Bundle v2 for '{vault_name}' (seq {res.bundle_seq}, {len(res.merge.records)} records).")
    if res.merge.conflicts:
        click.echo(f"⚠️  Conflicts resolved deterministically for: {', '.join(res.merge.conflicts)}")
    if res.merge.rejected_local:
        ids = ", ".join(str(r.get("id")) for r in res.merge.rejected_local)
        click.echo(f"⚠️  Local changes no longer valid under the team's current key were set aside: {ids}")
    return True


def _merge_pulled_bundle(vault_name: str, source_path: str, vault_dir: str):
    """Verify the folder bundle against pinned trust and merge it into the state (under its lock).

    Returns the pull result, or None when there is nothing new and local membership
    changes are waiting to be pushed.
    """
    from ..core.folder_sync import pull_folder_v2
    from ..trust_store import check_pinned_genesis, trust_from_local_state
    from ..v2_vault import V2Vault

    with V2Vault.editing(vault_dir) as v2:
        local_state = v2.state
        trust = trust_from_local_state(local_state)
        res = pull_folder_v2(
            source_path,
            vault_name,
            local_records=local_state.get("records", []),
            expected_vault_id=local_state.get("vault_id"),
            trust=trust,
            self_user_id=(get_user_identity() or {}).get("user_id"),
            self_device_id=linked_device_id(get_user_identity() or {}),
        )
        if trust is None:
            check_pinned_genesis(res.membership_log)
        unpushed_ops = trust is not None and len(local_state.get("membership_log", [])) > trust.membership_len
        if unpushed_ops and trust is not None and res.bundle_hash != trust.bundle_hash:
            raise click.ClickException(
                f"Vault '{vault_name}' has membership changes that aren't pushed, and the shared copy changed too. "
                "Membership forks aren't merged: an admin must redo one side's member changes."
            )
        if unpushed_ops:
            click.echo(f"ℹ️  Nothing new for '{vault_name}'; your unpushed membership changes are kept.")
            return None
        # Local records the remote log no longer accepts (e.g. written before a key rotation)
        # are kept aside instead of being dropped, so their author can re-create them.
        rejected = [*local_state.get("rejected_records", []), *res.merge.rejected_local]
        v2.state = {
            **local_state,
            "vault_id": local_state.get("vault_id") or res.membership_log[0]["vault_id"],
            "membership_log": res.membership_log,
            "records": res.merge.records,
            "bundle_seq": res.bundle_seq,
            "last_bundle_hash": res.bundle_hash,
            "trust": res.trust.to_dict(),
            "rejected_records": rejected,
        }
    return res


def _push_v2_folder_if_migrated(vault_name: str, target_path: str, store_fernet) -> bool:
    """If vault has v2_state.json, push signed Bundle v2 (.sinduk2). Returns True if handled."""
    from ..core.folder_sync import push_folder_v2
    from ..core.identity import load_device_keys
    from ..v2_vault import V2Vault, is_v2

    vault_dir = VaultManager()._get_vault_dir(vault_name)
    if not is_v2(vault_dir):
        return False

    identity = get_user_identity()
    ed_priv, _ = load_device_keys(identity, store_fernet)
    with V2Vault.editing(vault_dir) as v2:
        out_path, next_seq = _push_state(v2.state, target_path, vault_name, identity, ed_priv, push_folder_v2)

    click.echo(f"✅ Pushed Bundle v2 '{vault_name}' (seq {next_seq}) to: {out_path}")
    return True


def _push_state(v2_state: dict, target_path: str, vault_name: str, identity: dict, ed_priv, push_folder_v2):
    """Sign and write the next bundle, then advance seq, hash and trust in v2_state (in place)."""
    next_seq = int(v2_state.get("bundle_seq", 0)) + 1
    out_path, new_hash = push_folder_v2(
        target_path,
        vault_name,
        membership_log=v2_state["membership_log"],
        records=v2_state.get("records", []),
        bundle_seq=next_seq,
        prev_bundle_hash=v2_state.get("last_bundle_hash", ""),
        author_user_id=identity["user_id"],
        author_device_id=identity["device_id"],
        author_ed_priv=ed_priv,
    )
    from ..core.membership import replay_membership_log
    from ..core.trust import trust_from_log

    v2_state["bundle_seq"] = next_seq
    v2_state["last_bundle_hash"] = new_hash
    v2_state["trust"] = trust_from_log(
        v2_state["membership_log"], replay_membership_log(v2_state["membership_log"]), next_seq, new_hash
    ).to_dict()
    return out_path, next_seq


def _pull_from_filesystem_handler(
    vault_name: str, source_path: str, sync_password: str | None, store_fernet, overwrite: bool
):
    """Handle pulling and importing a vault from a filesystem directory."""
    source_path = os.path.expanduser(source_path)
    try:
        if _pull_v2_folder_if_present(vault_name, source_path, store_fernet):
            return
    except Exception as e:
        click.echo(f"❌ Bundle v2 pull failed: {e}")
        return
    filename = f"{vault_name}.sinduk"
    filepath = os.path.join(source_path, filename)

    if not os.path.exists(filepath):
        legacy_filename = f"{vault_name}.pacli"
        legacy_filepath = os.path.join(source_path, legacy_filename)
        if os.path.exists(legacy_filepath):
            filename = legacy_filename
            filepath = legacy_filepath
        else:
            click.echo(f"❌ File not found: {filepath}")
            click.echo(f"   Expected a file named '{filename}' in {source_path}")
            return

    if not sync_password:
        sync_password = getpass("Sync password: ")

    try:
        with open(filepath, "rb") as f:
            blob = f.read()

        vm = VaultManager()
        stats = vm.import_vault_backup(vault_name, blob, sync_password, store_fernet, merge=not overwrite)
        vm.update_sync_status(vault_name, last_pull_at=int(time.time()))

        click.echo(
            f"✅ Pulled vault '{vault_name}': {stats['imported']} imported, "
            f"{stats['skipped']} skipped, {stats['errors']} errors."
        )
        logger.info(f"Vault '{vault_name}' pulled from {filepath}: {stats}")
    except ValueError as e:
        click.echo(f"❌ {e}")
    except Exception as e:
        click.echo(f"❌ Pull failed: {e}")
        logger.error(f"Sync pull failed: {e}")


def _push_to_server_handler(vault_name: str, server_url: str, token: str, store_fernet):
    click.echo(f"☁️ Pushing vault '{vault_name}' to {server_url}...")
    vm = VaultManager()
    try:
        blob = vm.export_vault_backup(vault_name, token, store_fernet)
        identity = get_user_identity()
        user_name = identity.get("user_name", "")
        res = push_to_server(vault_name, blob, server_url, token, user_name=user_name)
        vm.update_sync_status(
            vault_name,
            last_push_at=int(time.time()),
            last_push_version=res.get("version"),
            last_push_checksum=res.get("checksum"),
            server_url=server_url,
        )
        if res.get("updated"):
            click.echo(f"✅ Pushed vault '{vault_name}' (version {res['version']}) to server successfully!")
        else:
            click.echo(f"ℹ️ Vault '{vault_name}' is already up-to-date on server (version {res['version']}).")
        logger.info(f"Pushed vault '{vault_name}' to server: {res}")
    except Exception as e:
        click.echo(f"❌ Server push failed: {e}")
        logger.error(f"Server push error: {e}")


def _push_to_filesystem_handler(vault_name: str, target_path: str, sync_password: str | None, store_fernet):
    target_path = os.path.expanduser(target_path)
    os.makedirs(target_path, exist_ok=True)
    try:
        if _push_v2_folder_if_migrated(vault_name, target_path, store_fernet):
            return
    except Exception as e:
        click.echo(f"❌ Bundle v2 push failed: {e}")
        return

    if not sync_password:
        sync_password = getpass("Sync password (used to encrypt the file for transit): ")
        confirm_pass = getpass("Confirm sync password: ")
        if sync_password != confirm_pass:
            click.echo("❌ Passwords do not match.")
            return

    vm = VaultManager()
    try:
        blob = vm.export_vault_backup(vault_name, sync_password, store_fernet)
        filename = f"{vault_name}.sinduk"
        filepath = os.path.join(target_path, filename)

        with open(filepath, "wb") as f:
            f.write(blob)

        vm.update_sync_status(vault_name, last_push_at=int(time.time()))
        click.echo(f"✅ Pushed vault '{vault_name}' to: {filepath}")
        click.echo(f"   File size: {len(blob)} bytes (encrypted)")
        logger.info(f"Vault '{vault_name}' exported to {filepath}")
    except (ValueError, PermissionError) as e:
        click.echo(f"❌ {e}")
    except Exception as e:
        click.echo(f"❌ Export failed: {e}")
        logger.error(f"Sync export failed: {e}")


def _status_server_handler(vault_name: str, server_url: str, token: str):
    try:
        vm = VaultManager()
        local_st = vm.get_sync_status(vault_name)
        if local_st:
            click.echo(f"🏠 Local status for '{vault_name}':")
            if local_st.get("last_push_at"):
                lp_str = time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(local_st["last_push_at"]))
                v_str = f" (v{local_st['last_push_version']})" if local_st.get("last_push_version") else ""
                click.echo(f"   Last pushed: {lp_str}{v_str}")
            if local_st.get("last_pull_at"):
                lpl_str = time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(local_st["last_pull_at"]))
                v_str = f" (v{local_st['last_pull_version']})" if local_st.get("last_pull_version") else ""
                click.echo(f"   Last pulled: {lpl_str}{v_str}")

        status = get_server_status(vault_name, server_url, token)
        size_kb = (status.get("size") or 0) / 1024
        mod_time = (
            time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(status["updated_at"]))
            if status.get("updated_at")
            else "—"
        )
        click.echo(f"\n📦 Remote server status for vault '{vault_name}':")
        click.echo(f"   Server:     {server_url}")
        click.echo(f"   Version:    {status.get('version', 1)}")
        click.echo(f"   Size:       {size_kb:.1f} KB")
        click.echo(f"   Updated by: {status.get('updated_by', '—')}")
        click.echo(f"   Modified:   {mod_time}")
        click.echo(f"\n   To pull: sinduk sync pull {vault_name}")
    except Exception as e:
        click.echo(f"❌ Server status check failed: {e}")


def _status_filesystem_handler(vault_name: str, sync_path: str):
    sync_path = os.path.expanduser(sync_path)
    filepath = os.path.join(sync_path, f"{vault_name}.sinduk")

    if not os.path.exists(filepath):
        legacy_filepath = os.path.join(sync_path, f"{vault_name}.pacli")
        if os.path.exists(legacy_filepath):
            filepath = legacy_filepath
        else:
            click.echo(f"📭 No sync file found for vault '{vault_name}' at {sync_path}")
            return

    vm = VaultManager()
    local_st = vm.get_sync_status(vault_name)
    if local_st:
        click.echo(f"🏠 Local status for '{vault_name}':")
        if local_st.get("last_push_at"):
            lp_str = time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(local_st["last_push_at"]))
            click.echo(f"   Last pushed: {lp_str}")
        if local_st.get("last_pull_at"):
            lpl_str = time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(local_st["last_pull_at"]))
            click.echo(f"   Last pulled: {lpl_str}")

    stat = os.stat(filepath)
    size_kb = stat.st_size / 1024
    mod_time = time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(stat.st_mtime))

    click.echo(f"\n📦 Sync file for vault '{vault_name}':")
    click.echo(f"   Path:     {filepath}")
    click.echo(f"   Size:     {size_kb:.1f} KB")
    click.echo(f"   Modified: {mod_time}")
    click.echo(f"\n   To pull: sinduk sync pull {vault_name} --from {sync_path}")


# ------------------------------------------------------------------
# Push / Pull / Status Commands
# ------------------------------------------------------------------


@sync.command("push")
@click.argument("vault_name")
@click.option("--to", "-t", "target_path", default=None, help="Destination directory path (e.g. ~/Dropbox/pacli/).")
@click.option("--server", "-s", "server_url", default=None, help="Sync server URL (overrides saved config).")
@click.option("--token", "token", default=None, help="Sync server token (overrides saved config).")
@click.option(
    "--password", "-p", "sync_password", default=None, help="Password for file export (not needed for server)."
)
@master_password_required
def sync_push(vault_name, target_path, server_url, token, sync_password):
    """
    Push an encrypted vault backup to a shared path or sync server.

    Examples:
        # Push to self-hosted server
        sinduk sync push team-infra

        # Push to specific server with token
        sinduk sync push team-infra --server http://192.168.1.50:58380 --token <tok>

        # Push to filesystem folder
        sinduk sync push team-infra --to ~/Dropbox/sinduk/
    """
    store = SecretStore()
    store.require_fernet()
    if store.fernet is None:
        click.echo(NO_MASTER_KEY_MSG)
        return
    fernet = store.fernet

    server_url, token = resolve_server_params(server_url, token)

    # Server mode
    if server_url and not target_path:
        if not token:
            click.echo(NO_TOKEN_MSG)
            click.echo("   Use --token <tok> or 'sinduk sync config set --token <tok>'.")
            return

        _push_to_server_handler(vault_name, server_url, token, fernet)
        return

    # Filesystem mode
    if not target_path:
        click.echo("❌ Please specify --to <directory_path> or configure a sync server with 'sinduk sync config set'.")
        return

    _push_to_filesystem_handler(vault_name, target_path, sync_password, fernet)


@sync.command("pull")
@click.argument("vault_name")
@click.option(
    "--from", "-f", "source_path", default=None, help="Source directory path containing the .sinduk or .pacli file."
)
@click.option("--server", "-s", "server_url", default=None, help="Sync server URL (overrides saved config).")
@click.option("--token", "token", default=None, help="Sync server token (overrides saved config).")
@click.option(
    "--password", "-p", "sync_password", default=None, help="Password for file import (not needed for server)."
)
@click.option("--overwrite", is_flag=True, default=False, help="Overwrite existing secrets (default: skip duplicates).")
@master_password_required
def sync_pull(vault_name, source_path, server_url, token, sync_password, overwrite):
    """
    Pull and import an encrypted vault backup from a shared path or sync server.

    Examples:
        # Pull from server
        sinduk sync pull team-infra

        # Pull from filesystem folder
        sinduk sync pull team-infra --from ~/Dropbox/sinduk/
    """
    store = SecretStore()
    store.require_fernet()
    if store.fernet is None:
        click.echo(NO_MASTER_KEY_MSG)
        return
    fernet = store.fernet

    server_url, token = resolve_server_params(server_url, token)

    if server_url and not source_path:
        if not token:
            click.echo(NO_TOKEN_MSG)
            return
        _pull_from_server_handler(vault_name, server_url, token, fernet, overwrite)
        return

    if not source_path:
        click.echo(
            "❌ Please specify --from <directory_path> or configure a sync server with 'sinduk sync config set'."
        )
        return

    _pull_from_filesystem_handler(vault_name, source_path, sync_password, fernet, overwrite)


@sync.command("status")
@click.argument("vault_name")
@click.option("--path", "-p", "sync_path", default=None, help="Sync directory path.")
@click.option("--server", "-s", "server_url", default=None, help="Sync server URL.")
@click.option("--token", "token", default=None, help="Sync server token.")
def sync_status(vault_name, sync_path, server_url, token):
    """Check if a vault has updates available at the sync path or server."""
    server_url, token = resolve_server_params(server_url, token)

    # Server mode
    if server_url and not sync_path:
        if not token:
            click.echo(NO_TOKEN_MSG)
            return
        _status_server_handler(vault_name, server_url, token)
        return

    # Filesystem mode
    if not sync_path:
        click.echo(
            "❌ Please specify --path <directory_path> or configure a sync server with 'sinduk sync config set'."
        )
        return

    _status_filesystem_handler(vault_name, sync_path)
