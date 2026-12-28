"""CLI commands for multi-device linking/revocation (#113) and offline recovery keys (#114)."""

import json
import os
import re
import socket
import urllib.parse
import click
import requests  # type: ignore

from ..core.identity import (
    create_device_pairing_code,
    create_recovery_identity,
    decode_device_pairing_code,
    decode_recovery_identity,
)
from ..decorators import master_password_required
from ..helpers import resolve_vault_target
from ..log import get_logger
from ..store import SecretStore
from ..sync_client import RelayTransport, _normalize_and_validate_server_url, auto_push_vault, resolve_server_params
from .. import vault as vault_mod
from ..vault import VaultManager, VaultRole, get_local_user_identity, get_user_identity, set_user_identity

logger = get_logger("sinduk.commands.device")
_NO_IDENTITY_ERR = "No identity set. Run 'sinduk team init' first."
_SAFE_DEVICE_ID_RE = re.compile(r"^[A-Za-z0-9._-]+$")


@click.group()
def device():
    """💻 Manage linked devices and revoke lost devices."""


@device.command("link")
@click.option("--name", "device_name", default="", help="Friendly name for the new device (defaults to hostname).")
@click.option("--pair", "pairing_code", default=None, help="Pairing code from a new device to authorize it.")
@click.option("--owner", "owner_id", default=None, help="On the new device: the user_id it was linked to.")
@click.option("--force", is_flag=True, default=False, help="Replace this machine's existing identity.")
@click.option("--yes", "-y", is_flag=True, default=False, help="With --pair: skip the safety-code confirmation.")
@click.option("--vault", "-v", "vault_name", default=None, help="Vault to link the device to.")
@click.option("--project", default=None, help="Project name (use with --env).")
@click.option("--env", "env_name", default=None, help="Environment name (use with --project).")
@click.option("--all", "all_vaults", is_flag=True, default=False, help="Link device to all accessible vaults.")
@click.option("--json", "as_json", is_flag=True, default=False, help="Output pairing details as JSON.")
def device_link(device_name, pairing_code, owner_id, force, yes, vault_name, project, env_name, all_vaults, as_json):
    """Link a new device to your account.

    \b
    1. New device:      sinduk device link --name laptop     (prints a pairing code)
    2. Existing device: sinduk device link --pair CODE --all (then push the vaults)
    3. New device:      sinduk device link --owner <user_id> (then pull the vaults)
    """
    if owner_id is not None:
        _set_device_owner(owner_id.strip())
        return
    if pairing_code is None:
        _start_pairing(device_name, force, as_json)
        return
    _authorize_pairing(pairing_code, resolve_vault_target(vault_name, project, env_name), all_vaults, as_json, yes)


def _start_pairing(device_name: str, force: bool, as_json: bool) -> None:
    """Create this device's keys (kept encrypted under its master key) and print the pairing code."""
    store = SecretStore()
    if not store.is_master_set():
        raise click.ClickException("Set a master password on this device first: sinduk init")
    existing = get_user_identity()
    if existing.get("user_id") and not force:
        raise click.ClickException(
            f"This machine already has the identity {existing['user_id']}. Linking it as a device of another "
            "account replaces that identity; re-run with --force to do so (a backup is kept)."
        )
    fernet = store.require_fernet()
    name = device_name.strip() or socket.gethostname() or "new-device"
    try:
        pairing = create_device_pairing_code(name, fernet)
    except ValueError as e:
        raise click.ClickException(str(e))
    vault_mod.save_linked_device_identity(pairing, backup_existing=bool(existing))

    public = {k: pairing[k] for k in ("device_id", "device_name", "safety_code", "pairing_code")}
    if as_json:
        click.echo(json.dumps(public, indent=2))
        return
    click.echo(f"💻 Device pairing code for '{name}' ({pairing['device_id']}):")
    click.echo(f"   Safety code:  {pairing['safety_code']}")
    click.echo(f"\n   Pairing code: {pairing['pairing_code']}")
    click.echo("\nOn an existing device of your account, check the safety code matches, then run:")
    click.echo(f"   sinduk device link --pair {pairing['pairing_code']} --all")


def _set_device_owner(owner_id: str) -> None:
    identity = get_user_identity()
    if not identity.get("linked_device"):
        raise click.ClickException("This machine isn't waiting to be linked. Run 'sinduk device link' first.")
    if not owner_id.startswith("sdk_"):
        raise click.ClickException(f"'{owner_id}' isn't a user_id (expected 'sdk_…', shown by 'sinduk team whoami').")
    vault_mod.set_linked_device_owner(owner_id)
    click.echo(f"✅ This device will act for {owner_id}. Pull a vault to finish: sinduk sync pull <vault> --from …")
    click.echo("   The pull is refused unless that vault lists this device under that account.")


def _authorize_pairing(pairing_code: str, target_vault, all_vaults: bool, as_json: bool, yes: bool = False) -> None:
    """On an existing device: sign add_device for the new device in each vault."""
    identity = get_user_identity()
    if not identity:
        raise click.ClickException(_NO_IDENTITY_ERR)
    store = SecretStore()
    if not store.is_master_set():
        raise click.ClickException("Master password not set. Run 'sinduk init' first.")
    if not target_vault and not all_vaults:
        raise click.ClickException(
            "Choose what the new device may open: --vault <name> (or --project and --env) for one vault, "
            "or --all for every vault you have."
        )
    fernet = store.require_fernet()
    device = _confirm_pairing_code(pairing_code, as_json, yes)

    vm = VaultManager()
    target_user_id = identity["user_id"]
    vaults_to_link = [target_vault] if target_vault else [v["name"] for v in vm.list_vaults()]
    if not vaults_to_link:
        raise click.ClickException("There are no vaults on this computer to link the device to.")
    linked, skipped = _link_device_in_vaults(vm, vaults_to_link, device, target_user_id, fernet)
    if target_vault and skipped:
        raise click.ClickException(skipped[0]["error"])

    if as_json:
        click.echo(json.dumps({"device_id": device["device_id"], "linked": linked, "skipped": skipped}, indent=2))
        return
    click.echo(f"✅ Linked device '{device['device_name']}' ({device['device_id']}) in {len(linked)} vault(s).")
    for item in skipped:
        click.echo(f"   ⏭️  {item['vault']}: {item['error']}")
    click.echo("\nPush those vaults, then on the new device run:")
    click.echo(f"   sinduk device link --owner {target_user_id}")


def _confirm_pairing_code(pairing_code: str, as_json: bool, yes: bool) -> dict:
    """Decode the new device's code and have the user compare its safety code."""
    try:
        device = decode_device_pairing_code(pairing_code)
    except ValueError as e:
        raise click.ClickException(str(e))
    # The safety code is computed here from the keys in the code, so a swapped code shows a
    # different number than the new device displays.
    click.echo(f"🔒 Safety code for '{device['device_name']}': {device['safety_code']}", err=as_json)
    if not yes and not click.confirm("Does it match the code shown on the new device?", err=as_json):
        raise click.ClickException("Not linked.")
    return device


def _link_device_in_vaults(
    vm: VaultManager, vaults: list[str], device: dict, target_user_id: str, fernet
) -> tuple[list[dict], list[dict]]:
    """Link the device in each vault. Returns (linked, skipped); one failure doesn't stop the rest."""
    linked, skipped = [], []
    for vname in vaults:
        try:
            result = vm.link_device(
                vname,
                target_user_id=target_user_id,
                device_id=device["device_id"],
                device_name=device["device_name"],
                ed25519_pk=device["ed25519_pk"],
                x25519_pk=device["x25519_pk"],
                master_fernet=fernet,
            )
            linked.append(result)
        except (ValueError, PermissionError) as e:
            skipped.append({"vault": vname, "error": str(e)})
    return linked, skipped


def _revoke_device_on_relay(server_url: str, token: str, device_id: str) -> bool:
    """Validate relay URL and device_id, then revoke the device on the Relay v2 API."""
    if not _SAFE_DEVICE_ID_RE.fullmatch(device_id):
        raise click.ClickException(f"Invalid device ID: '{device_id}'.")
    base_url, err = _normalize_and_validate_server_url(server_url.strip())
    if err or not base_url:
        raise click.ClickException(err or f"Invalid relay server URL: '{server_url}'.")
    url = f"{base_url}/api/v2/org/devices/{urllib.parse.quote(device_id, safe='')}/revoke"
    try:
        resp = requests.post(url, headers={"Authorization": f"Bearer {token}"}, timeout=10)  # NOSONAR
        return resp.status_code == 200
    except requests.exceptions.RequestException as e:
        logger.warning("Relay device revoke failed: %s", e)
        return False


def _revoke_device_in_vaults(
    vm: VaultManager, vault_names: list[str], device_id: str, fernet, strict: bool
) -> tuple[list[dict], list[tuple[str, str]]]:
    """
    Revoke device_id in each vault. Each vault is revoked (and rotated) on its own, so one
    failure doesn't stop the rest. Returns (revoked, failed[(vault, reason)]). With strict
    (a single named vault), a failure is an error.
    """
    revoked_in: list[dict] = []
    failed: list[tuple[str, str]] = []
    for vname in vault_names:
        try:
            revoked_in.append(vm.revoke_device(vname, device_id, fernet))
        except (ValueError, PermissionError) as e:
            if strict:
                raise click.ClickException(f"Vault '{vname}': {e}")
            failed.append((vname, str(e)))
    return revoked_in, failed


@device.command("revoke")
@click.argument("device_id")
@click.option("--vault", "-v", "vault_name", default=None, help="Vault to revoke the device from.")
@click.option("--project", default=None, help="Project name (use with --env).")
@click.option("--env", "env_name", default=None, help="Environment name (use with --project).")
@click.option("--all", "all_vaults", is_flag=True, default=False, help="Revoke from all accessible vaults.")
@click.option("--server", "server_url", default=None, help="Relay server URL to cut off relay access immediately.")
@click.option("--token", "api_token", default=None, help="Relay admin bearer token.")
@master_password_required
def device_revoke(device_id, vault_name, project, env_name, all_vaults, server_url, api_token):
    """Revoke DEVICE_ID, rotate affected vault keys, and optionally cut off relay access."""
    if not get_user_identity():
        raise click.ClickException(_NO_IDENTITY_ERR)

    target_vault = resolve_vault_target(vault_name, project, env_name)
    fernet = SecretStore().require_fernet()
    vm = VaultManager()

    vault_names = [target_vault] if target_vault else [v["name"] for v in vm.list_vaults()]
    if not vault_names and not all_vaults:
        raise click.ClickException("No vaults found to revoke device from.")

    revoked_in, failed = _revoke_device_in_vaults(vm, vault_names, device_id, fernet, strict=bool(target_vault))

    relay_cut = False
    if server_url or api_token:
        resolved_server, resolved_token = resolve_server_params(server_url, api_token)
        if resolved_server and resolved_token:
            relay_cut = _revoke_device_on_relay(resolved_server, resolved_token, device_id)

    click.echo(f"🔒 Revoked device '{device_id}' and rotated keys in {len(revoked_in)} vault(s).")
    for vname, reason in failed:
        click.echo(f"   ⏭️  {vname}: {reason}")
    if relay_cut:
        click.echo("☁️ Relay access cut off immediately.")
    if failed and not revoked_in:
        raise click.ClickException(f"Device '{device_id}' was not revoked anywhere.")


@device.command("list")
@click.option("--vault", "-v", "vault_name", default=None, help="Vault name.")
@click.option("--project", default=None, help="Project name (use with --env).")
@click.option("--env", "env_name", default=None, help="Environment name (use with --project).")
@click.option("--json", "as_json", is_flag=True, default=False, help="Output devices as JSON.")
def device_list(vault_name, project, env_name, as_json):
    """List linked and revoked devices in a vault."""
    target_vault = resolve_vault_target(vault_name, project, env_name)
    if not target_vault:
        raise click.ClickException("Specify a vault with --vault or --project/--env.")
    if not get_user_identity():
        raise click.ClickException(_NO_IDENTITY_ERR)

    vm = VaultManager()
    try:
        devices = vm.list_devices(target_vault)
    except (ValueError, PermissionError) as e:
        raise click.ClickException(str(e))

    if as_json:
        click.echo(json.dumps(devices, indent=2))
        return

    if not devices:
        click.echo(f"(No linked devices in vault '{target_vault}')")
        return

    click.echo(f"💻 Devices in '{target_vault}':")
    for d in devices:
        click.echo(f"   • {d['device_id']}  {d['device_name']:18}  user={d['user_id']}  status={d['status']}")


@click.group()
def recovery():
    """🛟 Manage offline recovery admin keys for vaults."""


@recovery.command("personal")
@click.option("--rotate", is_flag=True, default=False, help="Replace an existing Personal Recovery Key.")
@click.option("--json", "as_json", is_flag=True, default=False, help="Output recovery key as JSON.")
@master_password_required
def recovery_personal(rotate, as_json):
    """Generate or rotate an offline Personal Recovery Key (wrapped in recovery_wrap.bin)."""
    store = SecretStore()
    store.require_fernet()
    if store.has_personal_recovery_key() and not rotate:
        status = store.get_personal_recovery_status()
        raise click.ClickException(
            f"Personal Recovery Key already configured (key_id={status.get('key_id') or 'unknown'}). "
            "Pass --rotate to generate a replacement."
        )

    rec = store.create_personal_recovery_key()
    if as_json:
        click.echo(
            json.dumps(
                {
                    "key_id": rec["key_id"],
                    "created_at": rec["created_at"],
                    "SINDUK_PERSONAL_RECOVERY_KEY": rec["token"],
                },
                indent=2,
            )
        )
        return

    click.echo(f"🛟 Offline Personal Recovery Key created (key_id={rec['key_id']}).")
    click.echo("⚠️  Store this key offline — it is printed ONCE and resets a forgotten local master password:")
    click.echo(f"\nSINDUK_PERSONAL_RECOVERY_KEY={rec['token']}\n")


def _add_recovery_to_vaults(
    vm: VaultManager, vault_names: list[str], rec: dict, fernet, strict: bool
) -> tuple[list[str], list[tuple[str, str]]]:
    added: list[str] = []
    failed: list[tuple[str, str]] = []
    for vname in vault_names:
        try:
            vm.add_member(
                vname,
                rec["user_id"],
                "recovery",
                role=VaultRole.ADMIN.value,
                master_fernet=fernet,
                target_public_key=rec["public_key"],
                target_signing_key=rec.get("ed25519_pk"),
            )
            added.append(vname)
        except (ValueError, PermissionError, RuntimeError) as e:
            if strict:
                raise click.ClickException(str(e))
            failed.append((vname, str(e)))
    return added, failed


def _render_recovery_create_output(
    rec: dict, added: list[str], failed: list[tuple[str, str]], single_target: bool, as_json: bool
) -> None:
    """Format CLI output for recovery key creation in JSON or human-readable form."""
    if as_json:
        payload: dict = {
            "user_id": rec["user_id"],
            "user_name": "recovery",
            "role": "admin",
            "SINDUK_RECOVERY_KEY": rec["token"],
        }
        if single_target:
            payload["vault"] = added[0]
        else:
            payload["vaults"] = added
            if failed:
                payload["skipped"] = [{"vault": n, "reason": r} for n, r in failed]
        click.echo(json.dumps(payload, indent=2))
        return

    targets_label = f"'{added[0]}'" if len(added) == 1 else f"{len(added)} vault(s): {', '.join(added)}"
    click.echo(f"🛟 Offline recovery admin 'recovery' ({rec['user_id']}) added to {targets_label}.")
    for skipped_vault, reason in failed:
        click.echo(f"   ⏭️  Skipped {skipped_vault}: {reason}")
    click.echo("⚠️  Store this recovery key offline — it is printed ONCE and grants admin access:")
    click.echo(f"\nSINDUK_RECOVERY_KEY={rec['token']}\n")


@recovery.command("create")
@click.option("--vault", "-v", "vault_name", default=None, help="Vault to add the recovery admin to.")
@click.option("--project", default=None, help="Project name (use with --env).")
@click.option("--env", "env_name", default=None, help="Environment name (use with --project).")
@click.option(
    "--all", "all_vaults", is_flag=True, default=False, help="Cover all accessible vaults where you are admin."
)
@click.option("--json", "as_json", is_flag=True, default=False, help="Output recovery key as JSON.")
@master_password_required
def recovery_create(vault_name, project, env_name, all_vaults, as_json):
    """Generate a print-once offline recovery keypair and add it as an admin member ('recovery')."""
    if not get_user_identity():
        raise click.ClickException(_NO_IDENTITY_ERR)
    target_vault = resolve_vault_target(vault_name, project, env_name)
    if target_vault and all_vaults:
        raise click.ClickException("Specify either --vault/--project or --all, not both.")
    if not target_vault and not all_vaults:
        raise click.ClickException("Specify a vault with --vault, --project/--env, or --all.")

    store = SecretStore()
    fernet = store.require_fernet()
    rec = create_recovery_identity()
    vm = VaultManager()

    vault_names = [target_vault] if target_vault else [v["name"] for v in vm.list_vaults()]
    if not vault_names:
        raise click.ClickException("No accessible vaults found.")

    added, failed = _add_recovery_to_vaults(vm, vault_names, rec, fernet, strict=bool(target_vault))
    if not added:
        summary = "; ".join(f"{name}: {err}" for name, err in failed)
        raise click.ClickException(f"Could not add recovery key to any vault ({summary}).")

    _render_recovery_create_output(rec, added, failed, single_target=bool(target_vault), as_json=as_json)


def _ensure_vault_available_for_restore(
    vm: VaultManager, target_vault: str, raw_rec: str, pull: bool, server_url: str | None, api_token: str | None
) -> None:
    if pull:
        res_url, res_tok = resolve_server_params(server_url, api_token)
        if not res_url or not res_tok:
            raise click.ClickException("--pull requires a configured relay server URL and bearer token.")
        from ..v2_sync import pull_v2

        prev_rec_env = os.environ.get("SINDUK_RECOVERY_KEY")
        try:
            os.environ["SINDUK_RECOVERY_KEY"] = raw_rec
            pulled = pull_v2(target_vault, RelayTransport(res_url, res_tok), store_fernet=None)
            if pulled is None:
                raise click.ClickException(f"Vault '{target_vault}' not found on relay.")
        except click.ClickException:
            raise
        except Exception as exc:
            raise click.ClickException(f"Failed to pull '{target_vault}': {exc}") from exc
        finally:
            if prev_rec_env is None:
                os.environ.pop("SINDUK_RECOVERY_KEY", None)
            else:
                os.environ["SINDUK_RECOVERY_KEY"] = prev_rec_env
        return

    if vm.get_vault(target_vault) is None:
        raise click.ClickException(
            f"Vault '{target_vault}' is not stored locally. Pass --pull (with relay configured) to fetch it first."
        )


def _push_restored_vault(target_vault: str, fernet) -> None:
    prev_rec_env = os.environ.pop("SINDUK_RECOVERY_KEY", None)
    try:
        sync_res = auto_push_vault(target_vault, fernet)
    finally:
        if prev_rec_env is not None:
            os.environ["SINDUK_RECOVERY_KEY"] = prev_rec_env
    if sync_res.get("synced"):
        click.echo(f"☁️ Pushed updated membership for '{target_vault}' (v{sync_res.get('version')}).")
    else:
        click.echo(
            f"⚠️  Warning: could not push to relay ({sync_res.get('error') or sync_res.get('reason')}).", err=True
        )


@recovery.command("restore")
@click.option("--vault", "-v", "vault_name", default=None, help="Vault name to restore admin access for.")
@click.option("--project", default=None, help="Project name (use with --env).")
@click.option("--env", "env_name", default=None, help="Environment name (use with --project).")
@click.option(
    "--recovery-key", default=None, help="Offline vault recovery key (sinduk_recovery_…; reads env or prompts)."
)
@click.option("--name", "identity_name", default=None, help="Display name if creating a replacement local identity.")
@click.option("--remove-user", default=None, help="Optional lost/compromised sinduk_user_id to remove and rotate key.")
@click.option("--rotate-recovery", is_flag=True, default=False, help="Replace the used recovery key with a fresh one.")
@click.option("--pull", is_flag=True, default=False, help="Pull the vault bundle from the configured relay first.")
@click.option("--push", is_flag=True, default=False, help="Push updated membership bundle to the configured relay.")
@click.option("--server", "server_url", default=None, help="Relay server URL (with --pull / --push).")
@click.option("--token", "api_token", default=None, help="Relay bearer token (with --pull / --push).")
@master_password_required
def recovery_restore(
    vault_name,
    project,
    env_name,
    recovery_key,
    identity_name,
    remove_user,
    rotate_recovery,
    pull,
    push,
    server_url,
    api_token,
):
    """Restore admin access to a vault using an offline SINDUK_RECOVERY_KEY."""
    target_vault = resolve_vault_target(vault_name, project, env_name)
    if not target_vault:
        raise click.ClickException("Specify a vault with --vault or --project/--env.")

    raw_rec = (recovery_key or os.environ.get("SINDUK_RECOVERY_KEY") or "").strip()
    if not raw_rec:
        raw_rec = click.prompt("🛟 Offline Vault Recovery Key (sinduk_recovery_…)", hide_input=True).strip()
    try:
        rec_identity = decode_recovery_identity(raw_rec)
    except ValueError as exc:
        raise click.ClickException(str(exc)) from exc

    store = SecretStore()
    fernet = store.require_fernet()
    vm = VaultManager()
    _ensure_vault_available_for_restore(vm, target_vault, raw_rec, pull, server_url, api_token)

    local_identity = get_local_user_identity()
    if not local_identity:
        chosen_name = (identity_name or "").strip() or click.prompt("New local identity name (e.g. Alice Recovery)")
        local_identity = set_user_identity(chosen_name.strip(), master_fernet=fernet)
        click.echo(
            f"🆔 Created replacement local identity '{local_identity['user_name']}' ({local_identity['user_id']})."
        )

    try:
        res = vm.restore_admin_with_recovery(
            target_vault,
            rec_identity=rec_identity,
            target_identity=local_identity,
            master_fernet=fernet,
            remove_user_id=remove_user,
            rotate_recovery=rotate_recovery,
        )
    except (ValueError, PermissionError, RuntimeError) as exc:
        raise click.ClickException(str(exc)) from exc

    click.echo(
        f"✅ Restored admin access to '{target_vault}' for {local_identity['user_name']} "
        f"({res['user_id']}, {res['action']})."
    )
    if res.get("removed_lost_user"):
        click.echo(f"🔒 Removed '{remove_user}' and rotated the vault encryption key.")

    new_rec = res.get("new_recovery")
    if new_rec:
        click.echo("\n🛟 Rotated offline recovery key (stored ONCE):")
        click.echo(f"\nSINDUK_RECOVERY_KEY={new_rec['token']}\n")

    if push:
        _push_restored_vault(target_vault, fernet)
