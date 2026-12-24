"""
CLI commands for team vault management.

Provides the `sinduk team` command group for managing shared vaults,
members, and permissions.
"""

import click
import datetime
from ..vault import VaultManager, set_user_identity, get_user_identity
from ..store import SecretStore
from ..decorators import master_password_required
from ..log import get_logger

logger = get_logger("sinduk.commands.team")
CANCELLED_MSG = "Cancelled."
NO_IDENTITY_MSG = "❌ No identity set. Run 'sinduk team init' first."
NO_MASTER_KEY_MSG = "❌ Master key is not loaded."


@click.group()
def team():
    """👥 Team vault management — create and share encrypted vaults."""
    pass


@team.command("init")
def team_init():
    """Initialize team features and set your user identity."""
    existing = get_user_identity()
    if existing:
        click.echo(f"📋 Current identity: {existing['user_name']} ({existing['user_id']})")
        if not click.confirm("Do you want to update your identity?"):
            return

    store = SecretStore()
    # The master key encrypts the identity's private keys and is needed to create the
    # signing identity (sinduk_id) that vaults are shared with.
    fernet = store.require_fernet() if store.is_master_set() else None

    user_name = click.prompt("Enter your display name (e.g., 'John Doe')")
    identity = set_user_identity(user_name, master_fernet=fernet)
    click.echo("\n✅ Identity set!")
    click.echo(f"   User ID:     {identity['user_id']}")
    click.echo(f"   Name:        {identity['user_name']}")
    if identity.get("sinduk_id"):
        click.echo(f"   Sinduk ID:   {identity['sinduk_id']}")
    else:
        click.echo(
            "   ⚠️  No master password set: run 'sinduk init', then 'sinduk team init' again to get a sinduk_id."
        )
    if identity.get("public_key"):
        click.echo(f"   Public Key:  x25519_pk_{identity['public_key']}")
        click.echo(f"   Fingerprint: {identity.get('fingerprint', '—')}")
    click.echo("\n💡 Run 'sinduk team whoami' or 'sinduk team id' to view your identity.")
    click.echo("   To join a vault, send your Sinduk ID to its admin. They run:")
    click.echo("   sinduk team add-member <vault> --id <sinduk_id>")
    click.echo("   or send you a join code from 'sinduk team invite'.")


@team.command("whoami")
def team_whoami():
    """Show your current team identity."""
    identity = get_user_identity()
    if not identity:
        click.echo(NO_IDENTITY_MSG)
        return
    click.echo(f"👤 User ID:     {identity['user_id']}")
    click.echo(f"   Name:        {identity['user_name']}")
    if identity.get("public_key"):
        click.echo(f"   Public Key:  x25519_pk_{identity['public_key']}")
        click.echo(f"   Fingerprint: {identity.get('fingerprint', '—')}")
    cstr = datetime.datetime.fromtimestamp(identity.get("created_at", 0)).strftime("%Y-%m-%d %H:%M:%S")
    click.echo(f"   Created:     {cstr}")


@team.command("id")
@click.option("--copy", "-c", is_flag=True, default=False, help="Copy public key to clipboard.")
def team_id(copy):
    """Show your public identity for team onboarding."""
    identity = get_user_identity()
    if not identity:
        click.echo(NO_IDENTITY_MSG)
        return
    pub = identity.get("public_key", "")
    full_pub = f"x25519_pk_{pub}" if pub else ""
    sinduk_id = identity.get("sinduk_id", "")
    safety_code = identity.get("safety_code", "")
    click.echo(f"📋 User ID:     {identity['user_id']}")
    click.echo(f"   Name:        {identity['user_name']}")
    if sinduk_id:
        click.echo(f"   Sinduk ID:   {sinduk_id}")
    if safety_code:
        click.echo(f"   Safety Code: {safety_code}")
    click.echo(f"   Public Key:  {full_pub or '—'}")
    if identity.get("fingerprint"):
        click.echo(f"   Fingerprint: {identity['fingerprint']}")
    copy_val = sinduk_id or full_pub
    if copy and copy_val:
        try:
            import pyperclip

            pyperclip.copy(copy_val)
            click.echo("\n📋 Public identity copied to clipboard!")
        except Exception:
            logger.info("Failed to copy public identity to clipboard.")


def _warn_if_low_admins(vm: VaultManager, vault_name: str) -> None:
    """Warn when a vault has fewer than 2 admins."""
    try:
        if vm.has_fewer_than_two_admins(vault_name):
            click.echo(
                f"⚠️  Warning: Vault '{vault_name}' has fewer than 2 admins. "
                f"Add another admin or run 'sinduk recovery create --vault {vault_name}'."
            )
    except Exception as e:
        logger.debug("Admin count check skipped: %s", e)


def _try_auto_push(vault_name: str, fernet) -> None:
    """Helper to auto-push vault changes to sync server if configured."""
    try:
        from ..sync_client import auto_push_vault

        res = auto_push_vault(vault_name, fernet)
        if res.get("synced"):
            v_str = f" (v{res['version']})" if res.get("version") else ""
            click.echo(f"☁️ Auto-synced vault '{vault_name}'{v_str} to server.")
        elif res.get("reason") == "error":
            click.echo("⚠️ Sync note: Saved locally (sync server unreachable).")
    except Exception as e:
        logger.debug(f"Auto-push error ignored: {e}")


@team.command("create-vault")
@click.argument("name")
@click.option("--description", "-d", default="", help="Optional description for the vault.")
@master_password_required
def create_vault(name, description):
    """Create a new shared vault.

    NAME should be alphanumeric with hyphens (e.g., 'team-infra', 'prod-keys').
    """
    identity = get_user_identity()
    if not identity:
        click.echo(NO_IDENTITY_MSG)
        return

    store = SecretStore()
    store.require_fernet()
    if store.fernet is None:
        click.echo(NO_MASTER_KEY_MSG)
        return
    fernet = store.fernet

    vm = VaultManager()
    try:
        meta = vm.create_vault(name, description=description, master_fernet=fernet)
        click.echo(f"\n✅ Vault '{name}' created!")
        click.echo(f"   Vault ID:     {meta['id']}")
        click.echo(f"   Owner:        {identity['user_name']} ({identity['user_id']})")
        click.echo("   Your role:    admin")
        if description:
            click.echo(f"   Description:  {description}")
        _try_auto_push(name, fernet)
        _warn_if_low_admins(vm, name)
        click.echo(f"\n💡 Use 'sinduk add --vault {name} ...' to add secrets to this vault.")
        click.echo(f"   Use 'sinduk team add-member {name} --id <sinduk_id>' to add team members.")
    except (ValueError, RuntimeError) as e:
        click.echo(f"❌ {e}")


@team.command("list-vaults")
@click.option("--all", "include_all", is_flag=True, help="Show vaults from all sync servers.")
def list_vaults(include_all: bool):
    """List all vaults you have access to."""
    identity = get_user_identity()
    if not identity:
        click.echo(NO_IDENTITY_MSG)
        return

    from ..sync_client import resolve_server_params

    active_server, _ = resolve_server_params()
    vm = VaultManager()
    vaults = vm.list_vaults(server_url=active_server, include_all=include_all)

    if not vaults:
        click.echo("📭 No vaults found. Create one with 'sinduk team create-vault <name>'.")
        return

    click.echo("🗄️  Your vaults:\n")
    click.echo(f"{'Name':20}  {'Role':8}  {'Secrets':8}  {'Description':30}  {'Created':20}")
    click.echo("-" * 90)
    for v in vaults:
        cstr = (
            datetime.datetime.fromtimestamp(v.get("created_at", 0)).strftime("%Y-%m-%d %H:%M")
            if v.get("created_at")
            else ""
        )
        click.echo(
            f"{v['name']:20}  {v['role']:8}  {v.get('secret_count', 0):<8}  "
            f"{v.get('description', '')[:30]:30}  {cstr:20}"
        )


def _display_sync_status(sync_st: dict) -> None:
    """Print vault sync status details if available."""
    if not sync_st:
        return
    click.echo("\n🔄 Sync Status:")
    if sync_st.get("last_push_at"):
        pstr = datetime.datetime.fromtimestamp(sync_st["last_push_at"]).strftime("%Y-%m-%d %H:%M:%S")
        vstr = f" (v{sync_st['last_push_version']})" if sync_st.get("last_push_version") else ""
        click.echo(f"   Last Pushed:  {pstr}{vstr}")
    if sync_st.get("last_pull_at"):
        plstr = datetime.datetime.fromtimestamp(sync_st["last_pull_at"]).strftime("%Y-%m-%d %H:%M:%S")
        vstr = f" (v{sync_st['last_pull_version']})" if sync_st.get("last_pull_version") else ""
        click.echo(f"   Last Pulled:  {plstr}{vstr}")


def _display_members(members: list) -> None:
    """Print member list for a vault."""
    click.echo(f"\n👥 Members ({len(members)}):")
    for m in members:
        astr = datetime.datetime.fromtimestamp(m.get("added_at", 0)).strftime("%Y-%m-%d") if m.get("added_at") else ""
        pub_info = " [PK]" if m.get("public_key") else ""
        click.echo(f"   • {m['user_name']} ({m['user_id']}){pub_info}  —  {m['role']}  (since {astr})")


@team.command("vault-info")
@click.argument("name")
def vault_info(name):
    """Show detailed information about a vault."""
    vm = VaultManager()
    meta = vm.get_vault(name)
    if not meta:
        click.echo(f"❌ Vault '{name}' not found.")
        return

    click.echo(f"\n🗄️  Vault: {name}")
    click.echo(f"   ID:           {meta['id']}")
    click.echo(f"   Description:  {meta.get('description', '—')}")
    click.echo(f"   Owner:        {meta['owner']}")
    cstr = datetime.datetime.fromtimestamp(meta.get("created_at", 0)).strftime("%Y-%m-%d %H:%M:%S")
    click.echo(f"   Created:      {cstr}")
    _display_trust(vm, name)

    _display_sync_status(meta.get("sync_status", {}))
    _display_members(vm.list_members(name))


def _display_trust(vm: VaultManager, name: str) -> None:
    """Show a v2 vault's genesis hash (pin it in CI with SINDUK_TRUST_GENESIS), epoch and pending work."""
    from ..core.membership import op_hash
    from ..v2_vault import V2Vault, is_v2

    vault_dir = vm._get_vault_dir(name)
    if not is_v2(vault_dir):
        click.echo("   Format:       unsupported (sinduk v2.1.0 or older); delete this vault and create it again")
        return
    v2 = V2Vault(vault_dir)
    ms = v2.membership()
    click.echo("   Format:       v2 (signed)")
    click.echo(f"   Genesis:      {op_hash(v2.log[0])}")
    click.echo(f"   Key epoch:    {ms.key_epoch}  (membership ops: {len(v2.log)})")
    flagged = v2.state.get("needs_rotation", [])
    if flagged:
        click.echo(
            f"   ⚠️  {len(flagged)} secret(s) were readable by a removed member; update them: {', '.join(flagged)}"
        )


@team.command("add-member")
@click.argument("vault_name")
@click.option("--id", "sinduk_id", required=True, help="Member's 'sinduk_id_…' public identity string.")
@click.option("--name", "-n", "user_name", default=None, help="Display name for the new member.")
@click.option(
    "--role",
    "-r",
    type=click.Choice(["viewer", "editor", "admin"]),
    default="viewer",
    show_default=True,
    help="Role for the new member.",
)
@master_password_required
def add_member(vault_name, sinduk_id, user_name, role):
    """Add a member to a vault using the 'sinduk_id_…' they shared (sinduk team id)."""
    import base64
    from ..core.identity import _b64u_encode, decode_sinduk_id

    try:
        pub_ident = decode_sinduk_id(sinduk_id)
    except ValueError as e:
        click.echo(f"❌ {e}")
        return
    user_id = pub_ident.user_id
    user_name = user_name or pub_ident.name
    public_key = "x25519_pk_" + base64.urlsafe_b64encode(pub_ident.x25519_pk).decode("ascii")
    signing_key = _b64u_encode(pub_ident.ed25519_pk)
    click.echo(f"🔒 Safety code for {user_name} ({user_id}): {pub_ident.safety_code}")

    store = SecretStore()
    store.require_fernet()
    if store.fernet is None:
        click.echo(NO_MASTER_KEY_MSG)
        return
    fernet = store.fernet

    vm = VaultManager()
    try:
        vm.add_member(
            vault_name, user_id, user_name, role, fernet, target_public_key=public_key, target_signing_key=signing_key
        )
        click.echo(f"✅ Added {user_name} ({user_id}) to vault '{vault_name}' as {role}.")
        _try_auto_push(vault_name, fernet)
    except (ValueError, PermissionError, RuntimeError) as e:
        click.echo(f"❌ {e}")


@team.command("remove-member")
@click.argument("vault_name")
@click.argument("user_id")
@master_password_required
def remove_member(vault_name, user_id):
    """Remove a member from a vault and rotate the vault key.

    Rotation is mandatory: the removed member can't read anything written afterwards.
    The secrets they could already read are listed, so you can change them at their source.
    """
    store = SecretStore()
    fernet = store.require_fernet()

    vm = VaultManager()
    try:
        if not click.confirm(f"Remove user '{user_id}' from vault '{vault_name}'?"):
            click.echo(CANCELLED_MSG)
            return
        res = vm.remove_member(vault_name, user_id, master_fernet=fernet)
        click.echo(f"✅ Removed {user_id} from vault '{vault_name}'.")
        click.echo("🔄 Vault key rotated: they can't read anything written from now on.")
        _print_exposure(res.get("exposed", []))
        _try_auto_push(vault_name, fernet)
        _warn_if_low_admins(vm, vault_name)
    except (ValueError, PermissionError) as e:
        click.echo(f"❌ {e}")


def _print_exposure(labels: list[str]) -> None:
    if not labels:
        return
    click.echo(f"⚠️  They could read {len(labels)} secret(s) before removal; change these at their source:")
    for label in labels:
        click.echo(f"   - {label}")


@team.command("rotate-key")
@click.argument("vault_name")
@master_password_required
def rotate_key_cmd(vault_name):
    """Rotate the symmetric encryption key for a vault.

    Re-encrypts all secrets in the vault with a fresh key and
    re-wraps the new key for all remaining active members.
    Requires admin role.
    """
    store = SecretStore()
    fernet = store.require_fernet()

    vm = VaultManager()
    try:
        if not click.confirm(f"Rotate encryption key for vault '{vault_name}'? This will re-encrypt all secrets."):
            click.echo(CANCELLED_MSG)
            return
        res = vm.rotate_vault_key(vault_name, fernet)
        click.echo(f"✅ Key rotated successfully for vault '{vault_name}'!")
        click.echo(f"   Secrets re-encrypted: {res['secrets_reencrypted']}")
        click.echo(f"   Members re-wrapped:   {res['members_rewrapped']}")
        _try_auto_push(vault_name, fernet)
    except (ValueError, PermissionError) as e:
        click.echo(f"❌ {e}")


@team.command("set-role")
@click.argument("vault_name")
@click.argument("user_id")
@click.argument("role", type=click.Choice(["viewer", "editor", "admin"]))
@master_password_required
def set_role(vault_name, user_id, role):
    """Change a member's role in a vault."""
    store = SecretStore()
    store.require_fernet()
    fernet = store.fernet

    vm = VaultManager()
    try:
        vm.set_member_role(vault_name, user_id, role, master_fernet=store.fernet)
        click.echo(f"✅ Updated {user_id}'s role to '{role}' in vault '{vault_name}'.")
        if fernet:
            _try_auto_push(vault_name, fernet)
        _warn_if_low_admins(vm, vault_name)
    except (ValueError, PermissionError) as e:
        click.echo(f"❌ {e}")


@team.command("audit-log")
@click.argument("vault_name")
@click.option("--limit", "-l", default=20, show_default=True, help="Number of log entries to show.")
def audit_log(vault_name, limit):
    """View the audit trail for a vault."""
    identity = get_user_identity()
    if not identity:
        click.echo(NO_IDENTITY_MSG)
        return

    vm = VaultManager()
    try:
        entries = vm.get_audit_log(vault_name, limit=limit)
    except (PermissionError, ValueError) as e:
        click.echo(f"❌ {e}")
        return

    if not entries:
        click.echo(f"📋 No audit log entries for vault '{vault_name}'.")
        return

    click.echo(f"\n📋 Audit log for vault '{vault_name}' (last {limit}):\n")
    click.echo(f"{'Timestamp':20}  {'User':14}  {'Action':15}  {'Details'}")
    click.echo("-" * 80)
    for entry in entries:
        tstr = datetime.datetime.fromtimestamp(entry["timestamp"]).strftime("%Y-%m-%d %H:%M:%S")
        click.echo(f"{tstr:20}  {entry['user_id']:14}  {entry['action']:15}  {entry.get('details', '')}")


@team.command("delete-vault")
@click.argument("name")
@click.option("--yes", is_flag=True, help="Don't ask for confirmation.")
@master_password_required
def delete_vault_cmd(name, yes):
    """Remove a vault from this computer. Shared copies are not affected."""
    from ..v2_sync import local_sync_state

    SecretStore().require_fernet()
    vm = VaultManager()
    if vm.get_vault(name) is None:
        click.echo(f"❌ Vault '{name}' not found")
        return
    state = local_sync_state(vm._get_vault_dir(name))
    if state == "never":
        click.echo("⚠️  This vault was never synced: this is the only copy on record, and it can't be recovered.")
    elif state == "changed":
        click.echo("⚠️  Changes made since the last sync will be lost. Run 'sinduk sync push' first to keep them.")
    else:
        click.echo(f"The shared copy stays. Get it back any time with 'sinduk sync pull {name}'.")
    if not yes and not click.confirm(f"Remove vault '{name}' from this computer?"):
        click.echo(CANCELLED_MSG)
        return
    vm.delete_vault(name)
    click.echo(f"🗑️  Vault '{name}' has been removed from this computer.")


def _resolve_team_relay(server_url: str | None, token: str | None) -> tuple[str, str]:
    from ..sync_client import _normalize_and_validate_server_url, resolve_server_params

    res_url, res_token = resolve_server_params(server_url, token)
    if not res_url or not res_token:
        raise click.ClickException("Relay server URL and token are required.")
    clean_url, err = _normalize_and_validate_server_url(res_url)
    if err or not clean_url:
        raise click.ClickException(err or "Invalid relay server URL.")
    return clean_url, res_token


@team.command("invite")
@click.argument("vault_name")
@click.option("--server", "server_url", default=None, help="Relay v2 server URL.")
@click.option("--token", default=None, help="Relay bearer token.")
@click.option("--ttl-hours", default=24, show_default=True, help="Invite expiration in hours.")
def team_invite(vault_name: str, server_url: str | None, token: str | None, ttl_hours: int):
    """Create a one-time join-request invite token (no vault key included)."""
    import time
    import uuid
    import urllib.parse
    import requests  # type: ignore
    from ..core.invites import encode_invite_token, generate_invite_secret

    identity = get_user_identity()
    if not identity:
        click.echo(NO_IDENTITY_MSG)
        return

    res_url, res_token = _resolve_team_relay(server_url, token)

    vm = VaultManager()
    vault_data = vm.get_vault(vault_name)
    if not vault_data:
        raise click.ClickException(f"Vault '{vault_name}' not found.")
    vault_id = vault_data.get("vault_id") or vault_name

    invite_id = str(uuid.uuid4())
    raw_secret, secret_hash = generate_invite_secret()
    expires_at = int(time.time()) + max(1, ttl_hours) * 3600

    resp = requests.post(  # NOSONAR - pythonsecurity:S5144: CLI connects to user-configured relay URL
        f"{res_url}/api/v2/vaults/{urllib.parse.quote(vault_id, safe='')}/invites",
        json={"invite_id": invite_id, "secret_hash": secret_hash, "expires_at": expires_at},
        headers={"Authorization": f"Bearer {res_token}"},
        timeout=15,
    )
    if resp.status_code >= 400:
        raise click.ClickException(f"Failed to register invite ({resp.status_code}): {resp.text}")

    inv_token = encode_invite_token(
        server_url=res_url,
        vault_id=vault_id,
        invite_id=invite_id,
        secret=raw_secret,
        inviter_fingerprint=identity.get("fingerprint", ""),
        expires_at=expires_at,
    )
    click.echo(f"Share this one-time join invite (valid {ttl_hours}h, contains no vault key):")
    click.echo(inv_token)


@team.command("join")
@click.argument("invite_token")
def team_join(invite_token: str):
    """Submit a join request using a one-time `sinduk_inv_...` token."""
    import urllib.parse
    import requests  # type: ignore
    from ..core.invites import decode_invite_token

    identity = get_user_identity()
    if not identity or not identity.get("sinduk_id"):
        click.echo(NO_IDENTITY_MSG)
        return

    try:
        inv = decode_invite_token(invite_token)
    except ValueError as e:
        raise click.ClickException(str(e)) from e

    resp = requests.post(
        f"{inv.server_url}/api/v2/vaults/{urllib.parse.quote(inv.vault_id, safe='')}/join-requests",
        json={
            "invite_id": inv.invite_id,
            "secret": inv.secret,
            "user_id": identity["user_id"],
            "name": identity["user_name"],
            "sinduk_id": identity["sinduk_id"],
            "safety_code": identity.get("safety_code", ""),
        },
        timeout=15,
    )
    if resp.status_code >= 400:
        raise click.ClickException(f"Join request failed ({resp.status_code}): {resp.text}")

    req_doc = resp.json()["request"]
    click.echo(f"✅ Join request submitted (id={req_doc['id']}). Ask an admin to run:")
    click.echo(f"   sinduk team requests <vault>  # verify safety code: {identity.get('safety_code', '—')}")


@team.command("requests")
@click.argument("vault_name")
@click.option("--server", "server_url", default=None, help="Relay v2 server URL.")
@click.option("--token", default=None, help="Relay bearer token.")
def team_requests(vault_name: str, server_url: str | None, token: str | None):
    """List pending join requests for a vault on the Relay v2 server."""
    import urllib.parse
    import requests  # type: ignore

    res_url, res_token = _resolve_team_relay(server_url, token)

    vm = VaultManager()
    vault_data = vm.get_vault(vault_name)
    vault_id = (vault_data.get("vault_id") if vault_data else None) or vault_name

    resp = requests.get(  # NOSONAR - pythonsecurity:S5144: CLI connects to user-configured relay URL
        f"{res_url}/api/v2/vaults/{urllib.parse.quote(vault_id, safe='')}/join-requests",
        params={"status": "pending"},
        headers={"Authorization": f"Bearer {res_token}"},
        timeout=15,
    )
    if resp.status_code >= 400:
        raise click.ClickException(f"Failed to list requests ({resp.status_code}): {resp.text}")

    reqs = resp.json().get("requests", [])
    if not reqs:
        click.echo("No pending join requests.")
        return
    for r in reqs:
        try:
            checked = _check_join_request(r)
        except ValueError as e:
            click.echo(f"{r.get('id')}  ⛔ unreadable sinduk_id ({e}); don't approve")
            continue
        ident = checked["identity"]
        click.echo(
            f"{r['id']}  {ident.name} ({ident.user_id})  safety_code={ident.safety_code}  "
            f"fingerprint={checked['fingerprint']}"
        )
        for problem in checked["problems"]:
            click.echo(f"   ⛔ {problem}; don't approve this request")
    click.echo(
        "\nThe safety code is computed here from each sinduk_id. Compare it with the requester over another "
        "channel, then: sinduk team approve <vault> <id> --expect <fingerprint>"
    )


def _confirm_join_request(req: dict, expected_fp: str | None, safety_code: str | None):
    """Return the request's identity once it's verified and confirmed; raise ClickException otherwise."""
    try:
        checked = _check_join_request(req)
    except ValueError as e:
        raise click.ClickException(f"Request '{req.get('id')}' has an unreadable sinduk_id: {e}")
    ident = checked["identity"]
    if checked["problems"]:
        raise click.ClickException(f"Refusing request '{req['id']}': {'; '.join(checked['problems'])}.")
    if expected_fp and expected_fp.strip().lower() != checked["fingerprint"]:
        raise click.ClickException(
            f"Request '{req['id']}' now carries a different identity (fingerprint {checked['fingerprint']}, "
            f"expected {expected_fp}). Not approved."
        )
    click.echo(f"🔒 {ident.name} ({ident.user_id})  safety code: {ident.safety_code}")
    if safety_code is not None:
        if " ".join(safety_code.split()) != ident.safety_code:
            raise click.ClickException("The safety code you gave doesn't match this request. Not approved.")
    elif not click.confirm("Does this safety code match the one the requester sees?"):
        raise click.ClickException("Not approved.")
    return ident


def _check_join_request(req: dict) -> dict:
    """
    Decode a relay join request locally (#150). The relay and requester control every field,
    so the identity, name and safety code come only from the sinduk_id; other fields that
    disagree with it are reported as problems.
    """
    import hashlib

    from ..core.identity import decode_sinduk_id

    ident = decode_sinduk_id(req.get("sinduk_id", ""))
    problems = []
    if req.get("safety_code") and req["safety_code"] != ident.safety_code:
        problems.append("the relay's safety code doesn't match this sinduk_id")
    if req.get("requester_user_id") and req["requester_user_id"] != ident.user_id:
        problems.append("the relay's user id doesn't match this sinduk_id")
    fingerprint = hashlib.sha256(req["sinduk_id"].strip().encode("utf-8")).hexdigest()[:16]
    return {"identity": ident, "problems": problems, "fingerprint": fingerprint}


@team.command("approve")
@click.argument("vault_name")
@click.argument("request_id")
@click.option("--role", type=click.Choice(["viewer", "editor", "admin"]), default="editor", show_default=True)
@click.option("--expect", "expected_fp", default=None, help="Fingerprint shown by 'team requests' (pins the identity).")
@click.option("--safety-code", "safety_code", default=None, help="Requester's safety code (skips the confirmation).")
@click.option("--server", "server_url", default=None, help="Relay v2 server URL.")
@click.option("--token", default=None, help="Relay bearer token.")
@master_password_required
def team_approve(
    vault_name: str,
    request_id: str,
    role: str,
    expected_fp: str | None,
    safety_code: str | None,
    server_url: str | None,
    token: str | None,
):
    """Approve a pending join request by signing `add_member` locally.

    The identity approved is the request's sinduk_id, decoded here: its safety code must be
    confirmed (or passed with --safety-code), and --expect pins it to the one you listed.
    """
    import base64
    import urllib.parse
    import requests  # type: ignore
    from ..core.identity import _b64u_encode

    res_url, res_token = _resolve_team_relay(server_url, token)

    store = SecretStore()
    fernet = store.require_fernet()
    vm = VaultManager()
    vault_data = vm.get_vault(vault_name)
    vault_id = (vault_data.get("vault_id") if vault_data else None) or vault_name

    resp = requests.get(  # NOSONAR - pythonsecurity:S5144: CLI connects to user-configured relay URL
        f"{res_url}/api/v2/vaults/{urllib.parse.quote(vault_id, safe='')}/join-requests",
        params={"status": "pending"},
        headers={"Authorization": f"Bearer {res_token}"},
        timeout=15,
    )
    if resp.status_code >= 400:
        raise click.ClickException(f"Failed to fetch requests ({resp.status_code}): {resp.text}")

    match = next((r for r in resp.json().get("requests", []) if r["id"] == request_id), None)
    if not match:
        raise click.ClickException(f"Pending join request '{request_id}' not found.")

    pub_ident = _confirm_join_request(match, expected_fp, safety_code)
    pub_key = "x25519_pk_" + base64.urlsafe_b64encode(pub_ident.x25519_pk).decode("ascii")
    vm.add_member(
        vault_name,
        pub_ident.user_id,
        pub_ident.name,
        role,
        fernet,
        target_public_key=pub_key,
        target_signing_key=_b64u_encode(pub_ident.ed25519_pk),
    )

    v_q = urllib.parse.quote(vault_id, safe="")
    r_q = urllib.parse.quote(request_id, safe="")
    res_resolve = requests.post(  # NOSONAR - pythonsecurity:S5144: CLI connects to user-configured relay URL
        f"{res_url}/api/v2/vaults/{v_q}/join-requests/{r_q}/resolve",
        json={"status": "approved"},
        headers={"Authorization": f"Bearer {res_token}"},
        timeout=15,
    )
    if res_resolve.status_code >= 400:
        raise click.ClickException(f"Failed to mark request approved ({res_resolve.status_code}): {res_resolve.text}")

    click.echo(f"✅ Approved {pub_ident.name} ({pub_ident.user_id}) as '{role}' on '{vault_name}'.")
    _try_auto_push(vault_name, fernet)
