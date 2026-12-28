"""CLI commands for project/environment grouping, `sinduk env diff`, and `sinduk run`."""

import datetime
import json
import os
import subprocess  # nosec B404
import click
from ..core.bundle import decode_and_verify_bundle_v2
from ..trust_store import check_pinned_genesis, load_trust, save_trust
from ..core.crypto import decrypt_record_aead, unwrap_vault_key_with_private_key
from ..core.identity import _b64u_decode, create_machine_identity, get_machine_identity_from_env
from ..decorators import master_password_required
from ..exporters import _safe_env_key, collect_personal_export_rows, collect_vault_export_rows
from ..helpers import resolve_vault_target
from ..log import get_logger
from ..store import SecretStore
from ..sync_client import RelayTransport, resolve_server_params
from ..vault import VaultManager, VaultRole, get_user_identity, linked_device_id, load_identity_keys

logger = get_logger("sinduk.commands.env")
NO_IDENTITY_MSG = "❌ No identity set. Run 'sinduk team init' first."
_NO_IDENTITY_ERR = "No identity set. Run 'sinduk team init' first."
_SPECIFY_VAULT_ERR = "Specify a vault with --vault or --project/--env."


@click.group()
def project():
    """📁 Manage project/environment vault groups (e.g. app/dev, app/prod)."""


@project.command("create")
@click.argument("name")
@click.option(
    "--envs",
    default="dev,staging,prod",
    show_default=True,
    help="Comma-separated list of environments to create.",
)
@click.option("--description", "-d", default="", help="Optional description for the environment vaults.")
@master_password_required
def project_create(name, envs, description):
    """Create per-environment vaults for a project (e.g. app/dev, app/staging, app/prod)."""
    if not get_user_identity():
        click.echo(NO_IDENTITY_MSG)
        return

    store = SecretStore()
    fernet = store.require_fernet()
    env_list = [e.strip() for e in envs.split(",") if e.strip()]
    vm = VaultManager()
    try:
        created = vm.create_project(name, envs=env_list, description=description, master_fernet=fernet)
    except (ValueError, RuntimeError) as e:
        raise click.ClickException(str(e))

    click.echo(f"✅ Project '{name.strip().lower()}' created with {len(created)} environment vault(s):")
    for meta in created:
        click.echo(f"   • {meta['name']} (id: {meta['id']})")


@project.command("list")
@click.option("--all", "include_all", is_flag=True, help="Show project vaults from all sync servers.")
def project_list(include_all: bool):
    """List projects and their environment vaults."""
    if not get_user_identity():
        click.echo(NO_IDENTITY_MSG)
        return

    from ..sync_client import resolve_server_params

    active_server, _ = resolve_server_params()
    vm = VaultManager()
    projects = vm.list_projects(server_url=active_server, include_all=include_all)
    if not projects:
        click.echo("(No project environment vaults found)")
        return

    for proj_name in sorted(projects):
        click.echo(f"📁 {proj_name}")
        for v in sorted(projects[proj_name], key=lambda x: x["env"]):
            click.echo(f"   • {v['env']:12} vault={v['name']:24} role={v['role']:8} secrets={v.get('secret_count', 0)}")


@click.group()
def env():
    """🌿 Environment workflows (diff labels across environments)."""


@env.command("list")
@click.argument("project_name")
@click.option("--all", "include_all", is_flag=True, help="Show environment vaults from all sync servers.")
def env_list(project_name, include_all: bool):
    """List environments for PROJECT_NAME."""
    if not get_user_identity():
        click.echo(NO_IDENTITY_MSG)
        return

    from ..sync_client import resolve_server_params

    active_server, _ = resolve_server_params()
    vm = VaultManager()
    envs = vm.list_projects(server_url=active_server, include_all=include_all).get(project_name.strip().lower(), [])
    if not envs:
        click.echo(f"(No environments found for project '{project_name}')")
        return

    click.echo(f"🌿 Environments for '{project_name.strip().lower()}':")
    for v in sorted(envs, key=lambda x: x["env"]):
        click.echo(f"   • {v['env']:12} ({v['name']}, role={v['role']}, secrets={v.get('secret_count', 0)})")


@env.command("diff")
@click.argument("project_name")
@click.argument("env_a")
@click.argument("env_b")
@click.option("--json", "as_json", is_flag=True, default=False, help="Output labels-only diff as JSON.")
def env_diff(project_name, env_a, env_b, as_json):
    """Compare secret labels between two environments without ever printing values."""
    if not get_user_identity():
        raise click.ClickException(_NO_IDENTITY_ERR)

    vm = VaultManager()
    vault_a = vm.format_project_vault(project_name, env_a)
    vault_b = vm.format_project_vault(project_name, env_b)

    try:
        secrets_a = vm.list_secrets(vault_a)
        secrets_b = vm.list_secrets(vault_b)
    except (ValueError, PermissionError, RuntimeError) as e:
        raise click.ClickException(str(e))

    labels_a = {row[1] for row in secrets_a}
    labels_b = {row[1] for row in secrets_b}

    missing_in_b = sorted(labels_a - labels_b)
    missing_in_a = sorted(labels_b - labels_a)
    common = sorted(labels_a & labels_b)

    if as_json:
        click.echo(
            json.dumps(
                {
                    "project": project_name.strip().lower(),
                    "env_a": env_a.strip().lower(),
                    "env_b": env_b.strip().lower(),
                    "missing_in_b": missing_in_b,
                    "missing_in_a": missing_in_a,
                    "common": common,
                },
                indent=2,
            )
        )
        return

    if not missing_in_b and not missing_in_a:
        click.echo(f"✅ No missing keys between '{vault_a}' and '{vault_b}' ({len(common)} common).")
        return

    click.echo(f"🔍 Label diff: {vault_a} vs {vault_b} (values never shown)")
    if missing_in_b:
        click.echo(f"\nMissing in {env_b} (present in {env_a}):")
        for label in missing_in_b:
            click.echo(f"  - {label}")
    if missing_in_a:
        click.echo(f"\nMissing in {env_a} (present in {env_b}):")
        for label in missing_in_a:
            click.echo(f"  + {label}")
    click.echo(
        f"\nSummary: {len(common)} common, {len(missing_in_b)} only in {env_a}, {len(missing_in_a)} only in {env_b}"
    )


def _load_vault_rows_from_relay(
    vault_id: str,
    server_url: str,
    token: str,
    fernet=None,
) -> list[dict]:
    """Fetch a v2 vault bundle from the Sinduk Relay API and decrypt all active records in memory."""
    identity = get_user_identity()
    if not identity:
        raise PermissionError("No identity configured. Set SINDUK_IDENTITY or run 'sinduk team init'.")

    transport = RelayTransport(server_url, token)
    res = transport.read(vault_id)
    if res is None:
        raise ValueError(f"Vault '{vault_id}' not found on relay '{server_url}'.")

    blob, _etag = res
    trust = load_trust(vault_id)
    device_id = linked_device_id(identity)
    verified = decode_and_verify_bundle_v2(
        blob, expected_vault_id=vault_id, trust=trust, self_user_id=identity.get("user_id"), self_device_id=device_id
    )
    if trust is None:
        check_pinned_genesis(verified.membership_log)
    save_trust(verified.next_trust)
    user_id = identity["user_id"]
    member = verified.state.members.get(user_id)
    if device_id and (member is None or device_id not in member.devices):
        raise PermissionError(f"This device ({device_id}) is no longer linked in vault '{vault_id}'.")
    wrapped = verified.state.wrapped_keys.get(device_id or user_id)
    if not wrapped:
        raise PermissionError(f"Identity '{user_id}' has no wrapped key in vault '{vault_id}'.")

    priv = load_identity_keys(identity, fernet)[1]
    wrapped_bytes = wrapped.encode("utf-8") if wrapped.startswith("x25519_wrap:") else _b64u_decode(wrapped)
    vault_key = unwrap_vault_key_with_private_key(wrapped_bytes, priv)

    rows = []
    for rec in verified.records:
        if rec.get("deleted"):
            continue
        item = decrypt_record_aead(
            vault_key,
            vault_id=verified.state.vault_id,
            record_id=rec["id"],
            rev=int(rec["rev"]),
            key_epoch=int(rec["key_epoch"]),
            ciphertext_b64=rec["ciphertext"],
            nonce_b64=rec["nonce"],
        )
        rows.append({"label": item["label"], "secret": item["value"], "type": item.get("type", "token")})
    return rows


def _collect_run_rows(target_vault: str | None, server_url: str | None, api_token: str | None) -> list[dict] | None:
    """Resolve auth and decrypt secrets in memory for `sinduk run`."""
    machine = get_machine_identity_from_env()
    resolved_server, resolved_token = resolve_server_params(server_url, api_token)

    if target_vault and machine is not None:
        fernet = None
        store = None
    else:
        store = SecretStore()
        if not store.is_master_set():
            click.echo("❌ Master password not set. Run 'sinduk init' first (or set SINDUK_IDENTITY).")
            return None
        fernet = store.require_fernet()

    if not target_vault:
        return collect_personal_export_rows(store)

    explicit_remote = bool(server_url or os.environ.get("SINDUK_SYNC_SERVER"))
    if resolved_server and resolved_token and (explicit_remote or VaultManager().get_vault(target_vault) is None):
        return _load_vault_rows_from_relay(target_vault, resolved_server, resolved_token, fernet=fernet)
    return collect_vault_export_rows(VaultManager(), target_vault, fernet)


@click.command(context_settings={"ignore_unknown_options": True})
@click.option("--vault", "-v", "vault_name", default=None, help="Vault to inject secrets from.")
@click.option("--project", default=None, help="Project name (use with --env).")
@click.option("--env", "env_name", default=None, help="Environment name (use with --project).")
@click.option("--server", "server_url", default=None, help="Sinduk Relay API URL (or SINDUK_SYNC_SERVER).")
@click.option("--token", "api_token", default=None, help="Sinduk Relay API bearer token (or SINDUK_SYNC_TOKEN).")
@click.option(
    "--clean-env",
    is_flag=True,
    default=False,
    help="Do not inherit the parent environment (keeps only PATH).",
)
@click.argument("command", nargs=-1, type=click.UNPROCESSED, required=True)
@click.pass_context
def run(ctx, vault_name, project, env_name, server_url, api_token, clean_env, command):
    """Decrypt secrets in memory and inject them into a child process environment."""
    target_vault = resolve_vault_target(vault_name, project, env_name)
    try:
        rows = _collect_run_rows(target_vault, server_url, api_token)
    except Exception as e:
        raise click.ClickException(str(e))
    if rows is None:
        return

    if clean_env:
        child_env = {"PATH": os.environ["PATH"]} if "PATH" in os.environ else {}
    else:
        child_env = os.environ.copy()
    for row in rows:
        child_env[_safe_env_key(row["label"])] = str(row["secret"])

    logger.info("Executing command with %d injected secret(s) (vault=%s)", len(rows), target_vault or "personal")
    proc = subprocess.run(list(command), env=child_env, check=False)  # nosec B603
    ctx.exit(proc.returncode)


@click.group()
def identity():
    """🤖 Manage machine identities for non-interactive CI/CD."""


@identity.command("create")
@click.option("--machine", "machine_name", required=True, help="Name for the machine identity (e.g. ci-prod).")
@click.option("--vault", "-v", "vault_name", default=None, help="Grant access to this vault.")
@click.option("--project", default=None, help="Project name (use with --env).")
@click.option("--env", "env_name", default=None, help="Environment name (use with --project).")
@click.option(
    "--role",
    type=click.Choice([VaultRole.VIEWER.value, VaultRole.EDITOR.value]),
    default=VaultRole.VIEWER.value,
    show_default=True,
    help="Role to grant if adding to a vault.",
)
@click.option("--json", "as_json", is_flag=True, default=False, help="Output machine identity as JSON.")
def identity_create(machine_name, vault_name, project, env_name, role, as_json):
    """Create a machine identity and export SINDUK_IDENTITY for CI."""
    target_vault = resolve_vault_target(vault_name, project, env_name)
    try:
        machine = create_machine_identity(machine_name)
    except ValueError as e:
        raise click.ClickException(str(e))

    if target_vault:
        if not get_user_identity():
            raise click.ClickException(_NO_IDENTITY_ERR)
        store = SecretStore()
        if not store.is_master_set():
            raise click.ClickException("Master password not set. Run 'sinduk init' first.")
        fernet = store.require_fernet()
        vm = VaultManager()
        try:
            vm.add_member(
                target_vault,
                machine["user_id"],
                machine["user_name"],
                role=role,
                master_fernet=fernet,
                target_public_key=machine["public_key"],
                target_signing_key=machine.get("ed25519_pk"),
            )
        except (ValueError, PermissionError, RuntimeError) as e:
            raise click.ClickException(str(e))

    if as_json:
        click.echo(
            json.dumps(
                {
                    "user_id": machine["user_id"],
                    "user_name": machine["user_name"],
                    "sinduk_id": machine["sinduk_id"],
                    "public_key": machine["public_key"],
                    "vault": target_vault,
                    "role": role if target_vault else None,
                    "SINDUK_IDENTITY": machine["token"],
                },
                indent=2,
            )
        )
        return

    click.echo(f"✅ Machine identity '{machine['user_name']}' created ({machine['user_id']})")
    if target_vault:
        click.echo(f"   Granted '{role}' access to vault '{target_vault}'")
    click.echo("\nExport this secret in your CI environment (treat it like a private key):")
    click.echo(f"SINDUK_IDENTITY={machine['token']}")


@click.command()
@click.argument("label")
@click.option("--vault", "-v", "vault_name", default=None, help="Vault name.")
@click.option("--project", default=None, help="Project name (use with --env).")
@click.option("--env", "env_name", default=None, help="Environment name (use with --project).")
@click.option("--json", "as_json", is_flag=True, default=False, help="Output revision history as JSON.")
def history(label, vault_name, project, env_name, as_json):
    """Show revision history for a secret LABEL in Personal Store or a team vault."""
    target_vault = resolve_vault_target(vault_name, project, env_name)
    if not target_vault:
        store = SecretStore()
        store.require_fernet()
        revs = store.get_secret_history(label)
        if not revs:
            raise click.ClickException(f"No revision history found for '{label}'.")
        if as_json:
            click.echo(json.dumps(revs, indent=2))
            return
        click.echo(f"🕘 Revision history for '{label}' (Personal Store):")
        for r in revs:
            ts = datetime.datetime.fromtimestamp(r["created_at"]).strftime("%Y-%m-%d %H:%M:%S")
            click.echo(f"   rev {r['version']:<4} {ts}  actor={r['actor'] or 'local'}")
        return

    if not get_user_identity():
        raise click.ClickException(_NO_IDENTITY_ERR)

    vm = VaultManager()
    try:
        revs = vm.get_secret_history(target_vault, label)
    except (ValueError, PermissionError, RuntimeError) as e:
        raise click.ClickException(str(e))

    if as_json:
        click.echo(json.dumps(revs, indent=2))
        return

    click.echo(f"🕘 Revision history for '{label}' in '{target_vault}':")
    for r in revs:
        ts = datetime.datetime.fromtimestamp(r["updated_at"]).strftime("%Y-%m-%d %H:%M:%S")
        status = "deleted" if r["deleted"] else "active"
        click.echo(f"   rev {r['rev']:<4} {status:8} {ts}  author={r['author'] or '-'}")


@click.command()
@click.argument("label")
@click.option("--rev", "--version", "rev", type=int, default=None, help="Revision number to roll back to.")
@click.option("--vault", "-v", "vault_name", default=None, help="Vault name.")
@click.option("--project", default=None, help="Project name (use with --env).")
@click.option("--env", "env_name", default=None, help="Environment name (use with --project).")
@master_password_required
def rollback(label, rev, vault_name, project, env_name):
    """Roll back a secret LABEL to revision --rev N (creates a new revision)."""
    target_vault = resolve_vault_target(vault_name, project, env_name)
    store = SecretStore()
    fernet = store.require_fernet()

    if not target_vault:
        try:
            res = store.rollback_secret(label, version=rev)
        except (ValueError, RuntimeError) as e:
            raise click.ClickException(str(e))
        click.echo(
            f"✅ Rolled back '{res['label']}' (Personal Store) to rev {res['rolled_back_to']} "
            f"(created rev {res['version']})."
        )
        return

    if rev is None:
        raise click.ClickException("Specify --rev N when rolling back a team vault secret.")

    vm = VaultManager()
    try:
        res = vm.rollback_secret(target_vault, label, rev, fernet)
    except (ValueError, PermissionError, RuntimeError) as e:
        raise click.ClickException(str(e))

    click.echo(
        f"✅ Rolled back '{res['label']}' in '{target_vault}' to rev {res['rolled_back_to']} "
        f"(created rev {res['new_rev']})."
    )


@click.command()
@click.option("--vault", "-v", "vault_name", default=None, help="Vault name.")
@click.option("--project", default=None, help="Project name (use with --env).")
@click.option("--env", "env_name", default=None, help="Environment name (use with --project).")
@click.option("--keep", "keep_revisions", type=int, default=10, show_default=True, help="Max revisions per record.")
@click.option(
    "--tombstone-days",
    type=int,
    default=90,
    show_default=True,
    help="Prune tombstones older than N days.",
)
def compact(vault_name, project, env_name, keep_revisions, tombstone_days):
    """Compact revision history and prune old tombstones in a vault."""
    target_vault = resolve_vault_target(vault_name, project, env_name)
    if not target_vault:
        raise click.ClickException(_SPECIFY_VAULT_ERR)
    if not get_user_identity():
        raise click.ClickException(_NO_IDENTITY_ERR)

    vm = VaultManager()
    try:
        res = vm.compact_vault(target_vault, keep_revisions=keep_revisions, tombstone_max_age_days=tombstone_days)
    except (ValueError, PermissionError, RuntimeError) as e:
        raise click.ClickException(str(e))

    click.echo(
        f"🧹 Compacted '{target_vault}': pruned {res['pruned_revisions']} old revision(s) "
        f"and {res['pruned_tombstones']} expired tombstone(s)."
    )
