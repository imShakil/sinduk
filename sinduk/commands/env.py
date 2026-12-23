"""CLI commands for project/environment grouping, `sinduk env diff`, and `sinduk run`."""

import json
import os
import subprocess  # nosec B404
import click
from ..decorators import master_password_required
from ..exporters import _safe_env_key, collect_personal_export_rows, collect_vault_export_rows
from ..helpers import resolve_vault_target
from ..log import get_logger
from ..store import SecretStore
from ..vault import VaultManager, get_user_identity

logger = get_logger("sinduk.commands.env")
NO_IDENTITY_MSG = "❌ No identity set. Run 'sinduk team init' first."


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
def project_list():
    """List projects and their environment vaults."""
    if not get_user_identity():
        click.echo(NO_IDENTITY_MSG)
        return

    vm = VaultManager()
    projects = vm.list_projects()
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
def env_list(project_name):
    """List environments for PROJECT_NAME."""
    if not get_user_identity():
        click.echo(NO_IDENTITY_MSG)
        return

    vm = VaultManager()
    envs = vm.list_projects().get(project_name.strip().lower(), [])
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
        raise click.ClickException("No identity set. Run 'sinduk team init' first.")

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


@click.command(context_settings={"ignore_unknown_options": True})
@click.option("--vault", "-v", "vault_name", default=None, help="Vault to inject secrets from.")
@click.option("--project", default=None, help="Project name (use with --env).")
@click.option("--env", "env_name", default=None, help="Environment name (use with --project).")
@click.option(
    "--clean-env",
    is_flag=True,
    default=False,
    help="Do not inherit the parent environment (keeps only PATH).",
)
@click.argument("command", nargs=-1, type=click.UNPROCESSED, required=True)
@click.pass_context
@master_password_required
def run(ctx, vault_name, project, env_name, clean_env, command):
    """Decrypt secrets in memory and inject them into a child process environment."""
    target_vault = resolve_vault_target(vault_name, project, env_name)
    store = SecretStore()
    fernet = store.require_fernet()

    try:
        if target_vault:
            vm = VaultManager()
            rows = collect_vault_export_rows(vm, target_vault, fernet)
        else:
            rows = collect_personal_export_rows(store)
    except (ValueError, PermissionError, RuntimeError) as e:
        raise click.ClickException(str(e))

    if clean_env:
        child_env = {"PATH": os.environ["PATH"]} if "PATH" in os.environ else {}
    else:
        child_env = os.environ.copy()

    for row in rows:
        env_key = _safe_env_key(row["label"])
        child_env[env_key] = str(row["secret"])

    logger.info("Executing command with %d injected secret(s) (vault=%s)", len(rows), target_vault or "personal")
    proc = subprocess.run(list(command), env=child_env, check=False)  # nosec B603
    ctx.exit(proc.returncode)
