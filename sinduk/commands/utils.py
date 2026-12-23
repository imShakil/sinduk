import os
import sys
import click
import datetime
from ..store import SecretStore
from ..vault import VaultManager
from ..log import get_logger
from ..decorators import master_password_required
from ..helpers import copy_to_clipboard, resolve_vault_target
from ..importers import IMPORT_FORMATS, parse_import_content
from ..exporters import (
    EXPORT_FORMATS,
    collect_personal_export_rows,
    collect_vault_export_rows,
    format_export_payload,
    write_secret_file_0600,
)
from ..linklyhq import LinklyHQ

logger = get_logger("sinduk.commands.utils")


def _plan_import_operations(existing_by_label: dict[str, tuple[str, str]], entries):
    new_items, changed_items, skipped_items = [], [], []
    for entry in entries:
        if entry.label not in existing_by_label:
            new_items.append(entry)
        else:
            existing_id, existing_val = existing_by_label[entry.label]
            if existing_val == entry.secret:
                skipped_items.append(entry)
            else:
                changed_items.append((existing_id, entry))
    return new_items, changed_items, skipped_items


def _collect_existing_by_label(store: SecretStore, vault_name: str | None, fernet) -> dict[str, tuple[str, str]]:
    existing: dict[str, tuple[str, str]] = {}
    if vault_name:
        vm = VaultManager()
        for sid, label, *_rest in vm.list_secrets(vault_name):
            sec = vm.get_secret_by_id(vault_name, sid, fernet)
            if sec:
                existing[label] = (sid, sec["secret"])
        return existing

    for sid, label, *_rest in store.list_secrets():
        sec = store.get_secret_by_id(sid)
        if sec:
            existing[label] = (sid, sec["secret"])
    return existing


def _apply_import_changes(store: SecretStore, vault_name: str | None, fernet, new_items, changed_items) -> None:
    if vault_name:
        vm = VaultManager()
        for entry in new_items:
            vm.save_secret(vault_name, entry.label, entry.secret, entry.secret_type, fernet)
        for existing_id, entry in changed_items:
            vm.update_secret(vault_name, existing_id, entry.secret, fernet)
        return

    for entry in new_items:
        store.save_secret(entry.label, entry.secret, entry.secret_type)
    for existing_id, entry in changed_items:
        store.update_secret(existing_id, entry.secret)


@click.command("import")
@click.argument("file_path", type=click.Path(exists=True, dir_okay=False))
@click.option(
    "--format",
    "-f",
    "fmt",
    type=click.Choice(IMPORT_FORMATS),
    default="auto",
    show_default=True,
    help="Source file format.",
)
@click.option("--vault", "-v", "vault_name", default=None, help="Import into a team vault instead of personal store.")
@click.option("--project", default=None, help="Project name (use with --env).")
@click.option("--env", "env_name", default=None, help="Environment name (use with --project).")
@click.option("--apply", is_flag=True, default=False, help="Apply changes (default is dry-run).")
@master_password_required
def import_cmd(file_path, fmt, vault_name, project, env_name, apply):
    """Import secrets from .env, 1Password, Bitwarden, Infisical/Doppler, or Vault KV JSON."""
    vault_name = resolve_vault_target(vault_name, project, env_name)
    with open(file_path, "r", encoding="utf-8") as f:
        content = f.read()

    try:
        resolved_fmt, entries = parse_import_content(content, fmt=fmt, filename=file_path)
    except Exception as e:
        click.echo(f"❌ Failed to parse {file_path}: {e}")
        return

    if not entries:
        click.echo("📭 No secrets found in input file.")
        return

    store = SecretStore()
    fernet = store.require_fernet()
    existing_by_label = _collect_existing_by_label(store, vault_name, fernet)
    new_items, changed_items, skipped_items = _plan_import_operations(existing_by_label, entries)

    mode = "Applying" if apply else "Dry run"
    click.echo(f"📥 {mode} import ({resolved_fmt}):")
    click.echo(f"   New:     {len(new_items)}")
    click.echo(f"   Changed: {len(changed_items)}")
    click.echo(f"   Skipped: {len(skipped_items)}")

    if not apply:
        click.echo("\n💡 Re-run with --apply to write these changes.")
        return

    _apply_import_changes(store, vault_name, fernet, new_items, changed_items)
    click.echo(f"✅ Imported {len(new_items)} new and updated {len(changed_items)} existing secrets.")


@click.command()
@click.option(
    "--format",
    "-f",
    type=click.Choice(EXPORT_FORMATS),
    default="csv",
    show_default=True,
    help="Export format (json, csv, env, k8s-yaml).",
)
@click.option("--output", "-o", default=None, help="Output file path (use '-' for stdout).")
@click.option("--vault", "-v", "vault_name", default=None, help="Export from a team vault instead of personal store.")
@click.option("--project", default=None, help="Project name (use with --env).")
@click.option("--env", "env_name", default=None, help="Environment name (use with --project).")
@click.option(
    "--name", "k8s_name", default="sinduk-secrets", show_default=True, help="Kubernetes Secret metadata.name."
)
@click.option("--yes", "-y", is_flag=True, default=False, help="Skip confirmation prompt.")
@click.option("--force", is_flag=True, default=False, help="Allow writing plaintext to non-TTY stdout.")
@master_password_required
def export(format, output, vault_name, project, env_name, k8s_name, yes, force):
    """Export plaintext secrets to JSON, CSV, .env, or Kubernetes Secret YAML."""
    vault_name = resolve_vault_target(vault_name, project, env_name)
    if output == "-" and not sys.stdout.isatty() and not force:
        click.echo("❌ Refusing to write plaintext secrets to non-TTY stdout without --force.", err=True)
        return

    store = SecretStore()
    if vault_name:
        fernet = store.require_fernet()
        export_data = collect_vault_export_rows(VaultManager(), vault_name, fernet)
    else:
        export_data = collect_personal_export_rows(store)

    if not export_data:
        click.echo("❌ No secrets to export.")
        return

    if not yes and not force and not click.confirm(f"Export {len(export_data)} plaintext secrets as {format}?"):
        click.echo("Cancelled.")
        return

    ext_map = {"json": "json", "csv": "csv", "env": "env", "k8s-yaml": "yaml"}
    payload = format_export_payload(export_data, format, k8s_name=k8s_name)

    try:
        if output == "-":
            click.echo(payload, nl=False)
            return

        target = output or f"sinduk_export_{datetime.datetime.now().strftime('%Y%m%d_%H%M%S')}.{ext_map[format]}"
        write_secret_file_0600(target, payload)
        click.echo(f"✅ Exported {len(export_data)} secrets to {target} (mode 0600)")
        logger.info(f"Exported {len(export_data)} secrets to {target}")
    except Exception as e:
        click.echo(f"❌ Export failed: {e}")
        logger.error(f"Export failed: {e}")


@click.command()
@click.argument("url", required=True)
@click.option("--name", "-n", help="Custom name for the shortened URL")
@click.option("--clip", "-c", is_flag=True, help="Copy the shortened URL to clipboard instead of printing.")
def short(url, name, clip):
    """[Deprecated] Shorten URL with linklyhq.com (to be removed from core in v3.0)."""
    click.echo("⚠️  Notice: 'sinduk short' is deprecated and will be removed from core in v3.0.", err=True)
    api_key = os.getenv("PACLI_LINKLYHQ_KEY")
    workspace_id = os.getenv("PACLI_LINKLYHQ_WID")

    if not api_key or not workspace_id:
        click.echo("❌ API KEY not found. Set PACLI_LINKLYHQ_KEY and PACLI_LINKLYHQ_WID environment variables.")
        return
    linklyhq = LinklyHQ(api_key, workspace_id)
    shortened_url = linklyhq.shorten(url, name)
    if shortened_url:
        if clip:
            copy_to_clipboard(shortened_url)
        else:
            click.echo(f"🔗 Shortened URL: {shortened_url}")
    else:
        click.echo("❌ Failed to shorten URL.")
        logger.error(f"Failed to shorten URL: {url}")


@click.command()
def cc():
    """Copy stdin content to clipboard."""
    try:
        content = sys.stdin.read()
        if not content:
            click.echo("❌ No input received from stdin.")
            return
        copy_to_clipboard(content)
        logger.info("Content copied to clipboard from stdin")
    except Exception as e:
        click.echo(f"❌ Failed to read from stdin: {e}")
        logger.error(f"Failed to read from stdin: {e}")
