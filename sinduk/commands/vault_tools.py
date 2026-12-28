"""Vault utility CLI commands: generate, doctor, and soft-delete trash."""

from __future__ import annotations

import datetime
import json
import secrets
import string

import click

from ..decorators import master_password_required
from ..health import analyze_vault_health, generate_passphrase
from ..helpers import (
    DEFAULT_CLIP_CLEAR_SECONDS,
    copy_to_clipboard,
    extract_secret_metadata,
    generate_secure_password,
    resolve_vault_target,
)
from ..store import SecretStore
from ..strength import evaluate, score_bar
from ..vault import VaultManager

_ERR_NO_TRASH = "(Trash is empty)"
_BULLET = "   • "
_K_EXPIRES_AT = "expires_at"
_K_NEEDS_ROTATION = "needs_rotation"
_K_SECRET_TYPE = "secret_type"


@click.command()
@click.option("--length", "-l", type=int, default=20, show_default=True, help="Password character length.")
@click.option("--passphrase", "-p", is_flag=True, help="Generate a multi-word Diceware-style passphrase.")
@click.option("--words", "-w", type=int, default=5, show_default=True, help="Word count in passphrase mode.")
@click.option("--separator", default="-", show_default=True, help="Word separator in passphrase mode.")
@click.option("--capitalize", is_flag=True, help="Capitalize each word in passphrase mode.")
@click.option("--number", is_flag=True, help="Include a 2-digit number in passphrase mode.")
@click.option("--no-symbols", is_flag=True, help="Generate alphanumeric password without symbols.")
@click.option("--clip", "-c", is_flag=True, help="Copy generated secret to clipboard instead of printing.")
@click.option("--clear-after", type=int, default=DEFAULT_CLIP_CLEAR_SECONDS, show_default=True)
@click.option("--json", "as_json", is_flag=True, default=False, help="Output JSON payload.")
def generate(length, passphrase, words, separator, capitalize, number, no_symbols, clip, clear_after, as_json):
    """Generate a high-entropy password or Diceware-style passphrase."""
    try:
        if passphrase:
            secret_val = generate_passphrase(
                words=words,
                separator=separator,
                capitalize=capitalize,
                include_number=number,
            )
        elif no_symbols:
            if length < 8 or length > 256:
                raise ValueError("Password length must be between 8 and 256.")
            alphabet = string.ascii_letters + string.digits
            secret_val = "".join(secrets.choice(alphabet) for _ in range(length))
        else:
            if length < 8 or length > 256:
                raise ValueError("Password length must be between 8 and 256.")
            secret_val = generate_secure_password(length=length)
    except ValueError as exc:
        raise click.ClickException(str(exc))

    strength = evaluate(secret_val, "password")
    if as_json:
        click.echo(
            json.dumps(
                {
                    "secret": secret_val,
                    "mode": "passphrase" if passphrase else "password",
                    "score": strength.score,
                    "strength": strength.label.value,
                    "entropy_bits": strength.entropy_bits,
                },
                indent=2,
            )
        )
        return

    if clip:
        copy_to_clipboard(secret_val, clear_after=clear_after)
        click.echo(f"Strength: {score_bar(strength)}")
        return

    click.echo(secret_val)
    click.echo(f"Strength: {score_bar(strength)}", err=True)


def _make_doctor_item(
    sid: str,
    label: str,
    stype: str,
    raw_secret: str,
    source: str,
    force_rotation: bool = False,
) -> dict:
    meta = extract_secret_metadata(raw_secret, stype)
    return {
        "id": sid,
        "label": label,
        _K_SECRET_TYPE: stype,
        "secret": meta["primary"],
        _K_EXPIRES_AT: meta[_K_EXPIRES_AT],
        _K_NEEDS_ROTATION: force_rotation or meta[_K_NEEDS_ROTATION],
        "folder": meta["folder"],
        "source": source,
    }


def _collect_doctor_items(store: SecretStore, target_vault: str | None) -> list[dict]:
    items: list[dict] = []
    if not target_vault:
        for row in store.list_secrets_decrypted():
            items.append(_make_doctor_item(row["id"], row["label"], row["type"], row["secret"], "personal"))
        return items

    fernet = store.require_fernet()
    vm = VaultManager()
    for sid, label, stype, _by, _c, _u in vm.list_secrets(target_vault):
        rec = vm.get_secret_by_id(target_vault, sid, fernet)
        if not rec:
            continue
        items.append(
            _make_doctor_item(
                sid,
                label,
                rec.get("type", stype),
                rec.get("secret", ""),
                target_vault,
                force_rotation=bool(rec.get(_K_NEEDS_ROTATION)),
            )
        )
    return items


def _print_health_section(header: str, entries: list[dict], format_row) -> None:
    if not entries:
        return
    click.echo(f"\n{header} ({len(entries)}):")
    for entry in entries:
        click.echo(f"{_BULLET}{format_row(entry)}")


def _print_hibp_section(report: dict) -> None:
    if not report["hibp_checked"]:
        return
    pwned = report["pwned"]
    hibp_errors = report["hibp_errors"]
    if pwned:
        _print_health_section("🚨 Breached in HIBP", pwned, lambda e: f"{e['label']} (seen {e['count']} times)")
    elif not hibp_errors:
        click.echo("\n✅ HIBP k-anonymity check: 0 breached passwords found.")
    if hibp_errors:
        click.echo(f"\n⚠️  HIBP check warnings: {'; '.join(hibp_errors)}")


def _print_health_report(report: dict, scope_label: str) -> None:
    click.echo(
        f"🩺 Vault Health ({scope_label}): score {report['score']}/100 "
        f"({report['checked_secrets']} credentials, {report['total_items']} total items)"
    )
    weak = report["weak"]
    reused = report["reused"]
    expired = report["expired"]
    expiring_soon = report["expiring_soon"]
    needs_rotation = report[_K_NEEDS_ROTATION]

    _print_health_section(
        "⚠️  Weak secrets",
        weak,
        lambda e: f"{e['label']} ({e[_K_SECRET_TYPE]}): {e['strength_label']} ({e['score']}/100)",
    )
    if reused:
        click.echo(f"\n🔁 Reused secrets ({len(reused)} group(s)):")
        for group in reused:
            labels = ", ".join(item["label"] for item in group["items"])
            click.echo(f"{_BULLET}Used {group['count']} times: {labels}")
    _print_health_section(
        "⏰ Expired secrets",
        expired,
        lambda e: f"{e['label']} (expired {datetime.datetime.fromtimestamp(e[_K_EXPIRES_AT]).strftime('%Y-%m-%d')})",
    )
    _print_health_section(
        "🕒 Expiring within 30 days", expiring_soon, lambda e: f"{e['label']} ({e['days_left']}d left)"
    )
    _print_health_section("🔄 Needs rotation", needs_rotation, lambda e: e["label"])
    _print_hibp_section(report)
    if not any((weak, reused, expired, expiring_soon, needs_rotation, report["pwned"])):
        click.echo("✅ No vault health issues detected.")


@click.command()
@click.option("--vault", "-v", "vault_name", default=None, help="Audit a specific team vault.")
@click.option("--project", default=None, help="Project name (use with --env).")
@click.option("--env", "env_name", default=None, help="Environment name (use with --project).")
@click.option("--hibp", is_flag=True, help="Opt-in HIBP k-anonymity breach check (sends 5-char SHA-1 prefix only).")
@click.option("--json", "as_json", is_flag=True, default=False, help="Output health report as JSON.")
@master_password_required
def doctor(vault_name, project, env_name, hibp, as_json):
    """Audit Personal Store or team vault health (weak, reused, expiring, HIBP)."""
    target_vault = resolve_vault_target(vault_name, project, env_name)
    store = SecretStore()
    try:
        items = _collect_doctor_items(store, target_vault)
    except (PermissionError, ValueError, RuntimeError) as exc:
        raise click.ClickException(str(exc))

    report = analyze_vault_health(items, check_hibp=hibp)
    if as_json:
        click.echo(json.dumps(report, indent=2))
        return
    _print_health_report(report, target_vault or "Personal Store")


def _print_trash_rows(store: SecretStore) -> None:
    rows = store.list_trash()
    if not rows:
        click.echo(_ERR_NO_TRASH)
        return
    click.echo("🗑️  Trashed secrets:")
    click.echo(f"{'ID':10}  {'Label':32}  {'Type':10}  {'Deleted':20}")
    click.echo("-" * 78)
    for sid, label, stype, _c, _u, deleted_at in rows:
        dstr = datetime.datetime.fromtimestamp(deleted_at).strftime("%Y-%m-%d %H:%M:%S") if deleted_at else ""
        click.echo(f"{sid:10}  {label:32}  {stype:10}  {dstr:20}")


def _resolve_trash_id(store: SecretStore, target: str) -> str:
    rows = store.list_trash()
    for row in rows:
        if row[0] == target:
            return row[0]
    label_matches = [row for row in rows if row[1] == target]
    if not label_matches:
        raise click.ClickException(f"No trashed secret found matching '{target}'.")
    if len(label_matches) == 1:
        return label_matches[0][0]
    return label_matches[0][0]


@click.group(invoke_without_command=True)
@click.pass_context
@master_password_required
def trash(ctx):
    """🗑️  Manage soft-deleted Personal Store secrets (list, restore, purge)."""
    if ctx.invoked_subcommand is None:
        _print_trash_rows(SecretStore())


@trash.command("list")
@master_password_required
def trash_list():
    """List soft-deleted secrets in Trash."""
    _print_trash_rows(SecretStore())


@trash.command("restore")
@click.argument("target")
@master_password_required
def trash_restore(target):
    """Restore a trashed secret by ID or LABEL."""
    store = SecretStore()
    tid = _resolve_trash_id(store, target)
    if store.restore_secret(tid):
        click.echo(f"♻️  Restored secret '{target}' (id: {tid}).")
        return
    raise click.ClickException(f"Could not restore secret '{target}'.")


@trash.command("purge")
@click.argument("target", required=False)
@click.option("--all", "purge_all", is_flag=True, help="Permanently delete every secret in Trash.")
@click.option("--yes", "-y", is_flag=True, help="Skip confirmation prompt.")
@master_password_required
def trash_purge(target, purge_all, yes):
    """Permanently purge a trashed secret or empty Trash (--all)."""
    store = SecretStore()
    if not target and not purge_all:
        raise click.ClickException("Specify TARGET (ID/label) or --all.")
    if purge_all:
        rows = store.list_trash()
        if not rows:
            click.echo(_ERR_NO_TRASH)
            return
        if not yes and not click.confirm(f"Permanently purge all {len(rows)} trashed secret(s)?"):
            click.echo("Cancelled.")
            return
        count = store.purge_secret(None)
        click.echo(f"🔥 Permanently purged {count} secret(s) from Trash.")
        return

    tid = _resolve_trash_id(store, target)
    if not yes and not click.confirm(f"Permanently purge trashed secret '{target}' ({tid})?"):
        click.echo("Cancelled.")
        return
    count = store.purge_secret(tid)
    click.echo(f"🔥 Permanently purged {count} secret(s).")
