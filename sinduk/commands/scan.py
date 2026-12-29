"""CLI command for client-side secret leak scanning (`sinduk scan`)."""

from __future__ import annotations

import json
import click

from ..helpers import resolve_vault_target
from ..scanner import (
    DEFAULT_MIN_SECRET_LENGTH,
    KnownSecret,
    ScanFinding,
    build_known_secrets,
    pre_commit_hook_config,
    scan_files,
    scan_staged_diff,
)
from ..store import SecretStore
from ..github_login import resolve_relay_access
from ..vault import VaultManager, get_user_identity
from .env import _load_vault_rows_from_relay


def _collect_personal_scan_rows(store: SecretStore) -> list[tuple[str, str, str, str | None]]:
    rows: list[tuple[str, str, str, str | None]] = []
    for sid, label, stype, _c, _u in store.list_secrets():
        item = store.get_secret_by_id(sid)
        if item and item.get("secret") is not None:
            rows.append(("personal", label, str(item["secret"]), stype))
    return rows


def _collect_single_vault_scan_rows(
    vm: VaultManager,
    vname: str,
    fernet,
    *,
    allow_relay: bool,
    server_url: str | None,
    api_token: str | None,
) -> list[tuple[str, str, str, str | None]]:
    if allow_relay and server_url and api_token and vm.get_vault(vname) is None:
        return [
            (f"vault:{vname}", remote["label"], str(remote["secret"]), remote.get("type"))
            for remote in _load_vault_rows_from_relay(vname, server_url, api_token, fernet=fernet)
        ]
    if fernet is None:
        return []
    rows: list[tuple[str, str, str, str | None]] = []
    for sid, label, stype, _by, _c, _u in vm.list_secrets(vname):
        data = vm.get_secret_by_id(vname, sid, fernet)
        if data and data.get("secret") is not None:
            rows.append((f"vault:{vname}", label, str(data["secret"]), stype))
    return rows


def _gather_scan_source_rows(
    *,
    target_vault: str | None,
    personal_only: bool,
    server_url: str | None,
    api_token: str | None,
) -> list[tuple[str, str, str, str | None]]:
    """Collect decrypted (source, label, value, type) tuples in memory for leak scanning."""
    store = SecretStore()
    has_identity = bool(get_user_identity())
    if not store.is_master_set() and not (target_vault and has_identity):
        raise click.ClickException("Master password not set. Run 'sinduk init' first (or configure identity).")

    fernet = store.require_fernet() if store.is_master_set() else None
    rows: list[tuple[str, str, str, str | None]] = []
    if not target_vault and fernet is not None:
        rows.extend(_collect_personal_scan_rows(store))
    if personal_only or not has_identity:
        return rows

    vm = VaultManager()
    # Only a named vault is read from the relay
    resolved_server, resolved_token = resolve_relay_access(server_url, api_token) if target_vault else (None, None)
    vault_names = [target_vault] if target_vault else [v["name"] for v in vm.list_vaults()]
    for vname in vault_names:
        rows.extend(
            _collect_single_vault_scan_rows(
                vm,
                vname,
                fernet,
                allow_relay=bool(target_vault),
                server_url=resolved_server,
                api_token=resolved_token,
            )
        )
    return rows


def _emit_scan_report(findings: list[ScanFinding], scanned_count: int, *, as_json: bool, quiet: bool) -> None:
    if as_json:
        click.echo(
            json.dumps(
                {
                    "clean": len(findings) == 0,
                    "files_scanned": scanned_count,
                    "findings": [f.to_dict() for f in findings],
                },
                indent=2,
            )
        )
        return

    if not findings:
        if not quiet:
            click.echo(f"✅ Clean: scanned {scanned_count} file(s); no known secrets leaked.")
        return

    click.echo(
        f"🚨 Detected {len(findings)} potential secret leak(s) across {scanned_count} file(s) (values redacted):"
    )
    for f in findings:
        click.echo(f"  - {f.path}:{f.line} [{f.rule}] source={f.source} label={f.label} ({f.fingerprint})")


@click.command("scan")
@click.argument("paths", nargs=-1, type=click.Path())
@click.option("--staged", is_flag=True, default=False, help="Scan staged git additions (`git diff --cached`).")
@click.option("--vault", "-v", "vault_name", default=None, help="Limit vault scan to a specific team vault.")
@click.option("--project", default=None, help="Project name (use with --env).")
@click.option("--env", "env_name", default=None, help="Environment name (use with --project).")
@click.option("--personal-only", is_flag=True, default=False, help="Scan only against Personal Store secrets.")
@click.option(
    "--min-length",
    type=int,
    default=DEFAULT_MIN_SECRET_LENGTH,
    show_default=True,
    help="Ignore secret values shorter than N characters to limit noise.",
)
@click.option(
    "--patterns/--no-patterns",
    default=True,
    show_default=True,
    help="Also scan for recognizable sinduk_tok_ / sinduk_prec_ / SINDUK_IDENTITY strings.",
)
@click.option("--hook-config", is_flag=True, default=False, help="Print a .pre-commit-config.yaml snippet and exit.")
@click.option("--json", "as_json", is_flag=True, default=False, help="Output redacted findings as JSON.")
@click.option("--quiet", "-q", is_flag=True, default=False, help="Suppress summary when no leaks are found.")
@click.pass_context
def scan(
    ctx,
    paths,
    staged,
    vault_name,
    project,
    env_name,
    personal_only,
    min_length,
    patterns,
    hook_config,
    as_json,
    quiet,
):
    """Scan workspace files, .env files, or staged git diffs for leaked Sinduk secrets."""
    if hook_config:
        click.echo(pre_commit_hook_config(), nl=False)
        return

    target_vault = resolve_vault_target(vault_name, project, env_name)
    try:
        raw_rows = _gather_scan_source_rows(
            target_vault=target_vault,
            personal_only=personal_only,
            server_url=None,
            api_token=None,
        )
        known: list[KnownSecret] = build_known_secrets(raw_rows, min_length=max(1, min_length))
        if staged:
            findings, scanned_count = scan_staged_diff(known, check_patterns=patterns)
        else:
            scan_targets = paths if paths else (".",)
            findings, scanned_count = scan_files(scan_targets, known, check_patterns=patterns)
    except Exception as e:
        raise click.ClickException(str(e))

    _emit_scan_report(findings, scanned_count, as_json=as_json, quiet=quiet)
    if findings:
        ctx.exit(1)
