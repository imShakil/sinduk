"""CLI commands for project/environment grouping, `sinduk env diff`, and `sinduk run`."""

import datetime
import hashlib
import json
import os
import subprocess  # nosec B404
import time
from collections.abc import Callable
from pathlib import Path
import click
from ..core.bundle import decode_and_verify_bundle_v2
from ..trust_store import check_pinned_genesis, load_trust, save_trust
from ..core.crypto import decrypt_record_aead, unwrap_vault_key_with_private_key
from ..core.identity import _b64u_decode, create_machine_identity, get_machine_identity_from_env
from ..decorators import master_password_required
from ..envops import (
    extract_injectable_value,
    format_env_template,
    parse_env_file,
    resolve_env_interpolation,
)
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
    """🌿 Environment workflows (diff, template, clone across environments)."""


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


def _resolve_diff_vault(
    project_name: str | None,
    env_pos: str | None,
    vault_name: str | None,
    project_opt: str | None,
    env_opt: str | None,
) -> str:
    if vault_name or project_opt or env_opt:
        resolved = resolve_vault_target(vault_name, project_opt, env_opt)
        if not resolved:
            raise click.ClickException(_SPECIFY_VAULT_ERR)
        return resolved
    if project_name and env_pos:
        return VaultManager().format_project_vault(project_name, env_pos)
    raise click.ClickException("Specify PROJECT ENV_A [ENV_B] or --vault / --project --env.")


def _emit_diff_output(
    *,
    label_a: str,
    label_b: str,
    keys_a: set[str],
    keys_b: set[str],
    as_json: bool,
    json_meta: dict[str, str] | None = None,
) -> None:
    missing_in_b = sorted(keys_a - keys_b)
    missing_in_a = sorted(keys_b - keys_a)
    common = sorted(keys_a & keys_b)

    if as_json:
        payload: dict[str, object] = {
            **(json_meta or {}),
            "missing_in_b": missing_in_b,
            "missing_in_a": missing_in_a,
            "common": common,
        }
        click.echo(json.dumps(payload, indent=2))
        return

    if not missing_in_b and not missing_in_a:
        click.echo(f"✅ No missing keys between '{label_a}' and '{label_b}' ({len(common)} common).")
        return

    click.echo(f"🔍 Label diff: {label_a} vs {label_b} (values never shown)")
    if missing_in_b:
        click.echo(f"\nMissing in {label_b} (present in {label_a}):")
        for label in missing_in_b:
            click.echo(f"  - {label}")
    if missing_in_a:
        click.echo(f"\nMissing in {label_a} (present in {label_b}):")
        for label in missing_in_a:
            click.echo(f"  + {label}")
    click.echo(
        f"\nSummary: {len(common)} common, {len(missing_in_b)} only in {label_a}, {len(missing_in_a)} only in {label_b}"
    )


@env.command("diff")
@click.argument("project_name", required=False, default=None)
@click.argument("env_a", required=False, default=None)
@click.argument("env_b", required=False, default=None)
@click.option("--vault", "-v", "vault_name", default=None, help="Vault name (with --file).")
@click.option("--project", "project_opt", default=None, help="Project name (with --env and --file).")
@click.option("--env", "env_opt", default=None, help="Environment name (with --project and --file).")
@click.option(
    "--file", "-f", "env_file", default=None, help="Compare vault keys against a local .env/.env.example file."
)
@click.option("--json", "as_json", is_flag=True, default=False, help="Output labels-only diff as JSON.")
def env_diff(project_name, env_a, env_b, vault_name, project_opt, env_opt, env_file, as_json):
    """Compare secret labels between environments or against a .env file without ever printing values."""
    if not get_user_identity():
        raise click.ClickException(_NO_IDENTITY_ERR)

    vm = VaultManager()
    if env_file is not None:
        vault_a = _resolve_diff_vault(project_name, env_a, vault_name, project_opt, env_opt)
        try:
            secrets_a = vm.list_secrets(vault_a)
            entries_b = parse_env_file(env_file)
        except (ValueError, PermissionError, RuntimeError) as e:
            raise click.ClickException(str(e))
        keys_a = {_safe_env_key(row[1]) for row in secrets_a}
        keys_b = {_safe_env_key(entry.label) for entry in entries_b}
        _emit_diff_output(
            label_a=vault_a,
            label_b=env_file,
            keys_a=keys_a,
            keys_b=keys_b,
            as_json=as_json,
            json_meta={"vault": vault_a, "file": env_file},
        )
        return

    if not (project_name and env_a and env_b):
        raise click.ClickException("Provide PROJECT_NAME ENV_A ENV_B, or pass --file with a source vault.")

    vault_a = vm.format_project_vault(project_name, env_a)
    vault_b = vm.format_project_vault(project_name, env_b)
    try:
        secrets_a = vm.list_secrets(vault_a)
        secrets_b = vm.list_secrets(vault_b)
    except (ValueError, PermissionError, RuntimeError) as e:
        raise click.ClickException(str(e))

    _emit_diff_output(
        label_a=env_a,
        label_b=env_b,
        keys_a={row[1] for row in secrets_a},
        keys_b={row[1] for row in secrets_b},
        as_json=as_json,
        json_meta={
            "project": project_name.strip().lower(),
            "env_a": env_a.strip().lower(),
            "env_b": env_b.strip().lower(),
        },
    )


@env.command("template")
@click.argument("project_name", required=False, default=None)
@click.argument("env_pos", required=False, default=None)
@click.option("--vault", "-v", "vault_name", default=None, help="Vault name.")
@click.option("--project", "project_opt", default=None, help="Project name (use with --env).")
@click.option("--env", "env_opt", default=None, help="Environment name (use with --project).")
@click.option("--personal", is_flag=True, default=False, help="Use Personal Store labels instead of a vault.")
@click.option("--output", "-o", "output_path", default=None, help="Output file path (e.g. .env.example).")
@click.option("--placeholder", default="", show_default=True, help="Optional placeholder value after '='.")
def env_template(project_name, env_pos, vault_name, project_opt, env_opt, personal, output_path, placeholder):
    """Export a keys-only .env.example template (no secret values are ever read or written)."""
    labels: list[str] = []
    if personal:
        store = SecretStore()
        labels = [row[1] for row in store.list_secrets()]
    else:
        if not get_user_identity():
            raise click.ClickException(_NO_IDENTITY_ERR)
        target = _resolve_diff_vault(project_name, env_pos, vault_name, project_opt, env_opt)
        try:
            labels = [row[1] for row in VaultManager().list_secrets(target)]
        except (ValueError, PermissionError, RuntimeError) as e:
            raise click.ClickException(str(e))

    content = format_env_template(labels, placeholder=placeholder)
    if output_path:
        dest = Path(output_path)
        dest.parent.mkdir(parents=True, exist_ok=True)
        dest.write_text(content, encoding="utf-8")
        click.echo(f"✅ Wrote keys-only template ({len(set(labels))} key(s)) to {output_path}")
        return
    click.echo(content, nl=False)


def _resolve_clone_vaults(
    project_name: str | None,
    from_env: str | None,
    to_env: str | None,
    from_vault: str | None,
    to_vault: str | None,
) -> tuple[str, str]:
    vm = VaultManager()
    if from_vault and to_vault:
        return from_vault.strip(), to_vault.strip()
    if project_name and from_env and to_env and not from_vault and not to_vault:
        return vm.format_project_vault(project_name, from_env), vm.format_project_vault(project_name, to_env)
    raise click.ClickException("Specify PROJECT FROM_ENV TO_ENV or both --from and --to vaults.")


def _parse_csv_filter(raw: str) -> set[str]:
    return {item.strip() for item in raw.split(",") if item.strip()}


def _clone_single_secret(
    vm: VaultManager,
    src_vault: str,
    dst_vault: str,
    row: tuple,
    existing_ids: dict[str, str],
    fernet,
    *,
    only_set: set[str],
    exclude_set: set[str],
    overwrite: bool,
    dry_run: bool,
    counts: dict[str, int],
) -> None:
    sid, label, stype, _by, _c, _u = row
    if (only_set and label not in only_set) or label in exclude_set:
        return
    data = vm.get_secret_by_id(src_vault, sid, fernet)
    if not data:
        return
    if label in existing_ids:
        if not overwrite:
            counts["skipped"] += 1
            return
        counts["updated"] += 1
        if not dry_run:
            vm.update_secret(dst_vault, existing_ids[label], data["secret"], fernet)
        return
    counts["created"] += 1
    if not dry_run:
        vm.save_secret(dst_vault, label, data["secret"], stype, fernet)


@env.command("clone")
@click.argument("project_name", required=False, default=None)
@click.argument("from_env", required=False, default=None)
@click.argument("to_env", required=False, default=None)
@click.option("--from", "--from-vault", "from_vault", default=None, help="Source vault name.")
@click.option("--to", "--to-vault", "to_vault", default=None, help="Target vault name.")
@click.option("--only", default="", help="Comma-separated list of labels to clone.")
@click.option("--exclude", default="", help="Comma-separated list of labels to skip.")
@click.option("--overwrite", is_flag=True, default=False, help="Overwrite labels that already exist in target.")
@click.option("--dry-run", is_flag=True, default=False, help="Show planned changes without modifying target.")
@master_password_required
def env_clone(project_name, from_env, to_env, from_vault, to_vault, only, exclude, overwrite, dry_run):
    """Clone secrets from one environment or vault into another cleanly."""
    if not get_user_identity():
        raise click.ClickException(_NO_IDENTITY_ERR)

    src_vault, dst_vault = _resolve_clone_vaults(project_name, from_env, to_env, from_vault, to_vault)
    if src_vault == dst_vault:
        raise click.ClickException("Source and target vaults must be different.")

    fernet = SecretStore().require_fernet()
    vm = VaultManager()
    only_set = _parse_csv_filter(only)
    exclude_set = _parse_csv_filter(exclude)

    try:
        src_rows = vm.list_secrets(src_vault)
        dst_rows = vm.list_secrets(dst_vault)
    except (ValueError, PermissionError, RuntimeError) as e:
        raise click.ClickException(str(e))

    existing_ids = {row[1]: row[0] for row in dst_rows}
    counts = {"created": 0, "updated": 0, "skipped": 0}
    for row in src_rows:
        _clone_single_secret(
            vm,
            src_vault,
            dst_vault,
            row,
            existing_ids,
            fernet,
            only_set=only_set,
            exclude_set=exclude_set,
            overwrite=overwrite,
            dry_run=dry_run,
            counts=counts,
        )

    prefix = "🔍 Dry run" if dry_run else "✅ Cloned"
    click.echo(
        f"{prefix} {src_vault} -> {dst_vault}: "
        f"{counts['created']} created, {counts['updated']} updated, {counts['skipped']} skipped."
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


def _rows_to_env_map(rows: list[dict]) -> dict[str, str]:
    merged: dict[str, str] = {}
    for row in rows:
        merged[_safe_env_key(row["label"])] = extract_injectable_value(row["secret"], row.get("type"))
    return merged


def _collect_fallback_layer(
    fallback_env: str | None,
    project: str | None,
    server_url: str | None,
    api_token: str | None,
) -> dict[str, str]:
    if not fallback_env:
        return {}
    candidate = fallback_env.strip()
    if Path(candidate).is_file():
        return {_safe_env_key(e.label): e.secret for e in parse_env_file(candidate)}
    if "/" in candidate:
        fallback_vault = candidate
    elif project:
        fallback_vault = VaultManager().format_project_vault(project, candidate)
    else:
        fallback_vault = candidate
    rows = _collect_run_rows(fallback_vault, server_url, api_token)
    if rows is None:
        return {}
    return _rows_to_env_map(rows)


def _expand_base_vaults(base_vaults: tuple[str, ...]) -> list[str]:
    expanded: list[str] = []
    for item in base_vaults:
        for part in item.split(","):
            cleaned = part.strip()
            if cleaned:
                expanded.append(cleaned)
    return expanded


def _collect_layered_secrets(
    *,
    target_vault: str | None,
    project: str | None,
    base_vaults: tuple[str, ...],
    fallback_env: str | None,
    server_url: str | None,
    api_token: str | None,
) -> dict[str, str] | None:
    layered = _collect_fallback_layer(fallback_env, project, server_url, api_token)
    for base_vault in _expand_base_vaults(base_vaults):
        base_rows = _collect_run_rows(base_vault, server_url, api_token)
        if base_rows is None:
            return None
        layered.update(_rows_to_env_map(base_rows))

    rows = _collect_run_rows(target_vault, server_url, api_token)
    if rows is None:
        return None
    layered.update(_rows_to_env_map(rows))
    return layered


def _secret_snapshot_hash(resolved: dict[str, str]) -> str:
    return hashlib.sha256(json.dumps(resolved, sort_keys=True, separators=(",", ":")).encode("utf-8")).hexdigest()


def _terminate_child(proc: subprocess.Popen[bytes] | subprocess.Popen[str]) -> None:
    if proc.poll() is not None:
        return
    proc.terminate()
    try:
        proc.wait(timeout=5)
    except subprocess.TimeoutExpired:
        proc.kill()
        proc.wait(timeout=5)


def watch_and_run(
    command: list[str],
    resolve_env_fn: Callable[[], dict[str, str]],
    *,
    poll_interval: float = 5.0,
    sleep_fn: Callable[[float], None] = time.sleep,
    max_cycles: int | None = None,
) -> int:
    """Run command with decrypted env and restart cleanly whenever resolved secrets change."""
    current_env = resolve_env_fn()
    current_hash = _secret_snapshot_hash(current_env)
    proc = subprocess.Popen(command, env=current_env)  # nosec B603
    cycles = 0
    try:
        while max_cycles is None or cycles < max_cycles:
            sleep_fn(poll_interval)
            cycles += 1
            next_env = resolve_env_fn()
            next_hash = _secret_snapshot_hash(next_env)
            if next_hash != current_hash:
                logger.info("Secrets changed; restarting watched process")
                _terminate_child(proc)
                current_hash = next_hash
                proc = subprocess.Popen(command, env=next_env)  # nosec B603
            elif proc.poll() is not None:
                return int(proc.returncode or 0)
    except KeyboardInterrupt:
        _terminate_child(proc)
        return 0
    _terminate_child(proc)
    return 0


def _build_run_child_env(
    *,
    target_vault: str | None,
    project: str | None,
    base_vaults: tuple[str, ...],
    fallback_env: str | None,
    server_url: str | None,
    api_token: str | None,
    clean_env: bool,
    interpolate: bool,
    strict_interpolate: bool,
) -> tuple[dict[str, str], dict[str, str]] | None:
    layered = _collect_layered_secrets(
        target_vault=target_vault,
        project=project,
        base_vaults=base_vaults,
        fallback_env=fallback_env,
        server_url=server_url,
        api_token=api_token,
    )
    if layered is None:
        return None
    clean_parent = {"PATH": os.environ["PATH"]} if "PATH" in os.environ else {}
    parent_env = clean_parent if clean_env else os.environ.copy()
    resolved = (
        resolve_env_interpolation(layered, fallback=parent_env, strict=strict_interpolate) if interpolate else layered
    )
    child_env = dict(parent_env)
    child_env.update(resolved)
    return child_env, resolved


@click.command(context_settings={"ignore_unknown_options": True})
@click.option("--vault", "-v", "vault_name", default=None, help="Vault to inject secrets from.")
@click.option("--project", default=None, help="Project name (use with --env).")
@click.option("--env", "env_name", default=None, help="Environment name (use with --project).")
@click.option(
    "--base-vault",
    "base_vaults",
    multiple=True,
    help="Base vault(s) loaded before the target vault (target overrides base).",
)
@click.option(
    "--fallback-env",
    default=None,
    help="Lowest-priority fallback .env file path or environment name in --project.",
)
@click.option("--server", "server_url", default=None, help="Sinduk Relay API URL (or SINDUK_SYNC_SERVER).")
@click.option("--token", "api_token", default=None, help="Sinduk Relay API bearer token (or SINDUK_SYNC_TOKEN).")
@click.option(
    "--clean-env",
    is_flag=True,
    default=False,
    help="Do not inherit the parent environment (keeps only PATH).",
)
@click.option(
    "--interpolate/--no-interpolate",
    default=True,
    show_default=True,
    help="Resolve ${VAR} secret references client-side in memory.",
)
@click.option(
    "--strict-interpolate",
    is_flag=True,
    default=False,
    help="Fail if a ${VAR} reference cannot be resolved.",
)
@click.option(
    "--watch",
    "watch_mode",
    is_flag=True,
    default=False,
    help="Poll for secret updates and restart the child process automatically.",
)
@click.option(
    "--watch-interval",
    type=float,
    default=5.0,
    show_default=True,
    help="Polling interval in seconds when --watch is enabled.",
)
@click.argument("command", nargs=-1, type=click.UNPROCESSED, required=True)
@click.pass_context
def run(ctx, command, **opts):
    """Decrypt secrets in memory and inject them into a child process environment."""
    target_vault = resolve_vault_target(opts["vault_name"], opts["project"], opts["env_name"])

    def _resolve_once() -> tuple[dict[str, str], dict[str, str]] | None:
        return _build_run_child_env(
            target_vault=target_vault,
            project=opts["project"],
            base_vaults=opts["base_vaults"],
            fallback_env=opts["fallback_env"],
            server_url=opts["server_url"],
            api_token=opts["api_token"],
            clean_env=opts["clean_env"],
            interpolate=opts["interpolate"],
            strict_interpolate=opts["strict_interpolate"],
        )

    try:
        built = _resolve_once()
    except Exception as e:
        raise click.ClickException(str(e))
    if built is None:
        return

    child_env, resolved = built
    if opts["watch_mode"]:
        interval = max(0.5, float(opts["watch_interval"]))

        def _watch_resolver() -> dict[str, str]:
            res = _resolve_once()
            if res is None:
                raise RuntimeError("Vault became unavailable while watching secrets")
            return res[0]

        code = watch_and_run(list(command), _watch_resolver, poll_interval=interval)
        ctx.exit(code)
        return

    logger.info("Executing command with %d injected secret(s) (vault=%s)", len(resolved), target_vault or "personal")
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
