import click
import datetime
from getpass import getpass
from ..store import SecretStore
from ..vault import VaultManager
from ..log import get_logger
from ..decorators import master_password_required
from ..health import generate_passphrase, parse_expiry_input
from ..helpers import (
    DEFAULT_CLIP_CLEAR_SECONDS,
    choice_one,
    copy_to_clipboard,
    extract_secret_metadata,
    generate_secure_password,
    merge_secret_metadata,
    parse_secret_payload,
    resolve_vault_target,
    serialize_note_secret,
    serialize_password_secret,
    serialize_ssh_secret,
    serialize_token_secret,
)
from ..ssh_utils import suggest_ssh_hosts
from ..totp import generate_totp, parse_totp_input

logger = get_logger("sinduk.commands.secrets")
NO_SELECTION_MSG = "❌ No valid selection made. Aborting."
SECRET_UPDATED_MSG = "✅ Updated secret successfully!"
SECRET_NOT_FOUND_MSG = "❌ Secret not found or may already be deleted."
NO_SECRET_MSG = "❌ Secret not found."
NO_MASTER_KEY_MSG = "❌ Master key is not loaded."
CONFIRM_DELETE_MSG = "Are you sure you want to delete this secret?"
DELETION_CANCELLED_MSG = "❌ Deletion cancelled."
MISSING_TARGET_OR_ID_MSG = "❌ Please provide a secret LABEL or use --id <ID>."
VAULT_DELETED_MSG = "🗑️ Deleted from the vault."
PERSONAL_DELETED_MSG = "🗑️ Deleted from the list."
ssh_msg = "🔐 SSH: "


def _detect_secret_type(secret_type, arg1, arg2):
    if secret_type:
        return secret_type
    if arg1 and ("@" in arg1 or (":" in arg1 and arg1.count(":") <= 1)):
        return "ssh"
    if arg1 and arg2:
        return "password"
    return "token"


def _echo_suggested_ssh_hosts():
    suggested_hosts = suggest_ssh_hosts()
    if not suggested_hosts:
        return
    click.echo("Available SSH hosts from config:")
    for i, host in enumerate(suggested_hosts[:5], 1):
        click.echo(f"  {i}. {host}")
    click.echo("")


def _build_ssh_user_ip(arg1, arg2):
    if arg1:
        if "@" in arg1:
            return arg1.replace("@", ":")
        if ":" in arg1:
            return arg1
        ip = arg2 if arg2 else click.prompt("Enter SSH IP/hostname")
        return f"{arg1}:{ip}"

    _echo_suggested_ssh_hosts()
    user = click.prompt("Enter SSH username")
    ip = click.prompt("Enter SSH IP/hostname")
    return f"{user}:{ip}"


def _append_ssh_parts(user_ip, key_path, ssh_port, ssh_opts):
    ssh_data = user_ip
    if key_path:
        ssh_data += f"|key:{key_path}"
    if ssh_port:
        ssh_data += f"|port:{ssh_port}"
    if ssh_opts:
        ssh_data += f"|opts:{ssh_opts}"
    return ssh_data


def _save_token_secret(store, label, arg1, arg2=None):
    if arg1 and arg2:
        secret = serialize_token_secret(token=arg2, token_id=arg1)
    else:
        raw_tok = arg1 if arg1 else getpass("🔐 Enter token: ")
        secret = serialize_token_secret(token=raw_tok)
    store.save_secret(label, secret, "token")
    logger.info(f"Token saved for label: {label}")
    click.echo("✅ Token saved.")


def _save_password_secret(store, label, arg1, arg2):
    username = arg1 if arg1 else click.prompt("Enter username")
    password = arg2 if arg2 else getpass("🔐 Enter password: ")
    store.save_secret(label, f"{username}:{password}", "password")
    logger.info(f"Username and password saved for label: {label}")
    click.echo(f"✅ {label} credentials saved.")


def _save_ssh_secret(store, label, arg1, arg2, key_path, ssh_port, ssh_opts):
    user_ip = _build_ssh_user_ip(arg1, arg2)
    ssh_data = _append_ssh_parts(user_ip, key_path, ssh_port, ssh_opts)
    store.save_secret(label, ssh_data, "ssh")
    logger.info(f"SSH connection saved for label: {label}")
    click.echo(f"✅ SSH connection {label} saved.")


def _select_secret(label, matches):
    if len(matches) == 1:
        return matches[0]
    selected = choice_one(label, matches)
    if not selected:
        click.echo(NO_SELECTION_MSG)
    return selected


def _get_ssh_display(secret, prefix):
    parsed = parse_secret_payload(secret.get("secret", ""), "ssh")
    user = parsed.get("user", "")
    host = parsed.get("host", "")
    port = parsed.get("port", 22)
    key_path = parsed.get("key_path", "")
    opts = parsed.get("opts", "")

    user_ip = f"{user}:{host}" if user and host else host
    extras = []
    if key_path:
        extras.append(f"Key: {key_path}")
    if port and str(port) != "22":
        extras.append(f"Port: {port}")
    if opts:
        extras.append(f"Opts: {opts}")

    display = f"{prefix}{user_ip}"
    if extras:
        display += f" ({', '.join(extras)})"
    return display


def _print_extra_metadata(secret: dict) -> None:
    meta = extract_secret_metadata(secret.get("secret", ""), secret.get("type", ""))
    if meta["folder"]:
        click.echo(f"   📁 Folder: {meta['folder']}")
    if meta["tags"]:
        click.echo(f"   🏷️ Tags: {', '.join(meta['tags'])}")
    if len(meta["uris"]) > 1:
        click.echo(f"   🔗 URIs: {', '.join(meta['uris'])}")
    if meta["expires_at"]:
        exp_str = datetime.datetime.fromtimestamp(meta["expires_at"]).strftime("%Y-%m-%d %H:%M")
        click.echo(f"   ⏰ Expires: {exp_str}")
    if meta["notes"]:
        click.echo(f"   📝 Notes: {meta['notes']}")
    if meta["totp"]:
        try:
            totp_info = generate_totp(meta["totp"])
            click.echo(f"   🔢 TOTP: {totp_info['code']} ({totp_info['remaining']}s remaining)")
        except ValueError:
            click.echo("   🔢 TOTP: <invalid seed>")


def _print_password_secret(secret):
    parsed = parse_secret_payload(secret.get("secret", ""), "password")
    username = parsed.get("username", "")
    password = parsed.get("password", "")
    domain = parsed.get("domain", "")
    if username or domain:
        label_desc = f" for {username}" if username else ""
        click.echo(f"🔐 Password{label_desc}: {password}")
        if username:
            click.echo(f"   👤 User: {username}")
        if domain:
            click.echo(f"   🌐 Domain: {domain}")
    else:
        click.echo(f"🔐 Secret: {secret['secret']}")
    _print_extra_metadata(secret)


def _print_token_secret(secret):
    parsed = parse_secret_payload(secret.get("secret", ""), "token")
    token_id = parsed.get("token_id") or parsed.get("client_id", "")
    token_val = parsed.get("token") or parsed.get("token_secret", secret.get("secret", ""))
    click.echo(f"🔐 Secret: {token_val}")
    if token_id:
        click.echo(f"   🏷️ Key ID: {token_id}")
    _print_extra_metadata(secret)


def _print_note_secret(secret):
    meta = extract_secret_metadata(secret.get("secret", ""), "note")
    click.echo(f"📝 Note: {meta['note'] or secret.get('secret', '')}")
    if meta["folder"]:
        click.echo(f"   📁 Folder: {meta['folder']}")
    if meta["tags"]:
        click.echo(f"   🏷️ Tags: {', '.join(meta['tags'])}")
    if meta["expires_at"]:
        exp_str = datetime.datetime.fromtimestamp(meta["expires_at"]).strftime("%Y-%m-%d %H:%M")
        click.echo(f"   ⏰ Expires: {exp_str}")


def _print_secret(secret, prefix):
    if secret["type"] == "ssh":
        click.echo(_get_ssh_display(secret, prefix))
        _print_extra_metadata(secret)
        return
    if secret["type"] == "password":
        _print_password_secret(secret)
        return
    if secret["type"] == "token":
        _print_token_secret(secret)
        return
    if secret["type"] == "note":
        _print_note_secret(secret)
        return
    click.echo(f"🔐 Secret: {secret['secret']}")


def _output_totp_for_secret(secret: dict, clip: bool, clear_after: int) -> None:
    meta = extract_secret_metadata(secret.get("secret", ""), secret.get("type", ""))
    if not meta["totp"]:
        raise click.ClickException("No TOTP seed configured for this secret.")
    try:
        totp_res = generate_totp(meta["totp"])
    except ValueError as exc:
        raise click.ClickException(f"Invalid TOTP seed: {exc}")
    if clip:
        copy_to_clipboard(totp_res["code"], clear_after=clear_after)
        click.echo(f"⏱️  TOTP expires in {totp_res['remaining']}s")
        return
    click.echo(f"🔢 TOTP: {totp_res['code']} ({totp_res['remaining']}s remaining)")


def _copy_secret(secret, clear_after: int = DEFAULT_CLIP_CLEAR_SECONDS):
    if secret["type"] == "ssh":
        parsed = parse_secret_payload(secret.get("secret", ""), "ssh")
        user = parsed.get("user", "")
        host = parsed.get("host", "")
        conn = f"{user}:{host}" if user and host else (secret.get("secret", "").split("|")[0])
        copy_to_clipboard(conn, clear_after=clear_after)
        return
    if secret["type"] == "password":
        parsed = parse_secret_payload(secret.get("secret", ""), "password")
        copy_to_clipboard(parsed.get("password", secret["secret"]), clear_after=clear_after)
        return
    if secret["type"] == "token":
        parsed = parse_secret_payload(secret.get("secret", ""), "token")
        copy_to_clipboard(parsed.get("token") or parsed.get("token_secret", secret["secret"]), clear_after=clear_after)
        return
    if secret["type"] == "note":
        meta = extract_secret_metadata(secret.get("secret", ""), "note")
        copy_to_clipboard(meta["note"] or secret["secret"], clear_after=clear_after)
        return
    copy_to_clipboard(secret["secret"], clear_after=clear_after)


def _format_current_ssh_summary(parsed: dict) -> str:
    user = parsed.get("user", "")
    host = parsed.get("host", "")
    user_ip = f"{user}:{host}" if user and host else host
    extras = []
    if parsed.get("key_path"):
        extras.append(f"Key: {parsed['key_path']}")
    if parsed.get("port") and str(parsed["port"]) != "22":
        extras.append(f"Port: {parsed['port']}")
    if parsed.get("opts"):
        extras.append(f"Opts: {parsed['opts']}")
    return f"{user_ip} ({', '.join(extras)})" if extras else user_ip


def _prompt_updated_ssh_secret(current_ssh):
    parsed = parse_secret_payload(current_ssh, "ssh")
    summary = _format_current_ssh_summary(parsed) or current_ssh
    click.echo(f"Current SSH: {summary}")

    cur_user = parsed.get("user", "")
    cur_host = parsed.get("host", "")
    cur_key = parsed.get("key_path", "")

    new_user = click.prompt("Enter new SSH username", default=cur_user)
    new_ip = click.prompt("Enter new SSH IP/hostname", default=cur_host)
    new_key = click.prompt("Enter new SSH key path (optional, 'none' to clear)", default=cur_key)

    if not new_user or not new_ip:
        click.echo("❌ Username and IP are required for SSH connections.")
        return None

    clean_key = new_key.strip()
    if clean_key.startswith("key:"):
        clean_key = clean_key[4:].strip()
    if clean_key.lower() in ("none", "-"):
        clean_key = ""

    port = parsed.get("port", 22)
    opts = parsed.get("opts", "")
    password = parsed.get("password", "")
    is_json = current_ssh.strip().startswith("{") and current_ssh.strip().endswith("}")

    if is_json or password:
        return serialize_ssh_secret(
            user=new_user,
            host=new_ip,
            port=int(port) if port else 22,
            key_path=clean_key,
            opts=opts,
            password=password,
        )

    port_str = str(port) if port and str(port) != "22" else ""
    return _append_ssh_parts(f"{new_user}:{new_ip}", clean_key, port_str, opts)


def _build_generated_secret_value(generate_pw: bool, passphrase: bool) -> str | None:
    if passphrase:
        return generate_passphrase()
    if generate_pw:
        return generate_secure_password()
    return None


def _resolve_token_payload(arg1, arg2, generated: str | None, meta: dict) -> str:
    if arg1 and arg2:
        base = serialize_token_secret(token=arg2, token_id=arg1)
    else:
        raw_tok = generated or (arg1 if arg1 else getpass("🔐 Enter token: "))
        base = serialize_token_secret(token=raw_tok)
    return merge_secret_metadata(
        base,
        "token",
        notes=meta["notes"],
        tags=meta["tags"],
        folder=meta["folder"],
        uris=meta["uris"],
        expires_at=meta["expires_at"],
        totp=meta["totp"],
    )


def _resolve_password_payload(arg1, arg2, generated: str | None, meta: dict) -> str:
    if generated is not None:
        username = arg1 or ""
        password = generated
    else:
        username = arg1 if arg1 else click.prompt("Enter username")
        password = arg2 if arg2 else getpass("🔐 Enter password: ")
    has_rich = any(meta.values())
    if has_rich or generated is not None:
        uris = meta["uris"]
        return serialize_password_secret(
            username,
            password,
            uris[0] if uris else "",
            notes=meta["notes"],
            tags=meta["tags"],
            folder=meta["folder"],
            uris=uris,
            expires_at=meta["expires_at"],
            totp=meta["totp"],
        )
    return f"{username}:{password}"


def _resolve_secret_payload(
    secret_type,
    arg1,
    arg2,
    key_path,
    ssh_port,
    ssh_opts,
    *,
    generated: str | None = None,
    notes: str = "",
    tags=(),
    folder: str = "",
    uris=(),
    expires_at: int | None = None,
    totp: str = "",
):
    meta = {
        "notes": notes,
        "tags": tags,
        "folder": folder,
        "uris": uris,
        "expires_at": expires_at,
        "totp": totp,
    }
    if secret_type == "note":
        note_text = arg1 if arg1 else click.prompt("Enter secure note")
        return serialize_note_secret(note_text, tags=tags, folder=folder, expires_at=expires_at)
    if secret_type == "token":  # nosec B105
        return _resolve_token_payload(arg1, arg2, generated, meta)
    if secret_type == "password":  # nosec B105
        return _resolve_password_payload(arg1, arg2, generated, meta)

    user_ip = _build_ssh_user_ip(arg1, arg2)
    base = _append_ssh_parts(user_ip, key_path, ssh_port, ssh_opts)
    return merge_secret_metadata(base, "ssh", notes=notes, tags=tags, folder=folder, uris=uris, expires_at=expires_at)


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


def _try_auto_pull(vault_name: str, fernet) -> None:
    """Helper to auto-pull vault changes from sync server if configured."""
    try:
        from ..sync_client import auto_pull_vault

        res = auto_pull_vault(vault_name, fernet)
        if res.get("synced") and not res.get("up_to_date"):
            click.echo(f"☁️ Auto-pulled latest updates for vault '{vault_name}' from server.")
    except Exception as e:
        logger.debug(f"Auto-pull error ignored: {e}")


def _save_vault_secret(store, vault_name, label, secret_type, payload):
    store.require_fernet()
    if store.fernet is None:
        click.echo(NO_MASTER_KEY_MSG)
        return
    fernet = store.fernet
    vm = VaultManager()
    try:
        vm.save_secret(vault_name, label, payload, secret_type, fernet)
        logger.info(f"Secret '{label}' ({secret_type}) saved to vault '{vault_name}'.")
        click.echo(f"✅ Saved '{label}' to vault '{vault_name}'.")
        _try_auto_push(vault_name, fernet)
    except (PermissionError, ValueError, RuntimeError) as e:
        click.echo(f"❌ {e}")


@click.command("add")
@click.option(
    "--type",
    "-t",
    "secret_type",
    type=click.Choice(["token", "password", "ssh", "note"]),
    default=None,
    help="Explicitly set secret type.",
)
@click.option("--key-path", "-k", default="", help="Path to SSH private key file (SSH only).")
@click.option("--ssh-port", "-p", default="", help="Custom SSH port (SSH only).")
@click.option("--ssh-opts", "-o", default="", help="Extra SSH options (SSH only).")
@click.option("--generate", "generate_pw", is_flag=True, help="Auto-generate a strong random password.")
@click.option("--passphrase", is_flag=True, help="Auto-generate a multi-word Diceware-style passphrase.")
@click.option("--totp", default="", help="TOTP shared secret (base32 or otpauth://totp/... URI).")
@click.option("--tag", "tags", multiple=True, help="Tag to attach to this secret (repeatable).")
@click.option("--folder", default="", help="Folder path to organize this secret (e.g. Work/Cloud).")
@click.option("--uri", "uris", multiple=True, help="Associated login domain or URI (repeatable).")
@click.option("--notes", default="", help="Additional encrypted notes.")
@click.option("--expires-at", "expires_raw", default=None, help="Expiration date/ISO-8601 or duration (e.g. 90d).")
@click.option(
    "--vault",
    "-v",
    "vault_name",
    default=None,
    help="Save to a team vault instead of personal store.",
)
@click.option("--project", default=None, help="Project name (use with --env).")
@click.option("--env", "env_name", default=None, help="Environment name (use with --project).")
@click.argument("label", required=True)
@click.argument("arg1", required=False)
@click.argument("arg2", required=False)
@click.pass_context
@master_password_required
def add(ctx, label, arg1, arg2, **kwargs):
    """Add a secret with LABEL. Use --type to specify token, password, ssh, or note."""
    del ctx
    secret_type = kwargs.get("secret_type")
    totp = kwargs.get("totp", "")
    expires_raw = kwargs.get("expires_raw")
    if totp:
        try:
            parse_totp_input(totp)
        except ValueError as exc:
            raise click.ClickException(str(exc))
    try:
        expires_at = parse_expiry_input(expires_raw) if expires_raw else None
    except ValueError as exc:
        raise click.ClickException(str(exc))

    generated = _build_generated_secret_value(bool(kwargs.get("generate_pw")), bool(kwargs.get("passphrase")))
    if generated is not None and secret_type is None:
        secret_type = "password"
    secret_type = _detect_secret_type(secret_type, arg1, arg2)

    vault_name = resolve_vault_target(kwargs.get("vault_name"), kwargs.get("project"), kwargs.get("env_name"))
    store = SecretStore()
    payload = _resolve_secret_payload(
        secret_type,
        arg1,
        arg2,
        kwargs.get("key_path", ""),
        kwargs.get("ssh_port", ""),
        kwargs.get("ssh_opts", ""),
        generated=generated,
        notes=kwargs.get("notes", ""),
        tags=kwargs.get("tags", ()),
        folder=kwargs.get("folder", ""),
        uris=kwargs.get("uris", ()),
        expires_at=expires_at,
        totp=totp,
    )

    if vault_name:
        _save_vault_secret(store, vault_name, label, secret_type, payload)
        return

    store.save_secret(label, payload, secret_type)
    logger.info(f"Secret '{label}' ({secret_type}) saved.")
    if generated is not None:
        click.echo(f"✅ Generated and saved '{label}' ({secret_type}).")
    else:
        click.echo(f"✅ Saved '{label}' ({secret_type}).")


def _output_matched_secret(
    secret: dict,
    clip: bool,
    totp_only: bool,
    clear_after: int,
    ssh_prefix: str = ssh_msg,
    by_id_label: str | None = None,
) -> None:
    if totp_only:
        _output_totp_for_secret(secret, clip, clear_after)
        return
    if clip:
        _copy_secret(secret, clear_after=clear_after)
        return
    if by_id_label and secret.get("type") == "ssh":
        click.echo(_get_ssh_display(secret, f"🔐 SSH for ID {by_id_label}: "))
        return
    prefix = f"🔐 Secret for ID {by_id_label}: " if by_id_label else ssh_prefix
    _print_secret(secret, prefix)


def _get_vault_secret(vault_name, label, clip, store, totp_only=False, clear_after: int = DEFAULT_CLIP_CLEAR_SECONDS):
    store.require_fernet()
    if store.fernet is None:
        click.echo(NO_MASTER_KEY_MSG)
        return
    fernet = store.fernet
    vm = VaultManager()
    try:
        matches = vm.get_secrets_by_label(vault_name, label, fernet)
    except (PermissionError, ValueError, RuntimeError) as e:
        click.echo(f"❌ {e}")
        return
    if not matches:
        click.echo(NO_SECRET_MSG)
        return
    selected = _select_secret(label, matches)
    if selected:
        _output_matched_secret(selected, clip, totp_only, clear_after)


def _get_personal_secret(label, clip, store, totp_only=False, clear_after: int = DEFAULT_CLIP_CLEAR_SECONDS):
    matches = store.get_secrets_by_label(label)
    if not matches:
        logger.warning(f"Secret not found for label: {label}")
        click.echo(NO_SECRET_MSG)
        return
    selected = _select_secret(label, matches)
    if selected:
        logger.info(f"Secret retrieved for label: {label}, id: {selected['id']}")
        _output_matched_secret(selected, clip, totp_only, clear_after)


def _get_vault_secret_by_id(
    vault_name,
    secret_id,
    clip,
    store,
    clear_after: int = DEFAULT_CLIP_CLEAR_SECONDS,
    totp_only: bool = False,
):
    store.require_fernet()
    if store.fernet is None:
        click.echo(NO_MASTER_KEY_MSG)
        return
    fernet = store.fernet
    vm = VaultManager()
    try:
        secret = vm.get_secret_by_id(vault_name, str(secret_id), fernet)
    except (PermissionError, ValueError, RuntimeError) as e:
        click.echo(f"❌ {e}")
        return
    if not secret:
        click.echo(f"❌ No secret found with ID: {secret_id}")
        return
    _output_matched_secret(secret, clip, totp_only, clear_after, by_id_label=str(secret_id))


def _get_personal_secret_by_id(
    secret_id,
    clip,
    store,
    clear_after: int = DEFAULT_CLIP_CLEAR_SECONDS,
    totp_only: bool = False,
):
    try:
        secret = store.get_secret_by_id(secret_id)
        if not secret:
            click.echo(f"❌ No secret found with ID: {secret_id}")
            return
        _output_matched_secret(secret, clip, totp_only, clear_after, by_id_label=str(secret_id))
    except click.ClickException:
        raise
    except Exception as e:
        logger.error(f"Error retrieving secret by ID {secret_id}: {e}")
        click.echo("❌ An error occurred while retrieving the secret.")


def _get_vault_target(
    vault_name,
    target,
    clip,
    store,
    clear_after: int = DEFAULT_CLIP_CLEAR_SECONDS,
    totp_only: bool = False,
):
    store.require_fernet()
    if store.fernet is None:
        click.echo(NO_MASTER_KEY_MSG)
        return
    _try_auto_pull(vault_name, store.fernet)
    vm = VaultManager()
    try:
        matches = vm.get_secrets_by_label(vault_name, target, store.fernet)
    except (PermissionError, ValueError, RuntimeError) as e:
        click.echo(f"❌ {e}")
        return
    if matches:
        selected = _select_secret(target, matches)
        if selected:
            _output_matched_secret(selected, clip, totp_only, clear_after)
        return

    try:
        vault_secret = vm.get_secret_by_id(vault_name, target, store.fernet)
        if vault_secret:
            _output_matched_secret(vault_secret, clip, totp_only, clear_after, by_id_label=str(target))
            return
    except click.ClickException:
        raise
    except Exception:
        logger.error(f"Error retrieving secret by ID {target}")
    click.echo(NO_SECRET_MSG)


def _get_personal_target(
    target,
    clip,
    store,
    clear_after: int = DEFAULT_CLIP_CLEAR_SECONDS,
    totp_only: bool = False,
):
    matches = store.get_secrets_by_label(target)
    if matches:
        selected = _select_secret(target, matches)
        if selected:
            logger.info(f"Secret retrieved for label: {target}, id: {selected['id']}")
            _output_matched_secret(selected, clip, totp_only, clear_after)
        return

    try:
        secret = store.get_secret_by_id(target)
        if secret:
            logger.info(f"Secret retrieved by ID: {target}")
            _output_matched_secret(secret, clip, totp_only, clear_after, by_id_label=str(target))
            return
    except click.ClickException:
        raise
    except Exception:
        logger.error(f"Error retrieving secret by ID {target}")
    click.echo(NO_SECRET_MSG)


@click.command()
@click.argument("target", required=False)
@click.option("--id", "-i", "by_id", default=None, help="Retrieve secret by ID.")
@click.option("--clip", is_flag=True, help="Copy the secret to clipboard instead of printing.")
@click.option("--totp", "totp_only", is_flag=True, help="Generate and print/copy the current 6-digit TOTP code.")
@click.option(
    "--clear-after",
    default=DEFAULT_CLIP_CLEAR_SECONDS,
    show_default=True,
    type=int,
    help="Seconds before auto-clearing clipboard when using --clip (0 to disable).",
)
@click.option("--vault", "-v", "vault_name", default=None, help="Retrieve from a team vault.")
@click.option("--project", default=None, help="Project name (use with --env).")
@click.option("--env", "env_name", default=None, help="Environment name (use with --project).")
@master_password_required
def get(target, by_id, clip, totp_only, clear_after, vault_name, project, env_name):
    """Retrieve secrets by LABEL or ID. Use --clip to copy to clipboard."""
    if not target and not by_id:
        click.echo(MISSING_TARGET_OR_ID_MSG)
        return

    vault_name = resolve_vault_target(vault_name, project, env_name)
    store = SecretStore()
    if by_id:
        if vault_name:
            _get_vault_secret_by_id(vault_name, by_id, clip, store, clear_after=clear_after, totp_only=totp_only)
        else:
            _get_personal_secret_by_id(by_id, clip, store, clear_after=clear_after, totp_only=totp_only)
        return

    if vault_name:
        _get_vault_target(vault_name, target, clip, store, clear_after=clear_after, totp_only=totp_only)
    else:
        _get_personal_target(target, clip, store, clear_after=clear_after, totp_only=totp_only)


@click.command(hidden=True)
@click.argument("secret_id", required=True)
@click.option("--clip", is_flag=True, help="Copy the secret to clipboard instead of printing.")
@master_password_required
def get_by_id(secret_id, clip):
    """Retrieve a secret by its ID."""
    _get_personal_secret_by_id(secret_id, clip, SecretStore())


def _matches_tag_folder(raw_secret: str, secret_type: str, tag_filter: str | None, folder_filter: str | None) -> bool:
    if not tag_filter and not folder_filter:
        return True
    meta = extract_secret_metadata(raw_secret, secret_type)
    if tag_filter:
        tag_low = tag_filter.strip().lower()
        if not any(t.lower() == tag_low for t in meta["tags"]):
            return False
    if folder_filter:
        f_low = folder_filter.strip().lower().strip("/")
        item_folder = meta["folder"].strip().lower().strip("/")
        if item_folder != f_low and not item_folder.startswith(f_low + "/"):
            return False
    return True


def _filter_vault_secrets_by_meta(vm, vault_name, secrets, store, tag_filter, folder_filter):
    if not tag_filter and not folder_filter:
        return secrets
    fernet = store.require_fernet()
    filtered = []
    for row in secrets:
        sid, stype = row[0], row[2]
        rec = vm.get_secret_by_id(vault_name, sid, fernet)
        if rec and _matches_tag_folder(rec.get("secret", ""), rec.get("type", stype), tag_filter, folder_filter):
            filtered.append(row)
    return filtered


def _list_vault_secrets(vault_name, tag_filter=None, folder_filter=None):
    store = SecretStore()
    if store.is_master_set() and hasattr(store, "fernet") and store.fernet:
        _try_auto_pull(vault_name, store.fernet)
    vm = VaultManager()
    try:
        secrets = vm.list_secrets(vault_name)
    except (PermissionError, ValueError, RuntimeError) as e:
        click.echo(f"❌ {e}")
        return
    if not secrets:
        click.echo(f"(No secrets in vault '{vault_name}')")
        return

    secrets = _filter_vault_secrets_by_meta(vm, vault_name, secrets, store, tag_filter, folder_filter)
    if not secrets:
        click.echo(f"(No matching secrets in vault '{vault_name}')")
        return

    click.echo(f"📜 Secrets in vault '{vault_name}':")
    click.echo(f"{'ID':10}  {'Label':33}  {'Type':10}  {'By':14}  {'Created':20}  {'Updated':20}")
    click.echo("-" * 115)
    for sid, label, stype, created_by, ctime, utime in secrets:
        cstr = datetime.datetime.fromtimestamp(ctime).strftime("%Y-%m-%d %H:%M:%S") if ctime else ""
        ustr = datetime.datetime.fromtimestamp(utime).strftime("%Y-%m-%d %H:%M:%S") if utime else ""
        click.echo(f"{sid:10}  {label:33}  {stype:10}  {(created_by or ''):14}  {cstr:20}  {ustr:20}")


def _list_personal_secrets(store, tag_filter=None, folder_filter=None):
    if tag_filter or folder_filter:
        decrypted = store.list_secrets_decrypted()
        secrets = [
            (row["id"], row["label"], row["type"], row["creation_time"], row["update_time"])
            for row in decrypted
            if _matches_tag_folder(row["secret"], row["type"], tag_filter, folder_filter)
        ]
    else:
        secrets = store.list_secrets()

    if not secrets:
        logger.info("No secrets found.")
        click.echo("(No secrets found)")
        return

    logger.info("Listing all saved secrets.")
    click.echo("📜 List of saved secrets:")
    click.echo(f"{'ID':10}  {'Label':33}  {'Type':10}  {'Created':20}  {'Updated':20}")
    click.echo("-" * 100)
    for sid, label, stype, ctime, utime in secrets:
        cstr = datetime.datetime.fromtimestamp(ctime).strftime("%Y-%m-%d %H:%M:%S") if ctime else ""
        ustr = datetime.datetime.fromtimestamp(utime).strftime("%Y-%m-%d %H:%M:%S") if utime else ""
        click.echo(f"{sid:10}  {label:33}  {stype:10}  {cstr:20}  {ustr:20}")


@click.command()
@click.option("--vault", "-v", "vault_name", default=None, help="List secrets from a team vault.")
@click.option("--project", default=None, help="Project name (use with --env).")
@click.option("--env", "env_name", default=None, help="Environment name (use with --project).")
@click.option("--tag", "tag_filter", default=None, help="Filter secrets by tag.")
@click.option("--folder", "folder_filter", default=None, help="Filter secrets by folder.")
@master_password_required
def list(vault_name, project, env_name, tag_filter, folder_filter):
    """List all saved secrets."""
    vault_name = resolve_vault_target(vault_name, project, env_name)
    if vault_name:
        _list_vault_secrets(vault_name, tag_filter=tag_filter, folder_filter=folder_filter)
    else:
        _list_personal_secrets(SecretStore(), tag_filter=tag_filter, folder_filter=folder_filter)


def _update_vault_secret(vault_name, label, store):
    store.require_fernet()
    if store.fernet is None:
        click.echo(NO_MASTER_KEY_MSG)
        return
    fernet = store.fernet
    vm = VaultManager()
    try:
        matches = vm.get_secrets_by_label(vault_name, label, fernet)
    except (PermissionError, ValueError, RuntimeError) as e:
        click.echo(f"❌ {e}")
        return
    if not matches:
        click.echo(SECRET_NOT_FOUND_MSG)
        return
    selected = _select_secret(label, matches)
    if not selected:
        return
    if selected["type"] == "ssh":
        new_secret = _prompt_updated_ssh_secret(selected["secret"])
        if not new_secret:
            return
    else:
        new_secret = getpass(f"Enter updated secret for {label}:")
    try:
        vm.update_secret(vault_name, selected["id"], new_secret, fernet)
        click.echo(SECRET_UPDATED_MSG)
        _try_auto_push(vault_name, fernet)
    except (PermissionError, ValueError) as e:
        click.echo(f"❌ {e}")


def _update_vault_secret_by_id(vault_name, secret_id, store):
    store.require_fernet()
    if store.fernet is None:
        click.echo(NO_MASTER_KEY_MSG)
        return
    fernet = store.fernet
    vm = VaultManager()
    try:
        secret = vm.get_secret_by_id(vault_name, str(secret_id), fernet)
    except (PermissionError, ValueError, RuntimeError) as e:
        click.echo(f"❌ {e}")
        return
    if not secret:
        click.echo(f"❌ No secret found with ID: {secret_id}")
        return
    if secret["type"] == "ssh":
        new_secret = _prompt_updated_ssh_secret(secret["secret"])
        if not new_secret:
            return
    else:
        new_secret = getpass(f"Enter updated secret for ID {secret_id}: ")
    try:
        vm.update_secret(vault_name, secret["id"], new_secret, fernet)
        click.echo(SECRET_UPDATED_MSG)
        _try_auto_push(vault_name, fernet)
    except (PermissionError, ValueError) as e:
        click.echo(f"❌ {e}")


def _update_personal_secret(label, store):
    matches = store.get_secrets_by_label(label)
    if not matches:
        logger.warning(f"Attempted to update non-existent secret: {label}")
        click.echo(SECRET_NOT_FOUND_MSG)
        return
    logger.info(f"Updating secret for label: {label}")
    selected = _select_secret(label, matches)
    if not selected:
        return
    secret_id = selected["id"]

    if selected["type"] == "ssh":
        new_secret = _prompt_updated_ssh_secret(selected["secret"])
        if not new_secret:
            return
    else:
        new_secret = getpass(f"Enter updated secret for {label} with {secret_id}:")
    try:
        store.update_secret(secret_id, new_secret)
        click.echo(SECRET_UPDATED_MSG)
        logger.info(f"Secreted update for {label} with ID: {secret_id}")
    except Exception as e:
        click.echo(f"❌ couldn't able to update due to {e}")


def _update_personal_secret_by_id(secret_id, store):
    secret = store.get_secret_by_id(secret_id)
    if not secret:
        click.echo(f"❌ No secret found with ID: {secret_id}")
        return
    if secret["type"] == "ssh":
        new_secret = _prompt_updated_ssh_secret(secret["secret"])
        if not new_secret:
            return
    else:
        new_secret = getpass("Enter updated secret: ")
    try:
        store.update_secret(secret_id, new_secret)
        click.echo(SECRET_UPDATED_MSG)
        logger.info(f"Secreted update with ID: {secret_id}")
    except Exception as e:
        click.echo(f"❌ couldn't able to update due to {e}")


def _update_vault_target(vault_name, target, store):
    store.require_fernet()
    if store.fernet is None:
        click.echo(NO_MASTER_KEY_MSG)
        return
    fernet = store.fernet
    vm = VaultManager()
    try:
        matches = vm.get_secrets_by_label(vault_name, target, fernet)
    except (PermissionError, ValueError, RuntimeError) as e:
        click.echo(f"❌ {e}")
        return
    if matches:
        _update_vault_secret(vault_name, target, store)
        return
    # Try by id
    try:
        vault_secret = vm.get_secret_by_id(vault_name, target, fernet)
        if vault_secret:
            _update_vault_secret_by_id(vault_name, target, store)
            return
    except Exception:
        logger.warning(SECRET_NOT_FOUND_MSG)
    click.echo(SECRET_NOT_FOUND_MSG)


def _update_personal_target(target, store):
    matches = store.get_secrets_by_label(target)
    if matches:
        _update_personal_secret(target, store)
        return
    # Try by id
    try:
        secret = store.get_secret_by_id(target)
        if secret:
            _update_personal_secret_by_id(target, store)
            return
    except Exception:
        logger.warning(SECRET_NOT_FOUND_MSG)
    click.echo(SECRET_NOT_FOUND_MSG)


@click.command()
@click.argument("target", required=False)
@click.option("--id", "-i", "by_id", default=None, help="Update secret by ID.")
@click.option("--vault", "-v", "vault_name", default=None, help="Update secret in a team vault.")
@click.option("--project", default=None, help="Project name (use with --env).")
@click.option("--env", "env_name", default=None, help="Environment name (use with --project).")
@master_password_required
def update(target, by_id, vault_name, project, env_name):
    """Update a secret by LABEL or ID."""
    if not target and not by_id:
        click.echo(MISSING_TARGET_OR_ID_MSG)
        return

    vault_name = resolve_vault_target(vault_name, project, env_name)
    store = SecretStore()
    if by_id:
        if vault_name:
            _update_vault_secret_by_id(vault_name, by_id, store)
        else:
            _update_personal_secret_by_id(by_id, store)
        return

    if vault_name:
        _update_vault_target(vault_name, target, store)
    else:
        _update_personal_target(target, store)


@click.command(hidden=True)
@click.argument("secret_id", required=True)
@master_password_required
def update_by_id(secret_id):
    """Update secret with ID"""
    _update_personal_secret_by_id(secret_id, SecretStore())


def _delete_vault_secret(vault_name, label, store):
    store.require_fernet()
    if store.fernet is None:
        click.echo(NO_MASTER_KEY_MSG)
        return
    fernet = store.fernet
    vm = VaultManager()
    try:
        matches = vm.get_secrets_by_label(vault_name, label, fernet)
    except (PermissionError, ValueError, RuntimeError) as e:
        click.echo(f"❌ {e}")
        return
    if not matches:
        click.echo(SECRET_NOT_FOUND_MSG)
        return
    selected = _select_secret(label, matches)
    if not selected:
        return
    if not click.confirm(CONFIRM_DELETE_MSG):
        click.echo(DELETION_CANCELLED_MSG)
        return
    try:
        vm.delete_secret(vault_name, selected["id"], master_fernet=fernet)
        click.echo(VAULT_DELETED_MSG)
        _try_auto_push(vault_name, fernet)
    except (PermissionError, ValueError) as e:
        click.echo(f"❌ {e}")


def _delete_vault_secret_by_id(vault_name, secret_id, store, yes=False):
    store.require_fernet()
    if store.fernet is None:
        click.echo(NO_MASTER_KEY_MSG)
        return
    fernet = store.fernet
    vm = VaultManager()
    try:
        secret = vm.get_secret_by_id(vault_name, str(secret_id), fernet)
    except (PermissionError, ValueError, RuntimeError) as e:
        click.echo(f"❌ {e}")
        return
    if not secret:
        click.echo(f"❌ No secret found with ID: {secret_id}")
        return
    if not yes and not click.confirm(CONFIRM_DELETE_MSG):
        click.echo(DELETION_CANCELLED_MSG)
        return
    try:
        vm.delete_secret(vault_name, secret["id"], master_fernet=fernet)
        click.echo(VAULT_DELETED_MSG)
        _try_auto_push(vault_name, fernet)
    except (PermissionError, ValueError) as e:
        click.echo(f"❌ {e}")


def _delete_personal_secret(label, store):
    matches = store.get_secrets_by_label(label)
    if not matches:
        logger.warning(f"Attempted to delete non-existent secret: {label}")
        click.echo(SECRET_NOT_FOUND_MSG)
        return
    logger.info(f"Deleting secret for label: {label}")
    selected = _select_secret(label, matches)
    if not selected:
        return

    if not click.confirm(CONFIRM_DELETE_MSG):
        click.echo(DELETION_CANCELLED_MSG)
        return

    logger.info(f"Deleting secret with ID: {selected['id']} and label: {label}")
    click.echo(f"🔐 Deleting secret with ID: {selected['id']} and label: {label}")
    store.delete_secret(selected["id"])
    logger.info(f"Secret deleted for label: {label} with ID: {selected['id']}")
    click.echo(PERSONAL_DELETED_MSG)


def _delete_personal_secret_by_id(secret_id, store, yes=False):
    secret = store.get_secret_by_id(secret_id)
    if not secret:
        click.echo(f"❌ No secret found with ID: {secret_id}")
        return
    if not yes and not click.confirm(CONFIRM_DELETE_MSG):
        click.echo(DELETION_CANCELLED_MSG)
        return
    try:
        store.delete_secret(secret_id)
        click.echo(f"🗑️ Secret with ID {secret_id} deleted successfully.")
    except Exception as e:
        logger.error(f"Error deleting secret by ID {secret_id}: {e}")
        click.echo("❌ An error occurred while deleting the secret.")


def _delete_vault_target(vault_name, target, yes, store):
    store.require_fernet()
    if store.fernet is None:
        click.echo(NO_MASTER_KEY_MSG)
        return
    fernet = store.fernet
    vm = VaultManager()
    try:
        matches = vm.get_secrets_by_label(vault_name, target, fernet)
    except (PermissionError, ValueError, RuntimeError) as e:
        click.echo(f"❌ {e}")
        return
    if matches:
        selected = _select_secret(target, matches)
        if not selected:
            return
        if not yes and not click.confirm(CONFIRM_DELETE_MSG):
            click.echo(DELETION_CANCELLED_MSG)
            return
        try:
            vm.delete_secret(vault_name, selected["id"], master_fernet=fernet)
            click.echo(VAULT_DELETED_MSG)
            _try_auto_push(vault_name, fernet)
        except (PermissionError, ValueError) as e:
            click.echo(f"❌ {e}")
        return

    # Try by id
    try:
        vault_secret = vm.get_secret_by_id(vault_name, target, fernet)
        if vault_secret:
            _delete_vault_secret_by_id(vault_name, target, store, yes=yes)
            return
    except Exception:
        logger.warning(SECRET_NOT_FOUND_MSG)
    click.echo(SECRET_NOT_FOUND_MSG)


def _delete_personal_target(target, yes, store):
    matches = store.get_secrets_by_label(target)
    if matches:
        selected = _select_secret(target, matches)
        if not selected:
            return
        if not yes and not click.confirm(CONFIRM_DELETE_MSG):
            click.echo(DELETION_CANCELLED_MSG)
            return
        logger.info(f"Deleting secret with ID: {selected['id']} and label: {target}")
        click.echo(f"🔐 Deleting secret with ID: {selected['id']} and label: {target}")
        store.delete_secret(selected["id"])
        logger.info(f"Secret deleted for label: {target} with ID: {selected['id']}")
        click.echo(PERSONAL_DELETED_MSG)
        return

    # Try by id
    try:
        secret = store.get_secret_by_id(target)
        if secret:
            _delete_personal_secret_by_id(target, store, yes=yes)
            return
    except Exception:
        logger.warning(SECRET_NOT_FOUND_MSG)
    click.echo(SECRET_NOT_FOUND_MSG)


@click.command()
@click.argument("target", required=False)
@click.option("--id", "-i", "by_id", default=None, help="Delete secret by ID.")
@click.option("--vault", "-v", "vault_name", default=None, help="Delete secret from a team vault.")
@click.option("--project", default=None, help="Project name (use with --env).")
@click.option("--env", "env_name", default=None, help="Environment name (use with --project).")
@click.option("--yes", "-y", is_flag=True, help="Skip confirmation prompt.")
@master_password_required
def delete(target, by_id, vault_name, project, env_name, yes):
    """Delete a secret by LABEL or ID."""
    if not target and not by_id:
        click.echo(MISSING_TARGET_OR_ID_MSG)
        return

    vault_name = resolve_vault_target(vault_name, project, env_name)
    store = SecretStore()
    if by_id:
        if vault_name:
            _delete_vault_secret_by_id(vault_name, by_id, store, yes=yes)
        else:
            _delete_personal_secret_by_id(by_id, store, yes=yes)
        return

    if vault_name:
        _delete_vault_target(vault_name, target, yes, store)
    else:
        _delete_personal_target(target, yes, store)


@click.command(hidden=True)
@click.argument("secret_id", required=True)
@click.confirmation_option(prompt=CONFIRM_DELETE_MSG)
@master_password_required
def delete_by_id(secret_id):
    """Delete a secret by its ID."""
    _delete_personal_secret_by_id(secret_id, SecretStore(), yes=True)
