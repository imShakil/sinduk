import os
import click
from getpass import getpass
from ..decorators import master_password_required
from ..keychain import clear_cached_key, parse_duration
from ..store import MasterKeyError, SecretStore
from ..master_rekey import RekeyError
from ..log import get_logger
from .. import __version__, __metadata__

logger = get_logger("sinduk.commands.admin")


@click.command()
@click.option("--no-recovery", is_flag=True, default=False, help="Skip creating an offline Personal Recovery Key.")
def init(no_recovery):
    """
    (Optional) Explicitly set the master password.

    sinduk sets up your master password automatically the first time you run
    any command — you don't need to run this manually. Use it only if you
    want to reset or pre-configure sinduk before your first secret.
    """
    config_dir = os.path.expanduser("~/.config/sinduk")
    os.makedirs(config_dir, exist_ok=True)
    try:
        os.chmod(config_dir, 0o700)
    except Exception as e:
        logger.warning(f"Could not set permissions on {config_dir}: {e}")

    store = SecretStore()
    if store.is_master_set():
        click.echo(
            "✅ Master password is already set.\n"
            "   To reset, delete ~/.config/sinduk/salt.bin and run this command again.\n"
            "   To change it without losing secrets, use: sinduk passwd"
        )
        return
    store.set_master_password()
    click.echo("✅ Master password set. You can now add secrets.")
    if not no_recovery:
        rec = store.create_personal_recovery_key()
        click.echo("\n🛟 Offline Personal Recovery Key (save securely offline — printed ONCE):")
        click.echo(f"\nSINDUK_PERSONAL_RECOVERY_KEY={rec['token']}\n")
        click.echo("   If you forget your master password, run: sinduk recover")


@click.command()
@click.option("--recovery-key", default=None, help="Personal Recovery Key (sinduk_prec_…; reads env or prompts).")
@click.option("--new-password", default=None, help="New master password (prompted interactively if omitted).")
@click.option("--rotate", is_flag=True, default=False, help="Generate a new Personal Recovery Key after recovery.")
def recover(recovery_key, new_password, rotate):
    """Reset a forgotten master password offline using your Personal Recovery Key."""
    store = SecretStore()
    if not store.is_master_set():
        raise click.ClickException("Master password is not set. Run 'sinduk init' first.")
    if not store.has_personal_recovery_key():
        raise click.ClickException(
            "No offline Personal Recovery Key is wrapped on this computer (recovery_wrap.bin missing)."
        )

    key_val = (recovery_key or os.environ.get("SINDUK_PERSONAL_RECOVERY_KEY") or "").strip()
    if not key_val:
        key_val = click.prompt("🔑 Personal Recovery Key (sinduk_prec_…)", hide_input=True).strip()

    pw = new_password
    if pw is None:
        pw = click.prompt("🔐 Enter new master password", hide_input=True, confirmation_prompt=True)
    if not pw:
        raise click.ClickException("New master password cannot be empty.")

    try:
        res = store.recover_with_personal_key(key_val, pw, rotate=rotate)
    except (MasterKeyError, RekeyError, ValueError, RuntimeError) as exc:
        raise click.ClickException(str(exc)) from exc

    click.echo("✅ Master password reset. Secrets, identity keys, and vault key caches re-encrypted.")
    if res.get("rotated") and res.get("token"):
        click.echo("\n🛟 New Personal Recovery Key (printed ONCE — save offline):")
        click.echo(f"\nSINDUK_PERSONAL_RECOVERY_KEY={res['token']}\n")


def _execute_change_master_password():
    store = SecretStore()
    store.require_fernet()

    new_password = getpass("🔐 Enter new master password: ")
    confirm_password = getpass("🔐 Confirm new master password: ")
    if new_password != confirm_password or not new_password:
        click.echo("❌ Passwords do not match or are empty. Aborting.")
        return

    try:
        store.change_master_password(new_password)
    except RekeyError as e:
        click.echo(f"❌ {e} Master password not changed.")
        return
    except RuntimeError as e:
        click.echo(f"❌ {e}")
        return
    logger.info("Master password changed; secrets, identity keys and vault keys re-encrypted.")
    click.echo("✅ Master password changed. Secrets, identity keys and vault keys re-encrypted.")


@click.command()
@master_password_required
def passwd():
    """Change the master password without losing secrets."""
    _execute_change_master_password()


@click.command(hidden=True)
@master_password_required
def change_master_key():
    """Change the master password without losing secrets (alias for passwd)."""
    _execute_change_master_password()


@click.command()
def version(**kwargs):
    """Show the current version of sinduk."""
    AUTHOR = "Unknown"
    HOMEPAGE = "Unknown"

    if __metadata__:
        AUTHOR = __metadata__["Author-email"]
        HOMEPAGE = __metadata__["Project-URL"].split(",")[1].strip()

    click.echo("🔐 sinduk - Secrets Management CLI")
    click.echo("-" * 33)
    click.echo(f"Version: {__version__}")
    click.echo(f"Author: {AUTHOR}")
    click.echo(f"GitHub: {HOMEPAGE}")


@click.command()
@click.option(
    "--remember",
    "remember_duration",
    default="15m",
    show_default=True,
    help="Cache the derived master key in the OS keychain for this duration (e.g. 30m, 1h).",
)
@master_password_required
def unlock(remember_duration):
    """Unlock sinduk and cache the derived key in the OS keychain."""
    try:
        ttl = parse_duration(remember_duration)
    except ValueError as e:
        click.echo(f"❌ {e}")
        return

    store = SecretStore()
    password = os.environ.get("SINDUK_MASTER_PASSWORD") or os.environ.get("PACLI_MASTER_PASSWORD")
    if not password:
        password = getpass("Enter master password: ")
    if not store.verify_master_password(password):
        click.echo("❌ Invalid master password.")
        return

    store.require_fernet(password=password, interactive=False)
    try:
        store.cache_key_in_keychain(password, ttl)
        click.echo(f"🔓 Unlocked and cached master key in OS keychain for {remember_duration}.")
    except Exception as e:
        click.echo(f"❌ Could not cache key in OS keychain: {e}")


@click.command()
def lock():
    """Clear any cached master key from the OS keychain."""
    if clear_cached_key():
        click.echo("🔒 Cleared cached master key from OS keychain.")
    else:
        click.echo("🔒 No cached master key found in OS keychain.")
