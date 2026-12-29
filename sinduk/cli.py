import os
import sys
import click
from .commands.admin import init, passwd, change_master_key, recover, version, unlock, lock
from .commands.secrets import add, get, get_by_id, list, update, update_by_id, delete, delete_by_id
from .commands.ssh import ssh
from .commands.utils import export, import_cmd, cc
from .keychain import parse_duration
from .store import MasterKeyError
from .commands.backup import backup
from .commands.web import web
from .commands.team import team
from .commands.sync import sync
from .commands.server import server
from .commands.org import org
from .commands.env import project, env, run, identity, history, rollback, compact
from .commands.device import device, recovery
from .commands.browser import browser
from .commands.k8s import k8s
from .commands.join import join
from .commands.login import login, logout
from .commands.scan import scan
from .commands.send import send
from .commands.vault_tools import doctor, generate, trash


from . import __version__


class SindukGroup(click.Group):
    def main(self, *args, **kwargs):
        if len(sys.argv) > 0 and os.path.basename(sys.argv[0]) == "pacli":
            click.echo(
                "⚠️  Notice: 'pacli' is deprecated and has been renamed to 'sinduk'. Please use 'sinduk'.\n",
                err=True,
            )
        return super().main(*args, **kwargs)

    def invoke(self, ctx):
        try:
            return super().invoke(ctx)
        except MasterKeyError as e:
            raise click.ClickException(str(e))


@click.group(cls=SindukGroup)
@click.option(
    "--remember",
    "remember_duration",
    default=None,
    help="Cache the derived master key in the OS keychain for a duration (e.g. 30m, 1h).",
)
@click.version_option(__version__, "-v", "--version", message="%(version)s")
def cli(remember_duration):
    """🔐 sinduk - Local-first zero-knowledge secrets & team vault manager."""
    if remember_duration:
        try:
            ttl = parse_duration(remember_duration)
            os.environ["SINDUK_REMEMBER_TTL"] = str(ttl)
        except ValueError as e:
            raise click.ClickException(str(e))
    else:
        os.environ.pop("SINDUK_REMEMBER_TTL", None)


# Admin
cli.add_command(init)
cli.add_command(passwd)
cli.add_command(change_master_key)
cli.add_command(recover)
cli.add_command(version)
cli.add_command(unlock)
cli.add_command(lock)

# Secrets
cli.add_command(add)
cli.add_command(get)
cli.add_command(get_by_id)
cli.add_command(list)
cli.add_command(update)
cli.add_command(update_by_id)
cli.add_command(delete)
cli.add_command(delete_by_id)

# SSH
cli.add_command(ssh)

# Utils
cli.add_command(export)
cli.add_command(import_cmd, name="import")
cli.add_command(cc)

# Backup
cli.add_command(backup)

# Web UI
cli.add_command(web)

# Team
cli.add_command(team)

# Sync
cli.add_command(sync)

# Server (Option B - Self-hosted sync relay)
cli.add_command(server)

# Organization & ACLs (Relay v2)
cli.add_command(org)

# Environments & workflow (Phase 4)
cli.add_command(project)
cli.add_command(env)
cli.add_command(run)
cli.add_command(identity)
cli.add_command(history)
cli.add_command(rollback)
cli.add_command(compact)

# Lifecycle & Admin (Phase 5)
cli.add_command(device)
cli.add_command(recovery)

# Relay Authentication (Phase 6)
cli.add_command(join)
cli.add_command(login)
cli.add_command(logout)

# Vault UX & Tools (Phase 8)
cli.add_command(generate)
cli.add_command(doctor)
cli.add_command(trash)
cli.add_command(scan)

# Browser Extension Host & Phase 9 Features
cli.add_command(browser)
cli.add_command(send)
cli.add_command(k8s)
