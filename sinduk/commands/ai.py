import click
from ..log import get_logger

__name__ = "sinduk.commands.ai"

logger = get_logger(__name__)


@click.command()
def ai():
    """[Deprecated] Placeholder AI command (to be removed in v3.0)."""
    click.echo("⚠️  Notice: 'sinduk ai' is deprecated and will be removed in v3.0.", err=True)
    click.echo("AI command is not implemented yet.")
    logger.info("AI command is not implemented yet.")
