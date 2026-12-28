"""CLI commands for syncing Sinduk secrets directly to Kubernetes Secrets without plaintext files on disk."""

from __future__ import annotations

import base64
import json
import shutil
import subprocess  # nosec B404

import click

from ..exporters import _safe_k8s_key
from ..helpers import resolve_vault_target
from .env import _collect_layered_secrets


def build_k8s_secret_manifest(
    *,
    secret_name: str,
    namespace: str,
    data_map: dict[str, str],
) -> dict[str, object]:
    """Construct a Kubernetes v1 Opaque Secret payload strictly in memory."""
    encoded = {
        _safe_k8s_key(k): base64.b64encode(str(v).encode("utf-8")).decode("ascii") for k, v in sorted(data_map.items())
    }
    return {
        "apiVersion": "v1",
        "kind": "Secret",
        "metadata": {
            "name": secret_name,
            "namespace": namespace,
        },
        "type": "Opaque",
        "data": encoded,
    }


@click.group()
def k8s():
    """☸️ Kubernetes secret synchronization bridges."""


@k8s.command("sync")
@click.option("--name", "secret_name", required=True, help="Kubernetes Secret metadata.name.")
@click.option("--namespace", "-n", default="default", show_default=True, help="Target Kubernetes namespace.")
@click.option("--vault", "-v", "vault_name", default=None, help="Vault to sync secrets from.")
@click.option("--project", default=None, help="Project name (use with --env).")
@click.option("--env", "env_name", default=None, help="Environment name (use with --project).")
@click.option("--base-vault", "base_vaults", multiple=True, help="Optional base vault(s) layered before target.")
@click.option("--server", "server_url", default=None, help="Relay API URL.")
@click.option("--token", "api_token", default=None, help="Relay API bearer token.")
@click.option("--kubeconfig", default=None, help="Optional path to kubeconfig file.")
@click.option("--context", "kube_context", default=None, help="Optional kubectl context name.")
@click.option("--dry-run", is_flag=True, default=False, help="Run `kubectl apply --dry-run=client` without mutating.")
def k8s_sync(**opts):
    """Apply decrypted secrets directly to a Kubernetes Secret via `kubectl apply -f -` (zero YAML on disk)."""
    target_vault = resolve_vault_target(opts["vault_name"], opts["project"], opts["env_name"])
    try:
        layered = _collect_layered_secrets(
            target_vault=target_vault,
            project=opts["project"],
            base_vaults=opts["base_vaults"],
            fallback_env=None,
            server_url=opts["server_url"],
            api_token=opts["api_token"],
        )
    except Exception as e:
        raise click.ClickException(str(e))
    if layered is None:
        return

    kubectl = shutil.which("kubectl")
    if not kubectl:
        raise click.ClickException("kubectl executable not found in PATH.")

    manifest = build_k8s_secret_manifest(
        secret_name=opts["secret_name"],
        namespace=opts["namespace"],
        data_map=layered,
    )
    cmd = [kubectl, "apply", "-f", "-"]
    if opts["kubeconfig"]:
        cmd.extend(["--kubeconfig", str(opts["kubeconfig"])])
    if opts["kube_context"]:
        cmd.extend(["--context", str(opts["kube_context"])])
    if opts["dry_run"]:
        cmd.append("--dry-run=client")

    proc = subprocess.run(  # nosec B603
        cmd,
        input=json.dumps(manifest),
        capture_output=True,
        text=True,
        check=False,
    )
    if proc.returncode != 0:
        err = (proc.stderr or proc.stdout or f"kubectl exited {proc.returncode}").strip()
        raise click.ClickException(err)

    mode = "Dry-run synced" if opts["dry_run"] else "Synced"
    click.echo(
        f"✅ {mode} {len(layered)} key(s) into Kubernetes Secret "
        f"'{opts['namespace']}/{opts['secret_name']}' (in-memory pipe)."
    )
