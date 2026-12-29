"""CLI commands for organization principals, roles, vault ACLs, and audit logs."""

from __future__ import annotations

import os
import urllib.parse
from pathlib import Path
import requests  # type: ignore
import click

from ..keychain import parse_duration
from ..server_auth import hash_password
from ..server_storage import ACL_PERMS, ORG_ROLES, PRINCIPAL_KINDS, WEBHOOK_EVENTS
from ..sync_client import _normalize_and_validate_server_url, resolve_server_params

_CONFIG_DIR = os.path.expanduser((os.environ.get("SINDUK_CONFIG_DIR") or "~/.config/sinduk").strip())
_SERVER_DIR = os.path.expanduser((os.environ.get("SINDUK_SERVER_DIR") or os.path.join(_CONFIG_DIR, "server")).strip())
_DEFAULT_SERVER_DB = os.path.join(_SERVER_DIR, "server.db")
_MIN_PASSWORD_LENGTH = 8
_ERR_PASSWORD_TOO_SHORT = f"Password must be at least {_MIN_PASSWORD_LENGTH} characters."
_ORG_AUDIT_VAULT = "_org"
_AUDIT_PRINCIPAL_PW = "org.principal.password"
_OPT_SERVER_HELP = "Relay server URL."
_OPT_TOKEN_HELP = "Bearer token."


def _validate_relay_password(password: str | None) -> str | None:
    """Validate optional relay password length before hashing or sending."""
    if password is not None and len(password) < _MIN_PASSWORD_LENGTH:
        raise click.ClickException(_ERR_PASSWORD_TOO_SHORT)
    return password


def _resolve_db_path(db_path: str | None) -> str:
    if db_path:
        return db_path
    env_db = os.environ.get("SINDUK_SERVER_DB", "").strip()
    return os.path.expanduser(env_db) if env_db else _DEFAULT_SERVER_DB


def _resolve_relay_client(server_url: str | None, token: str | None) -> tuple[str, dict[str, str]]:
    res_url, res_token = resolve_server_params(server_url, token)
    if not res_url or not res_token:
        raise click.ClickException("Relay server URL and token are required (pass --server/--token or configure sync).")
    clean_url, err = _normalize_and_validate_server_url(res_url)
    if err or not clean_url:
        raise click.ClickException(err or "Invalid relay server URL.")
    return clean_url, {"Authorization": f"Bearer {res_token}"}


def _handle_response(resp: requests.Response) -> dict:
    try:
        data = resp.json()
    except Exception:
        data = {"error": resp.text}
    if resp.status_code >= 400:
        raise click.ClickException(f"Server error ({resp.status_code}): {data.get('error', resp.text)}")
    return data


@click.group()
def org():
    """Manage organization principals, roles, vault ACLs, and audit logs."""


@org.command("bootstrap")
@click.option("--name", required=True, help="Display name of the initial organization owner.")
@click.option("--email", default=None, help="Owner email address (enables password or invite-only SSO login).")
@click.option("--password", "password_opt", default=None, help="Initial relay password for owner (min 8 chars).")
@click.option("--prompt-password", is_flag=True, help="Prompt interactively for initial owner relay password.")
@click.option("--no-token", is_flag=True, help="Skip issuing a static bearer token (use password or SSO login).")
@click.option(
    "--db",
    "db_path",
    default=None,
    help="Path to sync server SQLite DB (defaults to SINDUK_SERVER_DB or ~/.config/sinduk/server/server.db).",
)
@click.option("--label", default="bootstrap-owner", show_default=True, help="Bearer token label.")
def org_bootstrap(
    name: str,
    email: str | None,
    password_opt: str | None,
    prompt_password: bool,
    no_token: bool,
    db_path: str | None,
    label: str,
):
    """Bootstrap the first organization owner principal on the local server DB."""
    try:
        from ..server import SyncServerDB
        from ..server_v2 import SyncServerV2Store
    except ImportError as exc:
        raise click.ClickException("Server DB bootstrap requires [server] extra: pip install 'sinduk[server]'") from exc

    pw = password_opt
    if prompt_password and pw is None:
        pw = click.prompt("Owner relay password", hide_input=True, confirmation_prompt=True)
    _validate_relay_password(pw)
    if no_token and not pw and not (email and email.strip()):
        raise click.ClickException("--no-token requires --email or --password so the owner can sign in.")

    db = SyncServerDB(db_path=_resolve_db_path(db_path))
    store = SyncServerV2Store(db)
    try:
        res = store.bootstrap_owner(
            name=name,
            token_label=label,
            email=email,
            password_hash=hash_password(pw) if pw else None,
            issue_token=not no_token,
        )
    except ValueError as e:
        raise click.ClickException(str(e)) from e

    p = res["principal"]
    click.echo(f"Bootstrapped org owner: {p['name']} ({p['id']})")
    if p.get("email"):
        click.echo(f"Email: {p['email']}")
    if res.get("token"):
        click.echo(f"Bearer token (save securely, shown once): {res['token']}")


@org.command("recover-owner")
@click.option(
    "--db",
    "db_path",
    default=None,
    help="Path to sync server SQLite DB (defaults to SINDUK_SERVER_DB or ~/.config/sinduk/server/server.db).",
)
@click.option("--label", default="recovered-owner", show_default=True, help="Bearer token label.")
def org_recover_owner(db_path: str | None, label: str):
    """Issue a new bearer token for the existing active org owner without losing org data."""
    try:
        from ..server import SyncServerDB
        from ..server_v2 import SyncServerV2Store
    except ImportError as exc:
        raise click.ClickException("Server DB access requires [server] extra: pip install 'sinduk[server]'") from exc

    db = SyncServerDB(db_path=_resolve_db_path(db_path))
    store = SyncServerV2Store(db)
    try:
        res = store.recover_owner_token(token_label=label)
    except LookupError as e:
        raise click.ClickException(str(e)) from e

    p = res["principal"]
    click.echo(f"Recovered token for org owner: {p['name']} ({p['id']})")
    click.echo(f"New bearer token (save securely, shown once): {res['token']}")


@org.command("add-principal")
@click.option("--name", required=True, help="Principal display name.")
@click.option("--kind", type=click.Choice(PRINCIPAL_KINDS), default="person", show_default=True)
@click.option("--role", "org_role", type=click.Choice(ORG_ROLES), default="member", show_default=True)
@click.option("--email", default=None, help="Principal email address (enables password or invite-only SSO login).")
@click.option("--password", "password_opt", default=None, help="Initial relay password (min 8 chars).")
@click.option("--no-token", is_flag=True, help="Invite without issuing a static bearer token immediately.")
@click.option("--server", "server_url", default=None, help="Relay server URL.")
@click.option("--token", default=None, help="Bearer token.")
def org_add_principal(
    name: str,
    kind: str,
    org_role: str,
    email: str | None,
    password_opt: str | None,
    no_token: bool,
    server_url: str | None,
    token: str | None,
):
    """Create a person or machine principal on the Relay v2 server."""
    _validate_relay_password(password_opt)
    base_url, headers = _resolve_relay_client(server_url, token)
    payload: dict = {"kind": kind, "name": name, "org_role": org_role, "issue_token": not no_token}
    if email and email.strip():
        payload["email"] = email.strip()
    if password_opt:
        payload["password"] = password_opt
    resp = requests.post(
        f"{base_url}/api/v2/org/principals",
        json=payload,
        headers=headers,
        timeout=15,
    )
    data = _handle_response(resp)
    p = data["principal"]
    click.echo(f"Created {p['kind']} principal '{p['name']}' ({p['id']}) with role '{p['org_role']}'.")
    if p.get("email"):
        click.echo(f"Email: {p['email']}")
    if data.get("token"):
        click.echo(f"Bearer token (shown once): {data['token']}")


def _should_use_local_db(db_path: str | None, local: bool, server_url: str | None, token: str | None) -> bool:
    if local or db_path is not None:
        return True
    if server_url or token:
        return False
    cfg_url, cfg_tok = resolve_server_params(None, None)
    return not (cfg_url and cfg_tok) and os.path.exists(_resolve_db_path(None))


def _open_local_v2_store(db_path: str | None):
    try:
        from ..server import SyncServerDB
        from ..server_v2 import SyncServerV2Store
    except ImportError as exc:
        raise click.ClickException(
            "Local server DB access requires [server] extra: pip install 'sinduk[server]'"
        ) from exc
    return SyncServerV2Store(SyncServerDB(db_path=_resolve_db_path(db_path)))


@org.command("set-password")
@click.argument("principal_id")
@click.option("--password", "password_opt", default=None, help="New relay password (min 8 chars; prompted if omitted).")
@click.option("--server", "server_url", default=None, help="Relay server URL.")
@click.option("--token", default=None, help="Bearer token.")
@click.option("--db", "db_path", default=None, help="Path to local sync server SQLite DB (for relay host usage).")
@click.option("--local", is_flag=True, help="Modify the local server DB directly on the relay host.")
def org_set_password(
    principal_id: str,
    password_opt: str | None,
    server_url: str | None,
    token: str | None,
    db_path: str | None,
    local: bool,
):
    """Set or rotate the relay password for PRINCIPAL_ID (HTTP API or local host DB)."""
    pw = password_opt
    if pw is None:
        pw = click.prompt("New relay password", hide_input=True, confirmation_prompt=True)
    _validate_relay_password(pw)
    if _should_use_local_db(db_path, local, server_url, token):
        store = _open_local_v2_store(db_path)
        try:
            store.set_principal_password(principal_id, hash_password(pw or ""))
        except (ValueError, LookupError) as exc:
            raise click.ClickException(str(exc)) from exc
        store.log_audit(_AUDIT_PRINCIPAL_PW, _ORG_AUDIT_VAULT, "host-cli", None, principal_id, ip="local")
        click.echo(f"Updated relay password for {principal_id} (local DB).")
        return

    base_url, headers = _resolve_relay_client(server_url, token)
    resp = requests.post(
        f"{base_url}/api/v2/org/principals/{urllib.parse.quote(principal_id, safe='')}/password",
        json={"password": pw},
        headers=headers,
        timeout=15,
    )
    _handle_response(resp)
    click.echo(f"Updated relay password for {principal_id}.")


@org.command("bind-email")
@click.argument("principal_id")
@click.argument("email")
@click.option("--clear-idp", is_flag=True, help="Reset bound SSO issuer/subject so the user can re-link on next login.")
@click.option("--server", "server_url", default=None, help="Relay server URL.")
@click.option("--token", default=None, help="Bearer token.")
@click.option("--db", "db_path", default=None, help="Path to local sync server SQLite DB (for relay host usage).")
@click.option("--local", is_flag=True, help="Modify the local server DB directly on the relay host.")
def org_bind_email(
    principal_id: str,
    email: str,
    clear_idp: bool,
    server_url: str | None,
    token: str | None,
    db_path: str | None,
    local: bool,
):
    """Bind or update the email address on PRINCIPAL_ID (HTTP API or local host DB)."""
    if _should_use_local_db(db_path, local, server_url, token):
        store = _open_local_v2_store(db_path)
        try:
            p = store.bind_principal_email(principal_id, email, clear_idp=clear_idp)
        except (ValueError, LookupError) as exc:
            raise click.ClickException(str(exc)) from exc
        store.log_audit("org.principal.email", _ORG_AUDIT_VAULT, "host-cli", None, principal_id, ip="local")
        click.echo(f"Bound email '{p.get('email')}' to {p['name']} ({p['id']}) (local DB).")
        return

    base_url, headers = _resolve_relay_client(server_url, token)
    resp = requests.post(
        f"{base_url}/api/v2/org/principals/{urllib.parse.quote(principal_id, safe='')}/email",
        json={"email": email, "clear_idp": clear_idp},
        headers=headers,
        timeout=15,
    )
    data = _handle_response(resp)
    p = data["principal"]
    click.echo(f"Bound email '{p.get('email')}' to {p['name']} ({p['id']}).")


@org.command("list-principals")
@click.option("--server", "server_url", default=None, help="Relay server URL.")
@click.option("--token", default=None, help="Bearer token.")
def org_list_principals(server_url: str | None, token: str | None):
    """List organization principals."""
    base_url, headers = _resolve_relay_client(server_url, token)
    resp = requests.get(f"{base_url}/api/v2/org/principals", headers=headers, timeout=15)
    data = _handle_response(resp)
    for p in data.get("principals", []):
        status = "active" if p.get("active") else "inactive"
        suffix = f"  <{p['email']}>" if p.get("email") else ""
        click.echo(f"{p['id']}  {p['kind']:7s}  {p['org_role']:10s}  {status:8s}  {p['name']}{suffix}")


@org.command("set-role")
@click.argument("principal_id")
@click.argument("org_role", type=click.Choice(ORG_ROLES))
@click.option("--server", "server_url", default=None, help="Relay server URL.")
@click.option("--token", default=None, help="Bearer token.")
def org_set_role(principal_id: str, org_role: str, server_url: str | None, token: str | None):
    """Update a principal's organization role."""
    base_url, headers = _resolve_relay_client(server_url, token)
    resp = requests.patch(
        f"{base_url}/api/v2/org/principals/{urllib.parse.quote(principal_id, safe='')}",
        json={"org_role": org_role},
        headers=headers,
        timeout=15,
    )
    data = _handle_response(resp)
    p = data["principal"]
    click.echo(f"Updated {p['name']} ({p['id']}) -> role '{p['org_role']}'.")


@org.command("grant-acl")
@click.argument("vault_id")
@click.argument("principal_id")
@click.argument("perm", type=click.Choice(ACL_PERMS))
@click.option("--server", "server_url", default=None, help="Relay server URL.")
@click.option("--token", default=None, help="Bearer token.")
def org_grant_acl(vault_id: str, principal_id: str, perm: str, server_url: str | None, token: str | None):
    """Grant a principal read, write, or owner permission on a vault_id."""
    base_url, headers = _resolve_relay_client(server_url, token)
    resp = requests.post(
        f"{base_url}/api/v2/vaults/{urllib.parse.quote(vault_id, safe='')}/acl",
        json={"principal_id": principal_id, "perm": perm},
        headers=headers,
        timeout=15,
    )
    data = _handle_response(resp)
    click.echo(f"Granted '{data['perm']}' on vault '{data['vault_id']}' to {data['principal_id']}.")


@org.command("revoke-acl")
@click.argument("vault_id")
@click.argument("principal_id")
@click.option("--server", "server_url", default=None, help="Relay server URL.")
@click.option("--token", default=None, help="Bearer token.")
def org_revoke_acl(vault_id: str, principal_id: str, server_url: str | None, token: str | None):
    """Revoke a principal's ACL entry on a vault_id."""
    base_url, headers = _resolve_relay_client(server_url, token)
    v_q = urllib.parse.quote(vault_id, safe="")
    p_q = urllib.parse.quote(principal_id, safe="")
    resp = requests.delete(
        f"{base_url}/api/v2/vaults/{v_q}/acl/{p_q}",
        headers=headers,
        timeout=15,
    )
    _handle_response(resp)
    click.echo(f"Revoked ACL for {principal_id} on vault '{vault_id}'.")


@org.command("audit")
@click.option("--limit", default=50, show_default=True, help="Maximum audit entries to show.")
@click.option(
    "--export",
    "export_format",
    type=click.Choice(["csv", "json"]),
    default=None,
    help="Export audit log in CSV or JSON format.",
)
@click.option("--output", "-o", "output_path", default=None, help="Write exported audit log to file.")
@click.option("--server", "server_url", default=None, help=_OPT_SERVER_HELP)
@click.option("--token", default=None, help=_OPT_TOKEN_HELP)
def org_audit(
    limit: int, export_format: str | None, output_path: str | None, server_url: str | None, token: str | None
):
    """Show or export Relay v2 ciphertext access and admin audit entries."""
    base_url, headers = _resolve_relay_client(server_url, token)
    if export_format:
        resp = requests.get(
            f"{base_url}/api/v2/org/audit/export",
            params={"format": export_format, "limit": str(limit)},
            headers=headers,
            timeout=15,
        )
        if resp.status_code >= 400:
            _handle_response(resp)
        if output_path:
            dest = Path(output_path)
            dest.parent.mkdir(parents=True, exist_ok=True)
            dest.write_text(resp.text, encoding="utf-8")
            click.echo(f"✅ Exported audit log ({export_format}) to {output_path}")
            return
        click.echo(resp.text, nl=False)
        return

    resp = requests.get(
        f"{base_url}/api/v2/org/audit",
        params={"limit": limit},
        headers=headers,
        timeout=15,
    )
    data = _handle_response(resp)
    for entry in data.get("audit", []):
        click.echo(
            f"[{entry['timestamp']}] {entry['action']} vault={entry['vault_name']} "
            f"principal={entry.get('principal_id') or '-'} label={entry['token_label']} {entry.get('detail', '')}"
        )


@org.group("token")
def org_token():
    """Manage Relay v2 bearer tokens, expiration, and IP CIDR allowlists."""


@org_token.command("list")
@click.option("--principal", "principal_id", default=None, help="Filter by principal ID.")
@click.option("--server", "server_url", default=None, help=_OPT_SERVER_HELP)
@click.option("--token", default=None, help=_OPT_TOKEN_HELP)
def org_token_list(principal_id: str | None, server_url: str | None, token: str | None):
    """List Relay bearer tokens and their status, expiry, and allowed CIDRs."""
    base_url, headers = _resolve_relay_client(server_url, token)
    params = {"principal_id": principal_id} if principal_id else {}
    resp = requests.get(f"{base_url}/api/v2/org/tokens", params=params, headers=headers, timeout=15)
    data = _handle_response(resp)
    tokens = data.get("tokens", [])
    if not tokens:
        click.echo("(No bearer tokens found)")
        return
    for tok in tokens:
        cidrs = ",".join(tok.get("allowed_cidrs") or []) or "*"
        exp = str(tok["expires_at"]) if tok.get("expires_at") else "never"
        click.echo(
            f"{tok['id']}  {tok['status']:8s}  {tok['principal_name']}  "
            f"label={tok['name']}  exp={exp}  cidrs={cidrs}"
        )


@org_token.command("create")
@click.argument("principal_id")
@click.option("--label", default="api-token", show_default=True, help="Human label for this token.")
@click.option("--ttl", default="", help="Optional lifetime (e.g. 1h, 7d, 30d; default never expires).")
@click.option("--allowed-cidr", "allowed_cidrs", multiple=True, help="Restrict token to CIDR range (repeatable).")
@click.option("--server", "server_url", default=None, help=_OPT_SERVER_HELP)
@click.option("--token", default=None, help=_OPT_TOKEN_HELP)
def org_token_create(
    principal_id: str,
    label: str,
    ttl: str,
    allowed_cidrs: tuple[str, ...],
    server_url: str | None,
    token: str | None,
):
    """Issue a new bearer token for PRINCIPAL_ID with optional TTL and CIDR allowlists."""
    ttl_seconds: int | None = None
    if ttl.strip():
        try:
            ttl_seconds = parse_duration(ttl.strip())
        except ValueError as e:
            raise click.ClickException(str(e))
    base_url, headers = _resolve_relay_client(server_url, token)
    payload: dict = {"principal_id": principal_id, "label": label, "allowed_cidrs": list(allowed_cidrs)}
    if ttl_seconds is not None:
        payload["ttl_seconds"] = ttl_seconds
    resp = requests.post(f"{base_url}/api/v2/org/tokens", json=payload, headers=headers, timeout=15)
    data = _handle_response(resp)
    info = data.get("token_info") or {}
    click.echo(f"✅ Issued token {info.get('id')} for {info.get('principal_name')} (label={info.get('name')})")
    click.echo(f"   Token (shown once): {data['token']}")


@org_token.command("revoke")
@click.argument("token_id")
@click.option("--server", "server_url", default=None, help=_OPT_SERVER_HELP)
@click.option("--token", default=None, help=_OPT_TOKEN_HELP)
def org_token_revoke(token_id: str, server_url: str | None, token: str | None):
    """Revoke a single bearer token without offboarding its principal."""
    base_url, headers = _resolve_relay_client(server_url, token)
    t_q = urllib.parse.quote(token_id, safe="")
    resp = requests.post(f"{base_url}/api/v2/org/tokens/{t_q}/revoke", headers=headers, timeout=15)
    data = _handle_response(resp)
    tok = data.get("token") or {}
    click.echo(f"🚫 Revoked token {tok.get('id', token_id)} ({tok.get('name', '')}).")


@org.group("github")
def org_github():
    """Let GitHub Actions workflows sign in as a machine, without a stored token."""


@org_github.command("list")
@click.option("--server", "server_url", default=None, help=_OPT_SERVER_HELP)
@click.option("--token", default=None, help=_OPT_TOKEN_HELP)
def org_github_list(server_url: str | None, token: str | None):
    """List the repositories that may sign in, and as which machine."""
    base_url, headers = _resolve_relay_client(server_url, token)
    rules = _handle_response(requests.get(f"{base_url}/api/v2/org/github-rules", headers=headers, timeout=15))["rules"]
    if not rules:
        click.echo("(No GitHub Actions rules found)")
    for r in rules:
        click.echo(
            f"{r['id']}  {r['repository']}  ref={r['ref'] or 'any'}  environment={r['environment'] or 'any'}  "
            f"machine={r['principal_name']}"
        )


@org_github.command("add")
@click.argument("principal_id")
@click.argument("repository")
@click.option("--ref", default="", help="Branch, or a full ref such as 'refs/tags/v*'. Default: any.")
@click.option("--environment", default="", help="GitHub environment the job must use. Default: any.")
@click.option("--server", "server_url", default=None, help=_OPT_SERVER_HELP)
@click.option("--token", default=None, help=_OPT_TOKEN_HELP)
def org_github_add(
    principal_id: str, repository: str, ref: str, environment: str, server_url: str | None, token: str | None
):
    """Let workflows of REPOSITORY (owner/name) sign in as the machine PRINCIPAL_ID."""
    base_url, headers = _resolve_relay_client(server_url, token)
    payload = {"principal_id": principal_id, "repository": repository, "ref": ref, "environment": environment}
    resp = requests.post(f"{base_url}/api/v2/org/github-rules", json=payload, headers=headers, timeout=15)
    rule = _handle_response(resp)["rule"]
    click.echo(f"✅ {rule['repository']} can sign in as {rule['principal_name']} (rule {rule['id']}).")
    if not rule["ref"] and not rule["environment"]:
        click.echo("⚠️  Any branch can use it. Limit it with --ref or --environment.")


@org_github.command("remove")
@click.argument("rule_id")
@click.option("--server", "server_url", default=None, help=_OPT_SERVER_HELP)
@click.option("--token", default=None, help=_OPT_TOKEN_HELP)
def org_github_remove(rule_id: str, server_url: str | None, token: str | None):
    """Remove a rule and end the sessions its machine got from GitHub."""
    base_url, headers = _resolve_relay_client(server_url, token)
    r_q = urllib.parse.quote(rule_id, safe="")
    _handle_response(requests.delete(f"{base_url}/api/v2/org/github-rules/{r_q}", headers=headers, timeout=15))
    click.echo(f"🚫 Removed rule {rule_id}.")


@org.group("webhook")
def org_webhook():
    """Manage metadata-only Relay webhooks."""


@org_webhook.command("list")
@click.option("--server", "server_url", default=None, help=_OPT_SERVER_HELP)
@click.option("--token", default=None, help=_OPT_TOKEN_HELP)
def org_webhook_list(server_url: str | None, token: str | None):
    """List configured metadata-only webhooks."""
    base_url, headers = _resolve_relay_client(server_url, token)
    resp = requests.get(f"{base_url}/api/v2/org/webhooks", headers=headers, timeout=15)
    data = _handle_response(resp)
    hooks = data.get("webhooks", [])
    if not hooks:
        click.echo("(No webhooks configured)")
        return
    for hook in hooks:
        signed = "signed" if hook.get("has_signing_secret") else "unsigned"
        click.echo(f"{hook['id']}  {','.join(hook.get('events', []))}  [{signed}]  {hook['url']}")


@org_webhook.command("create")
@click.argument("url")
@click.option(
    "--events",
    default=",".join(WEBHOOK_EVENTS),
    show_default=True,
    help="Comma-separated metadata events to subscribe to.",
)
@click.option("--secret", "signing_secret", default="", help="Optional HMAC-SHA256 signing secret.")
@click.option("--server", "server_url", default=None, help=_OPT_SERVER_HELP)
@click.option("--token", default=None, help=_OPT_TOKEN_HELP)
def org_webhook_create(
    url: str,
    events: str,
    signing_secret: str,
    server_url: str | None,
    token: str | None,
):
    """Register a metadata-only webhook endpoint."""
    base_url, headers = _resolve_relay_client(server_url, token)
    payload = {"url": url, "events": events, "signing_secret": signing_secret}
    resp = requests.post(f"{base_url}/api/v2/org/webhooks", json=payload, headers=headers, timeout=15)
    data = _handle_response(resp)
    hook = data["webhook"]
    click.echo(f"✅ Created webhook {hook['id']} -> {hook['url']} ({', '.join(hook['events'])})")


@org_webhook.command("delete")
@click.argument("webhook_id")
@click.option("--server", "server_url", default=None, help=_OPT_SERVER_HELP)
@click.option("--token", default=None, help=_OPT_TOKEN_HELP)
def org_webhook_delete(webhook_id: str, server_url: str | None, token: str | None):
    """Delete a configured webhook by ID."""
    base_url, headers = _resolve_relay_client(server_url, token)
    w_q = urllib.parse.quote(webhook_id, safe="")
    resp = requests.delete(f"{base_url}/api/v2/org/webhooks/{w_q}", headers=headers, timeout=15)
    _handle_response(resp)
    click.echo(f"🗑️ Deleted webhook {webhook_id}.")


@org.command("offboard")
@click.argument("principal_id")
@click.option("--vaults", default="", help="Comma-separated vault IDs to queue remove_member requests for.")
@click.option(
    "--user-id",
    "sinduk_user_id",
    default="",
    help="The person's vault identity (sdk_…). Offboarding completes only once each vault's bundle "
    "carries a signed removal of this identity followed by a key rotation.",
)
@click.option("--server", "server_url", default=None, help="Relay server URL.")
@click.option("--token", default=None, help="Bearer token.")
def org_offboard(principal_id: str, vaults: str, sinduk_user_id: str, server_url: str | None, token: str | None):
    """Immediately revoke relay access for PRINCIPAL_ID and queue vault offboarding."""
    base_url, headers = _resolve_relay_client(server_url, token)
    p_q = urllib.parse.quote(principal_id, safe="")
    payload: dict = {}
    if sinduk_user_id.strip():
        payload["sinduk_user_id"] = sinduk_user_id.strip()
    if vaults.strip():
        payload["vault_ids"] = [v.strip() for v in vaults.split(",") if v.strip()]
    resp = requests.post(
        f"{base_url}/api/v2/org/principals/{p_q}/offboard",
        json=payload,
        headers=headers,
        timeout=15,
    )
    data = _handle_response(resp)
    off = data.get("offboarding", {})
    click.echo(
        f"🚫 Offboarding '{principal_id}': status={off.get('status')}, "
        f"pending_vault_requests={len(off.get('vault_requests', []))}"
    )
    click.echo(
        "   Completes when each vault's admin pushes a signed removal + key rotation "
        "('sinduk team remove-member' then 'sinduk sync push')."
    )
