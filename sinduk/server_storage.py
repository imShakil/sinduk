"""Pluggable storage interfaces (MetaStore and BlobStore) with SQLite defaults for Relay v2."""

from __future__ import annotations

import hashlib
import hmac
import ipaddress
import json
import os
import secrets
import sqlite3
import struct
import time
import urllib.parse
import uuid
from contextlib import contextmanager
from typing import Any, Protocol, runtime_checkable

from .core.bundle import BUNDLE_V2_MAGIC
from .core.identity import PublicIdentity
from .core.transport import validate_vault_id
from .github_storage import GitHubRulesMixin
from .invite_storage import OrgInvitesMixin

PRINCIPAL_KINDS = ("person", "machine")
ORG_ROLES = ("owner", "org_admin", "member", "auditor", "machine")
ACL_PERMS = ("read", "write", "owner")
WEBHOOK_EVENTS = ("bundle.pushed", "request.created", "principal.offboarded")
_ERR_ACCOUNT_DEACTIVATED = "Account is deactivated"


def _parse_cidr_json_string(stripped: str) -> list[str]:
    try:
        parsed = json.loads(stripped)
    except ValueError as exc:
        raise ValueError("Invalid allowed_cidrs JSON") from exc
    if not isinstance(parsed, list):
        raise ValueError("allowed_cidrs JSON must be a list")
    return [str(item) for item in parsed]


def _extract_cidr_items(raw: Any) -> list[str]:
    if isinstance(raw, (list, tuple, set)):
        return [str(item) for item in raw]
    if not isinstance(raw, str):
        raise ValueError("allowed_cidrs must be a list or comma-separated string")
    stripped = raw.strip()
    if not stripped:
        return []
    if stripped.startswith("["):
        return _parse_cidr_json_string(stripped)
    return stripped.split(",")


def parse_allowed_cidrs(raw: Any) -> list[str]:
    """Validate and normalize optional CIDR IP allowlists (empty means unrestricted)."""
    if not raw:
        return []
    normalized: list[str] = []
    for item in _extract_cidr_items(raw):
        cleaned = item.strip()
        if not cleaned:
            continue
        try:
            net = str(ipaddress.ip_network(cleaned, strict=False))
        except ValueError as exc:
            raise ValueError(f"Invalid CIDR network: {cleaned!r}") from exc
        if net not in normalized:
            normalized.append(net)
    return normalized


def ip_in_allowed_cidrs(client_ip: str, cidrs: list[str] | tuple[str, ...]) -> bool:
    """Return True when client_ip matches any network in cidrs (or cidrs is empty)."""
    if not cidrs:
        return True
    try:
        addr = ipaddress.ip_address((client_ip or "").strip())
    except ValueError:
        return False
    candidates = [addr]
    if isinstance(addr, ipaddress.IPv6Address) and addr.ipv4_mapped is not None:
        candidates.append(addr.ipv4_mapped)
    for cidr in cidrs:
        try:
            net = ipaddress.ip_network(cidr, strict=False)
        except ValueError:
            continue
        if any(cand in net for cand in candidates):
            return True
    return False


def parse_webhook_events(raw: Any) -> list[str]:
    """Validate and normalize subscribed metadata-only webhook event names."""
    if not raw:
        raise ValueError("At least one webhook event is required")
    items = [p.strip() for p in raw.split(",") if p.strip()] if isinstance(raw, str) else [str(p).strip() for p in raw]
    if not items:
        raise ValueError("At least one webhook event is required")
    if "*" in items:
        return list(WEBHOOK_EVENTS)
    cleaned: list[str] = []
    for ev in items:
        if ev not in WEBHOOK_EVENTS:
            raise ValueError(f"Unsupported webhook event: {ev!r} (allowed: {', '.join(WEBHOOK_EVENTS)})")
        if ev not in cleaned:
            cleaned.append(ev)
    return cleaned


def validate_webhook_url(url: str) -> str:
    """Validate webhook endpoint URL against unsafe schemes and cloud-metadata SSRF targets."""
    cleaned = (url or "").strip()
    parsed = urllib.parse.urlparse(cleaned)
    if parsed.scheme not in ("http", "https") or not parsed.hostname:
        raise ValueError("Webhook URL must be a valid http(s) URL")
    if parsed.username or parsed.password:
        raise ValueError("Webhook URL must not contain embedded credentials")

    host = parsed.hostname
    is_loopback = host in ("localhost", "127.0.0.1", "::1")
    try:
        ip_obj = ipaddress.ip_address(host)
        if ip_obj.is_link_local or ip_obj.is_multicast or ip_obj.is_unspecified:
            raise ValueError("Webhook URL host IP is forbidden (link-local/metadata addresses are blocked)")
        is_loopback = ip_obj.is_loopback
    except ValueError as exc:
        if "forbidden" in str(exc):
            raise

    allow_http = os.environ.get("SINDUK_WEBHOOK_ALLOW_HTTP", "").strip().lower() in ("1", "true", "yes")
    if parsed.scheme == "http" and not is_loopback and not allow_http:
        raise ValueError("Webhook URL must use https:// (http:// is allowed only for loopback hosts)")
    return cleaned


class ConflictError(Exception):
    """Raised on ETag, If-None-Match, or stale bundle_seq conflict."""


class FormatError(ValueError):
    """Raised when an uploaded v2 bundle lacks the SINDUK\\x02 magic or valid header."""


def inspect_bundle_v2_seq(blob: bytes) -> int:
    """Validate SINDUK\\x02 magic + header framing and return bundle_seq without decrypting secrets."""
    if not blob.startswith(BUNDLE_V2_MAGIC) or len(blob) < len(BUNDLE_V2_MAGIC) + 4:
        raise FormatError("Payload must start with SINDUK\\x02 Bundle v2 magic")

    offset = len(BUNDLE_V2_MAGIC)
    header_len = struct.unpack(">I", blob[offset : offset + 4])[0]
    offset += 4
    if header_len <= 0 or len(blob) < offset + header_len:
        raise FormatError("Truncated Bundle v2 header")

    try:
        header = json.loads(blob[offset : offset + header_len].decode("utf-8"))
    except Exception as exc:
        raise FormatError("Malformed Bundle v2 JSON header") from exc

    if not isinstance(header, dict) or header.get("format") != 2 or "bundle_seq" not in header:
        raise FormatError("Bundle v2 header missing format=2 or bundle_seq")

    seq = int(header["bundle_seq"])
    if seq < 0:
        raise FormatError("Bundle v2 bundle_seq must be non-negative")
    return seq


@runtime_checkable
class BlobStore(Protocol):
    """Storage interface for encrypted vault bundles."""

    def get_blob(self, vault_id: str) -> tuple[bytes, str, int, int] | None:
        """Return (blob, etag, version, bundle_seq) for vault_id, or None."""
        ...

    def put_blob(
        self,
        vault_id: str,
        blob: bytes,
        updated_by: str,
        bundle_seq: int,
        if_match: str | None = None,
        if_none_match: str | None = None,
    ) -> tuple[str, int]:
        """Conditionally store a bundle and return (new_etag, new_version)."""
        ...

    def list_blobs(self) -> list[dict[str, Any]]:
        """List metadata (never ciphertext) for stored encrypted bundles."""
        ...


@runtime_checkable
class MetaStore(Protocol):
    """Storage interface for Relay v2 org principals, ACLs, invites, join requests, and audit logs."""

    def init_schema(self) -> None:
        """Initialize metadata schema."""
        ...

    def bootstrap_owner(
        self,
        name: str,
        token_label: str | None = None,
        email: str | None = None,
        password_hash: str | None = None,
        issue_token: bool = True,
    ) -> dict[str, Any]:
        """Bootstrap the first active org owner."""
        ...

    def recover_owner_token(self, token_label: str | None = None) -> dict[str, Any]:
        """Issue a new bearer token for the existing active org owner."""
        ...

    def create_principal(
        self,
        kind: str,
        name: str,
        org_role: str,
        issue_token: bool = True,
        token_label: str | None = None,
        email: str | None = None,
        password_hash: str | None = None,
    ) -> dict[str, Any]:
        """Create a person or machine principal."""
        ...

    def list_principals(self) -> list[dict[str, Any]]:
        """List all principals."""
        ...

    def get_principal(self, principal_id: str) -> dict[str, Any] | None:
        """Get a principal by ID."""
        ...

    def set_org_role(self, principal_id: str, org_role: str) -> dict[str, Any]:
        """Update a principal's organization role."""
        ...

    def grant_vault_acl(self, vault_id: str, principal_id: str, perm: str) -> dict[str, Any]:
        """Grant or update a vault ACL entry."""
        ...

    def revoke_vault_acl(self, vault_id: str, principal_id: str) -> bool:
        """Revoke a vault ACL entry."""
        ...

    def get_vault_acl_perm(self, vault_id: str, principal_id: str | None) -> str | None:
        """Get a principal's permission on a vault."""
        ...

    def list_vault_acl(self, vault_id: str) -> list[dict[str, Any]]:
        """List ACL entries for a vault."""
        ...

    def create_invite(
        self,
        vault_id: str,
        invite_id: str,
        secret_hash: str,
        created_by: str,
        expires_at: int,
    ) -> dict[str, Any]:
        """Register a one-time join invite."""
        ...

    def consume_invite_and_create_request(
        self,
        vault_id: str,
        invite_id: str,
        secret: str,
        requester_user_id: str,
        requester_name: str,
        sinduk_id: str,
        safety_code: str,
    ) -> dict[str, Any]:
        """Consume a one-time invite and record a pending join request."""
        ...

    def create_org_invite(
        self,
        name: str,
        email: str | None,
        org_role: str,
        vaults: list[dict[str, str]],
        created_by: str,
        ttl_seconds: int,
    ) -> dict[str, Any]:
        """Create a person's account and a one-time link secret for it: {"invite", "secret"}."""
        ...

    def list_org_invites(self) -> list[dict[str, Any]]:
        """List person invites with their progress, without secrets."""
        ...

    def get_org_invite(self, invite_id: str) -> dict[str, Any] | None:
        """One person invite with its progress."""
        ...

    def resend_org_invite(self, invite_id: str, ttl_seconds: int) -> dict[str, Any]:
        """Replace an invite's secret and expiry: {"invite", "secret"}."""
        ...

    def cancel_org_invite(self, invite_id: str) -> dict[str, Any]:
        """Cancel an unused invite."""
        ...

    def describe_org_invite(self, invite_id: str, secret: str) -> dict[str, Any]:
        """What the holder of a valid invite secret may see."""
        ...

    def emails_by_sinduk_user(self) -> dict[str, dict[str, Any]]:
        """The relay account linked to each Sinduk user ID; IDs that several accounts claim are left out."""
        ...

    def create_github_rule(
        self, principal_id: str, repository: str, ref: str, environment: str, created_by: str
    ) -> dict[str, Any]:
        """Let workflows of a GitHub repository sign in as a machine."""
        ...

    def list_github_rules(self) -> list[dict[str, Any]]:
        """List GitHub Actions rules with their machine's name."""
        ...

    def delete_github_rule(self, rule_id: str) -> dict[str, Any]:
        """Remove a rule and end the sessions its machine got from GitHub."""
        ...

    def login_github_workflow(self, claims: dict[str, Any]) -> dict[str, Any]:
        """Issue a short token for the machine whose rule matches these verified claims."""
        ...

    def redeem_org_invite(
        self, invite_id: str, secret: str, sinduk_id: str, ident: PublicIdentity, sso_ttl_seconds: int | None = None
    ) -> dict[str, Any]:
        """Use an invite once: link the identity, open join requests and issue a token."""
        ...

    def list_join_requests(self, vault_id: str, status: str | None = None) -> list[dict[str, Any]]:
        """List join requests for a vault."""
        ...

    def get_join_request(self, vault_id: str, request_id: str) -> dict[str, Any] | None:
        """Get a single join request by ID."""
        ...

    def resolve_join_request(self, vault_id: str, request_id: str, status: str, resolved_by: str) -> dict[str, Any]:
        """Approve or reject a pending join request."""
        ...

    def log_audit(
        self,
        action: str,
        vault_name: str,
        token_label: str,
        principal_id: str | None = None,
        detail: str = "",
        ip: str = "",
    ) -> None:
        """Record an audit log entry."""
        ...

    def list_audit(
        self,
        limit: int | None = 100,
        *,
        action: str | None = None,
        vault_name: str | None = None,
        principal_id: str | None = None,
        since: int | None = None,
    ) -> list[dict[str, Any]]:
        """List recent audit log entries."""
        ...

    def count_audit(
        self,
        *,
        action: str | None = None,
        vault_name: str | None = None,
        principal_id: str | None = None,
        since: int | None = None,
    ) -> int:
        """Count the audit entries that match, however many list_audit returns."""
        ...

    def list_tokens(self, principal_id: str | None = None) -> list[dict[str, Any]]:
        """List token metadata rows without returning token hashes."""
        ...

    def get_token_by_id(self, token_id: str) -> dict[str, Any] | None:
        """Fetch safe token metadata by token ID."""
        ...

    def issue_token_for_principal(
        self,
        principal_id: str,
        label: str,
        ttl_seconds: int | None = None,
        allowed_cidrs: Any = None,
        auth_method: str = "static",
    ) -> dict[str, Any]:
        """Issue a bearer token (optionally with TTL and CIDR allowlist) for an active principal."""
        ...

    def revoke_token_by_id(self, token_id: str) -> dict[str, Any]:
        """Revoke a single bearer token by ID without offboarding its principal."""
        ...

    def create_webhook(
        self,
        url: str,
        events: Any,
        signing_secret: str | None = None,
        created_by: str = "",
    ) -> dict[str, Any]:
        """Register a metadata-only webhook endpoint."""
        ...

    def list_webhooks(self, active_only: bool = False) -> list[dict[str, Any]]:
        """List registered webhooks without exposing signing secrets."""
        ...

    def list_webhooks_for_dispatch(self, event: str) -> list[dict[str, Any]]:
        """List active webhooks subscribed to event (internal dispatch helper)."""
        ...

    def delete_webhook(self, webhook_id: str) -> bool:
        """Delete a registered webhook by ID."""
        ...

    def get_webhook_by_id(self, webhook_id: str) -> dict[str, Any] | None:
        """Look up a registered webhook including signing secret for delivery."""
        ...

    def create_ephemeral_send(
        self,
        ciphertext: str,
        nonce: str,
        ttl_seconds: int = 86400,
        max_views: int = 1,
        created_by: str = "",
    ) -> dict[str, Any]:
        """Store an opaque encrypted ephemeral Send (server never sees key)."""
        ...

    def list_ephemeral_sends(self) -> list[dict[str, Any]]:
        """List active ephemeral Send metadata without ciphertext or nonce."""
        ...

    def consume_ephemeral_send(self, send_id: str) -> dict[str, Any] | None:
        """Atomically fetch and burn/decrement an active ephemeral Send."""
        ...

    def delete_ephemeral_send(self, send_id: str, actor: str | None = None, is_admin: bool = False) -> bool:
        """Revoke an active ephemeral Send early."""
        ...

    def register_device(self, device_id: str, principal_id: str, fingerprint: str) -> dict[str, Any]:
        """Register or reactivate a device for a principal."""
        ...

    def list_devices(self) -> list[dict[str, Any]]:
        """List all registered devices."""
        ...

    def revoke_device(self, device_id: str) -> dict[str, Any]:
        """Revoke a device by ID and deactivate the tokens bound to it."""
        ...

    def issue_device_token(self, device_id: str) -> str:
        """Issue a bearer token bound to an active device; it stops working once the device is revoked."""
        ...

    def list_all_vault_acl(self) -> list[dict[str, Any]]:
        """List all vault ACL entries across the org."""
        ...

    def offboard_principal(
        self, principal_id: str, vault_ids: list[str] | None = None, sinduk_user_id: str | None = None
    ) -> dict[str, Any]:
        """Deactivate a principal, revoke its tokens, and mark offboarding pending."""
        ...

    def complete_offboarding(self, principal_id: str, status: str = "completed") -> dict[str, Any]:
        """Mark a principal's offboarding as completed (or 'completed_unverified' when forced)."""
        ...

    def set_vault_request_genesis(self, request_id: str, genesis_hash: str) -> None:
        """Record the vault's genesis hash when an offboarding removal request was queued."""
        ...

    def mark_vault_request_verified(self, request_id: str) -> None:
        """Record that a signed removal for the request's subject was seen in the vault's bundle."""
        ...

    def set_principal_sinduk_user_id(self, principal_id: str, sinduk_user_id: str) -> dict[str, Any]:
        """Link a principal to their vault identity (sdk_…)."""
        ...

    def list_offboarding_vault_requests(self, principal_id: str) -> list[dict[str, Any]]:
        """The remove_member vault requests created for a principal's offboarding."""
        ...

    def list_offboarding(self) -> list[dict[str, Any]]:
        """List offboarding statuses."""
        ...

    def create_vault_request(
        self,
        vault_id: str,
        action: str,
        subject_user_id: str,
        subject_name: str,
        requested_by: str,
        role: str = "viewer",
        sinduk_id: str = "",
        safety_code: str = "",
    ) -> dict[str, Any]:
        """Queue a pending membership or offboarding request for a vault."""
        ...

    def list_vault_requests(self, vault_id: str, status: str | None = None) -> list[dict[str, Any]]:
        """List pending or resolved vault requests."""
        ...

    def list_all_requests(self, status: str | None = None) -> dict[str, list[dict[str, Any]]]:
        """List vault requests and join requests across all vaults in the organization."""
        ...

    def resolve_vault_request(self, vault_id: str, request_id: str, status: str, resolved_by: str) -> dict[str, Any]:
        """Mark a vault request approved or rejected."""
        ...

    def set_principal_password(self, principal_id: str, password_hash: str) -> None:
        """Set or replace the password hash for an active person principal."""
        ...

    def get_principal_auth_by_identifier(self, identifier: str) -> dict[str, Any] | None:
        """Look up a principal and its credential hash by email or unique display name."""
        ...

    def issue_session_token(
        self, principal_id: str, label: str, ttl_seconds: int | None, auth_method: str
    ) -> dict[str, Any]:
        """Issue an expiring (or static when ttl_seconds is None) bearer token."""
        ...

    def revoke_token_by_hash(self, token_hash: str) -> bool:
        """Revoke the token matching token_hash."""
        ...

    def resolve_or_bind_oidc_principal(
        self,
        issuer: str,
        subject: str,
        email: str,
        email_verified: bool,
        display_name: str,
        owner_email: str = "",
        admin_emails: frozenset[str] = frozenset(),
    ) -> dict[str, Any]:
        """Resolve an invite-only OIDC login to a principal, binding (issuer, subject) on first login."""
        ...

    def bind_principal_email(self, principal_id: str, email: str, clear_idp: bool = False) -> dict[str, Any]:
        """Update a principal's email and optionally reset its IdP binding."""
        ...

    def create_oidc_state(
        self,
        state: str,
        code_verifier: str,
        nonce: str,
        redirect_uri: str,
        cli_callback: str = "",
        device_code: str = "",
        ttl_seconds: int = 600,
    ) -> None:
        """Persist an ephemeral PKCE OIDC authorization state."""
        ...

    def pop_oidc_state(self, state: str) -> dict[str, Any] | None:
        """Consume and return an unexpired OIDC state row, or None."""
        ...

    def create_oidc_exchange_code(
        self, code: str, principal_id: str, auth_method: str, label: str, ttl_seconds: int = 60
    ) -> None:
        """Persist a short-lived one-time code exchangeable for a relay session token."""
        ...

    def consume_oidc_exchange_code(self, code: str) -> dict[str, Any] | None:
        """Consume an unexpired one-time exchange code."""
        ...

    def create_oidc_device_code(
        self, device_code: str, user_code: str, ttl_seconds: int = 600, interval_seconds: int = 3
    ) -> dict[str, Any]:
        """Create a pending device-code authorization record."""
        ...

    def get_oidc_device_by_user_code(self, user_code: str) -> dict[str, Any] | None:
        """Look up an active pending device-code flow by its short user_code."""
        ...

    def approve_oidc_device_code(self, device_code: str, principal_id: str) -> bool:
        """Mark a device-code authorization approved for principal_id."""
        ...

    def poll_oidc_device_code(self, device_code: str) -> dict[str, Any] | None:
        """Inspect or consume a device-code flow for polling."""
        ...


class _SQLiteConnMixin:
    def __init__(self, db) -> None:
        self.db = db

    @contextmanager
    def _conn(self):
        with self.db._get_conn() as conn:
            conn.row_factory = sqlite3.Row
            yield conn


class SQLiteBlobStore(_SQLiteConnMixin):
    """Default SQLite-backed BlobStore with atomic compare-and-swap on version."""

    def get_blob(self, vault_id: str) -> tuple[bytes, str, int, int] | None:
        safe_vault = validate_vault_id(vault_id)
        with self._conn() as conn:
            row = conn.execute(
                "SELECT blob, etag, version, bundle_seq FROM vault_blobs_v2 WHERE vault_id = ?",
                (safe_vault,),
            ).fetchone()
            if row is None:
                return None
            return bytes(row["blob"]), row["etag"], int(row["version"]), int(row["bundle_seq"] or 0)

    def put_blob(
        self,
        vault_id: str,
        blob: bytes,
        updated_by: str,
        bundle_seq: int,
        if_match: str | None = None,
        if_none_match: str | None = None,
    ) -> tuple[str, int]:
        safe_vault = validate_vault_id(vault_id)
        new_etag = hashlib.sha256(blob).hexdigest()
        now = int(time.time())

        with self._conn() as conn:
            row = conn.execute(
                "SELECT version, etag, bundle_seq FROM vault_blobs_v2 WHERE vault_id = ?",
                (safe_vault,),
            ).fetchone()
            if row is None:
                if if_match is not None:
                    raise ConflictError(f"ETag mismatch for {safe_vault}: bundle does not exist")
                conn.execute(
                    """
                    INSERT INTO vault_blobs_v2 (vault_id, blob, version, etag, bundle_seq, updated_by, updated_at)
                    VALUES (?, ?, 1, ?, ?, ?, ?)
                    """,
                    (safe_vault, blob, new_etag, bundle_seq, updated_by, now),
                )
                conn.commit()
                return new_etag, 1

            current_version = int(row["version"])
            existing_etag = row["etag"]
            stored_seq = int(row["bundle_seq"] or 0)

            if if_none_match == "*":
                raise ConflictError(f"Vault bundle already exists for {safe_vault}")
            if if_match is not None:
                expected = if_match.strip('"')
                if not hmac.compare_digest(existing_etag, expected):
                    raise ConflictError(f"ETag mismatch for {safe_vault}")
            if bundle_seq <= stored_seq:
                raise ConflictError(f"Stale bundle_seq {bundle_seq} <= stored {stored_seq} for {safe_vault}")

            next_version = current_version + 1
            cur = conn.execute(
                """
                UPDATE vault_blobs_v2
                SET blob = ?, version = ?, etag = ?, bundle_seq = ?, updated_by = ?, updated_at = ?
                WHERE vault_id = ? AND version = ?
                """,
                (blob, next_version, new_etag, bundle_seq, updated_by, now, safe_vault, current_version),
            )
            if cur.rowcount != 1:
                raise ConflictError(f"Concurrent update detected for {safe_vault}")
            conn.commit()
            return new_etag, next_version

    def list_blobs(self) -> list[dict[str, Any]]:
        with self._conn() as conn:
            rows = conn.execute("""
                SELECT vault_id, version, etag, bundle_seq, LENGTH(blob) AS size_bytes, updated_by, updated_at
                FROM vault_blobs_v2
                ORDER BY updated_at DESC
                """).fetchall()
            return [dict(r) for r in rows]


_AUDIT_WHERE = """
WHERE (:action IS NULL OR action LIKE :action)
  AND (:vault IS NULL OR vault_name = :vault)
  AND (:principal IS NULL OR principal_id = :principal)
  AND (:since IS NULL OR timestamp >= :since)
"""


def _audit_filters(action: str | None, vault_name: str | None, principal_id: str | None, since: int | None) -> dict:
    return {
        "action": f"{action.strip()}%" if action else None,
        "vault": vault_name.strip() if vault_name else None,
        "principal": principal_id.strip() if principal_id else None,
        "since": since,
    }


class SQLiteMetaStore(GitHubRulesMixin, OrgInvitesMixin, _SQLiteConnMixin):
    """Default SQLite-backed MetaStore for Relay v2."""

    def init_schema(self) -> None:
        with self._conn() as conn:
            token_cols = {r[1] for r in conn.execute("PRAGMA table_info(tokens)").fetchall()}
            if "principal_id" not in token_cols:
                conn.execute("ALTER TABLE tokens ADD COLUMN principal_id TEXT")
            if "device_id" not in token_cols:
                # A device-bound token stops working when its device is revoked (#152).
                conn.execute("ALTER TABLE tokens ADD COLUMN device_id TEXT")
            if "expires_at" not in token_cols:
                conn.execute("ALTER TABLE tokens ADD COLUMN expires_at INTEGER")
            if "auth_method" not in token_cols:
                conn.execute("ALTER TABLE tokens ADD COLUMN auth_method TEXT NOT NULL DEFAULT 'static'")
            if "allowed_cidrs" not in token_cols:
                conn.execute("ALTER TABLE tokens ADD COLUMN allowed_cidrs TEXT NOT NULL DEFAULT ''")

            conn.execute("""
                CREATE TABLE IF NOT EXISTS webhooks (
                    id TEXT PRIMARY KEY,
                    url TEXT NOT NULL,
                    events TEXT NOT NULL,
                    signing_secret TEXT NOT NULL DEFAULT '',
                    active INTEGER NOT NULL DEFAULT 1,
                    created_at INTEGER NOT NULL,
                    created_by TEXT NOT NULL DEFAULT ''
                )
                """)
            conn.execute("""
                CREATE TABLE IF NOT EXISTS ephemeral_sends (
                    id TEXT PRIMARY KEY,
                    ciphertext TEXT NOT NULL,
                    nonce TEXT NOT NULL,
                    expires_at INTEGER NOT NULL,
                    max_views INTEGER NOT NULL DEFAULT 1,
                    view_count INTEGER NOT NULL DEFAULT 0,
                    created_at INTEGER NOT NULL,
                    created_by TEXT NOT NULL DEFAULT ''
                )
                """)

            audit_cols = {r[1] for r in conn.execute("PRAGMA table_info(server_audit)").fetchall()}
            if "principal_id" not in audit_cols:
                conn.execute("ALTER TABLE server_audit ADD COLUMN principal_id TEXT")
            if "detail" not in audit_cols:
                conn.execute("ALTER TABLE server_audit ADD COLUMN detail TEXT")

            conn.execute("""
                CREATE TABLE IF NOT EXISTS principals (
                    id TEXT PRIMARY KEY,
                    kind TEXT NOT NULL,
                    name TEXT NOT NULL,
                    org_role TEXT NOT NULL,
                    active INTEGER NOT NULL DEFAULT 1,
                    created_at INTEGER NOT NULL
                )
                """)
            principal_cols = {r[1] for r in conn.execute("PRAGMA table_info(principals)").fetchall()}
            if "sinduk_user_id" not in principal_cols:
                # The vault identity (sdk_…) of a person, used to verify their signed removal (#153).
                conn.execute("ALTER TABLE principals ADD COLUMN sinduk_user_id TEXT")
            if "email" not in principal_cols:
                conn.execute("ALTER TABLE principals ADD COLUMN email TEXT")
            if "idp_issuer" not in principal_cols:
                conn.execute("ALTER TABLE principals ADD COLUMN idp_issuer TEXT")
            if "idp_subject" not in principal_cols:
                conn.execute("ALTER TABLE principals ADD COLUMN idp_subject TEXT")
            if "idp_verified_email" not in principal_cols:
                conn.execute("ALTER TABLE principals ADD COLUMN idp_verified_email INTEGER NOT NULL DEFAULT 0")
            conn.execute("""
                CREATE UNIQUE INDEX IF NOT EXISTS idx_principals_email_unique
                ON principals(lower(email))
                WHERE email IS NOT NULL AND email != ''
                """)
            conn.execute("""
                CREATE UNIQUE INDEX IF NOT EXISTS idx_principals_idp_unique
                ON principals(idp_issuer, idp_subject)
                WHERE idp_issuer IS NOT NULL AND idp_subject IS NOT NULL AND idp_subject != ''
                """)
            conn.execute("""
                CREATE TABLE IF NOT EXISTS principal_credentials (
                    principal_id TEXT PRIMARY KEY,
                    password_hash TEXT NOT NULL,
                    updated_at INTEGER NOT NULL
                )
                """)
            conn.execute("""
                CREATE TABLE IF NOT EXISTS oidc_auth_states (
                    state TEXT PRIMARY KEY,
                    code_verifier TEXT NOT NULL,
                    nonce TEXT NOT NULL,
                    redirect_uri TEXT NOT NULL,
                    cli_callback TEXT NOT NULL DEFAULT '',
                    device_code TEXT NOT NULL DEFAULT '',
                    created_at INTEGER NOT NULL,
                    expires_at INTEGER NOT NULL
                )
                """)
            conn.execute("""
                CREATE TABLE IF NOT EXISTS oidc_device_codes (
                    device_code TEXT PRIMARY KEY,
                    user_code TEXT UNIQUE NOT NULL,
                    status TEXT NOT NULL DEFAULT 'pending',
                    principal_id TEXT,
                    expires_at INTEGER NOT NULL,
                    interval_seconds INTEGER NOT NULL DEFAULT 3,
                    created_at INTEGER NOT NULL
                )
                """)
            conn.execute("""
                CREATE TABLE IF NOT EXISTS oidc_exchange_codes (
                    code TEXT PRIMARY KEY,
                    principal_id TEXT NOT NULL,
                    auth_method TEXT NOT NULL,
                    label TEXT NOT NULL,
                    expires_at INTEGER NOT NULL,
                    created_at INTEGER NOT NULL
                )
                """)
            conn.execute("""
                CREATE TABLE IF NOT EXISTS devices (
                    id TEXT PRIMARY KEY,
                    principal_id TEXT NOT NULL,
                    fingerprint TEXT NOT NULL,
                    status TEXT NOT NULL DEFAULT 'active',
                    created_at INTEGER NOT NULL
                )
                """)
            conn.execute("""
                CREATE TABLE IF NOT EXISTS vault_acl (
                    vault_id TEXT NOT NULL,
                    principal_id TEXT NOT NULL,
                    perm TEXT NOT NULL,
                    granted_at INTEGER NOT NULL,
                    PRIMARY KEY (vault_id, principal_id)
                )
                """)
            conn.execute("""
                CREATE TABLE IF NOT EXISTS vault_blobs_v2 (
                    vault_id TEXT PRIMARY KEY,
                    blob BLOB NOT NULL,
                    version INTEGER NOT NULL,
                    etag TEXT NOT NULL,
                    bundle_seq INTEGER NOT NULL DEFAULT 0,
                    updated_by TEXT,
                    updated_at INTEGER NOT NULL
                )
                """)
            blob_cols = {r[1] for r in conn.execute("PRAGMA table_info(vault_blobs_v2)").fetchall()}
            if "bundle_seq" not in blob_cols:
                conn.execute("ALTER TABLE vault_blobs_v2 ADD COLUMN bundle_seq INTEGER NOT NULL DEFAULT 0")

            conn.execute("""
                CREATE TABLE IF NOT EXISTS invites (
                    id TEXT PRIMARY KEY,
                    vault_id TEXT NOT NULL,
                    secret_hash TEXT NOT NULL,
                    created_by TEXT NOT NULL,
                    expires_at INTEGER NOT NULL,
                    used INTEGER NOT NULL DEFAULT 0,
                    created_at INTEGER NOT NULL
                )
                """)
            conn.execute("""
                CREATE TABLE IF NOT EXISTS join_requests (
                    id TEXT PRIMARY KEY,
                    vault_id TEXT NOT NULL,
                    invite_id TEXT NOT NULL,
                    requester_user_id TEXT NOT NULL,
                    requester_name TEXT NOT NULL,
                    sinduk_id TEXT NOT NULL,
                    safety_code TEXT NOT NULL,
                    status TEXT NOT NULL DEFAULT 'pending',
                    resolved_by TEXT,
                    created_at INTEGER NOT NULL,
                    resolved_at INTEGER
                )
                """)
            conn.execute("""
                CREATE TABLE IF NOT EXISTS offboarding_requests (
                    principal_id TEXT PRIMARY KEY,
                    status TEXT NOT NULL DEFAULT 'pending',
                    requested_at INTEGER NOT NULL,
                    completed_at INTEGER
                )
                """)
            conn.execute("""
                CREATE TABLE IF NOT EXISTS vault_requests (
                    id TEXT PRIMARY KEY,
                    vault_id TEXT NOT NULL,
                    action TEXT NOT NULL,
                    subject_user_id TEXT NOT NULL,
                    subject_name TEXT NOT NULL,
                    role TEXT NOT NULL DEFAULT 'viewer',
                    sinduk_id TEXT NOT NULL DEFAULT '',
                    safety_code TEXT NOT NULL DEFAULT '',
                    status TEXT NOT NULL DEFAULT 'pending',
                    requested_by TEXT NOT NULL,
                    resolved_by TEXT,
                    created_at INTEGER NOT NULL,
                    resolved_at INTEGER
                )
                """)
            vreq_cols = {r[1] for r in conn.execute("PRAGMA table_info(vault_requests)").fetchall()}
            if "genesis_hash" not in vreq_cols:
                # Offboarding proof (#153): the vault's genesis when offboarding began, and when a
                # signed removal + rotation for the subject was seen in the vault's bundle.
                conn.execute("ALTER TABLE vault_requests ADD COLUMN genesis_hash TEXT NOT NULL DEFAULT ''")
                conn.execute("ALTER TABLE vault_requests ADD COLUMN removal_verified_at INTEGER")
            self._init_org_invites_schema(conn)
            self._init_github_rules_schema(conn)
            conn.commit()

    def _normalize_email(self, email: str | None) -> str | None:
        if email is None:
            return None
        clean = email.strip().lower()
        if not clean:
            return None
        if "@" not in clean or any(ch.isspace() for ch in clean):
            raise ValueError(f"Invalid email address: {email!r}")
        return clean

    def _row_to_principal(self, r: Any) -> dict[str, Any]:
        row = dict(r)
        return {
            "id": row["id"],
            "kind": row["kind"],
            "name": row["name"],
            "org_role": row["org_role"],
            "active": bool(row["active"]),
            "created_at": row["created_at"],
            "sinduk_user_id": row.get("sinduk_user_id"),
            "email": row.get("email"),
            "idp_issuer": row.get("idp_issuer"),
            "idp_subject": row.get("idp_subject"),
            "idp_verified_email": bool(row.get("idp_verified_email", False)),
        }

    def _issue_token_for_principal(
        self,
        conn,
        principal_id: str,
        label: str,
        role: str = "member",
        device_id: str | None = None,
        ttl_seconds: int | None = None,
        auth_method: str = "static",
        allowed_cidrs: list[str] | None = None,
    ) -> str:
        raw_token, _expires_at, _token_id = self._insert_token(
            conn,
            principal_id=principal_id,
            label=label,
            role=role,
            device_id=device_id,
            ttl_seconds=ttl_seconds,
            auth_method=auth_method,
            allowed_cidrs=allowed_cidrs,
        )
        return raw_token

    def _insert_token(
        self,
        conn,
        principal_id: str,
        label: str,
        role: str = "member",
        device_id: str | None = None,
        ttl_seconds: int | None = None,
        auth_method: str = "static",
        allowed_cidrs: list[str] | None = None,
    ) -> tuple[str, int | None, str]:
        now = int(time.time())
        expires_at = (now + ttl_seconds) if (ttl_seconds is not None and ttl_seconds > 0) else None
        cidr_json = json.dumps(allowed_cidrs) if allowed_cidrs else ""
        raw_token = f"sinduk_tok_{secrets.token_urlsafe(32)}"
        token_hash = hashlib.sha256(raw_token.encode("utf-8")).hexdigest()
        token_id = uuid.uuid4().hex[:8]
        conn.execute(
            """
            INSERT INTO tokens
                (id, name, token_hash, role, created_at, active, principal_id, device_id,
                 expires_at, auth_method, allowed_cidrs)
            VALUES (?, ?, ?, ?, ?, 1, ?, ?, ?, ?, ?)
            """,
            (token_id, label, token_hash, role, now, principal_id, device_id, expires_at, auth_method, cidr_json),
        )
        return raw_token, expires_at, token_id

    def _row_to_token(self, r: Any, now: int | None = None) -> dict[str, Any]:
        row = dict(r)
        ts = now if now is not None else int(time.time())
        expires_at = row.get("expires_at")
        expired = expires_at is not None and int(expires_at) <= ts
        active = bool(row.get("active", 0))
        if not active:
            status = "revoked"
        elif expired:
            status = "expired"
        else:
            status = "active"
        return {
            "id": row["id"],
            "name": row["name"],
            "principal_id": row.get("principal_id"),
            "principal_name": row.get("principal_name") or row["name"],
            "principal_kind": row.get("principal_kind") or "legacy",
            "org_role": row.get("org_role") or row.get("role"),
            "auth_method": row.get("auth_method") or "static",
            "device_id": row.get("device_id"),
            "created_at": row["created_at"],
            "expires_at": expires_at,
            "active": active,
            "expired": expired,
            "status": status,
            "allowed_cidrs": parse_allowed_cidrs(row.get("allowed_cidrs")),
        }

    def list_tokens(self, principal_id: str | None = None) -> list[dict[str, Any]]:
        now = int(time.time())
        sql = """
            SELECT t.id, t.name, t.role, t.created_at, t.active, t.principal_id,
                   t.device_id, t.expires_at, t.auth_method, t.allowed_cidrs,
                   p.name AS principal_name, p.kind AS principal_kind, p.org_role AS org_role
            FROM tokens t
            LEFT JOIN principals p ON p.id = t.principal_id
        """
        params: tuple[Any, ...] = ()
        if principal_id:
            sql += " WHERE t.principal_id = ?"
            params = (principal_id,)
        sql += " ORDER BY t.created_at DESC, t.rowid DESC"
        with self._conn() as conn:
            rows = conn.execute(sql, params).fetchall()
            return [self._row_to_token(r, now=now) for r in rows]

    def get_token_by_id(self, token_id: str) -> dict[str, Any] | None:
        with self._conn() as conn:
            row = conn.execute(
                """
                SELECT t.id, t.name, t.role, t.created_at, t.active, t.principal_id,
                       t.device_id, t.expires_at, t.auth_method, t.allowed_cidrs,
                       p.name AS principal_name, p.kind AS principal_kind, p.org_role AS org_role
                FROM tokens t
                LEFT JOIN principals p ON p.id = t.principal_id
                WHERE t.id = ?
                """,
                (token_id,),
            ).fetchone()
            return self._row_to_token(row) if row is not None else None

    def issue_token_for_principal(
        self,
        principal_id: str,
        label: str,
        ttl_seconds: int | None = None,
        allowed_cidrs: Any = None,
        auth_method: str = "static",
    ) -> dict[str, Any]:
        clean_label = (label or "").strip() or "api-token"
        parsed_cidrs = parse_allowed_cidrs(allowed_cidrs)
        if ttl_seconds is not None and ttl_seconds <= 0:
            raise ValueError("ttl_seconds must be a positive integer")
        with self._conn() as conn:
            row = conn.execute("SELECT id, org_role, active FROM principals WHERE id = ?", (principal_id,)).fetchone()
            if row is None or not row["active"]:
                raise LookupError(f"Active principal not found: {principal_id}")
            raw_token, _expires_at, token_id = self._insert_token(
                conn,
                principal_id=principal_id,
                label=clean_label,
                role=row["org_role"],
                ttl_seconds=ttl_seconds,
                auth_method=auth_method,
                allowed_cidrs=parsed_cidrs,
            )
            conn.commit()
        token_info = self.get_token_by_id(token_id)
        return {"token": raw_token, "token_info": token_info}

    def revoke_token_by_id(self, token_id: str) -> dict[str, Any]:
        with self._conn() as conn:
            cur = conn.execute("UPDATE tokens SET active = 0 WHERE id = ?", (token_id,))
            conn.commit()
            if cur.rowcount == 0:
                raise LookupError(f"Token not found: {token_id}")
        info = self.get_token_by_id(token_id)
        if info is None:
            raise LookupError(f"Token not found: {token_id}")
        return info

    def create_webhook(
        self,
        url: str,
        events: Any,
        signing_secret: str | None = None,
        created_by: str = "",
    ) -> dict[str, Any]:
        safe_url = validate_webhook_url(url)
        event_list = parse_webhook_events(events)
        wid = f"wh_{uuid.uuid4().hex[:10]}"
        now = int(time.time())
        clean_secret = (signing_secret or "").strip()
        with self._conn() as conn:
            conn.execute(
                """
                INSERT INTO webhooks (id, url, events, signing_secret, active, created_at, created_by)
                VALUES (?, ?, ?, ?, 1, ?, ?)
                """,
                (wid, safe_url, json.dumps(event_list), clean_secret, now, created_by),
            )
            conn.commit()
        return {
            "id": wid,
            "url": safe_url,
            "events": event_list,
            "has_signing_secret": bool(clean_secret),
            "active": True,
            "created_at": now,
            "created_by": created_by,
        }

    def _row_to_webhook(self, r: Any, include_secret: bool = False) -> dict[str, Any]:
        row = dict(r)
        try:
            ev_list = json.loads(row["events"]) if row.get("events") else []
        except ValueError:
            ev_list = []
        item: dict[str, Any] = {
            "id": row["id"],
            "url": row["url"],
            "events": ev_list,
            "has_signing_secret": bool(row.get("signing_secret")),
            "active": bool(row.get("active", 1)),
            "created_at": row["created_at"],
            "created_by": row.get("created_by") or "",
        }
        if include_secret:
            item["signing_secret"] = row.get("signing_secret") or ""
        return item

    def list_webhooks(self, active_only: bool = False) -> list[dict[str, Any]]:
        sql = "SELECT * FROM webhooks"
        if active_only:
            sql += " WHERE active = 1"
        sql += " ORDER BY created_at DESC"
        with self._conn() as conn:
            rows = conn.execute(sql).fetchall()
            return [self._row_to_webhook(r, include_secret=False) for r in rows]

    def list_webhooks_for_dispatch(self, event: str) -> list[dict[str, Any]]:
        with self._conn() as conn:
            rows = conn.execute("SELECT * FROM webhooks WHERE active = 1 ORDER BY created_at ASC").fetchall()
        matched: list[dict[str, Any]] = []
        for row in rows:
            hook = self._row_to_webhook(row, include_secret=True)
            if event in hook["events"] or "*" in hook["events"]:
                matched.append(hook)
        return matched

    def delete_webhook(self, webhook_id: str) -> bool:
        with self._conn() as conn:
            cur = conn.execute("DELETE FROM webhooks WHERE id = ?", (webhook_id,))
            conn.commit()
            return cur.rowcount > 0

    def get_webhook_by_id(self, webhook_id: str) -> dict[str, Any] | None:
        with self._conn() as conn:
            row = conn.execute("SELECT * FROM webhooks WHERE id = ?", (webhook_id,)).fetchone()
            return self._row_to_webhook(row, include_secret=True) if row is not None else None

    def create_ephemeral_send(
        self,
        ciphertext: str,
        nonce: str,
        ttl_seconds: int = 86400,
        max_views: int = 1,
        created_by: str = "",
    ) -> dict[str, Any]:
        ct = (ciphertext or "").strip()
        n_b64 = (nonce or "").strip()
        if not ct or not n_b64:
            raise ValueError("ciphertext and nonce are required")
        ttl = ttl_seconds
        views = max_views
        if ttl < 60 or ttl > 2592000:
            raise ValueError("ttl_seconds must be between 60 and 2592000 (30 days)")
        if views < 1 or views > 100:
            raise ValueError("max_views must be between 1 and 100")

        now = int(time.time())
        expires_at = now + ttl
        send_id = f"snd_{secrets.token_urlsafe(12)}"
        with self._conn() as conn:
            conn.execute(
                "DELETE FROM ephemeral_sends WHERE expires_at <= ? OR view_count >= max_views",
                (now,),
            )
            conn.execute(
                """
                INSERT INTO ephemeral_sends
                    (id, ciphertext, nonce, expires_at, max_views, view_count, created_at, created_by)
                VALUES (?, ?, ?, ?, ?, 0, ?, ?)
                """,
                (send_id, ct, n_b64, expires_at, views, now, created_by),
            )
            conn.commit()
        return {
            "id": send_id,
            "expires_at": expires_at,
            "max_views": views,
            "view_count": 0,
            "created_at": now,
        }

    def consume_ephemeral_send(self, send_id: str) -> dict[str, Any] | None:
        now = int(time.time())
        clean_id = (send_id or "").strip()
        if not clean_id:
            return None
        with self._conn() as conn:
            conn.execute("BEGIN IMMEDIATE")
            conn.execute("DELETE FROM ephemeral_sends WHERE expires_at <= ? OR view_count >= max_views", (now,))
            row = conn.execute(
                """
                SELECT id, ciphertext, nonce, expires_at, max_views, view_count
                FROM ephemeral_sends
                WHERE id = ? AND expires_at > ? AND view_count < max_views
                """,
                (clean_id, now),
            ).fetchone()
            if row is None:
                conn.commit()
                return None

            next_views = int(row["view_count"]) + 1
            max_views = int(row["max_views"])
            burned = next_views >= max_views
            if burned:
                conn.execute("DELETE FROM ephemeral_sends WHERE id = ?", (clean_id,))
            else:
                conn.execute("UPDATE ephemeral_sends SET view_count = ? WHERE id = ?", (next_views, clean_id))
            conn.commit()
            return {
                "id": row["id"],
                "ciphertext": row["ciphertext"],
                "nonce": row["nonce"],
                "expires_at": row["expires_at"],
                "max_views": max_views,
                "view_count": next_views,
                "burned": burned,
            }

    def delete_ephemeral_send(self, send_id: str, actor: str | None = None, is_admin: bool = False) -> bool:
        clean_id = (send_id or "").strip()
        with self._conn() as conn:
            if is_admin:
                cur = conn.execute("DELETE FROM ephemeral_sends WHERE id = ?", (clean_id,))
            else:
                cur = conn.execute(
                    "DELETE FROM ephemeral_sends WHERE id = ? AND created_by = ?",
                    (clean_id, actor or ""),
                )
            conn.commit()
            return cur.rowcount > 0

    def list_ephemeral_sends(self) -> list[dict[str, Any]]:
        now = int(time.time())
        with self._conn() as conn:
            conn.execute("DELETE FROM ephemeral_sends WHERE expires_at <= ? OR view_count >= max_views", (now,))
            conn.commit()
            rows = conn.execute(
                """
                SELECT id, expires_at, max_views, view_count, created_at, created_by
                FROM ephemeral_sends
                WHERE expires_at > ? AND view_count < max_views
                ORDER BY created_at DESC
                """,
                (now,),
            ).fetchall()
            items = []
            for r in rows:
                d = dict(r)
                d["views_remaining"] = max(0, int(d["max_views"]) - int(d["view_count"]))
                items.append(d)
            return items

    def issue_session_token(
        self, principal_id: str, label: str, ttl_seconds: int | None, auth_method: str
    ) -> dict[str, Any]:
        with self._conn() as conn:
            row = conn.execute("SELECT org_role, active FROM principals WHERE id = ?", (principal_id,)).fetchone()
            if row is None or not row["active"]:
                raise LookupError(f"Active principal not found: {principal_id}")
            raw_token, expires_at, token_id = self._insert_token(
                conn,
                principal_id=principal_id,
                label=label,
                role=row["org_role"],
                ttl_seconds=ttl_seconds,
                auth_method=auth_method,
            )
            conn.commit()
        return {
            "token": raw_token,
            "expires_at": expires_at,
            "token_id": token_id,
            "auth_method": auth_method,
        }

    def revoke_token_by_hash(self, token_hash: str) -> bool:
        with self._conn() as conn:
            cur = conn.execute("UPDATE tokens SET active = 0 WHERE token_hash = ? AND active = 1", (token_hash,))
            conn.commit()
            return cur.rowcount > 0

    def issue_device_token(self, device_id: str) -> str:
        with self._conn() as conn:
            row = conn.execute("SELECT principal_id, status FROM devices WHERE id = ?", (device_id,)).fetchone()
            if row is None:
                raise LookupError(f"Device not found: {device_id}")
            if row[1] != "active":
                raise ValueError(f"Device {device_id} is {row[1]}")
            token = self._issue_token_for_principal(
                conn, row[0], f"device:{device_id}", device_id=device_id, auth_method="device"
            )
            conn.commit()
            return token

    def bootstrap_owner(
        self,
        name: str,
        token_label: str | None = None,
        email: str | None = None,
        password_hash: str | None = None,
        issue_token: bool = True,
    ) -> dict[str, Any]:
        resolved_label = token_label or "bootstrap-owner"
        clean_name = (name or "").strip()
        if not clean_name:
            raise ValueError("Owner name is required")
        clean_email = self._normalize_email(email)

        with self._conn() as conn:
            existing = conn.execute(
                "SELECT id FROM principals WHERE org_role = 'owner' AND active = 1 LIMIT 1"
            ).fetchone()
            if existing is not None:
                raise ValueError("An active org owner already exists")

            principal_id = str(uuid.uuid4())
            now = int(time.time())
            try:
                conn.execute(
                    """
                    INSERT INTO principals (id, kind, name, org_role, active, created_at, email)
                    VALUES (?, 'person', ?, 'owner', 1, ?, ?)
                    """,
                    (principal_id, clean_name, now, clean_email),
                )
            except sqlite3.IntegrityError as exc:
                raise ValueError(f"Email already exists: {clean_email}") from exc
            if password_hash:
                conn.execute(
                    """
                    INSERT INTO principal_credentials (principal_id, password_hash, updated_at)
                    VALUES (?, ?, ?)
                    """,
                    (principal_id, password_hash, now),
                )
            raw_token = self._issue_token_for_principal(conn, principal_id, resolved_label) if issue_token else None
            conn.commit()

        result: dict[str, Any] = {
            "principal": {
                "id": principal_id,
                "kind": "person",
                "name": clean_name,
                "org_role": "owner",
                "active": True,
                "created_at": now,
                "email": clean_email,
                "idp_issuer": None,
                "idp_subject": None,
                "idp_verified_email": False,
            }
        }
        if raw_token is not None:
            result["token"] = raw_token
        return result

    def _fetch_principal_by_id(self, conn, principal_id: str) -> Any:
        return conn.execute("SELECT * FROM principals WHERE id = ?", (principal_id,)).fetchone()

    def recover_owner_token(self, token_label: str | None = None) -> dict[str, Any]:
        with self._conn() as conn:
            row = conn.execute("SELECT * FROM principals WHERE org_role = 'owner' AND active = 1 LIMIT 1").fetchone()
            if row is None:
                raise LookupError("No active org owner found. Run 'sinduk org bootstrap' first.")
            resolved_label = (token_label or "recovered-owner").strip()
            raw_token = self._issue_token_for_principal(conn, row["id"], resolved_label, role="admin")
            conn.commit()
        return {
            "principal": self._row_to_principal(row),
            "token": raw_token,
        }

    def create_principal(
        self,
        kind: str,
        name: str,
        org_role: str,
        issue_token: bool = True,
        token_label: str | None = None,
        email: str | None = None,
        password_hash: str | None = None,
    ) -> dict[str, Any]:
        if kind not in PRINCIPAL_KINDS:
            raise ValueError(f"Invalid principal kind: {kind!r}")
        if org_role not in ORG_ROLES:
            raise ValueError(f"Invalid org_role: {org_role!r}")
        if kind == "machine" and org_role != "machine":
            raise ValueError("Machine principals must use org_role='machine'")
        clean_name = (name or "").strip()
        if not clean_name:
            raise ValueError("Principal name is required")
        clean_email = self._normalize_email(email)
        if kind == "machine" and (clean_email or password_hash):
            raise ValueError("Machine principals cannot use email or password credentials")

        principal_id = str(uuid.uuid4())
        now = int(time.time())
        raw_token: str | None = None

        with self._conn() as conn:
            try:
                conn.execute(
                    """
                    INSERT INTO principals (id, kind, name, org_role, active, created_at, email)
                    VALUES (?, ?, ?, ?, 1, ?, ?)
                    """,
                    (principal_id, kind, clean_name, org_role, now, clean_email),
                )
            except sqlite3.IntegrityError as exc:
                raise ValueError(f"Email already exists: {clean_email}") from exc
            if password_hash:
                conn.execute(
                    """
                    INSERT INTO principal_credentials (principal_id, password_hash, updated_at)
                    VALUES (?, ?, ?)
                    """,
                    (principal_id, password_hash, now),
                )
            if issue_token:
                label = token_label or f"{kind}:{clean_name}"
                raw_token = self._issue_token_for_principal(conn, principal_id, label)
            conn.commit()

        result: dict[str, Any] = {
            "principal": {
                "id": principal_id,
                "kind": kind,
                "name": clean_name,
                "org_role": org_role,
                "active": True,
                "created_at": now,
                "email": clean_email,
                "idp_issuer": None,
                "idp_subject": None,
                "idp_verified_email": False,
            }
        }
        if raw_token is not None:
            result["token"] = raw_token
        return result

    def list_principals(self) -> list[dict[str, Any]]:
        with self._conn() as conn:
            rows = conn.execute("SELECT * FROM principals ORDER BY created_at ASC").fetchall()
            return [self._row_to_principal(r) for r in rows]

    def get_principal(self, principal_id: str) -> dict[str, Any] | None:
        with self._conn() as conn:
            r = self._fetch_principal_by_id(conn, principal_id)
            return self._row_to_principal(r) if r is not None else None

    def set_principal_password(self, principal_id: str, password_hash: str) -> None:
        now = int(time.time())
        with self._conn() as conn:
            row = conn.execute("SELECT kind, active FROM principals WHERE id = ?", (principal_id,)).fetchone()
            if row is None or not row["active"]:
                raise LookupError(f"Active principal not found: {principal_id}")
            if row["kind"] != "person":
                raise ValueError("Only person principals can have a password")
            conn.execute(
                """
                INSERT INTO principal_credentials (principal_id, password_hash, updated_at)
                VALUES (?, ?, ?)
                ON CONFLICT(principal_id) DO UPDATE SET
                    password_hash = excluded.password_hash,
                    updated_at = excluded.updated_at
                """,
                (principal_id, password_hash, now),
            )
            conn.commit()

    def get_principal_auth_by_identifier(self, identifier: str) -> dict[str, Any] | None:
        clean = (identifier or "").strip()
        if not clean:
            return None
        with self._conn() as conn:
            rows = conn.execute(
                """
                SELECT p.id, p.kind, p.name, p.org_role, p.active, p.created_at, p.sinduk_user_id,
                       p.email, p.idp_issuer, p.idp_subject, p.idp_verified_email, c.password_hash
                FROM principals p
                LEFT JOIN principal_credentials c ON c.principal_id = p.id
                WHERE lower(p.email) = lower(?)
                """,
                (clean,),
            ).fetchall()
            if not rows:
                rows = conn.execute(
                    """
                    SELECT p.id, p.kind, p.name, p.org_role, p.active, p.created_at, p.sinduk_user_id,
                           p.email, p.idp_issuer, p.idp_subject, p.idp_verified_email, c.password_hash
                    FROM principals p
                    LEFT JOIN principal_credentials c ON c.principal_id = p.id
                    WHERE lower(p.name) = lower(?)
                    """,
                    (clean,),
                ).fetchall()
            if len(rows) != 1:
                return None
            r = rows[0]
            return {"principal": self._row_to_principal(r), "password_hash": r["password_hash"]}

    def bind_principal_email(self, principal_id: str, email: str, clear_idp: bool = False) -> dict[str, Any]:
        clean_email = self._normalize_email(email)
        if not clean_email:
            raise ValueError("Email is required")
        with self._conn() as conn:
            row = conn.execute("SELECT kind FROM principals WHERE id = ?", (principal_id,)).fetchone()
            if row is None:
                raise LookupError(f"Principal not found: {principal_id}")
            if row["kind"] != "person":
                raise ValueError("Only person principals can bind an email")
            try:
                if clear_idp:
                    conn.execute(
                        "UPDATE principals SET email = ?, idp_issuer = NULL, idp_subject = NULL, "
                        "idp_verified_email = 0 WHERE id = ?",
                        (clean_email, principal_id),
                    )
                else:
                    # An address an admin typed is not verified until its owner signs in again
                    conn.execute(
                        "UPDATE principals SET idp_verified_email = idp_verified_email AND lower(email) = ?, email = ? "
                        "WHERE id = ?",
                        (clean_email, clean_email, principal_id),
                    )
                conn.commit()
            except sqlite3.IntegrityError as exc:
                raise ValueError(f"Email already exists: {clean_email}") from exc
        updated = self.get_principal(principal_id)
        if updated is None:
            raise LookupError(f"Principal not found: {principal_id}")
        return updated

    def _resolve_bound_oidc_principal(
        self, conn, clean_issuer: str, clean_subject: str, clean_email: str
    ) -> dict[str, Any] | None:
        bound = conn.execute(
            "SELECT * FROM principals WHERE idp_issuer = ? AND idp_subject = ?",
            (clean_issuer, clean_subject),
        ).fetchone()
        if bound is None:
            return None
        if not bound["active"]:
            raise PermissionError(_ERR_ACCOUNT_DEACTIVATED)
        if clean_email != (bound["email"] or "").lower() or not bound["idp_verified_email"]:
            try:
                conn.execute(
                    "UPDATE principals SET email = ?, idp_verified_email = 1 WHERE id = ?",
                    (clean_email, bound["id"]),
                )
                conn.commit()
            except sqlite3.IntegrityError:
                pass
            bound = self._fetch_principal_by_id(conn, bound["id"])
        return self._row_to_principal(bound)

    def _bind_email_oidc_principal(
        self, conn, clean_issuer: str, clean_subject: str, clean_email: str
    ) -> dict[str, Any] | None:
        by_email = conn.execute(
            "SELECT * FROM principals WHERE lower(email) = ?",
            (clean_email,),
        ).fetchone()
        if by_email is None:
            return None
        if not by_email["active"]:
            raise PermissionError(_ERR_ACCOUNT_DEACTIVATED)
        if by_email["idp_subject"] and (
            by_email["idp_subject"] != clean_subject or by_email["idp_issuer"] != clean_issuer
        ):
            raise PermissionError("Email is already bound to a different OIDC subject")
        conn.execute(
            "UPDATE principals SET idp_issuer = ?, idp_subject = ?, idp_verified_email = 1 WHERE id = ?",
            (clean_issuer, clean_subject, by_email["id"]),
        )
        conn.commit()
        updated = self._fetch_principal_by_id(conn, by_email["id"])
        return self._row_to_principal(updated)

    def _enroll_allowlisted_oidc_principal(
        self,
        conn,
        clean_issuer: str,
        clean_subject: str,
        clean_email: str,
        display_name: str,
        clean_owner: str,
        clean_admins: frozenset[str],
    ) -> dict[str, Any]:
        target_role: str | None = None
        if clean_owner and clean_email == clean_owner:
            existing_owner = conn.execute(
                "SELECT id FROM principals WHERE org_role = 'owner' AND active = 1 LIMIT 1"
            ).fetchone()
            if existing_owner is None:
                target_role = "owner"
        elif clean_email in clean_admins:
            target_role = "org_admin"

        if target_role is None:
            raise PermissionError(
                "Your email is not invited to this relay. Ask an organization admin to invite your email."
            )

        principal_id = str(uuid.uuid4())
        now = int(time.time())
        resolved_name = (display_name or "").strip() or clean_email.split("@", 1)[0]
        conn.execute(
            """
            INSERT INTO principals (
                id, kind, name, org_role, active, created_at,
                email, idp_issuer, idp_subject, idp_verified_email
            )
            VALUES (?, 'person', ?, ?, 1, ?, ?, ?, ?, 1)
            """,
            (principal_id, resolved_name, target_role, now, clean_email, clean_issuer, clean_subject),
        )
        conn.commit()
        created = self._fetch_principal_by_id(conn, principal_id)
        return self._row_to_principal(created)

    def resolve_or_bind_oidc_principal(
        self,
        issuer: str,
        subject: str,
        email: str,
        email_verified: bool,
        display_name: str,
        owner_email: str = "",
        admin_emails: frozenset[str] = frozenset(),
    ) -> dict[str, Any]:
        if not email_verified:
            raise PermissionError("Google/OIDC account email must be verified")
        clean_issuer = issuer.strip().rstrip("/")
        clean_subject = subject.strip()
        clean_email = self._normalize_email(email)
        if not clean_issuer or not clean_subject or not clean_email:
            raise PermissionError("OIDC claims missing issuer, subject, or email")
        clean_owner = owner_email.strip().lower()
        clean_admins = frozenset(e.strip().lower() for e in admin_emails if e.strip())

        with self._conn() as conn:
            resolved = self._resolve_bound_oidc_principal(conn, clean_issuer, clean_subject, clean_email)
            if resolved is not None:
                return resolved
            bound = self._bind_email_oidc_principal(conn, clean_issuer, clean_subject, clean_email)
            if bound is not None:
                return bound
            return self._enroll_allowlisted_oidc_principal(
                conn, clean_issuer, clean_subject, clean_email, display_name, clean_owner, clean_admins
            )

    def create_oidc_state(
        self,
        state: str,
        code_verifier: str,
        nonce: str,
        redirect_uri: str,
        cli_callback: str = "",
        device_code: str = "",
        ttl_seconds: int = 600,
    ) -> None:
        now = int(time.time())
        with self._conn() as conn:
            conn.execute("DELETE FROM oidc_auth_states WHERE expires_at <= ?", (now,))
            conn.execute(
                """
                INSERT INTO oidc_auth_states (
                    state, code_verifier, nonce, redirect_uri, cli_callback, device_code, created_at, expires_at
                )
                VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (state, code_verifier, nonce, redirect_uri, cli_callback, device_code, now, now + ttl_seconds),
            )
            conn.commit()

    def pop_oidc_state(self, state: str) -> dict[str, Any] | None:
        now = int(time.time())
        with self._conn() as conn:
            row = conn.execute("SELECT * FROM oidc_auth_states WHERE state = ?", (state,)).fetchone()
            conn.execute("DELETE FROM oidc_auth_states WHERE state = ?", (state,))
            conn.commit()
            if row is None or int(row["expires_at"]) <= now:
                return None
            return dict(row)

    def create_oidc_exchange_code(
        self, code: str, principal_id: str, auth_method: str, label: str, ttl_seconds: int = 60
    ) -> None:
        now = int(time.time())
        with self._conn() as conn:
            conn.execute("DELETE FROM oidc_exchange_codes WHERE expires_at <= ?", (now,))
            conn.execute(
                """
                INSERT INTO oidc_exchange_codes (code, principal_id, auth_method, label, expires_at, created_at)
                VALUES (?, ?, ?, ?, ?, ?)
                """,
                (code, principal_id, auth_method, label, now + ttl_seconds, now),
            )
            conn.commit()

    def consume_oidc_exchange_code(self, code: str) -> dict[str, Any] | None:
        now = int(time.time())
        with self._conn() as conn:
            row = conn.execute("SELECT * FROM oidc_exchange_codes WHERE code = ?", (code,)).fetchone()
            conn.execute("DELETE FROM oidc_exchange_codes WHERE code = ?", (code,))
            conn.commit()
            if row is None or int(row["expires_at"]) <= now:
                return None
            return dict(row)

    def create_oidc_device_code(
        self, device_code: str, user_code: str, ttl_seconds: int = 600, interval_seconds: int = 3
    ) -> dict[str, Any]:
        now = int(time.time())
        expires_at = now + ttl_seconds
        with self._conn() as conn:
            conn.execute("DELETE FROM oidc_device_codes WHERE expires_at <= ?", (now,))
            conn.execute(
                """
                INSERT INTO oidc_device_codes (
                    device_code, user_code, status, principal_id, expires_at, interval_seconds, created_at
                )
                VALUES (?, ?, 'pending', NULL, ?, ?, ?)
                """,
                (device_code, user_code, expires_at, interval_seconds, now),
            )
            conn.commit()
        return {
            "device_code": device_code,
            "user_code": user_code,
            "expires_in": ttl_seconds,
            "interval": interval_seconds,
        }

    def get_oidc_device_by_user_code(self, user_code: str) -> dict[str, Any] | None:
        now = int(time.time())
        clean = user_code.strip().upper()
        with self._conn() as conn:
            row = conn.execute("SELECT * FROM oidc_device_codes WHERE user_code = ?", (clean,)).fetchone()
            if row is None or int(row["expires_at"]) <= now:
                return None
            return dict(row)

    def approve_oidc_device_code(self, device_code: str, principal_id: str) -> bool:
        now = int(time.time())
        with self._conn() as conn:
            cur = conn.execute(
                """
                UPDATE oidc_device_codes
                SET status = 'approved', principal_id = ?
                WHERE device_code = ? AND status = 'pending' AND expires_at > ?
                """,
                (principal_id, device_code, now),
            )
            conn.commit()
            return cur.rowcount == 1

    def poll_oidc_device_code(self, device_code: str) -> dict[str, Any] | None:
        now = int(time.time())
        with self._conn() as conn:
            row = conn.execute("SELECT * FROM oidc_device_codes WHERE device_code = ?", (device_code,)).fetchone()
            if row is None:
                return None
            data = dict(row)
            if int(data["expires_at"]) <= now:
                conn.execute("DELETE FROM oidc_device_codes WHERE device_code = ?", (device_code,))
                conn.commit()
                return {"status": "expired"}
            if data["status"] == "approved":
                conn.execute("DELETE FROM oidc_device_codes WHERE device_code = ?", (device_code,))
                conn.commit()
            return data

    def set_org_role(self, principal_id: str, org_role: str) -> dict[str, Any]:
        if org_role not in ORG_ROLES:
            raise ValueError(f"Invalid org_role: {org_role!r}")
        with self._conn() as conn:
            row = conn.execute("SELECT kind FROM principals WHERE id = ?", (principal_id,)).fetchone()
            if row is None:
                raise LookupError(f"Principal not found: {principal_id}")
            if row["kind"] == "machine" and org_role != "machine":
                raise ValueError("Machine principals must remain org_role='machine'")
            conn.execute("UPDATE principals SET org_role = ? WHERE id = ?", (org_role, principal_id))
            conn.commit()
        updated = self.get_principal(principal_id)
        if updated is None:
            raise LookupError(f"Principal not found: {principal_id}")
        return updated

    def grant_vault_acl(self, vault_id: str, principal_id: str, perm: str) -> dict[str, Any]:
        safe_vault = validate_vault_id(vault_id)
        if perm not in ACL_PERMS:
            raise ValueError(f"Invalid ACL permission: {perm!r}")
        now = int(time.time())
        with self._conn() as conn:
            p = conn.execute("SELECT id FROM principals WHERE id = ? AND active = 1", (principal_id,)).fetchone()
            if p is None:
                raise LookupError(f"Active principal not found: {principal_id}")
            conn.execute(
                """
                INSERT INTO vault_acl (vault_id, principal_id, perm, granted_at)
                VALUES (?, ?, ?, ?)
                ON CONFLICT(vault_id, principal_id) DO UPDATE SET
                    perm = excluded.perm,
                    granted_at = excluded.granted_at
                """,
                (safe_vault, principal_id, perm, now),
            )
            conn.commit()
        return {"vault_id": safe_vault, "principal_id": principal_id, "perm": perm, "granted_at": now}

    def revoke_vault_acl(self, vault_id: str, principal_id: str) -> bool:
        safe_vault = validate_vault_id(vault_id)
        with self._conn() as conn:
            cur = conn.execute(
                "DELETE FROM vault_acl WHERE vault_id = ? AND principal_id = ?",
                (safe_vault, principal_id),
            )
            conn.commit()
            return cur.rowcount > 0

    def get_vault_acl_perm(self, vault_id: str, principal_id: str | None) -> str | None:
        if not principal_id:
            return None
        safe_vault = validate_vault_id(vault_id)
        with self._conn() as conn:
            row = conn.execute(
                "SELECT perm FROM vault_acl WHERE vault_id = ? AND principal_id = ?",
                (safe_vault, principal_id),
            ).fetchone()
            return row["perm"] if row is not None else None

    def list_vault_acl(self, vault_id: str) -> list[dict[str, Any]]:
        safe_vault = validate_vault_id(vault_id)
        with self._conn() as conn:
            rows = conn.execute(
                """
                SELECT a.vault_id, a.principal_id, a.perm, a.granted_at, p.name, p.kind, p.org_role
                FROM vault_acl a
                JOIN principals p ON p.id = a.principal_id
                WHERE a.vault_id = ?
                ORDER BY a.granted_at ASC
                """,
                (safe_vault,),
            ).fetchall()
            return [dict(r) for r in rows]

    def create_invite(
        self,
        vault_id: str,
        invite_id: str,
        secret_hash: str,
        created_by: str,
        expires_at: int,
    ) -> dict[str, Any]:
        safe_vault = validate_vault_id(vault_id)
        now = int(time.time())
        with self._conn() as conn:
            conn.execute(
                """
                INSERT INTO invites (id, vault_id, secret_hash, created_by, expires_at, used, created_at)
                VALUES (?, ?, ?, ?, ?, 0, ?)
                """,
                (invite_id, safe_vault, secret_hash, created_by, expires_at, now),
            )
            conn.commit()
        return {
            "id": invite_id,
            "vault_id": safe_vault,
            "created_by": created_by,
            "expires_at": expires_at,
            "created_at": now,
        }

    def consume_invite_and_create_request(
        self,
        vault_id: str,
        invite_id: str,
        secret: str,
        requester_user_id: str,
        requester_name: str,
        sinduk_id: str,
        safety_code: str,
    ) -> dict[str, Any]:
        safe_vault = validate_vault_id(vault_id)
        now = int(time.time())
        candidate_hash = hashlib.sha256(secret.encode("utf-8")).hexdigest()
        request_id = str(uuid.uuid4())

        with self._conn() as conn:
            inv = conn.execute(
                "SELECT id, secret_hash, expires_at, used FROM invites WHERE id = ? AND vault_id = ?",
                (invite_id, safe_vault),
            ).fetchone()
            if inv is None or not hmac.compare_digest(candidate_hash, inv["secret_hash"]):
                raise PermissionError("Invalid invite or secret")
            if inv["used"]:
                raise ValueError("Invite has already been used")
            if int(inv["expires_at"]) < now:
                raise ValueError("Invite has expired")

            cur = conn.execute(
                "UPDATE invites SET used = 1 WHERE id = ? AND used = 0",
                (invite_id,),
            )
            if cur.rowcount != 1:
                raise ValueError("Invite has already been used")

            conn.execute(
                """
                INSERT INTO join_requests (
                    id, vault_id, invite_id, requester_user_id, requester_name,
                    sinduk_id, safety_code, status, created_at
                )
                VALUES (?, ?, ?, ?, ?, ?, ?, 'pending', ?)
                """,
                (request_id, safe_vault, invite_id, requester_user_id, requester_name, sinduk_id, safety_code, now),
            )
            conn.commit()

        return {
            "id": request_id,
            "vault_id": safe_vault,
            "invite_id": invite_id,
            "requester_user_id": requester_user_id,
            "requester_name": requester_name,
            "sinduk_id": sinduk_id,
            "safety_code": safety_code,
            "status": "pending",
            "created_at": now,
        }

    def list_join_requests(self, vault_id: str, status: str | None = None) -> list[dict[str, Any]]:
        safe_vault = validate_vault_id(vault_id)
        with self._conn() as conn:
            if status:
                rows = conn.execute(
                    """
                    SELECT * FROM join_requests
                    WHERE vault_id = ? AND status = ?
                    ORDER BY created_at DESC
                    """,
                    (safe_vault, status),
                ).fetchall()
            else:
                rows = conn.execute(
                    "SELECT * FROM join_requests WHERE vault_id = ? ORDER BY created_at DESC",
                    (safe_vault,),
                ).fetchall()
            return [dict(r) for r in rows]

    def emails_by_sinduk_user(self) -> dict[str, dict[str, Any]]:
        """The relay account linked to each Sinduk user ID; IDs that several accounts claim are left out."""
        with self._conn() as conn:
            rows = conn.execute("""
                SELECT sinduk_user_id, email, idp_verified_email FROM principals
                WHERE sinduk_user_id IS NOT NULL AND active = 1 GROUP BY sinduk_user_id HAVING COUNT(*) = 1
                """).fetchall()
        return {r["sinduk_user_id"]: {"email": r["email"], "verified": bool(r["idp_verified_email"])} for r in rows}

    def get_join_request(self, vault_id: str, request_id: str) -> dict[str, Any] | None:
        safe_vault = validate_vault_id(vault_id)
        with self._conn() as conn:
            row = conn.execute(
                "SELECT * FROM join_requests WHERE vault_id = ? AND id = ?",
                (safe_vault, request_id),
            ).fetchone()
            return dict(row) if row is not None else None

    def resolve_join_request(self, vault_id: str, request_id: str, status: str, resolved_by: str) -> dict[str, Any]:
        safe_vault = validate_vault_id(vault_id)
        if status not in ("approved", "rejected"):
            raise ValueError(f"Invalid join request status: {status!r}")
        now = int(time.time())
        with self._conn() as conn:
            cur = conn.execute(
                """
                UPDATE join_requests
                SET status = ?, resolved_by = ?, resolved_at = ?
                WHERE vault_id = ? AND id = ? AND status = 'pending'
                """,
                (status, resolved_by, now, safe_vault, request_id),
            )
            if cur.rowcount == 0:
                existing = conn.execute(
                    "SELECT id FROM join_requests WHERE vault_id = ? AND id = ?",
                    (safe_vault, request_id),
                ).fetchone()
                if existing is None:
                    raise LookupError(f"Join request not found: {request_id}")
                raise ValueError("Join request is already resolved")
            conn.commit()
        resolved = self.get_join_request(safe_vault, request_id)
        if resolved is None:
            raise LookupError(f"Join request not found: {request_id}")
        return resolved

    def log_audit(
        self,
        action: str,
        vault_name: str,
        token_label: str,
        principal_id: str | None = None,
        detail: str = "",
        ip: str = "",
    ) -> None:
        with self._conn() as conn:
            conn.execute(
                """
                INSERT INTO server_audit (id, token_id, vault_name, action, ip, timestamp, principal_id, detail)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (uuid.uuid4().hex[:12], token_label, vault_name, action, ip, int(time.time()), principal_id, detail),
            )
            conn.commit()

    def list_audit(
        self,
        limit: int | None = 100,
        *,
        action: str | None = None,
        vault_name: str | None = None,
        principal_id: str | None = None,
        since: int | None = None,
    ) -> list[dict[str, Any]]:
        """Newest first. limit=None returns every matching entry, for exports."""
        row_limit = -1 if limit is None else max(1, min(limit, 5000))
        with self._conn() as conn:
            rows = conn.execute(
                "SELECT id, timestamp, action, vault_name, token_id AS token_label, detail, principal_id, ip "
                f"FROM server_audit {_AUDIT_WHERE} ORDER BY timestamp DESC, rowid DESC LIMIT :limit",  # nosec B608
                {**_audit_filters(action, vault_name, principal_id, since), "limit": row_limit},
            ).fetchall()
            return [dict(r) for r in rows]

    def count_audit(
        self,
        *,
        action: str | None = None,
        vault_name: str | None = None,
        principal_id: str | None = None,
        since: int | None = None,
    ) -> int:
        with self._conn() as conn:
            return conn.execute(
                f"SELECT COUNT(*) FROM server_audit {_AUDIT_WHERE}",  # nosec B608 - constant clause
                _audit_filters(action, vault_name, principal_id, since),
            ).fetchone()[0]

    def register_device(self, device_id: str, principal_id: str, fingerprint: str) -> dict[str, Any]:
        now = int(time.time())
        with self._conn() as conn:
            p = conn.execute("SELECT id FROM principals WHERE id = ?", (principal_id,)).fetchone()
            if p is None:
                raise LookupError(f"Principal not found: {principal_id}")
            conn.execute(
                """
                INSERT INTO devices (id, principal_id, fingerprint, status, created_at)
                VALUES (?, ?, ?, 'active', ?)
                ON CONFLICT(id) DO UPDATE SET
                    principal_id = excluded.principal_id,
                    fingerprint = excluded.fingerprint,
                    status = 'active'
                """,
                (device_id, principal_id, fingerprint, now),
            )
            conn.commit()
        return {
            "id": device_id,
            "principal_id": principal_id,
            "fingerprint": fingerprint,
            "status": "active",
            "created_at": now,
        }

    def list_devices(self) -> list[dict[str, Any]]:
        with self._conn() as conn:
            rows = conn.execute("""
                SELECT d.id, d.principal_id, p.name AS principal_name, d.fingerprint, d.status, d.created_at
                FROM devices d
                LEFT JOIN principals p ON p.id = d.principal_id
                ORDER BY d.created_at DESC
                """).fetchall()
            return [dict(r) for r in rows]

    def revoke_device(self, device_id: str) -> dict[str, Any]:
        with self._conn() as conn:
            cur = conn.execute("UPDATE devices SET status = 'revoked' WHERE id = ?", (device_id,))
            if cur.rowcount == 0:
                conn.rollback()
                raise LookupError(f"Device not found: {device_id}")
            conn.execute("UPDATE tokens SET active = 0 WHERE device_id = ?", (device_id,))
            conn.commit()
            row = conn.execute(
                "SELECT id, principal_id, fingerprint, status, created_at FROM devices WHERE id = ?",
                (device_id,),
            ).fetchone()
            return dict(row)

    def list_all_vault_acl(self) -> list[dict[str, Any]]:
        with self._conn() as conn:
            rows = conn.execute("""
                SELECT a.vault_id, a.principal_id, p.name AS principal_name, a.perm, a.granted_at
                FROM vault_acl a
                LEFT JOIN principals p ON p.id = a.principal_id
                ORDER BY a.vault_id ASC, a.granted_at ASC
                """).fetchall()
            return [dict(r) for r in rows]

    def offboard_principal(
        self, principal_id: str, vault_ids: list[str] | None = None, sinduk_user_id: str | None = None
    ) -> dict[str, Any]:
        if sinduk_user_id:
            self.set_principal_sinduk_user_id(principal_id, sinduk_user_id)
        now = int(time.time())
        with self._conn() as conn:
            p = conn.execute("SELECT id, name FROM principals WHERE id = ?", (principal_id,)).fetchone()
            if p is None:
                raise LookupError(f"Principal not found: {principal_id}")
            conn.execute("UPDATE principals SET active = 0 WHERE id = ?", (principal_id,))
            conn.execute("UPDATE tokens SET active = 0 WHERE principal_id = ?", (principal_id,))
            conn.execute(
                """
                INSERT INTO offboarding_requests (principal_id, status, requested_at, completed_at)
                VALUES (?, 'pending', ?, NULL)
                ON CONFLICT(principal_id) DO UPDATE SET
                    status = 'pending',
                    requested_at = excluded.requested_at,
                    completed_at = NULL
                """,
                (principal_id, now),
            )
            if vault_ids is None:
                acl_rows = conn.execute(
                    "SELECT DISTINCT vault_id FROM vault_acl WHERE principal_id = ?", (principal_id,)
                ).fetchall()
                target_vaults = [r["vault_id"] for r in acl_rows]
            else:
                target_vaults = [validate_vault_id(v) for v in vault_ids]

            created_requests = []
            for vid in target_vaults:
                req_id = f"vreq_{uuid.uuid4().hex[:12]}"
                conn.execute(
                    """
                    INSERT INTO vault_requests
                    (id, vault_id, action, subject_user_id, subject_name, role, status, requested_by, created_at)
                    VALUES (?, ?, 'remove_member', ?, ?, 'viewer', 'pending', 'org', ?)
                    """,
                    (req_id, vid, principal_id, p["name"], now),
                )
                created_requests.append(req_id)
            conn.commit()
            return {
                "principal_id": principal_id,
                "name": p["name"],
                "status": "pending",
                "requested_at": now,
                "vault_requests": created_requests,
            }

    def complete_offboarding(self, principal_id: str, status: str = "completed") -> dict[str, Any]:
        if status not in ("completed", "completed_unverified"):
            raise ValueError(f"Invalid offboarding status: {status!r}")
        now = int(time.time())
        with self._conn() as conn:
            cur = conn.execute(
                "UPDATE offboarding_requests SET status = ?, completed_at = ? WHERE principal_id = ?",
                (status, now, principal_id),
            )
            conn.commit()
            if cur.rowcount == 0:
                raise LookupError(f"Offboarding request not found for: {principal_id}")
            return {"principal_id": principal_id, "status": status, "completed_at": now}

    def set_vault_request_genesis(self, request_id: str, genesis_hash: str) -> None:
        with self._conn() as conn:
            conn.execute("UPDATE vault_requests SET genesis_hash = ? WHERE id = ?", (genesis_hash, request_id))
            conn.commit()

    def mark_vault_request_verified(self, request_id: str) -> None:
        with self._conn() as conn:
            conn.execute(
                "UPDATE vault_requests SET removal_verified_at = ? WHERE id = ? AND removal_verified_at IS NULL",
                (int(time.time()), request_id),
            )
            conn.commit()

    def set_principal_sinduk_user_id(self, principal_id: str, sinduk_user_id: str) -> dict[str, Any]:
        """Link a principal to a vault identity; an empty value removes the link."""
        clean = (sinduk_user_id or "").strip()
        if clean and not clean.startswith("sdk_"):
            raise ValueError("sinduk_user_id must be an 'sdk_…' user id")
        with self._conn() as conn:
            cur = conn.execute("UPDATE principals SET sinduk_user_id = ? WHERE id = ?", (clean or None, principal_id))
            conn.commit()
            if cur.rowcount == 0:
                raise LookupError(f"Principal not found: {principal_id}")
        principal = self.get_principal(principal_id)
        if principal is None:
            raise LookupError(f"Principal not found: {principal_id}")
        return principal

    def list_offboarding_vault_requests(self, principal_id: str) -> list[dict[str, Any]]:
        with self._conn() as conn:
            rows = conn.execute(
                "SELECT * FROM vault_requests WHERE subject_user_id = ? AND action = 'remove_member' "
                "ORDER BY created_at ASC",
                (principal_id,),
            ).fetchall()
            return [dict(r) for r in rows]

    def list_offboarding(self) -> list[dict[str, Any]]:
        with self._conn() as conn:
            rows = conn.execute("""
                SELECT o.principal_id, p.name, p.org_role, o.status, o.requested_at, o.completed_at
                FROM offboarding_requests o
                LEFT JOIN principals p ON p.id = o.principal_id
                ORDER BY o.requested_at DESC
                """).fetchall()
            return [dict(r) for r in rows]

    def create_vault_request(
        self,
        vault_id: str,
        action: str,
        subject_user_id: str,
        subject_name: str,
        requested_by: str,
        role: str = "viewer",
        sinduk_id: str = "",
        safety_code: str = "",
    ) -> dict[str, Any]:
        safe_vault = validate_vault_id(vault_id)
        if action not in ("add_member", "remove_member"):
            raise ValueError(f"Invalid request action: {action!r}")
        now = int(time.time())
        req_id = f"vreq_{uuid.uuid4().hex[:12]}"
        with self._conn() as conn:
            conn.execute(
                """
                INSERT INTO vault_requests
                (id, vault_id, action, subject_user_id, subject_name, role, sinduk_id, safety_code,
                 status, requested_by, created_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, 'pending', ?, ?)
                """,
                (
                    req_id,
                    safe_vault,
                    action,
                    subject_user_id,
                    subject_name,
                    role,
                    sinduk_id,
                    safety_code,
                    requested_by,
                    now,
                ),
            )
            conn.commit()
            row = conn.execute("SELECT * FROM vault_requests WHERE id = ?", (req_id,)).fetchone()
            return dict(row)

    def list_vault_requests(self, vault_id: str, status: str | None = None) -> list[dict[str, Any]]:
        safe_vault = validate_vault_id(vault_id)
        with self._conn() as conn:
            rows = (
                conn.execute(
                    "SELECT * FROM vault_requests WHERE vault_id = ? AND status = ? ORDER BY created_at DESC",
                    (safe_vault, status),
                ).fetchall()
                if status
                else conn.execute(
                    "SELECT * FROM vault_requests WHERE vault_id = ? ORDER BY created_at DESC",
                    (safe_vault,),
                ).fetchall()
            )
            return [dict(r) for r in rows]

    @staticmethod
    def _query_requests(conn: sqlite3.Connection, table: str, status: str | None) -> list[dict[str, Any]]:
        where = "WHERE status = ? " if status else ""
        params = (status,) if status else ()
        rows = conn.execute(f"SELECT * FROM {table} {where}ORDER BY created_at DESC", params).fetchall()  # nosec B608
        return [dict(r) for r in rows]

    def list_all_requests(self, status: str | None = None) -> dict[str, list[dict[str, Any]]]:
        with self._conn() as conn:
            return {
                "vault_requests": self._query_requests(conn, "vault_requests", status),
                "join_requests": self._query_requests(conn, "join_requests", status),
            }

    def resolve_vault_request(self, vault_id: str, request_id: str, status: str, resolved_by: str) -> dict[str, Any]:
        if status not in ("approved", "rejected"):
            raise ValueError(f"Invalid resolution status: {status!r}")
        safe_vault = validate_vault_id(vault_id)
        now = int(time.time())
        with self._conn() as conn:
            cur = conn.execute(
                """
                UPDATE vault_requests
                SET status = ?, resolved_by = ?, resolved_at = ?
                WHERE id = ? AND vault_id = ? AND status = 'pending'
                """,
                (status, resolved_by, now, request_id, safe_vault),
            )
            if cur.rowcount == 0:
                raise LookupError(f"Pending vault request not found: {request_id}")
            row = conn.execute("SELECT * FROM vault_requests WHERE id = ?", (request_id,)).fetchone()
            # Resolving a request never completes offboarding: only a signed removal in the
            # vault's bundle does (see SyncServerV2Store.offboarding_progress, #153).
            conn.commit()
            return dict(row)
