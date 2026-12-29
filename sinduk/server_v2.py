"""Relay v2 server store, pluggable auth, rate limiting, and /api/v2 routes."""

from __future__ import annotations

import csv
import hashlib
import hmac
import html
import io
import json
import os
import secrets
import sqlite3
import threading
import time
import urllib.parse
from collections import defaultdict, deque
from dataclasses import dataclass
from functools import wraps
from typing import Any, Protocol

import requests
from flask import Flask, Response, g, has_request_context, jsonify, redirect, request, send_from_directory

from .core.offboarding import bundle_genesis_hash, removal_verified
from .core.transport import TransportError, validate_vault_id
from .log import get_logger
from .server_auth import (
    AuthSettings,
    OIDCClient,
    RelayLoginThrottle,
    auth_settings_from_env,
    build_pkce_pair,
    dummy_password_verify,
    hash_password,
    is_safe_cli_callback,
    verify_password,
)
from .server_storage import (
    ACL_PERMS,
    ORG_ROLES,
    PRINCIPAL_KINDS,
    WEBHOOK_EVENTS,
    BlobStore,
    ConflictError,
    FormatError,
    MetaStore,
    SQLiteBlobStore,
    SQLiteMetaStore,
    inspect_bundle_v2_seq,
    ip_in_allowed_cidrs,
    parse_allowed_cidrs,
)

__all__ = [
    "ACL_PERMS",
    "ORG_ROLES",
    "PRINCIPAL_KINDS",
    "AuthIdentity",
    "AuthProvider",
    "BearerTokenAuthProvider",
    "ConflictError",
    "FormatError",
    "PrincipalRateLimiter",
    "SyncServerV2Store",
    "register_v2_routes",
]

_ERR_INVALID_VAULT_ID = "Invalid vault_id"
_ERR_VAULT_NOT_FOUND = "Vault not found"
_ERR_FORBIDDEN = "Forbidden"
_ERR_OWNER_ONLY_ROLE = "Only org owner can assign owner or org_admin"
_ERR_DEACTIVATED = "Account is deactivated"
_ERR_OIDC_DISABLED = "OIDC SSO is not configured on this relay"
_ORG_AUDIT_VAULT = "_org"
_AUDIT_LOGIN_FAILED = "auth.login.failed"
_AUDIT_LOGIN_PW = "auth.login.password"
_AUDIT_PRINCIPAL_PW = "org.principal.password"
_DEFAULT_RATE_LIMIT_MAX = 120
_DEFAULT_RATE_LIMIT_WINDOW = 60
_MIME_HTML = "text/html"
logger = get_logger("sinduk.server_v2")


@dataclass(frozen=True)
class AuthIdentity:
    """Authenticated caller identity resolved by an AuthProvider."""

    principal_id: str | None
    kind: str
    name: str
    org_role: str | None
    token_label: str
    token_hash: str
    email: str | None = None
    expires_at: int | None = None
    auth_method: str = "static"
    allowed_cidrs: tuple[str, ...] = ()


class AuthProvider(Protocol):
    """Pluggable authentication provider for Relay v2."""

    def authenticate(self, token: str) -> AuthIdentity | None:
        """Validate a bearer token and return the resolved AuthIdentity, or None."""
        ...


class BearerTokenAuthProvider:
    """Constant-time bearer token AuthProvider backed by SyncServerDB."""

    def __init__(self, db) -> None:
        self.db = db

    def authenticate(self, token: str) -> AuthIdentity | None:
        if not token:
            return None
        now = int(time.time())
        candidate_hash = hashlib.sha256(token.encode("utf-8")).hexdigest()
        with self.db._get_conn() as conn:
            conn.row_factory = sqlite3.Row
            rows = conn.execute(
                """
                SELECT t.token_hash, t.name AS token_label, t.principal_id,
                       t.expires_at, t.auth_method, t.allowed_cidrs,
                       p.kind, p.name, p.org_role, p.email, p.active AS principal_active
                FROM tokens t
                LEFT JOIN principals p ON p.id = t.principal_id
                LEFT JOIN devices d ON d.id = t.device_id
                WHERE t.active = 1
                  AND (t.expires_at IS NULL OR t.expires_at > ?)
                  AND (t.device_id IS NULL OR d.status = 'active')
                """,
                (now,),
            ).fetchall()

        matched = None
        for row in rows:
            if hmac.compare_digest(candidate_hash, row["token_hash"]):
                matched = row
        if matched is None:
            return None
        if matched["expires_at"] is not None and int(matched["expires_at"]) <= now:
            return None

        principal_id = matched["principal_id"]
        if principal_id is not None and matched["principal_active"] == 0:
            return None

        return AuthIdentity(
            principal_id=principal_id,
            kind=matched["kind"] or "legacy",
            name=matched["name"] or matched["token_label"],
            org_role=matched["org_role"],
            token_label=matched["token_label"],
            token_hash=matched["token_hash"],
            email=matched["email"],
            expires_at=matched["expires_at"],
            auth_method=matched["auth_method"] or "static",
            allowed_cidrs=tuple(parse_allowed_cidrs(matched["allowed_cidrs"])),
        )


def _resolve_client_ip() -> str:
    if not has_request_context():
        return ""
    remote = (request.remote_addr or "").strip()
    trust_proxy = os.environ.get("SINDUK_SERVER_TRUST_PROXY", "").strip().lower() in ("1", "true", "yes")
    if trust_proxy:
        xff = request.headers.get("X-Forwarded-For", "").strip()
        if xff:
            rightmost = xff.split(",")[-1].strip()
            if rightmost:
                return rightmost
    return remote


def _build_webhook_headers(event: str, signing_secret: str, body_bytes: bytes) -> dict[str, str]:
    headers = {
        "Content-Type": "application/json",
        "User-Agent": "sinduk-relay/1",
        "X-Sinduk-Event": event,
    }
    if signing_secret:
        sig = hmac.new(signing_secret.encode("utf-8"), body_bytes, hashlib.sha256).hexdigest()
        headers["X-Sinduk-Signature"] = f"sha256={sig}"
    return headers


def _positive_int_env(name: str, default: int) -> int:
    raw = os.environ.get(name, "").strip()
    if not raw:
        return default
    try:
        val = int(raw)
        if val > 0:
            return val
    except ValueError:
        pass
    logger.warning("Invalid %s=%r; using %s", name, raw, default)
    return default


def _rate_limiter_from_env() -> "PrincipalRateLimiter":
    return PrincipalRateLimiter(
        max_requests=_positive_int_env("SINDUK_RATE_LIMIT_MAX", _DEFAULT_RATE_LIMIT_MAX),
        window_seconds=_positive_int_env("SINDUK_RATE_LIMIT_WINDOW", _DEFAULT_RATE_LIMIT_WINDOW),
    )


class PrincipalRateLimiter:
    """Sliding-window per-principal rate limiter for Relay v2 endpoints."""

    def __init__(self, max_requests: int = 120, window_seconds: int = 60) -> None:
        self.max_requests = max_requests
        self.window_seconds = window_seconds
        self._buckets: dict[str, deque[float]] = defaultdict(deque)
        self._lock = threading.Lock()

    def allow(self, key: str, now: float | None = None) -> tuple[bool, int]:
        """Return (allowed, retry_after_seconds)."""
        ts = now if now is not None else time.monotonic()
        cutoff = ts - self.window_seconds
        with self._lock:
            bucket = self._buckets[key]
            while bucket and bucket[0] <= cutoff:
                bucket.popleft()
            if len(bucket) >= self.max_requests:
                retry_after = max(1, int(bucket[0] + self.window_seconds - ts) + 1)
                return False, retry_after
            bucket.append(ts)
            return True, 0


class SyncServerV2Store:
    """Facade combining MetaStore and BlobStore for Relay v2."""

    def __init__(
        self,
        db,
        meta_store: MetaStore | None = None,
        blob_store: BlobStore | None = None,
    ) -> None:
        self.db = db
        self.meta: MetaStore = meta_store or SQLiteMetaStore(db)
        self.blobs: BlobStore = blob_store or SQLiteBlobStore(db)
        self.init_schema()

    def init_schema(self) -> None:
        self.meta.init_schema()

    def bootstrap_owner(
        self,
        name: str,
        token_label: str | None = None,
        email: str | None = None,
        password_hash: str | None = None,
        issue_token: bool = True,
    ) -> dict:
        return self.meta.bootstrap_owner(
            name=name,
            token_label=token_label,
            email=email,
            password_hash=password_hash,
            issue_token=issue_token,
        )

    def recover_owner_token(self, token_label: str | None = None) -> dict:
        return self.meta.recover_owner_token(token_label=token_label)

    def create_principal(
        self,
        kind: str,
        name: str,
        org_role: str,
        issue_token: bool = True,
        token_label: str | None = None,
        email: str | None = None,
        password_hash: str | None = None,
    ) -> dict:
        return self.meta.create_principal(
            kind,
            name,
            org_role,
            issue_token=issue_token,
            token_label=token_label,
            email=email,
            password_hash=password_hash,
        )

    def ensure_env_owner(self, settings: AuthSettings) -> dict | None:
        """Optionally create the initial active org owner from SINDUK_OWNER_EMAIL / SINDUK_OWNER_PASSWORD."""
        if not settings.owner_password:
            return None
        if any(p["org_role"] == "owner" and p["active"] for p in self.list_principals()):
            return None
        return self.bootstrap_owner(
            name=settings.owner_name,
            email=settings.owner_email or None,
            password_hash=hash_password(settings.owner_password),
            issue_token=False,
        )

    def set_principal_password(self, principal_id: str, password_hash: str) -> None:
        self.meta.set_principal_password(principal_id, password_hash)

    def get_principal_auth_by_identifier(self, identifier: str) -> dict | None:
        return self.meta.get_principal_auth_by_identifier(identifier)

    def issue_session_token(
        self, principal_id: str, label: str, ttl_seconds: int | None, auth_method: str
    ) -> dict[str, Any]:
        return self.meta.issue_session_token(principal_id, label, ttl_seconds, auth_method)

    def revoke_token_by_hash(self, token_hash: str) -> bool:
        return self.meta.revoke_token_by_hash(token_hash)

    def resolve_or_bind_oidc_principal(
        self,
        issuer: str,
        subject: str,
        email: str,
        email_verified: bool,
        display_name: str,
        owner_email: str = "",
        admin_emails: frozenset[str] = frozenset(),
    ) -> dict:
        return self.meta.resolve_or_bind_oidc_principal(
            issuer=issuer,
            subject=subject,
            email=email,
            email_verified=email_verified,
            display_name=display_name,
            owner_email=owner_email,
            admin_emails=admin_emails,
        )

    def bind_principal_email(self, principal_id: str, email: str, clear_idp: bool = False) -> dict:
        return self.meta.bind_principal_email(principal_id, email, clear_idp=clear_idp)

    def create_oidc_state(self, **kwargs) -> None:
        self.meta.create_oidc_state(**kwargs)

    def pop_oidc_state(self, state: str) -> dict | None:
        return self.meta.pop_oidc_state(state)

    def create_oidc_exchange_code(
        self, code: str, principal_id: str, auth_method: str, label: str, ttl_seconds: int = 60
    ) -> None:
        self.meta.create_oidc_exchange_code(code, principal_id, auth_method, label, ttl_seconds=ttl_seconds)

    def consume_oidc_exchange_code(self, code: str) -> dict | None:
        return self.meta.consume_oidc_exchange_code(code)

    def create_oidc_device_code(
        self, device_code: str, user_code: str, ttl_seconds: int = 600, interval_seconds: int = 3
    ) -> dict:
        return self.meta.create_oidc_device_code(
            device_code, user_code, ttl_seconds=ttl_seconds, interval_seconds=interval_seconds
        )

    def get_oidc_device_by_user_code(self, user_code: str) -> dict | None:
        return self.meta.get_oidc_device_by_user_code(user_code)

    def approve_oidc_device_code(self, device_code: str, principal_id: str) -> bool:
        return self.meta.approve_oidc_device_code(device_code, principal_id)

    def poll_oidc_device_code(self, device_code: str) -> dict | None:
        return self.meta.poll_oidc_device_code(device_code)

    def list_principals(self) -> list[dict]:
        return self.meta.list_principals()

    def get_principal(self, principal_id: str) -> dict | None:
        return self.meta.get_principal(principal_id)

    def set_org_role(self, principal_id: str, org_role: str) -> dict:
        return self.meta.set_org_role(principal_id, org_role)

    def set_principal_sinduk_user_id(self, principal_id: str, sinduk_user_id: str) -> dict:
        return self.meta.set_principal_sinduk_user_id(principal_id, sinduk_user_id)

    def grant_vault_acl(self, vault_id: str, principal_id: str, perm: str) -> dict:
        return self.meta.grant_vault_acl(vault_id, principal_id, perm)

    def revoke_vault_acl(self, vault_id: str, principal_id: str) -> bool:
        return self.meta.revoke_vault_acl(vault_id, principal_id)

    def get_vault_acl_perm(self, vault_id: str, principal_id: str | None) -> str | None:
        return self.meta.get_vault_acl_perm(vault_id, principal_id)

    def list_vault_acl(self, vault_id: str) -> list[dict]:
        return self.meta.list_vault_acl(vault_id)

    def read_bundle_v2(self, vault_id: str) -> tuple[bytes, str, int] | None:
        res = self.blobs.get_blob(vault_id)
        if res is None:
            return None
        blob, etag, version, _ = res
        return blob, etag, version

    def current_etag(self, vault_id: str) -> str | None:
        res = self.blobs.get_blob(vault_id)
        return res[1] if res is not None else None

    def write_bundle_v2(
        self,
        vault_id: str,
        blob: bytes,
        updated_by: str,
        if_match: str | None = None,
        if_none_match: str | None = None,
    ) -> tuple[str, int]:
        bundle_seq = inspect_bundle_v2_seq(blob)
        result = self.blobs.put_blob(
            vault_id=vault_id,
            blob=blob,
            updated_by=updated_by,
            bundle_seq=bundle_seq,
            if_match=if_match,
            if_none_match=if_none_match,
        )
        self._refresh_offboarding(only_vault=vault_id)
        return result

    def create_invite(self, vault_id: str, invite_id: str, secret_hash: str, created_by: str, expires_at: int) -> dict:
        return self.meta.create_invite(vault_id, invite_id, secret_hash, created_by, expires_at)

    def consume_invite_and_create_request(
        self,
        vault_id: str,
        invite_id: str,
        secret: str,
        requester_user_id: str,
        requester_name: str,
        sinduk_id: str,
        safety_code: str,
    ) -> dict:
        return self.meta.consume_invite_and_create_request(
            vault_id=vault_id,
            invite_id=invite_id,
            secret=secret,
            requester_user_id=requester_user_id,
            requester_name=requester_name,
            sinduk_id=sinduk_id,
            safety_code=safety_code,
        )

    def list_join_requests(self, vault_id: str, status: str | None = None) -> list[dict]:
        return self.meta.list_join_requests(vault_id, status=status)

    def get_join_request(self, vault_id: str, request_id: str) -> dict | None:
        return self.meta.get_join_request(vault_id, request_id)

    def resolve_join_request(self, vault_id: str, request_id: str, status: str, resolved_by: str) -> dict:
        return self.meta.resolve_join_request(vault_id, request_id, status, resolved_by)

    def log_audit(
        self,
        action: str,
        vault_name: str,
        token_label: str,
        principal_id: str | None = None,
        detail: str = "",
        ip: str | None = None,
    ) -> None:
        if ip is not None:
            resolved_ip = ip
        elif has_request_context():
            resolved_ip = _resolve_client_ip()
        else:
            resolved_ip = ""
        self.meta.log_audit(action, vault_name, token_label, principal_id=principal_id, detail=detail, ip=resolved_ip)

    def list_audit(
        self,
        limit: int | None = 100,
        *,
        action: str | None = None,
        vault_name: str | None = None,
        principal_id: str | None = None,
        since: int | None = None,
    ) -> list[dict]:
        return self.meta.list_audit(
            limit=limit,
            action=action,
            vault_name=vault_name,
            principal_id=principal_id,
            since=since,
        )

    def list_tokens(self, principal_id: str | None = None) -> list[dict]:
        return self.meta.list_tokens(principal_id=principal_id)

    def get_token_by_id(self, token_id: str) -> dict | None:
        return self.meta.get_token_by_id(token_id)

    def issue_token_for_principal(
        self,
        principal_id: str,
        label: str,
        ttl_seconds: int | None = None,
        allowed_cidrs: Any = None,
        auth_method: str = "static",
    ) -> dict:
        return self.meta.issue_token_for_principal(
            principal_id=principal_id,
            label=label,
            ttl_seconds=ttl_seconds,
            allowed_cidrs=allowed_cidrs,
            auth_method=auth_method,
        )

    def revoke_token_by_id(self, token_id: str) -> dict:
        return self.meta.revoke_token_by_id(token_id)

    def create_webhook(self, url: str, events: Any, signing_secret: str | None = None, created_by: str = "") -> dict:
        return self.meta.create_webhook(url=url, events=events, signing_secret=signing_secret, created_by=created_by)

    def list_webhooks(self, active_only: bool = False) -> list[dict]:
        return self.meta.list_webhooks(active_only=active_only)

    def delete_webhook(self, webhook_id: str) -> bool:
        return self.meta.delete_webhook(webhook_id)

    def create_ephemeral_send(
        self,
        ciphertext: str,
        nonce: str,
        ttl_seconds: int = 86400,
        max_views: int = 1,
        created_by: str = "",
    ) -> dict[str, Any]:
        return self.meta.create_ephemeral_send(
            ciphertext=ciphertext,
            nonce=nonce,
            ttl_seconds=ttl_seconds,
            max_views=max_views,
            created_by=created_by,
        )

    def consume_ephemeral_send(self, send_id: str) -> dict[str, Any] | None:
        return self.meta.consume_ephemeral_send(send_id)

    def delete_ephemeral_send(self, send_id: str, actor: str | None = None, is_admin: bool = False) -> bool:
        return self.meta.delete_ephemeral_send(send_id, actor=actor, is_admin=is_admin)

    def list_ephemeral_sends(self) -> list[dict[str, Any]]:
        return self.meta.list_ephemeral_sends()

    def list_vault_metadata(self) -> list[dict[str, Any]]:
        """Combine bundle blob metadata with ACL and pending request counts."""
        blobs = {b["vault_id"]: b for b in self.blobs.list_blobs()}
        acls = self.meta.list_all_vault_acl()
        reqs = self.meta.list_all_requests(status="pending")

        acl_counts: dict[str, int] = {}
        for row in acls:
            acl_counts[row["vault_id"]] = acl_counts.get(row["vault_id"], 0) + 1

        pending_counts: dict[str, int] = {}
        for row in reqs.get("vault_requests", []) + reqs.get("join_requests", []):
            pending_counts[row["vault_id"]] = pending_counts.get(row["vault_id"], 0) + 1

        all_vault_ids = sorted(set(blobs) | set(acl_counts) | set(pending_counts))
        vaults: list[dict[str, Any]] = []
        for vid in all_vault_ids:
            blob = blobs.get(vid, {})
            vaults.append(
                {
                    "vault_id": vid,
                    "has_bundle": vid in blobs,
                    "version": int(blob.get("version") or 0),
                    "bundle_seq": int(blob.get("bundle_seq") or 0),
                    "size_bytes": int(blob.get("size_bytes") or 0),
                    "updated_by": blob.get("updated_by") or "",
                    "updated_at": int(blob.get("updated_at") or 0),
                    "acl_count": acl_counts.get(vid, 0),
                    "pending_requests": pending_counts.get(vid, 0),
                }
            )
        vaults.sort(key=lambda item: (item["updated_at"], item["vault_id"]), reverse=True)
        return vaults

    def _send_webhook_request(self, hook: dict[str, Any], event: str, payload: dict[str, Any]) -> requests.Response:
        body_bytes = json.dumps(payload, separators=(",", ":"), sort_keys=True).encode("utf-8")
        headers = _build_webhook_headers(event, hook.get("signing_secret", ""), body_bytes)
        return requests.post(
            hook["url"],
            data=body_bytes,
            headers=headers,
            timeout=2.0,
            allow_redirects=False,
        )

    def test_webhook(self, webhook_id: str) -> dict[str, Any]:
        """Deliver a metadata-only test ping event to a registered webhook."""
        hook = self.meta.get_webhook_by_id(webhook_id)
        if hook is None:
            raise LookupError(f"Webhook not found: {webhook_id}")
        event = "webhook.test"
        payload: dict[str, Any] = {
            "event": event,
            "timestamp": int(time.time()),
            "text": f"sinduk webhook test for {webhook_id}",
            "data": {"webhook_id": webhook_id},
        }
        if "discord.com/api/webhooks" in hook["url"] or "discordapp.com/api/webhooks" in hook["url"]:
            payload["content"] = payload["text"]
        try:
            resp = self._send_webhook_request(hook, event, payload)
            return {"ok": bool(resp.ok), "status_code": resp.status_code, "error": None}
        except requests.RequestException as exc:
            return {"ok": False, "status_code": None, "error": f"{type(exc).__name__}: {exc}"}

    def dispatch_webhooks(self, event: str, payload_data: dict[str, Any]) -> int:
        """Send metadata-only webhook notifications with short timeout; failures never break sync."""
        hooks = self.meta.list_webhooks_for_dispatch(event)
        if not hooks:
            return 0
        summary = f"sinduk event {event}"
        if payload_data.get("vault_id"):
            summary += f" on vault {payload_data['vault_id']}"
        body: dict[str, Any] = {
            "event": event,
            "timestamp": int(time.time()),
            "text": summary,
            "data": payload_data,
        }
        sent = 0
        for hook in hooks:
            hook_body = dict(body)
            url = hook["url"]
            if "discord.com/api/webhooks" in url or "discordapp.com/api/webhooks" in url:
                hook_body["content"] = summary
            body_bytes = json.dumps(hook_body, separators=(",", ":"), sort_keys=True).encode("utf-8")
            headers = _build_webhook_headers(event, hook.get("signing_secret", ""), body_bytes)
            try:
                requests.post(
                    url,
                    data=body_bytes,
                    headers=headers,
                    timeout=2.0,
                    allow_redirects=False,
                )
                sent += 1
            except requests.RequestException as exc:
                logger.warning("Webhook delivery failed for %s: %s", hook["id"], type(exc).__name__)
        return sent

    def register_device(self, device_id: str, principal_id: str, fingerprint: str) -> dict:
        return self.meta.register_device(device_id, principal_id, fingerprint)

    def issue_device_token(self, device_id: str) -> str:
        return self.meta.issue_device_token(device_id)

    def list_devices(self) -> list[dict]:
        return self.meta.list_devices()

    def revoke_device(self, device_id: str) -> dict:
        return self.meta.revoke_device(device_id)

    def list_all_vault_acl(self) -> list[dict]:
        return self.meta.list_all_vault_acl()

    def offboard_principal(
        self, principal_id: str, vault_ids: list[str] | None = None, sinduk_user_id: str | None = None
    ) -> dict:
        res = self.meta.offboard_principal(principal_id, vault_ids=vault_ids, sinduk_user_id=sinduk_user_id)
        # Pin each vault's genesis now, so a later upload of a forged vault cannot fake the removal.
        for req in self.meta.list_offboarding_vault_requests(principal_id):
            if req["id"] in res["vault_requests"]:
                current = self.blobs.get_blob(req["vault_id"])
                if current is not None:
                    self.meta.set_vault_request_genesis(req["id"], bundle_genesis_hash(current[0]))
        return res

    def offboarding_progress(self, principal_id: str) -> list[dict]:
        """Per-vault offboarding steps; a step is verified only by a signed removal in the bundle (#153)."""
        return [
            {
                "vault_id": r["vault_id"],
                "request_id": r["id"],
                "request_status": r["status"],
                "removal_verified": r["removal_verified_at"] is not None,
            }
            for r in self.meta.list_offboarding_vault_requests(principal_id)
        ]

    def _refresh_offboarding(self, only_vault: str | None = None) -> None:
        """Check pending offboardings against the stored bundles, and complete the proven ones."""
        for off in self.meta.list_offboarding():
            if off["status"] == "pending":
                self._refresh_pending_offboarding(off["principal_id"], only_vault)

    def _refresh_pending_offboarding(self, principal_id: str, only_vault: str | None) -> None:
        principal = self.meta.get_principal(principal_id) or {}
        subject = principal.get("sinduk_user_id") or ""
        for req in self.meta.list_offboarding_vault_requests(principal_id):
            if only_vault and req["vault_id"] != only_vault:
                continue
            if req["removal_verified_at"] is None and self._bundle_proves_removal(req, subject):
                self.meta.mark_vault_request_verified(req["id"])
        if subject and self._all_removals_verified(principal_id):
            self.meta.complete_offboarding(principal_id)

    def _bundle_proves_removal(self, req: dict, subject: str) -> bool:
        """The vault's stored bundle has a signed removal of the subject, followed by a key rotation."""
        current = self.blobs.get_blob(req["vault_id"])
        return current is not None and removal_verified(current[0], subject, req["genesis_hash"] or None)

    def _all_removals_verified(self, principal_id: str) -> bool:
        steps = self.offboarding_progress(principal_id)
        return bool(steps) and all(s["removal_verified"] for s in steps)

    def complete_offboarding(self, principal_id: str, force: bool = False) -> dict:
        """
        Complete offboarding once every vault's bundle proves the removal. ``force`` records an
        admin's manual sign-off as 'completed_unverified' so it is never mistaken for a proven one.
        """
        self._refresh_offboarding()
        if not any(o["principal_id"] == principal_id for o in self.meta.list_offboarding()):
            raise LookupError(f"Offboarding request not found for: {principal_id}")
        if self._all_removals_verified(principal_id):
            return self.meta.complete_offboarding(principal_id)
        if not force:
            unverified = [s["vault_id"] for s in self.offboarding_progress(principal_id) if not s["removal_verified"]]
            raise PermissionError(
                "No signed removal and key rotation seen yet for: " + (", ".join(unverified) or "(no vaults)")
            )
        return self.meta.complete_offboarding(principal_id, status="completed_unverified")

    def list_offboarding(self) -> list[dict]:
        self._refresh_offboarding()
        rows = self.meta.list_offboarding()
        for row in rows:
            row["vaults"] = self.offboarding_progress(row["principal_id"])
        return rows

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
    ) -> dict:
        return self.meta.create_vault_request(
            vault_id=vault_id,
            action=action,
            subject_user_id=subject_user_id,
            subject_name=subject_name,
            requested_by=requested_by,
            role=role,
            sinduk_id=sinduk_id,
            safety_code=safety_code,
        )

    def list_vault_requests(self, vault_id: str, status: str | None = None) -> list[dict]:
        return self.meta.list_vault_requests(vault_id, status=status)

    def list_all_requests(self, status: str | None = None) -> dict[str, list[dict]]:
        return self.meta.list_all_requests(status=status)

    def resolve_vault_request(self, vault_id: str, request_id: str, status: str, resolved_by: str) -> dict:
        return self.meta.resolve_vault_request(vault_id, request_id, status, resolved_by)


def _extract_bearer_token() -> str:
    auth_header = request.headers.get("Authorization", "")
    if auth_header.startswith("Bearer "):
        return auth_header[7:].strip()
    if request.headers.get("X-Pacli-Token"):
        return request.headers.get("X-Pacli-Token", "").strip()
    return ""


def _build_require_v2_auth(auth_provider: AuthProvider, limiter: PrincipalRateLimiter):
    def require_v2_auth(f):
        @wraps(f)
        def decorated(*args, **kwargs):
            token = _extract_bearer_token()
            if not token:
                return jsonify({"error": "Authentication required"}), 401
            identity = auth_provider.authenticate(token)
            if identity is None:
                return jsonify({"error": "Invalid or revoked token"}), 401
            if identity.allowed_cidrs and not ip_in_allowed_cidrs(_resolve_client_ip(), identity.allowed_cidrs):
                return jsonify({"error": "Client IP not permitted for this token"}), 403
            rate_key = identity.principal_id or identity.token_hash
            allowed, retry_after = limiter.allow(rate_key)
            if not allowed:
                resp = jsonify({"error": "Rate limit exceeded", "retry_after": retry_after})
                resp.headers["Retry-After"] = str(retry_after)
                return resp, 429
            g.v2_identity = identity
            return f(*args, **kwargs)

        return decorated

    return require_v2_auth


def _can_manage_org_principals(identity: AuthIdentity) -> bool:
    return identity.org_role in ("owner", "org_admin")


def _can_read_org_metadata(identity: AuthIdentity) -> bool:
    return identity.org_role in ("owner", "org_admin", "auditor")


def _can_manage_vault_acl(store: SyncServerV2Store, vault_id: str, identity: AuthIdentity) -> bool:
    if identity.org_role == "auditor":
        return False
    if identity.org_role in ("owner", "org_admin"):
        return True
    return store.get_vault_acl_perm(vault_id, identity.principal_id) == "owner"


def _validate_vault_or_error(vault_id: str) -> tuple[str | None, tuple | None]:
    try:
        return validate_vault_id(vault_id), None
    except TransportError:
        return None, (jsonify({"error": _ERR_INVALID_VAULT_ID}), 400)


def _handle_get_bundle_v2(store: SyncServerV2Store, vault_id: str):
    safe_vault, err = _validate_vault_or_error(vault_id)
    if err is not None or safe_vault is None:
        return err

    identity: AuthIdentity = g.v2_identity
    perm = store.get_vault_acl_perm(safe_vault, identity.principal_id)
    if perm is None:
        store.log_audit("bundle.read.not_found", safe_vault, identity.token_label, identity.principal_id)
        return jsonify({"error": _ERR_VAULT_NOT_FOUND}), 404

    bundle = store.read_bundle_v2(safe_vault)
    if bundle is None:
        return jsonify({"error": "Vault bundle not found"}), 404

    blob, etag, version = bundle
    store.log_audit("bundle.read", safe_vault, identity.token_label, identity.principal_id, f"v{version}")
    return Response(
        blob,
        status=200,
        mimetype="application/octet-stream",
        headers={"ETag": f'"{etag}"', "X-Sinduk-Version": str(version)},
    )


def _may_claim_new_vault(store: SyncServerV2Store, vault_id: str, identity: AuthIdentity) -> bool:
    """
    Let an org owner or admin push a vault the relay has never seen, without granting themselves
    access first. They may grant it anyway, so this adds no power; other people still need a grant.
    """
    if identity.org_role not in ("owner", "org_admin") or not identity.principal_id:
        return False
    return store.read_bundle_v2(vault_id) is None and not store.list_vault_acl(vault_id)


def _handle_put_bundle_v2(store: SyncServerV2Store, vault_id: str):
    safe_vault, err = _validate_vault_or_error(vault_id)
    if err is not None or safe_vault is None:
        return err

    identity: AuthIdentity = g.v2_identity
    perm = store.get_vault_acl_perm(safe_vault, identity.principal_id)
    claiming = perm is None and _may_claim_new_vault(store, safe_vault, identity)
    if claiming:
        perm = "owner"  # granted below, once a valid bundle is stored
    if perm is None:
        store.log_audit("bundle.write.not_found", safe_vault, identity.token_label, identity.principal_id)
        return jsonify({"error": _ERR_VAULT_NOT_FOUND}), 404

    if identity.org_role == "auditor" or perm not in ("write", "owner"):
        store.log_audit("bundle.write.forbidden", safe_vault, identity.token_label, identity.principal_id)
        return jsonify({"error": "Write permission denied"}), 403

    blob = request.get_data()
    if not blob:
        return jsonify({"error": "Empty bundle payload"}), 400

    try:
        etag, version = store.write_bundle_v2(
            safe_vault,
            blob,
            updated_by=identity.principal_id or identity.token_label,
            if_match=request.headers.get("If-Match"),
            if_none_match=request.headers.get("If-None-Match"),
        )
    except FormatError as e:
        return jsonify({"error": str(e)}), 400
    except ConflictError as e:
        store.log_audit("bundle.write.conflict", safe_vault, identity.token_label, identity.principal_id, str(e))
        return jsonify({"error": str(e), "etag": store.current_etag(safe_vault)}), 409

    if claiming and identity.principal_id:
        store.grant_vault_acl(safe_vault, identity.principal_id, "owner")
        store.log_audit("acl.claim", safe_vault, identity.token_label, identity.principal_id, "first push")
    store.log_audit("bundle.write", safe_vault, identity.token_label, identity.principal_id, f"v{version}")
    store.dispatch_webhooks(
        "bundle.pushed",
        {
            "vault_id": safe_vault,
            "version": version,
            "etag": etag,
            "actor_principal_id": identity.principal_id,
            "actor_label": identity.token_label,
        },
    )
    resp = jsonify({"status": "ok", "vault_id": safe_vault, "version": version, "etag": etag})
    resp.headers["ETag"] = f'"{etag}"'
    return resp, 200


def _register_bundle_v2_routes(app: Flask, store: SyncServerV2Store, require_auth) -> None:
    @app.route("/api/v2/vaults/<path:vault_id>/bundle", methods=["GET"])
    @require_auth
    def get_bundle_v2(vault_id: str):
        return _handle_get_bundle_v2(store, vault_id)

    @app.route("/api/v2/vaults/<path:vault_id>/bundle", methods=["PUT"])
    @require_auth
    def put_bundle_v2(vault_id: str):
        return _handle_put_bundle_v2(store, vault_id)


def _handle_list_vault_acl(store: SyncServerV2Store, vault_id: str):
    safe_vault, err = _validate_vault_or_error(vault_id)
    if err is not None or safe_vault is None:
        return err

    identity: AuthIdentity = g.v2_identity
    perm = store.get_vault_acl_perm(safe_vault, identity.principal_id)
    if not _can_read_org_metadata(identity) and perm is None:
        return jsonify({"error": _ERR_VAULT_NOT_FOUND}), 404
    if not _can_read_org_metadata(identity) and perm != "owner":
        return jsonify({"error": _ERR_FORBIDDEN}), 403
    return jsonify({"vault_id": safe_vault, "acl": store.list_vault_acl(safe_vault)})


def _handle_grant_vault_acl(store: SyncServerV2Store, vault_id: str):
    safe_vault, err = _validate_vault_or_error(vault_id)
    if err is not None or safe_vault is None:
        return err

    identity: AuthIdentity = g.v2_identity
    if not _can_manage_vault_acl(store, safe_vault, identity):
        return jsonify({"error": _ERR_FORBIDDEN}), 403

    data = request.get_json(silent=True) or {}
    principal_id = str(data.get("principal_id", "")).strip()
    perm = str(data.get("perm", "")).strip()
    try:
        entry = store.grant_vault_acl(safe_vault, principal_id, perm)
    except (ValueError, TransportError) as e:
        return jsonify({"error": str(e)}), 400
    except LookupError as e:
        return jsonify({"error": str(e)}), 404

    store.log_audit("acl.grant", safe_vault, identity.token_label, identity.principal_id, f"{principal_id}:{perm}")
    return jsonify(entry), 200


def _handle_revoke_vault_acl(store: SyncServerV2Store, vault_id: str, principal_id: str):
    safe_vault, err = _validate_vault_or_error(vault_id)
    if err is not None or safe_vault is None:
        return err

    identity: AuthIdentity = g.v2_identity
    if not _can_manage_vault_acl(store, safe_vault, identity):
        return jsonify({"error": _ERR_FORBIDDEN}), 403

    if not store.revoke_vault_acl(safe_vault, principal_id):
        return jsonify({"error": "ACL entry not found"}), 404
    store.log_audit("acl.revoke", safe_vault, identity.token_label, identity.principal_id, principal_id)
    return jsonify({"status": "revoked", "vault_id": safe_vault, "principal_id": principal_id})


def _register_acl_v2_routes(app: Flask, store: SyncServerV2Store, require_auth) -> None:
    @app.route("/api/v2/vaults/<path:vault_id>/acl", methods=["GET"])
    @require_auth
    def list_vault_acl_route(vault_id: str):
        return _handle_list_vault_acl(store, vault_id)

    @app.route("/api/v2/vaults/<path:vault_id>/acl", methods=["POST"])
    @require_auth
    def grant_vault_acl_route(vault_id: str):
        return _handle_grant_vault_acl(store, vault_id)

    @app.route("/api/v2/vaults/<path:vault_id>/acl/<principal_id>", methods=["DELETE"])
    @require_auth
    def revoke_vault_acl_route(vault_id: str, principal_id: str):
        return _handle_revoke_vault_acl(store, vault_id, principal_id)


def _handle_create_invite(store: SyncServerV2Store, vault_id: str):
    safe_vault, err = _validate_vault_or_error(vault_id)
    if err is not None or safe_vault is None:
        return err

    identity: AuthIdentity = g.v2_identity
    if not _can_manage_vault_acl(store, safe_vault, identity):
        return jsonify({"error": _ERR_FORBIDDEN}), 403

    data = request.get_json(silent=True) or {}
    invite_id = str(data.get("invite_id", "")).strip()
    secret_hash = str(data.get("secret_hash", "")).strip()
    expires_at = int(data.get("expires_at") or (int(time.time()) + 24 * 3600))
    if not invite_id or not secret_hash:
        return jsonify({"error": "invite_id and secret_hash are required"}), 400

    created = store.create_invite(
        vault_id=safe_vault,
        invite_id=invite_id,
        secret_hash=secret_hash,
        created_by=identity.principal_id or identity.token_label,
        expires_at=expires_at,
    )
    store.log_audit("invite.create", safe_vault, identity.token_label, identity.principal_id, invite_id)
    return jsonify(created), 201


def _handle_submit_join_request(store: SyncServerV2Store, vault_id: str):
    safe_vault, err = _validate_vault_or_error(vault_id)
    if err is not None or safe_vault is None:
        return err

    data = request.get_json(silent=True) or {}
    invite_id = str(data.get("invite_id", "")).strip()
    secret = str(data.get("secret", "")).strip()
    requester_user_id = str(data.get("user_id", "")).strip()
    requester_name = str(data.get("name", "")).strip()
    sinduk_id = str(data.get("sinduk_id", "")).strip()
    safety_code = str(data.get("safety_code", "")).strip()
    if not all((invite_id, secret, requester_user_id, requester_name, sinduk_id)):
        return jsonify({"error": "Missing required join-request fields"}), 400

    try:
        req_doc = store.consume_invite_and_create_request(
            vault_id=safe_vault,
            invite_id=invite_id,
            secret=secret,
            requester_user_id=requester_user_id,
            requester_name=requester_name,
            sinduk_id=sinduk_id,
            safety_code=safety_code,
        )
    except PermissionError as e:
        return jsonify({"error": str(e)}), 403
    except ValueError as e:
        return jsonify({"error": str(e)}), 409

    store.log_audit("join_request.submit", safe_vault, requester_user_id, detail=req_doc["id"])
    store.dispatch_webhooks(
        "request.created",
        {
            "vault_id": safe_vault,
            "request_id": req_doc["id"],
            "action": "join_request",
            "requester_user_id": requester_user_id,
        },
    )
    return jsonify({"request": req_doc}), 201


def _handle_list_join_requests(store: SyncServerV2Store, vault_id: str):
    safe_vault, err = _validate_vault_or_error(vault_id)
    if err is not None or safe_vault is None:
        return err

    identity: AuthIdentity = g.v2_identity
    if not _can_manage_vault_acl(store, safe_vault, identity):
        return jsonify({"error": _ERR_FORBIDDEN}), 403

    status_filter = request.args.get("status")
    rows = store.list_join_requests(safe_vault, status=status_filter)
    accounts = store.meta.emails_by_sinduk_user() if rows else {}
    for row in rows:
        account = accounts.get(row["requester_user_id"]) or {}
        row["account_email"] = account.get("email") or ""
        row["account_email_verified"] = bool(account.get("email") and account["verified"])
    return jsonify({"vault_id": safe_vault, "requests": rows})


def _handle_resolve_join_request(store: SyncServerV2Store, vault_id: str, request_id: str):
    safe_vault, err = _validate_vault_or_error(vault_id)
    if err is not None or safe_vault is None:
        return err

    identity: AuthIdentity = g.v2_identity
    if not _can_manage_vault_acl(store, safe_vault, identity):
        return jsonify({"error": _ERR_FORBIDDEN}), 403

    data = request.get_json(silent=True) or {}
    status = str(data.get("status", "")).strip()
    try:
        resolved = store.resolve_join_request(
            vault_id=safe_vault,
            request_id=request_id,
            status=status,
            resolved_by=identity.principal_id or identity.token_label,
        )
    except (ValueError, TransportError) as e:
        return jsonify({"error": str(e)}), 400
    except LookupError as e:
        return jsonify({"error": str(e)}), 404

    store.log_audit(
        "join_request.resolve", safe_vault, identity.token_label, identity.principal_id, f"{request_id}:{status}"
    )
    return jsonify({"request": resolved}), 200


def _register_invite_v2_routes(app: Flask, store: SyncServerV2Store, require_auth) -> None:
    @app.route("/api/v2/vaults/<path:vault_id>/invites", methods=["POST"])
    @require_auth
    def create_invite_route(vault_id: str):
        return _handle_create_invite(store, vault_id)

    @app.route("/api/v2/vaults/<path:vault_id>/join-requests", methods=["POST"])
    def submit_join_request_route(vault_id: str):
        return _handle_submit_join_request(store, vault_id)

    @app.route("/api/v2/vaults/<path:vault_id>/join-requests", methods=["GET"])
    @require_auth
    def list_join_requests_route(vault_id: str):
        return _handle_list_join_requests(store, vault_id)

    @app.route("/api/v2/vaults/<path:vault_id>/join-requests/<request_id>/resolve", methods=["POST"])
    @require_auth
    def resolve_join_request_route(vault_id: str, request_id: str):
        return _handle_resolve_join_request(store, vault_id, request_id)


def _handle_list_principals(store: SyncServerV2Store):
    identity: AuthIdentity = g.v2_identity
    if not _can_read_org_metadata(identity):
        return jsonify({"error": _ERR_FORBIDDEN}), 403
    return jsonify({"principals": store.list_principals()})


def _handle_create_principal(store: SyncServerV2Store):
    identity: AuthIdentity = g.v2_identity
    if not _can_manage_org_principals(identity):
        return jsonify({"error": _ERR_FORBIDDEN}), 403

    data = request.get_json(silent=True) or {}
    kind = str(data.get("kind", "person")).strip()
    name = str(data.get("name", "")).strip()
    org_role = str(data.get("org_role", "member")).strip()
    email = str(data.get("email") or "").strip() or None
    raw_password = str(data.get("password") or "")
    issue_token = bool(data.get("issue_token", True))
    if org_role in ("owner", "org_admin") and identity.org_role != "owner":
        return jsonify({"error": _ERR_OWNER_ONLY_ROLE}), 403

    pw_hash = hash_password(raw_password) if raw_password else None
    try:
        created = store.create_principal(
            kind=kind,
            name=name,
            org_role=org_role,
            issue_token=issue_token,
            email=email,
            password_hash=pw_hash,
        )
    except (ValueError, TransportError) as e:
        return jsonify({"error": str(e)}), 400

    store.log_audit(
        "org.principal.create",
        "_org",
        identity.token_label,
        identity.principal_id,
        f"{created['principal']['id']}:{org_role}",
    )
    return jsonify(created), 201


def _can_edit_principal_secret(identity: AuthIdentity, target: dict) -> bool:
    if identity.principal_id and identity.principal_id == target["id"]:
        return True
    if not _can_manage_org_principals(identity):
        return False
    if target["org_role"] in ("owner", "org_admin") and identity.org_role != "owner":
        return False
    return True


def _handle_set_principal_password(store: SyncServerV2Store, principal_id: str):
    identity: AuthIdentity = g.v2_identity
    target = store.get_principal(principal_id)
    if target is None:
        return jsonify({"error": f"Principal not found: {principal_id}"}), 404
    if not _can_edit_principal_secret(identity, target):
        return jsonify({"error": _ERR_FORBIDDEN}), 403

    data = request.get_json(silent=True) or {}
    password = str(data.get("password") or "")
    if len(password) < 8:
        return jsonify({"error": "Password must be at least 8 characters"}), 400
    try:
        store.set_principal_password(principal_id, hash_password(password))
    except (ValueError, LookupError) as e:
        return jsonify({"error": str(e)}), 400
    store.log_audit(_AUDIT_PRINCIPAL_PW, _ORG_AUDIT_VAULT, identity.token_label, identity.principal_id, principal_id)
    return jsonify({"status": "ok", "principal_id": principal_id}), 200


def _handle_bind_principal_email(store: SyncServerV2Store, principal_id: str):
    identity: AuthIdentity = g.v2_identity
    if not _can_manage_org_principals(identity):
        return jsonify({"error": _ERR_FORBIDDEN}), 403
    target = store.get_principal(principal_id)
    if target is None:
        return jsonify({"error": f"Principal not found: {principal_id}"}), 404
    if target["org_role"] in ("owner", "org_admin") and identity.org_role != "owner":
        return jsonify({"error": _ERR_FORBIDDEN}), 403

    data = request.get_json(silent=True) or {}
    email = str(data.get("email") or "").strip()
    clear_idp = bool(data.get("clear_idp", False))
    try:
        updated = store.bind_principal_email(principal_id, email, clear_idp=clear_idp)
    except ValueError as e:
        return jsonify({"error": str(e)}), 400
    except LookupError as e:
        return jsonify({"error": str(e)}), 404
    store.log_audit("org.principal.email", "_org", identity.token_label, identity.principal_id, principal_id)
    return jsonify({"principal": updated}), 200


def _validate_principal_patch_permissions(
    store: SyncServerV2Store,
    identity: AuthIdentity,
    principal_id: str,
    target: dict | None,
    org_role: str | None,
):
    if target is not None and target["org_role"] in ("owner", "org_admin") and identity.org_role != "owner":
        return jsonify({"error": "Only the owner can change an owner's or org admin's role"}), 403
    if org_role is None:
        return None
    if org_role in ("owner", "org_admin") and identity.org_role != "owner":
        return jsonify({"error": _ERR_OWNER_ONLY_ROLE}), 403
    if target is not None and target["org_role"] == "owner" and org_role != "owner":
        owners = [p for p in store.list_principals() if p["org_role"] == "owner" and p["active"]]
        if [p["id"] for p in owners] == [principal_id]:
            return jsonify({"error": "This is the only owner. Make someone else an owner first."}), 409
    return None


def _handle_update_principal_role(store: SyncServerV2Store, principal_id: str):
    identity: AuthIdentity = g.v2_identity
    if not _can_manage_org_principals(identity):
        return jsonify({"error": _ERR_FORBIDDEN}), 403

    data = request.get_json(silent=True) or {}
    has_role = "org_role" in data
    has_sdk_id = "sinduk_user_id" in data
    org_role = str(data.get("org_role", "")).strip() if has_role or not has_sdk_id else None
    target = store.get_principal(principal_id)

    err = _validate_principal_patch_permissions(store, identity, principal_id, target, org_role)
    if err is not None:
        return err

    try:
        updated = None
        if org_role is not None:
            updated = store.set_org_role(principal_id, org_role)
            store.log_audit(
                "org.principal.role", "_org", identity.token_label, identity.principal_id, f"{principal_id}:{org_role}"
            )
        if has_sdk_id:
            sdk_id = str(data.get("sinduk_user_id") or "").strip()
            updated = store.set_principal_sinduk_user_id(principal_id, sdk_id)
            store.log_audit(
                "org.principal.sinduk_id",
                "_org",
                identity.token_label,
                identity.principal_id,
                f"{principal_id}:{sdk_id}",
            )
    except (ValueError, TransportError) as e:
        return jsonify({"error": str(e)}), 400
    except LookupError as e:
        return jsonify({"error": str(e)}), 404

    return jsonify({"principal": updated}), 200


def _csv_safe(value: Any) -> str:
    text = "" if value is None else str(value)
    if text.startswith(("=", "+", "-", "@", "\t", "\r")):
        return "'" + text
    return text


def _parse_audit_query_params(default_limit: int | None) -> dict[str, Any]:
    raw_limit = request.args.get("limit", "")
    limit = int(raw_limit) if raw_limit.isdigit() else default_limit
    raw_since = (request.args.get("since") or "").strip()
    since = int(raw_since) if raw_since.isdigit() else None
    return {
        "limit": limit,
        "action": (request.args.get("action") or "").strip() or None,
        "vault_name": (request.args.get("vault_id") or "").strip() or None,
        "principal_id": (request.args.get("principal_id") or "").strip() or None,
        "since": since,
    }


def _handle_list_audit(store: SyncServerV2Store):
    identity: AuthIdentity = g.v2_identity
    if not _can_read_org_metadata(identity):
        return jsonify({"error": _ERR_FORBIDDEN}), 403
    params = _parse_audit_query_params(100)
    rows = store.list_audit(**params)
    del params["limit"]
    return jsonify({"audit": rows, "total": store.meta.count_audit(**params)})


def _render_audit_json(rows: list[dict[str, Any]]) -> Response:
    payload = json.dumps({"exported_at": int(time.time()), "count": len(rows), "audit": rows}, indent=2) + "\n"
    return Response(
        payload,
        status=200,
        mimetype="application/json",
        headers={"Content-Disposition": 'attachment; filename="sinduk-audit-log.json"'},
    )


def _render_audit_csv(rows: list[dict[str, Any]]) -> Response:
    buf = io.StringIO()
    writer = csv.writer(buf)
    writer.writerow(["id", "timestamp", "action", "vault_name", "principal_id", "token_label", "ip", "detail"])
    for r in rows:
        writer.writerow(
            [
                _csv_safe(r.get("id")),
                r.get("timestamp", ""),
                _csv_safe(r.get("action")),
                _csv_safe(r.get("vault_name")),
                _csv_safe(r.get("principal_id") or ""),
                _csv_safe(r.get("token_label")),
                _csv_safe(r.get("ip") or ""),
                _csv_safe(r.get("detail") or ""),
            ]
        )
    return Response(
        buf.getvalue(),
        status=200,
        mimetype="text/csv",
        headers={"Content-Disposition": 'attachment; filename="sinduk-audit-log.csv"'},
    )


def _handle_export_audit(store: SyncServerV2Store):
    identity: AuthIdentity = g.v2_identity
    if not _can_read_org_metadata(identity):
        return jsonify({"error": _ERR_FORBIDDEN}), 403
    fmt = (request.args.get("format") or "csv").strip().lower()
    if fmt not in ("csv", "json"):
        return jsonify({"error": "format must be 'csv' or 'json'"}), 400
    params = _parse_audit_query_params(None)  # everything that matches, unless a limit is given
    rows = store.list_audit(**params)
    if fmt == "json":
        return _render_audit_json(rows)
    return _render_audit_csv(rows)


def _handle_list_tokens(store: SyncServerV2Store):
    identity: AuthIdentity = g.v2_identity
    if not _can_read_org_metadata(identity):
        return jsonify({"error": _ERR_FORBIDDEN}), 403
    principal_id = (request.args.get("principal_id") or "").strip() or None
    return jsonify({"tokens": store.list_tokens(principal_id=principal_id)})


def _handle_create_token(store: SyncServerV2Store):
    identity: AuthIdentity = g.v2_identity
    if not _can_manage_org_principals(identity):
        return jsonify({"error": _ERR_FORBIDDEN}), 403
    body = request.get_json(silent=True) or {}
    principal_id = str(body.get("principal_id") or "").strip()
    if not principal_id:
        return jsonify({"error": "principal_id is required"}), 400
    target = store.get_principal(principal_id)
    if target is None:
        return jsonify({"error": f"Principal not found: {principal_id}"}), 404
    if target["org_role"] in ("owner", "org_admin") and identity.org_role != "owner":
        return jsonify({"error": "Only the owner can issue tokens for an owner or org admin"}), 403

    raw_ttl = body.get("ttl_seconds")
    ttl_seconds: int | None = None
    if raw_ttl is not None and raw_ttl != "":
        try:
            ttl_seconds = int(raw_ttl)
        except (TypeError, ValueError):
            return jsonify({"error": "ttl_seconds must be a positive integer"}), 400
    label = str(body.get("label") or "api-token").strip()
    allowed_cidrs = body.get("allowed_cidrs")
    try:
        issued = store.issue_token_for_principal(
            principal_id=principal_id,
            label=label,
            ttl_seconds=ttl_seconds,
            allowed_cidrs=allowed_cidrs,
        )
    except LookupError as e:
        return jsonify({"error": str(e)}), 404
    except ValueError as e:
        return jsonify({"error": str(e)}), 400

    tok_id = issued["token_info"]["id"]
    store.log_audit(
        "org.token.create", _ORG_AUDIT_VAULT, identity.token_label, identity.principal_id, f"{principal_id}:{tok_id}"
    )
    return jsonify(issued), 201


def _handle_revoke_token(store: SyncServerV2Store, token_id: str):
    identity: AuthIdentity = g.v2_identity
    if not _can_manage_org_principals(identity):
        return jsonify({"error": _ERR_FORBIDDEN}), 403
    existing = store.get_token_by_id(token_id)
    if existing is None:
        return jsonify({"error": f"Token not found: {token_id}"}), 404
    if existing.get("org_role") in ("owner", "org_admin") and identity.org_role != "owner":
        return jsonify({"error": "Only the owner can revoke an owner or org admin token"}), 403
    try:
        revoked = store.revoke_token_by_id(token_id)
    except LookupError as e:
        return jsonify({"error": str(e)}), 404
    store.log_audit("org.token.revoke", _ORG_AUDIT_VAULT, identity.token_label, identity.principal_id, token_id)
    return jsonify({"token": revoked}), 200


def _handle_list_webhooks(store: SyncServerV2Store):
    if not _can_read_org_metadata(g.v2_identity):
        return jsonify({"error": _ERR_FORBIDDEN}), 403
    return jsonify({"webhooks": store.list_webhooks(), "supported_events": list(WEBHOOK_EVENTS)})


def _handle_create_webhook(store: SyncServerV2Store):
    identity: AuthIdentity = g.v2_identity
    if not _can_manage_org_principals(identity):
        return jsonify({"error": _ERR_FORBIDDEN}), 403
    body = request.get_json(silent=True) or {}
    url = str(body.get("url") or "").strip()
    events = body.get("events")
    signing_secret = str(body.get("signing_secret") or "").strip()
    try:
        hook = store.create_webhook(
            url=url,
            events=events,
            signing_secret=signing_secret,
            created_by=identity.principal_id or identity.token_label,
        )
    except ValueError as e:
        return jsonify({"error": str(e)}), 400
    store.log_audit("org.webhook.create", _ORG_AUDIT_VAULT, identity.token_label, identity.principal_id, hook["id"])
    return jsonify({"webhook": hook}), 201


def _handle_delete_webhook(store: SyncServerV2Store, webhook_id: str):
    identity: AuthIdentity = g.v2_identity
    if not _can_manage_org_principals(identity):
        return jsonify({"error": _ERR_FORBIDDEN}), 403
    if not store.delete_webhook(webhook_id):
        return jsonify({"error": f"Webhook not found: {webhook_id}"}), 404
    store.log_audit("org.webhook.delete", _ORG_AUDIT_VAULT, identity.token_label, identity.principal_id, webhook_id)
    return jsonify({"status": "deleted", "id": webhook_id}), 200


def _handle_test_webhook(store: SyncServerV2Store, webhook_id: str):
    identity: AuthIdentity = g.v2_identity
    if not _can_manage_org_principals(identity):
        return jsonify({"error": _ERR_FORBIDDEN}), 403
    try:
        result = store.test_webhook(webhook_id)
    except LookupError as e:
        return jsonify({"error": str(e)}), 404
    store.log_audit("org.webhook.test", _ORG_AUDIT_VAULT, identity.token_label, identity.principal_id, webhook_id)
    return jsonify({"result": result}), 200


def _handle_list_org_vaults(store: SyncServerV2Store):
    if not _can_read_org_metadata(g.v2_identity):
        return jsonify({"error": _ERR_FORBIDDEN}), 403
    return jsonify({"vaults": store.list_vault_metadata()})


def _handle_list_org_sends(store: SyncServerV2Store):
    if not _can_read_org_metadata(g.v2_identity):
        return jsonify({"error": _ERR_FORBIDDEN}), 403
    return jsonify({"sends": store.list_ephemeral_sends()})


def _handle_list_devices(store: SyncServerV2Store):
    if not _can_read_org_metadata(g.v2_identity):
        return jsonify({"error": _ERR_FORBIDDEN}), 403
    return jsonify({"devices": store.list_devices()})


def _handle_register_device(store: SyncServerV2Store):
    identity: AuthIdentity = g.v2_identity
    if not _can_manage_org_principals(identity):
        return jsonify({"error": _ERR_FORBIDDEN}), 403
    body = request.get_json(silent=True) or {}
    device_id = (body.get("device_id") or "").strip()
    principal_id = (body.get("principal_id") or "").strip()
    fingerprint = (body.get("fingerprint") or "").strip()
    if not device_id or not principal_id or not fingerprint:
        return jsonify({"error": "device_id, principal_id, and fingerprint are required"}), 400
    try:
        dev = store.register_device(device_id, principal_id, fingerprint)
        # A device-bound token is cut off as soon as the device is revoked.
        token = store.issue_device_token(device_id) if body.get("issue_token") else None
    except LookupError as e:
        return jsonify({"error": str(e)}), 404
    store.log_audit(
        "device_register",
        "__org__",
        identity.token_label,
        principal_id=identity.principal_id,
        detail=device_id,
    )
    payload: dict = {"device": dev}
    if token:
        payload["token"] = token
    return jsonify(payload), 201


def _handle_revoke_device(store: SyncServerV2Store, device_id: str):
    identity: AuthIdentity = g.v2_identity
    if not _can_manage_org_principals(identity):
        return jsonify({"error": _ERR_FORBIDDEN}), 403
    try:
        dev = store.revoke_device(device_id)
    except LookupError as e:
        return jsonify({"error": str(e)}), 404
    store.log_audit(
        "device_revoke",
        "__org__",
        identity.token_label,
        principal_id=identity.principal_id,
        detail=device_id,
    )
    return jsonify({"device": dev}), 200


def _handle_list_all_acl(store: SyncServerV2Store):
    if not _can_read_org_metadata(g.v2_identity):
        return jsonify({"error": _ERR_FORBIDDEN}), 403
    return jsonify({"acl": store.list_all_vault_acl()})


def _handle_list_offboarding(store: SyncServerV2Store):
    if not _can_read_org_metadata(g.v2_identity):
        return jsonify({"error": _ERR_FORBIDDEN}), 403
    return jsonify({"offboarding": store.list_offboarding()})


def _handle_offboard_principal(store: SyncServerV2Store, principal_id: str):
    identity: AuthIdentity = g.v2_identity
    if not _can_manage_org_principals(identity):
        return jsonify({"error": _ERR_FORBIDDEN}), 403
    body = request.get_json(silent=True) or {}
    target = store.get_principal(principal_id)
    if target is not None:
        if target["org_role"] == "owner":
            # Without an active owner nobody could ever recover admin access to this relay.
            return jsonify({"error": "The owner can't be offboarded. Make them a member first."}), 409
        if target["org_role"] == "org_admin" and identity.org_role != "owner":
            return jsonify({"error": "Only the owner can offboard an org admin"}), 403
    vault_ids = body.get("vault_ids")
    sinduk_user_id = str(body.get("sinduk_user_id") or "").strip() or None
    try:
        res = store.offboard_principal(principal_id, vault_ids=vault_ids, sinduk_user_id=sinduk_user_id)
    except LookupError as e:
        return jsonify({"error": str(e)}), 404
    except (ValueError, TransportError) as e:
        return jsonify({"error": str(e)}), 400
    store.log_audit(
        "offboard_start",
        "__org__",
        identity.token_label,
        principal_id=identity.principal_id,
        detail=principal_id,
    )
    store.dispatch_webhooks(
        "principal.offboarded",
        {
            "principal_id": principal_id,
            "name": res.get("name", ""),
            "vault_requests": len(res.get("vault_requests", [])),
            "actor_principal_id": identity.principal_id,
        },
    )
    return jsonify({"offboarding": res}), 200


def _handle_create_vault_request(store: SyncServerV2Store):
    identity: AuthIdentity = g.v2_identity
    if not _can_manage_org_principals(identity):
        return jsonify({"error": _ERR_FORBIDDEN}), 403
    body = request.get_json(silent=True) or {}
    vault_id = str(body.get("vault_id", "")).strip()
    action = str(body.get("action", "")).strip()
    subject_user_id = str(body.get("subject_user_id", "")).strip()
    subject_name = str(body.get("subject_name", "")).strip()
    if not vault_id or not action or not subject_user_id or not subject_name:
        return jsonify({"error": "vault_id, action, subject_user_id, and subject_name are required"}), 400
    try:
        req = store.create_vault_request(
            vault_id=vault_id,
            action=action,
            subject_user_id=subject_user_id,
            subject_name=subject_name,
            requested_by=identity.principal_id or identity.token_label,
            role=str(body.get("role", "viewer")).strip() or "viewer",
            sinduk_id=str(body.get("sinduk_id", "")).strip(),
            safety_code=str(body.get("safety_code", "")).strip(),
        )
    except (ValueError, TransportError) as e:
        return jsonify({"error": str(e)}), 400
    store.log_audit("vault_request_create", vault_id, identity.token_label, detail=f"{action}:{subject_user_id}")
    store.dispatch_webhooks(
        "request.created",
        {
            "vault_id": vault_id,
            "request_id": req["id"],
            "action": action,
            "subject_user_id": subject_user_id,
        },
    )
    return jsonify({"request": req}), 201


def _handle_list_all_requests(store: SyncServerV2Store):
    if not _can_read_org_metadata(g.v2_identity):
        return jsonify({"error": _ERR_FORBIDDEN}), 403
    status = (request.args.get("status") or "").strip() or None
    return jsonify(store.list_all_requests(status=status))


def _handle_list_vault_requests(store: SyncServerV2Store, vault_id: str):
    identity: AuthIdentity = g.v2_identity
    if not (_can_read_org_metadata(identity) or _can_manage_vault_acl(store, vault_id, identity)):
        return jsonify({"error": _ERR_FORBIDDEN}), 403
    status = request.args.get("status")
    rows = store.list_vault_requests(vault_id, status=status)
    for row in rows:
        if row["action"] == "remove_member":
            # Offboarding files requests under the relay principal; a vault knows people by their sdk_ user id
            subject = row["subject_user_id"]
            principal = store.get_principal(subject) or {}
            row["member_user_id"] = principal.get("sinduk_user_id") or (subject if subject.startswith("sdk_") else "")
    return jsonify({"requests": rows})


def _handle_resolve_vault_request(store: SyncServerV2Store, vault_id: str, request_id: str):
    identity: AuthIdentity = g.v2_identity
    if not _can_manage_vault_acl(store, vault_id, identity):
        return jsonify({"error": _ERR_FORBIDDEN}), 403
    body = request.get_json(silent=True) or {}
    status = str(body.get("status", "approved")).strip()
    try:
        req = store.resolve_vault_request(
            vault_id, request_id, status=status, resolved_by=identity.principal_id or identity.token_label
        )
    except (ValueError, TransportError) as e:
        return jsonify({"error": str(e)}), 400
    except LookupError as e:
        return jsonify({"error": str(e)}), 404
    store.log_audit("vault_request_resolve", vault_id, identity.token_label, detail=f"{request_id}:{status}")
    return jsonify({"request": req}), 200


def _handle_complete_offboarding(store: SyncServerV2Store, principal_id: str):
    identity: AuthIdentity = g.v2_identity
    if not _can_manage_org_principals(identity):
        return jsonify({"error": _ERR_FORBIDDEN}), 403
    body = request.get_json(silent=True) or {}
    try:
        res = store.complete_offboarding(principal_id, force=body.get("force") is True)
    except PermissionError as e:
        return jsonify({"error": str(e)}), 409
    except LookupError as e:
        return jsonify({"error": str(e)}), 404
    store.log_audit(
        "offboard_complete",
        "__org__",
        identity.token_label,
        principal_id=identity.principal_id,
        detail=principal_id,
    )
    return jsonify({"offboarding": res}), 200


def _register_org_v2_routes(app: Flask, store: SyncServerV2Store, require_auth) -> None:
    @app.route("/api/v2/org/principals", methods=["GET"])
    @require_auth
    def list_principals_route():
        return _handle_list_principals(store)

    @app.route("/api/v2/org/principals", methods=["POST"])
    @require_auth
    def create_principal_route():
        return _handle_create_principal(store)

    @app.route("/api/v2/org/principals/<principal_id>", methods=["PATCH"])
    @require_auth
    def update_principal_role_route(principal_id: str):
        return _handle_update_principal_role(store, principal_id)

    @app.route("/api/v2/org/principals/<principal_id>/password", methods=["POST"])
    @require_auth
    def set_principal_password_route(principal_id: str):
        return _handle_set_principal_password(store, principal_id)

    @app.route("/api/v2/org/principals/<principal_id>/email", methods=["POST"])
    @require_auth
    def bind_principal_email_route(principal_id: str):
        return _handle_bind_principal_email(store, principal_id)

    @app.route("/api/v2/org/audit", methods=["GET"])
    @require_auth
    def list_audit_route():
        return _handle_list_audit(store)

    @app.route("/api/v2/org/audit/export", methods=["GET"])
    @require_auth
    def export_audit_route():
        return _handle_export_audit(store)

    @app.route("/api/v2/org/tokens", methods=["GET"])
    @require_auth
    def list_tokens_route():
        return _handle_list_tokens(store)

    @app.route("/api/v2/org/tokens", methods=["POST"])
    @require_auth
    def create_token_route():
        return _handle_create_token(store)

    @app.route("/api/v2/org/tokens/<token_id>/revoke", methods=["POST"])
    @app.route("/api/v2/org/tokens/<token_id>", methods=["DELETE"])
    @require_auth
    def revoke_token_route(token_id: str):
        return _handle_revoke_token(store, token_id)

    @app.route("/api/v2/org/webhooks", methods=["GET"])
    @require_auth
    def list_webhooks_route():
        return _handle_list_webhooks(store)

    @app.route("/api/v2/org/webhooks", methods=["POST"])
    @require_auth
    def create_webhook_route():
        return _handle_create_webhook(store)

    @app.route("/api/v2/org/webhooks/<webhook_id>", methods=["DELETE"])
    @require_auth
    def delete_webhook_route(webhook_id: str):
        return _handle_delete_webhook(store, webhook_id)

    @app.route("/api/v2/org/webhooks/<webhook_id>/test", methods=["POST"])
    @require_auth
    def test_webhook_route(webhook_id: str):
        return _handle_test_webhook(store, webhook_id)

    @app.route("/api/v2/org/vaults", methods=["GET"])
    @require_auth
    def list_org_vaults_route():
        return _handle_list_org_vaults(store)

    @app.route("/api/v2/org/sends", methods=["GET"])
    @require_auth
    def list_org_sends_route():
        return _handle_list_org_sends(store)

    @app.route("/api/v2/org/devices", methods=["GET"])
    @require_auth
    def list_devices_route():
        return _handle_list_devices(store)

    @app.route("/api/v2/org/devices", methods=["POST"])
    @require_auth
    def register_device_route():
        return _handle_register_device(store)

    @app.route("/api/v2/org/devices/<device_id>/revoke", methods=["POST"])
    @require_auth
    def revoke_device_route(device_id: str):
        return _handle_revoke_device(store, device_id)

    @app.route("/api/v2/org/acl", methods=["GET"])
    @require_auth
    def list_all_acl_route():
        return _handle_list_all_acl(store)

    @app.route("/api/v2/org/offboarding", methods=["GET"])
    @require_auth
    def list_offboarding_route():
        return _handle_list_offboarding(store)

    @app.route("/api/v2/org/principals/<principal_id>/offboard", methods=["POST"])
    @require_auth
    def offboard_principal_route(principal_id: str):
        return _handle_offboard_principal(store, principal_id)

    @app.route("/api/v2/org/principals/<principal_id>/offboard/complete", methods=["POST"])
    @require_auth
    def complete_offboarding_route(principal_id: str):
        return _handle_complete_offboarding(store, principal_id)

    @app.route("/api/v2/org/requests", methods=["GET"])
    @require_auth
    def list_all_requests_route():
        return _handle_list_all_requests(store)

    @app.route("/api/v2/org/requests", methods=["POST"])
    @require_auth
    def create_vault_request_route():
        return _handle_create_vault_request(store)

    @app.route("/api/v2/vaults/<path:vault_id>/requests", methods=["GET"])
    @require_auth
    def list_vault_requests_route(vault_id: str):
        return _handle_list_vault_requests(store, vault_id)

    @app.route("/api/v2/vaults/<path:vault_id>/requests/<request_id>/resolve", methods=["POST"])
    @require_auth
    def resolve_vault_request_route(vault_id: str, request_id: str):
        return _handle_resolve_vault_request(store, vault_id, request_id)

    @app.route("/admin", methods=["GET"])
    @app.route("/admin/", methods=["GET"])
    def relay_admin_console():
        from .server_console import ADMIN_CONSOLE_HTML
        from .web.csp import CONTENT_SECURITY_POLICY

        headers = {"Content-Security-Policy": CONTENT_SECURITY_POLICY, "X-Content-Type-Options": "nosniff"}
        return Response(ADMIN_CONSOLE_HTML, status=200, mimetype=_MIME_HTML, headers=headers)

    @app.route("/admin/assets/<path:name>", methods=["GET"])
    def relay_admin_asset(name: str):
        from .server_console import ADMIN_ASSETS, ADMIN_ASSETS_DIR

        if name not in ADMIN_ASSETS:
            return jsonify({"error": "Not found"}), 404
        return send_from_directory(ADMIN_ASSETS_DIR, name)


def _handle_create_send(store: SyncServerV2Store):
    identity: AuthIdentity = g.v2_identity
    if identity.org_role == "auditor":
        return jsonify({"error": _ERR_FORBIDDEN}), 403
    body = request.get_json(silent=True) or {}
    ciphertext = str(body.get("ciphertext") or "")
    nonce = str(body.get("nonce") or "")
    try:
        ttl_seconds = int(body.get("ttl_seconds", 86400))
        max_views = int(body.get("max_views", 1))
        created = store.create_ephemeral_send(
            ciphertext=ciphertext,
            nonce=nonce,
            ttl_seconds=ttl_seconds,
            max_views=max_views,
            created_by=identity.principal_id or identity.token_label,
        )
    except (TypeError, ValueError) as e:
        return jsonify({"error": str(e)}), 400
    store.log_audit("send.create", _ORG_AUDIT_VAULT, identity.token_label, identity.principal_id, created["id"])
    return jsonify(created), 201


def _handle_consume_send(store: SyncServerV2Store, send_id: str):
    item = store.consume_ephemeral_send(send_id)
    if item is None:
        return jsonify({"error": "Send not found, expired, or already burned"}), 404
    store.log_audit("send.consume", _ORG_AUDIT_VAULT, "recipient", detail=send_id)
    return jsonify(item), 200


def _handle_delete_send(store: SyncServerV2Store, send_id: str):
    identity: AuthIdentity = g.v2_identity
    actor = identity.principal_id or identity.token_label
    is_admin = identity.org_role in ("owner", "org_admin")
    if not store.delete_ephemeral_send(send_id, actor=actor, is_admin=is_admin):
        return jsonify({"error": "Send not found or forbidden"}), 404
    store.log_audit("send.delete", _ORG_AUDIT_VAULT, identity.token_label, identity.principal_id, send_id)
    return jsonify({"status": "deleted", "id": send_id}), 200


def _register_sends_v2_routes(app: Flask, store: SyncServerV2Store, require_auth) -> None:
    @app.route("/api/v2/sends", methods=["POST"])
    @require_auth
    def create_send_v2():
        return _handle_create_send(store)

    @app.route("/api/v2/sends/<send_id>", methods=["GET"])
    def get_send_v2(send_id: str):
        return _handle_consume_send(store, send_id)

    @app.route("/api/v2/sends/<send_id>", methods=["DELETE"])
    @require_auth
    def delete_send_v2(send_id: str):
        return _handle_delete_send(store, send_id)

    @app.route("/send/<send_id>", methods=["GET"])
    def view_send_page(send_id: str):
        from .server_console import SEND_VIEW_HTML
        from .web.csp import CONTENT_SECURITY_POLICY

        headers = {"Content-Security-Policy": CONTENT_SECURITY_POLICY, "X-Content-Type-Options": "nosniff"}
        return Response(SEND_VIEW_HTML, status=200, mimetype=_MIME_HTML, headers=headers)

    @app.route("/send/assets/<path:name>", methods=["GET"])
    def send_view_asset(name: str):
        from .server_console import ADMIN_ASSETS_DIR, SEND_ASSETS

        if name not in SEND_ASSETS:
            return jsonify({"error": "Not found"}), 404
        return send_from_directory(ADMIN_ASSETS_DIR, name)


def _auth_html_page(title: str, body_html: str, status: int = 200) -> Response:
    from .web.csp import CONTENT_SECURITY_POLICY

    page = (
        "<!doctype html><html lang='en'><head><meta charset='utf-8'/>"
        "<meta name='viewport' content='width=device-width,initial-scale=1'/>"
        f"<title>{html.escape(title)}</title>"
        "<style>"
        "body{font-family:system-ui,sans-serif;background:#0e1217;color:#eef2f7;"
        "display:grid;place-items:center;min-height:100vh;margin:0;padding:1.5rem}"
        ".box{max-width:440px;width:100%;background:#171d25;border:1px solid #2b3441;"
        "border-radius:12px;padding:1.5rem}"
        "h1{margin:0 0 .5rem;font-size:1.25rem}"
        "p{color:#b7c2cf;line-height:1.5}"
        "input,button{width:100%;box-sizing:border-box;padding:.65rem .8rem;border-radius:8px;font:inherit}"
        "input{background:#0e1217;color:#eef2f7;border:1px solid #394454;margin:.75rem 0}"
        "button{background:#3ecf8e;color:#08120d;border:0;font-weight:700;cursor:pointer}"
        "</style></head><body>"
        f"<div class='box'>{body_html}</div></body></html>"
    )
    return Response(
        page,
        status=status,
        mimetype=_MIME_HTML,
        headers={"Content-Security-Policy": CONTENT_SECURITY_POLICY, "X-Content-Type-Options": "nosniff"},
    )


def _resolve_oidc_redirect_uri(settings: AuthSettings) -> str:
    if settings.oidc_redirect_uri:
        return settings.oidc_redirect_uri
    base = settings.public_url or request.url_root.rstrip("/")
    return f"{base}/api/v2/auth/oidc/callback"


def _append_query_params(url: str, params: dict[str, str]) -> str:
    parsed = urllib.parse.urlparse(url)
    existing = urllib.parse.parse_qsl(parsed.query, keep_blank_values=True)
    merged = existing + list(params.items())
    return urllib.parse.urlunparse(parsed._replace(query=urllib.parse.urlencode(merged)))


def _handle_password_login(store: SyncServerV2Store, settings: AuthSettings, throttle: RelayLoginThrottle):
    if not settings.password_enabled:
        return jsonify({"error": "Password login is disabled on this relay"}), 403
    data = request.get_json(silent=True) or {}
    identifier = str(data.get("identifier") or data.get("email") or data.get("username") or "").strip()
    password = str(data.get("password") or "")
    if not identifier or not password:
        return jsonify({"error": "Email/username and password are required"}), 400

    remote_ip = _resolve_client_ip() or "unknown"
    ip_key = f"ip:{remote_ip}:{identifier.lower()}"
    acct_key = f"acct:{identifier.lower()}"
    wait = max(throttle.try_after(ip_key), throttle.try_after(acct_key))
    if wait:
        resp = jsonify({"error": f"Too many login attempts. Try again in {wait}s.", "retry_after": wait})
        resp.headers["Retry-After"] = str(wait)
        return resp, 429

    record = store.get_principal_auth_by_identifier(identifier)
    if not record or not record.get("password_hash"):
        dummy_password_verify(password)
        throttle.failed(ip_key)
        throttle.failed(acct_key)
        store.log_audit(_AUDIT_LOGIN_FAILED, _ORG_AUDIT_VAULT, identifier, detail="unknown_or_no_password")
        return jsonify({"error": "Invalid credentials"}), 401

    principal = record["principal"]
    if not principal.get("active") or principal.get("kind") != "person":
        dummy_password_verify(password)
        throttle.failed(ip_key)
        throttle.failed(acct_key)
        store.log_audit(_AUDIT_LOGIN_FAILED, _ORG_AUDIT_VAULT, identifier, principal["id"], "inactive_principal")
        return jsonify({"error": _ERR_DEACTIVATED}), 403

    if not verify_password(password, record["password_hash"]):
        throttle.failed(ip_key)
        throttle.failed(acct_key)
        store.log_audit(_AUDIT_LOGIN_FAILED, _ORG_AUDIT_VAULT, identifier, principal["id"], "bad_password")
        return jsonify({"error": "Invalid credentials"}), 401

    throttle.succeeded(ip_key)
    throttle.succeeded(acct_key)
    label = f"password:{principal.get('email') or principal['name']}"
    issued = store.issue_session_token(
        principal["id"],
        label=label,
        ttl_seconds=settings.token_ttl_seconds,
        auth_method="password",
    )
    store.log_audit(_AUDIT_LOGIN_PW, _ORG_AUDIT_VAULT, label, principal["id"])
    return (
        jsonify(
            {
                "token": issued["token"],
                "token_type": "Bearer",
                "expires_at": issued["expires_at"],
                "auth_method": "password",
                "principal": principal,
            }
        ),
        200,
    )


def _handle_oidc_start(store: SyncServerV2Store, settings: AuthSettings, oidc_client: OIDCClient):
    if not settings.oidc_enabled:
        return jsonify({"error": _ERR_OIDC_DISABLED}), 404
    cli_callback = (request.args.get("cli_callback") or "").strip()
    if cli_callback and not is_safe_cli_callback(cli_callback):
        return jsonify({"error": "Invalid cli_callback URL (must be http://127.0.0.1:<port>/...)"}), 400

    user_code = (request.args.get("user_code") or "").strip().upper()
    device_code = ""
    if user_code:
        dev = store.get_oidc_device_by_user_code(user_code)
        if dev is None or dev["status"] != "pending":
            return _auth_html_page(
                "Invalid or Expired Code",
                "<h1>Code invalid or expired</h1><p>Return to your terminal and run "
                "<code>sinduk login --sso --device</code> again.</p>",
                status=400,
            )
        device_code = dev["device_code"]

    state = secrets.token_urlsafe(24)
    nonce = secrets.token_urlsafe(24)
    verifier, challenge = build_pkce_pair()
    redirect_uri = _resolve_oidc_redirect_uri(settings)
    store.create_oidc_state(
        state=state,
        code_verifier=verifier,
        nonce=nonce,
        redirect_uri=redirect_uri,
        cli_callback=cli_callback,
        device_code=device_code,
    )
    try:
        auth_url = oidc_client.build_authorization_url(state, nonce, challenge, redirect_uri)
    except Exception as exc:
        logger.warning("OIDC discovery failed: %s", exc)
        return jsonify({"error": "OIDC provider unavailable"}), 502
    return redirect(auth_url, code=302)


def _exchange_oidc_callback_claims(
    store: SyncServerV2Store, settings: AuthSettings, oidc_client: OIDCClient, code: str, state_row: dict
) -> dict:
    tokens = oidc_client.exchange_code(code, state_row["code_verifier"], state_row["redirect_uri"])
    id_token = str(tokens.get("id_token") or "")
    if not id_token:
        raise ValueError("OIDC token response did not include an id_token")
    claims = oidc_client.verify_id_token(id_token, expected_nonce=state_row["nonce"])
    return store.resolve_or_bind_oidc_principal(
        issuer=str(claims.get("iss") or settings.oidc_issuer),
        subject=str(claims["sub"]),
        email=str(claims.get("email") or ""),
        email_verified=bool(claims.get("email_verified")),
        display_name=str(claims.get("name") or ""),
        owner_email=settings.owner_email,
        admin_emails=settings.admin_emails,
    )


def _finish_oidc_device_flow(store: SyncServerV2Store, state_row: dict, principal: dict):
    approved = store.approve_oidc_device_code(state_row["device_code"], principal["id"])
    if not approved:
        return _auth_html_page("Code Expired", "<h1>Device code expired</h1><p>Please run login again.</p>", 400)
    who_html = html.escape(principal.get("email") or principal["name"])
    return _auth_html_page(
        "Signed In",
        f"<h1>Signed in to Sinduk</h1><p>Authenticated as <strong>{who_html}</strong>. "
        "You can close this tab and return to your terminal.</p>",
    )


def _handle_oidc_callback(store: SyncServerV2Store, settings: AuthSettings, oidc_client: OIDCClient):
    if not settings.oidc_enabled:
        return jsonify({"error": _ERR_OIDC_DISABLED}), 404
    if request.args.get("error"):
        err_desc = request.args.get("error_description") or request.args.get("error") or "Sign-in cancelled"
        return _auth_html_page("SSO Sign-In Failed", f"<h1>Sign-in failed</h1><p>{html.escape(err_desc)}</p>", 400)

    code = (request.args.get("code") or "").strip()
    state = (request.args.get("state") or "").strip()
    if not code or not state:
        return jsonify({"error": "Missing OIDC code or state"}), 400
    state_row = store.pop_oidc_state(state)
    if state_row is None:
        return _auth_html_page(
            "Session Expired",
            "<h1>Login session expired</h1><p>Please restart sign-in from the console or CLI.</p>",
            400,
        )

    try:
        principal = _exchange_oidc_callback_claims(store, settings, oidc_client, code, state_row)
    except PermissionError as exc:
        store.log_audit("auth.login.oidc.denied", _ORG_AUDIT_VAULT, "oidc", detail=str(exc))
        return _auth_html_page("Access Denied", f"<h1>Access denied</h1><p>{html.escape(str(exc))}</p>", 403)
    except Exception as exc:
        logger.warning("OIDC callback failed: %s", exc)
        return _auth_html_page("SSO Failed", f"<h1>SSO verification failed</h1><p>{html.escape(str(exc))}</p>", 400)

    label = f"oidc:{principal.get('email') or principal['name']}"
    store.log_audit("auth.login.oidc", _ORG_AUDIT_VAULT, label, principal["id"])

    if state_row.get("device_code"):
        return _finish_oidc_device_flow(store, state_row, principal)

    exchange_code = secrets.token_urlsafe(32)
    store.create_oidc_exchange_code(exchange_code, principal["id"], "oidc", label, ttl_seconds=60)
    cli_cb = state_row.get("cli_callback") or ""
    target_url = cli_cb or "/admin"
    param_key = "code" if cli_cb else "oidc_code"
    return redirect(_append_query_params(target_url, {param_key: exchange_code}), code=302)


def _handle_oidc_exchange(store: SyncServerV2Store, settings: AuthSettings):
    data = request.get_json(silent=True) or {}
    code = str(data.get("code") or "").strip()
    if not code:
        return jsonify({"error": "Exchange code is required"}), 400
    row = store.consume_oidc_exchange_code(code)
    if row is None:
        return jsonify({"error": "Invalid or expired exchange code"}), 400
    try:
        principal = store.get_principal(row["principal_id"])
        if principal is None or not principal["active"]:
            return jsonify({"error": _ERR_DEACTIVATED}), 403
        issued = store.issue_session_token(
            row["principal_id"],
            label=row["label"],
            ttl_seconds=settings.token_ttl_seconds,
            auth_method=row["auth_method"],
        )
    except LookupError as exc:
        return jsonify({"error": str(exc)}), 404
    return (
        jsonify(
            {
                "token": issued["token"],
                "token_type": "Bearer",
                "expires_at": issued["expires_at"],
                "auth_method": row["auth_method"],
                "principal": principal,
            }
        ),
        200,
    )


def _handle_oidc_device_start(store: SyncServerV2Store, settings: AuthSettings):
    if not settings.oidc_enabled:
        return jsonify({"error": _ERR_OIDC_DISABLED}), 404
    device_code = secrets.token_urlsafe(32)
    alphabet = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789"
    raw_u = "".join(secrets.choice(alphabet) for _ in range(8))
    user_code = f"{raw_u[:4]}-{raw_u[4:]}"
    created = store.create_oidc_device_code(device_code, user_code)
    base = settings.public_url or request.url_root.rstrip("/")
    verification_uri = f"{base}/api/v2/auth/oidc/device"
    return (
        jsonify(
            {
                **created,
                "verification_uri": verification_uri,
                "verification_uri_complete": _append_query_params(verification_uri, {"user_code": user_code}),
            }
        ),
        200,
    )


def _handle_oidc_device_page(settings: AuthSettings):
    if not settings.oidc_enabled:
        return _auth_html_page("SSO Not Configured", "<h1>SSO is not configured on this relay.</h1>", 404)
    prefill = (request.args.get("user_code") or "").strip().upper()
    return _auth_html_page(
        "Sinduk CLI Sign-In",
        "<h1>Authorize Sinduk CLI</h1>"
        "<p>Confirm the code shown in your terminal, then continue with Google/SSO.</p>"
        "<form method='GET' action='/api/v2/auth/oidc/start'>"
        f"<input name='user_code' value='{html.escape(prefill)}' placeholder='XXXX-XXXX' required autocomplete='off'/>"
        f"<button type='submit'>{html.escape(settings.oidc_provider_label)}</button>"
        "</form>",
    )


def _handle_oidc_device_token(store: SyncServerV2Store, settings: AuthSettings):
    data = request.get_json(silent=True) or {}
    device_code = str(data.get("device_code") or "").strip()
    if not device_code:
        return jsonify({"error": "device_code is required"}), 400
    row = store.poll_oidc_device_code(device_code)
    if row is None:
        return jsonify({"error": "invalid_grant"}), 400
    if row["status"] == "expired":
        return jsonify({"error": "expired_token"}), 400
    if row["status"] != "approved":
        return jsonify({"error": "authorization_pending"}), 400

    principal = store.get_principal(row["principal_id"])
    if principal is None or not principal["active"]:
        return jsonify({"error": _ERR_DEACTIVATED}), 403
    label = f"oidc:{principal.get('email') or principal['name']}"
    issued = store.issue_session_token(
        principal["id"],
        label=label,
        ttl_seconds=settings.token_ttl_seconds,
        auth_method="oidc",
    )
    return (
        jsonify(
            {
                "token": issued["token"],
                "token_type": "Bearer",
                "expires_at": issued["expires_at"],
                "auth_method": "oidc",
                "principal": principal,
            }
        ),
        200,
    )


def _register_auth_v2_routes(
    app: Flask,
    store: SyncServerV2Store,
    require_auth,
    settings: AuthSettings,
    oidc_client: OIDCClient,
    login_throttle: RelayLoginThrottle,
) -> None:
    @app.route("/api/v2/auth/methods", methods=["GET"])
    def auth_methods_v2():
        return jsonify(
            {
                "token": "token" in settings.auth_modes,
                "password": settings.password_enabled,
                "oidc": {
                    "enabled": settings.oidc_enabled,
                    "provider": settings.oidc_provider_name if settings.oidc_enabled else None,
                    "label": settings.oidc_provider_label if settings.oidc_enabled else None,
                    "issuer": settings.oidc_issuer if settings.oidc_enabled else None,
                    "device_flow": settings.oidc_enabled,
                },
                "github_actions": bool(settings.public_url),
            }
        )

    @app.route("/api/v2/auth/verify", methods=["GET"])
    @require_auth
    def verify_v2():
        identity: AuthIdentity = g.v2_identity
        return jsonify(
            {
                "valid": True,
                "principal_id": identity.principal_id,
                "kind": identity.kind,
                "name": identity.name,
                "org_role": identity.org_role,
                "label": identity.token_label,
                "email": identity.email,
                "auth_method": identity.auth_method,
                "expires_at": identity.expires_at,
            }
        )

    @app.route("/api/v2/auth/login", methods=["POST"])
    def login_v2():
        return _handle_password_login(store, settings, login_throttle)

    @app.route("/api/v2/auth/logout", methods=["POST"])
    @require_auth
    def logout_v2():
        identity: AuthIdentity = g.v2_identity
        store.revoke_token_by_hash(identity.token_hash)
        store.log_audit("auth.logout", "_org", identity.token_label, identity.principal_id)
        return jsonify({"status": "ok"}), 200

    @app.route("/api/v2/auth/oidc/start", methods=["GET"])
    def oidc_start_v2():
        return _handle_oidc_start(store, settings, oidc_client)

    @app.route("/api/v2/auth/oidc/callback", methods=["GET"])
    def oidc_callback_v2():
        return _handle_oidc_callback(store, settings, oidc_client)

    @app.route("/api/v2/auth/oidc/exchange", methods=["POST"])
    def oidc_exchange_v2():
        return _handle_oidc_exchange(store, settings)

    @app.route("/api/v2/auth/oidc/device/start", methods=["POST"])
    def oidc_device_start_v2():
        return _handle_oidc_device_start(store, settings)

    @app.route("/api/v2/auth/oidc/device", methods=["GET"])
    def oidc_device_page_v2():
        return _handle_oidc_device_page(settings)

    @app.route("/api/v2/auth/oidc/device/token", methods=["POST"])
    def oidc_device_token_v2():
        return _handle_oidc_device_token(store, settings)


def register_v2_routes(
    app: Flask,
    db,
    auth_provider: AuthProvider | None = None,
    meta_store: MetaStore | None = None,
    blob_store: BlobStore | None = None,
    rate_limiter: PrincipalRateLimiter | None = None,
    auth_settings: AuthSettings | None = None,
    oidc_client: OIDCClient | None = None,
    login_throttle: RelayLoginThrottle | None = None,
) -> SyncServerV2Store:
    """Register Relay /api/v2 endpoints on the given Flask app and return the v2 store."""
    store = SyncServerV2Store(db, meta_store=meta_store, blob_store=blob_store)
    settings = auth_settings or auth_settings_from_env()
    store.ensure_env_owner(settings)
    client = oidc_client or OIDCClient(settings)
    throttle = login_throttle or RelayLoginThrottle()
    provider = auth_provider or BearerTokenAuthProvider(db)
    limiter = rate_limiter or _rate_limiter_from_env()
    require_auth = _build_require_v2_auth(provider, limiter)

    @app.route("/api/v2/health", methods=["GET"])
    def health_v2():
        return jsonify({"status": "ok", "service": "sinduk-sync-server", "api": "v2"})

    _register_auth_v2_routes(app, store, require_auth, settings, client, throttle)
    _register_bundle_v2_routes(app, store, require_auth)
    _register_acl_v2_routes(app, store, require_auth)
    _register_invite_v2_routes(app, store, require_auth)
    _register_org_v2_routes(app, store, require_auth)
    from .server_invites import register_org_invite_routes  # uses the helpers above

    register_org_invite_routes(app, store, require_auth, settings)
    from .server_github import register_github_routes

    register_github_routes(app, store, require_auth, settings)
    _register_sends_v2_routes(app, store, require_auth)
    return store
