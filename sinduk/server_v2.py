"""Relay v2 server store, pluggable auth, rate limiting, and /api/v2 routes."""

from __future__ import annotations

import hashlib
import hmac
import os
import sqlite3
import threading
import time
from collections import defaultdict, deque
from dataclasses import dataclass
from functools import wraps
from typing import Protocol

from flask import Flask, Response, g, has_request_context, jsonify, request, send_from_directory

from .core.offboarding import bundle_genesis_hash, removal_verified
from .core.transport import TransportError, validate_vault_id
from .log import get_logger
from .server_storage import (
    ACL_PERMS,
    ORG_ROLES,
    PRINCIPAL_KINDS,
    BlobStore,
    ConflictError,
    FormatError,
    MetaStore,
    SQLiteBlobStore,
    SQLiteMetaStore,
    inspect_bundle_v2_seq,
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
_DEFAULT_RATE_LIMIT_MAX = 120
_DEFAULT_RATE_LIMIT_WINDOW = 60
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
        candidate_hash = hashlib.sha256(token.encode("utf-8")).hexdigest()
        with self.db._get_conn() as conn:
            conn.row_factory = sqlite3.Row
            rows = conn.execute("""
                SELECT t.token_hash, t.name AS token_label, t.principal_id,
                       p.kind, p.name, p.org_role, p.active AS principal_active
                FROM tokens t
                LEFT JOIN principals p ON p.id = t.principal_id
                LEFT JOIN devices d ON d.id = t.device_id
                WHERE t.active = 1
                  AND (t.device_id IS NULL OR d.status = 'active')
                """).fetchall()

        matched = None
        for row in rows:
            if hmac.compare_digest(candidate_hash, row["token_hash"]):
                matched = row
        if matched is None:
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
        )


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

    def bootstrap_owner(self, name: str, token_label: str | None = None) -> dict:
        return self.meta.bootstrap_owner(name=name, token_label=token_label)

    def recover_owner_token(self, token_label: str | None = None) -> dict:
        return self.meta.recover_owner_token(token_label=token_label)

    def create_principal(
        self,
        kind: str,
        name: str,
        org_role: str,
        issue_token: bool = True,
        token_label: str | None = None,
    ) -> dict:
        return self.meta.create_principal(kind, name, org_role, issue_token=issue_token, token_label=token_label)

    def list_principals(self) -> list[dict]:
        return self.meta.list_principals()

    def get_principal(self, principal_id: str) -> dict | None:
        return self.meta.get_principal(principal_id)

    def set_org_role(self, principal_id: str, org_role: str) -> dict:
        return self.meta.set_org_role(principal_id, org_role)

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
        resolved_ip = ip if ip is not None else ((request.remote_addr or "") if has_request_context() else "")
        self.meta.log_audit(action, vault_name, token_label, principal_id=principal_id, detail=detail, ip=resolved_ip)

    def list_audit(self, limit: int = 100) -> list[dict]:
        return self.meta.list_audit(limit=limit)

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
    return jsonify({"request": req_doc}), 201


def _handle_list_join_requests(store: SyncServerV2Store, vault_id: str):
    safe_vault, err = _validate_vault_or_error(vault_id)
    if err is not None or safe_vault is None:
        return err

    identity: AuthIdentity = g.v2_identity
    if not _can_manage_vault_acl(store, safe_vault, identity):
        return jsonify({"error": _ERR_FORBIDDEN}), 403

    status_filter = request.args.get("status")
    return jsonify({"vault_id": safe_vault, "requests": store.list_join_requests(safe_vault, status=status_filter)})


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
    @app.route("/api/v2/vaults/<vault_id>/invites", methods=["POST"])
    @require_auth
    def create_invite_route(vault_id: str):
        return _handle_create_invite(store, vault_id)

    @app.route("/api/v2/vaults/<vault_id>/join-requests", methods=["POST"])
    def submit_join_request_route(vault_id: str):
        return _handle_submit_join_request(store, vault_id)

    @app.route("/api/v2/vaults/<vault_id>/join-requests", methods=["GET"])
    @require_auth
    def list_join_requests_route(vault_id: str):
        return _handle_list_join_requests(store, vault_id)

    @app.route("/api/v2/vaults/<vault_id>/join-requests/<request_id>/resolve", methods=["POST"])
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
    if org_role in ("owner", "org_admin") and identity.org_role != "owner":
        return jsonify({"error": _ERR_OWNER_ONLY_ROLE}), 403

    try:
        created = store.create_principal(kind=kind, name=name, org_role=org_role, issue_token=True)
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


def _handle_update_principal_role(store: SyncServerV2Store, principal_id: str):
    identity: AuthIdentity = g.v2_identity
    if not _can_manage_org_principals(identity):
        return jsonify({"error": _ERR_FORBIDDEN}), 403

    data = request.get_json(silent=True) or {}
    org_role = str(data.get("org_role", "")).strip()
    if org_role in ("owner", "org_admin") and identity.org_role != "owner":
        return jsonify({"error": _ERR_OWNER_ONLY_ROLE}), 403
    target = store.get_principal(principal_id)
    if target is not None and target["org_role"] in ("owner", "org_admin") and identity.org_role != "owner":
        return jsonify({"error": "Only the owner can change an owner's or org admin's role"}), 403
    if target is not None and target["org_role"] == "owner" and org_role != "owner":
        owners = [p for p in store.list_principals() if p["org_role"] == "owner" and p["active"]]
        if [p["id"] for p in owners] == [principal_id]:
            return jsonify({"error": "This is the only owner. Make someone else an owner first."}), 409

    try:
        updated = store.set_org_role(principal_id, org_role)
    except (ValueError, TransportError) as e:
        return jsonify({"error": str(e)}), 400
    except LookupError as e:
        return jsonify({"error": str(e)}), 404

    store.log_audit(
        "org.principal.role",
        "_org",
        identity.token_label,
        identity.principal_id,
        f"{principal_id}:{org_role}",
    )
    return jsonify({"principal": updated}), 200


def _handle_list_audit(store: SyncServerV2Store):
    identity: AuthIdentity = g.v2_identity
    if not _can_read_org_metadata(identity):
        return jsonify({"error": _ERR_FORBIDDEN}), 403
    raw_limit = request.args.get("limit", "100")
    limit = int(raw_limit) if raw_limit.isdigit() else 100
    return jsonify({"audit": store.list_audit(limit=limit)})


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
    return jsonify({"request": req}), 201


def _handle_list_vault_requests(store: SyncServerV2Store, vault_id: str):
    identity: AuthIdentity = g.v2_identity
    if not (_can_read_org_metadata(identity) or _can_manage_vault_acl(store, vault_id, identity)):
        return jsonify({"error": _ERR_FORBIDDEN}), 403
    status = request.args.get("status")
    return jsonify({"requests": store.list_vault_requests(vault_id, status=status)})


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

    @app.route("/api/v2/org/audit", methods=["GET"])
    @require_auth
    def list_audit_route():
        return _handle_list_audit(store)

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
        return Response(ADMIN_CONSOLE_HTML, status=200, mimetype="text/html", headers=headers)

    @app.route("/admin/assets/<path:name>", methods=["GET"])
    def relay_admin_asset(name: str):
        from .server_console import ADMIN_ASSETS, ADMIN_ASSETS_DIR

        if name not in ADMIN_ASSETS:
            return jsonify({"error": "Not found"}), 404
        return send_from_directory(ADMIN_ASSETS_DIR, name)


def register_v2_routes(
    app: Flask,
    db,
    auth_provider: AuthProvider | None = None,
    meta_store: MetaStore | None = None,
    blob_store: BlobStore | None = None,
    rate_limiter: PrincipalRateLimiter | None = None,
) -> SyncServerV2Store:
    """Register Relay /api/v2 endpoints on the given Flask app and return the v2 store."""
    store = SyncServerV2Store(db, meta_store=meta_store, blob_store=blob_store)
    provider = auth_provider or BearerTokenAuthProvider(db)
    limiter = rate_limiter or _rate_limiter_from_env()
    require_auth = _build_require_v2_auth(provider, limiter)

    @app.route("/api/v2/health", methods=["GET"])
    def health_v2():
        return jsonify({"status": "ok", "service": "sinduk-sync-server", "api": "v2"})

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
            }
        )

    _register_bundle_v2_routes(app, store, require_auth)
    _register_acl_v2_routes(app, store, require_auth)
    _register_invite_v2_routes(app, store, require_auth)
    _register_org_v2_routes(app, store, require_auth)
    return store
