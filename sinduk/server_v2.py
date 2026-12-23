"""Relay v2 server store, pluggable auth, org principals, vault ACLs, and /api/v2 routes."""

from __future__ import annotations

import hashlib
import hmac
import secrets
import sqlite3
import time
import uuid
from contextlib import contextmanager
from dataclasses import dataclass
from functools import wraps
from typing import Protocol

from flask import Flask, Response, g, jsonify, request

from .core.transport import TransportError, validate_vault_id

PRINCIPAL_KINDS = ("person", "machine")
ORG_ROLES = ("owner", "org_admin", "member", "auditor", "machine")
ACL_PERMS = ("read", "write", "owner")

_ERR_INVALID_VAULT_ID = "Invalid vault_id"
_ERR_VAULT_NOT_FOUND = "Vault not found"
_ERR_FORBIDDEN = "Forbidden"
_ERR_OWNER_ONLY_ROLE = "Only org owner can assign owner or org_admin"


class ConflictError(Exception):
    """Raised on ETag / If-None-Match conditional write conflict."""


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
                WHERE t.active = 1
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


class SyncServerV2Store:
    """SQLite store for Relay v2 org principals, vault ACLs, versioned bundles, and audit logs."""

    def __init__(self, db) -> None:
        self.db = db
        self.init_schema()

    @contextmanager
    def _conn(self):
        with self.db._get_conn() as conn:
            conn.row_factory = sqlite3.Row
            yield conn

    def init_schema(self) -> None:
        """Ensure v2 tables and columns exist without breaking v1 schema."""
        with self._conn() as conn:
            token_cols = {r[1] for r in conn.execute("PRAGMA table_info(tokens)").fetchall()}
            if "principal_id" not in token_cols:
                conn.execute("ALTER TABLE tokens ADD COLUMN principal_id TEXT")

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
                    updated_by TEXT,
                    updated_at INTEGER NOT NULL
                )
                """)
            conn.commit()

    def _issue_token_for_principal(self, conn, principal_id: str, label: str, role: str = "member") -> str:
        raw_token = f"sinduk_tok_{secrets.token_urlsafe(32)}"
        token_hash = hashlib.sha256(raw_token.encode("utf-8")).hexdigest()
        token_id = uuid.uuid4().hex[:8]
        conn.execute(
            """
            INSERT INTO tokens (id, name, token_hash, role, created_at, active, principal_id)
            VALUES (?, ?, ?, ?, ?, 1, ?)
            """,
            (token_id, label, token_hash, role, int(time.time()), principal_id),
        )
        return raw_token

    def bootstrap_owner(self, name: str, token_label: str | None = None) -> dict:
        """Bootstrap the first active org owner principal and issue its bearer token."""
        resolved_label = token_label or "bootstrap-owner"
        clean_name = (name or "").strip()
        if not clean_name:
            raise ValueError("Owner name is required")

        with self._conn() as conn:
            existing = conn.execute(
                "SELECT id FROM principals WHERE org_role = 'owner' AND active = 1 LIMIT 1"
            ).fetchone()
            if existing is not None:
                raise ValueError("An active org owner already exists")

            principal_id = str(uuid.uuid4())
            now = int(time.time())
            conn.execute(
                """
                INSERT INTO principals (id, kind, name, org_role, active, created_at)
                VALUES (?, 'person', ?, 'owner', 1, ?)
                """,
                (principal_id, clean_name, now),
            )
            raw_token = self._issue_token_for_principal(conn, principal_id, resolved_label)
            conn.commit()

        return {
            "principal": {
                "id": principal_id,
                "kind": "person",
                "name": clean_name,
                "org_role": "owner",
                "active": True,
                "created_at": now,
            },
            "token": raw_token,
        }

    def create_principal(
        self,
        kind: str,
        name: str,
        org_role: str,
        issue_token: bool = True,
        token_label: str | None = None,
    ) -> dict:
        """Create a person or machine principal in the organization."""
        if kind not in PRINCIPAL_KINDS:
            raise ValueError(f"Invalid principal kind: {kind!r}")
        if org_role not in ORG_ROLES:
            raise ValueError(f"Invalid org_role: {org_role!r}")
        if kind == "machine" and org_role != "machine":
            raise ValueError("Machine principals must use org_role='machine'")
        clean_name = (name or "").strip()
        if not clean_name:
            raise ValueError("Principal name is required")

        principal_id = str(uuid.uuid4())
        now = int(time.time())
        raw_token: str | None = None

        with self._conn() as conn:
            conn.execute(
                """
                INSERT INTO principals (id, kind, name, org_role, active, created_at)
                VALUES (?, ?, ?, ?, 1, ?)
                """,
                (principal_id, kind, clean_name, org_role, now),
            )
            if issue_token:
                label = token_label or f"{kind}:{clean_name}"
                raw_token = self._issue_token_for_principal(conn, principal_id, label)
            conn.commit()

        result: dict = {
            "principal": {
                "id": principal_id,
                "kind": kind,
                "name": clean_name,
                "org_role": org_role,
                "active": True,
                "created_at": now,
            }
        }
        if raw_token is not None:
            result["token"] = raw_token
        return result

    def list_principals(self) -> list[dict]:
        """List all principals in creation order."""
        with self._conn() as conn:
            rows = conn.execute(
                "SELECT id, kind, name, org_role, active, created_at FROM principals ORDER BY created_at ASC"
            ).fetchall()
            return [
                {
                    "id": r["id"],
                    "kind": r["kind"],
                    "name": r["name"],
                    "org_role": r["org_role"],
                    "active": bool(r["active"]),
                    "created_at": r["created_at"],
                }
                for r in rows
            ]

    def get_principal(self, principal_id: str) -> dict | None:
        """Fetch a single principal by ID."""
        with self._conn() as conn:
            r = conn.execute(
                "SELECT id, kind, name, org_role, active, created_at FROM principals WHERE id = ?",
                (principal_id,),
            ).fetchone()
            if r is None:
                return None
            return {
                "id": r["id"],
                "kind": r["kind"],
                "name": r["name"],
                "org_role": r["org_role"],
                "active": bool(r["active"]),
                "created_at": r["created_at"],
            }

    def set_org_role(self, principal_id: str, org_role: str) -> dict:
        """Update the org role of an existing principal."""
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

    def grant_vault_acl(self, vault_id: str, principal_id: str, perm: str) -> dict:
        """Grant or update a principal's ACL permission for a vault_id."""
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
        """Revoke a principal's ACL entry on a vault."""
        safe_vault = validate_vault_id(vault_id)
        with self._conn() as conn:
            cur = conn.execute(
                "DELETE FROM vault_acl WHERE vault_id = ? AND principal_id = ?",
                (safe_vault, principal_id),
            )
            conn.commit()
            return cur.rowcount > 0

    def get_vault_acl_perm(self, vault_id: str, principal_id: str | None) -> str | None:
        """Return the principal's ACL permission for vault_id, or None if absent."""
        if not principal_id:
            return None
        safe_vault = validate_vault_id(vault_id)
        with self._conn() as conn:
            row = conn.execute(
                "SELECT perm FROM vault_acl WHERE vault_id = ? AND principal_id = ?",
                (safe_vault, principal_id),
            ).fetchone()
            return row["perm"] if row is not None else None

    def list_vault_acl(self, vault_id: str) -> list[dict]:
        """List ACL entries for a vault_id."""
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

    def read_bundle_v2(self, vault_id: str) -> tuple[bytes, str, int] | None:
        """Return (blob, etag, version) for vault_id, or None if not stored yet."""
        safe_vault = validate_vault_id(vault_id)
        with self._conn() as conn:
            row = conn.execute(
                "SELECT blob, etag, version FROM vault_blobs_v2 WHERE vault_id = ?",
                (safe_vault,),
            ).fetchone()
            if row is None:
                return None
            return bytes(row["blob"]), row["etag"], int(row["version"])

    def write_bundle_v2(
        self,
        vault_id: str,
        blob: bytes,
        updated_by: str,
        if_match: str | None = None,
        if_none_match: str | None = None,
    ) -> tuple[str, int]:
        """Conditionally write a ciphertext bundle for vault_id and return (etag, version)."""
        safe_vault = validate_vault_id(vault_id)
        new_etag = hashlib.sha256(blob).hexdigest()
        now = int(time.time())

        with self._conn() as conn:
            row = conn.execute(
                "SELECT version, etag FROM vault_blobs_v2 WHERE vault_id = ?",
                (safe_vault,),
            ).fetchone()
            existing_etag = row["etag"] if row is not None else None
            next_version = (int(row["version"]) + 1) if row is not None else 1

            if if_none_match == "*" and existing_etag is not None:
                raise ConflictError(f"Vault bundle already exists for {safe_vault}")
            if if_match is not None:
                expected = if_match.strip('"')
                if existing_etag is None or not hmac.compare_digest(existing_etag, expected):
                    raise ConflictError(f"ETag mismatch for {safe_vault}")

            conn.execute(
                """
                INSERT INTO vault_blobs_v2 (vault_id, blob, version, etag, updated_by, updated_at)
                VALUES (?, ?, ?, ?, ?, ?)
                ON CONFLICT(vault_id) DO UPDATE SET
                    blob = excluded.blob,
                    version = excluded.version,
                    etag = excluded.etag,
                    updated_by = excluded.updated_by,
                    updated_at = excluded.updated_at
                """,
                (safe_vault, blob, next_version, new_etag, updated_by, now),
            )
            conn.commit()

        return new_etag, next_version

    def log_audit(
        self,
        action: str,
        vault_name: str,
        token_label: str,
        principal_id: str | None = None,
        detail: str = "",
    ) -> None:
        """Record an access or administrative event in server_audit."""
        with self._conn() as conn:
            conn.execute(
                """
                INSERT INTO server_audit (id, token_id, vault_name, action, ip, timestamp, principal_id, detail)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (uuid.uuid4().hex[:12], token_label, vault_name, action, "", int(time.time()), principal_id, detail),
            )
            conn.commit()

    def list_audit(self, limit: int = 100) -> list[dict]:
        """Return recent audit entries."""
        with self._conn() as conn:
            rows = conn.execute(
                """
                SELECT id, timestamp, action, vault_name, token_id AS token_label, detail, principal_id
                FROM server_audit
                ORDER BY timestamp DESC, rowid DESC
                LIMIT ?
                """,
                (max(1, min(limit, 500)),),
            ).fetchall()
            return [dict(r) for r in rows]


def _extract_bearer_token() -> str:
    auth_header = request.headers.get("Authorization", "")
    if auth_header.startswith("Bearer "):
        return auth_header[7:].strip()
    if request.headers.get("X-Pacli-Token"):
        return request.headers.get("X-Pacli-Token", "").strip()
    return ""


def _build_require_v2_auth(auth_provider: AuthProvider):
    def require_v2_auth(f):
        @wraps(f)
        def decorated(*args, **kwargs):
            token = _extract_bearer_token()
            if not token:
                return jsonify({"error": "Authentication required"}), 401
            identity = auth_provider.authenticate(token)
            if identity is None:
                return jsonify({"error": "Invalid or revoked token"}), 401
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


def _handle_put_bundle_v2(store: SyncServerV2Store, vault_id: str):
    safe_vault, err = _validate_vault_or_error(vault_id)
    if err is not None or safe_vault is None:
        return err

    identity: AuthIdentity = g.v2_identity
    perm = store.get_vault_acl_perm(safe_vault, identity.principal_id)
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
    except ConflictError as e:
        store.log_audit("bundle.write.conflict", safe_vault, identity.token_label, identity.principal_id, str(e))
        return jsonify({"error": str(e)}), 409

    store.log_audit("bundle.write", safe_vault, identity.token_label, identity.principal_id, f"v{version}")
    resp = jsonify({"status": "ok", "vault_id": safe_vault, "version": version, "etag": etag})
    resp.headers["ETag"] = f'"{etag}"'
    return resp, 200


def _register_bundle_v2_routes(app: Flask, store: SyncServerV2Store, require_auth) -> None:
    @app.route("/api/v2/vaults/<vault_id>/bundle", methods=["GET"])
    @require_auth
    def get_bundle_v2(vault_id: str):
        return _handle_get_bundle_v2(store, vault_id)

    @app.route("/api/v2/vaults/<vault_id>/bundle", methods=["PUT"])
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
    except ValueError as e:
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
    @app.route("/api/v2/vaults/<vault_id>/acl", methods=["GET"])
    @require_auth
    def list_vault_acl_route(vault_id: str):
        return _handle_list_vault_acl(store, vault_id)

    @app.route("/api/v2/vaults/<vault_id>/acl", methods=["POST"])
    @require_auth
    def grant_vault_acl_route(vault_id: str):
        return _handle_grant_vault_acl(store, vault_id)

    @app.route("/api/v2/vaults/<vault_id>/acl/<principal_id>", methods=["DELETE"])
    @require_auth
    def revoke_vault_acl_route(vault_id: str, principal_id: str):
        return _handle_revoke_vault_acl(store, vault_id, principal_id)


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
    except ValueError as e:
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

    try:
        updated = store.set_org_role(principal_id, org_role)
    except ValueError as e:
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


def register_v2_routes(
    app: Flask,
    db,
    auth_provider: AuthProvider | None = None,
) -> SyncServerV2Store:
    """Register Relay /api/v2 endpoints on the given Flask app and return the v2 store."""
    store = SyncServerV2Store(db)
    provider = auth_provider or BearerTokenAuthProvider(db)
    require_auth = _build_require_v2_auth(provider)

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
    _register_org_v2_routes(app, store, require_auth)
    return store
