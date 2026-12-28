"""Pluggable storage interfaces (MetaStore and BlobStore) with SQLite defaults for Relay v2."""

from __future__ import annotations

import hashlib
import hmac
import json
import secrets
import sqlite3
import struct
import time
import uuid
from contextlib import contextmanager
from typing import Any, Protocol, runtime_checkable

from .core.bundle import BUNDLE_V2_MAGIC
from .core.transport import validate_vault_id

PRINCIPAL_KINDS = ("person", "machine")
ORG_ROLES = ("owner", "org_admin", "member", "auditor", "machine")
ACL_PERMS = ("read", "write", "owner")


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


@runtime_checkable
class MetaStore(Protocol):
    """Storage interface for Relay v2 org principals, ACLs, invites, join requests, and audit logs."""

    def init_schema(self) -> None:
        """Initialize metadata schema."""
        ...

    def bootstrap_owner(self, name: str, token_label: str | None = None) -> dict[str, Any]:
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

    def list_audit(self, limit: int = 100) -> list[dict[str, Any]]:
        """List recent audit log entries."""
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

    def resolve_vault_request(self, vault_id: str, request_id: str, status: str, resolved_by: str) -> dict[str, Any]:
        """Mark a vault request approved or rejected."""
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


class SQLiteMetaStore(_SQLiteConnMixin):
    """Default SQLite-backed MetaStore for Relay v2."""

    def init_schema(self) -> None:
        with self._conn() as conn:
            token_cols = {r[1] for r in conn.execute("PRAGMA table_info(tokens)").fetchall()}
            if "principal_id" not in token_cols:
                conn.execute("ALTER TABLE tokens ADD COLUMN principal_id TEXT")
            if "device_id" not in token_cols:
                # A device-bound token stops working when its device is revoked (#152).
                conn.execute("ALTER TABLE tokens ADD COLUMN device_id TEXT")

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
            conn.commit()

    def _issue_token_for_principal(
        self, conn, principal_id: str, label: str, role: str = "member", device_id: str | None = None
    ) -> str:
        raw_token = f"sinduk_tok_{secrets.token_urlsafe(32)}"
        token_hash = hashlib.sha256(raw_token.encode("utf-8")).hexdigest()
        token_id = uuid.uuid4().hex[:8]
        conn.execute(
            """
            INSERT INTO tokens (id, name, token_hash, role, created_at, active, principal_id, device_id)
            VALUES (?, ?, ?, ?, ?, 1, ?, ?)
            """,
            (token_id, label, token_hash, role, int(time.time()), principal_id, device_id),
        )
        return raw_token

    def issue_device_token(self, device_id: str) -> str:
        with self._conn() as conn:
            row = conn.execute("SELECT principal_id, status FROM devices WHERE id = ?", (device_id,)).fetchone()
            if row is None:
                raise LookupError(f"Device not found: {device_id}")
            if row[1] != "active":
                raise ValueError(f"Device {device_id} is {row[1]}")
            token = self._issue_token_for_principal(conn, row[0], f"device:{device_id}", device_id=device_id)
            conn.commit()
            return token

    def bootstrap_owner(self, name: str, token_label: str | None = None) -> dict[str, Any]:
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

    def recover_owner_token(self, token_label: str | None = None) -> dict[str, Any]:
        with self._conn() as conn:
            row = conn.execute(
                "SELECT id, kind, name, org_role, active, created_at FROM principals "
                "WHERE org_role = 'owner' AND active = 1 LIMIT 1"
            ).fetchone()
            if row is None:
                raise LookupError("No active org owner found. Run 'sinduk org bootstrap' first.")
            resolved_label = (token_label or "recovered-owner").strip()
            raw_token = self._issue_token_for_principal(conn, row["id"], resolved_label, role="admin")
            conn.commit()
        return {
            "principal": {
                "id": row["id"],
                "kind": row["kind"],
                "name": row["name"],
                "org_role": row["org_role"],
                "active": bool(row["active"]),
                "created_at": row["created_at"],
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

        result: dict[str, Any] = {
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

    def list_principals(self) -> list[dict[str, Any]]:
        with self._conn() as conn:
            rows = conn.execute(
                "SELECT id, kind, name, org_role, active, created_at, sinduk_user_id "
                "FROM principals ORDER BY created_at ASC"
            ).fetchall()
            return [
                {
                    "id": r["id"],
                    "kind": r["kind"],
                    "name": r["name"],
                    "org_role": r["org_role"],
                    "active": bool(r["active"]),
                    "created_at": r["created_at"],
                    "sinduk_user_id": r["sinduk_user_id"],
                }
                for r in rows
            ]

    def get_principal(self, principal_id: str) -> dict[str, Any] | None:
        with self._conn() as conn:
            r = conn.execute(
                "SELECT id, kind, name, org_role, active, created_at, sinduk_user_id FROM principals WHERE id = ?",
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
                "sinduk_user_id": r["sinduk_user_id"],
            }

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

    def list_audit(self, limit: int = 100) -> list[dict[str, Any]]:
        with self._conn() as conn:
            rows = conn.execute(
                """
                SELECT id, timestamp, action, vault_name, token_id AS token_label, detail, principal_id, ip
                FROM server_audit
                ORDER BY timestamp DESC, rowid DESC
                LIMIT ?
                """,
                (max(1, min(limit, 500)),),
            ).fetchall()
            return [dict(r) for r in rows]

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
        clean = (sinduk_user_id or "").strip()
        if not clean.startswith("sdk_"):
            raise ValueError("sinduk_user_id must be an 'sdk_…' user id")
        with self._conn() as conn:
            cur = conn.execute("UPDATE principals SET sinduk_user_id = ? WHERE id = ?", (clean, principal_id))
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
            if status:
                rows = conn.execute(
                    "SELECT * FROM vault_requests WHERE vault_id = ? AND status = ? ORDER BY created_at DESC",
                    (safe_vault, status),
                ).fetchall()
            else:
                rows = conn.execute(
                    "SELECT * FROM vault_requests WHERE vault_id = ? ORDER BY created_at DESC",
                    (safe_vault,),
                ).fetchall()
            return [dict(r) for r in rows]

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
