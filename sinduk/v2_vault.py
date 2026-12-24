"""
Live v2 state of a migrated vault (#147).

For a vault with ``v2_state.json`` the signed membership log and signed records are the
source of truth. Every change appends a signed op or record, saves the state atomically,
and then rebuilds the local SQLite view (``members``, ``secrets``, ``secret_revisions``)
that all read paths use. The view records which state it was built from, so a crash between
the two steps is repaired on the next unlock.

The SQLite view is encrypted with a key derived from the vault key (HKDF), never with the
vault key itself, so the view can't be confused with synced ciphertext.
"""

import base64
import contextlib
import hashlib
import json
import os
import sqlite3
import time
from dataclasses import dataclass
from collections.abc import Generator
from typing import Any, Optional

from cryptography.fernet import Fernet, InvalidToken
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ed25519, x25519
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from .core.crypto import decrypt_record_aead, unwrap_vault_key_with_private_key, wrap_vault_key_for_public_key
from .core.identity import _b64u_decode, _b64u_encode
from .core.membership import MembershipState, create_signed_op, replay_membership_log
from .core.records import WRITE_ROLES, create_signed_record
from .core.rotation import (
    ExposedSecret,
    RemovalRotationResult,
    change_role,
    remove_member_and_rotate,
    revoke_device_and_rotate,
    rotate_vault_key,
)

STATE_FILE = "v2_state.json"
_VIEW_INFO = b"sinduk local view v1"
_X25519_WRAP_PREFIX = "x25519_wrap:"


class V2VaultError(ValueError):
    """A change was refused by the v2 rules (role, missing keys, unknown record)."""


@dataclass(frozen=True)
class Signer:
    """This device's v2 identity: who signs changes and which wrap it can open."""

    user_id: str
    device_id: str
    ed_priv: ed25519.Ed25519PrivateKey
    x_priv: x25519.X25519PrivateKey


def state_path(vault_dir: str) -> str:
    return os.path.join(vault_dir, STATE_FILE)


def is_v2(vault_dir: str) -> bool:
    return os.path.exists(state_path(vault_dir))


def view_fernet(vault_key: bytes) -> Fernet:
    """Fernet for the local SQLite view, derived from the AEAD vault key."""
    derived = HKDF(algorithm=hashes.SHA256(), length=32, salt=None, info=_VIEW_INFO).derive(vault_key)
    return Fernet(base64.urlsafe_b64encode(derived))


def state_digest(state: dict[str, Any]) -> str:
    """Identifies the log head and record set a SQLite view was built from."""
    log = state.get("membership_log", [])
    head = log[-1].get("sig", "") if log else ""
    sigs = sorted(str(r.get("sig", "")) for r in state.get("records", []))
    return hashlib.sha256(json.dumps([head, sigs]).encode()).hexdigest()


@contextlib.contextmanager
def _locked(vault_dir: str) -> Generator[None, None, None]:
    """Serialize read-modify-write of the state between processes (POSIX only)."""
    try:
        import fcntl
    except ImportError:  # pragma: no cover - Windows
        yield
        return
    fd = os.open(os.path.join(vault_dir, ".v2_state.lock"), os.O_RDWR | os.O_CREAT, 0o600)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX)
        yield
    finally:
        fcntl.flock(fd, fcntl.LOCK_UN)
        os.close(fd)


class V2Vault:
    """Load, change and save one vault's v2 state, and rebuild its SQLite view."""

    def __init__(self, vault_dir: str):
        self.vault_dir = vault_dir
        with open(state_path(vault_dir), "r", encoding="utf-8") as f:
            self.state: dict[str, Any] = json.load(f)

    # ---------------------------------------------------------------- state

    @property
    def log(self) -> list[dict[str, Any]]:
        return self.state.get("membership_log", [])

    @property
    def records(self) -> list[dict[str, Any]]:
        return self.state.get("records", [])

    def membership(self) -> MembershipState:
        return replay_membership_log(self.log, expected_vault_id=self.state.get("vault_id"))

    def save(self) -> None:
        """Write the state atomically (temp file, fsync, rename)."""
        path = state_path(self.vault_dir)
        tmp = path + ".tmp"
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            json.dump(self.state, f, indent=2)
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp, path)

    @classmethod
    @contextlib.contextmanager
    def editing(cls, vault_dir: str) -> Generator["V2Vault", None, None]:
        """Load under an exclusive lock and save on success."""
        with _locked(vault_dir):
            v2 = cls(vault_dir)
            yield v2
            v2.save()

    def signer_is_active(self, signer: Signer) -> bool:
        """The signer is a current member, using their identity key or a device still linked to them."""
        member = self.membership().members.get(signer.user_id)
        if member is None:
            return False
        own_pk = signer.ed_priv.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
        return own_pk == member.ed25519_pk or signer.device_id in member.devices

    def vault_key(self, signer: Signer) -> bytes:
        """Open this device's wrap of the current vault key."""
        ms = self.membership()
        member = ms.members.get(signer.user_id)
        linked = member is not None and signer.device_id in member.devices
        # A linked device opens only its own wrap; the identity key's wrap is for the primary device.
        wrapped = ms.wrapped_keys.get(signer.device_id) if linked else ms.wrapped_keys.get(signer.user_id)
        if not wrapped:
            raise PermissionError(f"No key for '{signer.user_id}' in vault '{ms.vault_id}' at epoch {ms.key_epoch}.")
        blob = wrapped.encode() if wrapped.startswith(_X25519_WRAP_PREFIX) else _b64u_decode(wrapped)
        return unwrap_vault_key_with_private_key(blob, signer.x_priv)

    # -------------------------------------------------------------- records

    def _require_role(self, ms: MembershipState, signer: Signer, roles: set[str], action: str) -> None:
        member = ms.members.get(signer.user_id)
        if member is None or member.role not in roles:
            raise V2VaultError(f"'{signer.user_id}' can't {action} in vault '{ms.vault_id}'.")

    def find(self, record_id: str) -> Optional[dict[str, Any]]:
        return next((r for r in self.records if str(r["id"]) == record_id), None)

    def put(
        self,
        signer: Signer,
        key: bytes,
        record_id: str,
        label: str,
        secret_type: str,
        value: str,
        min_rev: int = 1,
        timestamp: Optional[int] = None,
    ) -> dict[str, Any]:
        """Create or update a record (also restores a tombstoned one) as a new signed revision."""
        return self._write(
            signer, key, record_id, min_rev, timestamp, label=label, secret_type=secret_type, value=value
        )

    def delete(self, signer: Signer, key: bytes, record_id: str, timestamp: Optional[int] = None) -> dict[str, Any]:
        existing = self.find(record_id)
        if existing is None or existing.get("deleted"):
            raise V2VaultError(f"Record '{record_id}' not found.")
        return self._write(signer, key, record_id, 1, timestamp, deleted=True)

    def _write(
        self, signer: Signer, key: bytes, record_id: str, min_rev: int, timestamp: Optional[int], **fields: Any
    ) -> dict[str, Any]:
        ms = self.membership()
        self._require_role(ms, signer, set(WRITE_ROLES), "write records")
        existing = self.find(record_id)
        rev = max(min_rev, int(existing["rev"]) + 1 if existing else 1)
        rec = create_signed_record(
            key,
            vault_id=ms.vault_id,
            record_id=record_id,
            rev=rev,
            key_epoch=ms.key_epoch,
            author_user_id=signer.user_id,
            author_device_id=signer.device_id,
            author_ed_priv=signer.ed_priv,
            timestamp=timestamp,
            **fields,
        )
        self.state["records"] = [r for r in self.records if str(r["id"]) != record_id] + [rec]
        flagged = self.state.get("needs_rotation", [])
        if record_id in flagged:
            self.state["needs_rotation"] = [f for f in flagged if f != record_id]
        return rec

    # ----------------------------------------------------------- membership

    def _append_op(self, signer: Signer, op_type: str, subject: str, **fields: Any) -> None:
        ms = self.membership()
        op = create_signed_op(
            op_type,
            vault_id=ms.vault_id,
            seq=ms.head_seq + 1,
            prev_hash=ms.head_hash,
            author_user_id=signer.user_id,
            author_ed_priv=signer.ed_priv,
            subject=subject,
            **fields,
        )
        new_log = [*self.log, op]
        replay_membership_log(new_log, expected_vault_id=ms.vault_id)  # refuse anything peers would reject
        self.state["membership_log"] = new_log

    def add_member(
        self, signer: Signer, key: bytes, user_id: str, name: str, role: str, ed25519_pk: str, x25519_pk: str
    ) -> None:
        if not ed25519_pk or not x25519_pk:
            raise V2VaultError(
                f"'{user_id}' has no signing key on record. In a migrated vault members join by sinduk_id "
                "(sinduk team id), so ask them for it."
            )
        ms = self.membership()
        self._require_role(ms, signer, {"admin"}, "add members")
        if user_id in ms.members:
            raise V2VaultError(f"User '{user_id}' is already a member of this vault.")
        x_pub = x25519.X25519PublicKey.from_public_bytes(_b64u_decode(x25519_pk))
        self._append_op(
            signer,
            "add_member",
            user_id,
            role=role,
            public_keys={"ed25519": ed25519_pk, "x25519": x25519_pk, "name": name or user_id},
            wraps={user_id: _b64u_encode(wrap_vault_key_for_public_key(key, x_pub))},
        )

    def set_role(self, signer: Signer, key: bytes, user_id: str, role: str) -> list[str]:
        """Change a role; returns record ids re-signed because their author lost write access."""
        ms = self.membership()
        self._require_role(ms, signer, {"admin"}, "change roles")
        res = change_role(self.log, self.records, key, user_id, role, signer.user_id, signer.device_id, signer.ed_priv)
        self.state["membership_log"], self.state["records"] = res.membership_log, res.records
        return res.resigned

    def add_device(self, signer: Signer, key: bytes, user_id: str, device_id: str, ed25519_pk: str, x25519_pk: str):
        """Link a device for user_id: allowed for an admin, or for the user themselves."""
        ms = self.membership()
        if signer.user_id != user_id:
            self._require_role(ms, signer, {"admin"}, "link devices for other members")
        elif signer.user_id not in ms.members:
            raise V2VaultError(f"'{signer.user_id}' isn't a member of vault '{ms.vault_id}'.")
        x_pub = x25519.X25519PublicKey.from_public_bytes(_b64u_decode(x25519_pk))
        self._append_op(
            signer,
            "add_device",
            user_id,
            public_keys={"ed25519": ed25519_pk, "x25519": x25519_pk, "name": device_id},
            wraps={device_id: _b64u_encode(wrap_vault_key_for_public_key(key, x_pub))},
        )

    def remove_member(self, signer: Signer, key: bytes, user_id: str) -> RemovalRotationResult:
        return self._apply_rotation(
            signer,
            "remove members",
            lambda ids: remove_member_and_rotate(self.log, self.records, key, user_id, *ids),
        )

    def revoke_device(self, signer: Signer, key: bytes, user_id: str, device_id: str) -> RemovalRotationResult:
        return self._apply_rotation(
            signer,
            "revoke devices",
            lambda ids: revoke_device_and_rotate(self.log, self.records, key, user_id, device_id, *ids),
        )

    def rotate(self, signer: Signer, key: bytes) -> RemovalRotationResult:
        return self._apply_rotation(
            signer, "rotate the key", lambda ids: rotate_vault_key(self.log, self.records, key, *ids), exposes=False
        )

    def _apply_rotation(self, signer: Signer, action: str, run, exposes: bool = True) -> RemovalRotationResult:
        """
        Run a rotation and adopt its log and records. When someone lost access (exposes=True),
        every secret they could read is flagged needs_rotation until it is next updated.
        """
        self._require_role(self.membership(), signer, {"admin"}, action)
        res: RemovalRotationResult = run((signer.user_id, signer.device_id, signer.ed_priv))
        self.state["membership_log"], self.state["records"] = res.membership_log, res.records
        if exposes:
            flagged = set(self.state.get("needs_rotation", []))
            self.state["needs_rotation"] = sorted(flagged | {e.record_id for e in res.exposure_report})
        return res

    # ----------------------------------------------------------- SQLite view

    def materialize(self, conn: sqlite3.Connection, key: bytes, previous_view: Optional[Fernet] = None) -> None:
        """
        Rebuild members, secrets and revision history from the state, in one transaction.

        previous_view is the Fernet the existing local history is encrypted under, when it
        differs from the current view key (after a rotation, or the v1 key during migration).
        History entries are re-encrypted to the current view key.
        """
        ms = self.membership()
        view = view_fernet(key)
        if conn.in_transaction:
            conn.commit()
        conn.execute("BEGIN IMMEDIATE")
        try:
            _ensure_view_tables(conn)
            if previous_view is not None:
                _reencrypt_history(conn, previous_view, view)
            created = {r[0]: (r[1], r[2]) for r in conn.execute("SELECT id, created_by, creation_time FROM secrets")}
            conn.execute("DELETE FROM secrets")
            for rec in self.records:
                self._materialize_record(conn, ms, key, view, rec, created.get(str(rec["id"])))
            _materialize_members(conn, ms)
            conn.execute(
                "INSERT OR REPLACE INTO v2_view (k, v) VALUES ('digest', ?)",
                (state_digest(self.state),),
            )
            conn.commit()
        except Exception:
            conn.rollback()
            raise

    def _materialize_record(self, conn, ms, key, view, rec, created) -> None:
        rid, rev = str(rec["id"]), int(rec["rev"])
        updated = int(rec.get("updated_at") or time.time())
        if rec.get("deleted"):
            conn.execute(
                "INSERT OR REPLACE INTO secret_revisions "
                "(vault_secret_id, rev, label, value_encrypted, type, author, updated_at, deleted) "
                "SELECT ?, ?, COALESCE((SELECT label FROM secret_revisions WHERE vault_secret_id = ? "
                "ORDER BY rev DESC LIMIT 1), ''), '', 'token', ?, ?, 1",
                (rid, rev, rid, rec.get("author", ""), updated),
            )
            return
        plain = decrypt_record_aead(
            key,
            vault_id=ms.vault_id,
            record_id=rid,
            rev=rev,
            key_epoch=int(rec["key_epoch"]),
            ciphertext_b64=rec["ciphertext"],
            nonce_b64=rec["nonce"],
        )
        enc = view.encrypt(plain["value"].encode()).decode()
        created_by, created_at = created or (rec.get("author", ""), updated)
        conn.execute(
            "INSERT INTO secrets (id, label, value_encrypted, type, created_by, creation_time, update_time) "
            "VALUES (?, ?, ?, ?, ?, ?, ?)",
            (rid, plain["label"], enc, plain["type"], created_by, created_at, updated),
        )
        conn.execute(
            "INSERT OR REPLACE INTO secret_revisions "
            "(vault_secret_id, rev, label, value_encrypted, type, author, updated_at, deleted) "
            "VALUES (?, ?, ?, ?, ?, ?, ?, 0)",
            (rid, rev, plain["label"], enc, plain["type"], rec.get("author", ""), updated),
        )


def clear_view(conn: sqlite3.Connection) -> None:
    """Drop the decrypted-and-re-encrypted local copy (used when this user was removed)."""
    existing = {r[0] for r in conn.execute("SELECT name FROM sqlite_master WHERE type = 'table'")}
    for table in ("secrets", "secret_revisions", "members", "local_key_cache", "v2_view"):
        if table in existing:
            conn.execute(f"DELETE FROM {table}")  # nosec B608 - fixed table names
    conn.commit()


def view_is_current(conn: sqlite3.Connection, state: dict[str, Any]) -> bool:
    _ensure_view_meta(conn)
    row = conn.execute("SELECT v FROM v2_view WHERE k = 'digest'").fetchone()
    return bool(row) and row[0] == state_digest(state)


def _ensure_view_meta(conn: sqlite3.Connection) -> None:
    conn.execute("CREATE TABLE IF NOT EXISTS v2_view (k TEXT PRIMARY KEY, v TEXT NOT NULL)")


def _ensure_view_tables(conn: sqlite3.Connection) -> None:
    _ensure_view_meta(conn)
    conn.execute("""
        CREATE TABLE IF NOT EXISTS secret_revisions (
            vault_secret_id TEXT NOT NULL,
            rev INTEGER NOT NULL,
            label TEXT NOT NULL,
            value_encrypted TEXT NOT NULL,
            type TEXT NOT NULL,
            author TEXT,
            updated_at INTEGER NOT NULL,
            deleted INTEGER NOT NULL DEFAULT 0,
            PRIMARY KEY (vault_secret_id, rev)
        )
    """)
    cols = {r[1] for r in conn.execute("PRAGMA table_info(members)")}
    for col in ("public_key", "signing_public_key"):
        if col not in cols:
            conn.execute(f"ALTER TABLE members ADD COLUMN {col} TEXT")  # nosec B608 - fixed column names


def _reencrypt_history(conn: sqlite3.Connection, old: Fernet, new: Fernet) -> None:
    """Re-encrypt local revision history to a new view key; drop entries the old key can't open."""
    rows = conn.execute(
        "SELECT vault_secret_id, rev, value_encrypted FROM secret_revisions WHERE deleted = 0"
    ).fetchall()
    for sid, rev, enc in rows:
        try:
            plain = old.decrypt(enc.encode())
        except InvalidToken:
            conn.execute("DELETE FROM secret_revisions WHERE vault_secret_id = ? AND rev = ?", (sid, rev))
            continue
        conn.execute(
            "UPDATE secret_revisions SET value_encrypted = ? WHERE vault_secret_id = ? AND rev = ?",
            (new.encrypt(plain).decode(), sid, rev),
        )


def _materialize_members(conn: sqlite3.Connection, ms: MembershipState) -> None:
    conn.execute("DELETE FROM members")
    for m in ms.members.values():
        conn.execute(
            "INSERT INTO members (user_id, user_name, role, wrapped_key, added_at, public_key, signing_public_key) "
            "VALUES (?, ?, ?, ?, ?, ?, ?)",
            (
                m.user_id,
                m.name,
                m.role,
                ms.wrapped_keys.get(m.user_id, "").encode("ascii"),
                m.added_at,
                "x25519_pk_" + base64.urlsafe_b64encode(m.x25519_pk).decode("ascii"),
                _b64u_encode(m.ed25519_pk),
            ),
        )


__all__ = [
    "ExposedSecret",
    "STATE_FILE",
    "Signer",
    "V2Vault",
    "V2VaultError",
    "clear_view",
    "is_v2",
    "state_digest",
    "state_path",
    "view_fernet",
    "view_is_current",
]
