"""
Re-encrypt everything protected by the master key.

Used when the master key changes: the PBKDF2 → Argon2id upgrade (same password,
new KDF) and `sinduk passwd` (new password). Everything the master key protects
lives under one config directory:

- ``<store db>``                       secrets.value_encrypted            (required)
- ``user_identity.json``               encrypted_private_key,
                                       encrypted_ed25519_sk,
                                       encrypted_x25519_sk                (required)
- ``vaults/**/vault.db``               members.wrapped_key,
                                       local_key_cache.wrapped_key,
                                       vault_devices.wrapped_key          (optional)
- ``vaults/**/vault_key.enc``                                             (optional)

"Required" items must decrypt with the old or the new key, otherwise the rekey
is refused before anything is written. "Optional" items that decrypt with
neither key belong to someone else (or are X25519 wraps) and are left alone;
stale cache rows are deleted.

Every step is idempotent: an item that already decrypts with the new key is
skipped. That lets an interrupted rekey be resumed by running it again.
"""

from __future__ import annotations

import base64
import json
import os
import sqlite3
from typing import Callable

from cryptography.fernet import Fernet, InvalidToken

from .core.crypto import X25519_WRAP_PREFIX

IDENTITY_FILE = "user_identity.json"
VAULTS_DIRNAME = "vaults"
VAULT_DB_NAME = "vault.db"
VAULT_KEY_FILE = "vault_key.enc"
IDENTITY_FIELDS = ("encrypted_private_key", "encrypted_ed25519_sk", "encrypted_x25519_sk")

# Outcomes of re-encrypting one token
_REKEYED = "rekeyed"  # re-encrypted; the new token is returned
_DONE = "done"  # already encrypted with the new key
_FOREIGN = "foreign"  # decrypts with neither key


class RekeyError(Exception):
    """A required item could not be decrypted; nothing was changed."""


def _to_bytes(value) -> bytes:
    if isinstance(value, str):
        return value.encode()
    return bytes(value)


def _like(original, new_token: bytes):
    """Return new_token in the same type (str or bytes) as the original column value."""
    return new_token.decode() if isinstance(original, str) else new_token


def _rekey_token(token: bytes, old: Fernet, new: Fernet) -> tuple[str, bytes]:
    """Return (_REKEYED, new_token), (_DONE, b"") or (_FOREIGN, b"")."""
    try:
        new.decrypt(token)
        return _DONE, b""
    except InvalidToken:
        pass
    try:
        plain = old.decrypt(token)
    except InvalidToken:
        return _FOREIGN, b""
    return _REKEYED, new.encrypt(plain)


def _atomic_write(path: str, data: bytes) -> None:
    mode = (os.stat(path).st_mode & 0o777) if os.path.exists(path) else 0o600
    tmp = path + ".rekey.tmp"
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, mode)
    with os.fdopen(fd, "wb") as f:
        f.write(data)
        f.flush()
        os.fsync(f.fileno())
    os.replace(tmp, path)


def _is_plain_legacy_key(value: str) -> bool:
    """Legacy identities stored the X25519 private key as plain base64 (32 bytes)."""
    try:
        return len(base64.urlsafe_b64decode(value.encode())) == 32
    except Exception:
        return False


# ----------------------------------------------------------------------
# Store secrets
# ----------------------------------------------------------------------


def _rekey_store_secrets(conn: sqlite3.Connection, old: Fernet, new: Fernet, dry_run: bool) -> None:
    updates = []
    for sid, token in conn.execute("SELECT id, value_encrypted FROM secrets").fetchall():
        status, new_token = _rekey_token(_to_bytes(token), old, new)
        if status == _FOREIGN:
            raise RekeyError(f"Secret {sid} cannot be decrypted with the current master key.")
        if status == _REKEYED:
            updates.append((_like(token, new_token), sid))
    if dry_run or not updates:
        return
    try:
        conn.execute("BEGIN IMMEDIATE")
        conn.executemany("UPDATE secrets SET value_encrypted = ? WHERE id = ?", updates)
        conn.commit()
    except Exception:
        conn.rollback()
        raise


# ----------------------------------------------------------------------
# Identity file
# ----------------------------------------------------------------------


def _skip_identity_field(identity: dict, field: str) -> bool:
    """Legacy identities may hold the X25519 key unencrypted; those are upgraded on next use."""
    if field != "encrypted_private_key":
        return False
    return identity.get("has_fernet_enc") is False or _is_plain_legacy_key(identity.get(field, ""))


def _rekey_identity_field(identity: dict, field: str, old: Fernet, new: Fernet) -> str | None:
    """Return the field's new value, or None if it needs no change."""
    value = identity.get(field)
    if not value or _skip_identity_field(identity, field):
        return None
    status, new_token = _rekey_token(value.encode(), old, new)
    if status == _FOREIGN:
        raise RekeyError(f"Identity key '{field}' cannot be decrypted with the current master key.")
    return new_token.decode() if status == _REKEYED else None


def _rekey_identity(config_dir: str, old: Fernet, new: Fernet, dry_run: bool) -> None:
    path = os.path.join(config_dir, IDENTITY_FILE)
    if not os.path.exists(path):
        return
    with open(path, "r", encoding="utf-8") as f:
        identity = json.load(f)

    changes = {}
    for field in IDENTITY_FIELDS:
        new_value = _rekey_identity_field(identity, field, old, new)
        if new_value is not None:
            changes[field] = new_value

    if changes and not dry_run:
        identity.update(changes)
        _atomic_write(path, json.dumps(identity, indent=2).encode())


# ----------------------------------------------------------------------
# Vault databases and key files
# ----------------------------------------------------------------------


def _table_exists(conn: sqlite3.Connection, table: str) -> bool:
    row = conn.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name=?", (table,)).fetchone()
    return row is not None


def _rekey_column(conn, table: str, key_col: str, old: Fernet, new: Fernet, delete_foreign: bool):
    """Return (updates, deletes) for a wrapped_key column."""
    updates: list[tuple] = []
    deletes: list[tuple] = []
    if not _table_exists(conn, table):
        return updates, deletes
    for key, token in conn.execute(f"SELECT {key_col}, wrapped_key FROM {table}").fetchall():  # nosec B608
        if token is None:
            continue
        raw = _to_bytes(token)
        if raw.startswith(X25519_WRAP_PREFIX):
            continue
        status, new_token = _rekey_token(raw, old, new)
        if status == _FOREIGN:
            if delete_foreign:
                deletes.append((key,))
            continue
        if status == _REKEYED:
            updates.append((_like(token, new_token), key))
    return updates, deletes


def _rekey_vault_db(db_path: str, old: Fernet, new: Fernet, dry_run: bool) -> None:
    conn = sqlite3.connect(db_path)
    try:
        plans = [
            ("members", "user_id", _rekey_column(conn, "members", "user_id", old, new, False)),
            ("local_key_cache", "user_id", _rekey_column(conn, "local_key_cache", "user_id", old, new, True)),
            ("vault_devices", "device_id", _rekey_column(conn, "vault_devices", "device_id", old, new, False)),
        ]
        if dry_run or not any(u or d for _, _, (u, d) in plans):
            return
        conn.execute("BEGIN IMMEDIATE")
        for table, key_col, (updates, deletes) in plans:
            if updates:
                conn.executemany(f"UPDATE {table} SET wrapped_key = ? WHERE {key_col} = ?", updates)  # nosec B608
            if deletes:
                conn.executemany(f"DELETE FROM {table} WHERE {key_col} = ?", deletes)  # nosec B608
        conn.commit()
    except Exception:
        conn.rollback()
        raise
    finally:
        conn.close()


def _rekey_vault_key_file(path: str, old: Fernet, new: Fernet, dry_run: bool) -> None:
    with open(path, "rb") as f:
        token = f.read().strip()
    status, new_token = _rekey_token(token, old, new)
    if status != _REKEYED or dry_run:
        return
    _atomic_write(path, new_token)


def _vault_items(config_dir: str) -> list[tuple[Callable, str]]:
    items: list[tuple[Callable, str]] = []
    vaults_dir = os.path.join(config_dir, VAULTS_DIRNAME)
    if not os.path.isdir(vaults_dir):
        return items
    for root, _, files in sorted(os.walk(vaults_dir)):
        if VAULT_DB_NAME in files:
            items.append((_rekey_vault_db, os.path.join(root, VAULT_DB_NAME)))
        if VAULT_KEY_FILE in files:
            items.append((_rekey_vault_key_file, os.path.join(root, VAULT_KEY_FILE)))
    return items


# ----------------------------------------------------------------------
# Entry point
# ----------------------------------------------------------------------


def rekey_all(config_dir: str, store_conn: sqlite3.Connection, old: Fernet, new: Fernet, dry_run: bool) -> None:
    """
    Re-encrypt every master-key-protected item from ``old`` to ``new``.

    With ``dry_run=True`` nothing is written; a RekeyError means a required
    item can't be decrypted and the rekey must not start.
    """
    _rekey_store_secrets(store_conn, old, new, dry_run)
    _rekey_identity(config_dir, old, new, dry_run)
    for func, path in _vault_items(config_dir):
        func(path, old, new, dry_run)


def _probe_token(token: bytes, fernet: Fernet) -> bool:
    try:
        fernet.decrypt(token)
        return True
    except InvalidToken:
        return False


def _probe_identity(config_dir: str, fernet: Fernet) -> bool | None:
    path = os.path.join(config_dir, IDENTITY_FILE)
    if not os.path.exists(path):
        return None
    with open(path, "r", encoding="utf-8") as f:
        identity = json.load(f)
    for field in ("encrypted_ed25519_sk", "encrypted_x25519_sk", "encrypted_private_key"):
        value = identity.get(field)
        if not value:
            continue
        if _skip_identity_field(identity, field):
            continue
        return _probe_token(value.encode(), fernet)
    return None


def _master_wrapped_tokens(func: Callable, path: str) -> list[bytes]:
    """Return the master-key-wrapped tokens (not X25519 wraps) held by a vault file."""
    if func is _rekey_vault_key_file:
        with open(path, "rb") as f:
            tokens = [f.read().strip()]
    else:
        conn = sqlite3.connect(path)
        try:
            if not _table_exists(conn, "members"):
                return []
            tokens = [_to_bytes(t) for (t,) in conn.execute("SELECT wrapped_key FROM members") if t is not None]
        finally:
            conn.close()
    return [t for t in tokens if not t.startswith(X25519_WRAP_PREFIX)]


def _probe_vaults(config_dir: str, fernet: Fernet) -> bool | None:
    """True if a master-key vault wrap decrypts, False if wraps exist but none decrypt."""
    found = False
    for func, path in _vault_items(config_dir):
        for token in _master_wrapped_tokens(func, path):
            found = True
            if _probe_token(token, fernet):
                return True
    return False if found else None


def probe_master_key(config_dir: str, fernet: Fernet) -> bool | None:
    """
    Check a candidate master key against identity keys and vault wraps.

    Returns True if something decrypts, False if master-key-encrypted data exists
    but the key opens none of it, None if there is nothing to check against.
    """
    result = _probe_identity(config_dir, fernet)
    if result is not None:
        return result
    return _probe_vaults(config_dir, fernet)
