"""
Vault management for team secrets sharing.

Each vault is an isolated secrets store with its own:
- Signed state (v2_state.json): membership log and encrypted records
- Symmetric key, wrapped per member inside that log
- Local SQLite view (vault.db)

Vaults allow secrets to be grouped and shared independently while
preserving sinduk's local-first, zero-knowledge philosophy.
"""

import json
import os
import time
import uuid
import shutil
import sqlite3
import base64
import threading
from enum import Enum
import hashlib
from cryptography.fernet import Fernet
from cryptography.hazmat.primitives.asymmetric import ed25519, x25519
from .core.crypto import (
    wrap_vault_key_for_public_key,
)
from .core.bundle import BUNDLE_MAGIC, BUNDLE_SALT_SIZE, encode_bundle, decode_bundle  # noqa: F401
from .core.identity import (
    _b64u_decode,
    _b64u_encode,
    create_recovery_identity,
    decode_recovery_identity,
    derive_device_id,
    get_machine_identity_from_env,
)
from .log import get_logger
from .private_files import write_private
from . import v2_vault

logger = get_logger("sinduk.vault")

VAULTS_KEY = "vaults"
VAULT_DB_NAME = "vault.db"
SINDUK_DIR = os.path.expanduser((os.environ.get("SINDUK_CONFIG_DIR") or "~/.config/sinduk").strip())
PACLI_DIR = SINDUK_DIR  # Backwards-compatibility alias
VAULTS_DIR = os.path.join(SINDUK_DIR, VAULTS_KEY)
REGISTRY_PATH = os.path.join(VAULTS_DIR, "vault_registry.json")
USER_IDENTITY_PATH = os.path.join(SINDUK_DIR, "user_identity.json")

SQL_CREATE_LOCAL_KEY_CACHE = """
    CREATE TABLE IF NOT EXISTS local_key_cache (
        user_id TEXT PRIMARY KEY,
        wrapped_key BLOB NOT NULL,
        updated_at INTEGER NOT NULL
    )
"""
PERMISSION_ERROR_MSG = "No user identity configured. Run 'sinduk team init' first."
V2_NEEDS_PASSWORD_MSG = "Vault changes are signed; the master password is required."


class VaultRole(str, Enum):
    """Roles for vault access control."""

    VIEWER = "viewer"
    EDITOR = "editor"
    ADMIN = "admin"


# Permission matrix: what each role can do
ROLE_PERMISSIONS = {
    VaultRole.VIEWER: {"list_secrets", "get_secret", "audit_log"},
    VaultRole.EDITOR: {"list_secrets", "get_secret", "audit_log", "create_secret", "update_secret", "delete_secret"},
    VaultRole.ADMIN: {
        "list_secrets",
        "get_secret",
        "audit_log",
        "create_secret",
        "update_secret",
        "delete_secret",
        "add_member",
        "remove_member",
        "set_role",
        "rotate_key",
    },
}


# ----------------------------------------------------------------------
# Asymmetric Key Wrapping (re-exported from sinduk.core.crypto)
# ----------------------------------------------------------------------


# ----------------------------------------------------------------------
# Identity & Keypair Management
# ----------------------------------------------------------------------


def get_user_identity() -> dict:
    """
    Get local user identity (or active machine/recovery identity from env).

    Returns:
        dict with 'user_id', 'user_name', 'public_key', 'fingerprint', etc.
    """
    machine = get_machine_identity_from_env()
    if machine is not None:
        return machine
    recovery_raw = os.environ.get("SINDUK_RECOVERY_KEY", "").strip()
    if recovery_raw:
        return decode_recovery_identity(recovery_raw)
    if os.path.exists(USER_IDENTITY_PATH):
        with open(USER_IDENTITY_PATH, "r") as f:
            return json.load(f)
    return {}


def get_local_user_identity() -> dict:
    """Get the persisted local user identity from USER_IDENTITY_PATH (ignoring env overrides)."""
    if os.path.exists(USER_IDENTITY_PATH):
        with open(USER_IDENTITY_PATH, "r", encoding="utf-8") as f:
            return json.load(f)
    return {}


_DEVICE_KEY_FIELDS = (
    "device_id",
    "ed25519_pk",
    "x25519_pk",
    "encrypted_ed25519_sk",
    "encrypted_x25519_sk",
    "sinduk_id",
    "safety_code",
    "idp_binding",
)


def _with_device_keys(identity: dict, existing: dict, master_fernet: Fernet) -> dict:
    """Add this device's signing and encryption keys (and so its sinduk_id), keeping existing ones."""
    from .core.identity import generate_device_identity

    if "encrypted_ed25519_sk" in existing and "encrypted_x25519_sk" in existing:
        source = existing
    else:
        source = generate_device_identity(identity["user_name"], master_fernet)
    keys = {k: source[k] for k in (*_DEVICE_KEY_FIELDS, "user_id") if k in source}
    x_raw = _b64u_decode(keys["x25519_pk"])
    return {
        **identity,
        **keys,
        "public_key": base64.urlsafe_b64encode(x_raw).decode(),
        "fingerprint": hashlib.sha256(x_raw).hexdigest()[:16],
    }


def load_identity_keys(
    identity: dict, master_fernet: Fernet | None
) -> tuple[ed25519.Ed25519PrivateKey, x25519.X25519PrivateKey]:
    """The identity's signing and encryption keys. CI and recovery identities carry their own."""
    from .core.identity import load_device_keys

    if identity.get("kind") in ("machine", "recovery") and identity.get("ed25519_sk"):
        return (
            ed25519.Ed25519PrivateKey.from_private_bytes(_b64u_decode(identity["ed25519_sk"])),
            x25519.X25519PrivateKey.from_private_bytes(_b64u_decode(identity["x25519_sk"])),
        )
    if master_fernet is None:
        raise PermissionError(V2_NEEDS_PASSWORD_MSG)
    if "encrypted_ed25519_sk" not in identity:
        raise PermissionError("No device identity on this machine. Run 'sinduk team init'.")
    return load_device_keys(identity, master_fernet)


def save_linked_device_identity(pairing: dict, backup_existing: bool = False) -> dict:
    """
    Make this machine a not-yet-confirmed linked device: its own keys (encrypted under this
    machine's master key) and no user_id until `sinduk device link --owner` sets it.
    """
    if backup_existing and os.path.exists(USER_IDENTITY_PATH):
        backup = f"{USER_IDENTITY_PATH}.bak-{int(time.time())}"
        os.replace(USER_IDENTITY_PATH, backup)
        logger.info("Previous identity kept at %s", backup)
    identity = {
        "user_id": "",
        "user_name": pairing["device_name"],
        "device_id": pairing["device_id"],
        "device_name": pairing["device_name"],
        "ed25519_pk": pairing["ed25519_pk"],
        "x25519_pk": pairing["x25519_pk"],
        "encrypted_ed25519_sk": pairing["encrypted_ed25519_sk"],
        "encrypted_x25519_sk": pairing["encrypted_x25519_sk"],
        "linked_device": True,
        "created_at": int(time.time()),
    }
    _write_identity(identity)
    return identity


def set_linked_device_owner(owner_user_id: str) -> dict:
    """Record which account a linked device acts for; the first pull checks the log agrees."""
    identity = get_user_identity()
    identity["user_id"] = owner_user_id
    _write_identity(identity)
    return identity


def linked_device_id(identity: dict) -> str | None:
    """For a linked device, its device_id (first contact must find it in the log); else None."""
    return identity.get("device_id") if identity.get("linked_device") else None


def _write_identity(identity: dict) -> None:
    os.makedirs(os.path.dirname(USER_IDENTITY_PATH), exist_ok=True)
    fd = os.open(USER_IDENTITY_PATH, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        json.dump(identity, f, indent=2)


def set_user_identity(user_name: str, master_fernet: Fernet | None = None) -> dict:
    """
    Create or rename the local user identity.

    With master_fernet it also gets this device's keys and sinduk_id (existing keys are kept).
    Without it only the name is stored; the keys are added when the first vault is created.
    """
    existing = get_user_identity()
    now = int(time.time())
    kept = {
        k: x for k, x in existing.items() if k not in ("encrypted_private_key", "has_fernet_enc", "legacy_user_ids")
    }
    identity = {
        **kept,
        "user_id": existing.get("user_id") or uuid.uuid4().hex[:12],
        "user_name": user_name,
        "created_at": existing.get("created_at", now),
        "updated_at": now,
    }
    if master_fernet is not None:
        identity = _with_device_keys(identity, existing, master_fernet)
    _write_identity(identity)
    logger.info(f"User identity set: {identity['user_id']} ({user_name})")
    return identity


def _normalize_server_url(server_url: str | None) -> str | None:
    """Normalize a sync server URL for consistent registry matching."""
    if not server_url:
        return None
    cleaned = server_url.strip().rstrip("/")
    return cleaned or None


def _init_vault_db(db_path: str) -> sqlite3.Connection:
    """Create the vault database tables; returns the open connection."""
    conn = sqlite3.connect(db_path)
    conn.execute("""
        CREATE TABLE IF NOT EXISTS secrets (
            id TEXT PRIMARY KEY,
            label TEXT,
            value_encrypted TEXT,
            type TEXT,
            created_by TEXT,
            creation_time INTEGER,
            update_time INTEGER
        )
    """)
    conn.execute("""
        CREATE TABLE IF NOT EXISTS members (
            user_id TEXT PRIMARY KEY,
            user_name TEXT,
            role TEXT NOT NULL DEFAULT 'viewer',
            wrapped_key BLOB,
            added_at INTEGER,
            public_key TEXT
        )
    """)
    conn.execute("""
        CREATE TABLE IF NOT EXISTS audit_log (
            id TEXT PRIMARY KEY,
            user_id TEXT,
            action TEXT,
            target_id TEXT,
            details TEXT,
            timestamp INTEGER
        )
    """)
    conn.commit()
    return conn


def _v2_import(v2, signer, key, records: list[dict], merge: bool, stats: dict) -> None:
    """Apply backup records to a vault as signed revisions (merge=True keeps existing ones)."""
    for rec in records:
        try:
            existing = v2.find(str(rec["id"]))
            if existing is not None and not existing.get("deleted") and merge:
                stats["skipped"] += 1
                continue
            v2.put(signer, key, str(rec["id"]), rec["label"], rec["type"], rec["secret"])
            stats["imported"] += 1
        except Exception as e:
            logger.error(f"Error importing vault secret {rec.get('id')}: {e}")
            stats["errors"] += 1


def _normalize_x25519_pk(public_key: str | None) -> str:
    """Accept 'x25519_pk_<b64>' or plain (url-safe, padded or not) base64; return unpadded base64url."""
    clean = (public_key or "").strip()
    if clean.startswith("x25519_pk_"):
        clean = clean[len("x25519_pk_") :]
    if not clean:
        return ""
    return _b64u_encode(base64.urlsafe_b64decode(clean + "=" * (-len(clean) % 4)))


class VaultManager:
    """
    Manages vault lifecycle, membership, and encryption.

    Each vault has:
    - A signed state file (membership log and encrypted records): the source of truth
    - A symmetric vault key, wrapped for each member's public key in that log
    - A local SQLite view of the state, for reads and history
    - An audit log tracking all operations
    """

    def __init__(self):
        os.makedirs(VAULTS_DIR, mode=0o700, exist_ok=True)
        self._registry_cache: dict | None = None
        self._registry_seen: tuple[int, int, int] | None = None
        # Per vault: the state file it was opened from, and the view key. A changed file means reopen.
        self._vault_fernets: dict[str, tuple[tuple[int, int, int] | None, Fernet]] = {}
        self._local = threading.local()

    # ------------------------------------------------------------------
    # Registry
    # ------------------------------------------------------------------

    def _load_registry(self) -> dict:
        """Load the vault registry from disk."""
        if os.path.exists(REGISTRY_PATH):
            with open(REGISTRY_PATH, "r") as f:
                return json.load(f)
        return {VAULTS_KEY: {}}

    @property
    def _registry(self) -> dict:
        """
        The vault registry, reread when another process or VaultManager changed the file.
        A long-running web UI would otherwise save its old copy over vaults created since.
        """
        stamp = self._file_stamp(REGISTRY_PATH)
        if self._registry_cache is None or stamp != self._registry_seen:
            self._registry_cache = self._load_registry()
            self._registry_seen = stamp
        return self._registry_cache

    @staticmethod
    def _file_stamp(path: str) -> tuple[int, int, int] | None:
        try:
            st = os.stat(path)
        except OSError:
            return None
        return st.st_mtime_ns, st.st_size, st.st_ino

    def _state_stamp(self, vault_name: str) -> tuple[int, int, int] | None:
        return self._file_stamp(v2_vault.state_path(self._get_vault_dir(vault_name)))

    def _save_registry(self):
        """Persist the vault registry to disk."""
        write_private(REGISTRY_PATH, json.dumps(self._registry_cache, indent=2))
        self._registry_seen = self._file_stamp(REGISTRY_PATH)

    @staticmethod
    def parse_project_vault(name: str) -> tuple[str | None, str | None]:
        """Split a 'project/env' vault name into (project, env), or (None, None)."""
        if "/" in name:
            project, env = name.split("/", 1)
            return project, env
        return None, None

    @staticmethod
    def format_project_vault(project: str, env: str) -> str:
        """Format a project and environment name into a canonical vault name."""
        p = project.strip().lower()
        e = env.strip().lower()
        if not p or not e:
            raise ValueError("Both project and env must be non-empty.")
        return f"{p}/{e}"

    def _validate_vault_name(self, name: str) -> str:
        """Validate vault name format (single name or 'project/env') and prevent traversal."""
        raw = name.strip()
        if not raw:
            raise ValueError("Vault name must be alphanumeric with hyphens/underscores (or '<project>/<env>')")
        if "\\" in raw or raw.startswith("/") or raw.endswith("/"):
            raise ValueError(f"Invalid vault name: '{name}'.")
        parts = raw.split("/")
        if len(parts) > 2:
            raise ValueError(f"Invalid vault name: '{name}'. Expected '<name>' or '<project>/<env>'.")
        for part in parts:
            if not part or part in (".", "..") or not all(c.isalnum() or c in "-_" for c in part):
                raise ValueError("Vault name must be alphanumeric with hyphens/underscores (or '<project>/<env>')")
        return "/".join(parts)

    def _get_vault_dir(self, vault_name: str) -> str:
        """Securely get absolute path to vault directory."""
        clean = self._validate_vault_name(vault_name)
        base = os.path.abspath(VAULTS_DIR)
        path = os.path.abspath(os.path.join(base, *clean.split("/")))
        if os.path.commonpath([base, path]) != base or path == base:
            raise ValueError("Path traversal attempt detected.")
        return path

    # ------------------------------------------------------------------
    # Vault CRUD
    # ------------------------------------------------------------------

    def create_vault(self, name: str, description: str = "", master_fernet: Fernet | None = None) -> dict:
        """
        Create a new vault, with the caller as its admin.

        Args:
            name: Unique vault name (alphanumeric + hyphens)
            description: Optional description
            master_fernet: The creator's personal Fernet instance (to wrap the vault key)

        Returns:
            Vault metadata dict

        Raises:
            ValueError: If name is invalid or already exists
        """
        name = self._validate_vault_name(name.strip().lower())
        if name in self._registry[VAULTS_KEY]:
            raise ValueError(f"Vault '{name}' already exists")

        identity = get_user_identity()
        if not identity:
            raise RuntimeError("User identity not set. Run 'sinduk team init' first.")
        if master_fernet is None:
            raise RuntimeError("Master Fernet key required to create vault")

        vault_dir = self._get_vault_dir(name)
        if os.path.exists(os.path.join(vault_dir, VAULT_DB_NAME)) or v2_vault.is_v2(vault_dir):
            raise ValueError(f"'{vault_dir}' already holds an unregistered vault; move it away first.")

        identity = self._ensure_device_identity(master_fernet)
        user_id, vault_id = identity["user_id"], uuid.uuid4().hex[:8]
        os.makedirs(vault_dir, mode=0o700, exist_ok=True)
        try:
            self._write_genesis(vault_dir, vault_id, identity, master_fernet)
        except Exception:
            shutil.rmtree(vault_dir)
            raise
        vault_meta = self._register_vault(name, vault_id, user_id, description)
        self._log_audit(name, user_id, "create_vault", vault_id, f"Vault '{name}' created")
        logger.info("Vault created by %s", user_id)
        return vault_meta

    def _write_genesis(self, vault_dir: str, vault_id: str, identity: dict, master_fernet: Fernet) -> None:
        """Write a new vault's state (a genesis op signed by its creator) and its local view."""
        from .core.crypto import generate_vault_aead_key
        from .core.membership import create_signed_op, replay_membership_log
        from .core.trust import trust_from_log

        ed_priv, x_priv = load_identity_keys(identity, master_fernet)
        user_id, key = identity["user_id"], generate_vault_aead_key()
        log = [
            create_signed_op(
                "genesis",
                vault_id,
                0,
                "",
                user_id,
                ed_priv,
                user_id,
                role="admin",
                public_keys={
                    "ed25519": identity["ed25519_pk"],
                    "x25519": identity["x25519_pk"],
                    "name": identity.get("user_name") or user_id,
                },
                key_epoch=1,
                wraps={user_id: _b64u_encode(wrap_vault_key_for_public_key(key, x_priv.public_key()))},
            )
        ]
        # Refuse to write a log this client could not itself verify, and pin it as trusted.
        trust = trust_from_log(log, replay_membership_log(log, expected_vault_id=vault_id))
        state = {
            "vault_id": vault_id,
            "membership_log": log,
            "records": [],
            "bundle_seq": 0,
            "last_bundle_hash": "",
            "trust": trust.to_dict(),
        }
        with open(v2_vault.state_path(vault_dir), "w", encoding="utf-8") as f:
            json.dump(state, f, indent=2)
        db_path = os.path.join(vault_dir, VAULT_DB_NAME)
        conn = _init_vault_db(db_path)
        try:
            v2_vault.V2Vault(vault_dir).materialize(conn, key)
        finally:
            conn.close()
        self._cache_local_vault_key(db_path, user_id, key, master_fernet)

    def _ensure_device_identity(self, master_fernet: Fernet) -> dict:
        """The local identity, given device keys now if it was set up without a master password."""
        identity = get_user_identity()
        if identity.get("kind") in ("machine", "recovery") or "encrypted_ed25519_sk" in identity:
            return identity
        return set_user_identity(identity.get("user_name", "admin"), master_fernet)

    def adopt_v2_vault(self, name: str, vault_id: str, owner: str) -> dict:
        """
        Register a v2 vault first received by pull (its state file is written by the caller).
        Creates the local SQLite view; refresh_v2_view fills it from the state.
        """
        name = self._validate_vault_name(name.strip().lower())
        if name in self._registry[VAULTS_KEY]:
            return self._registry[VAULTS_KEY][name]
        vault_dir = self._get_vault_dir(name)
        os.makedirs(vault_dir, mode=0o700, exist_ok=True)
        _init_vault_db(os.path.join(vault_dir, VAULT_DB_NAME)).close()
        return self._register_vault(name, vault_id, owner, "")

    def _register_vault(self, name: str, vault_id: str, owner: str, description: str) -> dict:
        now = int(time.time())
        project, env = self.parse_project_vault(name)
        vault_meta = {
            "id": vault_id,
            "name": name,
            "description": description,
            "owner": owner,
            "role_default": VaultRole.VIEWER.value,
            "created_at": now,
            "updated_at": now,
        }
        if project and env:
            vault_meta["project"] = project
            vault_meta["env"] = env
        from .sync_client import resolve_server_params

        active_server, _ = resolve_server_params()
        norm_server = _normalize_server_url(active_server)
        if norm_server:
            vault_meta["server_url"] = norm_server
        self._registry[VAULTS_KEY][name] = vault_meta
        self._save_registry()
        return vault_meta

    def list_vaults(self, server_url: str | None = None, include_all: bool = False) -> list[dict]:
        """
        List all vaults the current user has access to.

        Args:
            server_url: When provided (and ``include_all`` is False), return only
                local-only vaults (no ``server_url``) and vaults matching this server.
            include_all: When True, return accessible vaults across all servers.

        Returns:
            List of vault metadata dicts with the user's role
        """
        identity = get_user_identity()
        if not identity:
            return []

        user_id = identity["user_id"]
        norm_filter = None if include_all else _normalize_server_url(server_url)
        result = []

        for name, meta in self._registry[VAULTS_KEY].items():
            vault_server = _normalize_server_url(meta.get("server_url"))
            if norm_filter is not None and vault_server is not None and vault_server != norm_filter:
                continue

            vault_dir = self._get_vault_dir(name)
            db_path = os.path.join(vault_dir, VAULT_DB_NAME)
            if not os.path.exists(db_path):
                continue

            conn = sqlite3.connect(db_path)
            row = conn.execute("SELECT role FROM members WHERE user_id = ?", (user_id,)).fetchone()
            conn.close()

            if row:
                vault_info = {**meta, "role": row[0]}
                # Count secrets
                conn = sqlite3.connect(db_path)
                count = conn.execute("SELECT COUNT(*) FROM secrets").fetchone()[0]
                conn.close()
                vault_info["secret_count"] = count
                result.append(vault_info)

        return result

    def create_project(
        self,
        project: str,
        envs: list[str] | tuple[str, ...] = ("dev", "staging", "prod"),
        description: str = "",
        master_fernet: Fernet | None = None,
    ) -> list[dict]:
        """Create per-environment vaults (<project>/<env>) for a project."""
        clean_project = project.strip().lower()
        if not clean_project or not all(c.isalnum() or c in "-_" for c in clean_project):
            raise ValueError("Project name must be alphanumeric with hyphens/underscores only")
        env_list = [e.strip().lower() for e in envs if e.strip()]
        if not env_list:
            raise ValueError("At least one environment is required.")

        created = []
        for env in env_list:
            vault_name = self.format_project_vault(clean_project, env)
            meta = self.create_vault(vault_name, description=description, master_fernet=master_fernet)
            created.append(meta)
        return created

    def list_projects(self, server_url: str | None = None, include_all: bool = False) -> dict[str, list[dict]]:
        """Group accessible vaults by project name."""
        projects: dict[str, list[dict]] = {}
        for v in self.list_vaults(server_url=server_url, include_all=include_all):
            project = v.get("project")
            env = v.get("env")
            if not project or not env:
                project, env = self.parse_project_vault(v["name"])
            if project and env:
                projects.setdefault(project, []).append({**v, "project": project, "env": env})
        return projects

    def get_vault(self, name: str) -> dict | None:
        """Get vault metadata by name."""
        return self._registry[VAULTS_KEY].get(name)

    def delete_vault(self, name: str):
        """
        Delete this computer's copy of a vault. Any member may: the shared copy and other members'
        copies are untouched. Check local_sync_state() first, as this may be the only copy.

        Raises:
            ValueError: If vault doesn't exist
        """
        if name not in self._registry[VAULTS_KEY]:
            raise ValueError(f"Vault '{name}' not found")

        vault_dir = self._get_vault_dir(name)

        if os.path.exists(vault_dir):
            shutil.rmtree(vault_dir)
            if "/" in name:
                parent_dir = os.path.dirname(vault_dir)
                if os.path.isdir(parent_dir) and not os.listdir(parent_dir):
                    os.rmdir(parent_dir)

        del self._registry[VAULTS_KEY][name]
        self._save_registry()

        # Clear cached fernet
        self._vault_fernets.pop(name, None)

        logger.info("Vault deleted")

    # ------------------------------------------------------------------
    # Vault Key Management
    # ------------------------------------------------------------------

    def unlock_vault(self, name: str, master_fernet: Fernet | None = None) -> Fernet:
        """
        Unlock a vault by unwrapping its key with the user's master Fernet or X25519 private key.

        Args:
            name: Vault name
            master_fernet: The user's personal Fernet instance

        Returns:
            The vault's symmetric Fernet instance

        Raises:
            ValueError: If vault doesn't exist
            PermissionError: If user is not a member of this vault
        """
        cached = self._vault_fernets.get(name)
        if cached is not None and cached[0] == self._state_stamp(name):
            return cached[1]

        if name not in self._registry[VAULTS_KEY]:
            raise ValueError(f"Vault '{name}' not found")

        identity = get_user_identity()
        if not identity:
            raise PermissionError(PERMISSION_ERROR_MSG)

        vault_dir = self._get_vault_dir(name)
        db_path = os.path.join(vault_dir, VAULT_DB_NAME)

        if not os.path.exists(db_path):
            raise ValueError(f"Vault database for '{name}' not found")
        self._require_v2(name)
        return self.refresh_v2_view(name, master_fernet)

    def _require_v2(self, name: str) -> None:
        """Vaults from sinduk v2.1.0 or older have no signed state and can only be deleted."""
        if not v2_vault.is_v2(self._get_vault_dir(name)):
            raise ValueError(
                f"Vault '{name}' was created by sinduk v2.1.0 or older, which is no longer supported. "
                f"Delete it with 'sinduk team delete-vault {name}' and create it again."
            )

    def _read_cached_local_key(
        self, conn: sqlite3.Connection, user_id: str, master_fernet: Fernet | None
    ) -> bytes | None:
        if master_fernet is None:
            return None
        cached_row = conn.execute("SELECT wrapped_key FROM local_key_cache WHERE user_id = ?", (user_id,)).fetchone()
        if not cached_row:
            return None
        try:
            return master_fernet.decrypt(bytes(cached_row[0]))
        except Exception:
            return None

    def _cache_local_vault_key(self, db_path: str, user_id: str, raw_vault_key: bytes, master_fernet: Fernet) -> None:
        """Store master-fernet-wrapped vault key in the local-only cache table (never in members)."""
        try:
            local_wrapped = master_fernet.encrypt(raw_vault_key)
            conn = sqlite3.connect(db_path)
            conn.execute(SQL_CREATE_LOCAL_KEY_CACHE)
            conn.execute(
                "INSERT OR REPLACE INTO local_key_cache (user_id, wrapped_key, updated_at) VALUES (?, ?, ?)",
                (user_id, local_wrapped, int(time.time())),
            )
            conn.commit()
            conn.close()
        except Exception as e:
            logger.debug(f"Failed to cache local vault key: {e}")

    def get_raw_vault_key(self, name: str, master_fernet: Fernet) -> bytes:
        """Get the raw 32-byte symmetric key for a vault."""
        identity = get_user_identity()
        if not identity:
            raise PermissionError("No user identity configured")
        self._require_v2(name)
        return v2_vault.V2Vault(self._get_vault_dir(name)).vault_key(self._v2_signer(master_fernet))

    # ------------------------------------------------------------------
    # Live state (#147)
    # ------------------------------------------------------------------

    def _v2_signer(self, master_fernet: Fernet | None) -> "v2_vault.Signer":
        identity = get_user_identity()
        ed_priv, x_priv = load_identity_keys(identity, master_fernet)
        device_id = identity.get("device_id") or derive_device_id(_b64u_decode(identity["ed25519_pk"]))
        return v2_vault.Signer(identity["user_id"], device_id, ed_priv, x_priv)

    def refresh_v2_view(
        self, vault_name: str, master_fernet: Fernet | None, previous_key: bytes | None = None
    ) -> Fernet:
        """
        Make the SQLite view of a v2 vault match its state and return the view Fernet.

        Rebuilds the view when the state changed since it was built (a local change that
        crashed half way, or a pull) or when the vault key changed (history is re-encrypted).
        """
        vault_dir = self._get_vault_dir(vault_name)
        db_path = os.path.join(vault_dir, VAULT_DB_NAME)
        signer = self._v2_signer(master_fernet)
        stamp = self._state_stamp(vault_name)  # before reading, so a change in between is noticed later
        v2 = v2_vault.V2Vault(vault_dir)
        if not v2.signer_is_active(signer):
            conn = sqlite3.connect(db_path)
            try:
                v2_vault.clear_view(conn)
            finally:
                conn.close()
            self._vault_fernets.pop(vault_name, None)
            gone = (
                "This device was revoked from"
                if signer.user_id in v2.membership().members
                else "You are no longer a member of"
            )
            raise PermissionError(f"{gone} vault '{vault_name}'; its local copy was cleared.")
        key = v2.vault_key(signer)
        conn = sqlite3.connect(db_path)
        try:
            conn.execute(SQL_CREATE_LOCAL_KEY_CACHE)
            cached = self._read_cached_local_key(conn, signer.user_id, master_fernet)
            prior = previous_key or cached
            # Without a cached key (machine/recovery identity) a current view is already under this key.
            if (prior is not None and prior != key) or not v2_vault.view_is_current(conn, v2.state):
                previous_view = v2_vault.view_fernet(prior) if prior and prior != key else None
                v2.materialize(conn, key, previous_view=previous_view)
        finally:
            conn.close()
        if cached != key and master_fernet is not None:
            self._cache_local_vault_key(db_path, signer.user_id, key, master_fernet)
        fernet = v2_vault.view_fernet(key)
        self._vault_fernets[vault_name] = (stamp, fernet)
        return fernet

    def _v2_change(self, vault_name: str, master_fernet: Fernet | None, change):
        """
        Apply change(v2, signer, key) under the vault's state lock, save the signed result,
        then rebuild the SQLite view. Returns whatever change returns.
        """
        vault_dir = self._get_vault_dir(vault_name)
        signer = self._v2_signer(master_fernet)
        with v2_vault.V2Vault.editing(vault_dir) as v2:
            key = v2.vault_key(signer)
            result = change(v2, signer, key)
        self._vault_fernets.pop(vault_name, None)
        self.refresh_v2_view(vault_name, master_fernet, previous_key=key)
        return result

    # ------------------------------------------------------------------
    # Membership & RBAC
    # ------------------------------------------------------------------

    def _check_permission(self, vault_name: str, action: str):
        """Verify the current user has permission to perform an action."""
        identity = get_user_identity()
        if not identity:
            raise PermissionError(PERMISSION_ERROR_MSG)

        vault_dir = self._get_vault_dir(vault_name)
        db_path = os.path.join(vault_dir, VAULT_DB_NAME)

        if not os.path.exists(db_path):
            raise ValueError(f"Vault '{vault_name}' not found")
        self._require_v2(vault_name)

        conn = sqlite3.connect(db_path)
        row = conn.execute("SELECT role FROM members WHERE user_id = ?", (identity["user_id"],)).fetchone()
        conn.close()

        if not row:
            raise PermissionError(f"You are not a member of vault '{vault_name}'")

        role = VaultRole(row[0])
        if action not in ROLE_PERMISSIONS.get(role, set()):
            raise PermissionError(f"Role '{role.value}' does not have permission to '{action}'")

    def can_write(self, vault_name: str) -> bool:
        """Whether the current user may change (and so push) this vault."""
        try:
            self._check_permission(vault_name, "update_secret")
        except PermissionError:
            return False
        return True

    def add_member(
        self,
        vault_name: str,
        target_user_id: str,
        target_user_name: str,
        role: str,
        master_fernet: Fernet,
        target_public_key: str | None = None,
        target_signing_key: str | None = None,
    ):
        """
        Add a new member to a vault, wrapping the vault key for them.

        Args:
            vault_name: Vault name
            target_user_id: The member's user ID
            target_user_name: Display name for the member
            role: 'viewer', 'editor', or 'admin'
            master_fernet: Adder's master Fernet to unlock the vault key
            target_public_key: Optional X25519 public key (Base64 string) of the member
            target_signing_key: Optional Ed25519 public key (base64url) from the member's sinduk_id.
                Needed to carry the member into the signed v2 membership log.
        """
        self._check_permission(vault_name, "add_member")

        if role not in [r.value for r in VaultRole]:
            raise ValueError(f"Invalid role: {role}. Must be one of: viewer, editor, admin")

        self.unlock_vault(vault_name, master_fernet)
        x_b64 = _normalize_x25519_pk(target_public_key)
        self._v2_change(
            vault_name,
            master_fernet,
            lambda v2, sg, k: v2.add_member(
                sg, k, target_user_id, target_user_name, role, target_signing_key or "", x_b64
            ),
        )
        self._log_audit(
            vault_name,
            get_user_identity()["user_id"],
            "add_member",
            target_user_id,
            f"Added {target_user_name} as {role}",
        )

    def remove_member(
        self,
        vault_name: str,
        target_user_id: str,
        master_fernet: Fernet | None = None,
    ) -> dict:
        """
        Remove a member and always rotate the vault key, so they can't read anything written later.

        Returns {"exposed": [...]}: the secrets the member could read before removal. They keep
        any value they already saw, so those secrets should be changed at their source.
        """
        self._check_permission(vault_name, "remove_member")

        identity = get_user_identity()
        if target_user_id == identity["user_id"]:
            raise ValueError("Cannot remove yourself from the vault")
        if master_fernet is None:
            raise PermissionError("Removing a member rotates the vault key; the master password is required.")
        res = self._v2_change(vault_name, master_fernet, lambda v2, sg, k: v2.remove_member(sg, k, target_user_id))
        self._log_audit(vault_name, identity["user_id"], "remove_member", target_user_id, "Removed and rotated")
        return {"exposed": [e.label for e in res.exposure_report]}

    def rotate_vault_key(self, vault_name: str, master_fernet: Fernet) -> dict:
        """
        Rotate the vault's symmetric encryption key.
        Re-encrypts all secrets and re-wraps the new key for all remaining active members.
        Caller must have 'rotate_key' permission (Admin).
        """
        self._check_permission(vault_name, "rotate_key")
        self.unlock_vault(vault_name, master_fernet)
        res = self._v2_change(vault_name, master_fernet, lambda v2, sg, k: v2.rotate(sg, k))
        self._log_audit(
            vault_name, get_user_identity()["user_id"], "rotate_key", vault_name, f"Epoch {res.new_state.key_epoch}"
        )
        return {
            "secrets_reencrypted": len(res.exposure_report),
            "members_rewrapped": len(res.new_state.wrapped_keys),
        }

    def set_member_role(self, vault_name: str, target_user_id: str, new_role: str, master_fernet: Fernet | None = None):
        """Change a member's role in a vault (needs master_fernet to sign it)."""
        self._check_permission(vault_name, "set_role")

        if new_role not in [r.value for r in VaultRole]:
            raise ValueError(f"Invalid role: {new_role}. Must be one of: viewer, editor, admin")
        self._v2_change(vault_name, master_fernet, lambda v2, sg, k: v2.set_role(sg, k, target_user_id, new_role))
        self._log_audit(
            vault_name, get_user_identity()["user_id"], "set_role", target_user_id, f"Changed role to {new_role}"
        )

    def list_members(self, vault_name: str) -> list[dict]:
        """List all members of a vault."""
        vault_dir = self._get_vault_dir(vault_name)
        db_path = os.path.join(vault_dir, VAULT_DB_NAME)
        if not os.path.exists(db_path):
            return []
        conn = sqlite3.connect(db_path)
        try:
            rows = conn.execute("SELECT user_id, user_name, role, added_at, public_key FROM members").fetchall()
            conn.close()
            return [
                {
                    "user_id": r[0],
                    "user_name": r[1],
                    "role": r[2],
                    "added_at": r[3],
                    "public_key": r[4] if len(r) > 4 and r[4] else None,
                }
                for r in rows
            ]
        except sqlite3.OperationalError:
            rows = conn.execute("SELECT user_id, user_name, role, added_at FROM members").fetchall()
            conn.close()
            return [
                {"user_id": r[0], "user_name": r[1], "role": r[2], "added_at": r[3], "public_key": None} for r in rows
            ]

    def count_admins(self, vault_name: str) -> int:
        """Return the number of admin members in vault_name."""
        vault_dir = self._get_vault_dir(vault_name)
        db_path = os.path.join(vault_dir, VAULT_DB_NAME)
        if not os.path.exists(db_path):
            raise ValueError(f"Vault '{vault_name}' not found")
        conn = sqlite3.connect(db_path)
        count = conn.execute("SELECT COUNT(*) FROM members WHERE role = ?", (VaultRole.ADMIN.value,)).fetchone()[0]
        conn.close()
        return int(count)

    def has_fewer_than_two_admins(self, vault_name: str) -> bool:
        """Return True when a vault has fewer than 2 admins."""
        return self.count_admins(vault_name) < 2

    def _apply_recovery_membership(
        self,
        v2: "v2_vault.V2Vault",
        rec_signer: "v2_vault.Signer",
        target_signer: "v2_vault.Signer",
        target_identity: dict,
        remove_user_id: str | None,
        rotate_recovery: bool,
    ) -> tuple[str, bool, dict | None]:
        key = v2.vault_key(rec_signer)
        ms = v2.membership()
        target_uid = target_identity["user_id"]
        target_ed_pk = target_identity["ed25519_pk"]
        target_x_pk = _normalize_x25519_pk(target_identity.get("public_key") or target_identity.get("x25519_pk"))

        if target_uid not in ms.members:
            v2.add_member(
                rec_signer,
                key,
                target_uid,
                target_identity["user_name"],
                VaultRole.ADMIN.value,
                target_ed_pk,
                target_x_pk,
            )
            action = "added_admin"
        elif ms.members[target_uid].role != VaultRole.ADMIN.value:
            v2.set_role(rec_signer, key, target_uid, VaultRole.ADMIN.value)
            action = "promoted_admin"
        else:
            key = v2.rotate(rec_signer, key).new_vault_key
            action = "rewrapped_admin"

        removed = False
        if remove_user_id and remove_user_id in v2.membership().members:
            if remove_user_id in (target_uid, rec_signer.user_id):
                raise ValueError("Cannot remove the restored admin or active recovery key in the same operation.")
            key = v2.remove_member(rec_signer, key, remove_user_id).new_vault_key
            removed = True

        new_rec: dict | None = None
        if rotate_recovery:
            new_rec = create_recovery_identity()
            v2.add_member(
                target_signer,
                key,
                new_rec["user_id"],
                "recovery",
                VaultRole.ADMIN.value,
                new_rec["ed25519_pk"],
                new_rec["public_key"],
            )
            if rec_signer.user_id in v2.membership().members:
                v2.remove_member(target_signer, key, rec_signer.user_id)
        return action, removed, new_rec

    def restore_admin_with_recovery(
        self,
        vault_name: str,
        rec_identity: dict,
        target_identity: dict,
        master_fernet: Fernet,
        remove_user_id: str | None = None,
        rotate_recovery: bool = False,
    ) -> dict:
        """Use an offline recovery identity to restore or add target_identity as a vault admin."""
        vault_dir = self._get_vault_dir(vault_name)
        db_path = os.path.join(vault_dir, VAULT_DB_NAME)
        if not os.path.exists(db_path):
            raise ValueError(f"Vault '{vault_name}' not found")
        self._require_v2(vault_name)

        rec_ed, rec_x = load_identity_keys(rec_identity, None)
        rec_dev = rec_identity.get("device_id") or derive_device_id(_b64u_decode(rec_identity["ed25519_pk"]))
        rec_signer = v2_vault.Signer(rec_identity["user_id"], rec_dev, rec_ed, rec_x)

        target_uid = target_identity["user_id"]
        target_ed, target_x = load_identity_keys(target_identity, master_fernet)
        target_dev = target_identity.get("device_id") or derive_device_id(_b64u_decode(target_identity["ed25519_pk"]))
        target_signer = v2_vault.Signer(target_uid, target_dev, target_ed, target_x)

        with v2_vault.V2Vault.editing(vault_dir) as v2:
            action, removed, new_rec = self._apply_recovery_membership(
                v2, rec_signer, target_signer, target_identity, remove_user_id, rotate_recovery
            )

        v2 = v2_vault.V2Vault(vault_dir)
        view_key = v2.vault_key(target_signer)
        conn = sqlite3.connect(db_path)
        try:
            v2.materialize(conn, view_key)
        finally:
            conn.close()
        self._cache_local_vault_key(db_path, target_uid, view_key, master_fernet)
        self._vault_fernets.pop(vault_name, None)
        self._log_audit(vault_name, rec_signer.user_id, "recovery_restore", target_uid, f"Recovery action: {action}")
        return {
            "vault": vault_name,
            "action": action,
            "user_id": target_uid,
            "removed_lost_user": removed,
            "new_recovery": new_rec,
        }

    def _ensure_devices_table(self, conn: sqlite3.Connection) -> None:
        conn.execute("""
            CREATE TABLE IF NOT EXISTS vault_devices (
                device_id TEXT PRIMARY KEY,
                user_id TEXT NOT NULL,
                device_name TEXT NOT NULL,
                ed25519_pk TEXT NOT NULL,
                x25519_pk TEXT NOT NULL,
                wrapped_key BLOB,
                status TEXT NOT NULL DEFAULT 'active',
                added_at INTEGER NOT NULL,
                revoked_at INTEGER
            )
        """)

    def link_device(
        self,
        vault_name: str,
        target_user_id: str,
        device_id: str,
        device_name: str,
        ed25519_pk: str,
        x25519_pk: str,
        master_fernet: Fernet,
    ) -> dict:
        """Link a new device for target_user_id: a signed add_device op wrapping the vault key for it."""
        self._check_permission(vault_name, "list_secrets")
        identity = get_user_identity()
        caller_id = identity["user_id"]
        if caller_id != target_user_id:
            self._check_permission(vault_name, "add_member")

        raw_vault_key = self.get_raw_vault_key(vault_name, master_fernet)
        pub_bytes = _b64u_decode(x25519_pk)
        pub_obj = x25519.X25519PublicKey.from_public_bytes(pub_bytes)
        wrapped = wrap_vault_key_for_public_key(raw_vault_key, pub_obj)
        now = int(time.time())

        conn = self._get_vault_conn(vault_name)
        self._ensure_devices_table(conn)
        conn.execute(
            "INSERT OR REPLACE INTO vault_devices "
            "(device_id, user_id, device_name, ed25519_pk, x25519_pk, wrapped_key, status, added_at, revoked_at) "
            "VALUES (?, ?, ?, ?, ?, ?, 'active', ?, NULL)",
            (device_id, target_user_id, device_name, ed25519_pk, x25519_pk, wrapped, now),
        )
        conn.commit()
        self._v2_change(
            vault_name,
            master_fernet,
            lambda v2, sg, k: v2.add_device(sg, k, target_user_id, device_id, ed25519_pk, x25519_pk),
        )
        self._log_audit(vault_name, caller_id, "link_device", device_id, f"Linked device '{device_name}'")
        return {"vault": vault_name, "device_id": device_id, "user_id": target_user_id, "status": "active"}

    def revoke_device(self, vault_name: str, device_id: str, master_fernet: Fernet) -> dict:
        """
        Revoke a device and rotate the vault key, so it can't read anything written afterwards.

        The device is found in the signed log (any admin can revoke it, not
        only the one who linked it); the local device table is updated only after the signed
        revoke_device + rotate_key ops are saved.
        """
        self._check_permission(vault_name, "rotate_key")
        from .core.trust import device_owner

        owner = device_owner(v2_vault.V2Vault(self._get_vault_dir(vault_name)).membership(), device_id)
        if owner is None:
            raise ValueError(f"Device '{device_id}' is not linked in vault '{vault_name}'.")
        res = self._v2_change(vault_name, master_fernet, lambda v2, sg, k: v2.revoke_device(sg, k, owner, device_id))
        conn = self._get_vault_conn(vault_name)
        self._ensure_devices_table(conn)
        self._mark_device_revoked(conn, device_id)
        self._log_audit(vault_name, get_user_identity()["user_id"], "revoke_device", device_id, f"Revoked for {owner}")
        rotation = {
            "secrets_reencrypted": len(res.exposure_report),
            "members_rewrapped": len(res.new_state.wrapped_keys),
        }
        return {"vault": vault_name, "device_id": device_id, "status": "revoked", "rotation": rotation}

    @staticmethod
    def _mark_device_revoked(conn: sqlite3.Connection, device_id: str) -> None:
        conn.execute(
            "UPDATE vault_devices SET status = 'revoked', wrapped_key = NULL, revoked_at = ? WHERE device_id = ?",
            (int(time.time()), device_id),
        )
        conn.commit()

    def list_devices(self, vault_name: str) -> list[dict]:
        """
        List linked and revoked devices in vault_name. The active devices
        come from the signed log; revoked ones from this machine's local record.
        """
        self._check_permission(vault_name, "list_secrets")
        conn = self._get_vault_conn(vault_name)
        self._ensure_devices_table(conn)
        rows = conn.execute(
            "SELECT device_id, user_id, device_name, status, added_at, revoked_at "
            "FROM vault_devices ORDER BY added_at DESC"
        ).fetchall()
        local = {
            r[0]: {
                "device_id": r[0],
                "user_id": r[1],
                "device_name": r[2],
                "status": r[3],
                "added_at": r[4],
                "revoked_at": r[5],
            }
            for r in rows
        }
        ms = v2_vault.V2Vault(self._get_vault_dir(vault_name)).membership()
        active = {
            dev_id: {
                **local.get(dev_id, {"device_name": dev_id, "added_at": None}),
                "device_id": dev_id,
                "user_id": uid,
                "status": "active",
                "revoked_at": None,
            }
            for uid, m in ms.members.items()
            for dev_id in m.devices
        }
        revoked = [{**d, "status": "revoked"} for dev_id, d in local.items() if dev_id not in active]
        return [*active.values(), *revoked]

    # ------------------------------------------------------------------
    # Request Inbox Operations (Phase 5)
    # ------------------------------------------------------------------

    def _ensure_requests_table(self, conn: sqlite3.Connection) -> None:
        conn.execute("""
            CREATE TABLE IF NOT EXISTS vault_requests (
                id TEXT PRIMARY KEY,
                action TEXT NOT NULL,
                subject_user_id TEXT NOT NULL,
                subject_name TEXT NOT NULL,
                role TEXT NOT NULL DEFAULT 'viewer',
                sinduk_id TEXT NOT NULL DEFAULT '',
                safety_code TEXT NOT NULL DEFAULT '',
                status TEXT NOT NULL DEFAULT 'pending',
                requested_by TEXT NOT NULL DEFAULT 'org',
                resolved_by TEXT,
                created_at INTEGER NOT NULL,
                resolved_at INTEGER
            )
        """)

    def create_vault_request(
        self,
        vault_name: str,
        action: str,
        subject_user_id: str,
        subject_name: str,
        role: str = "viewer",
        sinduk_id: str = "",
        safety_code: str = "",
        requested_by: str = "org",
    ) -> dict:
        """Queue a pending add_member or remove_member request in vault_name's local inbox."""
        if action not in ("add_member", "remove_member"):
            raise ValueError(f"Unsupported request action: {action!r}")
        self._check_permission(vault_name, "list_secrets")
        if sinduk_id and not safety_code:
            from .core.identity import decode_sinduk_id

            pub = decode_sinduk_id(sinduk_id)
            safety_code = pub.safety_code
            subject_user_id = subject_user_id or pub.user_id
            subject_name = subject_name or pub.name

        req_id = f"req_{uuid.uuid4().hex[:10]}"
        now = int(time.time())
        conn = self._get_vault_conn(vault_name)
        self._ensure_requests_table(conn)
        conn.execute(
            "INSERT INTO vault_requests "
            "(id, action, subject_user_id, subject_name, role, sinduk_id, safety_code, "
            "status, requested_by, created_at) "
            "VALUES (?, ?, ?, ?, ?, ?, ?, 'pending', ?, ?)",
            (req_id, action, subject_user_id, subject_name, role, sinduk_id, safety_code, requested_by, now),
        )
        conn.commit()
        return {
            "id": req_id,
            "vault": vault_name,
            "action": action,
            "subject_user_id": subject_user_id,
            "subject_name": subject_name,
            "role": role,
            "sinduk_id": sinduk_id,
            "safety_code": safety_code,
            "status": "pending",
            "requested_by": requested_by,
            "created_at": now,
        }

    def list_vault_requests(self, vault_name: str, status: str | None = "pending") -> list[dict]:
        """List requests in vault_name's local inbox."""
        self._check_permission(vault_name, "list_secrets")
        conn = self._get_vault_conn(vault_name)
        self._ensure_requests_table(conn)
        if status:
            rows = conn.execute(
                "SELECT id, action, subject_user_id, subject_name, role, sinduk_id, safety_code, "
                "status, requested_by, resolved_by, created_at, resolved_at "
                "FROM vault_requests WHERE status = ? ORDER BY created_at DESC",
                (status,),
            ).fetchall()
        else:
            rows = conn.execute(
                "SELECT id, action, subject_user_id, subject_name, role, sinduk_id, safety_code, "
                "status, requested_by, resolved_by, created_at, resolved_at "
                "FROM vault_requests ORDER BY created_at DESC"
            ).fetchall()
        return [
            {
                "id": r[0],
                "vault": vault_name,
                "action": r[1],
                "subject_user_id": r[2],
                "subject_name": r[3],
                "role": r[4],
                "sinduk_id": r[5],
                "safety_code": r[6],
                "status": r[7],
                "requested_by": r[8],
                "resolved_by": r[9],
                "created_at": r[10],
                "resolved_at": r[11],
            }
            for r in rows
        ]

    def approve_vault_request(self, vault_name: str, request_id: str, master_fernet: Fernet) -> dict:
        """Approve and sign a pending add_member or remove_member request as a vault admin."""
        conn = self._get_vault_conn(vault_name)
        self._ensure_requests_table(conn)
        row = conn.execute(
            "SELECT action, subject_user_id, subject_name, role, sinduk_id, status FROM vault_requests WHERE id = ?",
            (request_id,),
        ).fetchone()
        if not row:
            raise ValueError(f"Request '{request_id}' not found in vault '{vault_name}'.")
        action, subject_id, subject_name, role, sinduk_id, status = row
        if status != "pending":
            raise ValueError(f"Request '{request_id}' is already '{status}'.")

        rotated = False
        if action == "add_member":
            self._check_permission(vault_name, "add_member")
            pub_key = None
            signing_key = None
            if sinduk_id:
                from .core.identity import decode_sinduk_id

                pub_ident = decode_sinduk_id(sinduk_id)
                pub_key = "x25519_pk_" + base64.urlsafe_b64encode(pub_ident.x25519_pk).decode("ascii")
                signing_key = _b64u_encode(pub_ident.ed25519_pk)
                subject_id = pub_ident.user_id
                subject_name = subject_name or pub_ident.name
            self.add_member(
                vault_name,
                subject_id,
                subject_name,
                role=role,
                master_fernet=master_fernet,
                target_public_key=pub_key,
                target_signing_key=signing_key,
            )
        elif action == "remove_member":
            self._check_permission(vault_name, "remove_member")
            self.remove_member(vault_name, subject_id, master_fernet=master_fernet)
            rotated = True
        else:
            raise ValueError(f"Unsupported action: {action}")

        now = int(time.time())
        resolver = get_user_identity().get("user_id", "")
        conn.execute(
            "UPDATE vault_requests SET status = 'approved', resolved_by = ?, resolved_at = ? WHERE id = ?",
            (resolver, now, request_id),
        )
        conn.commit()
        return {
            "id": request_id,
            "vault": vault_name,
            "action": action,
            "subject_user_id": subject_id,
            "status": "approved",
            "rotated": rotated,
        }

    def reject_vault_request(self, vault_name: str, request_id: str) -> dict:
        """Reject a pending vault request as a vault admin."""
        self._check_permission(vault_name, "add_member")
        conn = self._get_vault_conn(vault_name)
        self._ensure_requests_table(conn)
        now = int(time.time())
        resolver = get_user_identity().get("user_id", "")
        cur = conn.execute(
            "UPDATE vault_requests SET status = 'rejected', resolved_by = ?, resolved_at = ? "
            "WHERE id = ? AND status = 'pending'",
            (resolver, now, request_id),
        )
        conn.commit()
        if cur.rowcount == 0:
            raise ValueError(f"Pending request '{request_id}' not found in vault '{vault_name}'.")
        return {"id": request_id, "vault": vault_name, "status": "rejected"}

    # ------------------------------------------------------------------
    # Vault Secrets Operations
    # ------------------------------------------------------------------

    def _get_vault_conn(self, vault_name: str) -> sqlite3.Connection:
        """Get a thread-local connection to a vault's database."""
        attr = f"vault_conn_{vault_name}"
        if not hasattr(self._local, attr) or getattr(self._local, attr) is None:
            vault_dir = self._get_vault_dir(vault_name)
            db_path = os.path.join(vault_dir, VAULT_DB_NAME)
            setattr(self._local, attr, sqlite3.connect(db_path, check_same_thread=False))
        return getattr(self._local, attr)

    def _ensure_revisions_table(self, conn: sqlite3.Connection) -> None:
        """Ensure the per-record revision history table exists."""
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

    def save_secret(self, vault_name: str, label: str, secret: str, secret_type: str, master_fernet: Fernet):
        """Save a secret to a vault."""
        self._check_permission(vault_name, "create_secret")
        new_id = uuid.uuid4().hex[:8]
        self._v2_change(vault_name, master_fernet, lambda v2, sg, k: v2.put(sg, k, new_id, label, secret_type, secret))
        self._log_audit(vault_name, get_user_identity()["user_id"], "create", new_id, f"Created secret '{label}'")
        return new_id

    def get_secret(self, vault_name: str, secret_id: str, master_fernet: Fernet | None = None) -> dict | None:
        """Get a secret from a vault by ID."""
        self._check_permission(vault_name, "get_secret")
        vault_fernet = self.unlock_vault(vault_name, master_fernet)

        conn = self._get_vault_conn(vault_name)
        row = conn.execute(
            "SELECT id, label, value_encrypted, type, created_by, creation_time, update_time "
            "FROM secrets WHERE id = ?",
            (secret_id,),
        ).fetchone()

        if not row:
            return None

        try:
            value = vault_fernet.decrypt(row[2].encode()).decode()
        except Exception as e:
            logger.error("Decryption failed for vault secret %s", e)
            return None

        identity = get_user_identity()
        self._log_audit(vault_name, identity["user_id"], "read", secret_id, f"Read secret '{row[1]}'")

        return {
            "id": row[0],
            "label": row[1],
            "secret": value,
            "type": row[3],
            "created_by": row[4],
            "creation_time": row[5],
            "update_time": row[6],
        }

    def get_secret_by_id(self, vault_name: str, secret_id: str, master_fernet: Fernet | None = None) -> dict | None:
        """Alias for get_secret."""
        return self.get_secret(vault_name, secret_id, master_fernet)

    def list_secrets(self, vault_name: str) -> list[tuple]:
        """List all secrets in a vault (without decrypting values)."""
        self._check_permission(vault_name, "list_secrets")

        conn = self._get_vault_conn(vault_name)
        return [
            (row[0], row[1], row[2], row[3], row[4], row[5])
            for row in conn.execute(
                "SELECT id, label, type, created_by, creation_time, update_time "
                "FROM secrets ORDER BY creation_time DESC"
            )
        ]

    def update_secret(self, vault_name: str, secret_id: str, new_value: str, master_fernet: Fernet):
        """Update an existing secret in a vault."""
        self._check_permission(vault_name, "update_secret")
        self.unlock_vault(vault_name, master_fernet)
        row = (
            self._get_vault_conn(vault_name)
            .execute("SELECT label, type FROM secrets WHERE id = ?", (secret_id,))
            .fetchone()
        )
        if not row:
            raise ValueError(f"Secret with ID '{secret_id}' not found in vault '{vault_name}'")
        self._v2_change(
            vault_name, master_fernet, lambda v2, sg, k: v2.put(sg, k, secret_id, row[0], row[1], new_value)
        )
        self._log_audit(vault_name, get_user_identity()["user_id"], "update", secret_id, "Updated secret value")

    def delete_secret(self, vault_name: str, secret_id: str, master_fernet: Fernet | None = None):
        """Delete a secret by ID from a vault (needs master_fernet to sign the tombstone)."""
        self._check_permission(vault_name, "delete_secret")
        self._v2_change(vault_name, master_fernet, lambda v2, sg, k: v2.delete(sg, k, secret_id))
        self._log_audit(vault_name, get_user_identity()["user_id"], "delete", secret_id, "Deleted secret")

    def _resolve_revision_secret_id(self, conn: sqlite3.Connection, label_or_id: str) -> str:
        """Resolve a secret ID or label from revisions or active secrets."""
        self._ensure_revisions_table(conn)
        row = conn.execute(
            "SELECT vault_secret_id FROM secret_revisions "
            "WHERE vault_secret_id = ? OR label = ? ORDER BY updated_at DESC LIMIT 1",
            (label_or_id, label_or_id),
        ).fetchone()
        if row:
            return str(row[0])
        active = conn.execute(
            "SELECT id FROM secrets WHERE id = ? OR label = ? LIMIT 1",
            (label_or_id, label_or_id),
        ).fetchone()
        if active:
            return str(active[0])
        raise ValueError(f"Secret '{label_or_id}' not found.")

    def get_secret_history(self, vault_name: str, label_or_id: str) -> list[dict]:
        """Return revision history metadata for a secret (without decrypting values)."""
        self._check_permission(vault_name, "list_secrets")
        conn = self._get_vault_conn(vault_name)
        secret_id = self._resolve_revision_secret_id(conn, label_or_id)
        rows = conn.execute(
            "SELECT vault_secret_id, rev, label, type, author, updated_at, deleted "
            "FROM secret_revisions WHERE vault_secret_id = ? ORDER BY rev DESC",
            (secret_id,),
        ).fetchall()
        if not rows:
            active = conn.execute(
                "SELECT id, label, type, created_by, update_time FROM secrets WHERE id = ?",
                (secret_id,),
            ).fetchone()
            if active:
                return [
                    {
                        "id": active[0],
                        "rev": 1,
                        "label": active[1],
                        "type": active[2],
                        "author": active[3],
                        "updated_at": active[4],
                        "deleted": False,
                    }
                ]
        return [
            {
                "id": r[0],
                "rev": int(r[1]),
                "label": r[2],
                "type": r[3],
                "author": r[4],
                "updated_at": int(r[5]),
                "deleted": bool(r[6]),
            }
            for r in rows
        ]

    def rollback_secret(self, vault_name: str, label_or_id: str, rev: int, master_fernet: Fernet) -> dict:
        """Roll back a secret to revision `rev` by creating a new revision with its value."""
        self._check_permission(vault_name, "update_secret")
        vault_fernet = self.unlock_vault(vault_name, master_fernet)
        conn = self._get_vault_conn(vault_name)
        secret_id = self._resolve_revision_secret_id(conn, label_or_id)

        target = conn.execute(
            "SELECT label, value_encrypted, type, deleted FROM secret_revisions "
            "WHERE vault_secret_id = ? AND rev = ?",
            (secret_id, rev),
        ).fetchone()
        if not target:
            raise ValueError(f"Revision {rev} not found for '{label_or_id}' in vault '{vault_name}'.")
        if int(target[3]) == 1:
            raise ValueError(f"Revision {rev} is a deleted tombstone and cannot be restored directly.")

        label, old_enc, stype, _ = target
        plaintext = vault_fernet.decrypt(old_enc.encode()).decode()
        identity = get_user_identity()
        user_id = identity.get("user_id", "")
        rec = self._v2_change(
            vault_name, master_fernet, lambda v2, sg, k: v2.put(sg, k, secret_id, label, stype, plaintext)
        )
        self._log_audit(
            vault_name, user_id, "rollback", secret_id, f"Rolled back '{label}' to rev {rev} (new rev {rec['rev']})"
        )
        return {"id": secret_id, "label": label, "rolled_back_to": rev, "new_rev": int(rec["rev"])}

    @staticmethod
    def _read_deleted_secret_entry(conn: sqlite3.Connection, sid: str) -> dict | None:
        latest = conn.execute(
            "SELECT rev, label, type, author, updated_at, deleted FROM secret_revisions "
            "WHERE vault_secret_id = ? ORDER BY rev DESC LIMIT 1",
            (sid,),
        ).fetchone()
        if not latest or int(latest[5]) != 1:
            return None
        prev = conn.execute(
            "SELECT rev, label, type FROM secret_revisions "
            "WHERE vault_secret_id = ? AND deleted = 0 ORDER BY rev DESC LIMIT 1",
            (sid,),
        ).fetchone()
        prev_label = prev[1] if prev else ""
        prev_type = prev[2] if prev else ""
        return {
            "id": sid,
            "label": str(latest[1] or prev_label or sid),
            "type": str(latest[2] or prev_type or "password"),
            "author": str(latest[3] or ""),
            "deleted_at": int(latest[4] or 0),
            "latest_rev": int(latest[0]),
            "restore_rev": int(prev[0]) if prev else None,
        }

    def list_deleted_secrets(self, vault_name: str) -> list[dict]:
        """List deleted tombstone secrets whose active row has been removed."""
        self._check_permission(vault_name, "list_secrets")
        conn = self._get_vault_conn(vault_name)
        self._ensure_revisions_table(conn)
        active_ids = {str(r[0]) for r in conn.execute("SELECT id FROM secrets").fetchall()}
        rev_ids = [
            str(r[0])
            for r in conn.execute("SELECT DISTINCT vault_secret_id FROM secret_revisions").fetchall()
            if str(r[0]) not in active_ids
        ]
        deleted_items = [entry for sid in rev_ids if (entry := self._read_deleted_secret_entry(conn, sid)) is not None]
        deleted_items.sort(key=lambda item: item["deleted_at"], reverse=True)
        return deleted_items

    def restore_deleted_secret(self, vault_name: str, label_or_id: str, master_fernet: Fernet) -> dict:
        """Restore a deleted tombstone secret from its latest non-deleted revision."""
        self._check_permission(vault_name, "update_secret")
        conn = self._get_vault_conn(vault_name)
        secret_id = self._resolve_revision_secret_id(conn, label_or_id)
        prev = conn.execute(
            "SELECT rev FROM secret_revisions WHERE vault_secret_id = ? AND deleted = 0 ORDER BY rev DESC LIMIT 1",
            (secret_id,),
        ).fetchone()
        if not prev:
            raise ValueError(f"No restorable non-deleted revision found for '{label_or_id}' in vault '{vault_name}'.")
        return self.rollback_secret(vault_name, secret_id, int(prev[0]), master_fernet)

    def compact_vault(
        self,
        vault_name: str,
        keep_revisions: int = 10,
        tombstone_max_age_days: int = 90,
        now: int | None = None,
    ) -> dict[str, int]:
        """Cap per-record revision history at keep_revisions and prune tombstones older than tombstone_max_age_days."""
        if keep_revisions < 1:
            raise ValueError("keep_revisions must be at least 1.")
        self._check_permission(vault_name, "delete_secret")
        conn = self._get_vault_conn(vault_name)
        self._ensure_revisions_table(conn)

        cutoff = int(now if now is not None else time.time()) - (tombstone_max_age_days * 86400)
        tomb_cur = conn.execute(
            "DELETE FROM secret_revisions WHERE deleted = 1 AND updated_at < ?",
            (cutoff,),
        )
        pruned_tombstones = tomb_cur.rowcount

        pruned_revisions = 0
        secret_ids = [r[0] for r in conn.execute("SELECT DISTINCT vault_secret_id FROM secret_revisions").fetchall()]
        for sid in secret_ids:
            old_revs = conn.execute(
                "SELECT rev FROM secret_revisions WHERE vault_secret_id = ? ORDER BY rev DESC LIMIT -1 OFFSET ?",
                (sid, keep_revisions),
            ).fetchall()
            for (rev_num,) in old_revs:
                conn.execute(
                    "DELETE FROM secret_revisions WHERE vault_secret_id = ? AND rev = ?",
                    (sid, rev_num),
                )
                pruned_revisions += 1

        conn.commit()
        return {"pruned_revisions": pruned_revisions, "pruned_tombstones": pruned_tombstones}

    def get_secrets_by_label(self, vault_name: str, label: str, master_fernet: Fernet | None = None) -> list[dict]:
        """Retrieve secrets matching label from a vault."""
        self._check_permission(vault_name, "get_secret")
        vault_fernet = self.unlock_vault(vault_name, master_fernet)

        conn = self._get_vault_conn(vault_name)
        rows = conn.execute(
            "SELECT id, label, value_encrypted, type, created_by, creation_time, update_time "
            "FROM secrets WHERE label = ? ORDER BY creation_time DESC",
            (label,),
        ).fetchall()

        identity = get_user_identity()
        results = []
        for r in rows:
            try:
                decrypted = vault_fernet.decrypt(r[2].encode()).decode()
            except Exception as e:
                logger.error("Failed to decrypt secret in vault: %s", e)
                decrypted = None
            results.append(
                {
                    "id": r[0],
                    "label": r[1],
                    "secret": decrypted,
                    "type": r[3],
                    "created_by": r[4],
                    "creation_time": r[5],
                    "update_time": r[6],
                }
            )

        if results and results[0]["secret"] is not None:
            target_id = str(results[0].get("id") or "")
            self._log_audit(vault_name, identity.get("user_id", ""), "read", target_id, f"Read secret '{label}'")

        return results

    # ------------------------------------------------------------------
    # Audit Log
    # ------------------------------------------------------------------

    def _log_audit(
        self,
        vault_name: str,
        user_id: str,
        action: str,
        target_id: str | None = "",
        details: str = "",
    ):
        """Write an entry to the vault's audit log."""
        try:
            conn = self._get_vault_conn(vault_name)
            conn.execute(
                "INSERT INTO audit_log (id, user_id, action, target_id, details, timestamp) "
                "VALUES (?, ?, ?, ?, ?, ?)",
                (uuid.uuid4().hex[:8], user_id, action, target_id or "", details, int(time.time())),
            )
            conn.commit()
        except Exception as e:
            logger.error("Failed to write audit log: %s", e)

    def get_audit_log(self, vault_name: str, limit: int = 50) -> list[dict]:
        """Retrieve audit log entries for a vault."""
        self._check_permission(vault_name, "audit_log")

        conn = self._get_vault_conn(vault_name)
        rows = conn.execute(
            "SELECT id, user_id, action, target_id, details, timestamp "
            "FROM audit_log ORDER BY timestamp DESC LIMIT ?",
            (limit,),
        ).fetchall()

        return [
            {
                "id": r[0],
                "user_id": r[1],
                "action": r[2],
                "target_id": r[3],
                "details": r[4],
                "timestamp": r[5],
            }
            for r in rows
        ]

    # ------------------------------------------------------------------
    # Vault Backup / Restore (Phase 2)
    # ------------------------------------------------------------------

    def export_vault_backup(self, vault_name: str, backup_password: str, master_fernet: Fernet) -> bytes:
        """
        Export all secrets in a vault to an encrypted backup blob with self-contained salt.

        The secrets are decrypted with the vault key and re-encrypted with
        a backup password so the file is safe to share via any channel.

        Args:
            vault_name: Name of the vault to export
            backup_password: Password to encrypt the backup
            master_fernet: User's personal Fernet (to unwrap vault key)

        Returns:
            Encrypted backup bytes with self-contained salt
        """
        self._check_permission(vault_name, "get_secret")
        vault_fernet = self.unlock_vault(vault_name, master_fernet)

        conn = self._get_vault_conn(vault_name)
        records = []
        for row in conn.execute(
            "SELECT id, label, value_encrypted, type, created_by, creation_time, update_time FROM secrets"
        ):
            try:
                plain = vault_fernet.decrypt(row[2].encode()).decode()
            except Exception as e:
                logger.error(f"Skipping {row[0]} during vault backup: {e}")
                continue
            records.append(
                {
                    "id": row[0],
                    "label": row[1],
                    "secret": plain,
                    "type": row[3],
                    "created_by": row[4],
                    "creation_time": row[5],
                    "update_time": row[6],
                }
            )

        # Include vault metadata & members
        meta = self.get_vault(vault_name)
        members = self.list_members(vault_name)

        payload = json.dumps(
            {
                "vault": meta,
                "members": members,
                "secrets": records,
            }
        ).encode()
        return encode_bundle(payload, backup_password)

    def import_vault_backup(
        self,
        vault_name: str,
        blob: bytes,
        backup_password: str,
        master_fernet: Fernet,
        merge: bool = True,
    ) -> dict:
        """
        Import secrets from an encrypted vault backup.

        If the vault doesn't exist yet, it will be created.
        If it exists, secrets are merged or overwritten based on the merge flag.

        Args:
            vault_name: Target vault name
            blob: Encrypted backup bytes
            backup_password: Password used when backup was created
            master_fernet: User's personal Fernet
            merge: True = skip duplicates; False = overwrite

        Returns:
            {"imported": int, "skipped": int, "errors": int}
        """
        from .store import get_salt

        payload = decode_bundle(blob, backup_password, fallback_salt=get_salt())
        data = json.loads(payload.decode())
        records = data.get("secrets", [])

        # Create vault if it doesn't exist
        if vault_name not in self._registry[VAULTS_KEY]:
            self.create_vault(
                vault_name, description=data.get("vault", {}).get("description", ""), master_fernet=master_fernet
            )

        identity = get_user_identity()
        stats = {"imported": 0, "skipped": 0, "errors": 0}
        self._v2_change(vault_name, master_fernet, lambda v2, sg, k: _v2_import(v2, sg, k, records, merge, stats))

        self._log_audit(
            vault_name,
            identity.get("user_id", "unknown"),
            "import",
            "",
            f"Imported {stats['imported']} secrets from backup",
        )
        return stats

    # ------------------------------------------------------------------
    # Vault Sync Status Tracking
    # ------------------------------------------------------------------

    def set_vault_server_url(self, vault_name: str, server_url: str | None) -> None:
        """Associate (or clear) the sync server URL for a vault in the local registry."""
        if vault_name not in self._registry[VAULTS_KEY]:
            return
        meta = self._registry[VAULTS_KEY][vault_name]
        norm = _normalize_server_url(server_url)
        if norm:
            meta["server_url"] = norm
        else:
            meta.pop("server_url", None)
        self._save_registry()

    def update_sync_status(
        self,
        vault_name: str,
        last_push_at: int | None = None,
        last_push_version: int | None = None,
        last_push_checksum: str | None = None,
        last_pull_at: int | None = None,
        last_pull_version: int | None = None,
        last_pull_checksum: str | None = None,
        server_url: str | None = None,
    ):
        """Update sync status tracking metadata for a vault."""
        if vault_name not in self._registry[VAULTS_KEY]:
            return
        meta = self._registry[VAULTS_KEY][vault_name]
        norm_server = _normalize_server_url(server_url)
        if norm_server:
            meta["server_url"] = norm_server
        sync_status = meta.get("sync_status", {})

        if last_push_at is not None:
            sync_status["last_push_at"] = last_push_at
        if last_push_version is not None:
            sync_status["last_push_version"] = last_push_version
        if last_push_checksum is not None:
            sync_status["last_push_checksum"] = last_push_checksum

        if last_pull_at is not None:
            sync_status["last_pull_at"] = last_pull_at
        if last_pull_version is not None:
            sync_status["last_pull_version"] = last_pull_version
        if last_pull_checksum is not None:
            sync_status["last_pull_checksum"] = last_pull_checksum

        meta["sync_status"] = sync_status
        self._save_registry()

    def get_sync_status(self, vault_name: str) -> dict:
        """Get sync status tracking metadata for a vault."""
        if vault_name not in self._registry[VAULTS_KEY]:
            return {}
        return self._registry[VAULTS_KEY][vault_name].get("sync_status", {})
