"""
Vault management for team secrets sharing.

Each vault is an isolated secrets store with its own:
- SQLite database (vault.db)
- Encryption salt (vault_salt.bin)
- Symmetric key wrapped per-member (vault_key.enc)

Vaults allow secrets to be grouped and shared independently while
preserving sinduk's local-first, zero-knowledge philosophy.
"""

import json
import os
import time
import uuid
import sqlite3
import base64
import threading
from enum import Enum
import hashlib
from cryptography.fernet import Fernet
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import x25519
from .core.crypto import (
    X25519_WRAP_PREFIX,
    wrap_vault_key_for_public_key,
    unwrap_vault_key_with_private_key,
)
from .core.bundle import BUNDLE_MAGIC, BUNDLE_SALT_SIZE, encode_bundle, decode_bundle  # noqa: F401
from .core.identity import _b64u_decode, _b64u_encode, decode_recovery_identity, get_machine_identity_from_env
from .log import get_logger

logger = get_logger("sinduk.vault")

VAULTS_KEY = "vaults"
VAULT_DB_NAME = "vault.db"
SINDUK_DIR = os.path.expanduser("~/.config/sinduk")
PACLI_DIR = SINDUK_DIR  # Backwards-compatibility alias
VAULTS_DIR = os.path.join(SINDUK_DIR, VAULTS_KEY)
REGISTRY_PATH = os.path.join(VAULTS_DIR, "vault_registry.json")
USER_IDENTITY_PATH = os.path.join(SINDUK_DIR, "user_identity.json")

SQL_ADD_PUBLIC_KEY_COLUMN = "ALTER TABLE members ADD COLUMN public_key TEXT"
SQL_ADD_SIGNING_KEY_COLUMN = "ALTER TABLE members ADD COLUMN signing_public_key TEXT"
SQL_CREATE_LOCAL_KEY_CACHE = """
    CREATE TABLE IF NOT EXISTS local_key_cache (
        user_id TEXT PRIMARY KEY,
        wrapped_key BLOB NOT NULL,
        updated_at INTEGER NOT NULL
    )
"""
PERMISSION_ERROR_MSG = "No user identity configured. Run 'sinduk team init' first."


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
        "delete_vault",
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


def ensure_user_keypair(master_fernet: Fernet | None = None) -> dict:
    """
    Ensure the current user identity has an X25519 keypair.
    Upgrades legacy identities transparently.
    """
    identity = get_user_identity()
    if not identity:
        return {}
    if "public_key" in identity and "encrypted_private_key" in identity:
        return identity

    priv = x25519.X25519PrivateKey.generate()
    pub_bytes = priv.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    pub_b64 = base64.urlsafe_b64encode(pub_bytes).decode()
    fingerprint = hashlib.sha256(pub_bytes).hexdigest()[:16]

    priv_bytes = priv.private_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PrivateFormat.Raw,
        encryption_algorithm=serialization.NoEncryption(),
    )

    if master_fernet:
        enc_priv = master_fernet.encrypt(priv_bytes).decode()
        identity["has_fernet_enc"] = True
    else:
        enc_priv = base64.urlsafe_b64encode(priv_bytes).decode()
        identity["has_fernet_enc"] = False

    identity["public_key"] = pub_b64
    identity["fingerprint"] = fingerprint
    identity["encrypted_private_key"] = enc_priv
    identity["updated_at"] = int(time.time())

    os.makedirs(os.path.dirname(USER_IDENTITY_PATH), exist_ok=True)
    with open(USER_IDENTITY_PATH, "w") as f:
        json.dump(identity, f, indent=2)
    return identity


def get_user_private_key(master_fernet: Fernet | None = None) -> x25519.X25519PrivateKey:
    """
    Retrieve and decrypt the user's (or active machine identity's) X25519 private key.
    """
    identity = get_user_identity()
    if identity.get("kind") in ("machine", "recovery") and identity.get("x25519_sk"):
        return x25519.X25519PrivateKey.from_private_bytes(_b64u_decode(identity["x25519_sk"]))

    if master_fernet is None:
        raise PermissionError("Master key is required to decrypt user identity private key.")
    if not identity or "encrypted_private_key" not in identity:
        identity = ensure_user_keypair(master_fernet)
    if not identity or "encrypted_private_key" not in identity:
        raise RuntimeError("Failed to obtain user identity keypair")

    enc_priv = identity["encrypted_private_key"]
    if identity.get("has_fernet_enc", True):
        try:
            priv_bytes = master_fernet.decrypt(enc_priv.encode())
        except Exception:
            try:
                priv_bytes = base64.urlsafe_b64decode(enc_priv.encode())
                identity["encrypted_private_key"] = master_fernet.encrypt(priv_bytes).decode()
                identity["has_fernet_enc"] = True
                with open(USER_IDENTITY_PATH, "w") as f:
                    json.dump(identity, f, indent=2)
            except Exception:
                raise PermissionError("Incorrect master password or corrupted identity key.")
    else:
        priv_bytes = base64.urlsafe_b64decode(enc_priv.encode())
        identity["encrypted_private_key"] = master_fernet.encrypt(priv_bytes).decode()
        identity["has_fernet_enc"] = True
        with open(USER_IDENTITY_PATH, "w") as f:
            json.dump(identity, f, indent=2)

    return x25519.X25519PrivateKey.from_private_bytes(priv_bytes)


def set_user_identity(user_name: str, master_fernet: Fernet | None = None) -> dict:
    """
    Create or update local user identity with an X25519 keypair.

    Args:
        user_name: Human-readable name for this user
        master_fernet: User's master Fernet to encrypt private key

    Returns:
        dict with 'user_id', 'user_name', 'public_key', 'fingerprint'
    """
    existing = get_user_identity()
    user_id = existing.get("user_id", uuid.uuid4().hex[:12])

    priv = x25519.X25519PrivateKey.generate()
    pub_bytes = priv.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    pub_b64 = base64.urlsafe_b64encode(pub_bytes).decode()
    fingerprint = hashlib.sha256(pub_bytes).hexdigest()[:16]

    priv_bytes = priv.private_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PrivateFormat.Raw,
        encryption_algorithm=serialization.NoEncryption(),
    )

    if master_fernet:
        enc_priv = master_fernet.encrypt(priv_bytes).decode()
        has_fernet = True
    else:
        enc_priv = base64.urlsafe_b64encode(priv_bytes).decode()
        has_fernet = False

    identity = {
        "user_id": user_id,
        "user_name": user_name,
        "public_key": pub_b64,
        "fingerprint": fingerprint,
        "encrypted_private_key": enc_priv,
        "has_fernet_enc": has_fernet,
        "created_at": existing.get("created_at", int(time.time())),
        "updated_at": int(time.time()),
    }
    os.makedirs(os.path.dirname(USER_IDENTITY_PATH), exist_ok=True)
    with open(USER_IDENTITY_PATH, "w") as f:
        json.dump(identity, f, indent=2)
    logger.info(f"User identity set: {user_id} ({user_name}), pubkey={pub_b64[:12]}...")
    return identity


def _normalize_server_url(server_url: str | None) -> str | None:
    """Normalize a sync server URL for consistent registry matching."""
    if not server_url:
        return None
    cleaned = server_url.strip().rstrip("/")
    return cleaned or None


class VaultManager:
    """
    Manages vault lifecycle, membership, and encryption.

    Each vault has:
    - Its own SQLite DB for secrets
    - A unique salt for key derivation
    - A symmetric vault key, wrapped (encrypted) with each member's master key
    - An audit log tracking all operations
    """

    def __init__(self):
        os.makedirs(VAULTS_DIR, exist_ok=True)
        self._registry = self._load_registry()
        self._vault_fernets: dict[str, Fernet] = {}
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

    def _save_registry(self):
        """Persist the vault registry to disk."""
        with open(REGISTRY_PATH, "w") as f:
            json.dump(self._registry, f, indent=2)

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
        Create a new vault with its own encryption key.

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

        user_id = identity["user_id"]
        vault_id = uuid.uuid4().hex[:8]
        vault_dir = self._get_vault_dir(name)
        os.makedirs(vault_dir, mode=0o700, exist_ok=True)

        # Generate unique salt for this vault
        vault_salt = os.urandom(16)
        salt_path = os.path.join(vault_dir, "vault_salt.bin")
        flags = os.O_WRONLY | os.O_CREAT | os.O_TRUNC
        with open(os.open(salt_path, flags, 0o600), "wb") as f:
            f.write(vault_salt)

        # Generate a random vault key (32 bytes, base64-encoded for Fernet)
        vault_key = Fernet.generate_key()

        # Wrap (encrypt) the vault key with the creator's master Fernet
        if master_fernet is None:
            raise RuntimeError("Master Fernet key required to create vault")
        wrapped_key = master_fernet.encrypt(vault_key)

        # Store the wrapped key
        key_path = os.path.join(vault_dir, "vault_key.enc")
        with open(os.open(key_path, flags, 0o600), "wb") as f:
            f.write(wrapped_key)

        # Initialize vault database
        db_path = os.path.join(vault_dir, VAULT_DB_NAME)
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
        # Add creator as admin
        creator_pub = identity.get("public_key", "")
        conn.execute(
            "INSERT INTO members (user_id, user_name, role, wrapped_key, added_at, public_key) "
            "VALUES (?, ?, ?, ?, ?, ?)",
            (user_id, identity["user_name"], VaultRole.ADMIN.value, wrapped_key, int(time.time()), creator_pub),
        )
        conn.commit()
        conn.close()

        # Update registry
        now = int(time.time())
        project, env = self.parse_project_vault(name)
        vault_meta = {
            "id": vault_id,
            "name": name,
            "description": description,
            "owner": user_id,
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

        # Log creation
        self._log_audit(name, user_id, "create_vault", vault_id, f"Vault '{name}' created")

        logger.info("Vault created by %s", user_id)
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
        Delete a vault and all its data.

        Args:
            name: Vault name

        Raises:
            ValueError: If vault doesn't exist
            PermissionError: If caller is not admin
        """
        if name not in self._registry[VAULTS_KEY]:
            raise ValueError(f"Vault '{name}' not found")

        self._check_permission(name, "delete_vault")

        vault_dir = self._get_vault_dir(name)
        import shutil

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
        if name in self._vault_fernets:
            return self._vault_fernets[name]

        if name not in self._registry[VAULTS_KEY]:
            raise ValueError(f"Vault '{name}' not found")

        identity = get_user_identity()
        if not identity:
            raise PermissionError(PERMISSION_ERROR_MSG)

        user_id = identity["user_id"]
        vault_dir = self._get_vault_dir(name)
        db_path = os.path.join(vault_dir, VAULT_DB_NAME)

        if not os.path.exists(db_path):
            raise ValueError(f"Vault database for '{name}' not found")

        conn = sqlite3.connect(db_path)
        conn.execute(SQL_CREATE_LOCAL_KEY_CACHE)
        row = conn.execute("SELECT wrapped_key FROM members WHERE user_id = ?", (user_id,)).fetchone()
        if not row:
            conn.close()
            raise PermissionError(f"You are not a member of vault '{name}'")

        raw_vault_key = self._read_cached_local_key(conn, user_id, master_fernet)
        conn.close()

        if raw_vault_key is None:
            raw_vault_key = self._unwrap_member_key_row(db_path, user_id, row[0], master_fernet)

        vault_fernet = Fernet(raw_vault_key)
        self._vault_fernets[name] = vault_fernet
        return vault_fernet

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

    def _unwrap_member_key_row(self, db_path: str, user_id: str, wrapped_key, master_fernet: Fernet | None) -> bytes:
        wrapped_key_bytes = wrapped_key.encode() if isinstance(wrapped_key, str) else bytes(wrapped_key)
        if wrapped_key_bytes.startswith(X25519_WRAP_PREFIX):
            priv = get_user_private_key(master_fernet)
            raw_vault_key = unwrap_vault_key_with_private_key(wrapped_key_bytes, priv)
            if master_fernet is not None:
                self._cache_local_vault_key(db_path, user_id, raw_vault_key, master_fernet)
            return raw_vault_key
        if master_fernet is None:
            raise PermissionError("Failed to unwrap vault key: master password or machine identity required.")
        try:
            return master_fernet.decrypt(wrapped_key_bytes)
        except Exception:
            raise PermissionError("Failed to unwrap vault key. Incorrect master password.")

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
        user_id = identity["user_id"]
        vault_dir = self._get_vault_dir(name)
        db_path = os.path.join(vault_dir, VAULT_DB_NAME)

        conn = sqlite3.connect(db_path)
        row = conn.execute("SELECT wrapped_key FROM members WHERE user_id = ?", (user_id,)).fetchone()
        conn.close()

        if not row:
            raise PermissionError(f"You are not a member of vault '{name}'")

        wrapped_key = row[0]
        if isinstance(wrapped_key, str):
            wrapped_key_bytes = wrapped_key.encode()
        else:
            wrapped_key_bytes = bytes(wrapped_key)

        if wrapped_key_bytes.startswith(X25519_WRAP_PREFIX):
            priv = get_user_private_key(master_fernet)
            return unwrap_vault_key_with_private_key(wrapped_key_bytes, priv)

        return master_fernet.decrypt(wrapped_key_bytes)

    # ------------------------------------------------------------------
    # Membership & RBAC
    # ------------------------------------------------------------------

    def _check_permission(self, vault_name: str, action: str):
        """Verify the current user has permission to perform an action."""
        if vault_name not in self._registry[VAULTS_KEY]:
            self._registry = self._load_registry()
        identity = get_user_identity()
        if not identity:
            raise PermissionError(PERMISSION_ERROR_MSG)

        user_id = identity["user_id"]
        vault_dir = self._get_vault_dir(vault_name)
        db_path = os.path.join(vault_dir, VAULT_DB_NAME)

        if not os.path.exists(db_path):
            raise ValueError(f"Vault '{vault_name}' not found")

        conn = sqlite3.connect(db_path)
        row = conn.execute("SELECT role FROM members WHERE user_id = ?", (user_id,)).fetchone()
        conn.close()

        if not row:
            raise PermissionError(f"You are not a member of vault '{vault_name}'")

        role = VaultRole(row[0])
        if action not in ROLE_PERMISSIONS.get(role, set()):
            raise PermissionError(f"Role '{role.value}' does not have permission to '{action}'")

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

        vault_dir = self._get_vault_dir(vault_name)
        identity = get_user_identity()
        db_path = os.path.join(vault_dir, VAULT_DB_NAME)
        conn = sqlite3.connect(db_path)

        for alter in (SQL_ADD_PUBLIC_KEY_COLUMN, SQL_ADD_SIGNING_KEY_COLUMN):
            try:
                conn.execute(alter)
                conn.commit()
            except sqlite3.OperationalError:
                pass

        # Check if already a member
        existing = conn.execute("SELECT user_id FROM members WHERE user_id = ?", (target_user_id,)).fetchone()
        if existing:
            conn.close()
            raise ValueError(f"User '{target_user_id}' is already a member of vault '{vault_name}'")

        raw_vault_key = self.get_raw_vault_key(vault_name, master_fernet)

        clean_pub = target_public_key.strip() if target_public_key else None
        if clean_pub and clean_pub.startswith("x25519_pk_"):
            clean_pub = clean_pub[len("x25519_pk_") :]

        if clean_pub:
            pub_bytes = base64.urlsafe_b64decode(clean_pub.encode())
            rec_pub = x25519.X25519PublicKey.from_public_bytes(pub_bytes)
            wrapped_for_member = wrap_vault_key_for_public_key(raw_vault_key, rec_pub)
        else:
            wrapped_for_member = master_fernet.encrypt(raw_vault_key)

        now = int(time.time())
        conn.execute(
            "INSERT INTO members (user_id, user_name, role, wrapped_key, added_at, public_key, signing_public_key) "
            "VALUES (?, ?, ?, ?, ?, ?, ?)",
            (target_user_id, target_user_name, role, wrapped_for_member, now, clean_pub or "", target_signing_key),
        )
        conn.commit()
        conn.close()

        self._log_audit(
            vault_name,
            identity["user_id"],
            "add_member",
            target_user_id,
            f"Added {target_user_name} as {role}",
        )
        logger.info(f"Added member {target_user_name} ({target_user_id}) to vault '{vault_name}' as {role}")

    def remove_member(
        self,
        vault_name: str,
        target_user_id: str,
        master_fernet: Fernet | None = None,
        rotate_key: bool = False,
    ):
        """
        Remove a member from a vault and optionally rotate the vault key.
        """
        self._check_permission(vault_name, "remove_member")

        identity = get_user_identity()
        if target_user_id == identity["user_id"]:
            raise ValueError("Cannot remove yourself from the vault")

        vault_dir = self._get_vault_dir(vault_name)
        db_path = os.path.join(vault_dir, VAULT_DB_NAME)
        conn = sqlite3.connect(db_path)

        cursor = conn.execute("DELETE FROM members WHERE user_id = ?", (target_user_id,))
        conn.commit()
        conn.close()

        if cursor.rowcount == 0:
            raise ValueError(f"User '{target_user_id}' is not a member of vault '{vault_name}'")

        self._log_audit(
            vault_name,
            identity["user_id"],
            "remove_member",
            target_user_id,
            f"Removed user {target_user_id}",
        )
        logger.info(f"Removed member {target_user_id} from vault '{vault_name}'")

        if rotate_key and master_fernet is not None:
            self.rotate_vault_key(vault_name, master_fernet)

    def _reencrypt_vault_secrets(
        self, conn: sqlite3.Connection, old_fernet: Fernet, new_fernet: Fernet
    ) -> tuple[list[tuple[str, str]], list[str]]:
        rows = conn.execute("SELECT id, value_encrypted FROM secrets").fetchall()
        reencrypted: list[tuple[str, str]] = []
        failed: list[str] = []
        for sid, old_val_enc in rows:
            try:
                plain = old_fernet.decrypt(old_val_enc.encode()).decode()
                reencrypted.append((new_fernet.encrypt(plain.encode()).decode(), sid))
            except Exception as e:
                logger.error(f"Failed to decrypt secret {sid} during key rotation: {e}")
                failed.append(sid)
        return reencrypted, failed

    def _rewrap_vault_members(
        self, conn: sqlite3.Connection, caller_user_id: str, new_raw_vault_key: bytes
    ) -> tuple[list[tuple[bytes, str]], list[str], list[str]]:
        other_members = conn.execute(
            "SELECT user_id, public_key FROM members WHERE user_id != ?", (caller_user_id,)
        ).fetchall()
        rewrapped: list[tuple[bytes, str]] = []
        missing_pubkeys: list[str] = []
        failed_members: list[str] = []
        for m_uid, m_pub in other_members:
            if not m_pub or not m_pub.strip():
                missing_pubkeys.append(m_uid)
                continue
            clean_pub = m_pub.strip()
            if clean_pub.startswith("x25519_pk_"):
                clean_pub = clean_pub[len("x25519_pk_") :]
            try:
                pub_bytes = base64.urlsafe_b64decode(clean_pub.encode())
                rec_pub = x25519.X25519PublicKey.from_public_bytes(pub_bytes)
                rewrapped.append((wrap_vault_key_for_public_key(new_raw_vault_key, rec_pub), m_uid))
            except Exception as e:
                logger.warning(f"Could not re-wrap key for member {m_uid}: {e}")
                failed_members.append(m_uid)
        return rewrapped, missing_pubkeys, failed_members

    def rotate_vault_key(self, vault_name: str, master_fernet: Fernet) -> dict:
        """
        Rotate the vault's symmetric encryption key.
        Re-encrypts all secrets and re-wraps the new key for all remaining active members.
        Caller must have 'rotate_key' permission (Admin).
        """
        self._check_permission(vault_name, "rotate_key")
        old_fernet = self.unlock_vault(vault_name, master_fernet)

        vault_dir = self._get_vault_dir(vault_name)
        db_path = os.path.join(vault_dir, VAULT_DB_NAME)
        conn = sqlite3.connect(db_path)

        try:
            conn.execute(SQL_ADD_PUBLIC_KEY_COLUMN)
            conn.commit()
        except sqlite3.OperationalError:
            pass

        identity = get_user_identity()
        user_id = identity["user_id"]

        new_raw_vault_key = Fernet.generate_key()
        new_vault_fernet = Fernet(new_raw_vault_key)

        try:
            reencrypted_secrets, failed_secrets = self._reencrypt_vault_secrets(conn, old_fernet, new_vault_fernet)
            rewrapped_members, missing_pubkeys, failed_members = self._rewrap_vault_members(
                conn, user_id, new_raw_vault_key
            )

            reasons = []
            if failed_secrets:
                reasons.append(f"failed to decrypt secrets: {', '.join(failed_secrets)}")
            if missing_pubkeys:
                reasons.append(f"members missing public_key: {', '.join(missing_pubkeys)}")
            if failed_members:
                reasons.append(f"invalid public_key for members: {', '.join(failed_members)}")
            if reasons:
                raise ValueError(f"Atomic key rotation aborted ({'; '.join(reasons)})")

            caller_wrapped = master_fernet.encrypt(new_raw_vault_key)
            conn.execute("BEGIN IMMEDIATE")
            for new_val_enc, sid in reencrypted_secrets:
                conn.execute("UPDATE secrets SET value_encrypted = ? WHERE id = ?", (new_val_enc, sid))
            conn.execute("UPDATE members SET wrapped_key = ? WHERE user_id = ?", (caller_wrapped, user_id))
            for m_wrapped, m_uid in rewrapped_members:
                conn.execute("UPDATE members SET wrapped_key = ? WHERE user_id = ?", (m_wrapped, m_uid))
            conn.commit()
        except Exception:
            conn.rollback()
            raise
        finally:
            conn.close()

        rewrapped_count = 1 + len(rewrapped_members)
        secrets_count = len(reencrypted_secrets)

        # Update cached fernet
        self._vault_fernets[vault_name] = new_vault_fernet

        # Log audit
        self._log_audit(
            vault_name,
            user_id,
            "rotate_key",
            vault_name,
            f"Rotated vault key for {secrets_count} secrets and {rewrapped_count} members",
        )
        logger.info(f"Vault key rotated for '{vault_name}'")
        return {"secrets_reencrypted": secrets_count, "members_rewrapped": rewrapped_count}

    def set_member_role(self, vault_name: str, target_user_id: str, new_role: str):
        """Change a member's role in a vault."""
        self._check_permission(vault_name, "set_role")

        if new_role not in [r.value for r in VaultRole]:
            raise ValueError(f"Invalid role: {new_role}. Must be one of: viewer, editor, admin")

        vault_dir = self._get_vault_dir(vault_name)
        db_path = os.path.join(vault_dir, VAULT_DB_NAME)
        conn = sqlite3.connect(db_path)

        cursor = conn.execute("UPDATE members SET role = ? WHERE user_id = ?", (new_role, target_user_id))
        conn.commit()
        conn.close()

        if cursor.rowcount == 0:
            raise ValueError(f"User '{target_user_id}' is not a member of vault '{vault_name}'")

        identity = get_user_identity()
        self._log_audit(
            vault_name,
            identity["user_id"],
            "set_role",
            target_user_id,
            f"Changed role to {new_role}",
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

    def _append_v2_device_op(
        self,
        vault_name: str,
        op_type: str,
        subject_user_id: str,
        ed25519_pk: str,
        x25519_pk: str,
        device_id: str,
        master_fernet: Fernet,
    ) -> None:
        """Append a signed add_device / revoke_device op if v2_state.json exists."""
        vault_dir = self._get_vault_dir(vault_name)
        v2_path = os.path.join(vault_dir, "v2_state.json")
        if not os.path.exists(v2_path):
            return
        from .core.identity import load_device_keys
        from .core.membership import create_signed_op, replay_membership_log

        with open(v2_path, "r", encoding="utf-8") as f:
            v2_state = json.load(f)
        dev_id_rec = self._ensure_v2_device_identity(master_fernet)
        ed_priv, _ = load_device_keys(dev_id_rec, master_fernet)
        ops = v2_state.get("membership_log", [])
        if not ops:
            return
        state = replay_membership_log(ops)
        new_op = create_signed_op(
            op_type,
            vault_id=state.vault_id,
            seq=state.head_seq + 1,
            prev_hash=state.head_hash,
            author_user_id=dev_id_rec["user_id"],
            author_ed_priv=ed_priv,
            subject=subject_user_id,
            public_keys={"ed25519": ed25519_pk, "x25519": x25519_pk, "name": device_id},
        )
        ops.append(new_op)
        v2_state["membership_log"] = ops
        with open(v2_path, "w", encoding="utf-8") as f:
            json.dump(v2_state, f, indent=2)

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
        """Link a new device for target_user_id in vault_name and wrap the vault key for it."""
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
        self._append_v2_device_op(
            vault_name, "add_device", target_user_id, ed25519_pk, x25519_pk, device_id, master_fernet
        )
        self._log_audit(vault_name, caller_id, "link_device", device_id, f"Linked device '{device_name}'")
        return {"vault": vault_name, "device_id": device_id, "user_id": target_user_id, "status": "active"}

    def revoke_device(self, vault_name: str, device_id: str, master_fernet: Fernet) -> dict:
        """Revoke a device in vault_name and rotate the vault key."""
        self._check_permission(vault_name, "rotate_key")
        conn = self._get_vault_conn(vault_name)
        self._ensure_devices_table(conn)
        row = conn.execute(
            "SELECT user_id, device_name, ed25519_pk, x25519_pk, status FROM vault_devices WHERE device_id = ?",
            (device_id,),
        ).fetchone()
        if not row:
            raise ValueError(f"Device '{device_id}' not found in vault '{vault_name}'.")

        target_user_id, device_name, ed_pk, x_pk, _status = row
        now = int(time.time())
        conn.execute(
            "UPDATE vault_devices SET status = 'revoked', wrapped_key = NULL, revoked_at = ? WHERE device_id = ?",
            (now, device_id),
        )
        conn.commit()
        self._append_v2_device_op(vault_name, "revoke_device", target_user_id, ed_pk, x_pk, device_id, master_fernet)
        rotation = self.rotate_vault_key(vault_name, master_fernet)
        caller_id = get_user_identity()["user_id"]
        self._log_audit(vault_name, caller_id, "revoke_device", device_id, f"Revoked device '{device_name}'")
        return {"vault": vault_name, "device_id": device_id, "status": "revoked", "rotation": rotation}

    def list_devices(self, vault_name: str) -> list[dict]:
        """List linked and revoked devices in vault_name."""
        self._check_permission(vault_name, "list_secrets")
        conn = self._get_vault_conn(vault_name)
        self._ensure_devices_table(conn)
        rows = conn.execute(
            "SELECT device_id, user_id, device_name, status, added_at, revoked_at "
            "FROM vault_devices ORDER BY added_at DESC"
        ).fetchall()
        return [
            {
                "device_id": r[0],
                "user_id": r[1],
                "device_name": r[2],
                "status": r[3],
                "added_at": r[4],
                "revoked_at": r[5],
            }
            for r in rows
        ]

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
            if sinduk_id:
                from .core.identity import decode_sinduk_id

                pub_ident = decode_sinduk_id(sinduk_id)
                pub_key = "x25519_pk_" + base64.urlsafe_b64encode(pub_ident.x25519_pk).decode("ascii")
                subject_id = pub_ident.user_id
                subject_name = subject_name or pub_ident.name
            self.add_member(
                vault_name,
                subject_id,
                subject_name,
                role=role,
                master_fernet=master_fernet,
                target_public_key=pub_key,
            )
        elif action == "remove_member":
            self._check_permission(vault_name, "remove_member")
            self.remove_member(vault_name, subject_id, master_fernet=master_fernet, rotate_key=True)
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

    def _record_revision(
        self,
        conn: sqlite3.Connection,
        secret_id: str,
        label: str,
        value_encrypted: str,
        secret_type: str,
        author: str,
        updated_at: int,
        deleted: int = 0,
    ) -> int:
        self._ensure_revisions_table(conn)
        max_rev = conn.execute(
            "SELECT COALESCE(MAX(rev), 0) FROM secret_revisions WHERE vault_secret_id = ?",
            (secret_id,),
        ).fetchone()[0]
        new_rev = int(max_rev) + 1
        conn.execute(
            "INSERT INTO secret_revisions "
            "(vault_secret_id, rev, label, value_encrypted, type, author, updated_at, deleted) "
            "VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
            (secret_id, new_rev, label, value_encrypted, secret_type, author, updated_at, deleted),
        )
        return new_rev

    def save_secret(self, vault_name: str, label: str, secret: str, secret_type: str, master_fernet: Fernet):
        """Save a secret to a vault."""
        self._check_permission(vault_name, "create_secret")
        vault_fernet = self.unlock_vault(vault_name, master_fernet)

        identity = get_user_identity()
        user_id = identity.get("user_id", "")
        encrypted = vault_fernet.encrypt(secret.encode()).decode()
        now = int(time.time())
        new_id = uuid.uuid4().hex[:8]

        conn = self._get_vault_conn(vault_name)
        conn.execute(
            "INSERT INTO secrets (id, label, value_encrypted, type, created_by, creation_time, update_time) "
            "VALUES (?, ?, ?, ?, ?, ?, ?)",
            (new_id, label, encrypted, secret_type, user_id, now, now),
        )
        self._record_revision(conn, new_id, label, encrypted, secret_type, user_id, now, deleted=0)
        conn.commit()

        self._log_audit(
            vault_name,
            user_id,
            "create",
            new_id,
            f"Created secret '{label}'",
        )
        logger.info("Secret saved to vault")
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
        vault_fernet = self.unlock_vault(vault_name, master_fernet)

        encrypted = vault_fernet.encrypt(new_value.encode()).decode()
        now = int(time.time())
        identity = get_user_identity()
        user_id = identity.get("user_id", "")

        conn = self._get_vault_conn(vault_name)
        existing = conn.execute(
            "SELECT label, value_encrypted, type, created_by, update_time FROM secrets WHERE id = ?",
            (secret_id,),
        ).fetchone()
        if not existing:
            raise ValueError(f"Secret with ID '{secret_id}' not found in vault '{vault_name}'")

        self._ensure_revisions_table(conn)
        rev_count = conn.execute(
            "SELECT COUNT(*) FROM secret_revisions WHERE vault_secret_id = ?",
            (secret_id,),
        ).fetchone()[0]
        if rev_count == 0:
            self._record_revision(
                conn,
                secret_id,
                existing[0],
                existing[1],
                existing[2],
                existing[3] or user_id,
                int(existing[4] or now),
                deleted=0,
            )

        conn.execute(
            "UPDATE secrets SET value_encrypted = ?, update_time = ? WHERE id = ?",
            (encrypted, now, secret_id),
        )
        self._record_revision(conn, secret_id, existing[0], encrypted, existing[2], user_id, now, deleted=0)
        conn.commit()

        self._log_audit(vault_name, user_id, "update", secret_id, "Updated secret value")
        logger.info(f"Secret {secret_id} updated in vault '{vault_name}'")

    def delete_secret(self, vault_name: str, secret_id: str):
        """Delete a secret by ID from a vault."""
        self._check_permission(vault_name, "delete_secret")

        conn = self._get_vault_conn(vault_name)
        existing = conn.execute(
            "SELECT label, value_encrypted, type, created_by, update_time FROM secrets WHERE id = ?",
            (secret_id,),
        ).fetchone()
        if not existing:
            raise ValueError(f"Secret with ID '{secret_id}' not found in vault '{vault_name}'")

        now = int(time.time())
        identity = get_user_identity()
        user_id = identity.get("user_id", "")

        self._ensure_revisions_table(conn)
        rev_count = conn.execute(
            "SELECT COUNT(*) FROM secret_revisions WHERE vault_secret_id = ?",
            (secret_id,),
        ).fetchone()[0]
        if rev_count == 0:
            self._record_revision(
                conn,
                secret_id,
                existing[0],
                existing[1],
                existing[2],
                existing[3] or user_id,
                int(existing[4] or now),
                deleted=0,
            )

        conn.execute("DELETE FROM secrets WHERE id = ?", (secret_id,))
        self._record_revision(conn, secret_id, existing[0], "", existing[2], user_id, now, deleted=1)
        conn.commit()

        self._log_audit(vault_name, user_id, "delete", secret_id, "Deleted secret")
        logger.info(f"Secret {secret_id} deleted from vault '{vault_name}'")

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
        new_enc = vault_fernet.encrypt(plaintext.encode()).decode()
        now = int(time.time())
        identity = get_user_identity()
        user_id = identity.get("user_id", "")

        exists = conn.execute("SELECT 1 FROM secrets WHERE id = ?", (secret_id,)).fetchone()
        if exists:
            conn.execute(
                "UPDATE secrets SET value_encrypted = ?, update_time = ? WHERE id = ?",
                (new_enc, now, secret_id),
            )
        else:
            conn.execute(
                "INSERT INTO secrets (id, label, value_encrypted, type, created_by, creation_time, update_time) "
                "VALUES (?, ?, ?, ?, ?, ?, ?)",
                (secret_id, label, new_enc, stype, user_id, now, now),
            )
        new_rev = self._record_revision(conn, secret_id, label, new_enc, stype, user_id, now, deleted=0)
        conn.commit()

        self._log_audit(
            vault_name,
            user_id,
            "rollback",
            secret_id,
            f"Rolled back '{label}' to rev {rev} (new rev {new_rev})",
        )
        return {"id": secret_id, "label": label, "rolled_back_to": rev, "new_rev": new_rev}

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

        vault_fernet = self.unlock_vault(vault_name, master_fernet)
        conn = self._get_vault_conn(vault_name)
        identity = get_user_identity()
        stats = {"imported": 0, "skipped": 0, "errors": 0}

        for rec in records:
            try:
                existing = conn.execute("SELECT id FROM secrets WHERE id = ?", (rec["id"],)).fetchone()
                encrypted = vault_fernet.encrypt(rec["secret"].encode()).decode()

                if existing:
                    if merge:
                        stats["skipped"] += 1
                        continue
                    conn.execute(
                        "UPDATE secrets SET label=?, value_encrypted=?, type=?, "
                        "created_by=?, creation_time=?, update_time=? WHERE id=?",
                        (
                            rec["label"],
                            encrypted,
                            rec["type"],
                            rec.get("created_by", ""),
                            rec["creation_time"],
                            rec["update_time"],
                            rec["id"],
                        ),
                    )
                else:
                    conn.execute(
                        "INSERT INTO secrets "
                        "(id, label, value_encrypted, type, created_by, creation_time, update_time) "
                        "VALUES (?, ?, ?, ?, ?, ?, ?)",
                        (
                            rec["id"],
                            rec["label"],
                            encrypted,
                            rec["type"],
                            rec.get("created_by", identity.get("user_id", "")),
                            rec["creation_time"],
                            rec["update_time"],
                        ),
                    )
                stats["imported"] += 1
            except Exception as e:
                logger.error(f"Error importing vault secret {rec.get('id')}: {e}")
                stats["errors"] += 1

        conn.commit()

        self._log_audit(
            vault_name,
            identity.get("user_id", "unknown"),
            "import",
            "",
            f"Imported {stats['imported']} secrets from backup",
        )
        return stats

    # ------------------------------------------------------------------
    # Vault v2 Migration (sinduk migrate)
    # ------------------------------------------------------------------

    def _ensure_v2_device_identity(self, master_fernet: Fernet) -> dict:
        from .core.identity import generate_device_identity

        identity = get_user_identity()
        if "encrypted_ed25519_sk" not in identity or "encrypted_x25519_sk" not in identity:
            v2_ident = generate_device_identity(identity.get("user_name", "admin"), master_fernet)
            identity = {**identity, **v2_ident}
            with open(USER_IDENTITY_PATH, "w", encoding="utf-8") as f:
                json.dump(identity, f, indent=2)
        return identity

    def _migrate_v2_members(
        self,
        member_rows: list[tuple],
        skip_uids: set[str],
        vault_id: str,
        admin_uid: str,
        ed_priv,
        new_aead_key: bytes,
        ops: list[dict],
    ) -> list[str]:
        """
        Append signed add_member ops for members that can be carried into the v2 log.

        A v2 member is identified by the fingerprint of an Ed25519 signing key. Members added
        from a sinduk_id have that key stored; older rows hold only an X25519 key and a random
        user_id, so they are returned as pending_rekey and must share a sinduk_id again.
        """
        from .core.identity import derive_user_id
        from .core.membership import create_signed_op, op_hash

        pending_rekey: list[str] = []
        for m_uid, m_name, m_role, m_pub, m_sign in member_rows:
            if m_uid in skip_uids:
                continue
            x_pub = (m_pub or "").strip()
            if x_pub.startswith("x25519_pk_"):
                x_pub = x_pub[len("x25519_pk_") :]
            try:
                ed_raw = _b64u_decode(m_sign or "")
                x_raw = _b64u_decode(x_pub)
                if not x_raw or derive_user_id(ed_raw) != m_uid:
                    raise ValueError("no matching signing key")
            except Exception:
                pending_rekey.append(m_uid)
                continue
            rec_pub = x25519.X25519PublicKey.from_public_bytes(x_raw)
            wrapped = _b64u_encode(wrap_vault_key_for_public_key(new_aead_key, rec_pub))
            add_op = create_signed_op(
                "add_member",
                vault_id,
                len(ops),
                op_hash(ops[-1]),
                admin_uid,
                ed_priv,
                m_uid,
                role=m_role,
                public_keys={"ed25519": _b64u_encode(ed_raw), "x25519": _b64u_encode(x_raw), "name": m_name or m_uid},
                wraps={m_uid: wrapped},
            )
            ops.append(add_op)
        return pending_rekey

    def migrate_vault_to_v2(self, vault_name: str, master_fernet: Fernet) -> dict:
        """
        Migrate an existing v2.x vault to signed v3.0 format (epoch 1 AEAD + genesis op).
        Members without an X25519 public key are marked as pending_rekey.
        """
        from .core.crypto import generate_vault_aead_key
        from .core.identity import load_device_keys
        from .core.membership import create_signed_op, replay_membership_log
        from .core.records import create_signed_record

        self._check_permission(vault_name, "rotate_key")
        old_fernet = self.unlock_vault(vault_name, master_fernet)
        meta = self.get_vault(vault_name)
        if not meta:
            raise ValueError(f"Vault '{vault_name}' not found")

        legacy_uid = get_user_identity().get("user_id", "")
        identity = self._ensure_v2_device_identity(master_fernet)
        ed_priv, x_priv = load_device_keys(identity, master_fernet)
        admin_uid = identity["user_id"]
        admin_dev_id = identity["device_id"]

        vault_dir = self._get_vault_dir(vault_name)
        db_path = os.path.join(vault_dir, VAULT_DB_NAME)
        conn = sqlite3.connect(db_path)
        secret_rows = conn.execute("SELECT id, label, value_encrypted, type, update_time FROM secrets").fetchall()
        try:
            conn.execute(SQL_ADD_SIGNING_KEY_COLUMN)
            conn.commit()
        except sqlite3.OperationalError:
            pass
        member_rows = conn.execute(
            "SELECT user_id, user_name, role, public_key, signing_public_key FROM members"
        ).fetchall()
        conn.close()

        new_aead_key = generate_vault_aead_key()
        wraps: dict[str, str] = {
            admin_uid: _b64u_encode(wrap_vault_key_for_public_key(new_aead_key, x_priv.public_key()))
        }
        pub_info = {
            "ed25519": identity["ed25519_pk"],
            "x25519": identity["x25519_pk"],
            "name": identity.get("user_name", "admin"),
        }
        genesis = create_signed_op(
            "genesis",
            meta["id"],
            0,
            "",
            admin_uid,
            ed_priv,
            admin_uid,
            role="admin",
            public_keys=pub_info,
            key_epoch=1,
            wraps=wraps,
        )
        ops = [genesis]
        pending_rekey = self._migrate_v2_members(
            member_rows, {admin_uid, legacy_uid}, meta["id"], admin_uid, ed_priv, new_aead_key, ops
        )

        v2_records = [
            create_signed_record(
                new_aead_key,
                vault_id=meta["id"],
                record_id=sid,
                rev=1,
                key_epoch=1,
                author_user_id=admin_uid,
                author_device_id=admin_dev_id,
                author_ed_priv=ed_priv,
                label=label,
                secret_type=stype or "token",
                value=old_fernet.decrypt(val_enc.encode()).decode(),
                timestamp=utime,
            )
            for sid, label, val_enc, stype, utime in secret_rows
        ]

        # Refuse to write a log this client could not itself verify, and pin it as trusted.
        from .core.trust import trust_from_log

        trust = trust_from_log(ops, replay_membership_log(ops, expected_vault_id=meta["id"]))

        self._cache_local_vault_key(db_path, admin_uid, new_aead_key, master_fernet)
        v2_state_path = os.path.join(vault_dir, "v2_state.json")
        with open(v2_state_path, "w", encoding="utf-8") as f:
            json.dump(
                {
                    "vault_id": meta["id"],
                    "membership_log": ops,
                    "records": v2_records,
                    "pending_rekey": pending_rekey,
                    "bundle_seq": 0,
                    "last_bundle_hash": "",
                    "trust": trust.to_dict(),
                },
                f,
                indent=2,
            )

        return {
            "vault_id": meta["id"],
            "records_migrated": len(v2_records),
            "pending_rekey": pending_rekey,
            "key_epoch": 1,
        }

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
