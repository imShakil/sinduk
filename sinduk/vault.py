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
from . import v2_vault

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
V2_NEEDS_PASSWORD_MSG = "This vault uses signed v2 changes; the master password is required."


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


_V2_IDENTITY_FIELDS = (
    "device_id",
    "ed25519_pk",
    "x25519_pk",
    "encrypted_ed25519_sk",
    "encrypted_x25519_sk",
    "sinduk_id",
    "safety_code",
    "idp_binding",
)


def _with_v2_identity(identity: dict, existing: dict, user_name: str, master_fernet: Fernet | None) -> dict:
    """
    Give an identity its v2 device keys (Ed25519 + X25519, sinduk_id), keeping existing ones.

    The v2 user_id is the signing-key fingerprint; an earlier random user_id is kept in
    legacy_user_ids for vaults that still list it. A brand-new identity uses its v2 X25519
    key for v1 vaults too, so it has a single encryption key.
    """
    from .core.identity import generate_device_identity

    v2 = {k: existing[k] for k in _V2_IDENTITY_FIELDS if k in existing}
    if "encrypted_ed25519_sk" in v2:
        v2["user_id"] = existing["user_id"]
    elif master_fernet is not None:
        fresh = generate_device_identity(user_name, master_fernet)
        v2 = {k: fresh[k] for k in (*_V2_IDENTITY_FIELDS, "user_id") if k in fresh}
        if not existing:
            x_raw = _b64u_decode(fresh["x25519_pk"])
            identity["public_key"] = base64.urlsafe_b64encode(x_raw).decode()
            identity["fingerprint"] = hashlib.sha256(x_raw).hexdigest()[:16]
            identity["encrypted_private_key"] = fresh["encrypted_x25519_sk"]
            identity["has_fernet_enc"] = True
    else:
        return identity
    legacy = [i for i in identity_user_ids({**existing, "user_id": identity["user_id"]}) if i != v2["user_id"]]
    return {**identity, **v2, "legacy_user_ids": legacy}


def _identity_x25519_keys(master_fernet: Fernet | None) -> list[x25519.X25519PrivateKey]:
    """The identity's X25519 private keys: the v1 key and, if different, the v2 device key."""
    keys = [get_user_private_key(master_fernet)]
    identity = get_user_identity()
    if master_fernet is not None and "encrypted_x25519_sk" in identity:
        from .core.identity import load_device_keys

        v2_x = load_device_keys(identity, master_fernet)[1]
        raw = serialization.Encoding.Raw
        if v2_x.public_key().public_bytes(raw, serialization.PublicFormat.Raw) != keys[0].public_key().public_bytes(
            raw, serialization.PublicFormat.Raw
        ):
            keys.append(v2_x)
    return keys


def _unwrap_for_identity(wrapped: bytes, master_fernet: Fernet | None) -> bytes:
    """Open an X25519 wrap made for either of this identity's keys."""
    last: Exception | None = None
    for priv in _identity_x25519_keys(master_fernet):
        try:
            return unwrap_vault_key_with_private_key(wrapped, priv)
        except Exception as e:  # wrong key: try the next one
            last = e
    raise PermissionError(f"Failed to unwrap vault key: {last}")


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


def identity_user_ids(identity: dict) -> list[str]:
    """
    Every user_id this identity is known by, newest first.

    Creating a v2 device identity (sinduk migrate) changes user_id to the signing-key
    fingerprint. Vaults not migrated yet still list the earlier id, kept in legacy_user_ids.
    """
    ids = [identity.get("user_id", "")] + list(identity.get("legacy_user_ids", []))
    return [i for i in dict.fromkeys(ids) if i]


def _member_row(conn: sqlite3.Connection, identity: dict, columns: str):
    """Return (matched_user_id, *columns) for this identity's members row, or None."""
    for uid in identity_user_ids(identity):
        row = conn.execute(f"SELECT {columns} FROM members WHERE user_id = ?", (uid,)).fetchone()  # nosec B608
        if row:
            return (uid, *row)
    return None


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
    identity = _with_v2_identity(identity, existing, user_name, master_fernet)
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
    """Apply backup records to a v2 vault as signed revisions (merge=True keeps existing ones)."""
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


_V1_REMINDED: set[str] = set()


def _remind_v1(vault_name: str) -> None:
    """Once per process, point out that a vault is still on the v1 format (migration is explicit)."""
    if vault_name in _V1_REMINDED or os.environ.get("SINDUK_NO_MIGRATE_HINT"):
        return
    _V1_REMINDED.add(vault_name)
    import sys

    print(
        f"ℹ️  Vault '{vault_name}' still uses the v1 format. Run 'sinduk migrate {vault_name}' "
        "to sign changes and sync with Bundle v2.",
        file=sys.stderr,
    )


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
        conn = _init_vault_db(db_path)
        # Add creator as admin
        creator_pub = identity.get("public_key", "")
        conn.execute(
            "INSERT INTO members (user_id, user_name, role, wrapped_key, added_at, public_key) "
            "VALUES (?, ?, ?, ?, ?, ?)",
            (user_id, identity["user_name"], VaultRole.ADMIN.value, wrapped_key, int(time.time()), creator_pub),
        )
        conn.commit()
        conn.close()

        vault_meta = self._register_vault(name, vault_id, user_id, description)

        # Log creation
        self._log_audit(name, user_id, "create_vault", vault_id, f"Vault '{name}' created")

        logger.info("Vault created by %s", user_id)
        return vault_meta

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

        vault_dir = self._get_vault_dir(name)
        db_path = os.path.join(vault_dir, VAULT_DB_NAME)

        if not os.path.exists(db_path):
            raise ValueError(f"Vault database for '{name}' not found")
        if v2_vault.is_v2(vault_dir):
            return self.refresh_v2_view(name, master_fernet)
        _remind_v1(name)

        conn = sqlite3.connect(db_path)
        conn.execute(SQL_CREATE_LOCAL_KEY_CACHE)
        row = _member_row(conn, identity, "wrapped_key")
        if not row:
            conn.close()
            raise PermissionError(f"You are not a member of vault '{name}'")
        user_id = row[0]

        raw_vault_key = self._read_cached_local_key(conn, user_id, master_fernet)
        conn.close()

        if raw_vault_key is None:
            raw_vault_key = self._unwrap_member_key_row(db_path, user_id, row[1], master_fernet)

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
            raw_vault_key = _unwrap_for_identity(wrapped_key_bytes, master_fernet)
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
        vault_dir = self._get_vault_dir(name)
        if v2_vault.is_v2(vault_dir):
            return v2_vault.V2Vault(vault_dir).vault_key(self._v2_signer(master_fernet))
        db_path = os.path.join(vault_dir, VAULT_DB_NAME)

        conn = sqlite3.connect(db_path)
        row = _member_row(conn, identity, "wrapped_key")
        conn.close()

        if not row:
            raise PermissionError(f"You are not a member of vault '{name}'")

        wrapped_key = row[1]
        if isinstance(wrapped_key, str):
            wrapped_key_bytes = wrapped_key.encode()
        else:
            wrapped_key_bytes = bytes(wrapped_key)

        if wrapped_key_bytes.startswith(X25519_WRAP_PREFIX):
            return _unwrap_for_identity(wrapped_key_bytes, master_fernet)

        return master_fernet.decrypt(wrapped_key_bytes)

    # ------------------------------------------------------------------
    # Live v2 state (migrated vaults, #147)
    # ------------------------------------------------------------------

    def is_v2_vault(self, vault_name: str) -> bool:
        return v2_vault.is_v2(self._get_vault_dir(vault_name))

    def _v2_signer(self, master_fernet: Fernet | None) -> "v2_vault.Signer":
        from .core.identity import load_device_keys

        if master_fernet is None:
            raise PermissionError(V2_NEEDS_PASSWORD_MSG)
        identity = get_user_identity()
        if "encrypted_ed25519_sk" not in identity or "device_id" not in identity:
            raise PermissionError("No v2 device identity on this machine. Run 'sinduk migrate' or 'sinduk team init'.")
        ed_priv, x_priv = load_device_keys(identity, master_fernet)
        return v2_vault.Signer(identity["user_id"], identity["device_id"], ed_priv, x_priv)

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
            if prior != key or not v2_vault.view_is_current(conn, v2.state):
                previous_view = v2_vault.view_fernet(prior) if prior and prior != key else None
                v2.materialize(conn, key, previous_view=previous_view)
        finally:
            conn.close()
        if cached != key:
            self._cache_local_vault_key(db_path, signer.user_id, key, master_fernet)  # type: ignore[arg-type]
        fernet = v2_vault.view_fernet(key)
        self._vault_fernets[vault_name] = fernet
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
        if vault_name not in self._registry[VAULTS_KEY]:
            self._registry = self._load_registry()
        identity = get_user_identity()
        if not identity:
            raise PermissionError(PERMISSION_ERROR_MSG)

        vault_dir = self._get_vault_dir(vault_name)
        db_path = os.path.join(vault_dir, VAULT_DB_NAME)

        if not os.path.exists(db_path):
            raise ValueError(f"Vault '{vault_name}' not found")

        conn = sqlite3.connect(db_path)
        row = _member_row(conn, identity, "role")
        conn.close()

        if not row:
            raise PermissionError(f"You are not a member of vault '{vault_name}'")

        role = VaultRole(row[1])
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
        if self.is_v2_vault(vault_name):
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
            return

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
    ) -> dict:
        """
        Remove a member and always rotate the vault key, so they can't read anything written later.

        Returns {"exposed": [...]}: the secrets the member could read before removal. They keep
        any value they already saw, so those secrets should be changed at their source.
        """
        self._check_permission(vault_name, "remove_member")

        identity = get_user_identity()
        if target_user_id in identity_user_ids(identity):
            raise ValueError("Cannot remove yourself from the vault")
        if master_fernet is None:
            raise PermissionError("Removing a member rotates the vault key; the master password is required.")
        if self.is_v2_vault(vault_name):
            res = self._v2_change(vault_name, master_fernet, lambda v2, sg, k: v2.remove_member(sg, k, target_user_id))
            self._log_audit(vault_name, identity["user_id"], "remove_member", target_user_id, "Removed and rotated")
            return {"exposed": [e.label for e in res.exposure_report]}
        exposed = [row[1] for row in self.list_secrets(vault_name)]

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

        self.rotate_vault_key(vault_name, master_fernet)
        return {"exposed": exposed}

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
        if self.is_v2_vault(vault_name):
            res = self._v2_change(vault_name, master_fernet, lambda v2, sg, k: v2.rotate(sg, k))
            self._log_audit(
                vault_name, get_user_identity()["user_id"], "rotate_key", vault_name, f"Epoch {res.new_state.key_epoch}"
            )
            return {
                "secrets_reencrypted": len(res.exposure_report),
                "members_rewrapped": len(res.new_state.wrapped_keys),
            }

        vault_dir = self._get_vault_dir(vault_name)
        db_path = os.path.join(vault_dir, VAULT_DB_NAME)
        conn = sqlite3.connect(db_path)

        try:
            conn.execute(SQL_ADD_PUBLIC_KEY_COLUMN)
            conn.commit()
        except sqlite3.OperationalError:
            pass

        identity = get_user_identity()
        matched = _member_row(conn, identity, "role")
        user_id = matched[0] if matched else identity["user_id"]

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

    def set_member_role(self, vault_name: str, target_user_id: str, new_role: str, master_fernet: Fernet | None = None):
        """Change a member's role in a vault (migrated vaults need master_fernet to sign it)."""
        self._check_permission(vault_name, "set_role")

        if new_role not in [r.value for r in VaultRole]:
            raise ValueError(f"Invalid role: {new_role}. Must be one of: viewer, editor, admin")
        if self.is_v2_vault(vault_name):
            self._v2_change(vault_name, master_fernet, lambda v2, sg, k: v2.set_role(sg, k, target_user_id, new_role))
            self._log_audit(
                vault_name, get_user_identity()["user_id"], "set_role", target_user_id, f"Changed role to {new_role}"
            )
            return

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
        if not self.is_v2_vault(vault_name):
            raise ValueError(
                f"Vault '{vault_name}' uses the v1 format, which can't give a linked device access. "
                f"Run 'sinduk migrate {vault_name}' first."
            )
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
        if self.is_v2_vault(vault_name):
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

        In a migrated vault the device is found in the signed log (any admin can revoke it, not
        only the one who linked it); the local device table is updated only after the signed
        revoke_device + rotate_key ops are saved.
        """
        self._check_permission(vault_name, "rotate_key")
        if self.is_v2_vault(vault_name):
            return self._revoke_v2_device(vault_name, device_id, master_fernet)

        conn = self._get_vault_conn(vault_name)
        self._ensure_devices_table(conn)
        row = conn.execute(
            "SELECT user_id, device_name FROM vault_devices WHERE device_id = ?", (device_id,)
        ).fetchone()
        if not row:
            raise ValueError(f"Device '{device_id}' not found in vault '{vault_name}'.")
        rotation = self.rotate_vault_key(vault_name, master_fernet)
        self._mark_device_revoked(conn, device_id)
        self._log_audit(vault_name, get_user_identity()["user_id"], "revoke_device", device_id, f"Revoked '{row[1]}'")
        return {"vault": vault_name, "device_id": device_id, "status": "revoked", "rotation": rotation}

    def _revoke_v2_device(self, vault_name: str, device_id: str, master_fernet: Fernet) -> dict:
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
        List linked and revoked devices in vault_name. For a migrated vault the active devices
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
        if not self.is_v2_vault(vault_name):
            return list(local.values())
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
        if self.is_v2_vault(vault_name):
            new_id = uuid.uuid4().hex[:8]
            self._v2_change(
                vault_name, master_fernet, lambda v2, sg, k: v2.put(sg, k, new_id, label, secret_type, secret)
            )
            self._log_audit(vault_name, get_user_identity()["user_id"], "create", new_id, f"Created secret '{label}'")
            return new_id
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
        if self.is_v2_vault(vault_name):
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
            return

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

    def delete_secret(self, vault_name: str, secret_id: str, master_fernet: Fernet | None = None):
        """Delete a secret by ID from a vault (migrated vaults need master_fernet to sign the tombstone)."""
        self._check_permission(vault_name, "delete_secret")
        if self.is_v2_vault(vault_name):
            self._v2_change(vault_name, master_fernet, lambda v2, sg, k: v2.delete(sg, k, secret_id))
            self._log_audit(vault_name, get_user_identity()["user_id"], "delete", secret_id, "Deleted secret")
            return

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
        identity = get_user_identity()
        user_id = identity.get("user_id", "")
        if self.is_v2_vault(vault_name):
            rec = self._v2_change(
                vault_name, master_fernet, lambda v2, sg, k: v2.put(sg, k, secret_id, label, stype, plaintext)
            )
            self._log_audit(
                vault_name, user_id, "rollback", secret_id, f"Rolled back '{label}' to rev {rev} (new rev {rec['rev']})"
            )
            return {"id": secret_id, "label": label, "rolled_back_to": rev, "new_rev": int(rec["rev"])}
        new_enc = vault_fernet.encrypt(plaintext.encode()).decode()
        now = int(time.time())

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
        if self.is_v2_vault(vault_name):
            self._v2_change(vault_name, master_fernet, lambda v2, sg, k: _v2_import(v2, sg, k, records, merge, stats))
            records = []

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
            # The v2 user_id is the signing-key fingerprint. Keep the old id: vaults that are
            # not migrated yet still list this user under it.
            legacy = [i for i in identity_user_ids(identity) if i != v2_ident["user_id"]]
            identity = {**identity, **v2_ident, "legacy_user_ids": legacy}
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
        if self.is_v2_vault(vault_name):
            raise ValueError(f"Vault '{vault_name}' is already migrated.")
        old_fernet = self.unlock_vault(vault_name, master_fernet)
        meta = self.get_vault(vault_name)
        if not meta:
            raise ValueError(f"Vault '{vault_name}' not found")

        identity = self._ensure_v2_device_identity(master_fernet)
        legacy_uids = set(identity.get("legacy_user_ids", []))
        ed_priv, x_priv = load_device_keys(identity, master_fernet)
        admin_uid = identity["user_id"]
        admin_dev_id = identity["device_id"]

        vault_dir = self._get_vault_dir(vault_name)
        db_path = os.path.join(vault_dir, VAULT_DB_NAME)
        conn = sqlite3.connect(db_path)
        secret_rows = conn.execute("SELECT id, label, value_encrypted, type, update_time FROM secrets").fetchall()
        self._ensure_revisions_table(conn)
        # Continue each record's revision numbers after its local history
        next_rev = {
            str(sid): int(rev) + 1
            for sid, rev in conn.execute("SELECT vault_secret_id, MAX(rev) FROM secret_revisions GROUP BY 1")
        }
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
            member_rows, {admin_uid, *legacy_uids}, meta["id"], admin_uid, ed_priv, new_aead_key, ops
        )

        v2_records = [
            create_signed_record(
                new_aead_key,
                vault_id=meta["id"],
                record_id=sid,
                rev=next_rev.get(str(sid), 1),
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

        # The state is written first: from then on the vault is v2. Rebuilding the SQLite
        # view re-encrypts local history from the v1 key to the v2 view key; if that is
        # interrupted, the next unlock rebuilds the view (history may then be dropped).
        os.makedirs(vault_dir, exist_ok=True)
        with open(v2_vault.state_path(vault_dir) + ".new", "w", encoding="utf-8") as f:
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
        os.replace(v2_vault.state_path(vault_dir) + ".new", v2_vault.state_path(vault_dir))
        conn = sqlite3.connect(db_path)
        try:
            v2_vault.V2Vault(vault_dir).materialize(conn, new_aead_key, previous_view=old_fernet)
        finally:
            conn.close()
        self._cache_local_vault_key(db_path, admin_uid, new_aead_key, master_fernet)
        self._vault_fernets.pop(vault_name, None)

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
