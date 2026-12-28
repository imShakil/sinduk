import base64
import os
import json
import uuid
import time
import hmac
import sqlite3
import threading
import hashlib
from typing import Any, Optional
from cryptography.fernet import Fernet, InvalidToken
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import x25519
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from getpass import getpass
from .core.crypto import (
    PBKDF2_ITERATIONS,
    default_argon2id_params,
    derive_argon2id_fernet_key,
    derive_fernet_key,
    unwrap_vault_key_with_private_key,
    wrap_vault_key_for_public_key,
)
from .keychain import load_cached_key, store_cached_key, clear_cached_key
from .master_rekey import RekeyError, probe_master_key, rekey_all
from .core.bundle import BUNDLE_MAGIC, BUNDLE_SALT_SIZE, encode_bundle, decode_bundle  # noqa: F401
from .log import get_logger
from .private_files import ensure_private_file

CONFIG_DIR = os.path.expanduser((os.environ.get("SINDUK_CONFIG_DIR") or "~/.config/sinduk").strip())
LEGACY_CONFIG_DIR = os.path.expanduser("~/.config/pacli")


def migrate_legacy_config(src=LEGACY_CONFIG_DIR, dst=CONFIG_DIR):
    """
    Auto-migrate existing data from ~/.config/pacli to ~/.config/sinduk.
    Preserves all existing secrets, salts, and identity.
    """
    if not os.path.exists(src):
        return

    marker = os.path.join(dst, ".migrated_from_pacli")
    if os.path.exists(marker):
        return

    legacy_salt = os.path.join(src, "salt.bin")
    if not os.path.exists(legacy_salt):
        return

    try:
        import shutil

        os.makedirs(dst, exist_ok=True)
        for item in os.listdir(src):
            s = os.path.join(src, item)
            d = os.path.join(dst, item)
            if item in ("pacli.log", "webui.log", "webui.pid", "webui_state.json"):
                continue
            if os.path.isdir(s):
                if os.path.exists(d):
                    shutil.rmtree(d)
                shutil.copytree(s, d)
            else:
                shutil.copy2(s, d)

        with open(marker, "w") as f:
            f.write("migrated")
        print("📦 Migrated existing data... ")
    except Exception as e:
        print("📦 Could not migrate existing data...")
        logger.warning(f"Failed to migrate existing data: {e}")


migrate_legacy_config()

SALT_PATH = os.path.join(CONFIG_DIR, "salt.bin")
_DEFAULT_SALT_PATH = SALT_PATH
PASSWORD_HASH_PATH = os.path.join(CONFIG_DIR, "password_hash.bin")
_DEFAULT_MASTER_CHECK_PATH = os.path.join(CONFIG_DIR, "master_check.bin")
MASTER_CHECK_PATH = _DEFAULT_MASTER_CHECK_PATH
_RECOVERY_WRAP_FILENAME = "recovery_wrap.bin"
_DEFAULT_RECOVERY_WRAP_PATH = os.path.join(CONFIG_DIR, _RECOVERY_WRAP_FILENAME)
RECOVERY_WRAP_PATH = _DEFAULT_RECOVERY_WRAP_PATH
MASTER_CHECK_PLAINTEXT = b"sinduk-master-key-check-v1"
PERSONAL_RECOVERY_PREFIX = "sinduk_prec_"
_PERSONAL_RECOVERY_INFO = b"sinduk-personal-recovery-v1"
_ERR_RECOVERY_NOT_SET = "No personal recovery key is configured on this computer."
_ERR_RECOVERY_INVALID = "Invalid Personal Recovery Key."
logger = get_logger("sinduk.store")


def _get_master_check_path() -> str:
    if MASTER_CHECK_PATH != _DEFAULT_MASTER_CHECK_PATH:
        return MASTER_CHECK_PATH
    return os.path.join(os.path.dirname(SALT_PATH), "master_check.bin")


def _get_recovery_wrap_path() -> str:
    if RECOVERY_WRAP_PATH != _DEFAULT_RECOVERY_WRAP_PATH:
        return RECOVERY_WRAP_PATH
    if SALT_PATH != _DEFAULT_SALT_PATH:
        return os.path.join(os.path.dirname(SALT_PATH), _RECOVERY_WRAP_FILENAME)
    return os.path.join(CONFIG_DIR, _RECOVERY_WRAP_FILENAME)


def _b64u_encode(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=")


def _b64u_decode(text: str) -> bytes:
    pad = len(text) % 4
    if pad:
        text += "=" * (4 - pad)
    return base64.urlsafe_b64decode(text.encode("ascii"))


def derive_personal_recovery_keypair(token: str) -> tuple[x25519.X25519PrivateKey, bytes]:
    """Derive the deterministic X25519 keypair from a 'sinduk_prec_…' Personal Recovery Key."""
    clean = (token or "").strip()
    if not clean.startswith(PERSONAL_RECOVERY_PREFIX):
        raise ValueError(_ERR_RECOVERY_INVALID)
    encoded_seed = clean[len(PERSONAL_RECOVERY_PREFIX) :]
    try:
        seed = _b64u_decode(encoded_seed)
    except Exception as exc:
        raise ValueError(_ERR_RECOVERY_INVALID) from exc
    if len(seed) != 32:
        raise ValueError(_ERR_RECOVERY_INVALID)
    derived = HKDF(
        algorithm=hashes.SHA256(),
        length=32,
        salt=None,
        info=_PERSONAL_RECOVERY_INFO,
    ).derive(seed)
    priv = x25519.X25519PrivateKey.from_private_bytes(derived)
    pub_raw = priv.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    return priv, pub_raw


def generate_personal_recovery_token() -> dict[str, Any]:
    """Generate a fresh 256-bit CSPRNG Personal Recovery Key ('sinduk_prec_…')."""
    seed = os.urandom(32)
    token = PERSONAL_RECOVERY_PREFIX + _b64u_encode(seed)
    _, pub_raw = derive_personal_recovery_keypair(token)
    return {
        "token": token,
        "key_id": hashlib.sha256(pub_raw).hexdigest()[:8],
        "public_key": pub_raw,
    }


def _get_kdf_path() -> str:
    return os.path.join(os.path.dirname(SALT_PATH), "kdf.json")


def get_kdf_params() -> dict:
    """Read stored KDF parameters next to salt.bin, defaulting to PBKDF2 for legacy stores."""
    kdf_path = _get_kdf_path()
    if os.path.exists(kdf_path):
        with open(kdf_path, "r", encoding="utf-8") as f:
            return json.load(f)
    if os.path.exists(SALT_PATH + ".set"):
        return {"kdf": "pbkdf2", "iterations": PBKDF2_ITERATIONS}
    return default_argon2id_params()


def save_kdf_params(params: dict) -> None:
    """Atomically persist KDF parameters next to salt.bin."""
    kdf_path = _get_kdf_path()
    os.makedirs(os.path.dirname(kdf_path), exist_ok=True)
    tmp_path = kdf_path + ".tmp"
    with open(tmp_path, "w", encoding="utf-8") as f:
        json.dump(params, f, indent=2)
    os.replace(tmp_path, kdf_path)


INCORRECT_PASSWORD_MSG = "Incorrect master password."


class MasterKeyError(PermissionError):
    """The master password is wrong."""


def _config_dir() -> str:
    return os.path.dirname(SALT_PATH)


def _to_bytes(value) -> bytes:
    return value.encode() if isinstance(value, str) else bytes(value)


def _derive_key(password: str, salt: bytes, params: dict) -> bytes:
    """Derive the raw (URL-safe base64) master key for the given KDF parameters."""
    if params.get("kdf") == "argon2id":
        return derive_argon2id_fernet_key(
            password,
            salt,
            iterations=int(params.get("iterations", 3)),
            lanes=int(params.get("lanes", 4)),
            memory_cost=int(params.get("memory_cost", 65536)),
        )
    return derive_fernet_key(password, salt, iterations=int(params.get("iterations", PBKDF2_ITERATIONS)))


def _rekey_marker_path() -> str:
    return os.path.join(_config_dir(), "rekey_pending.json")


def _read_rekey_marker() -> Optional[dict]:
    path = _rekey_marker_path()
    if not os.path.exists(path):
        return None
    with open(path, "r", encoding="utf-8") as f:
        return json.load(f)


def _write_rekey_marker(marker: dict) -> None:
    path = _rekey_marker_path()
    tmp = path + ".tmp"
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        json.dump(marker, f)
        f.flush()
        os.fsync(f.fileno())
    os.replace(tmp, path)


def _remove_rekey_marker() -> None:
    path = _rekey_marker_path()
    if os.path.exists(path):
        os.remove(path)


def get_salt():
    if not os.path.exists(SALT_PATH):
        os.makedirs(os.path.dirname(SALT_PATH), exist_ok=True)
        salt = os.urandom(16)
        with open(SALT_PATH, "wb") as f:
            f.write(salt)
        return salt
    with open(SALT_PATH, "rb") as f:
        return f.read()


class SecretStore:
    def __init__(self, db_path=None):
        if db_path is None:
            db_path = os.path.join(CONFIG_DIR, "sqlite3.db")
        self.db_path = os.path.expanduser(db_path)
        os.makedirs(os.path.dirname(self.db_path), mode=0o700, exist_ok=True)
        ensure_private_file(self.db_path)
        self._local = threading.local()
        self.fernet: Optional[Fernet] = None
        self._raw_key: Optional[bytes] = None
        self._last_activity: Optional[float] = None
        conn = self._get_conn()
        conn.execute("""
            CREATE TABLE IF NOT EXISTS secrets (
                id TEXT PRIMARY KEY,
                label TEXT,
                value_encrypted TEXT,
                type TEXT,
                creation_time INTEGER,
                update_time INTEGER,
                deleted_at INTEGER DEFAULT NULL
            )
            """)
        existing_cols = {row[1] for row in conn.execute("PRAGMA table_info(secrets)").fetchall()}
        if "deleted_at" not in existing_cols:
            conn.execute("ALTER TABLE secrets ADD COLUMN deleted_at INTEGER DEFAULT NULL")
        conn.execute("""
            CREATE TABLE IF NOT EXISTS secret_revisions (
                revision_id TEXT PRIMARY KEY,
                secret_id TEXT NOT NULL,
                version INTEGER NOT NULL,
                label TEXT,
                value_encrypted TEXT NOT NULL,
                type TEXT NOT NULL,
                created_at INTEGER NOT NULL,
                actor TEXT DEFAULT 'local'
            )
            """)
        conn.execute(
            "CREATE INDEX IF NOT EXISTS idx_secret_revisions_secret_id ON secret_revisions(secret_id, version)"
        )
        conn.commit()

    def _get_conn(self):
        if not hasattr(self._local, "conn") or self._local.conn is None:
            self._local.conn = sqlite3.connect(self.db_path, check_same_thread=False)
        return self._local.conn

    @property
    def conn(self):
        return self._get_conn()

    def is_master_set(self):
        return os.path.exists(SALT_PATH + ".set")

    def _remove_legacy_password_hash(self):
        """Delete legacy unsalted sha256 password_hash.bin if present."""
        if os.path.exists(PASSWORD_HASH_PATH):
            try:
                os.remove(PASSWORD_HASH_PATH)
            except OSError as e:
                logger.warning(f"Failed to remove legacy password hash file: {e}")

    def _write_master_check(self, fernet: Fernet):
        """Encrypt and persist a fixed check value with the derived master key."""
        check_path = _get_master_check_path()
        os.makedirs(os.path.dirname(check_path), exist_ok=True)
        token = fernet.encrypt(MASTER_CHECK_PLAINTEXT)
        tmp_path = check_path + ".tmp"
        with open(tmp_path, "wb") as f:
            f.write(token)
        os.replace(tmp_path, check_path)
        self._remove_legacy_password_hash()

    def _verify_check_value(self, fernet: Fernet) -> bool:
        """Verify master key by decrypting the stored check value."""
        check_path = _get_master_check_path()
        if not os.path.exists(check_path):
            return False
        with open(check_path, "rb") as f:
            token = f.read().strip()
        try:
            decrypted = fernet.decrypt(token)
        except InvalidToken:
            return False
        return hmac.compare_digest(decrypted, MASTER_CHECK_PLAINTEXT)

    def _set_key(self, raw_key: bytes) -> Fernet:
        self._raw_key = raw_key
        self.fernet = Fernet(raw_key)
        return self.fernet

    def initialize_master_password(self, password: str) -> Fernet:
        """Set or reset the master password using Argon2id and an encrypted check value."""
        salt = get_salt()
        params = default_argon2id_params()
        save_kdf_params(params)
        with open(SALT_PATH + ".set", "w") as f:
            f.write("set")
        fernet = self._set_key(_derive_key(password, salt, params))
        self._write_master_check(fernet)
        return fernet

    def setup_first_run(self):
        """
        Triggered automatically on first ever use — no `sinduk init` needed.
        Prompts the user to create a master password interactively.
        """
        print("\n🔐 Welcome to sinduk! Set up your master password to get started.")
        print("This password encrypts all your secrets — keep it safe.\n")
        while True:
            pw1 = getpass("Set a master password: ")
            if not pw1:
                print("Password cannot be empty. Try again.")
                continue
            pw2 = getpass("Confirm master password: ")
            if pw1 == pw2:
                break
            print("Passwords do not match. Try again.")
        self.initialize_master_password(pw1)
        logger.info("Master password set on first run.")
        print("\n✅ Master password set. You're ready to go!\n")

    def set_master_password(self):
        """Explicit init path — still used by `sinduk init`."""
        while True:
            pw1 = getpass("Set a master password: ")
            pw2 = getpass("Confirm master password: ")
            if pw1 == pw2 and pw1:
                break
            print("Passwords do not match or empty. Try again.")
        self.initialize_master_password(pw1)
        logger.info("Master password set.")

    def change_master_password(self, new_password: str) -> Fernet:
        """
        Change the master password and re-encrypt everything the master key protects
        (secrets, identity keys, vault key wraps, key caches). Requires an unlocked store.
        Raises RekeyError, with nothing changed, if any required item can't be decrypted.
        """
        if not new_password:
            raise ValueError("New master password cannot be empty.")
        if self._raw_key is None:
            raise RuntimeError("Unlock the store with the current master password first.")
        if _read_rekey_marker() is not None:
            raise RuntimeError("A previous master key change is unfinished. Unlock once to complete it.")
        new_params = default_argon2id_params()
        new_raw = _derive_key(new_password, get_salt(), new_params)
        self._rekey(self._raw_key, new_raw, new_params)
        logger.info("Master password changed.")
        return self._set_key(new_raw)

    def update_master_password(self, new_password):
        """Backwards-compatible alias for change_master_password."""
        return self.change_master_password(new_password)

    def _derive_fernet(self, password, salt):
        return Fernet(_derive_key(password, salt, get_kdf_params()))

    # ------------------------------------------------------------------
    # Rekey (KDF upgrade and password change), crash-safe and resumable
    # ------------------------------------------------------------------

    def _rekey(self, old_raw: bytes, new_raw: bytes, new_params: dict) -> None:
        """
        Re-encrypt all master-key-protected data from old_raw to new_raw.

        1. Dry run: refuse (RekeyError) before writing anything if a required item fails.
        2. Write a pending marker holding each key wrapped under the other, so either
           password can resume after a crash.
        3. Re-encrypt (idempotent), then switch the check value and KDF params, then
           remove the marker.
        """
        old_f, new_f = Fernet(old_raw), Fernet(new_raw)
        rekey_all(_config_dir(), self.conn, old_f, new_f, dry_run=True)
        marker = {
            "v": 1,
            "old_params": get_kdf_params(),
            "new_params": new_params,
            "old_key_under_new": new_f.encrypt(old_raw).decode(),
            "new_key_under_old": old_f.encrypt(new_raw).decode(),
            "started_at": int(time.time()),
        }
        _write_rekey_marker(marker)
        self._finish_rekey(old_f, new_f, new_params, new_raw=new_raw)

    def _finish_rekey(self, old_f: Fernet, new_f: Fernet, new_params: dict, new_raw: bytes | None = None) -> None:
        rekey_all(_config_dir(), self.conn, old_f, new_f, dry_run=False)
        self._write_master_check(new_f)
        save_kdf_params(new_params)
        if new_raw is not None:
            self._refresh_personal_recovery_wrap(new_raw)
        _remove_rekey_marker()
        try:
            clear_cached_key()
        except Exception as e:  # keychain may be unavailable
            logger.debug(f"Could not clear cached key after rekey: {e}")

    def _unlock_pending(self, password: str, marker: dict) -> Optional[tuple[bytes, bytes]]:
        """Recover (old_raw, new_raw) from a pending rekey with either the old or the new password."""
        salt = get_salt()
        new_raw = _derive_key(password, salt, marker["new_params"])
        try:
            old_raw = Fernet(new_raw).decrypt(marker["old_key_under_new"].encode())
            return old_raw, new_raw
        except InvalidToken:
            pass
        old_raw = _derive_key(password, salt, marker["old_params"])
        try:
            new_raw = Fernet(old_raw).decrypt(marker["new_key_under_old"].encode())
            return old_raw, new_raw
        except InvalidToken:
            return None

    def _unlock_key(self, password: str) -> Optional[bytes]:
        """Derive the master key for password and verify it. Returns the raw key, or None."""
        raw = _derive_key(password, get_salt(), get_kdf_params())
        fernet = Fernet(raw)

        if os.path.exists(_get_master_check_path()):
            if not self._verify_check_value(fernet):
                return None
            self._remove_legacy_password_hash()
            return raw

        # No check value yet (stores created before D11): verify another way, then pin it.
        if os.path.exists(PASSWORD_HASH_PATH):
            with open(PASSWORD_HASH_PATH, "r") as f:
                stored_hash = f.read().strip()
            candidate_hash = hashlib.sha256(password.encode()).hexdigest()
            if not hmac.compare_digest(candidate_hash, stored_hash):
                return None
        else:
            row = self.conn.execute("SELECT value_encrypted FROM secrets LIMIT 1").fetchone()
            if row is not None:
                try:
                    fernet.decrypt(_to_bytes(row[0]))
                except InvalidToken:
                    return None
            elif probe_master_key(_config_dir(), fernet) is False:
                return None
        self._write_master_check(fernet)
        return raw

    def _try_unlock_from_keychain(self) -> Optional[bytes]:
        """Load and validate a cached raw master key from the OS keychain."""
        if _read_rekey_marker() is not None:
            return None  # a rekey must be completed with the password
        cached_key = load_cached_key()
        if cached_key is None:
            return None
        cached_key = _to_bytes(cached_key)
        try:
            candidate = Fernet(cached_key)
        except Exception:
            clear_cached_key()
            return None
        if self._verify_check_value(candidate):
            return cached_key
        clear_cached_key()
        return None

    def require_fernet(self, password=None, interactive=True) -> Fernet:
        """
        Ensures the master key is loaded and verified, and returns it.
        On first-ever run (no master set) triggers interactive setup automatically.
        Raises MasterKeyError if the password is wrong.
        """
        if not self.is_master_set():
            if not interactive:
                raise RuntimeError("Master password is not set")
            self.setup_first_run()
        if self.fernet is not None:
            return self.fernet

        password, cached = self._resolve_password(password, interactive)
        if cached is not None:
            return self._set_key(cached)

        fernet = self._set_key(self._unlock_and_upgrade(password))
        remember_ttl = os.environ.get("SINDUK_REMEMBER_TTL")
        if remember_ttl and int(remember_ttl) > 0:
            self.cache_key_in_keychain(password, int(remember_ttl))
        return fernet

    def _resolve_password(self, password: Optional[str], interactive: bool) -> tuple[str, Optional[bytes]]:
        """Return (password, None), or ("", cached_raw_key) when the keychain cache unlocks the store."""
        if password is None:
            password = os.environ.get("SINDUK_MASTER_PASSWORD") or os.environ.get("PACLI_MASTER_PASSWORD")
        if password is not None:
            return password, None
        cached = self._try_unlock_from_keychain()
        if cached is not None:
            return "", cached
        if not interactive:
            raise RuntimeError("Master key is not loaded")
        return getpass("Enter master password: "), None

    def _unlock_and_upgrade(self, password: str) -> bytes:
        """Verify password and return the raw master key, finishing any pending rekey or KDF upgrade."""
        marker = _read_rekey_marker()
        if marker is not None:
            keys = self._unlock_pending(password, marker)
            if keys is None:
                raise MasterKeyError(INCORRECT_PASSWORD_MSG)
            old_raw, new_raw = keys
            logger.info("Completing an interrupted master key change.")
            self._finish_rekey(Fernet(old_raw), Fernet(new_raw), marker["new_params"], new_raw=new_raw)
            return new_raw

        raw = self._unlock_key(password)
        if raw is None:
            raise MasterKeyError(INCORRECT_PASSWORD_MSG)
        if get_kdf_params().get("kdf") != "argon2id":
            return self._upgrade_kdf(password, raw)
        return raw

    def _upgrade_kdf(self, password: str, old_raw: bytes) -> bytes:
        """Upgrade a verified PBKDF2 store to Argon2id. Keeps PBKDF2 if the dry run fails."""
        new_params = default_argon2id_params()
        new_raw = _derive_key(password, get_salt(), new_params)
        try:
            self._rekey(old_raw, new_raw, new_params)
        except RekeyError as e:
            logger.warning(f"Argon2id upgrade skipped, staying on PBKDF2: {e}")
            return old_raw
        logger.info("Migrated master key derivation from PBKDF2 to Argon2id.")
        return new_raw

    def cache_key_in_keychain(self, password: str, ttl_seconds: int) -> None:
        """Cache the current verified master key in the OS keychain for ttl_seconds."""
        raw_key = self._raw_key
        if raw_key is None:
            raw_key = self._unlock_key(password)
            if raw_key is None:
                raise MasterKeyError(INCORRECT_PASSWORD_MSG)
        store_cached_key(raw_key, ttl_seconds)

    def _record_revision(
        self,
        secret_id: str,
        label: str,
        encrypted: str,
        secret_type: str,
        created_at: int,
        actor: str = "local",
    ) -> int:
        row = self.conn.execute(
            "SELECT COALESCE(MAX(version), 0) FROM secret_revisions WHERE secret_id = ?",
            (secret_id,),
        ).fetchone()
        version = int(row[0]) + 1
        self.conn.execute(
            "INSERT INTO secret_revisions "
            "(revision_id, secret_id, version, label, value_encrypted, type, created_at, actor) "
            "VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
            (uuid.uuid4().hex[:12], secret_id, version, label, encrypted, secret_type, created_at, actor),
        )
        return version

    def save_secret(self, label, secret, secret_type):
        fernet = self.require_fernet()
        encrypted = fernet.encrypt(secret.encode()).decode()
        now = int(time.time())
        new_id = uuid.uuid4().hex[:8]
        self.conn.execute(
            "INSERT INTO secrets (id, label, value_encrypted, type, creation_time, update_time, deleted_at) "
            "VALUES (?, ?, ?, ?, ?, ?, NULL)",
            (new_id, label, encrypted, secret_type, now, now),
        )
        self._record_revision(new_id, label, encrypted, secret_type, now)
        self.conn.commit()
        return new_id

    def get_secret(self, label):
        fernet = self.require_fernet()
        try:
            cursor = self.conn.execute(
                "SELECT value_encrypted, type FROM secrets "
                "WHERE label = ? AND deleted_at IS NULL ORDER BY rowid DESC LIMIT 1",
                (label,),
            )
            row = cursor.fetchone()
            if row:
                try:
                    value = fernet.decrypt(row[0].encode()).decode()
                    return value, row[1]
                except Exception as e:
                    logger.error(f"Decryption failed for label {label}: {e}")
                    return None, None
            return None, None
        except Exception as e:
            logger.error(f"Database error on get_secret for {label}: {e}")
            return None, None

    def list_secrets(self):
        return [
            (row[0], row[1], row[2], row[3], row[4])
            for row in self.conn.execute(
                "SELECT id, label, type, creation_time, update_time FROM secrets WHERE deleted_at IS NULL"
            )
        ]

    def list_secrets_decrypted(self):
        fernet = self.require_fernet()
        items = []
        for row in self.conn.execute(
            "SELECT id, label, value_encrypted, type, creation_time, update_time "
            "FROM secrets WHERE deleted_at IS NULL"
        ):
            try:
                plain = fernet.decrypt(row[2].encode()).decode()
            except Exception as e:
                logger.error(f"Decryption failed for id {row[0]}: {e}")
                continue
            items.append(
                {
                    "id": row[0],
                    "label": row[1],
                    "secret": plain,
                    "type": row[3],
                    "creation_time": row[4],
                    "update_time": row[5],
                }
            )
        return items

    def update_secret(self, id, secret):
        fernet = self.require_fernet()
        existing = self.conn.execute(
            "SELECT label, value_encrypted, type, creation_time, update_time "
            "FROM secrets WHERE id = ? AND deleted_at IS NULL",
            (id,),
        ).fetchone()
        encrypted = fernet.encrypt(secret.encode()).decode()
        now = int(time.time())
        if existing is not None:
            has_rev = self.conn.execute(
                "SELECT 1 FROM secret_revisions WHERE secret_id = ? LIMIT 1",
                (id,),
            ).fetchone()
            if has_rev is None:
                self._record_revision(
                    id,
                    existing[0],
                    existing[1],
                    existing[2],
                    int(existing[4] or existing[3] or now),
                    actor="pre-history",
                )
        self.conn.execute(
            "UPDATE secrets SET value_encrypted = ?, update_time = ? WHERE id = ? AND deleted_at IS NULL",
            (encrypted, now, id),
        )
        if existing is not None:
            self._record_revision(id, existing[0], encrypted, existing[2], now)
        self.conn.commit()

    def delete_secret(self, id):
        self.require_fernet()
        now = int(time.time())
        self.conn.execute(
            "UPDATE secrets SET deleted_at = ? WHERE id = ? AND deleted_at IS NULL",
            (now, id),
        )
        self.conn.commit()

    def get_secret_by_id(self, id):
        fernet = self.require_fernet()
        cursor = self.conn.execute(
            "SELECT label, value_encrypted, type, creation_time, update_time "
            "FROM secrets WHERE id = ? AND deleted_at IS NULL",
            (id,),
        )
        row = cursor.fetchone()
        if row:
            try:
                value = fernet.decrypt(row[1].encode()).decode()
                return {
                    "id": id,
                    "label": row[0],
                    "secret": value,
                    "type": row[2],
                    "creation_time": row[3],
                    "update_time": row[4],
                }
            except Exception as e:
                logger.error(f"Decryption failed for id {id}: {e}")
                return None
        logger.info(f"No secret found with id: {id}")
        return None

    def get_secrets_by_label(self, label):
        fernet = self.require_fernet()
        results = []
        for row in self.conn.execute(
            "SELECT id, value_encrypted, type, creation_time, update_time FROM secrets "
            "WHERE label = ? AND deleted_at IS NULL ORDER BY creation_time DESC",
            (label,),
        ):
            try:
                value = fernet.decrypt(row[1].encode()).decode()
            except Exception as e:
                logger.error(f"Decryption failed for id {row[0]}: {e}")
                value = None
            results.append(
                {
                    "id": row[0],
                    "secret": value,
                    "type": row[2],
                    "creation_time": row[3],
                    "update_time": row[4],
                }
            )
        return results

    def verify_master_password(self, password):
        """Return True if password unlocks the store. Never changes stored data except to pin
        a check value for stores created before it existed."""
        try:
            marker = _read_rekey_marker()
            if marker is not None:
                return self._unlock_pending(password, marker) is not None
            return self._unlock_key(password) is not None
        except Exception as e:
            logger.error(f"Master password verification failed: {e}")
            return False

    # ------------------------------------------------------------------
    # Offline Personal Recovery Key (#174)
    # ------------------------------------------------------------------

    def has_personal_recovery_key(self) -> bool:
        """Return True when recovery_wrap.bin exists on this machine."""
        return os.path.exists(_get_recovery_wrap_path())

    def _read_recovery_wrap(self) -> dict[str, Any] | None:
        path = _get_recovery_wrap_path()
        if not os.path.exists(path):
            return None
        with open(path, "r", encoding="utf-8") as f:
            return json.load(f)

    def get_personal_recovery_status(self) -> dict[str, Any]:
        """Return metadata about the configured Personal Recovery Key (without any secret)."""
        try:
            data = self._read_recovery_wrap()
        except Exception:
            return {"configured": False}
        if not data or not data.get("wrapped_master_key"):
            return {"configured": False}
        return {
            "configured": True,
            "key_id": data.get("key_id", ""),
            "created_at": data.get("created_at"),
        }

    def _write_recovery_wrap(
        self, raw_master_key: bytes, pub_raw: bytes, key_id: str, created_at: int | None = None
    ) -> dict[str, Any]:
        pub = x25519.X25519PublicKey.from_public_bytes(pub_raw)
        wrapped_blob = wrap_vault_key_for_public_key(raw_master_key, pub)
        ts = int(created_at if created_at is not None else time.time())
        payload = {
            "v": 1,
            "key_id": key_id,
            "public_key": _b64u_encode(pub_raw),
            "wrapped_master_key": _b64u_encode(wrapped_blob),
            "created_at": ts,
        }
        path = _get_recovery_wrap_path()
        os.makedirs(os.path.dirname(path), mode=0o700, exist_ok=True)
        tmp = path + ".tmp"
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            json.dump(payload, f, indent=2)
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp, path)
        ensure_private_file(path)
        return payload

    def _refresh_personal_recovery_wrap(self, new_raw: bytes) -> None:
        """Re-seal a new master key into recovery_wrap.bin using its existing public recovery key."""
        try:
            existing = self._read_recovery_wrap()
            if not existing or not existing.get("public_key"):
                return
            pub_raw = _b64u_decode(existing["public_key"])
            key_id = existing.get("key_id") or hashlib.sha256(pub_raw).hexdigest()[:8]
            self._write_recovery_wrap(new_raw, pub_raw, key_id, created_at=existing.get("created_at"))
        except Exception as e:
            logger.warning(f"Could not refresh recovery_wrap.bin during rekey: {e}")

    def create_personal_recovery_key(self) -> dict[str, Any]:
        """Generate a print-once Personal Recovery Key and seal the current master key into recovery_wrap.bin."""
        if not self.is_master_set():
            raise RuntimeError("Master password is not set.")
        if self._raw_key is None:
            raise RuntimeError("Unlock the store before creating a Personal Recovery Key.")
        rec = generate_personal_recovery_token()
        meta = self._write_recovery_wrap(self._raw_key, rec["public_key"], rec["key_id"])
        logger.info("Personal recovery wrap written for key_id=%s.", rec["key_id"])
        return {
            "token": rec["token"],
            "key_id": rec["key_id"],
            "created_at": meta["created_at"],
        }

    def _verify_unwrapped_raw_key(self, raw_key: bytes) -> bool:
        try:
            candidate = Fernet(raw_key)
        except Exception:
            return False
        if os.path.exists(_get_master_check_path()):
            return self._verify_check_value(candidate)
        row = self.conn.execute("SELECT value_encrypted FROM secrets LIMIT 1").fetchone()
        if row is not None:
            try:
                candidate.decrypt(_to_bytes(row[0]))
                return True
            except InvalidToken:
                return False
        return probe_master_key(_config_dir(), candidate) is not False

    def _unwrap_master_with_personal_key(self, recovery_token: str) -> tuple[bytes, dict[str, Any]]:
        envelope = self._read_recovery_wrap()
        if not envelope or not envelope.get("wrapped_master_key") or not envelope.get("public_key"):
            raise RuntimeError(_ERR_RECOVERY_NOT_SET)
        try:
            priv, pub_raw = derive_personal_recovery_keypair(recovery_token)
            stored_pub = _b64u_decode(envelope["public_key"])
            if not hmac.compare_digest(pub_raw, stored_pub):
                raise MasterKeyError(_ERR_RECOVERY_INVALID)
            wrapped_blob = _b64u_decode(envelope["wrapped_master_key"])
            old_raw = unwrap_vault_key_with_private_key(wrapped_blob, priv)
        except MasterKeyError:
            raise
        except Exception as exc:
            raise MasterKeyError(_ERR_RECOVERY_INVALID) from exc
        if not self._verify_unwrapped_raw_key(old_raw):
            raise MasterKeyError(_ERR_RECOVERY_INVALID)
        return old_raw, envelope

    def recover_with_personal_key(self, recovery_token: str, new_password: str, rotate: bool = False) -> dict[str, Any]:
        """Reset master password using the Personal Recovery Key without losing secrets or identities."""
        if not self.is_master_set():
            raise RuntimeError("Master password is not set.")
        if not new_password:
            raise ValueError("New master password cannot be empty.")
        if _read_rekey_marker() is not None:
            raise RuntimeError("A previous master key change is unfinished. Unlock once to complete it.")

        old_raw, envelope = self._unwrap_master_with_personal_key(recovery_token)
        new_params = default_argon2id_params()
        new_raw = _derive_key(new_password, get_salt(), new_params)
        self._rekey(old_raw, new_raw, new_params)
        self._set_key(new_raw)
        logger.info("Master password reset via Personal Recovery Key.")

        if rotate:
            new_rec = self.create_personal_recovery_key()
            return {"rotated": True, "token": new_rec["token"], "key_id": new_rec["key_id"]}
        return {"rotated": False, "key_id": envelope.get("key_id", "")}

    def list_trash(self):
        return [
            (row[0], row[1], row[2], row[3], row[4], row[5])
            for row in self.conn.execute(
                "SELECT id, label, type, creation_time, update_time, deleted_at "
                "FROM secrets WHERE deleted_at IS NOT NULL ORDER BY deleted_at DESC"
            )
        ]

    def restore_secret(self, id: str) -> bool:
        self.require_fernet()
        row = self.conn.execute(
            "SELECT id FROM secrets WHERE id = ? AND deleted_at IS NOT NULL",
            (id,),
        ).fetchone()
        if not row:
            return False
        now = int(time.time())
        self.conn.execute(
            "UPDATE secrets SET deleted_at = NULL, update_time = ? WHERE id = ?",
            (now, id),
        )
        self.conn.commit()
        return True

    def purge_secret(self, id: str | None = None) -> int:
        self.require_fernet()
        if id is not None:
            row = self.conn.execute(
                "SELECT id FROM secrets WHERE id = ? AND deleted_at IS NOT NULL",
                (id,),
            ).fetchone()
            if not row:
                return 0
            self.conn.execute("DELETE FROM secret_revisions WHERE secret_id = ?", (id,))
            cur = self.conn.execute("DELETE FROM secrets WHERE id = ? AND deleted_at IS NOT NULL", (id,))
            self.conn.commit()
            return cur.rowcount

        trashed_ids = [
            row[0] for row in self.conn.execute("SELECT id FROM secrets WHERE deleted_at IS NOT NULL").fetchall()
        ]
        for tid in trashed_ids:
            self.conn.execute("DELETE FROM secret_revisions WHERE secret_id = ?", (tid,))
        cur = self.conn.execute("DELETE FROM secrets WHERE deleted_at IS NOT NULL")
        self.conn.commit()
        return cur.rowcount

    def _resolve_history_secret_id(self, target: str) -> str | None:
        row = self.conn.execute(
            "SELECT id FROM secrets WHERE id = ? AND deleted_at IS NULL",
            (target,),
        ).fetchone()
        if row:
            return row[0]
        row = self.conn.execute(
            "SELECT id FROM secrets WHERE label = ? AND deleted_at IS NULL ORDER BY update_time DESC LIMIT 1",
            (target,),
        ).fetchone()
        if row:
            return row[0]
        row = self.conn.execute(
            "SELECT secret_id FROM secret_revisions WHERE secret_id = ? LIMIT 1",
            (target,),
        ).fetchone()
        return row[0] if row else None

    def get_secret_history(self, target: str) -> list[dict]:
        fernet = self.require_fernet()
        sid = self._resolve_history_secret_id(target)
        if not sid:
            return []
        revs = []
        rows = self.conn.execute(
            "SELECT revision_id, secret_id, version, label, value_encrypted, type, created_at, actor "
            "FROM secret_revisions WHERE secret_id = ? ORDER BY version DESC",
            (sid,),
        ).fetchall()
        for rev_id, secret_id, version, label, enc, stype, created_at, actor in rows:
            try:
                plain = fernet.decrypt(enc.encode()).decode()
            except Exception as e:
                logger.error(f"Failed to decrypt revision v{version} for {secret_id}: {e}")
                plain = None
            revs.append(
                {
                    "revision_id": rev_id,
                    "secret_id": secret_id,
                    "version": version,
                    "label": label,
                    "type": stype,
                    "secret": plain,
                    "created_at": created_at,
                    "actor": actor or "local",
                }
            )
        return revs

    def rollback_secret(self, target: str, version: int | None = None) -> dict:
        fernet = self.require_fernet()
        sid = self._resolve_history_secret_id(target)
        if not sid:
            raise ValueError(f"Secret '{target}' not found.")
        active = self.conn.execute(
            "SELECT label, type FROM secrets WHERE id = ? AND deleted_at IS NULL",
            (sid,),
        ).fetchone()
        if not active:
            raise ValueError(f"Secret '{target}' not found.")

        if version is None:
            row = self.conn.execute(
                "SELECT version, label, value_encrypted, type FROM secret_revisions "
                "WHERE secret_id = ? ORDER BY version DESC LIMIT 1 OFFSET 1",
                (sid,),
            ).fetchone()
            if not row:
                raise ValueError("No previous revision available to roll back to.")
        else:
            row = self.conn.execute(
                "SELECT version, label, value_encrypted, type FROM secret_revisions "
                "WHERE secret_id = ? AND version = ?",
                (sid, int(version)),
            ).fetchone()
            if not row:
                raise ValueError(f"Revision v{version} not found for '{target}'.")

        target_ver, rev_label, enc_val, rev_type = row
        plain = fernet.decrypt(enc_val.encode()).decode()
        new_enc = fernet.encrypt(plain.encode()).decode()
        now = int(time.time())
        final_label = rev_label or active[0]
        final_type = rev_type or active[1]
        self.conn.execute(
            "UPDATE secrets SET value_encrypted = ?, type = ?, update_time = ? WHERE id = ?",
            (new_enc, final_type, now, sid),
        )
        new_ver = self._record_revision(
            sid,
            final_label,
            new_enc,
            final_type,
            now,
            actor=f"rollback:v{target_ver}",
        )
        self.conn.commit()
        return {
            "secret_id": sid,
            "label": final_label,
            "version": new_ver,
            "rolled_back_to": target_ver,
        }

    # ------------------------------------------------------------------
    # Encrypted Cloud Backup / Restore
    # ------------------------------------------------------------------

    def export_encrypted_backup(self, backup_password: str) -> bytes:
        """
        Serialise all secrets to JSON, then encrypt with a separate
        backup password derived from a fresh self-contained salt.
        Safe to upload to cloud storage and restore on any device.
        """
        import json

        fernet = self.require_fernet()

        records = []
        for row in self.conn.execute(
            "SELECT id, label, value_encrypted, type, creation_time, update_time FROM secrets WHERE deleted_at IS NULL"
        ):
            try:
                plain = fernet.decrypt(row[2].encode()).decode()
            except Exception as e:
                logger.error(f"Skipping {row[0]} during backup: {e}")
                continue
            records.append(
                {
                    "id": row[0],
                    "label": row[1],
                    "secret": plain,
                    "type": row[3],
                    "creation_time": row[4],
                    "update_time": row[5],
                }
            )

        payload = json.dumps(records).encode()
        return encode_bundle(payload, backup_password)

    def import_encrypted_backup(self, blob: bytes, backup_password: str, merge: bool = True) -> dict:
        """
        Decrypt a backup blob and import secrets.

        Args:
            blob: Encrypted backup bytes (.sinduk or .pacli file)
            backup_password: Password used when backup was created
            merge: True = skip duplicates; False = overwrite

        Returns:
            {"imported": int, "skipped": int, "errors": int}
        """
        import json

        fernet = self.require_fernet()
        payload = decode_bundle(blob, backup_password, fallback_salt=get_salt())

        records = json.loads(payload.decode())
        stats = {"imported": 0, "skipped": 0, "errors": 0}
        now = int(time.time())

        for rec in records:
            try:
                existing = self.conn.execute("SELECT id FROM secrets WHERE id = ?", (rec["id"],)).fetchone()
                encrypted = fernet.encrypt(rec["secret"].encode()).decode()

                if existing:
                    if merge:
                        stats["skipped"] += 1
                        continue
                    self.conn.execute(
                        "UPDATE secrets SET label=?, value_encrypted=?, type=?, "
                        "creation_time=?, update_time=?, deleted_at=NULL WHERE id=?",
                        (rec["label"], encrypted, rec["type"], rec["creation_time"], rec["update_time"], rec["id"]),
                    )
                else:
                    self.conn.execute(
                        "INSERT INTO secrets "
                        "(id, label, value_encrypted, type, creation_time, update_time, deleted_at) "
                        "VALUES (?, ?, ?, ?, ?, ?, NULL)",
                        (rec["id"], rec["label"], encrypted, rec["type"], rec["creation_time"], rec["update_time"]),
                    )
                self._record_revision(
                    rec["id"],
                    rec["label"],
                    encrypted,
                    rec["type"],
                    int(rec.get("update_time") or rec.get("creation_time") or now),
                    actor="backup-import",
                )
                stats["imported"] += 1
            except Exception as e:
                logger.error(f"Error importing {rec.get('id')}: {e}")
                stats["errors"] += 1

        self.conn.commit()
        return stats
