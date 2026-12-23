import os
import json
import uuid
import time
import hmac
import sqlite3
import threading
import hashlib
from typing import Optional
from cryptography.fernet import Fernet
from getpass import getpass
from .core.crypto import (
    PBKDF2_ITERATIONS,
    default_argon2id_params,
    derive_fernet_from_kdf,
    derive_argon2id_fernet_key,
    derive_fernet_key,
)
from .keychain import load_cached_key, store_cached_key, clear_cached_key
from .core.bundle import BUNDLE_MAGIC, BUNDLE_SALT_SIZE, encode_bundle, decode_bundle  # noqa: F401
from .log import get_logger

CONFIG_DIR = os.path.expanduser("~/.config/sinduk")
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
PASSWORD_HASH_PATH = os.path.join(CONFIG_DIR, "password_hash.bin")
_DEFAULT_MASTER_CHECK_PATH = os.path.join(CONFIG_DIR, "master_check.bin")
MASTER_CHECK_PATH = _DEFAULT_MASTER_CHECK_PATH
MASTER_CHECK_PLAINTEXT = b"sinduk-master-key-check-v1"
logger = get_logger("sinduk.store")


def _get_master_check_path() -> str:
    if MASTER_CHECK_PATH != _DEFAULT_MASTER_CHECK_PATH:
        return MASTER_CHECK_PATH
    return os.path.join(os.path.dirname(SALT_PATH), "master_check.bin")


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
        os.makedirs(os.path.dirname(self.db_path), exist_ok=True)
        self._local = threading.local()
        self.fernet: Optional[Fernet] = None
        self._last_activity: Optional[float] = None
        self._get_conn().execute("""
            CREATE TABLE IF NOT EXISTS secrets (
                id TEXT PRIMARY KEY,
                label TEXT,
                value_encrypted TEXT,
                type TEXT,
                creation_time INTEGER,
                update_time INTEGER
            )
            """)
        self._get_conn().commit()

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
        decrypted = fernet.decrypt(token)
        return hmac.compare_digest(decrypted, MASTER_CHECK_PLAINTEXT)

    def initialize_master_password(self, password: str) -> Fernet:
        """Set or reset the master password using Argon2id and an encrypted check value."""
        salt = get_salt()
        params = default_argon2id_params()
        save_kdf_params(params)
        with open(SALT_PATH + ".set", "w") as f:
            f.write("set")
        self.fernet = derive_fernet_from_kdf(password, salt, params)
        self._write_master_check(self.fernet)
        return self.fernet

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

    def update_master_password(self, new_password):
        clear_cached_key()
        self.initialize_master_password(new_password)
        logger.info("Master password updated.")

    def _derive_fernet(self, password, salt):
        return derive_fernet_from_kdf(password, salt, get_kdf_params())

    def _migrate_kdf_to_argon2id(self, password: str, old_fernet: Fernet) -> Fernet:
        """
        Re-encrypt all secrets from PBKDF2 to Argon2id in one atomic transaction.
        If interrupted before commit, rolls back so the store remains readable with old password.
        """
        params = get_kdf_params()
        if params.get("kdf") == "argon2id":
            return old_fernet

        salt = get_salt()
        new_params = default_argon2id_params()
        new_fernet = derive_fernet_from_kdf(password, salt, new_params)

        rows = self.conn.execute("SELECT id, value_encrypted FROM secrets").fetchall()
        reencrypted: list[tuple[str, str]] = []
        for sid, old_enc in rows:
            plain = old_fernet.decrypt(old_enc.encode()).decode()
            reencrypted.append((new_fernet.encrypt(plain.encode()).decode(), sid))

        try:
            self.conn.execute("BEGIN IMMEDIATE")
            for new_enc, sid in reencrypted:
                self.conn.execute("UPDATE secrets SET value_encrypted = ? WHERE id = ?", (new_enc, sid))
            self._write_master_check(new_fernet)
            save_kdf_params(new_params)
            self.conn.commit()
        except Exception:
            self.conn.rollback()
            raise

        logger.info("Migrated master key derivation from PBKDF2 to Argon2id.")
        return new_fernet

    def _migrate_legacy_password_hash(self, password: str, fernet: Fernet) -> bool:
        """Migrate legacy password_hash.bin to master_check.bin when password matches."""
        check_path = _get_master_check_path()
        if os.path.exists(check_path):
            self._remove_legacy_password_hash()
            return False
        if not os.path.exists(PASSWORD_HASH_PATH):
            return False
        with open(PASSWORD_HASH_PATH, "r") as f:
            stored_hash = f.read().strip()
        candidate_hash = hashlib.sha256(password.encode()).hexdigest()
        if hmac.compare_digest(candidate_hash, stored_hash):
            self._write_master_check(fernet)
            return True
        return False

    def _try_unlock_from_keychain(self) -> Optional[Fernet]:
        """Attempt to load and validate a cached Fernet key from the OS keychain."""
        cached_key = load_cached_key()
        if cached_key is None:
            return None
        candidate = Fernet(cached_key)
        check_path = _get_master_check_path()
        if not os.path.exists(check_path) or self._verify_check_value(candidate):
            return candidate
        clear_cached_key()
        return None

    def _maybe_migrate_kdf(self, password: str, fernet: Fernet, migrated_legacy: bool) -> Fernet:
        """Upgrade a verified PBKDF2 store to Argon2id if not already migrated."""
        if get_kdf_params().get("kdf") == "argon2id":
            return fernet
        check_path = _get_master_check_path()
        can_migrate = migrated_legacy or (os.path.exists(check_path) and self._verify_check_value(fernet))
        if not can_migrate and not os.path.exists(check_path):
            row = self.conn.execute("SELECT value_encrypted FROM secrets LIMIT 1").fetchone()
            if row:
                fernet.decrypt(row[0].encode())
                can_migrate = True
        if can_migrate:
            return self._migrate_kdf_to_argon2id(password, fernet)
        return fernet

    def require_fernet(self, password=None, interactive=True) -> Fernet:
        """
        Ensures the Fernet key is ready and returns it.
        On first-ever run (no master set) triggers interactive setup automatically.
        """
        if not self.is_master_set():
            if not interactive:
                raise RuntimeError("Master password is not set")
            self.setup_first_run()
        if self.fernet is not None:
            return self.fernet
        salt = get_salt()
        if password is None:
            password = os.environ.get("SINDUK_MASTER_PASSWORD") or os.environ.get("PACLI_MASTER_PASSWORD")
        if password is None:
            cached = self._try_unlock_from_keychain()
            if cached is not None:
                self.fernet = cached
                return self.fernet
            if not interactive:
                raise RuntimeError("Master key is not loaded")
            password = getpass("Enter master password: ")
        self.fernet = self._derive_fernet(password, salt)
        if self.fernet is None:
            raise RuntimeError("Master key is not loaded")
        migrated_legacy = self._migrate_legacy_password_hash(password, self.fernet)
        self.fernet = self._maybe_migrate_kdf(password, self.fernet, migrated_legacy)
        remember_ttl = os.environ.get("SINDUK_REMEMBER_TTL")
        if remember_ttl and int(remember_ttl) > 0:
            self.cache_key_in_keychain(password, int(remember_ttl))
        return self.fernet

    def cache_key_in_keychain(self, password: str, ttl_seconds: int) -> None:
        """Derive and cache the current Fernet key in the OS keychain for ttl_seconds."""
        salt = get_salt()
        params = get_kdf_params()
        if params.get("kdf") == "argon2id":
            raw_key = derive_argon2id_fernet_key(
                password,
                salt,
                iterations=int(params.get("iterations", 3)),
                lanes=int(params.get("lanes", 4)),
                memory_cost=int(params.get("memory_cost", 65536)),
            )
        else:
            raw_key = derive_fernet_key(password, salt, iterations=int(params.get("iterations", PBKDF2_ITERATIONS)))
        store_cached_key(raw_key, ttl_seconds)

    def save_secret(self, label, secret, secret_type):
        fernet = self.require_fernet()
        encrypted = fernet.encrypt(secret.encode()).decode()
        now = int(time.time())
        new_id = uuid.uuid4().hex[:8]
        self.conn.execute(
            "INSERT INTO secrets (id, label, value_encrypted, type, creation_time, update_time) "
            "VALUES (?, ?, ?, ?, ?, ?)",
            (new_id, label, encrypted, secret_type, now, now),
        )
        self.conn.commit()

    def get_secret(self, label):
        fernet = self.require_fernet()
        try:
            cursor = self.conn.execute(
                "SELECT value_encrypted, type FROM secrets WHERE label = ? ORDER BY rowid DESC LIMIT 1",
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
            for row in self.conn.execute("SELECT id, label, type, creation_time, update_time FROM secrets")
        ]

    def update_secret(self, id, secret):
        fernet = self.require_fernet()
        encrypted = fernet.encrypt(secret.encode()).decode()
        now = int(time.time())
        self.conn.execute("UPDATE secrets SET value_encrypted = ?, update_time = ? WHERE id = ?", (encrypted, now, id))
        self.conn.commit()

    def delete_secret(self, id):
        self.require_fernet()
        self.conn.execute("DELETE FROM secrets WHERE id = ?", (id,))
        self.conn.commit()

    def get_secret_by_id(self, id):
        fernet = self.require_fernet()
        cursor = self.conn.execute(
            "SELECT label, value_encrypted, type, creation_time, update_time FROM secrets WHERE id = ?",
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
            "WHERE label = ? ORDER BY creation_time DESC",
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
        try:
            salt = get_salt()
            test_fernet = self._derive_fernet(password, salt)

            check_path = _get_master_check_path()
            if os.path.exists(check_path):
                ok = self._verify_check_value(test_fernet)
                if ok:
                    self._remove_legacy_password_hash()
                return ok

            if os.path.exists(PASSWORD_HASH_PATH):
                with open(PASSWORD_HASH_PATH, "r") as f:
                    stored_hash = f.read().strip()
                candidate_hash = hashlib.sha256(password.encode()).hexdigest()
                if hmac.compare_digest(candidate_hash, stored_hash):
                    self._write_master_check(test_fernet)
                    return True
                return False

            # Fallback: attempt decryption of an existing secret row and migrate
            cursor = self.conn.execute("SELECT value_encrypted FROM secrets LIMIT 1")
            row = cursor.fetchone()
            if row:
                test_fernet.decrypt(row[0].encode())
                self._write_master_check(test_fernet)
                return True
            return False
        except Exception as e:
            logger.error(f"Master password verification failed: {e}")
            return False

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
            "SELECT id, label, value_encrypted, type, creation_time, update_time FROM secrets"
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
                        "creation_time=?, update_time=? WHERE id=?",
                        (rec["label"], encrypted, rec["type"], rec["creation_time"], rec["update_time"], rec["id"]),
                    )
                else:
                    self.conn.execute(
                        "INSERT INTO secrets (id, label, value_encrypted, type, creation_time, update_time) "
                        "VALUES (?, ?, ?, ?, ?, ?)",
                        (rec["id"], rec["label"], encrypted, rec["type"], rec["creation_time"], rec["update_time"]),
                    )
                stats["imported"] += 1
            except Exception as e:
                logger.error(f"Error importing {rec.get('id')}: {e}")
                stats["errors"] += 1

        self.conn.commit()
        return stats
