"""
Acceptance tests for #154 (wrong master password accepted) and #155 (Argon2id
migration must re-encrypt everything the master key protects and be crash-safe).

Each test builds a realistic v2.1 store in a temp config dir: PBKDF2 master key,
a personal secret, an identity with v1 and v2 device keys, and a team vault
whose creator wrap and local key cache use the master key.
"""

import hashlib
import json
import os
import sqlite3

import pytest
from cryptography.fernet import Fernet, InvalidToken

import sinduk.master_rekey as master_rekey
import sinduk.store as store_mod
import sinduk.vault as vault_mod
from sinduk.core.crypto import derive_fernet
from sinduk.core.identity import load_device_keys

PASSWORD = "v21-password"
NEW_PASSWORD = "brand-new-password"


@pytest.fixture
def cfg(tmp_path, monkeypatch):
    """Point both the store and the vault module at one temp config dir."""
    cfg = tmp_path / "cfg"
    cfg.mkdir()
    monkeypatch.setattr(store_mod, "SALT_PATH", str(cfg / "salt.bin"))
    monkeypatch.setattr(store_mod, "PASSWORD_HASH_PATH", str(cfg / "password_hash.bin"))
    monkeypatch.setattr(vault_mod, "PACLI_DIR", str(cfg))
    monkeypatch.setattr(vault_mod, "SINDUK_DIR", str(cfg))
    monkeypatch.setattr(vault_mod, "VAULTS_DIR", str(cfg / "vaults"))
    monkeypatch.setattr(vault_mod, "REGISTRY_PATH", str(cfg / "vaults" / "vault_registry.json"))
    monkeypatch.setattr(vault_mod, "USER_IDENTITY_PATH", str(cfg / "user_identity.json"))
    return cfg


def _db(cfg):
    return str(cfg / "sqlite3.db")


def _open(cfg):
    return store_mod.SecretStore(db_path=_db(cfg))


def _vault_db(cfg):
    return str(cfg / "vaults" / "team" / "vault.db")


def make_v21_store(cfg, legacy_hash=False):
    """Create a PBKDF2 store with personal secrets, identity keys and a team vault."""
    with open(store_mod.SALT_PATH + ".set", "w", encoding="utf-8") as f:
        f.write("set")
    old = derive_fernet(PASSWORD, store_mod.get_salt())

    store = _open(cfg)
    store.fernet = old
    store.save_secret("personal", "personal-value", "password")
    if legacy_hash:
        with open(store_mod.PASSWORD_HASH_PATH, "w", encoding="utf-8") as f:
            f.write(hashlib.sha256(PASSWORD.encode()).hexdigest())
    else:
        store._write_master_check(old)

    vault_mod.set_user_identity("alice", old)
    vm = vault_mod.VaultManager()
    vm._ensure_v2_device_identity(old)
    vm.create_vault("team", master_fernet=old)
    team_sid = vm.save_secret("team", "db", "team-value", "password", old)

    # Local key cache: one row ours, one stale row from a key we no longer have.
    raw_vault_key = vm.get_raw_vault_key("team", old)
    conn = sqlite3.connect(_vault_db(cfg))
    conn.execute(vault_mod.SQL_CREATE_LOCAL_KEY_CACHE)
    conn.execute(
        "INSERT OR REPLACE INTO local_key_cache VALUES (?, ?, ?)", ("self-cache", old.encrypt(raw_vault_key), 1)
    )
    conn.execute(
        "INSERT OR REPLACE INTO local_key_cache VALUES (?, ?, ?)",
        ("stale", Fernet(Fernet.generate_key()).encrypt(raw_vault_key), 1),
    )
    conn.commit()
    conn.close()
    return old, team_sid


def assert_everything_readable(cfg, fernet, team_sid):
    store = _open(cfg)
    store.fernet = fernet
    assert store.get_secret("personal") == ("personal-value", "password")
    vault_mod.get_user_private_key(fernet)  # v1 identity key
    load_device_keys(vault_mod.get_user_identity(), fernet)  # v2 device keys
    secret = vault_mod.VaultManager().get_secret("team", team_sid, fernet)
    assert secret is not None and secret["secret"] == "team-value"


def assert_old_key_retired(cfg, old):
    identity = vault_mod.get_user_identity()
    with pytest.raises(InvalidToken):
        old.decrypt(identity["encrypted_ed25519_sk"].encode())
    conn = sqlite3.connect(_vault_db(cfg))
    rows = conn.execute("SELECT wrapped_key FROM members").fetchall()
    conn.close()
    for (wrapped,) in rows:
        with pytest.raises(InvalidToken):
            old.decrypt(bytes(wrapped))


# ----------------------------------------------------------------------
# #154: wrong password
# ----------------------------------------------------------------------


def test_wrong_password_rejected_on_argon2id_store(cfg):
    store = _open(cfg)
    store.initialize_master_password("right-password")
    store.save_secret("api", "value", "token")

    fresh = _open(cfg)
    with pytest.raises(store_mod.MasterKeyError):
        fresh.require_fernet(password="wrong-password", interactive=False)
    assert fresh.fernet is None

    ok = _open(cfg)
    ok.require_fernet(password="right-password", interactive=False)
    assert ok.get_secret("api") == ("value", "token")
    assert len(ok.list_secrets()) == 1


def test_wrong_password_rejected_on_pbkdf2_store_and_no_migration(cfg):
    make_v21_store(cfg)
    with pytest.raises(store_mod.MasterKeyError):
        _open(cfg).require_fernet(password="wrong-password", interactive=False)
    assert store_mod.get_kdf_params()["kdf"] == "pbkdf2"
    assert not os.path.exists(store_mod._rekey_marker_path())


def test_cli_reports_wrong_password_without_traceback():
    import click
    from click.testing import CliRunner
    from sinduk.cli import SindukGroup

    @click.group(cls=SindukGroup)
    def group():
        pass

    @group.command()
    def boom():
        raise store_mod.MasterKeyError("Incorrect master password.")

    result = CliRunner().invoke(group, ["boom"])
    assert result.exit_code == 1
    assert "Incorrect master password." in result.output
    assert "Traceback" not in result.output


def test_no_check_value_but_vault_wraps_rejects_wrong_password(cfg):
    make_v21_store(cfg)
    # A store with no check value, no hash, no secrets and no identity: only vault wraps remain.
    os.remove(store_mod._get_master_check_path())
    os.remove(vault_mod.USER_IDENTITY_PATH)
    conn = sqlite3.connect(_db(cfg))
    conn.execute("DELETE FROM secrets")
    conn.commit()
    conn.close()

    assert _open(cfg).verify_master_password("wrong-password") is False
    assert not os.path.exists(store_mod._get_master_check_path())
    assert _open(cfg).verify_master_password(PASSWORD) is True


# ----------------------------------------------------------------------
# #155: full migration
# ----------------------------------------------------------------------


@pytest.mark.parametrize("legacy_hash", [False, True])
def test_v21_upgrade_reencrypts_identity_and_vault_keys(cfg, legacy_hash):
    old, team_sid = make_v21_store(cfg, legacy_hash=legacy_hash)

    store = _open(cfg)
    new = store.require_fernet(password=PASSWORD, interactive=False)

    assert store_mod.get_kdf_params()["kdf"] == "argon2id"
    assert not os.path.exists(store_mod._rekey_marker_path())
    assert not os.path.exists(store_mod.PASSWORD_HASH_PATH)
    assert_everything_readable(cfg, new, team_sid)
    assert_old_key_retired(cfg, old)

    conn = sqlite3.connect(_vault_db(cfg))
    cache = dict(conn.execute("SELECT user_id, wrapped_key FROM local_key_cache").fetchall())
    conn.close()
    assert "stale" not in cache
    new.decrypt(bytes(cache["self-cache"]))

    # A second unlock is a no-op and still works
    again = _open(cfg)
    again.require_fernet(password=PASSWORD, interactive=False)
    assert again.get_secret("personal") == ("personal-value", "password")


def _crash_once(monkeypatch, target, attr, only_when_writing=False):
    """Make target.attr raise the first time it is called (for real, not in a dry run)."""
    original = getattr(target, attr)
    state = {"armed": True}

    def wrapper(*args, **kwargs):
        dry_run = kwargs.get("dry_run", args[-1] if args and isinstance(args[-1], bool) else False)
        if state["armed"] and not (only_when_writing and dry_run):
            state["armed"] = False
            raise RuntimeError(f"simulated crash in {attr}")
        return original(*args, **kwargs)

    monkeypatch.setattr(target, attr, wrapper)
    return state


CRASH_POINTS = [
    ("vault db re-encryption", lambda: (master_rekey, "_rekey_vault_db", True)),
    ("writing the new check value", lambda: (store_mod.SecretStore, "_write_master_check", False)),
    ("saving the new KDF params", lambda: (store_mod, "save_kdf_params", False)),
    ("removing the pending marker", lambda: (store_mod, "_remove_rekey_marker", False)),
]


@pytest.mark.parametrize("label,point", CRASH_POINTS, ids=[c[0] for c in CRASH_POINTS])
def test_interrupted_migration_resumes_with_same_password(cfg, monkeypatch, label, point):
    old, team_sid = make_v21_store(cfg)
    target, attr, only_when_writing = point()
    _crash_once(monkeypatch, target, attr, only_when_writing)

    with pytest.raises(RuntimeError, match="simulated crash"):
        _open(cfg).require_fernet(password=PASSWORD, interactive=False)

    # A wrong password still can't get in while the migration is pending
    with pytest.raises(store_mod.MasterKeyError):
        _open(cfg).require_fernet(password="wrong-password", interactive=False)

    store = _open(cfg)
    new = store.require_fernet(password=PASSWORD, interactive=False)
    assert store_mod.get_kdf_params()["kdf"] == "argon2id"
    assert not os.path.exists(store_mod._rekey_marker_path())
    assert_everything_readable(cfg, new, team_sid)
    assert_old_key_retired(cfg, old)


def test_migration_skipped_when_required_item_unreadable(cfg):
    _, _ = make_v21_store(cfg)
    identity = vault_mod.get_user_identity()
    identity["encrypted_ed25519_sk"] = Fernet(Fernet.generate_key()).encrypt(b"x" * 32).decode()
    with open(vault_mod.USER_IDENTITY_PATH, "w", encoding="utf-8") as f:
        json.dump(identity, f)

    store = _open(cfg)
    store.require_fernet(password=PASSWORD, interactive=False)

    # Unlock still works on PBKDF2; nothing was half-migrated.
    assert store_mod.get_kdf_params()["kdf"] == "pbkdf2"
    assert not os.path.exists(store_mod._rekey_marker_path())
    assert store.get_secret("personal") == ("personal-value", "password")


# ----------------------------------------------------------------------
# sinduk passwd uses the same rekey
# ----------------------------------------------------------------------


def test_change_master_password_reencrypts_everything(cfg):
    old, team_sid = make_v21_store(cfg)
    store = _open(cfg)
    store.require_fernet(password=PASSWORD, interactive=False)
    new = store.change_master_password(NEW_PASSWORD)

    with pytest.raises(store_mod.MasterKeyError):
        _open(cfg).require_fernet(password=PASSWORD, interactive=False)
    fresh = _open(cfg)
    assert fresh.require_fernet(password=NEW_PASSWORD, interactive=False) is not None
    assert_everything_readable(cfg, new, team_sid)
    assert_old_key_retired(cfg, old)


@pytest.mark.parametrize("resume_with", [PASSWORD, NEW_PASSWORD])
def test_interrupted_password_change_resumes_with_either_password(cfg, monkeypatch, resume_with):
    _, team_sid = make_v21_store(cfg)
    store = _open(cfg)
    store.require_fernet(password=PASSWORD, interactive=False)
    _crash_once(monkeypatch, store_mod, "save_kdf_params")

    with pytest.raises(RuntimeError, match="simulated crash"):
        store.change_master_password(NEW_PASSWORD)

    resumed = _open(cfg)
    new = resumed.require_fernet(password=resume_with, interactive=False)
    assert not os.path.exists(store_mod._rekey_marker_path())
    assert_everything_readable(cfg, new, team_sid)

    # After completion only the new password works
    with pytest.raises(store_mod.MasterKeyError):
        _open(cfg).require_fernet(password=PASSWORD, interactive=False)
    assert _open(cfg).verify_master_password(NEW_PASSWORD) is True


def test_change_master_password_refused_when_item_unreadable(cfg):
    make_v21_store(cfg)
    store = _open(cfg)
    store.require_fernet(password=PASSWORD, interactive=False)
    kdf_before = store_mod.get_kdf_params()

    conn = sqlite3.connect(_db(cfg))
    conn.execute(
        "INSERT INTO secrets (id, label, value_encrypted, type, creation_time, update_time) VALUES (?,?,?,?,?,?)",
        ("bad1", "bad", Fernet(Fernet.generate_key()).encrypt(b"x").decode(), "token", 1, 1),
    )
    conn.commit()
    conn.close()

    with pytest.raises(master_rekey.RekeyError):
        store.change_master_password(NEW_PASSWORD)
    assert store_mod.get_kdf_params() == kdf_before
    assert not os.path.exists(store_mod._rekey_marker_path())
    assert _open(cfg).verify_master_password(PASSWORD) is True
