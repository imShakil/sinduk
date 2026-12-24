import os


def _configure_store_paths(monkeypatch, tmp_path):
    import sinduk.store as store

    monkeypatch.setattr(store, "SALT_PATH", str(tmp_path / "salt.bin"))
    monkeypatch.setattr(store, "PASSWORD_HASH_PATH", str(tmp_path / "password_hash.bin"))
    return store


def _mark_master_set(store_module):
    with open(store_module.SALT_PATH + ".set", "w", encoding="utf-8") as f:
        f.write("set")


def _build_store(store_module, tmp_path, password="master-pass"):
    _mark_master_set(store_module)
    store = store_module.SecretStore(db_path=str(tmp_path / "secrets.db"))
    store._set_key(store_module._derive_key(password, store_module.get_salt(), store_module.get_kdf_params()))
    return store


def test_get_salt_is_created_and_reused(monkeypatch, tmp_path):
    store_module = _configure_store_paths(monkeypatch, tmp_path)

    first = store_module.get_salt()
    second = store_module.get_salt()

    assert len(first) == 16
    assert first == second


def test_secret_store_crud_and_queries(monkeypatch, tmp_path):
    store_module = _configure_store_paths(monkeypatch, tmp_path)
    store = _build_store(store_module, tmp_path)

    store.save_secret("github", "tok-1", "token")

    value, secret_type = store.get_secret("github")
    assert value == "tok-1"
    assert secret_type == "token"

    rows = store.list_secrets()
    assert len(rows) == 1
    secret_id = rows[0][0]

    store.update_secret(secret_id, "tok-2")
    by_id = store.get_secret_by_id(secret_id)
    assert by_id is not None
    assert by_id["secret"] == "tok-2"

    by_label = store.get_secrets_by_label("github")
    assert len(by_label) == 1
    assert by_label[0]["secret"] == "tok-2"

    store.delete_secret(secret_id)
    assert store.get_secret_by_id(secret_id) is None


def test_verify_master_password_via_hash(monkeypatch, tmp_path):
    store_module = _configure_store_paths(monkeypatch, tmp_path)
    store = _build_store(store_module, tmp_path)

    store.update_master_password("new-password")

    assert store.verify_master_password("new-password") is True
    assert store.verify_master_password("wrong") is False


def test_require_fernet_non_interactive_without_loaded_key(monkeypatch, tmp_path):
    store_module = _configure_store_paths(monkeypatch, tmp_path)
    _mark_master_set(store_module)
    store = store_module.SecretStore(db_path=str(tmp_path / "x.db"))

    monkeypatch.delenv("PACLI_MASTER_PASSWORD", raising=False)

    import pytest

    with pytest.raises(RuntimeError, match="Master key is not loaded"):
        store.require_fernet(interactive=False)


def test_require_fernet_uses_env_password(monkeypatch, tmp_path):
    store_module = _configure_store_paths(monkeypatch, tmp_path)
    _mark_master_set(store_module)
    store = store_module.SecretStore(db_path=str(tmp_path / "env.db"))

    monkeypatch.setenv("PACLI_MASTER_PASSWORD", "env-pass")
    store.require_fernet()

    assert store.fernet is not None


def test_export_import_encrypted_backup_and_merge_modes(monkeypatch, tmp_path):
    store_module = _configure_store_paths(monkeypatch, tmp_path)

    source = _build_store(store_module, tmp_path, password="source-master")
    source.save_secret("alpha", "value-a", "token")
    source.save_secret("beta", "value-b", "password")

    blob = source.export_encrypted_backup("backup-pass")
    assert isinstance(blob, bytes)
    assert blob

    target = _build_store(store_module, tmp_path / "target", password="target-master")
    stats_first = target.import_encrypted_backup(blob, "backup-pass", merge=True)
    assert stats_first == {"imported": 2, "skipped": 0, "errors": 0}

    stats_merge = target.import_encrypted_backup(blob, "backup-pass", merge=True)
    assert stats_merge == {"imported": 0, "skipped": 2, "errors": 0}

    stats_overwrite = target.import_encrypted_backup(blob, "backup-pass", merge=False)
    assert stats_overwrite == {"imported": 2, "skipped": 0, "errors": 0}


def test_import_encrypted_backup_wrong_password(monkeypatch, tmp_path):
    store_module = _configure_store_paths(monkeypatch, tmp_path)

    source = _build_store(store_module, tmp_path / "src", password="m1")
    source.save_secret("alpha", "value-a", "token")
    blob = source.export_encrypted_backup("correct-backup-password")

    target = _build_store(store_module, tmp_path / "dst", password="m2")

    import pytest

    with pytest.raises(ValueError, match="Wrong backup password"):
        target.import_encrypted_backup(blob, "wrong-password", merge=True)


def test_get_secret_handles_decrypt_error(monkeypatch, tmp_path):
    store_module = _configure_store_paths(monkeypatch, tmp_path)
    store = _build_store(store_module, tmp_path)

    now = 1000
    store.conn.execute(
        "INSERT INTO secrets (id, label, value_encrypted, type, creation_time, update_time) VALUES (?, ?, ?, ?, ?, ?)",
        ("deadbeef", "bad", "not-encrypted", "token", now, now),
    )
    store.conn.commit()

    assert store.get_secret("bad") == (None, None)


def test_get_secret_by_id_and_by_label_decrypt_error_paths(monkeypatch, tmp_path):
    store_module = _configure_store_paths(monkeypatch, tmp_path)
    store = _build_store(store_module, tmp_path)

    now = 1000
    store.conn.execute(
        "INSERT INTO secrets (id, label, value_encrypted, type, creation_time, update_time) VALUES (?, ?, ?, ?, ?, ?)",
        ("cafebabe", "dup", "broken", "token", now, now),
    )
    store.conn.commit()

    assert store.get_secret_by_id("cafebabe") is None
    rows = store.get_secrets_by_label("dup")
    assert len(rows) == 1
    assert rows[0]["secret"] is None


def test_verify_master_password_fallback_path(monkeypatch, tmp_path):
    store_module = _configure_store_paths(monkeypatch, tmp_path)
    store = _build_store(store_module, tmp_path, password="master")
    store.save_secret("api", "v", "token")

    if os.path.exists(store_module.PASSWORD_HASH_PATH):
        os.remove(store_module.PASSWORD_HASH_PATH)

    assert store.verify_master_password("master") is True
    assert store.verify_master_password("not-master") is False


def test_setup_first_run_retries_and_sets_master(monkeypatch, tmp_path):
    store_module = _configure_store_paths(monkeypatch, tmp_path)
    store = store_module.SecretStore(db_path=str(tmp_path / "first_run.db"))

    answers = iter(["", "abc", "def", "good-pass", "good-pass"])
    monkeypatch.setattr(store_module, "getpass", lambda prompt: next(answers))

    store.setup_first_run()

    assert os.path.exists(store_module.SALT_PATH + ".set")
    assert not os.path.exists(store_module.PASSWORD_HASH_PATH)
    assert os.path.exists(store_module._get_master_check_path())
    assert store.fernet is not None
    assert store.verify_master_password("good-pass") is True
    assert store.verify_master_password("wrong-pass") is False


def test_set_master_password_retries_then_succeeds(monkeypatch, tmp_path):
    store_module = _configure_store_paths(monkeypatch, tmp_path)
    store = store_module.SecretStore(db_path=str(tmp_path / "set_master.db"))

    answers = iter(["", "", "fresh-pass", "fresh-pass"])
    monkeypatch.setattr(store_module, "getpass", lambda prompt: next(answers))

    store.set_master_password()

    assert os.path.exists(store_module.SALT_PATH + ".set")
    assert store.verify_master_password("fresh-pass") is True


def test_require_fernet_first_run_and_already_loaded_paths(monkeypatch, tmp_path):
    store_module = _configure_store_paths(monkeypatch, tmp_path)

    # First path: no master set triggers setup.
    store = store_module.SecretStore(db_path=str(tmp_path / "require_first_run.db"))
    called = {"count": 0}

    def fake_setup_first_run():
        called["count"] += 1
        store.fernet = object()

    monkeypatch.setattr(store, "setup_first_run", fake_setup_first_run)
    store.require_fernet()
    assert called["count"] == 1

    # Second path: fernet already loaded returns early.
    _mark_master_set(store_module)
    store2 = store_module.SecretStore(db_path=str(tmp_path / "require_loaded.db"))
    store2.fernet = object()
    monkeypatch.setattr(
        store2, "_derive_fernet", lambda *args, **kwargs: (_ for _ in ()).throw(RuntimeError("should not run"))
    )
    store2.require_fernet()


def test_verify_master_password_fallback_no_rows(monkeypatch, tmp_path):
    store_module = _configure_store_paths(monkeypatch, tmp_path)
    store = _build_store(store_module, tmp_path / "empty_fallback", password="master")

    if os.path.exists(store_module.PASSWORD_HASH_PATH):
        os.remove(store_module.PASSWORD_HASH_PATH)

    # Nothing encrypted anywhere to check against: the first password is accepted and pinned,
    # instead of locking the user out forever. After that, other passwords are rejected.
    assert store.verify_master_password("master") is True
    assert os.path.exists(store_module._get_master_check_path())
    assert store.verify_master_password("other") is False


def test_export_backup_skips_unreadable_records(monkeypatch, tmp_path):
    store_module = _configure_store_paths(monkeypatch, tmp_path)
    store = _build_store(store_module, tmp_path / "skip_backup", password="master")
    store.save_secret("ok", "value", "token")

    now = 1000
    store.conn.execute(
        "INSERT INTO secrets (id, label, value_encrypted, type, creation_time, update_time) VALUES (?, ?, ?, ?, ?, ?)",
        ("badbeef1", "bad", "not-encrypted", "token", now, now),
    )
    store.conn.commit()

    blob = store.export_encrypted_backup("backup-pass")
    assert blob


def test_import_backup_counts_record_errors(monkeypatch, tmp_path):
    store_module = _configure_store_paths(monkeypatch, tmp_path)
    source = _build_store(store_module, tmp_path / "src_err", password="master1")
    source.save_secret("ok", "value", "token")
    blob = source.export_encrypted_backup("backup-pass")

    import json

    if blob.startswith(store_module.BUNDLE_MAGIC):
        salt = blob[len(store_module.BUNDLE_MAGIC) : len(store_module.BUNDLE_MAGIC) + store_module.BUNDLE_SALT_SIZE]
        raw_blob = blob[len(store_module.BUNDLE_MAGIC) + store_module.BUNDLE_SALT_SIZE :]
    else:
        salt = store_module.get_salt()
        raw_blob = blob
    backup_fernet = source._derive_fernet("backup-pass", salt)
    records = json.loads(backup_fernet.decrypt(raw_blob).decode())
    records.append({"id": "broken-id", "label": "x", "type": "token", "creation_time": 1, "update_time": 1})
    enc = backup_fernet.encrypt(json.dumps(records).encode())
    tampered_blob = store_module.BUNDLE_MAGIC + salt + enc if blob.startswith(store_module.BUNDLE_MAGIC) else enc

    target = _build_store(store_module, tmp_path / "dst_err", password="master2")
    stats = target.import_encrypted_backup(tampered_blob, "backup-pass", merge=True)

    assert stats["imported"] == 1
    assert stats["errors"] == 1


def test_legacy_config_auto_migration(tmp_path):
    import sinduk.store as store

    legacy_dir = tmp_path / "legacy_pacli"
    sinduk_dir = tmp_path / "new_sinduk"

    os.makedirs(legacy_dir, exist_ok=True)
    with open(legacy_dir / "salt.bin", "wb") as f:
        f.write(b"legacy_salt_1234")
    with open(legacy_dir / "sqlite3.db", "w") as f:
        f.write("mock_db_content")

    store.migrate_legacy_config(src=str(legacy_dir), dst=str(sinduk_dir))

    assert os.path.exists(sinduk_dir)
    assert os.path.exists(sinduk_dir / "salt.bin")
    assert (sinduk_dir / "salt.bin").read_bytes() == b"legacy_salt_1234"
    assert os.path.exists(sinduk_dir / "sqlite3.db")


def test_no_fast_password_hash_file_and_kdf_required(monkeypatch, tmp_path):
    store_module = _configure_store_paths(monkeypatch, tmp_path)
    store = store_module.SecretStore(db_path=str(tmp_path / "no_fast_hash.db"))
    store.initialize_master_password("strong-pass")

    # No file under the config directory may hold sha256(password)
    import hashlib

    fast_hash = hashlib.sha256(b"strong-pass").hexdigest().encode()
    for p in tmp_path.iterdir():
        if p.is_file():
            assert fast_hash not in p.read_bytes()
    assert not os.path.exists(store_module.PASSWORD_HASH_PATH)

    # Verification must invoke the KDF (not a cheap hash check)
    calls = {"count": 0}
    orig_derive = store_module._derive_key

    def tracked_derive(password, salt, params):
        calls["count"] += 1
        return orig_derive(password, salt, params)

    monkeypatch.setattr(store_module, "_derive_key", tracked_derive)
    assert store.verify_master_password("strong-pass") is True
    assert store.verify_master_password("wrong-pass") is False
    assert calls["count"] == 2


def test_legacy_password_hash_migrates_and_deletes_on_unlock(monkeypatch, tmp_path):
    import hashlib

    store_module = _configure_store_paths(monkeypatch, tmp_path)
    _mark_master_set(store_module)
    store = store_module.SecretStore(db_path=str(tmp_path / "migrate_legacy.db"))

    with open(store_module.PASSWORD_HASH_PATH, "w", encoding="utf-8") as f:
        f.write(hashlib.sha256(b"legacy-pass").hexdigest())

    # Wrong password does not delete or migrate
    assert store.verify_master_password("wrong") is False
    assert os.path.exists(store_module.PASSWORD_HASH_PATH)

    # Correct password migrates to master_check.bin and deletes password_hash.bin
    assert store.verify_master_password("legacy-pass") is True
    assert not os.path.exists(store_module.PASSWORD_HASH_PATH)
    assert os.path.exists(store_module._get_master_check_path())


def test_argon2id_new_store_stores_kdf_params(monkeypatch, tmp_path):
    store_module = _configure_store_paths(monkeypatch, tmp_path)
    store = store_module.SecretStore(db_path=str(tmp_path / "argon2.db"))
    store.initialize_master_password("argon-pass")

    params = store_module.get_kdf_params()
    assert params["kdf"] == "argon2id"
    assert params["iterations"] >= 3
    assert params["memory_cost"] >= 65536
    assert store.verify_master_password("argon-pass") is True
    assert store.verify_master_password("wrong") is False


def test_pbkdf2_v21_store_auto_migrates_to_argon2id_on_unlock(monkeypatch, tmp_path):
    import hashlib
    from sinduk.core.crypto import derive_fernet

    store_module = _configure_store_paths(monkeypatch, tmp_path)
    _mark_master_set(store_module)
    salt = store_module.get_salt()

    # Simulate legacy v2.1 PBKDF2 store with password_hash.bin and no kdf.json
    with open(store_module.PASSWORD_HASH_PATH, "w", encoding="utf-8") as f:
        f.write(hashlib.sha256(b"v21-pass").hexdigest())

    legacy_store = store_module.SecretStore(db_path=str(tmp_path / "v21.db"))
    legacy_store.fernet = derive_fernet("v21-pass", salt)
    legacy_store.save_secret("db", "super-secret-value", "password")

    # Unlock fresh SecretStore with password -> triggers automatic migration to Argon2id
    upgraded = store_module.SecretStore(db_path=str(tmp_path / "v21.db"))
    upgraded.require_fernet(password="v21-pass", interactive=False)

    assert store_module.get_kdf_params()["kdf"] == "argon2id"
    assert not os.path.exists(store_module.PASSWORD_HASH_PATH)
    assert os.path.exists(store_module._get_master_check_path())

    # Re-open fresh SecretStore to verify Argon2id decrypts migrated secret cleanly
    reopened = store_module.SecretStore(db_path=str(tmp_path / "v21.db"))
    reopened.require_fernet(password="v21-pass", interactive=False)
    assert reopened.get_secret("db") == ("super-secret-value", "password")


def test_interrupted_argon2id_migration_resumes_on_next_unlock(monkeypatch, tmp_path):
    import pytest
    from sinduk.core.crypto import derive_fernet

    store_module = _configure_store_paths(monkeypatch, tmp_path)
    _mark_master_set(store_module)
    salt = store_module.get_salt()

    legacy_store = store_module.SecretStore(db_path=str(tmp_path / "interrupted.db"))
    legacy_store.fernet = derive_fernet("old-pass", salt)
    legacy_store.save_secret("api", "val-123", "token")
    legacy_store._write_master_check(legacy_store.fernet)

    # Simulate a crash after secrets were re-encrypted but before the switch completed
    failing_store = store_module.SecretStore(db_path=str(tmp_path / "interrupted.db"))
    monkeypatch.setattr(
        failing_store,
        "_write_master_check",
        lambda *args, **kwargs: (_ for _ in ()).throw(RuntimeError("disk full")),
    )

    with pytest.raises(RuntimeError, match="disk full"):
        failing_store.require_fernet(password="old-pass", interactive=False)
    assert os.path.exists(store_module._rekey_marker_path())

    # The next unlock with the same password completes the migration
    recovered = store_module.SecretStore(db_path=str(tmp_path / "interrupted.db"))
    recovered.require_fernet(password="old-pass", interactive=False)
    assert recovered.get_secret("api") == ("val-123", "token")
    assert store_module.get_kdf_params()["kdf"] == "argon2id"
    assert not os.path.exists(store_module._rekey_marker_path())
