"""Tests for Web UI Phase W1 (#206): Team Vault SSH, Sync config validation, Rotate Key, Search & Generator."""

import os
import secrets
from unittest.mock import MagicMock

import pytest
from flask import Flask

import sinduk.web.app as web_app
from sinduk.store import SecretStore
from sinduk.vault import VaultManager, set_user_identity


@pytest.fixture(autouse=True)
def isolated_dir(tmp_path, monkeypatch):
    cfg = str(tmp_path / "sinduk_cfg")
    os.makedirs(cfg, exist_ok=True)
    monkeypatch.setattr("sinduk.vault.PACLI_DIR", cfg)
    monkeypatch.setattr("sinduk.vault.SINDUK_DIR", cfg)
    monkeypatch.setattr("sinduk.vault.VAULTS_DIR", os.path.join(cfg, "vaults"))
    monkeypatch.setattr("sinduk.vault.REGISTRY_PATH", os.path.join(cfg, "vaults", "vault_registry.json"))
    monkeypatch.setattr("sinduk.vault.USER_IDENTITY_PATH", os.path.join(cfg, "user_identity.json"))
    monkeypatch.setattr("sinduk.store.CONFIG_DIR", cfg)
    monkeypatch.setattr("sinduk.store.SALT_PATH", os.path.join(cfg, "salt.bin"))
    monkeypatch.setattr("sinduk.store._DEFAULT_SALT_PATH", os.path.join(cfg, "salt.bin"))
    monkeypatch.setattr("sinduk.store.PASSWORD_HASH_PATH", os.path.join(cfg, "password_hash.bin"))
    monkeypatch.setattr("sinduk.store.KDF_PARAMS_PATH", os.path.join(cfg, "kdf_params.json"), raising=False)
    monkeypatch.setattr("sinduk.store.MASTER_CHECK_PATH", os.path.join(cfg, "master_check.bin"))
    monkeypatch.setattr("sinduk.store._DEFAULT_MASTER_CHECK_PATH", os.path.join(cfg, "master_check.bin"))
    monkeypatch.setattr("sinduk.store.RECOVERY_WRAP_PATH", os.path.join(cfg, "recovery_wrap.bin"))
    monkeypatch.setattr("sinduk.store._DEFAULT_RECOVERY_WRAP_PATH", os.path.join(cfg, "recovery_wrap.bin"))
    return cfg


@pytest.fixture
def web_client(isolated_dir):
    store = SecretStore(db_path=os.path.join(isolated_dir, "sqlite3.db"))
    master_secret = f"pw_{secrets.token_hex(12)}"
    store.initialize_master_password(master_secret)
    set_user_identity("Alice", master_fernet=store.fernet)
    vm = VaultManager()

    app = Flask(__name__)
    app.secret_key = "test-w1-secret"
    require_auth = web_app._build_require_auth(store)
    ssh_manager = MagicMock()
    ssh_manager.create_connection.return_value = True

    web_app._register_csrf_same_origin_protection(app)
    web_app._register_secret_routes(app, store, require_auth)
    web_app._register_vault_routes(app, store, vm, require_auth)
    web_app._register_sync_routes(app, store, vm, require_auth)
    web_app._register_ssh_rest_routes(app, store, ssh_manager, require_auth, vm)

    client = app.test_client()
    with client.session_transaction() as sess:
        sess["authenticated"] = True
    return client, store, vm, ssh_manager


def test_team_vault_ssh_connect_and_key_resolution(web_client, tmp_path):
    client, store, vm, ssh_manager = web_client
    vm.create_vault("ops/prod", master_fernet=store.fernet)
    vm.save_secret("ops/prod", "bastion", "ubuntu:10.0.0.5|port:2222", "ssh", store.fernet)
    vm.save_secret("ops/prod", "bastion-key", "-----BEGIN OPENSSH PRIVATE KEY-----\nABC\n", "ssh", store.fernet)
    rows = vm.list_secrets("ops/prod")
    by_label = {r[1]: r[0] for r in rows}

    r = client.post(
        "/api/ssh/connect",
        json={"key_id": by_label["bastion"], "vault_name": "ops/prod"},
        headers={"Origin": "http://localhost"},
        base_url="http://localhost",
    )
    assert r.status_code == 201
    ssh_manager.create_connection.assert_called_once()
    args = ssh_manager.create_connection.call_args[0]
    assert args[1:4] == ("10.0.0.5", "ubuntu", 2222)
    # Connection string without key: must not be written as a temp .pem file
    assert args[5] is None

    pem_path = web_app._resolve_key(store, None, by_label["bastion-key"], vault_manager=vm, vault_name="ops/prod")
    assert pem_path is not None and os.path.exists(pem_path)
    os.unlink(pem_path)


def test_sync_config_reports_token_and_proxy_errors(web_client, monkeypatch):
    client, *_ = web_client
    monkeypatch.setattr(
        "sinduk.sync_client.resolve_server_params", lambda *a, **kw: ("https://relay.example.com", "tok_bad")
    )
    monkeypatch.setattr(
        "sinduk.sync_client.validate_sync_server",
        lambda url, tok, timeout=2: {"ok": False, "connected": True, "token_valid": False, "error": "rejected token"},
    )

    r = client.get("/api/sync/config", base_url="http://localhost")
    assert r.status_code == 200
    body = r.get_json()
    assert body["connected"] is False
    assert body["token_valid"] is False
    assert "rejected token" in body["error"]

    monkeypatch.setattr(
        "sinduk.sync_client.validate_sync_server",
        lambda url, tok, timeout=2: {"ok": True, "connected": True, "token_valid": True, "error": None},
    )
    r2 = client.get("/api/sync/config", base_url="http://localhost")
    assert r2.status_code == 200
    assert r2.get_json()["connected"] is True
    assert r2.get_json()["token_valid"] is True


def test_global_search_across_personal_and_team_vaults(web_client):
    client, store, vm, _ = web_client
    store.save_secret("stripe-personal", "sk_live_1", "token")
    vm.create_vault("eng/prod", master_fernet=store.fernet)
    vm.save_secret("eng/prod", "stripe-prod", "sk_live_2", "token", store.fernet)

    r = client.get("/api/secrets/search?scope=all&q=stripe", base_url="http://localhost")
    assert r.status_code == 200
    items = r.get_json()["secrets"]
    found = {(i["label"], i["vault"]) for i in items}
    assert ("stripe-personal", "") in found
    assert ("stripe-prod", "eng/prod") in found


def test_generator_custom_options_and_validation(web_client):
    client, *_ = web_client
    r = client.get(
        "/api/tools/generate-password?length=16&uppercase=0&lowercase=1&digits=0&special=0",
        base_url="http://localhost",
    )
    assert r.status_code == 200
    pwd = r.get_json()["password"]
    assert len(pwd) == 16
    assert pwd.islower() and pwd.isalpha()

    r_bad = client.get(
        "/api/tools/generate-password?uppercase=0&lowercase=0&digits=0&special=0",
        base_url="http://localhost",
    )
    assert r_bad.status_code == 400

    r_pp = client.get(
        "/api/tools/generate-password?mode=passphrase&words=4&separator=_&capitalize=1&number=1",
        base_url="http://localhost",
    )
    assert r_pp.status_code == 200
    assert r_pp.get_json()["mode"] == "passphrase"
    assert len(r_pp.get_json()["password"].split("_")) == 4
