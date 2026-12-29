"""Tests for Web UI Phase W3 (#214): Security Center, Devices, Machine Identity & Relay Sign-In."""

import os
import secrets
from types import SimpleNamespace

import pytest
from flask import Flask

import sinduk.web.app as web_app
from sinduk import sync_client
from sinduk.core.identity import create_device_pairing_code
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
    monkeypatch.setattr(sync_client, "SYNC_CONFIG_PATH", os.path.join(cfg, "sync_config.json"))
    return cfg


@pytest.fixture
def web_ctx(isolated_dir):
    store = SecretStore(db_path=os.path.join(isolated_dir, "sqlite3.db"))
    master_secret = f"pw_{secrets.token_hex(10)}"
    store.initialize_master_password(master_secret)
    set_user_identity("Alice", master_fernet=store.fernet)
    vm = VaultManager()

    app = Flask(__name__)
    app.secret_key = "test-w3-secret"
    app.config["INACTIVITY_TIMEOUT_SECONDS"] = 900
    require_auth = web_app._build_require_auth(store, app)

    web_app._register_csrf_same_origin_protection(app)
    web_app._register_auth_routes(app, store)
    web_app._register_vault_routes(app, store, vm, require_auth)
    web_app._register_sync_routes(app, store, vm, require_auth)

    client = app.test_client()
    with client.session_transaction() as sess:
        sess["authenticated"] = True
    return client, store, vm, master_secret


def test_security_change_password_and_lock(web_ctx):
    client, store, _vm, cur_pw = web_ctx
    sid = store.save_secret("demo", "secret-val", "token")

    r_info = client.get("/api/auth/security", base_url="http://localhost")
    assert r_info.status_code == 200
    assert r_info.get_json()["inactivity_minutes"] == 15

    bad_pw = f"bad_{secrets.token_hex(8)}"
    r_bad = client.post(
        "/api/auth/change-password",
        json={"current_password": "wrong", "new_password": bad_pw, "confirm": bad_pw},
        headers={"Origin": "http://localhost"},
        base_url="http://localhost",
    )
    assert r_bad.status_code == 401

    new_pw = f"new_{secrets.token_hex(10)}"
    r_ok = client.post(
        "/api/auth/change-password",
        json={"current_password": cur_pw, "new_password": new_pw, "confirm": new_pw},
        headers={"Origin": "http://localhost"},
        base_url="http://localhost",
    )
    assert r_ok.status_code == 200
    assert store.verify_master_password(new_pw) is True
    assert store.get_secret_by_id(sid)["secret"] == "secret-val"

    r_lock = client.post("/api/auth/lock", json={}, headers={"Origin": "http://localhost"}, base_url="http://localhost")
    assert r_lock.status_code == 200
    assert store.fernet is None


def test_device_pairing_list_and_revoke(web_ctx):
    client, store, vm, _ = web_ctx
    vm.create_vault("eng/prod", master_fernet=store.fernet)
    other = SecretStore(db_path=os.path.join(os.path.dirname(store.db_path), "other.db"))
    other.fernet = store.fernet
    pairing = create_device_pairing_code("laptop-2", other.fernet)

    r_dec = client.post(
        "/api/devices/pair/decode",
        json={"pairing_code": pairing["pairing_code"]},
        headers={"Origin": "http://localhost"},
        base_url="http://localhost",
    )
    assert r_dec.status_code == 200
    assert r_dec.get_json()["safety_code"] == pairing["safety_code"]

    r_auth = client.post(
        "/api/devices/pair/authorize",
        json={"pairing_code": pairing["pairing_code"], "all_vaults": True},
        headers={"Origin": "http://localhost"},
        base_url="http://localhost",
    )
    assert r_auth.status_code == 200
    assert len(r_auth.get_json()["linked"]) == 1

    r_list = client.get("/api/vaults/eng/prod/devices", base_url="http://localhost")
    assert r_list.status_code == 200
    assert any(d["device_id"] == pairing["device_id"] and d["status"] == "active" for d in r_list.get_json()["devices"])

    r_rev = client.post(
        f"/api/vaults/eng/prod/devices/{pairing['device_id']}/revoke",
        json={},
        headers={"Origin": "http://localhost"},
        base_url="http://localhost",
    )
    assert r_rev.status_code == 200
    r_list2 = client.get("/api/vaults/eng/prod/devices", base_url="http://localhost")
    assert any(
        d["device_id"] == pairing["device_id"] and d["status"] == "revoked" for d in r_list2.get_json()["devices"]
    )


def test_machine_identity_creation_in_vault(web_ctx):
    client, store, vm, _ = web_ctx
    vm.create_vault("ci/prod", master_fernet=store.fernet)

    r_bad = client.post(
        "/api/vaults/ci/prod/identity/machine",
        json={"machine_name": "runner", "role": "admin"},
        headers={"Origin": "http://localhost"},
        base_url="http://localhost",
    )
    assert r_bad.status_code == 400

    r_ok = client.post(
        "/api/vaults/ci/prod/identity/machine",
        json={"machine_name": "ci-runner", "role": "viewer"},
        headers={"Origin": "http://localhost"},
        base_url="http://localhost",
    )
    assert r_ok.status_code == 201
    body = r_ok.get_json()
    assert body["SINDUK_IDENTITY"].startswith("sinduk_id") or len(body["SINDUK_IDENTITY"]) > 20
    members = vm.list_members("ci/prod")
    assert any(m["user_name"] == "ci-runner" and m["role"] == "viewer" for m in members)


def test_sync_relay_password_sso_and_logout(web_ctx, monkeypatch):
    client, *_ = web_ctx
    relay_url = "https://relay.example.com"
    pw_tok = f"tok_{secrets.token_hex(12)}"
    sso_tok = f"tok_{secrets.token_hex(12)}"
    pw_input = f"pw_{secrets.token_hex(8)}"

    def _fake_post(url, json=None, headers=None, timeout=10):
        if url.endswith("/api/v2/auth/login"):
            return SimpleNamespace(
                status_code=200,
                text="{}",
                headers={},
                json=lambda: {"token": pw_tok, "principal": {"email": "alice@example.com"}},
            )
        if url.endswith("/api/v2/auth/oidc/device/start"):
            return SimpleNamespace(
                status_code=200,
                text="{}",
                headers={},
                json=lambda: {
                    "device_code": "devcode1",
                    "user_code": "ABCD-1234",
                    "verification_uri": "https://relay.example.com/device",
                    "interval": 2,
                },
            )
        if url.endswith("/api/v2/auth/oidc/device/token"):
            return SimpleNamespace(
                status_code=200,
                text="{}",
                headers={},
                json=lambda: {"token": sso_tok, "principal": {"email": "alice@example.com"}},
            )
        return SimpleNamespace(status_code=200, text="{}", headers={}, json=lambda: {"ok": True})

    monkeypatch.setattr(web_app.http_requests, "post", _fake_post)

    r_login = client.post(
        "/api/sync/login",
        json={"server_url": relay_url, "identifier": "alice@example.com", "password": pw_input},
        headers={"Origin": "http://localhost"},
        base_url="http://localhost",
    )
    assert r_login.status_code == 200
    assert sync_client.get_sync_config()["token"] == pw_tok

    r_start = client.post(
        "/api/sync/sso/device/start",
        json={"server_url": relay_url},
        headers={"Origin": "http://localhost"},
        base_url="http://localhost",
    )
    assert r_start.status_code == 200
    assert r_start.get_json()["user_code"] == "ABCD-1234"

    r_poll = client.post(
        "/api/sync/sso/device/poll",
        json={"server_url": relay_url, "device_code": "devcode1"},
        headers={"Origin": "http://localhost"},
        base_url="http://localhost",
    )
    assert r_poll.status_code == 200
    assert r_poll.get_json()["status"] == "complete"
    assert sync_client.get_sync_config()["token"] == sso_tok

    r_out = client.post(
        "/api/sync/logout", json={}, headers={"Origin": "http://localhost"}, base_url="http://localhost"
    )
    assert r_out.status_code == 200
    cfg = sync_client.get_sync_config()
    assert cfg.get("server_url") == relay_url
    assert "token" not in cfg
