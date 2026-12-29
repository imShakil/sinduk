"""Tests for Web UI Phase W2 (#211): Projects (#212) and Environment Tools (#213)."""

import os
import secrets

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
    store.initialize_master_password(f"pw_{secrets.token_hex(12)}")
    set_user_identity("Alice", master_fernet=store.fernet)
    vm = VaultManager()

    app = Flask(__name__)
    app.secret_key = "test-w2-secret"
    require_auth = web_app._build_require_auth(store)

    web_app._register_csrf_same_origin_protection(app)
    web_app._register_vault_routes(app, store, vm, require_auth)

    client = app.test_client()
    with client.session_transaction() as sess:
        sess["authenticated"] = True
    return client, store, vm


def test_create_project_creates_isolated_env_vaults(web_client):
    client, _store, vm = web_client
    r = client.post(
        "/api/projects",
        json={"name": "Billing", "envs": "dev, staging, prod", "description": "Billing service"},
        headers={"Origin": "http://localhost"},
        base_url="http://localhost",
    )
    assert r.status_code == 201
    body = r.get_json()
    assert body["project"] == "billing"
    assert [v["name"] for v in body["vaults"]] == ["billing/dev", "billing/staging", "billing/prod"]
    assert set(vm.list_projects()["billing"][i]["env"] for i in range(3)) == {"dev", "staging", "prod"}


def test_env_diff_never_exposes_secret_values(web_client):
    client, store, vm = web_client
    vm.create_project("api", envs=["dev", "prod"], master_fernet=store.fernet)
    vm.save_secret("api/dev", "DB_URL", "super-secret-dev-val", "token", store.fernet)
    vm.save_secret("api/dev", "DEV_ONLY", "secret-dev-only", "token", store.fernet)
    vm.save_secret("api/prod", "DB_URL", "super-secret-prod-val", "token", store.fernet)
    vm.save_secret("api/prod", "PROD_ONLY", "secret-prod-only", "token", store.fernet)

    r = client.post(
        "/api/env/diff",
        json={"vault_a": "api/dev", "vault_b": "api/prod"},
        headers={"Origin": "http://localhost"},
        base_url="http://localhost",
    )
    assert r.status_code == 200
    body = r.get_json()
    assert body["missing_in_b"] == ["DEV_ONLY"]
    assert body["missing_in_a"] == ["PROD_ONLY"]
    assert body["common"] == ["DB_URL"]
    raw = str(body)
    assert "super-secret" not in raw
    assert "secret-dev-only" not in raw
    assert "secret-prod-only" not in raw

    r_env = client.post(
        "/api/env/diff",
        json={"vault_a": "api/dev", "env_content": "DB_URL=\nNEW_VAR=placeholder\n", "file_name": ".env.example"},
        headers={"Origin": "http://localhost"},
        base_url="http://localhost",
    )
    assert r_env.status_code == 200
    body_env = r_env.get_json()
    assert body_env["missing_in_b"] == ["DEV_ONLY"]
    assert body_env["missing_in_a"] == ["NEW_VAR"]


def test_env_template_and_clone_dry_run_and_apply(web_client):
    client, store, vm = web_client
    vm.create_project("svc", envs=["dev", "staging"], master_fernet=store.fernet)
    vm.save_secret("svc/dev", "API_KEY", "dev-val-1", "token", store.fernet)
    vm.save_secret("svc/dev", "SHARED", "shared-dev", "token", store.fernet)
    vm.save_secret("svc/staging", "SHARED", "shared-stg", "token", store.fernet)

    r_tpl = client.post(
        "/api/env/template",
        json={"vault_name": "svc/dev", "placeholder": "<SET_ME>"},
        headers={"Origin": "http://localhost"},
        base_url="http://localhost",
    )
    assert r_tpl.status_code == 200
    tpl = r_tpl.get_json()
    assert "API_KEY=<SET_ME>" in tpl["content"]
    assert "dev-val-1" not in tpl["content"]

    r_dry = client.post(
        "/api/env/clone",
        json={"from_vault": "svc/dev", "to_vault": "svc/staging", "dry_run": True},
        headers={"Origin": "http://localhost"},
        base_url="http://localhost",
    )
    assert r_dry.status_code == 200
    assert r_dry.get_json()["created"] == 1
    assert r_dry.get_json()["skipped"] == 1
    assert [r[1] for r in vm.list_secrets("svc/staging")] == ["SHARED"]

    r_apply = client.post(
        "/api/env/clone",
        json={"from_vault": "svc/dev", "to_vault": "svc/staging", "overwrite": True, "dry_run": False},
        headers={"Origin": "http://localhost"},
        base_url="http://localhost",
    )
    assert r_apply.status_code == 200
    assert r_apply.get_json()["created"] == 1
    assert r_apply.get_json()["updated"] == 1
    stg_ids = {r[1]: r[0] for r in vm.list_secrets("svc/staging")}
    assert vm.get_secret_by_id("svc/staging", stg_ids["API_KEY"], store.fernet)["secret"] == "dev-val-1"
    assert vm.get_secret_by_id("svc/staging", stg_ids["SHARED"], store.fernet)["secret"] == "shared-dev"
