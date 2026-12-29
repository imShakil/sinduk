"""Tests for Web UI Phase W4 (#219 / #220, #221, #222): Import, Backup/Export, Topbar & Vault Trash."""

import io
import json
import os
import secrets

import pytest
from flask import Flask

import sinduk.web.app as web_app
from sinduk import sync_client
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
    master_secret = secrets.token_hex(12)
    store.initialize_master_password(master_secret)
    set_user_identity("Alice", master_fernet=store.fernet)
    vm = VaultManager()

    app = Flask(
        __name__,
        template_folder=os.path.join(os.path.dirname(web_app.__file__), "templates"),
        static_folder=os.path.join(os.path.dirname(web_app.__file__), "static"),
    )
    app.secret_key = secrets.token_hex(16)
    app.config["INACTIVITY_TIMEOUT_SECONDS"] = 900
    require_auth = web_app._build_require_auth(store, app)

    web_app._register_csrf_same_origin_protection(app)
    web_app._register_page_routes(app)
    web_app._register_auth_routes(app, store)
    web_app._register_secret_routes(app, store, require_auth)
    web_app._register_backup_routes(app, store, require_auth, vm)
    web_app._register_import_export_routes(app, store, vm, require_auth)
    web_app._register_vault_routes(app, store, vm, require_auth)

    client = app.test_client()
    with client.session_transaction() as sess:
        sess["authenticated"] = True
    return client, store, vm


def _post_json(client, path: str, payload: dict):
    return client.post(
        path,
        json=payload,
        headers={"Origin": "http://localhost"},
        base_url="http://localhost",
    )


def test_import_preview_and_selective_apply_personal_and_vault(web_ctx):
    client, store, vm = web_ctx
    unchanged_val = secrets.token_hex(6)
    old_val = secrets.token_hex(6)
    new_val = secrets.token_hex(6)
    added_val = secrets.token_hex(6)

    store.save_secret("KEEP_KEY", unchanged_val, "token")
    store.save_secret("CHANGE_KEY", old_val, "token")

    env_text = f"KEEP_KEY={unchanged_val}\nCHANGE_KEY={new_val}\nNEW_KEY={added_val}\n"
    r_prev = _post_json(client, "/api/import/preview", {"content": env_text, "format": "auto", "filename": ".env"})
    assert r_prev.status_code == 200
    pdata = r_prev.get_json()
    assert pdata["format"] == "env"
    assert pdata["counts"] == {"total": 3, "new": 1, "changed": 1, "skipped": 1}

    r_apply = _post_json(
        client,
        "/api/import/apply",
        {
            "content": env_text,
            "format": "env",
            "selected_labels": ["NEW_KEY", "CHANGE_KEY"],
            "update_existing": False,
        },
    )
    assert r_apply.status_code == 200
    adata = r_apply.get_json()
    assert adata["imported"] == 1
    assert adata["updated"] == 0

    rows = {row[1]: row[0] for row in store.list_secrets()}
    assert store.get_secret_by_id(rows["NEW_KEY"])["secret"] == added_val
    assert store.get_secret_by_id(rows["CHANGE_KEY"])["secret"] == old_val

    vm.create_vault("app-team", description="team secrets", master_fernet=store.fernet)
    bw_payload = json.dumps(
        {
            "folders": [{"id": "f1", "name": "Prod"}],
            "items": [
                {
                    "name": "github",
                    "type": 1,
                    "folderId": "f1",
                    "login": {"username": "alice", "password": secrets.token_hex(8), "uris": [{"uri": "github.com"}]},
                }
            ],
        }
    )
    r_vault_prev = _post_json(
        client,
        "/api/import/preview",
        {"content": bw_payload, "format": "auto", "vault_name": "app-team"},
    )
    assert r_vault_prev.status_code == 200
    assert r_vault_prev.get_json()["format"] == "bitwarden-json"

    r_vault_apply = _post_json(
        client,
        "/api/import/apply",
        {"content": bw_payload, "format": "bitwarden-json", "vault_name": "app-team"},
    )
    assert r_vault_apply.status_code == 200
    assert r_vault_apply.get_json()["imported"] == 1
    vault_labels = [row[1] for row in vm.list_secrets("app-team")]
    assert "github" in vault_labels


def test_import_validation_errors(web_ctx):
    client, _store, _vm = web_ctx
    r_empty = _post_json(client, "/api/import/preview", {"content": "   "})
    assert r_empty.status_code == 400
    r_bad_fmt = _post_json(client, "/api/import/preview", {"content": "A=1", "format": "unknown-fmt"})
    assert r_bad_fmt.status_code == 400


def test_vault_scoped_backup_and_plaintext_export(web_ctx):
    client, store, vm = web_ctx
    vm.create_vault("infra-prod", description="infra", master_fernet=store.fernet)
    val_a = secrets.token_hex(8)
    val_b = secrets.token_hex(8)
    sid_a = vm.save_secret("infra-prod", "DB_PASS", val_a, "token", store.fernet)

    backup_pass = secrets.token_hex(8)
    r_exp = _post_json(client, "/api/backup/export", {"password": backup_pass, "vault_name": "infra-prod"})
    assert r_exp.status_code == 200
    assert "infra-prod_backup.sinduk" in r_exp.headers.get("Content-Disposition", "")
    blob = r_exp.data

    # Mutate active vault then restore via backup import with overwrite
    vm.update_secret("infra-prod", sid_a, val_b, store.fernet)
    assert vm.get_secret_by_id("infra-prod", sid_a, store.fernet)["secret"] == val_b

    r_imp = client.post(
        "/api/backup/import",
        data={
            "file": (io.BytesIO(blob), "infra-prod.sinduk"),
            "password": backup_pass,
            "overwrite": "true",
            "vault_name": "infra-prod",
        },
        content_type="multipart/form-data",
        headers={"Origin": "http://localhost"},
        base_url="http://localhost",
    )
    assert r_imp.status_code == 200
    assert r_imp.get_json()["imported"] >= 1
    assert vm.get_secret_by_id("infra-prod", sid_a, store.fernet)["secret"] == val_a

    # Plaintext export across all supported formats
    for fmt, expected_substr in (
        ("json", '"DB_PASS"'),
        ("csv", "DB_PASS"),
        ("env", "DB_PASS="),
        ("k8s-yaml", "kind: Secret"),
        ("tfvars", "db_pass"),
    ):
        r_plain = _post_json(
            client,
            "/api/export",
            {"format": fmt, "vault_name": "infra-prod", "k8s_name": "infra-secret"},
        )
        assert r_plain.status_code == 200
        text = r_plain.get_data(as_text=True)
        assert expected_substr in text

    r_invalid = _post_json(client, "/api/export", {"format": "xml"})
    assert r_invalid.status_code == 400


def test_vault_deleted_record_recovery(web_ctx):
    client, store, vm = web_ctx
    vm.create_vault("sec-ops", description="recovery vault", master_fernet=store.fernet)
    v1_val = secrets.token_hex(8)
    v2_val = secrets.token_hex(8)
    sid = vm.save_secret("sec-ops", "STRIPE_KEY", v1_val, "token", store.fernet)
    vm.update_secret("sec-ops", sid, v2_val, store.fernet)
    vm.delete_secret("sec-ops", sid, master_fernet=store.fernet)

    assert vm.list_secrets("sec-ops") == []

    r_trash = client.get("/api/vaults/sec-ops/trash", base_url="http://localhost")
    assert r_trash.status_code == 200
    items = r_trash.get_json()["items"]
    assert len(items) == 1
    assert items[0]["id"] == sid
    assert items[0]["label"] == "STRIPE_KEY"
    assert items[0]["restorable"] is True
    assert items[0]["restore_rev"] == 2

    # History stays accessible for deleted tombstone IDs
    r_hist = client.get(f"/api/vaults/sec-ops/secrets/{sid}/history", base_url="http://localhost")
    assert r_hist.status_code == 200
    revs = r_hist.get_json()["revisions"]
    assert revs[0]["deleted"] is True

    # Restore deleted record
    r_res = _post_json(client, f"/api/vaults/sec-ops/trash/{sid}/restore", {})
    assert r_res.status_code == 200
    res_data = r_res.get_json()
    assert res_data["success"] is True
    assert res_data["result"]["rolled_back_to"] == 2

    # Active vault has v2 value restored and trash is now empty
    assert vm.get_secret_by_id("sec-ops", sid, store.fernet)["secret"] == v2_val
    r_trash_after = client.get("/api/vaults/sec-ops/trash", base_url="http://localhost")
    assert r_trash_after.get_json()["items"] == []


def test_web_ui_page_contains_phase_w4_elements(web_ctx):
    client, _store, _vm = web_ctx
    r = client.get("/", base_url="http://localhost")
    assert r.status_code == 200
    html = r.get_data(as_text=True)
    for marker in (
        'id="topbar-tools-wrap"',
        'id="import-format-select"',
        'id="import-target-vault"',
        'id="backup-export-vault"',
        'id="export-data-format"',
        "Tools ▾",
        "Backup<",
        "SSH<",
        "My ID<",
        ">+ Add<",
        ">Sign out<",
    ):
        assert marker in html
