"""Tests for Phase 5 first three issues (#113, #114, #115):
- #113: Multi-device linking (sinduk device link) and revocation with key rotation
- #114: Offline recovery key member (recovery) and fewer-than-2-admins warning
- #115: Relay admin console (people, devices, ACLs, audit, offboarding)
"""

import json
import os

import pytest
from click.testing import CliRunner

import sinduk.store as store_mod
from sinduk.cli import cli
from sinduk.core.identity import RECOVERY_KEY_PREFIX, decode_recovery_identity
from sinduk.server import SyncServerDB, create_sync_server_app
from sinduk.vault import VaultManager, set_user_identity


@pytest.fixture
def isolated_env(tmp_path, monkeypatch):
    """Isolate SecretStore and VaultManager paths into tmp_path."""
    config_dir = tmp_path / "sinduk"
    config_dir.mkdir(parents=True)

    db_file = str(config_dir / "sqlite3.db")
    salt_file = str(config_dir / "salt.bin")
    hash_file = str(config_dir / "password_hash.bin")

    monkeypatch.setattr(store_mod, "CONFIG_DIR", str(config_dir))
    monkeypatch.setattr(store_mod, "SALT_PATH", salt_file)
    monkeypatch.setattr(store_mod, "PASSWORD_HASH_PATH", hash_file)

    vaults_dir = str(config_dir / "vaults")
    monkeypatch.setattr("sinduk.vault.SINDUK_DIR", str(config_dir))
    monkeypatch.setattr("sinduk.vault.PACLI_DIR", str(config_dir))
    monkeypatch.setattr("sinduk.vault.VAULTS_DIR", vaults_dir)
    monkeypatch.setattr("sinduk.vault.REGISTRY_PATH", os.path.join(vaults_dir, "vault_registry.json"))
    monkeypatch.setattr("sinduk.vault.USER_IDENTITY_PATH", os.path.join(str(config_dir), "user_identity.json"))
    monkeypatch.setattr("sinduk.sync_client.SYNC_CONFIG_PATH", os.path.join(str(config_dir), "sync_config.json"))

    monkeypatch.setenv("SINDUK_MASTER_PASSWORD", "MasterPass123!")
    monkeypatch.setattr("sinduk.store.getpass", lambda prompt="": "MasterPass123!")

    store = store_mod.SecretStore(db_path=db_file)
    store.set_master_password()
    fernet = store.require_fernet()
    identity = set_user_identity("Alice", master_fernet=fernet)

    return {
        "tmp_path": tmp_path,
        "config_dir": config_dir,
        "vaults_dir": vaults_dir,
        "store": store,
        "fernet": fernet,
        "identity": identity,
    }


# ----------------------------------------------------------------------
# Issue #113: Multi-device linking & revocation with key rotation
# ----------------------------------------------------------------------


def test_device_link_and_revoke_rotates_vault_key(isolated_env):
    vm = VaultManager()
    fernet = isolated_env["fernet"]
    vm.create_project("app", envs=["prod"], master_fernet=fernet)
    sid = vm.save_secret("app/prod", "DB_PASS", "super-secret", "token", fernet)
    key_before = vm.get_raw_vault_key("app/prod", fernet)

    runner = CliRunner()
    res_code = runner.invoke(cli, ["device", "link", "--name", "macbook-pro", "--json"])
    assert res_code.exit_code == 0, res_code.output
    pairing = json.loads(res_code.output)
    assert pairing["pairing_code"].startswith("sinduk_pair_")
    dev_id = pairing["device_id"]

    res_pair = runner.invoke(
        cli,
        ["device", "link", "--pair", pairing["pairing_code"], "--project", "app", "--env", "prod"],
    )
    assert res_pair.exit_code == 0, res_pair.output

    res_list = runner.invoke(cli, ["device", "list", "--project", "app", "--env", "prod", "--json"])
    assert res_list.exit_code == 0
    devices = json.loads(res_list.output)
    assert len(devices) == 1
    assert devices[0]["device_id"] == dev_id
    assert devices[0]["status"] == "active"

    res_rev = runner.invoke(cli, ["device", "revoke", dev_id, "--project", "app", "--env", "prod"])
    assert res_rev.exit_code == 0, res_rev.output

    vm_fresh = VaultManager()
    key_after = vm_fresh.get_raw_vault_key("app/prod", fernet)
    assert key_after != key_before
    secret = vm_fresh.get_secret("app/prod", sid, fernet)
    assert secret is not None and secret["secret"] == "super-secret"

    devices_after = vm_fresh.list_devices("app/prod")
    assert devices_after[0]["status"] == "revoked"


# ----------------------------------------------------------------------
# Issue #114: Offline recovery key & fewer-than-2-admins warning
# ----------------------------------------------------------------------


def test_fewer_than_two_admins_warning_and_recovery_key(isolated_env, monkeypatch):
    runner = CliRunner()
    res_create = runner.invoke(cli, ["team", "create-vault", "solo-vault"])
    assert res_create.exit_code == 0
    assert "fewer than 2 admins" in res_create.output

    vm = VaultManager()
    assert vm.count_admins("solo-vault") == 1
    assert vm.has_fewer_than_two_admins("solo-vault") is True

    fernet = isolated_env["fernet"]
    sid = vm.save_secret("solo-vault", "ROOT_KEY", "recovery-can-read-this", "token", fernet)

    res_rec = runner.invoke(cli, ["recovery", "create", "--vault", "solo-vault", "--json"])
    assert res_rec.exit_code == 0, res_rec.output
    payload = json.loads(res_rec.output)
    assert payload["user_name"] == "recovery"
    assert payload["role"] == "admin"
    rec_token = payload["SINDUK_RECOVERY_KEY"]
    assert rec_token.startswith(RECOVERY_KEY_PREFIX)
    assert decode_recovery_identity(rec_token)["user_id"] == payload["user_id"]

    assert vm.count_admins("solo-vault") == 2
    assert vm.has_fewer_than_two_admins("solo-vault") is False

    # Offline recovery key can unlock & decrypt the vault without master password
    monkeypatch.setenv("SINDUK_RECOVERY_KEY", rec_token)
    vm_rec = VaultManager()
    recovered = vm_rec.get_secret("solo-vault", sid, master_fernet=None)
    assert recovered is not None
    assert recovered["secret"] == "recovery-can-read-this"


# ----------------------------------------------------------------------
# Issue #115: Relay admin console (people, devices, ACLs, audit, offboarding)
# ----------------------------------------------------------------------


def test_relay_admin_console_and_lifecycle_endpoints(tmp_path):
    db = SyncServerDB(db_path=str(tmp_path / "server.db"))
    app = create_sync_server_app(db=db)
    client = app.test_client()

    # Console UI served at /admin
    html_res = client.get("/admin")
    assert html_res.status_code == 200
    assert b"Sinduk Relay Admin Console" in html_res.data

    # Bootstrap org owner
    from sinduk.server_storage import SQLiteMetaStore

    meta = SQLiteMetaStore(db)
    meta.init_schema()
    owner = meta.bootstrap_owner("Owner", "owner-tok")
    headers = {"Authorization": f"Bearer {owner['token']}"}

    # Create a person principal (Bob)
    p_res = client.post(
        "/api/v2/org/principals",
        headers=headers,
        json={"name": "Bob", "kind": "person", "org_role": "member"},
    )
    assert p_res.status_code == 201
    bob = p_res.get_json()["principal"]
    bob_headers = {"Authorization": f"Bearer {p_res.get_json()['token']}"}

    # Bob (non-admin) cannot register devices or offboard
    forbidden_res = client.post(
        "/api/v2/org/devices",
        headers=bob_headers,
        json={"device_id": "dev_1", "principal_id": bob["id"], "fingerprint": "fp1"},
    )
    assert forbidden_res.status_code == 403

    # Register and revoke a device
    d_res = client.post(
        "/api/v2/org/devices",
        headers=headers,
        json={"device_id": "dev_bob_1", "principal_id": bob["id"], "fingerprint": "fp_abc"},
    )
    assert d_res.status_code == 201
    assert client.get("/api/v2/org/devices", headers=headers).get_json()["devices"][0]["status"] == "active"

    rev_res = client.post("/api/v2/org/devices/dev_bob_1/revoke", headers=headers)
    assert rev_res.status_code == 200
    assert rev_res.get_json()["device"]["status"] == "revoked"

    # Grant ACL and list all org ACLs
    acl_res = client.post(
        "/api/v2/vaults/app%2Fprod/acl",
        headers=headers,
        json={"principal_id": bob["id"], "perm": "read"},
    )
    assert acl_res.status_code == 200
    all_acls = client.get("/api/v2/org/acl", headers=headers).get_json()["acl"]
    assert any(a["vault_id"] == "app/prod" and a["principal_id"] == bob["id"] for a in all_acls)

    # Offboard Bob -> immediately revokes Bob's relay token & sets status 'pending'
    off_res = client.post(f"/api/v2/org/principals/{bob['id']}/offboard", headers=headers)
    assert off_res.status_code == 200
    assert off_res.get_json()["offboarding"]["status"] == "pending"
    assert client.get("/api/v2/auth/verify", headers=bob_headers).status_code == 401

    off_list = client.get("/api/v2/org/offboarding", headers=headers).get_json()["offboarding"]
    assert off_list[0]["status"] == "pending"

    comp_res = client.post(f"/api/v2/org/principals/{bob['id']}/offboard/complete", headers=headers)
    assert comp_res.status_code == 200
    assert comp_res.get_json()["offboarding"]["status"] == "completed"


def test_org_recover_owner_cli_and_store(tmp_path):
    """sinduk org recover-owner issues a new token for the active owner and fails if none exists."""
    db_path = str(tmp_path / "server.db")
    runner = CliRunner()

    missing = runner.invoke(cli, ["org", "recover-owner", "--db", db_path])
    assert missing.exit_code != 0
    assert "No active org owner found" in missing.output

    boot = runner.invoke(cli, ["org", "bootstrap", "--name", "Owner", "--db", db_path])
    assert boot.exit_code == 0, boot.output

    rec = runner.invoke(cli, ["org", "recover-owner", "--db", db_path, "--label", "backup-owner"])
    assert rec.exit_code == 0, rec.output
    assert "Recovered token for org owner: Owner" in rec.output
    assert "sinduk_tok_" in rec.output

    token_line = [ln for ln in rec.output.splitlines() if "sinduk_tok_" in ln][0]
    new_token = token_line.split(": ", 1)[1].strip()

    db = SyncServerDB(db_path=db_path)
    app = create_sync_server_app(db=db)
    client = app.test_client()
    res = client.get("/api/v2/org/principals", headers={"Authorization": f"Bearer {new_token}"})
    assert res.status_code == 200


def test_v1_sync_project_env_path_routes(tmp_path):
    """v1 sync push/status/pull routes support project/env vault names with slashes."""
    db = SyncServerDB(db_path=str(tmp_path / "server.db"))
    app = create_sync_server_app(db=db)
    _, token = db.create_token("admin", role="admin")
    headers = {"Authorization": f"Bearer {token}"}
    client = app.test_client()

    push_res = client.post(
        "/api/v1/sync/push/myapp/prod",
        headers=headers,
        data=b"encrypted-bundle",
    )
    assert push_res.status_code == 200

    status_res = client.get("/api/v1/sync/status/myapp/prod", headers=headers)
    assert status_res.status_code == 200
    assert status_res.get_json()["status"] == "found"

    pull_res = client.get("/api/v1/sync/pull/myapp/prod", headers=headers)
    assert pull_res.status_code == 200
    assert pull_res.data == b"encrypted-bundle"
