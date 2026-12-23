"""Tests for scoping team/project vaults to the active connected sync server (#144)."""

import os

import pytest
from click.testing import CliRunner

import sinduk.store as store_mod
from sinduk.cli import cli
from sinduk.sync_client import set_sync_config
from sinduk.vault import VaultManager, set_user_identity
from sinduk.web.app import create_app


@pytest.fixture
def isolated_scope_env(tmp_path, monkeypatch):
    """Isolate SecretStore, VaultManager, and sync_config.json into tmp_path."""
    config_dir = tmp_path / "sinduk"
    config_dir.mkdir(parents=True)

    db_file = str(config_dir / "sqlite3.db")
    salt_file = str(config_dir / "salt.bin")
    hash_file = str(config_dir / "password_hash.bin")
    vaults_dir = str(config_dir / "vaults")
    sync_cfg = str(config_dir / "sync_config.json")

    monkeypatch.setattr(store_mod, "CONFIG_DIR", str(config_dir))
    monkeypatch.setattr(store_mod, "SALT_PATH", salt_file)
    monkeypatch.setattr(store_mod, "PASSWORD_HASH_PATH", hash_file)

    monkeypatch.setattr("sinduk.vault.SINDUK_DIR", str(config_dir))
    monkeypatch.setattr("sinduk.vault.PACLI_DIR", str(config_dir))
    monkeypatch.setattr("sinduk.vault.VAULTS_DIR", vaults_dir)
    monkeypatch.setattr("sinduk.vault.REGISTRY_PATH", os.path.join(vaults_dir, "vault_registry.json"))
    monkeypatch.setattr("sinduk.vault.USER_IDENTITY_PATH", os.path.join(str(config_dir), "user_identity.json"))
    monkeypatch.setattr("sinduk.sync_client.SYNC_CONFIG_PATH", sync_cfg)

    monkeypatch.delenv("SINDUK_SYNC_SERVER", raising=False)
    monkeypatch.delenv("PACLI_SYNC_SERVER", raising=False)
    monkeypatch.setenv("SINDUK_MASTER_PASSWORD", "MasterPass123!")
    monkeypatch.setattr("sinduk.store.getpass", lambda prompt="": "MasterPass123!")

    store = store_mod.SecretStore(db_path=db_file)
    store.set_master_password()
    fernet = store.require_fernet()
    set_user_identity("Alice", master_fernet=fernet)

    return {"store": store, "fernet": fernet, "config_dir": config_dir}


def test_vault_server_url_tagging_and_filtering(isolated_scope_env):
    """Vaults inherit active server_url on create/sync and filter cleanly on switch."""
    fernet = isolated_scope_env["fernet"]
    vm = VaultManager()

    # Offline create -> no server_url (local-only)
    local_meta = vm.create_vault("local-only", master_fernet=fernet)
    assert "server_url" not in local_meta

    # Connected to Server A -> tagged with normalized Server A URL
    set_sync_config(server_url="https://server-a.example.com/", token="tok-a")
    a_meta = vm.create_vault("app-a", master_fernet=fernet)
    assert a_meta["server_url"] == "https://server-a.example.com"

    # Connected to Server B -> tagged with Server B URL
    set_sync_config(server_url="https://server-b.example.com", token="tok-b")
    vm.create_vault("app-b", master_fernet=fernet)

    # Filtering for Server B shows app-b + local-only, hiding app-a
    b_names = {v["name"] for v in vm.list_vaults(server_url="https://server-b.example.com/")}
    assert b_names == {"app-b", "local-only"}

    # Offline (None) or include_all=True shows all vaults
    assert {v["name"] for v in vm.list_vaults()} == {"local-only", "app-a", "app-b"}
    assert {v["name"] for v in vm.list_vaults(server_url="https://server-b.example.com", include_all=True)} == {
        "local-only",
        "app-a",
        "app-b",
    }

    # update_sync_status & set_vault_server_url update registry association
    vm.update_sync_status("local-only", last_push_version=1, server_url="https://server-a.example.com/")
    assert {v["name"] for v in vm.list_vaults(server_url="https://server-b.example.com")} == {"app-b"}
    vm.set_vault_server_url("local-only", None)
    assert {v["name"] for v in vm.list_vaults(server_url="https://server-b.example.com")} == {"app-b", "local-only"}


def test_cli_list_vaults_and_projects_respect_active_server(isolated_scope_env):
    """CLI list-vaults, project list, and env list filter by active server and support --all."""
    fernet = isolated_scope_env["fernet"]
    vm = VaultManager()

    set_sync_config(server_url="https://server-a.example.com", token="tok-a")
    vm.create_vault("proj-a/prod", master_fernet=fernet)

    set_sync_config(server_url="https://server-b.example.com", token="tok-b")
    vm.create_vault("proj-b/prod", master_fernet=fernet)

    runner = CliRunner()

    res_team = runner.invoke(cli, ["team", "list-vaults"])
    assert res_team.exit_code == 0
    assert "proj-b/prod" in res_team.output
    assert "proj-a/prod" not in res_team.output

    res_team_all = runner.invoke(cli, ["team", "list-vaults", "--all"])
    assert res_team_all.exit_code == 0
    assert "proj-a/prod" in res_team_all.output
    assert "proj-b/prod" in res_team_all.output

    res_proj = runner.invoke(cli, ["project", "list"])
    assert res_proj.exit_code == 0
    assert "proj-b" in res_proj.output
    assert "proj-a" not in res_proj.output

    res_env = runner.invoke(cli, ["env", "list", "proj-a"])
    assert res_env.exit_code == 0
    assert "No environments found" in res_env.output

    res_env_all = runner.invoke(cli, ["env", "list", "proj-a", "--all"])
    assert res_env_all.exit_code == 0
    assert "proj-a/prod" in res_env_all.output


def test_web_api_vaults_scoped_to_active_server(isolated_scope_env):
    """Web /api/vaults returns only active-server + local vaults unless ?all=1 is passed."""
    fernet = isolated_scope_env["fernet"]
    vm = VaultManager()

    set_sync_config(server_url="https://server-a.example.com", token="tok-a")
    vm.create_vault("vault-a", master_fernet=fernet)

    set_sync_config(server_url="https://server-b.example.com", token="tok-b")
    vm.create_vault("vault-b", master_fernet=fernet)

    app, _socketio = create_app()
    client = app.test_client()
    headers = {"Host": "127.0.0.1:58371", "Origin": "http://127.0.0.1:58371"}
    login_res = client.post("/api/auth/login", headers=headers, json={"password": "MasterPass123!"})
    assert login_res.status_code == 200

    res = client.get("/api/vaults", headers=headers)
    assert res.status_code == 200
    names = [v["name"] for v in res.get_json()["vaults"]]
    assert names == ["vault-b"]

    res_all = client.get("/api/vaults?all=1", headers=headers)
    assert res_all.status_code == 200
    assert {v["name"] for v in res_all.get_json()["vaults"]} == {"vault-a", "vault-b"}
