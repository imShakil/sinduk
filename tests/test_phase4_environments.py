"""Tests for Phase 4 first three issues (#108, #109, #110):
- #108: Project/environment vault grouping (app/dev, app/staging, app/prod)
- #109: sinduk env diff (labels-only comparison across environments)
- #110: sinduk run in-memory secret injection (zero .env on disk)
"""

import json
import os
import sqlite3
import sys

import pytest
from click.testing import CliRunner
from cryptography.fernet import Fernet

import sinduk.store as store_mod
from sinduk.cli import cli
from sinduk.vault import VaultManager, set_user_identity


@pytest.fixture
def isolated_env(tmp_path, monkeypatch):
    """Isolate both SecretStore and VaultManager paths into tmp_path."""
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
# Issue #108: Project / Environment Vault Grouping
# ----------------------------------------------------------------------


def test_project_env_vault_creation_and_grouping(isolated_env):
    vm = VaultManager()
    fernet = isolated_env["fernet"]

    created = vm.create_project("app", envs=["dev", "staging", "prod"], master_fernet=fernet)
    assert [m["name"] for m in created] == ["app/dev", "app/staging", "app/prod"]
    assert all(m["project"] == "app" for m in created)
    assert [m["env"] for m in created] == ["dev", "staging", "prod"]

    # Each environment has its own vault_dir, db, salt, and wrapped key
    for env_name in ("dev", "staging", "prod"):
        vdir = os.path.join(isolated_env["vaults_dir"], "app", env_name)
        assert os.path.isfile(os.path.join(vdir, "vault.db"))
        assert os.path.isfile(os.path.join(vdir, "vault_salt.bin"))
        assert os.path.isfile(os.path.join(vdir, "vault_key.enc"))

    # Distinct vault keys per environment
    raw_dev = vm.get_raw_vault_key("app/dev", fernet)
    raw_prod = vm.get_raw_vault_key("app/prod", fernet)
    assert raw_dev != raw_prod

    projects = vm.list_projects()
    assert "app" in projects
    assert {v["env"] for v in projects["app"]} == {"dev", "staging", "prod"}


def test_project_env_vault_name_validation(isolated_env):
    vm = VaultManager()
    fernet = isolated_env["fernet"]

    for bad_name in ["../evil", "/app/dev", "app/", "a/b/c", "app\\dev", "app/.", "app/..", ""]:
        with pytest.raises(ValueError):
            vm.create_vault(bad_name, master_fernet=fernet)


def test_delete_project_env_vault_preserves_siblings(isolated_env):
    vm = VaultManager()
    fernet = isolated_env["fernet"]
    vm.create_project("app", envs=["dev", "prod"], master_fernet=fernet)

    vm.delete_vault("app/dev")
    assert vm.get_vault("app/dev") is None
    assert vm.get_vault("app/prod") is not None
    assert os.path.isdir(os.path.join(isolated_env["vaults_dir"], "app", "prod"))

    vm.delete_vault("app/prod")
    assert not os.path.exists(os.path.join(isolated_env["vaults_dir"], "app"))


def test_crypto_isolation_member_of_dev_cannot_decrypt_prod(isolated_env, tmp_path, monkeypatch):
    """Phase 4 exit criterion: member of app/dev only cannot decrypt app/prod at the crypto level."""
    vm = VaultManager()
    alice_fernet = isolated_env["fernet"]
    vm.create_project("app", envs=["dev", "prod"], master_fernet=alice_fernet)

    vm.save_secret("app/dev", "DEV_KEY", "dev-secret-value", "token", alice_fernet)
    prod_sid = vm.save_secret("app/prod", "PROD_KEY", "prod-top-secret", "token", alice_fernet)

    # Create Bob's identity in a separate identity file, then switch active identity to Bob
    bob_fernet = Fernet(Fernet.generate_key())
    bob_id_path = str(tmp_path / "bob_identity.json")
    monkeypatch.setattr("sinduk.vault.USER_IDENTITY_PATH", bob_id_path)
    bob_identity = set_user_identity("Bob", master_fernet=bob_fernet)

    # Switch back to Alice to add Bob ONLY to app/dev as editor
    alice_id_path = str(isolated_env["config_dir"] / "user_identity.json")
    monkeypatch.setattr("sinduk.vault.USER_IDENTITY_PATH", alice_id_path)
    vm.add_member(
        "app/dev",
        bob_identity["user_id"],
        bob_identity["user_name"],
        role="editor",
        master_fernet=alice_fernet,
        target_public_key=bob_identity["public_key"],
    )

    # Switch to Bob
    monkeypatch.setattr("sinduk.vault.USER_IDENTITY_PATH", bob_id_path)
    vm_bob = VaultManager()

    # Bob CAN decrypt app/dev
    dev_secrets = vm_bob.get_secrets_by_label("app/dev", "DEV_KEY", bob_fernet)
    assert len(dev_secrets) == 1
    assert dev_secrets[0]["secret"] == "dev-secret-value"

    # Bob CANNOT access or decrypt app/prod
    with pytest.raises(PermissionError):
        vm_bob.get_secret("app/prod", prod_sid, bob_fernet)

    # Even bypassing VaultManager ACL and reading app/prod/vault.db directly,
    # Bob has no wrapped key and cannot decrypt the ciphertext with app/dev's key or his own key.
    prod_db = os.path.join(isolated_env["vaults_dir"], "app", "prod", "vault.db")
    conn = sqlite3.connect(prod_db)
    member_row = conn.execute("SELECT * FROM members WHERE user_id = ?", (bob_identity["user_id"],)).fetchone()
    enc_val = conn.execute("SELECT value_encrypted FROM secrets WHERE id = ?", (prod_sid,)).fetchone()[0]
    conn.close()

    assert member_row is None
    dev_vault_fernet = vm_bob.unlock_vault("app/dev", bob_fernet)
    with pytest.raises(Exception):
        dev_vault_fernet.decrypt(enc_val.encode())
    with pytest.raises(Exception):
        bob_fernet.decrypt(enc_val.encode())


def test_cli_project_and_env_options_for_secrets(isolated_env):
    runner = CliRunner()

    res = runner.invoke(cli, ["project", "create", "app", "--envs", "dev,prod"])
    assert res.exit_code == 0
    assert "app/dev" in res.output
    assert "app/prod" in res.output

    res_list_proj = runner.invoke(cli, ["project", "list"])
    assert res_list_proj.exit_code == 0
    assert "app" in res_list_proj.output
    assert "dev" in res_list_proj.output
    assert "prod" in res_list_proj.output

    # Add, list, get, update, delete using --project and --env
    res_add = runner.invoke(cli, ["add", "--project", "app", "--env", "prod", "API_KEY", "prod-secret-999"])
    assert res_add.exit_code == 0

    res_list = runner.invoke(cli, ["list", "--project", "app", "--env", "prod"])
    assert res_list.exit_code == 0
    assert "API_KEY" in res_list.output

    res_get = runner.invoke(cli, ["get", "--project", "app", "--env", "prod", "API_KEY"])
    assert res_get.exit_code == 0
    assert "prod-secret-999" in res_get.output

    # Reject invalid combinations
    res_bad1 = runner.invoke(cli, ["list", "--project", "app"])
    assert res_bad1.exit_code != 0

    res_bad2 = runner.invoke(cli, ["list", "--vault", "app/prod", "--project", "app", "--env", "prod"])
    assert res_bad2.exit_code != 0


# ----------------------------------------------------------------------
# Issue #109: sinduk env diff (labels-only comparison)
# ----------------------------------------------------------------------


def test_env_diff_labels_only_never_prints_values(isolated_env):
    vm = VaultManager()
    fernet = isolated_env["fernet"]
    vm.create_project("app", envs=["dev", "prod"], master_fernet=fernet)

    vm.save_secret("app/dev", "COMMON_KEY", "super-secret-dev-val", "token", fernet)
    vm.save_secret("app/dev", "DEV_ONLY_KEY", "only-in-dev-secret-val", "token", fernet)
    vm.save_secret("app/prod", "COMMON_KEY", "super-secret-prod-val", "token", fernet)
    vm.save_secret("app/prod", "PROD_ONLY_KEY", "only-in-prod-secret-val", "token", fernet)

    runner = CliRunner()
    res = runner.invoke(cli, ["env", "diff", "app", "dev", "prod"])
    assert res.exit_code == 0
    assert "DEV_ONLY_KEY" in res.output
    assert "PROD_ONLY_KEY" in res.output
    assert "COMMON_KEY" not in res.output

    # Values must NEVER be printed
    for secret_val in (
        "super-secret-dev-val",
        "only-in-dev-secret-val",
        "super-secret-prod-val",
        "only-in-prod-secret-val",
    ):
        assert secret_val not in res.output

    # JSON output mode
    res_json = runner.invoke(cli, ["env", "diff", "app", "dev", "prod", "--json"])
    assert res_json.exit_code == 0
    payload = json.loads(res_json.output)
    assert payload["missing_in_b"] == ["DEV_ONLY_KEY"]
    assert payload["missing_in_a"] == ["PROD_ONLY_KEY"]
    assert payload["common"] == ["COMMON_KEY"]


def test_env_diff_identical_envs(isolated_env):
    vm = VaultManager()
    fernet = isolated_env["fernet"]
    vm.create_project("app", envs=["dev", "staging"], master_fernet=fernet)
    vm.save_secret("app/dev", "DB_URL", "postgres://dev", "token", fernet)
    vm.save_secret("app/staging", "DB_URL", "postgres://staging", "token", fernet)

    runner = CliRunner()
    res = runner.invoke(cli, ["env", "diff", "app", "dev", "staging"])
    assert res.exit_code == 0
    assert "No missing keys" in res.output
    assert "postgres://" not in res.output


# ----------------------------------------------------------------------
# Issue #110: sinduk run (in-memory secret injection, zero .env on disk)
# ----------------------------------------------------------------------


def test_run_injects_secrets_in_memory_without_disk_files(isolated_env, tmp_path, monkeypatch):
    vm = VaultManager()
    fernet = isolated_env["fernet"]
    vm.create_project("app", envs=["prod"], master_fernet=fernet)
    vm.save_secret("app/prod", "DB_URL", "postgres://prod-secret", "token", fernet)
    vm.save_secret("app/prod", "stripe-key", "sk_live_12345", "token", fernet)

    work_dir = tmp_path / "workdir"
    work_dir.mkdir()
    monkeypatch.chdir(work_dir)

    out_file = work_dir / "captured.json"
    py_script = (
        "import json, os; "
        f"open({str(out_file)!r}, 'w').write(json.dumps("
        "{'DB_URL': os.environ.get('DB_URL'), 'stripe_key': os.environ.get('stripe_key')}))"
    )

    runner = CliRunner()
    res = runner.invoke(
        cli,
        ["run", "--project", "app", "--env", "prod", "--", sys.executable, "-c", py_script],
    )
    assert res.exit_code == 0
    captured = json.loads(out_file.read_text())
    assert captured["DB_URL"] == "postgres://prod-secret"
    assert captured["stripe_key"] == "sk_live_12345"

    # Zero .env files written anywhere in work_dir or config_dir
    all_files = [p.name for p in work_dir.rglob("*")] + [p.name for p in isolated_env["config_dir"].rglob("*")]
    assert not any(name == ".env" or name.endswith(".env") for name in all_files)


def test_run_propagates_exit_code_and_clean_env(isolated_env, monkeypatch):
    vm = VaultManager()
    fernet = isolated_env["fernet"]
    vm.create_project("app", envs=["prod"], master_fernet=fernet)
    vm.save_secret("app/prod", "APP_TOKEN", "tok-abc", "token", fernet)

    monkeypatch.setenv("PARENT_LEAK_VAR", "should-not-exist-in-clean-env")
    runner = CliRunner()

    check_script = (
        "import os, sys; "
        "assert os.environ.get('APP_TOKEN') == 'tok-abc'; "
        "assert 'PARENT_LEAK_VAR' not in os.environ; "
        "sys.exit(42)"
    )
    res_exit = runner.invoke(
        cli,
        [
            "run",
            "--project",
            "app",
            "--env",
            "prod",
            "--clean-env",
            "--",
            sys.executable,
            "-c",
            check_script,
        ],
    )
    assert res_exit.exit_code == 42
