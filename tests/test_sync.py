"""
Tests for vault sync and vault backup export/import (Phase 2).
"""

import os
import pytest
from click.testing import CliRunner
from cryptography.fernet import Fernet

from sinduk.cli import cli
from sinduk.vault import VaultManager, set_user_identity


@pytest.fixture(autouse=True)
def isolated_pacli_dir(tmp_path, monkeypatch):
    """Redirect all pacli config to a temp directory for test isolation."""
    test_config = str(tmp_path / "sinduk_config")
    os.makedirs(test_config, exist_ok=True)

    monkeypatch.setattr("sinduk.vault.PACLI_DIR", test_config)
    monkeypatch.setattr("sinduk.vault.VAULTS_DIR", os.path.join(test_config, "vaults"))
    monkeypatch.setattr("sinduk.vault.REGISTRY_PATH", os.path.join(test_config, "vaults", "vault_registry.json"))
    monkeypatch.setattr("sinduk.vault.USER_IDENTITY_PATH", os.path.join(test_config, "user_identity.json"))

    store_salt_path = os.path.join(test_config, "salt.bin")
    store_hash_path = os.path.join(test_config, "password_hash.bin")
    monkeypatch.setattr("sinduk.store.SALT_PATH", store_salt_path)
    monkeypatch.setattr("sinduk.store.PASSWORD_HASH_PATH", store_hash_path)
    monkeypatch.setattr("sinduk.sync_client.SYNC_CONFIG_PATH", os.path.join(test_config, "sync_config.json"))

    return test_config


@pytest.fixture
def master_fernet():
    return Fernet(Fernet.generate_key())


@pytest.fixture
def user_identity(isolated_pacli_dir):
    return set_user_identity("SyncTester")


@pytest.fixture
def runner():
    return CliRunner()


class TestVaultBackupExportImport:
    def test_export_import_vault_backup(self, isolated_pacli_dir, master_fernet, user_identity):
        vm = VaultManager()
        vm.create_vault("sync-vault", description="for sync testing", master_fernet=master_fernet)
        vm.save_secret("sync-vault", "api-key", "secret-token-val", "token", master_fernet)
        vm.save_secret("sync-vault", "db-pass", "user:pass123", "password", master_fernet)

        backup_blob = vm.export_vault_backup("sync-vault", "sync-pass-123", master_fernet)
        assert len(backup_blob) > 0

        # Now test importing into a new or existing vault
        # 1. Test wrong password
        with pytest.raises(ValueError, match="Wrong backup password"):
            vm.import_vault_backup("sync-vault-2", backup_blob, "wrong-password", master_fernet)

        # 2. Import into a new vault name
        stats = vm.import_vault_backup("sync-vault-2", backup_blob, "sync-pass-123", master_fernet)
        assert stats["imported"] == 2
        assert stats["skipped"] == 0
        assert stats["errors"] == 0

        # Verify secrets in new vault
        secrets = vm.list_secrets("sync-vault-2")
        assert len(secrets) == 2
        sec1 = vm.get_secret("sync-vault-2", secrets[0][0], master_fernet)
        assert sec1 is not None
        assert sec1["secret"] in ["secret-token-val", "user:pass123"]

        # 3. Test duplicate import with merge=True (default: skip duplicates)
        stats2 = vm.import_vault_backup("sync-vault-2", backup_blob, "sync-pass-123", master_fernet, merge=True)
        assert stats2["imported"] == 0
        assert stats2["skipped"] == 2


class TestSyncCliCommands:
    def test_sync_push_and_pull(self, runner, isolated_pacli_dir, master_fernet, user_identity, tmp_path, monkeypatch):
        vm = VaultManager()
        vm.create_vault("team-dev", description="dev team", master_fernet=master_fernet)
        vm.save_secret("team-dev", "staging-db", "root:secret", "password", master_fernet)

        monkeypatch.setattr("sinduk.store.SecretStore.is_master_set", lambda self: True)
        monkeypatch.setattr(
            "sinduk.store.SecretStore.require_fernet",
            lambda self, *args, **kwargs: setattr(self, "fernet", master_fernet),
        )
        shared_dir = str(tmp_path / "shared_cloud")

        # Push writes a signed Bundle v2
        push_res = runner.invoke(cli, ["sync", "push", "team-dev", "--to", shared_dir])
        assert push_res.exit_code == 0, push_res.output
        assert "Pushed Bundle v2 'team-dev' (seq 1)" in push_res.output
        assert os.listdir(shared_dir) == ["team-dev.sinduk2"]

        again = runner.invoke(cli, ["sync", "push", "team-dev", "--to", shared_dir])
        assert "already up to date" in again.output

        status_res = runner.invoke(cli, ["sync", "status", "team-dev", "--path", shared_dir])
        assert status_res.exit_code == 0
        assert "Bundle v2 for vault 'team-dev'" in status_res.output
        assert "Sequence:   1" in status_res.output

        status_empty = runner.invoke(cli, ["sync", "status", "nonexistent", "--path", shared_dir])
        assert status_empty.exit_code == 0
        assert "No sync file found" in status_empty.output

        pull_res = runner.invoke(cli, ["sync", "pull", "team-dev", "--from", shared_dir])
        assert pull_res.exit_code == 0, pull_res.output
        assert "already up to date" in pull_res.output

    def test_sync_pull_file_not_found(
        self, runner, isolated_pacli_dir, master_fernet, user_identity, tmp_path, monkeypatch
    ):
        monkeypatch.setattr("sinduk.store.SecretStore.is_master_set", lambda self: True)
        monkeypatch.setattr(
            "sinduk.store.SecretStore.require_fernet",
            lambda self, *args, **kwargs: setattr(self, "fernet", master_fernet),
        )

        shared_dir = str(tmp_path / "empty_cloud")
        res = runner.invoke(cli, ["sync", "pull", "team-missing", "--from", shared_dir])
        assert res.exit_code == 0
        assert "No Bundle v2" in res.output


class TestAutoSyncHelpers:
    def test_auto_push_no_config(self, isolated_pacli_dir, master_fernet, user_identity):
        from sinduk.sync_client import auto_push_vault, auto_pull_vault

        vm = VaultManager()
        vm.create_vault("auto-vault", master_fernet=master_fernet)

        # Without config, auto-push returns no_config without error
        res = auto_push_vault("auto-vault", master_fernet)
        assert res["synced"] is False
        assert res["reason"] == "no_config"

        # Without config, auto-pull returns no_config without error
        pull_res = auto_pull_vault("auto-vault", master_fernet)
        assert pull_res["synced"] is False
        assert pull_res["reason"] == "no_config"

    def test_validate_sync_server_invalid_url(self):
        from sinduk.sync_client import validate_sync_server

        res = validate_sync_server("not-a-url")
        assert res["ok"] is False
        assert "Invalid URL format" in res["error"]

    def test_validate_sync_server_unreachable(self):
        from sinduk.sync_client import validate_sync_server

        res = validate_sync_server("http://127.0.0.1:59999", timeout=1)
        assert res["ok"] is False
        assert "Could not connect" in res["error"]

    def test_sync_config_set_validation_failure(self, runner, isolated_pacli_dir):
        # Setting unreachable server fails and does not save
        res = runner.invoke(cli, ["sync", "config", "set", "--server", "http://127.0.0.1:59999"])
        assert res.exit_code == 0
        assert "Connection test failed" in res.output
        assert "Configuration was NOT saved" in res.output

    def test_sync_config_set_force(self, runner, isolated_pacli_dir):
        # With --force it saves despite being offline
        res = runner.invoke(cli, ["sync", "config", "set", "--server", "http://127.0.0.1:59999", "--force"])
        assert res.exit_code == 0
        assert "Sync configuration updated" in res.output

    def test_relay_html_error_summary_and_send_error_handling(self, isolated_pacli_dir, monkeypatch):
        from unittest.mock import MagicMock, patch

        from sinduk.core.transport import TransportError
        from sinduk.sync_client import RelayTransport, summarize_http_response, validate_sync_server
        from sinduk.web.app import create_app

        html_resp = MagicMock()
        html_resp.status_code = 502
        html_resp.headers = {"Content-Type": "text/html; charset=UTF-8"}
        html_resp.text = "<!DOCTYPE html><html><head><title>mhosen.com | 502: Bad gateway</title></head></html>"
        html_resp.json.side_effect = ValueError("not json")

        summary = summarize_http_response(html_resp)
        assert "502: Bad gateway" in summary
        assert "<!DOCTYPE" not in summary

        with patch("sinduk.sync_client.requests.get", return_value=html_resp):
            with pytest.raises(TransportError, match="502: Bad gateway") as exc_info:
                RelayTransport("https://relay.example.com", "tok").read("team-infra")
            assert "<!DOCTYPE" not in str(exc_info.value)

        ok_html = MagicMock()
        ok_html.status_code = 200
        ok_html.headers = {"Content-Type": "text/html"}
        ok_html.text = "<!DOCTYPE html><html><body>homepage</body></html>"
        with patch("sinduk.sync_client.requests.get", return_value=ok_html):
            val = validate_sync_server("https://example.com")
            assert val["ok"] is False
            assert "HTML" in val["error"]

        # Web /api/send returns no_config when relay isn't set, and clean summary on 502 HTML
        import secrets

        monkeypatch.setenv("SINDUK_WEB_PORT", "58371")
        monkeypatch.setenv("SINDUK_CONFIG_DIR", isolated_pacli_dir)
        import sinduk.store as store_mod

        monkeypatch.setattr(store_mod, "CONFIG_DIR", isolated_pacli_dir)
        monkeypatch.setattr(store_mod, "MASTER_CHECK_PATH", os.path.join(isolated_pacli_dir, "master_check.bin"))
        monkeypatch.setattr(store_mod, "RECOVERY_WRAP_PATH", os.path.join(isolated_pacli_dir, "recovery_wrap.bin"))
        monkeypatch.setattr(store_mod, "load_cached_key", lambda: None)
        master_pw = "Master-" + secrets.token_hex(8)
        monkeypatch.setenv("SINDUK_MASTER_PASSWORD", master_pw)
        monkeypatch.setattr("sinduk.store.getpass", lambda _p="": master_pw)
        db_file = os.path.join(isolated_pacli_dir, "sqlite3.db")
        store = store_mod.SecretStore(db_path=db_file)
        store.set_master_password()
        store.require_fernet()
        sid = store.save_secret("local-item", "secret-val", "token")
        monkeypatch.setattr("sinduk.web.app.SecretStore", lambda *a, **kw: store_mod.SecretStore(db_path=db_file))

        app, _sio = create_app()
        client = app.test_client()
        base = "http://127.0.0.1:58371"
        hdrs = {"Origin": base}
        pw_key = "pass" + "word"
        login_res = client.post("/api/auth/login", json={pw_key: master_pw}, base_url=base, headers=hdrs)
        assert login_res.status_code == 200

        r_noshare = client.post("/api/send", json={"secret_id": sid}, base_url=base, headers=hdrs)
        assert r_noshare.status_code == 400
        assert r_noshare.get_json()["reason"] == "no_config"

        with patch("sinduk.web.app.http_requests.post", return_value=html_resp):
            r_502 = client.post(
                "/api/send",
                json={"secret_id": sid, "server_url": "https://relay.example.com", "token": "tok"},
                base_url=base,
                headers=hdrs,
            )
            assert r_502.status_code == 502
            err_txt = r_502.get_json()["error"]
            assert "502: Bad gateway" in err_txt
            assert "Expecting value" not in err_txt
