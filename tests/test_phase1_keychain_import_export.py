"""Tests for Phase 1 issues #87 (OS keychain cache), #89 (import), and #90 (export)."""

import base64
import json
import os
import stat
import time
from click.testing import CliRunner
import pytest


def _fake_keyring_factory():
    storage = {}

    class FakeKeyring:
        def set_password(self, service, account, value):
            storage[(service, account)] = value

        def get_password(self, service, account):
            return storage.get((service, account))

        def delete_password(self, service, account):
            storage.pop((service, account), None)

    return FakeKeyring(), storage


def test_keychain_duration_and_cache_lifecycle(monkeypatch):
    from sinduk import keychain

    assert keychain.parse_duration("30m") == 1800
    assert keychain.parse_duration("1h") == 3600
    assert keychain.parse_duration("2d") == 172800
    assert keychain.parse_duration("45") == 45

    with pytest.raises(ValueError):
        keychain.parse_duration("0m")
    with pytest.raises(ValueError):
        keychain.parse_duration("abc")

    fake_kr, storage = _fake_keyring_factory()
    monkeypatch.setattr(keychain, "_get_keyring", lambda: fake_kr)

    keychain.store_cached_key(b"test-fernet-key-1234567890=", ttl_seconds=60)
    assert keychain.load_cached_key() == b"test-fernet-key-1234567890="

    assert keychain.clear_cached_key() is True
    assert keychain.load_cached_key() is None
    assert keychain.clear_cached_key() is False

    # Expired key is purged automatically
    storage[(keychain.KEYCHAIN_SERVICE, keychain.KEYCHAIN_ACCOUNT)] = json.dumps(
        {"key": "expired-key", "expires_at": int(time.time()) - 10}
    )
    assert keychain.load_cached_key() is None
    assert (keychain.KEYCHAIN_SERVICE, keychain.KEYCHAIN_ACCOUNT) not in storage


def test_store_unlocks_from_keychain_and_lock_clears_it(monkeypatch, tmp_path):
    import sinduk.store as store_mod
    from sinduk import keychain
    from sinduk.cli import cli

    fake_kr, _ = _fake_keyring_factory()
    monkeypatch.setattr(keychain, "_get_keyring", lambda: fake_kr)
    monkeypatch.setattr(store_mod, "SALT_PATH", str(tmp_path / "salt.bin"))
    monkeypatch.setattr(store_mod, "PASSWORD_HASH_PATH", str(tmp_path / "password_hash.bin"))
    monkeypatch.setattr(store_mod.SecretStore, "__init__", _patched_store_init(tmp_path))

    s = store_mod.SecretStore()
    s.initialize_master_password("master-pw")
    s.save_secret("api", "val-1", "token")

    # Unlock via CLI --remember 1h
    monkeypatch.setenv("SINDUK_MASTER_PASSWORD", "master-pw")
    runner = CliRunner()
    res_unlock = runner.invoke(cli, ["unlock", "--remember", "1h"])
    assert res_unlock.exit_code == 0
    assert "Unlocked" in res_unlock.output

    # Fresh store unlocks without SINDUK_MASTER_PASSWORD via OS keychain
    monkeypatch.delenv("SINDUK_MASTER_PASSWORD", raising=False)
    monkeypatch.delenv("PACLI_MASTER_PASSWORD", raising=False)
    s2 = store_mod.SecretStore()
    assert s2.get_secret("api") == ("val-1", "token")

    # sinduk lock clears keychain cache
    res_lock = runner.invoke(cli, ["lock"])
    assert res_lock.exit_code == 0
    assert "Cleared" in res_lock.output

    s3 = store_mod.SecretStore()
    with pytest.raises(RuntimeError, match="Master key is not loaded"):
        s3.require_fernet(interactive=False)


def _patched_store_init(tmp_path):
    import sinduk.store as store_mod

    orig_init = store_mod.SecretStore.__init__

    def _init(self, db_path=None):
        return orig_init(self, db_path=db_path or str(tmp_path / "sqlite3.db"))

    return _init


def test_import_parsers_all_formats():
    from sinduk.importers import parse_import_content

    env_text = "# comment\nexport DB_PASS=\"hello world\"\nAPI_KEY='abc123'\nPLAIN=val\n"
    fmt, entries = parse_import_content(env_text)
    assert fmt == "env"
    assert [(e.label, e.secret) for e in entries] == [
        ("DB_PASS", "hello world"),
        ("API_KEY", "abc123"),
        ("PLAIN", "val"),
    ]

    op_csv = "Title,Username,Password,URL\nGitHub,alice,pw123,https://github.com\n"
    fmt, entries = parse_import_content(op_csv, fmt="1password-csv")
    assert len(entries) == 1
    assert entries[0].label == "GitHub"
    assert json.loads(entries[0].secret)["password"] == "pw123"

    bw_csv = "name,login_username,login_password,login_uri\nAWS,bob,secret99,https://aws.amazon.com\n"
    fmt, entries = parse_import_content(bw_csv)
    assert fmt == "bitwarden-csv"
    assert entries[0].label == "AWS"

    bw_json = json.dumps(
        {
            "items": [
                {"name": "GitLab", "login": {"username": "u", "password": "p", "uris": [{"uri": "https://gl"}]}},
                {"name": "NoteSecret", "notes": "note-val"},
            ]
        }
    )
    fmt, entries = parse_import_content(bw_json)
    assert fmt == "bitwarden-json"
    assert len(entries) == 2

    inf_json = json.dumps([{"secretKey": "REDIS_URL", "secretValue": "redis://localhost"}])
    fmt, entries = parse_import_content(inf_json, fmt="infisical-json")
    assert fmt == "infisical-json"
    assert entries[0].label == "REDIS_URL"
    assert entries[0].secret == "redis://localhost"

    doppler_json = json.dumps({"PORT": "8080", "HOST": "0.0.0.0"})
    fmt, entries = parse_import_content(doppler_json, fmt="doppler-json")
    assert fmt == "doppler-json"
    assert len(entries) == 2

    vault_v2 = json.dumps({"request_id": "123", "data": {"data": {"JWT_SECRET": "topsecret"}, "metadata": {}}})
    fmt, entries = parse_import_content(vault_v2)
    assert fmt == "vault-kv-json"
    assert entries[0].label == "JWT_SECRET"
    assert entries[0].secret == "topsecret"


def test_import_dry_run_and_apply_and_export_round_trip(monkeypatch, tmp_path):
    import sinduk.store as store_mod
    from sinduk.cli import cli

    monkeypatch.setattr(store_mod, "SALT_PATH", str(tmp_path / "salt.bin"))
    monkeypatch.setattr(store_mod, "PASSWORD_HASH_PATH", str(tmp_path / "password_hash.bin"))
    monkeypatch.setattr(store_mod.SecretStore, "__init__", _patched_store_init(tmp_path))

    s = store_mod.SecretStore()
    s.initialize_master_password("pw-123")
    s.save_secret("SAME_KEY", "same", "token")
    s.save_secret("CHANGED_KEY", "old", "token")

    monkeypatch.setenv("SINDUK_MASTER_PASSWORD", "pw-123")
    env_file = tmp_path / "input.env"
    env_file.write_text("SAME_KEY=same\nCHANGED_KEY=new\nNEW_KEY='hello $world'\n", encoding="utf-8")

    runner = CliRunner()
    # Dry run by default
    res_dry = runner.invoke(cli, ["import", str(env_file)])
    assert res_dry.exit_code == 0
    assert "New:     1" in res_dry.output
    assert "Changed: 1" in res_dry.output
    assert "Skipped: 1" in res_dry.output
    assert s.get_secret("NEW_KEY") == (None, None)

    # Apply
    res_apply = runner.invoke(cli, ["import", str(env_file), "--apply"])
    assert res_apply.exit_code == 0
    assert s.get_secret("NEW_KEY") == ("hello $world", "token")
    assert s.get_secret("CHANGED_KEY") == ("new", "token")

    # Export .env with 0600 permissions
    out_env = tmp_path / "out.env"
    res_exp_env = runner.invoke(cli, ["export", "-f", "env", "-o", str(out_env), "-y"])
    assert res_exp_env.exit_code == 0
    mode = stat.S_IMODE(os.stat(out_env).st_mode)
    assert mode == 0o600
    assert "NEW_KEY='hello $world'" in out_env.read_text(encoding="utf-8")

    # Export Kubernetes Secret YAML
    out_k8s = tmp_path / "secret.yaml"
    res_k8s = runner.invoke(cli, ["export", "-f", "k8s-yaml", "--name", "app-sec", "-o", str(out_k8s), "-y"])
    assert res_k8s.exit_code == 0
    yaml_text = out_k8s.read_text(encoding="utf-8")
    assert "kind: Secret" in yaml_text
    assert "name: app-sec" in yaml_text
    expected_b64 = base64.b64encode(b"hello $world").decode("ascii")
    assert f"NEW_KEY: {expected_b64}" in yaml_text

    # Non-TTY stdout refused without --force, allowed with --force
    res_no_tty = runner.invoke(cli, ["export", "-f", "env", "-o", "-", "-y"])
    assert "Refusing to write plaintext secrets to non-TTY stdout" in res_no_tty.output

    res_force = runner.invoke(cli, ["export", "-f", "env", "-o", "-", "--force"])
    assert res_force.exit_code == 0
    assert "NEW_KEY='hello $world'" in res_force.output
