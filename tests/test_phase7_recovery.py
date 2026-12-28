"""Phase 7 Zero-Knowledge Recovery tests (#173, #174, #175, #176)."""

from __future__ import annotations

import json
import os
import secrets
import shutil
import sqlite3
import stat
import threading

import pytest
from click.testing import CliRunner
from werkzeug.serving import make_server

from sinduk.cli import cli
from sinduk.core.identity import RECOVERY_KEY_PREFIX, decode_recovery_identity, load_device_keys
from sinduk.server import SyncServerDB, create_sync_server_app
import sinduk.store as store_mod
from sinduk.store import PERSONAL_RECOVERY_PREFIX, MasterKeyError, SecretStore
from sinduk.sync_client import RelayTransport, set_sync_config
from sinduk.v2_sync import push_v2
import sinduk.vault as vault_mod
from sinduk.vault import VaultManager, VaultRole, get_local_user_identity, set_user_identity
from sinduk.web.app import create_app


@pytest.fixture
def isolated_store_env(tmp_path, monkeypatch):
    """Isolate SecretStore salt/check/recovery paths and VaultManager dirs."""
    cfg = tmp_path / "sinduk_cfg"
    cfg.mkdir()
    monkeypatch.setattr(store_mod, "CONFIG_DIR", str(cfg))
    monkeypatch.setattr(store_mod, "SALT_PATH", str(cfg / "salt.bin"))
    monkeypatch.setattr(store_mod, "PASSWORD_HASH_PATH", str(cfg / "password_hash.bin"))
    monkeypatch.setattr(store_mod, "MASTER_CHECK_PATH", str(cfg / "master_check.bin"))
    monkeypatch.setattr(store_mod, "RECOVERY_WRAP_PATH", str(cfg / "recovery_wrap.bin"))
    monkeypatch.setattr(vault_mod, "SINDUK_DIR", str(cfg))
    monkeypatch.setattr(vault_mod, "VAULTS_DIR", str(cfg / "vaults"))
    monkeypatch.setattr(vault_mod, "REGISTRY_PATH", str(cfg / "vaults" / "vault_registry.json"))
    monkeypatch.setattr(vault_mod, "USER_IDENTITY_PATH", str(cfg / "user_identity.json"))
    for env_var in (
        "SINDUK_MASTER_PASSWORD",
        "PACLI_MASTER_PASSWORD",
        "SINDUK_PERSONAL_RECOVERY_KEY",
        "SINDUK_RECOVERY_KEY",
        "SINDUK_WEB_HOST",
        "SINDUK_WEB_PORT",
        "SINDUK_WEB_ALLOWED_HOSTS",
        "SINDUK_WEB_TRUST_PROXY",
        "SINDUK_WEB_SESSION_COOKIE_SECURE",
    ):
        monkeypatch.delenv(env_var, raising=False)
    return cfg


def test_personal_recovery_init_passwd_survival_and_cli_recover(isolated_store_env, monkeypatch):
    cfg = isolated_store_env
    runner = CliRunner()
    pw_init = secrets.token_hex(12)
    pw_changed = secrets.token_hex(12)
    pw_recovered = secrets.token_hex(12)
    active_pw = [pw_init]
    monkeypatch.setattr(store_mod, "getpass", lambda prompt="": active_pw[0])

    # 1. `sinduk init` generates print-once Personal Recovery Key and writes private recovery_wrap.bin
    res_init = runner.invoke(cli, ["init"])
    assert res_init.exit_code == 0, res_init.output
    marker = "SINDUK_PERSONAL_RECOVERY_KEY="
    assert marker in res_init.output
    rec_token = res_init.output.split(marker, 1)[1].splitlines()[0].strip()
    assert rec_token.startswith(PERSONAL_RECOVERY_PREFIX)

    wrap_path = cfg / "recovery_wrap.bin"
    assert wrap_path.exists()
    assert stat.S_IMODE(os.stat(wrap_path).st_mode) == 0o600
    wrap_text = wrap_path.read_text(encoding="utf-8")
    assert pw_init not in wrap_text
    assert rec_token not in wrap_text

    # Populate personal secret, user identity, and team vault
    store = SecretStore()
    fernet = store.require_fernet(password=pw_init, interactive=False)
    store.save_secret("github", "personal-pat-1", "token")
    ident = set_user_identity("Alice", master_fernet=fernet)
    vm = VaultManager()
    vm.create_vault("alpha", master_fernet=fernet)
    sid = vm.save_secret("alpha", "DB_PASS", "team-secret-1", "password", fernet)

    # 2. Normal `change_master_password` keeps the printed Personal Recovery Key valid
    fernet_changed = store.change_master_password(pw_changed)
    assert store.verify_master_password(pw_init) is False
    assert store.verify_master_password(pw_changed) is True
    assert store.get_secret("github") == ("personal-pat-1", "token")
    load_device_keys(get_local_user_identity(), fernet_changed)

    # Wrong recovery key rejected cleanly
    with pytest.raises(MasterKeyError):
        SecretStore().recover_with_personal_key(PERSONAL_RECOVERY_PREFIX + "AAAA", pw_recovered)

    # 3. `sinduk recover` resets forgotten password and atomically rekeys secrets, identity, and vault cache
    res_rec = runner.invoke(
        cli,
        ["recover", "--recovery-key", rec_token, "--new-password", pw_recovered, "--rotate"],
    )
    assert res_rec.exit_code == 0, res_rec.output
    assert marker in res_rec.output
    rec_token_2 = res_rec.output.split(marker, 1)[1].splitlines()[0].strip()
    assert rec_token_2 != rec_token
    assert rec_token_2.startswith(PERSONAL_RECOVERY_PREFIX)

    reopened = SecretStore()
    assert reopened.verify_master_password(pw_changed) is False
    new_fernet = reopened.require_fernet(password=pw_recovered, interactive=False)
    assert reopened.get_secret("github") == ("personal-pat-1", "token")
    assert get_local_user_identity()["user_id"] == ident["user_id"]
    load_device_keys(get_local_user_identity(), new_fernet)
    secret_rec = VaultManager().get_secret("alpha", sid, master_fernet=new_fernet)
    assert secret_rec is not None and secret_rec["secret"] == "team-secret-1"

    # Old rotated-away key no longer works; new key works with `sinduk recovery personal --rotate`
    with pytest.raises(MasterKeyError):
        SecretStore().recover_with_personal_key(rec_token, secrets.token_hex(12))

    # `sinduk recovery personal` refuses overwrite without --rotate, succeeds with --rotate
    active_pw[0] = pw_recovered
    res_no_rot = runner.invoke(cli, ["recovery", "personal"])
    assert res_no_rot.exit_code != 0
    res_rot = runner.invoke(cli, ["recovery", "personal", "--rotate", "--json"])
    assert res_rot.exit_code == 0, res_rot.output
    assert json.loads(res_rot.output)["SINDUK_PERSONAL_RECOVERY_KEY"].startswith(PERSONAL_RECOVERY_PREFIX)


def test_web_ui_emergency_kit_recover_lockscreen_and_low_admin_prompt(isolated_store_env):
    pw_init = secrets.token_hex(12)
    pw_reset = secrets.token_hex(12)
    app, _ = create_app()
    client = app.test_client()
    origin = {"Origin": "http://localhost"}

    # Web HTML includes recovery controls
    html = client.get("/").get_data(as_text=True)
    for marker in (
        'id="forgot-pw-btn"',
        'id="login-recovery-box"',
        'id="emergency-kit-banner"',
        'id="backup-panel-recovery"',
        'id="team-recovery-banner"',
    ):
        assert marker in html

    # Setup creates recovery_wrap.bin and returns recovery_key once
    setup_resp = client.post(
        "/api/setup/init",
        headers=origin,
        json={"password": pw_init, "confirm": pw_init},
    )
    assert setup_resp.status_code == 200
    rec_key = setup_resp.get_json()["recovery_key"]
    assert rec_key.startswith(PERSONAL_RECOVERY_PREFIX)

    secret_post = client.post(
        "/api/secrets",
        headers=origin,
        json={"label": "web-tok", "type": "token", "secret": "v1"},
    )
    assert secret_post.status_code == 201
    assert client.post("/api/identity", headers=origin, json={"user_name": "AliceWeb"}).status_code == 201
    assert client.post("/api/vaults", headers=origin, json={"name": "solo-web"}).status_code == 201

    # Single-admin vault exposes needs_recovery=True and allows generating vault recovery key
    members_before = client.get("/api/vaults/solo-web/members").get_json()
    assert members_before["admin_count"] == 1
    assert members_before["needs_recovery"] is True

    vk_resp = client.post("/api/vaults/solo-web/recovery-key", headers=origin)
    assert vk_resp.status_code == 201
    assert vk_resp.get_json()["recovery_key"].startswith(RECOVERY_KEY_PREFIX)

    members_after = client.get("/api/vaults/solo-web/members").get_json()
    assert members_after["admin_count"] == 2
    assert members_after["needs_recovery"] is False

    # Check recovery status & rotate endpoint while unlocked
    st = client.get("/api/recovery/personal").get_json()
    assert st["configured"] is True
    rot = client.post("/api/recovery/personal", headers=origin).get_json()
    assert rot["success"] is True
    rec_key = rot["recovery_key"]

    # Lock Web UI and recover via Forgot Master Password endpoint
    assert client.post("/api/auth/logout", headers=origin).status_code == 200
    assert client.get("/api/auth/check").get_json()["authenticated"] is False

    # 5 bad recovery attempts trigger 429 throttling
    for _ in range(5):
        bad = client.post(
            "/api/auth/recover",
            headers=origin,
            json={"recovery_key": PERSONAL_RECOVERY_PREFIX + "BAD", "new_password": pw_reset, "confirm": pw_reset},
        )
        assert bad.status_code == 401
    throttled = client.post(
        "/api/auth/recover",
        headers=origin,
        json={"recovery_key": rec_key, "new_password": pw_reset, "confirm": pw_reset},
    )
    assert throttled.status_code == 429

    # Fresh app resets throttle & completes recovery cleanly
    app2, _ = create_app()
    c2 = app2.test_client()
    ok_rec = c2.post(
        "/api/auth/recover",
        headers=origin,
        json={
            "recovery_key": rec_key,
            "new_password": pw_reset,
            "confirm": pw_reset,
            "rotate": True,
        },
    )
    assert ok_rec.status_code == 200
    ok_data = ok_rec.get_json()
    assert ok_data["rotated"] is True
    assert ok_data["recovery_key"].startswith(PERSONAL_RECOVERY_PREFIX)
    assert ok_data["recovery_key"] != rec_key

    # Session is unlocked and secret still readable; old password rejected
    secrets_res = c2.get("/api/secrets")
    assert secrets_res.status_code == 200
    assert any(s["label"] == "web-tok" for s in secrets_res.get_json()["secrets"])
    c2.post("/api/auth/logout", headers=origin)
    assert c2.post("/api/auth/login", headers=origin, json={"password": pw_init}).status_code == 401
    assert c2.post("/api/auth/login", headers=origin, json={"password": pw_reset}).status_code == 200


def test_team_recovery_create_all_restore_and_host_org_commands(isolated_store_env, tmp_path, monkeypatch):
    runner = CliRunner()
    pw = secrets.token_hex(12)
    monkeypatch.setattr(store_mod, "getpass", lambda prompt="": pw)
    store = SecretStore()
    fernet = store.initialize_master_password(pw)
    old_ident = set_user_identity("Alice Old", master_fernet=fernet)

    vm = VaultManager()
    vm.create_vault("vault-a", master_fernet=fernet)
    vm.create_vault("vault-b", master_fernet=fernet)
    sid_a = vm.save_secret("vault-a", "KEY_A", "val-a", "token", fernet)

    # Create a non-admin viewer-only vault to confirm --all skips it cleanly
    vm.create_vault("vault-viewer", master_fernet=fernet)
    conn_v = sqlite3.connect(os.path.join(vm._get_vault_dir("vault-viewer"), "vault.db"))
    conn_v.execute("UPDATE members SET role = 'viewer' WHERE user_id = ?", (old_ident["user_id"],))
    conn_v.commit()
    conn_v.close()

    # 1. `sinduk recovery create --all --json` adds single recovery key across all admin vaults
    res_all = runner.invoke(cli, ["recovery", "create", "--all", "--json"])
    assert res_all.exit_code == 0, res_all.output
    data_all = json.loads(res_all.output)
    assert set(data_all["vaults"]) == {"vault-a", "vault-b"}
    assert data_all["skipped"][0]["vault"] == "vault-viewer"
    rec_tok = data_all["SINDUK_RECOVERY_KEY"]
    assert rec_tok.startswith(RECOVERY_KEY_PREFIX)
    rec_uid = decode_recovery_identity(rec_tok)["user_id"]

    # Push vault-a to a local Relay v2 server so `--pull` + `--push` restore works end-to-end
    relay_db = tmp_path / "relay.db"
    db = SyncServerDB(db_path=str(relay_db))
    app = create_sync_server_app(db)
    boot_pw = secrets.token_hex(12)
    res_boot = runner.invoke(
        cli,
        [
            "org",
            "bootstrap",
            "--db",
            str(relay_db),
            "--name",
            "Relay Owner",
            "--email",
            "owner@example.com",
            "--password",
            boot_pw,
        ],
    )
    assert res_boot.exit_code == 0, res_boot.output
    owner_tok = res_boot.output.split("shown once):", 1)[1].strip()
    owner_id = res_boot.output.split("(", 1)[1].split(")", 1)[0]

    # 2. Relay host CLI `--db` support on `org set-password` & `org bind-email` (#176)
    new_host_pw = secrets.token_hex(12)
    res_sp = runner.invoke(
        cli,
        ["org", "set-password", owner_id, "--db", str(relay_db), "--password", new_host_pw],
    )
    assert res_sp.exit_code == 0, res_sp.output
    res_be = runner.invoke(
        cli,
        ["org", "bind-email", owner_id, "owner2@example.com", "--db", str(relay_db)],
    )
    assert res_be.exit_code == 0, res_be.output
    assert "owner2@example.com" in res_be.output

    login_check = app.test_client().post(
        "/api/v2/auth/login",
        json={"identifier": "owner2@example.com", "password": new_host_pw},
    )
    assert login_check.status_code == 200

    httpd = make_server("127.0.0.1", 0, app)
    base_url = f"http://127.0.0.1:{httpd.server_address[1]}"
    t = threading.Thread(target=httpd.serve_forever, daemon=True)
    t.start()
    try:
        app.test_client().post(
            "/api/v2/vaults/vault-a/acl",
            headers={"Authorization": f"Bearer {owner_tok}"},
            json={"principal_id": owner_id, "perm": "owner"},
        )
        set_sync_config(server_url=base_url, token=owner_tok)
        push_v2("vault-a", RelayTransport(base_url, owner_tok), fernet)

        # Simulate losing local device identity and local vault copy (fresh device state)
        os.remove(isolated_store_env / "user_identity.json")
        shutil.rmtree(isolated_store_env / "vaults")

        # 3. `sinduk recovery restore --vault vault-a --pull --remove-user <old> --rotate-recovery --push`
        res_restore = runner.invoke(
            cli,
            [
                "recovery",
                "restore",
                "--vault",
                "vault-a",
                "--recovery-key",
                rec_tok,
                "--name",
                "Alice New Device",
                "--remove-user",
                old_ident["user_id"],
                "--rotate-recovery",
                "--pull",
                "--push",
            ],
        )
        assert res_restore.exit_code == 0, res_restore.output
        assert "Restored admin access to 'vault-a'" in res_restore.output
        assert "SINDUK_RECOVERY_KEY=" in res_restore.output
        new_rec_tok = res_restore.output.split("SINDUK_RECOVERY_KEY=", 1)[1].splitlines()[0].strip()
        assert new_rec_tok != rec_tok

        vm2 = VaultManager()
        members = vm2.list_members("vault-a")
        member_ids = {m["user_id"]: m["role"] for m in members}
        new_ident = get_local_user_identity()
        assert member_ids[new_ident["user_id"]] == VaultRole.ADMIN.value
        assert old_ident["user_id"] not in member_ids
        assert rec_uid not in member_ids
        assert decode_recovery_identity(new_rec_tok)["user_id"] in member_ids

        recovered_secret = vm2.get_secret("vault-a", sid_a, master_fernet=fernet)
        assert recovered_secret is not None and recovered_secret["secret"] == "val-a"
    finally:
        httpd.shutdown()
        httpd.server_close()
