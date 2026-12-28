"""
Tests for self-hosted pacli sync server (Option B) and server CLI commands.
"""

import os
import pytest
from click.testing import CliRunner
from cryptography.fernet import Fernet

from sinduk.cli import cli
from sinduk.server import SyncServerDB, create_sync_server_app
from sinduk.server_v2 import SyncServerV2Store
from sinduk.vault import set_user_identity


@pytest.fixture(autouse=True)
def isolated_pacli_dir(tmp_path, monkeypatch):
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

    server_dir = os.path.join(test_config, "server")
    monkeypatch.setattr("sinduk.server.SERVER_DIR", server_dir)
    monkeypatch.setattr("sinduk.server.SERVER_DB_PATH", os.path.join(server_dir, "server.db"))
    monkeypatch.setattr("sinduk.commands.server.SERVER_DIR", server_dir)
    monkeypatch.setattr("sinduk.commands.server.SERVER_PID_PATH", os.path.join(server_dir, "server.pid"))
    monkeypatch.setattr("sinduk.commands.server.SERVER_STATE_PATH", os.path.join(server_dir, "server_state.json"))
    monkeypatch.setattr("sinduk.commands.server.SERVER_LOG_PATH", os.path.join(server_dir, "server.log"))

    sync_cfg_path = os.path.join(test_config, "sync_config.json")
    monkeypatch.setattr("sinduk.sync_client.SYNC_CONFIG_PATH", sync_cfg_path)

    return test_config


@pytest.fixture
def master_fernet():
    return Fernet(Fernet.generate_key())


@pytest.fixture
def user_identity(isolated_pacli_dir):
    return set_user_identity("ServerTester")


@pytest.fixture
def runner():
    return CliRunner()


class TestSyncServerDB:
    def test_token_lifecycle(self, isolated_pacli_dir):
        db = SyncServerDB(os.path.join(isolated_pacli_dir, "server", "server.db"))

        app = create_sync_server_app(db)
        raw_token = SyncServerV2Store(db).bootstrap_owner("Alice")["token"]
        assert raw_token.startswith("sinduk_tok_")

        def verify(token):
            headers = {"Authorization": f"Bearer {token}"}
            return app.test_client().get("/api/v2/auth/verify", headers=headers).status_code

        assert verify(raw_token) == 200
        assert verify("invalid_token_123") == 401

        tokens = db.list_tokens()
        assert len(tokens) == 1
        assert db.revoke_token(tokens[0]["id"]) is True
        assert verify(raw_token) == 401


class TestSyncServerAppEndpoints:
    def test_health_and_auth(self, isolated_pacli_dir):
        db = SyncServerDB(os.path.join(isolated_pacli_dir, "server", "server.db"))
        app = create_sync_server_app(db)
        client = app.test_client()

        # Health
        res = client.get("/health")
        assert res.status_code == 200
        assert res.get_json()["status"] == "ok"

        # Push without auth -> 401
        assert client.put("/api/v2/vaults/vault1/bundle", data=b"blob").status_code == 401


class TestServerCliAndSyncClient:
    def test_token_cli_commands(self, runner, isolated_pacli_dir):
        db = SyncServerDB()
        SyncServerV2Store(db).bootstrap_owner("QA", "qa-token")
        res_list = runner.invoke(cli, ["server", "token", "list"])
        assert res_list.exit_code == 0
        assert "qa-token" in res_list.output

        # Tokens without an org principal can't push to the v2 relay, so there is no 'create'
        assert runner.invoke(cli, ["server", "token", "create", "--name", "x"]).exit_code != 0

    def test_sync_config_cli(self, runner, isolated_pacli_dir):
        # Config set (offline mode with --force)
        res_set = runner.invoke(
            cli, ["sync", "config", "set", "--server", "http://127.0.0.1:58380", "--token", "tok123", "--force"]
        )
        assert res_set.exit_code == 0
        assert "Sync configuration updated" in res_set.output

        # Config show
        res_show = runner.invoke(cli, ["sync", "config", "show"])
        assert res_show.exit_code == 0
        assert "http://127.0.0.1:58380" in res_show.output

    def test_server_status_stopped(self, runner, isolated_pacli_dir):
        res = runner.invoke(cli, ["server", "status"])
        assert res.exit_code == 0
        assert "Stopped" in res.output


class TestSyncServerDBScalability:
    def _db(self, isolated_pacli_dir):
        return SyncServerDB(os.path.join(isolated_pacli_dir, "server", "server.db"))

    def test_wal_mode_enabled(self, isolated_pacli_dir):
        db = self._db(isolated_pacli_dir)
        with db._get_conn() as conn:
            mode = conn.execute("PRAGMA journal_mode").fetchone()[0]
        assert mode.lower() == "wal"

    def test_connection_closed_after_use(self, isolated_pacli_dir):
        import sqlite3

        db = self._db(isolated_pacli_dir)
        with db._get_conn() as conn:
            conn.execute("SELECT 1")
        with pytest.raises(sqlite3.ProgrammingError):
            conn.execute("SELECT 1")

    def test_oversized_push_rejected(self, isolated_pacli_dir, monkeypatch):
        monkeypatch.setenv("SINDUK_SERVER_MAX_UPLOAD_MB", "1")
        db = self._db(isolated_pacli_dir)
        client = create_sync_server_app(db).test_client()
        store = SyncServerV2Store(db)
        owner = store.bootstrap_owner("big")
        token = owner["token"]
        store.grant_vault_acl("bigvault", owner["principal"]["id"], "owner")

        resp = client.put(
            "/api/v2/vaults/bigvault/bundle",
            data=b"x" * (1024 * 1024 + 1),
            headers={"Authorization": f"Bearer {token}", "Content-Type": "application/octet-stream"},
        )
        assert resp.status_code == 413
        assert store.read_bundle_v2("bigvault") is None

    def test_invalid_upload_limit_falls_back_to_default(self, monkeypatch):
        from sinduk.server import _max_upload_bytes, DEFAULT_MAX_UPLOAD_MB

        monkeypatch.setenv("SINDUK_SERVER_MAX_UPLOAD_MB", "lots")
        assert _max_upload_bytes() == DEFAULT_MAX_UPLOAD_MB * 1024 * 1024


def test_is_pid_running_ignores_current_pid():
    """A stale server.pid matching os.getpid() (e.g. PID 1 in Docker) must not block startup."""
    from sinduk.commands.server import _is_pid_running

    assert _is_pid_running(os.getpid()) is False


def test_relay_listens_only_locally_by_default_and_warns_otherwise(runner, monkeypatch):
    from sinduk.commands import server as server_cli

    served = []
    monkeypatch.setattr(server_cli, "_serve_app", lambda app, host, port: served.append(host))
    res = runner.invoke(cli, ["server", "start"])
    assert res.exit_code == 0 and "without encryption" not in res.output
    res = runner.invoke(cli, ["server", "start", "--host", "0.0.0.0"])
    assert "without encryption" in res.output
    assert served == ["127.0.0.1", "0.0.0.0"]


@pytest.mark.parametrize(
    "url,allowed",
    [
        ("https://relay.example.com", True),
        ("http://127.0.0.1:58380", True),
        ("http://[::1]:58380", True),
        ("http://localhost:58380", True),
        ("http://relay.example.com", False),
        ("http://192.168.1.5:58380", False),
        ("http://127.0.0.1.evil.com", False),
        ("http://localhost@evil.com", False),
    ],
)
def test_token_is_never_sent_over_plain_http_to_another_machine(url, allowed, monkeypatch):
    from sinduk.sync_client import RelayTransport

    if allowed:
        RelayTransport(url, "tok")
        return
    with pytest.raises(ValueError, match="plain http"):
        RelayTransport(url, "tok")
    monkeypatch.setenv("SINDUK_ALLOW_HTTP", "1")
    RelayTransport(url, "tok")


@pytest.mark.skipif(os.name == "nt", reason="POSIX permissions")
def test_files_with_tokens_and_secrets_are_owner_only(isolated_pacli_dir, tmp_path):
    import stat

    from sinduk import sync_client
    from sinduk.private_files import ensure_private_dir
    from sinduk.store import SecretStore

    def mode(path):
        return stat.S_IMODE(os.stat(path).st_mode)

    sync_client.set_sync_config(server_url="https://relay.example.com", token="t")
    assert mode(sync_client.SYNC_CONFIG_PATH) == 0o600

    old = tmp_path / "old"
    old.mkdir(mode=0o755)
    db = old / "sqlite3.db"
    db.touch(mode=0o644)
    ensure_private_dir(str(old))
    SecretStore(db_path=str(db))
    relay_db = old / "server.db"
    relay_db.touch(mode=0o644)
    SyncServerDB(str(relay_db))
    assert (mode(old), mode(db), mode(relay_db)) == (0o700, 0o600, 0o600)


@pytest.mark.skipif(os.name == "nt" or os.getuid() == 0, reason="needs file permissions that apply to this user")
def test_unwritable_data_is_explained_instead_of_crashing(runner, monkeypatch):
    from sinduk.commands import server as server_cli

    monkeypatch.setattr(server_cli, "_serve_app", lambda *args: pytest.fail("must not start"))
    os.makedirs(server_cli.SERVER_DIR)
    os.chmod(server_cli.SERVER_DIR, 0o500)
    try:
        res = runner.invoke(cli, ["server", "start"])
    finally:
        os.chmod(server_cli.SERVER_DIR, 0o700)
    assert res.exit_code == 1 and "chown" in res.output and "Traceback" not in res.output


def test_server_env_db_trust_proxy_audit_ip_and_rate_limit(tmp_path, monkeypatch):
    custom_db = tmp_path / "custom" / "relay.db"
    monkeypatch.setenv("SINDUK_SERVER_DB", str(custom_db))
    monkeypatch.setenv("SINDUK_SERVER_TRUST_PROXY", "1")
    monkeypatch.setenv("SINDUK_RATE_LIMIT_MAX", "2")
    monkeypatch.setenv("SINDUK_RATE_LIMIT_WINDOW", "60")

    db = SyncServerDB()
    assert db.db_path == str(custom_db)

    app = create_sync_server_app(db)
    store = SyncServerV2Store(db)
    owner = store.bootstrap_owner("ProxyOwner")
    client = app.test_client()

    r1 = client.get(
        "/api/v2/vaults/missing/bundle",
        headers={"Authorization": f"Bearer {owner['token']}", "X-Forwarded-For": "203.0.113.42"},
    )
    assert r1.status_code == 404

    audit_entries = store.list_audit(limit=5)
    assert audit_entries and audit_entries[0]["ip"] == "203.0.113.42"

    # Rate limit max=2 triggers 429 on 3rd authenticated call
    r2 = client.get("/api/v2/auth/verify", headers={"Authorization": f"Bearer {owner['token']}"})
    assert r2.status_code == 200
    r3 = client.get("/api/v2/auth/verify", headers={"Authorization": f"Bearer {owner['token']}"})
    assert r3.status_code == 429


def test_sinduk_config_dir_env_override_in_subprocess(tmp_path):
    import subprocess
    import sys

    custom_cfg = tmp_path / "custom_cfg"
    env = {
        **os.environ,
        "SINDUK_CONFIG_DIR": str(custom_cfg),
        "SINDUK_MASTER_PASSWORD": "SubProcPass123!",
    }
    res_org = subprocess.run(
        [
            sys.executable,
            "-c",
            "import sys; from sinduk.cli import cli; cli()",
            "org",
            "bootstrap",
            "--name",
            "EnvOwner",
        ],
        env=env,
        check=True,
        capture_output=True,
        text=True,
        timeout=15,
    )
    assert "Bootstrapped org owner: EnvOwner" in res_org.stdout

    res_sync = subprocess.run(
        [
            sys.executable,
            "-c",
            "from sinduk.cli import cli; cli()",
            "sync",
            "config",
            "set",
            "--server",
            "http://127.0.0.1:8742",
            "--token",
            "tok123",
            "--force",
        ],
        env=env,
        check=True,
        capture_output=True,
        text=True,
        timeout=15,
    )
    assert "Sync configuration updated" in res_sync.stdout

    subprocess.run(
        [
            sys.executable,
            "-c",
            (
                "from sinduk.store import SecretStore; "
                "from sinduk.vault import set_user_identity; "
                "f = SecretStore().initialize_master_password('SubProcPass123!'); "
                "set_user_identity('EnvUser', master_fernet=f)"
            ),
        ],
        env=env,
        check=True,
        capture_output=True,
        text=True,
        timeout=15,
    )
    assert (custom_cfg / "server" / "server.db").exists()
    assert (custom_cfg / "sync_config.json").exists()
    assert (custom_cfg / "sqlite3.db").exists()
    assert (custom_cfg / "user_identity.json").exists()
