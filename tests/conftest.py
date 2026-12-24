import pytest


@pytest.fixture(autouse=True)
def _no_real_os_keychain(monkeypatch):
    """Never read or clear the developer's real OS keychain during tests.

    Tests that exercise the keychain install their own fake with monkeypatch.
    """
    import sinduk.keychain as keychain

    monkeypatch.setattr(keychain, "_get_keyring", lambda: None)


@pytest.fixture(autouse=True)
def _isolated_config_dir(monkeypatch, tmp_path):
    """
    Keep vaults, the vault registry, the identity, trust pins, the sync config and the relay
    database written by tests out of the developer's real config dir. Tests that need
    specific paths still patch them afterwards.
    """
    import os

    import sinduk.commands.org as org_cli
    import sinduk.commands.server as server_cli
    import sinduk.server as server
    import sinduk.store as store
    import sinduk.sync_client as sync_client
    import sinduk.vault as vault

    cfg = tmp_path / "sinduk_cfg"
    monkeypatch.setattr(store, "CONFIG_DIR", str(cfg))
    monkeypatch.setattr(vault, "SINDUK_DIR", str(cfg))
    monkeypatch.setattr(vault, "VAULTS_DIR", os.path.join(cfg, "vaults"))
    monkeypatch.setattr(vault, "REGISTRY_PATH", os.path.join(cfg, "vaults", "vault_registry.json"))
    monkeypatch.setattr(vault, "USER_IDENTITY_PATH", os.path.join(cfg, "user_identity.json"))
    monkeypatch.setattr(sync_client, "SYNC_CONFIG_PATH", os.path.join(cfg, "sync_config.json"))
    for var in ("SINDUK_SYNC_SERVER", "SINDUK_SYNC_TOKEN", "PACLI_SYNC_SERVER", "PACLI_SYNC_TOKEN"):
        monkeypatch.delenv(var, raising=False)

    srv = os.path.join(cfg, "server")
    monkeypatch.setattr(server, "SERVER_DIR", srv)
    monkeypatch.setattr(server, "SERVER_DB_PATH", os.path.join(srv, "server.db"))
    monkeypatch.setattr(org_cli, "_DEFAULT_SERVER_DB", os.path.join(srv, "server.db"))
    monkeypatch.setattr(server_cli, "SERVER_DIR", srv)
    monkeypatch.setattr(server_cli, "SERVER_PID_PATH", os.path.join(srv, "server.pid"))
    monkeypatch.setattr(server_cli, "SERVER_STATE_PATH", os.path.join(srv, "server_state.json"))
    monkeypatch.setattr(server_cli, "SERVER_LOG_PATH", os.path.join(srv, "server.log"))
