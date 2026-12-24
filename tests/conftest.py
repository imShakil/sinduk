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
    Keep vaults, the vault registry, the identity and trust pins written by tests out of the
    developer's real config dir. Tests that need specific paths still patch them afterwards.
    """
    import os

    import sinduk.store as store
    import sinduk.vault as vault

    cfg = tmp_path / "sinduk_cfg"
    monkeypatch.setattr(store, "CONFIG_DIR", str(cfg))
    monkeypatch.setattr(vault, "SINDUK_DIR", str(cfg))
    monkeypatch.setattr(vault, "VAULTS_DIR", os.path.join(cfg, "vaults"))
    monkeypatch.setattr(vault, "REGISTRY_PATH", os.path.join(cfg, "vaults", "vault_registry.json"))
    monkeypatch.setattr(vault, "USER_IDENTITY_PATH", os.path.join(cfg, "user_identity.json"))
