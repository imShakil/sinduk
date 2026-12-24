import pytest


@pytest.fixture(autouse=True)
def _no_real_os_keychain(monkeypatch):
    """Never read or clear the developer's real OS keychain during tests.

    Tests that exercise the keychain install their own fake with monkeypatch.
    """
    import sinduk.keychain as keychain

    monkeypatch.setattr(keychain, "_get_keyring", lambda: None)


@pytest.fixture(autouse=True)
def _isolated_trust_pins(monkeypatch, tmp_path):
    """Keep trust pins written by tests out of the developer's real config dir."""
    import sinduk.store as store

    if store.CONFIG_DIR == __import__("os").path.expanduser("~/.config/sinduk"):
        monkeypatch.setattr(store, "CONFIG_DIR", str(tmp_path / "sinduk_cfg"))
