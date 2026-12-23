import pytest


@pytest.fixture(autouse=True)
def _no_real_os_keychain(monkeypatch):
    """Never read or clear the developer's real OS keychain during tests.

    Tests that exercise the keychain install their own fake with monkeypatch.
    """
    import sinduk.keychain as keychain

    monkeypatch.setattr(keychain, "_get_keyring", lambda: None)
