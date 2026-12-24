"""
#146 acceptance: `sinduk sync` and auto-sync move vaults only as Bundle v2 over /api/v2.

Two CLI clients (Alice and Bob, each with their own config dir, identity and master key) and a
relay converge through push -> pull -> edit -> push -> pull, including a push that has to merge a
concurrent change first. Afterwards the relay holds only signed v2 bundles whose secrets no
bearer token (nor the relay operator, who sees them all) can decrypt.
"""

import sqlite3
from types import SimpleNamespace
from urllib.parse import urlsplit

import pytest
from click.testing import CliRunner

import sinduk.sync_client as sync_client_mod
from sinduk.cli import cli
from sinduk.core.bundle import BUNDLE_V2_MAGIC, decode_bundle
from sinduk.server import SyncServerDB, create_sync_server_app
from sinduk.server_storage import SQLiteMetaStore
from tests.test_v2_live_state import Client, _add

RELAY = "http://relay.test"


class _RelayRequests:
    """Route the `requests` calls RelayTransport makes into the relay's Flask test client."""

    def __init__(self, flask_client):
        self.flask = flask_client
        self.exceptions = sync_client_mod.requests.exceptions

    def _call(self, method, url, headers=None, data=None, **_):
        parts = urlsplit(url)
        assert f"{parts.scheme}://{parts.netloc}" == RELAY
        resp = self.flask.open(parts.path, method=method, headers=headers or {}, data=data)
        body = resp.get_data()
        return SimpleNamespace(
            status_code=resp.status_code,
            headers=resp.headers,
            content=body,
            text=body.decode("utf-8", "replace"),
            json=resp.get_json,
        )

    def get(self, url, **kw):
        return self._call("GET", url, **kw)

    def put(self, url, **kw):
        return self._call("PUT", url, **kw)


@pytest.fixture
def relay(tmp_path, monkeypatch):
    monkeypatch.setenv("SINDUK_NO_MIGRATE_HINT", "1")
    db_path = tmp_path / "relay.db"
    db = SyncServerDB(db_path=str(db_path))
    flask_client = create_sync_server_app(db=db).test_client()
    meta = SQLiteMetaStore(db)
    meta.init_schema()
    owner = meta.bootstrap_owner("Owner", "owner-tok")
    tokens = {"owner": owner["token"]}
    for name in ("alice", "bob"):
        created = meta.create_principal("person", name, "member")
        meta.grant_vault_acl("prod", created["principal"]["id"], "write")
        tokens[name] = created["token"]
    monkeypatch.setattr(sync_client_mod, "requests", _RelayRequests(flask_client))
    return SimpleNamespace(db_path=db_path, tokens=tokens)


def _sync(client: Client, relay, *args):
    """Run `sinduk sync ...` as this client against the relay."""
    with client.active():
        with pytest.MonkeyPatch.context() as mp:
            mp.setattr("sinduk.store.SecretStore.is_master_set", lambda self: True)
            mp.setattr(
                "sinduk.store.SecretStore.require_fernet",
                lambda self, *a, **k: setattr(self, "fernet", client.fernet),
            )
            res = CliRunner().invoke(
                cli, ["sync", *args, "prod", "--server", RELAY, "--token", relay.tokens[client.name]]
            )
    assert res.exit_code == 0, res.output
    return res.output


def test_two_clients_converge_through_the_relay_and_it_holds_nothing_decryptable(tmp_path, relay):
    alice, bob = Client(tmp_path, "alice"), Client(tmp_path, "bob")
    with alice.active() as vm:
        vm.create_vault("prod", master_fernet=alice.fernet)
        vm.save_secret("prod", "DB_URL", "postgres://alice-secret", "token", alice.fernet)

    # A v1 vault is refused: nothing goes to the relay under the token (#146 D1)
    assert "sinduk migrate prod" in _sync(alice, relay, "push")
    with alice.active() as vm:
        vm.migrate_vault_to_v2("prod", alice.fernet)
    _add(alice, "prod", bob, "editor")

    assert "seq 1" in _sync(alice, relay, "push")
    assert "seq 1" in _sync(bob, relay, "pull")
    assert bob.secrets("prod") == {"DB_URL": "postgres://alice-secret"}

    # Bob edits and pushes; Alice pulls his change
    with bob.active() as vm:
        vm.save_secret("prod", "API_KEY", "bob-api-secret", "token", bob.fernet)
    _sync(bob, relay, "push")
    _sync(alice, relay, "pull")
    assert alice.secrets("prod") == {"DB_URL": "postgres://alice-secret", "API_KEY": "bob-api-secret"}

    # Concurrent edits: Alice pushes on top of a newer remote, which she merges first
    with bob.active() as vm:
        vm.save_secret("prod", "FROM_BOB", "bob-2", "token", bob.fernet)
    _sync(bob, relay, "push")
    with alice.active() as vm:
        vm.save_secret("prod", "FROM_ALICE", "alice-2", "token", alice.fernet)
    assert "merged newer changes" in _sync(alice, relay, "push")
    _sync(bob, relay, "pull")
    assert alice.secrets("prod") == bob.secrets("prod")
    assert set(bob.secrets("prod")) == {"DB_URL", "API_KEY", "FROM_BOB", "FROM_ALICE"}
    assert "Sequence:   4" in _sync(bob, relay, "status")

    # The relay: no v1 blobs, only signed v2 bundles, and no plaintext anywhere in its DB
    conn = sqlite3.connect(relay.db_path)
    assert conn.execute("SELECT COUNT(*) FROM vault_blobs").fetchone()[0] == 0
    blobs = [row[0] for row in conn.execute("SELECT blob FROM vault_blobs_v2")]
    conn.close()
    assert len(blobs) == 1 and blobs[0].startswith(BUNDLE_V2_MAGIC)
    for token in relay.tokens.values():
        with pytest.raises(ValueError):
            decode_bundle(blobs[0], token)
    raw = relay.db_path.read_bytes()
    for secret in ("postgres://alice-secret", "bob-api-secret", "bob-2", "alice-2"):
        assert secret.encode() not in raw
        assert secret.encode() not in blobs[0]


def test_web_auto_sync_uses_the_relay_v2_bundle(tmp_path, relay, monkeypatch):
    from sinduk.sync_client import auto_pull_vault, auto_push_vault, get_relay_bundle_status

    alice, bob = Client(tmp_path, "alice"), Client(tmp_path, "bob")
    with alice.active() as vm:
        vm.create_vault("prod", master_fernet=alice.fernet)
        vm.save_secret("prod", "K", "v1-value", "token", alice.fernet)

    def configured(client):
        monkeypatch.setattr(
            sync_client_mod, "resolve_server_params", lambda *a, **k: (RELAY, relay.tokens[client.name])
        )

    configured(alice)
    with alice.active():
        assert auto_push_vault("prod", alice.fernet)["reason"] == "v1"
    with alice.active() as vm:
        vm.migrate_vault_to_v2("prod", alice.fernet)
    _add(alice, "prod", bob, "viewer")
    with alice.active():
        assert auto_push_vault("prod", alice.fernet) == {"synced": True, "version": 1, "updated": True}
        assert auto_push_vault("prod", alice.fernet)["updated"] is False
    assert get_relay_bundle_status("prod", RELAY, relay.tokens["alice"])["version"] == 1

    configured(bob)
    with bob.active():
        res = auto_pull_vault("prod", bob.fernet)
    assert res["synced"] is True and res["version"] == 1
    assert bob.secrets("prod") == {"K": "v1-value"}
    with bob.active():
        assert auto_pull_vault("missing", bob.fernet)["reason"] == "not_found"  # relay hides vaults without ACL


class _RacingFolder:
    """A folder where another writer lands a bundle between this client's read and its write."""

    def __init__(self, inner, vault_id, competing_blob):
        self.inner, self.vault_id, self.competing = inner, vault_id, competing_blob
        self.writes = 0

    def read(self, vault_id):
        return self.inner.read(vault_id)

    def write(self, vault_id, blob, if_match=None, if_none_match=None):
        self.writes += 1
        if self.writes == 1:
            self.inner.write(vault_id, self.competing, if_match=if_match, if_none_match=if_none_match)
        return self.inner.write(vault_id, blob, if_match=if_match, if_none_match=if_none_match)


def test_push_retries_on_a_concurrent_write_and_keeps_both_changes(tmp_path, monkeypatch):
    from sinduk.core.transport import FolderTransport
    from sinduk.v2_sync import pull_v2, push_v2

    monkeypatch.setenv("SINDUK_NO_MIGRATE_HINT", "1")
    alice, bob = Client(tmp_path, "alice"), Client(tmp_path, "bob")
    with alice.active() as vm:
        vm.create_vault("prod", master_fernet=alice.fernet)
        vm.migrate_vault_to_v2("prod", alice.fernet)
    _add(alice, "prod", bob, "editor")
    shared, bobs_copy = FolderTransport(str(tmp_path / "shared")), FolderTransport(str(tmp_path / "bob-copy"))
    with alice.active():
        push_v2("prod", shared, alice.fernet)
    bobs_copy.write("prod", shared.read("prod")[0], if_none_match="*")

    # Bob's next bundle (seq 2), ready to land in the shared folder at the worst moment
    with bob.active() as vm:
        pull_v2("prod", bobs_copy, bob.fernet)
        vm.save_secret("prod", "FROM_BOB", "b", "token", bob.fernet)
        push_v2("prod", bobs_copy, bob.fernet)
    with alice.active() as vm:
        vm.save_secret("prod", "FROM_ALICE", "a", "token", alice.fernet)
        racing = _RacingFolder(shared, "prod", bobs_copy.read("prod")[0])
        res = push_v2("prod", racing, alice.fernet)

    assert res.attempts == 2 and res.merged_remote and res.bundle_seq == 3
    with bob.active():
        pull_v2("prod", shared, bob.fernet)
    assert bob.secrets("prod") == alice.secrets("prod") == {"FROM_BOB": "b", "FROM_ALICE": "a"}
