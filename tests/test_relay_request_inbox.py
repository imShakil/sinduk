"""#237: join and add/remove member requests on the relay are approved, signed and synced from the Web UI inbox."""

import hashlib
from types import SimpleNamespace
from urllib.parse import urlsplit

import pytest

import sinduk.relay_requests as relay_requests
import sinduk.sync_client as sync_client
from sinduk.server import SyncServerDB, create_sync_server_app
from sinduk.server_storage import SQLiteMetaStore
from sinduk.vault import VaultManager
from sinduk.v2_sync import pull_v2
from tests.test_phase5_inbox_offboarding import _make_bob_keys, local_web_env  # noqa: F401
from tests.test_v2_live_state import Client

RELAY = "https://relay.test"
VAULT = "app/prod"
V = "/api/v2/vaults/app%2Fprod"
INBOX = "/api/vaults/app%2Fprod/relay-requests"


class RelayHttp:
    """The `requests` calls of the client, answered by the relay's Flask test client."""

    exceptions = sync_client.requests.exceptions

    def __init__(self, flask_client):
        self.flask = flask_client
        self.down_for = ""

    def _call(self, method, url, headers=None, data=None, json=None, **_):
        parts = urlsplit(url)
        assert f"{parts.scheme}://{parts.netloc}" == RELAY
        if self.down_for and self.down_for in url:
            raise self.exceptions.ConnectionError("down")
        path = parts.path + (f"?{parts.query}" if parts.query else "")
        kwargs = {"json": json} if json is not None else {"data": data}
        resp = self.flask.open(path, method=method, headers=headers or {}, **kwargs)
        return SimpleNamespace(
            status_code=resp.status_code,
            headers=resp.headers,
            content=resp.get_data(),
            text=resp.get_data().decode("utf-8", "replace"),
            json=resp.get_json,
        )

    def get(self, url, **kw):
        return self._call("GET", url, **kw)

    def put(self, url, **kw):
        return self._call("PUT", url, **kw)

    def post(self, url, **kw):
        return self._call("POST", url, **kw)


@pytest.fixture
def env(local_web_env, tmp_path, monkeypatch):  # noqa: F811
    db = SyncServerDB(db_path=str(tmp_path / "relay.db"))
    flask_client = create_sync_server_app(db=db).test_client()
    meta = SQLiteMetaStore(db)
    meta.init_schema()
    owner = {"Authorization": f"Bearer {meta.bootstrap_owner('Owner', 'owner-tok')['token']}"}
    http = RelayHttp(flask_client)
    monkeypatch.setattr(sync_client, "requests", http)
    monkeypatch.setattr(relay_requests, "requests", http)
    sync_client.set_sync_config(server_url=RELAY, token=owner["Authorization"].split()[1])
    vm = VaultManager()
    vm.create_project("app", envs=["prod"], master_fernet=local_web_env["fernet"])
    vm.save_secret(VAULT, "API_KEY", "prod-val", "token", local_web_env["fernet"])
    web = local_web_env["client"]

    def call(method, path, body=None):
        resp = web.open(path, method=method, headers=local_web_env["headers"], json=body)
        return resp.status_code, resp.get_json()

    return SimpleNamespace(
        vm=vm, web=call, relay=flask_client, owner=owner, http=http, meta=meta, fernet=local_web_env["fernet"]
    )


def _join(env, sinduk_id, user_id, code="", invite="inv"):
    digest = hashlib.sha256(b"s").hexdigest()
    env.relay.post(f"{V}/invites", headers=env.owner, json={"invite_id": invite, "secret_hash": digest})
    body = {"invite_id": invite, "secret": "s", "user_id": user_id, "name": "Mallory?", "sinduk_id": sinduk_id}
    resp = env.relay.post(f"{V}/join-requests", json={**body, "safety_code": code})
    assert resp.status_code == 201, resp.get_json()


def _status(env, kind="join-requests"):
    return env.relay.get(f"{V}/{kind}", headers=env.owner).get_json()["requests"][0]["status"]


def test_approved_join_request_lets_the_new_member_decrypt(env, tmp_path):
    bob = Client(tmp_path, "bob")
    _join(env, bob.identity["sinduk_id"], bob.identity["user_id"], bob.identity["safety_code"])

    _, listed = env.web("GET", INBOX)
    (req,) = listed["requests"]
    # The name is the one in the sinduk_id, not the one the requester typed
    assert (req["name"], req["safety_code"], req["problems"]) == ("bob", bob.identity["safety_code"], [])

    url = f"{INBOX}/join/{req['id']}/approve"
    code, body = env.web("POST", url, {"fingerprint": "someone-else", "role": "viewer"})
    assert code == 400 and "different identity" in body["error"]
    assert len(env.vm.list_members(VAULT)) == 1

    # A failed sync leaves the request pending, and approving again finishes it
    env.http.down_for = "/bundle"
    code, body = env.web("POST", url, {"fingerprint": req["fingerprint"], "role": "viewer"})
    assert code == 400 and "could not be synced" in body["error"]
    assert _status(env) == "pending"
    env.http.down_for = ""
    code, body = env.web("POST", url, {"fingerprint": req["fingerprint"], "role": "viewer"})
    assert code == 200, body
    assert _status(env) == "approved"
    assert env.web("GET", INBOX)[1]["requests"] == []

    transport = sync_client.RelayTransport(RELAY, env.owner["Authorization"].split()[1])
    with bob.active():
        assert pull_v2(VAULT, transport, bob.fernet)
    assert bob.secrets(VAULT) == {"API_KEY": "prod-val"}


@pytest.mark.parametrize("field", ["user_id", "code"])
def test_request_that_contradicts_its_sinduk_id_cannot_be_approved(env, field):
    bob = _make_bob_keys()
    claims = {"user_id": bob["user_id"], "code": ""}
    claims[field] = "sdk_somebody_else" if field == "user_id" else "0000 0000"
    _join(env, bob["sinduk_id"], **claims)
    (req,) = env.web("GET", INBOX)[1]["requests"]
    assert req["problems"]
    code, _ = env.web("POST", f"{INBOX}/join/{req['id']}/approve", {"fingerprint": req["fingerprint"]})
    assert code == 400
    assert len(env.vm.list_members(VAULT)) == 1 and _status(env) == "pending"

    assert env.web("POST", f"{INBOX}/join/{req['id']}/reject")[0] == 200
    assert _status(env) == "rejected"


def test_offboarding_request_removes_the_linked_member_and_completes(env):
    bob = _make_bob_keys()
    args = {"target_public_key": bob["public_key"], "target_signing_key": bob["signing_key"]}
    env.vm.add_member(VAULT, bob["user_id"], "Bob", "editor", env.fernet, **args)
    assert sync_client.auto_push_vault(VAULT, env.fernet)["synced"]
    pid = env.meta.create_principal("person", "Bob", "member")["principal"]["id"]
    env.relay.post(
        f"/api/v2/org/principals/{pid}/offboard",
        headers=env.owner,
        json={"vault_ids": [VAULT], "sinduk_user_id": bob["user_id"]},
    )

    _, listed = env.web("GET", INBOX)
    (req,) = listed["requests"]
    assert (req["action"], req["user_id"]) == ("remove_member", bob["user_id"])
    assert listed["members"] == [{"user_id": bob["user_id"], "name": "Bob"}]

    url = f"{INBOX}/member/{req['id']}/approve"
    assert env.web("POST", url, {})[0] == 400  # the admin picks the member, not the relay
    code, body = env.web("POST", url, {"member_id": bob["user_id"]})
    assert code == 200, body
    assert [m["user_name"] for m in env.vm.list_members(VAULT)] == ["Alice"]
    (off,) = env.relay.get("/api/v2/org/offboarding", headers=env.owner).get_json()["offboarding"]
    assert off["status"] == "completed"


def test_add_request_without_a_sinduk_id_and_relay_trouble(env):
    env.relay.post(
        "/api/v2/org/requests",
        headers=env.owner,
        json={"vault_id": VAULT, "action": "add_member", "subject_user_id": "x", "subject_name": "X"},
    )
    (req,) = env.web("GET", INBOX)[1]["requests"]
    assert "no Sinduk ID" in req["problems"][0]
    assert env.web("POST", f"{INBOX}/member/{req['id']}/approve", {})[0] == 400

    member = env.meta.create_principal("person", "M", "member")
    env.meta.grant_vault_acl(VAULT, member["principal"]["id"], "write")
    sync_client.set_sync_config(token=member["token"])
    assert "needs Owner access" in env.web("GET", INBOX)[1]["note"]
    env.http.down_for = "/"
    assert "could not be reached" in env.web("GET", INBOX)[1]["note"]
    assert env.web("POST", f"{INBOX}/other/{req['id']}/reject")[0] == 400
    sync_client.clear_sync_token()
    assert env.web("GET", INBOX)[1] == {"requests": [], "members": [], "note": ""}


def test_account_hint_reaches_the_inbox_and_ignores_unprintable_text(env):
    bob = _make_bob_keys()
    account = env.meta.create_principal("person", "Bob", "member", False, email="bob@example.com")["principal"]
    env.meta.set_principal_sinduk_user_id(account["id"], bob["user_id"])
    _join(env, bob["sinduk_id"], bob["user_id"])
    (req,) = env.web("GET", INBOX)[1]["requests"]
    assert req["account"] == "bob@example.com (not confirmed by SSO)"
    assert relay_requests.account_hint({"account_email": "a\x1b[2J@x", "account_email_verified": True}) == ""
    assert "signed in with SSO" in relay_requests.account_hint({"account_email": "a@x", "account_email_verified": True})
