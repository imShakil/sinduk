"""#238 / #239: one invite link connects a person, and `sinduk join` accepts it."""

import re
import sqlite3
import time
from concurrent.futures import ThreadPoolExecutor

import pytest
from click.testing import CliRunner

import sinduk.commands.join as join_mod
import sinduk.sync_client as sync_client
from sinduk.cli import cli
from sinduk.server import SyncServerDB, create_sync_server_app
from sinduk.server_storage import SQLiteMetaStore
from sinduk.store import SecretStore
from sinduk.vault import get_user_identity
from tests.test_phase5_inbox_offboarding import _make_bob_keys, local_web_env  # noqa: F401
from tests.test_relay_request_inbox import RELAY, RelayHttp

INVITES = "/api/v2/org/invites"
VAULTS = [{"vault_id": "app/prod", "perm": "write"}, {"vault_id": "app/dev", "perm": "read"}]


class Relay:
    def __init__(self, tmp_path):
        self.path = str(tmp_path / "relay.db")
        db = SyncServerDB(db_path=self.path)
        self.client = create_sync_server_app(db=db).test_client()
        self.meta = SQLiteMetaStore(db)
        self.meta.init_schema()
        self.owner = self.meta.bootstrap_owner("Olivia", "owner-tok")["token"]

    def call(self, method, path, body=None, token=None):
        headers = {"Authorization": f"Bearer {token}"} if token else {}
        resp = self.client.open(path, method=method, json=body, headers=headers, base_url=RELAY)
        return resp.status_code, resp.get_json()

    def invite(self, token=None, **body):
        payload = {"name": "Bob", "email": "bob@example.com", "vaults": VAULTS, **body}
        return self.call("POST", INVITES, payload, token or self.owner)

    def redeem(self, url, sinduk_id):
        invite_id, secret = url.rsplit("/", 1)[1].split("#")
        return self.call(
            "POST", "/api/v2/join/redeem", {"invite_id": invite_id, "secret": secret, "sinduk_id": sinduk_id}
        )

    def status(self):
        return self.call("GET", INVITES, token=self.owner)[1]["invites"][0]


@pytest.fixture
def relay(tmp_path):
    return Relay(tmp_path)


def test_invite_connects_the_person_and_reports_progress(relay):
    code, created = relay.invite()
    assert code == 201 and re.fullmatch(RELAY + r"/join/inv_\w+#[\w-]{32}", created["url"])
    secret = created["url"].split("#")[1]
    assert relay.status()["status"] == "invited"

    bob = _make_bob_keys()
    code, res = relay.redeem(created["url"], bob["sinduk_id"])
    assert code == 200, res
    code, who = relay.call("GET", "/api/v2/auth/verify", token=res["token"])
    assert code == 200 and who["name"] == "Bob"
    assert res["expires_at"]  # never a permanent token
    assert relay.meta.get_principal(res["principal"]["id"])["sinduk_user_id"] == bob["user_id"]

    now = relay.status()
    assert (now["status"], now["waiting_vaults"]) == ("waiting", ["app/dev", "app/prod"])
    roles = {}
    for vault in ("app/prod", "app/dev"):
        base = f"/api/v2/vaults/{vault.replace('/', '%2F')}/join-requests"
        (req,) = relay.call("GET", base, token=relay.owner)[1]["requests"]
        roles[vault] = req["role"]
        status = "approved" if vault == "app/prod" else "rejected"
        assert relay.call("POST", f"{base}/{req['id']}/resolve", {"status": status}, relay.owner)[0] == 200
    assert roles == {"app/prod": "editor", "app/dev": "viewer"}
    now = relay.status()
    assert (now["status"], now["rejected_vaults"]) == ("ready", ["app/dev"])

    # The secret is not kept anywhere, nor listed or logged
    assert "secret" not in str(relay.call("GET", INVITES, token=relay.owner)[1])
    with sqlite3.connect(relay.path) as conn:
        assert secret not in "\n".join(conn.iterdump())


def test_link_works_once_even_for_two_people_at_the_same_time(relay):
    url = relay.invite()[1]["url"]
    ids = [_make_bob_keys()["sinduk_id"] for _ in range(6)]
    with ThreadPoolExecutor(6) as pool:
        codes = list(pool.map(lambda sid: _thread_redeem(relay, url, sid), ids))
    assert sorted(codes) == [200] + [410] * 5
    assert relay.redeem(url, ids[0])[0] == 410


def _thread_redeem(relay, url, sinduk_id):
    other = Relay.__new__(Relay)
    other.client = relay.client.application.test_client()
    return other.redeem(url, sinduk_id)[0]


def test_expired_cancelled_and_resent_links(relay):
    bob = _make_bob_keys()["sinduk_id"]
    _, created = relay.invite()
    path = f"{INVITES}/{created['invite']['id']}"
    with sqlite3.connect(relay.path) as conn:
        conn.execute("UPDATE org_invites SET expires_at = 1")
    assert relay.status()["status"] == "expired"
    assert relay.redeem(created["url"], bob)[0] == 410

    code, resent = relay.call("POST", f"{path}/resend", {}, relay.owner)
    assert code == 200 and relay.status()["status"] == "invited"
    assert relay.redeem(created["url"], bob)[0] == 404  # the old link
    assert relay.call("POST", f"{path}/cancel", {}, relay.owner)[0] == 200
    assert relay.redeem(resent["url"], bob)[0] == 410
    assert relay.status()["status"] == "cancelled"
    assert relay.call("POST", f"{path}/resend", {}, relay.owner)[0] == 409

    # Cancelling frees the email and leaves no access behind
    assert relay.meta.list_all_vault_acl() == []
    code, again = relay.invite()
    assert code == 201 and relay.redeem(again["url"], bob)[0] == 200
    # Someone who joined is offboarded, not cancelled
    assert relay.call("POST", f"{INVITES}/{again['invite']['id']}/cancel", {}, relay.owner)[0] == 409


def test_resending_to_someone_who_joined_reconnects_only_the_same_identity(relay):
    bob = _make_bob_keys()["sinduk_id"]
    _, created = relay.invite()
    assert relay.redeem(created["url"], bob)[0] == 200
    path = f"{INVITES}/{created['invite']['id']}/resend"
    url = relay.call("POST", path, {}, relay.owner)[1]["url"]
    assert relay.redeem(url, _make_bob_keys()["sinduk_id"])[0] == 410
    code, res = relay.redeem(url, bob)
    assert code == 200 and res["join_requests"] == []  # still pending from the first time
    assert relay.status()["waiting_vaults"] == ["app/dev", "app/prod"]

    pid = res["principal"]["id"]
    relay.call("POST", f"/api/v2/org/principals/{pid}/offboard", {}, relay.owner)
    assert relay.call("POST", path, {}, relay.owner)[0] == 409


def test_who_may_invite_whom(relay):
    admin = relay.meta.create_principal("person", "Ada", "org_admin")["token"]
    member = relay.meta.create_principal("person", "Mel", "member")["token"]
    auditor = relay.meta.create_principal("person", "Aud", "auditor")["token"]
    assert relay.invite(token=member)[0] == 403
    assert relay.invite(token=auditor)[0] == 403
    assert relay.invite(token=admin, org_role="org_admin")[0] == 403
    _, boss = relay.invite(org_role="org_admin", name="Boss", email="")
    for action in ("resend", "cancel"):
        assert relay.call("POST", f"{INVITES}/{boss['invite']['id']}/{action}", {}, admin)[0] == 403
    assert relay.invite(token=admin)[0] == 201
    assert relay.call("GET", INVITES, token=auditor)[0] == 200
    assert relay.call("GET", INVITES, token=member)[0] == 403


@pytest.mark.parametrize(
    "bad",
    [
        {"name": " "},
        {"org_role": "machine"},
        {"vaults": [{"vault_id": "../x", "perm": "read"}]},
        {"vaults": [{"vault_id": "x", "perm": "admin"}]},
        {"vaults": "x"},
        {"ttl_hours": 100000},
        {"ttl_hours": "soon"},
    ],
)
def test_bad_invites_leave_nothing_behind(relay, bad):
    assert relay.invite(**bad)[0] == 400
    assert len(relay.meta.list_principals()) == 1


def test_guessing_is_slowed_down_and_a_bad_identity_keeps_the_link(relay):
    url = relay.invite()[1]["url"]
    assert relay.redeem(url, "nonsense")[0] == 400
    assert relay.status()["status"] == "invited"
    codes = [relay.redeem(url + "x", _make_bob_keys()["sinduk_id"])[0] for _ in range(6)]
    assert codes == [404] * 5 + [429]


def test_public_url_is_used_in_links(tmp_path, monkeypatch):
    monkeypatch.setenv("SINDUK_PUBLIC_URL", "https://sinduk.example")
    assert Relay(tmp_path).invite()[1]["url"].startswith("https://sinduk.example/join/")


def test_link_page(relay):
    page = relay.client.get("/join/inv_x")
    assert page.status_code == 200 and "script-src 'self'" in page.headers["Content-Security-Policy"]
    for asset in re.findall(r'"/join/assets/([^"]+)"', page.get_data(as_text=True)):
        assert relay.client.get(f"/join/assets/{asset}").status_code == 200, asset
    assert relay.client.get("/join/assets/app.js").status_code == 404


# ---------------------------------------------------------------- sinduk join


@pytest.fixture
def computer(relay, local_web_env, monkeypatch):  # noqa: F811
    """This computer has Sinduk set up, with an identity called Alice."""
    http = RelayHttp(relay.client)
    monkeypatch.setattr(sync_client, "requests", http)
    monkeypatch.setattr(join_mod, "requests", http)
    for name in ("SINDUK_SYNC_TOKEN", "SINDUK_SYNC_SERVER"):
        monkeypatch.delenv(name, raising=False)
    return http


def _join(url, answers=""):
    return CliRunner().invoke(cli, ["join", url], input=answers)


def test_join_command_connects_and_sets_a_password(relay, computer):
    url = relay.invite()[1]["url"]
    res = _join(url, "y\ny\nrelay-pass-1\nrelay-pass-1\n")
    assert res.exit_code == 0, res.output
    assert get_user_identity()["safety_code"] in res.output
    assert "sinduk sync pull app/prod" in res.output
    server, token = sync_client.resolve_server_params()
    assert server == RELAY and relay.call("GET", "/api/v2/auth/verify", token=token)[1]["name"] == "Bob"
    login = {"identifier": "bob@example.com", "password": "relay-pass-1"}
    assert relay.call("POST", "/api/v2/auth/login", login)[0] == 200
    assert "already used" in _join(url).output


def test_join_asks_before_replacing_a_connection_and_keeps_the_link(relay, computer):
    sync_client.set_sync_config(server_url="https://other.test", token="old-token")
    url = relay.invite()[1]["url"]
    res = _join(url, "n\n")
    assert res.exit_code != 0 and "already connected to https://other.test" in res.output
    assert sync_client.get_sync_config()["token"] == "old-token"
    assert relay.status()["status"] == "invited"


def test_join_sets_up_a_new_computer(relay, computer, monkeypatch, tmp_path):
    import sinduk.store as store_mod

    fresh = tmp_path / "fresh"
    fresh.mkdir()
    monkeypatch.setenv("HOME", str(fresh))
    monkeypatch.setattr(store_mod, "SALT_PATH", str(fresh / "salt.bin"))
    monkeypatch.setattr(store_mod, "CONFIG_DIR", str(fresh))
    monkeypatch.setattr(store_mod, "DB_PATH", str(fresh / "sqlite3.db"), raising=False)
    monkeypatch.setattr("sinduk.vault.USER_IDENTITY_PATH", str(fresh / "user_identity.json"))
    assert not SecretStore().is_master_set()
    res = _join(relay.invite()[1]["url"], "y\nn\n")
    assert res.exit_code == 0, res.output
    assert get_user_identity()["user_name"] == "Bob" and get_user_identity()["sinduk_id"]
    assert "SINDUK_PERSONAL_RECOVERY_KEY=" in res.output


@pytest.mark.parametrize("link", ["https://relay.test/join/inv_1", "https://relay.test/#x", "nonsense"])
def test_join_explains_an_incomplete_link(computer, link):
    res = _join(link)
    assert res.exit_code == 1 and "not a complete invite link" in res.output


def test_join_refuses_plain_http(computer):
    assert "Refusing" in _join("http://relay.example.com/join/inv_1#s").output


SSO_ENV = {
    "SINDUK_OIDC_ISSUER": "https://idp.test",
    "SINDUK_OIDC_CLIENT_ID": "client",
    "SINDUK_OIDC_CLIENT_SECRET": "x",
    "SINDUK_TOKEN_TTL_SECONDS": "3600",
}


@pytest.fixture
def sso_relay(tmp_path, monkeypatch):
    for name, value in SSO_ENV.items():
        monkeypatch.setenv(name, value)
    return Relay(tmp_path)


def _sso_login(relay, email, subject="idp-1"):
    return relay.meta.resolve_or_bind_oidc_principal("https://idp.test", subject, email, True, "Bob")


@pytest.mark.parametrize("email, short", [("bob@example.com", True), ("", False)])
def test_joining_an_sso_relay_lasts_one_sso_session(sso_relay, email, short):
    code, res = sso_relay.redeem(sso_relay.invite(email=email)[1]["url"], _make_bob_keys()["sinduk_id"])
    assert code == 200 and res["sso"] is short
    lifetime = res["expires_at"] - time.time()
    assert lifetime <= 3600 if short else lifetime > 29 * 86400


def test_reconnecting_an_sso_account_is_short_even_without_an_email(sso_relay):
    created = sso_relay.invite()[1]
    _sso_login(sso_relay, "bob@example.com")
    with sqlite3.connect(sso_relay.path) as conn:
        conn.execute("UPDATE principals SET email = NULL WHERE idp_subject = 'idp-1'")
    assert sso_relay.redeem(created["url"], _make_bob_keys()["sinduk_id"])[1]["sso"] is True


def test_join_command_points_sso_accounts_to_sso_instead_of_a_password(tmp_path, monkeypatch, request):
    for name, value in SSO_ENV.items():
        monkeypatch.setenv(name, value)
    relay = request.getfixturevalue("relay")
    request.getfixturevalue("computer")
    res = _join(relay.invite()[1]["url"], "y\n")
    assert res.exit_code == 0, res.output
    assert "sinduk login --sso" in res.output and "password" not in res.output.lower()


def test_join_request_says_whether_sso_confirmed_the_email(sso_relay):
    relay = sso_relay
    relay.redeem(relay.invite()[1]["url"], _make_bob_keys()["sinduk_id"])

    def shown():
        (req,) = relay.call("GET", "/api/v2/vaults/app%2Fprod/join-requests", token=relay.owner)[1]["requests"]
        return req["account_email"], req["account_email_verified"]

    assert shown() == ("bob@example.com", False)
    person = _sso_login(relay, "bob@example.com")
    assert shown() == ("bob@example.com", True)
    # An address typed by an admin is not one the identity provider confirmed
    relay.meta.bind_principal_email(person["id"], "ceo@example.com")
    assert shown() == ("ceo@example.com", False)
    relay.meta.bind_principal_email(person["id"], "bob@example.com")
    assert shown() == ("bob@example.com", False)
    _sso_login(relay, "bob@example.com")
    assert shown() == ("bob@example.com", True)
    # Two accounts claiming one identity: say nothing rather than guess
    other = relay.meta.create_principal("person", "Eve", "member", False, email="eve@example.com")["principal"]
    relay.meta.set_principal_sinduk_user_id(other["id"], relay.meta.get_principal(person["id"])["sinduk_user_id"])
    assert shown() == ("", False)
