"""#121: GitHub Actions signs in to the relay with the workflow's own identity."""

import sys
import time
from types import SimpleNamespace

import pytest
from click.testing import CliRunner

import sinduk.commands.org as org_mod
import sinduk.github_login as github_login
import sinduk.server_github as server_github
import sinduk.sync_client as sync_client
from sinduk.cli import cli
from tests.test_person_invites import RELAY, Relay
from tests.test_phase6_core_auth import _FakeOIDCResponse, _make_rsa_idp_keys, _sign_jwt
from tests.test_relay_request_inbox import RelayHttp

RULES = "/api/v2/org/github-rules"
LOGIN = "/api/v2/auth/github"
KEY, JWK = _make_rsa_idp_keys("gh")
MAIN = "refs/heads/main"


class GitHub:
    """GitHub's discovery document and signing keys. Like the real one, it has no authorization endpoint."""

    down = False

    def get(self, url, timeout=10):  # noqa: ARG002
        if self.down:
            raise server_github.requests.ConnectionError("down")
        issuer = server_github.GITHUB_ISSUER
        if url == f"{issuer}/.well-known/openid-configuration":
            return _FakeOIDCResponse(200, {"issuer": issuer, "jwks_uri": f"{issuer}/.well-known/jwks"})
        assert url == f"{issuer}/.well-known/jwks"
        return _FakeOIDCResponse(200, {"keys": [JWK]})


def _claims(**changes):
    now = int(time.time())
    return {
        "iss": server_github.GITHUB_ISSUER,
        "aud": RELAY,
        "sub": "repo:acme/app:ref:refs/heads/main",
        "repository": "Acme/App",
        "repository_id": "42",
        "ref": MAIN,
        "run_id": "7",
        "iat": now,
        "nbf": now - 5,
        "exp": now + 300,
        **changes,
    }


@pytest.fixture
def github(monkeypatch):
    fake = GitHub()
    original = server_github.GitHubTokenVerifier.__init__
    monkeypatch.setattr(
        server_github.GitHubTokenVerifier, "__init__", lambda self, settings: original(self, settings, fake)
    )
    return fake


@pytest.fixture
def relay(tmp_path, monkeypatch, github):
    monkeypatch.setenv("SINDUK_PUBLIC_URL", RELAY)
    # Failed sign-ins are slowed down; that has its own test
    monkeypatch.setattr(server_github.RelayLoginThrottle, "FREE_TRIES", 100)
    return Relay(tmp_path)


def _machine(relay, name="ci", vault="app/prod"):
    machine = relay.meta.create_principal("machine", name, "machine", False)["principal"]
    relay.meta.grant_vault_acl(vault, machine["id"], "read")
    return machine["id"]


def _allow(relay, principal_id, token=None, **rule):
    body = {"principal_id": principal_id, "repository": "acme/app", **rule}
    return relay.call("POST", RULES, body, token or relay.owner)


def _login(relay, key=KEY, **claims):
    return relay.call("POST", LOGIN, {"token": _sign_jwt(_claims(**claims), key, "gh")})


def test_allowed_workflow_gets_a_short_session_as_its_machine(relay):
    machine = _machine(relay)
    assert _allow(relay, machine, ref="main")[0] == 201
    code, res = _login(relay)
    assert code == 200, res
    assert 0 < res["expires_at"] - time.time() <= 15 * 60
    code, who = relay.call("GET", "/api/v2/auth/verify", token=res["token"])
    assert (code, who["name"], who["kind"]) == (200, "ci", "machine")
    assert relay.call("GET", RULES, token=relay.owner)[1]["rules"][0]["last_used_at"]
    audit = relay.call("GET", "/api/v2/org/audit?action=auth.login.github", token=relay.owner)[1]["audit"]
    assert audit[0]["detail"] == f"Acme/App@{MAIN} run 7"


@pytest.mark.parametrize(
    "claims",
    [
        {"aud": "https://other-relay.test"},
        {"aud": None},
        {"iss": "https://evil.test"},
        {"exp": int(time.time()) - 3600},
        {"nbf": int(time.time()) + 3600},
    ],
)
def test_tokens_not_meant_for_this_relay_now_are_refused(relay, claims):
    _allow(relay, _machine(relay))
    code, res = _login(relay, **claims)
    assert code == 401 and "token" not in res


def test_forged_and_malformed_tokens_are_refused(relay):
    _allow(relay, _machine(relay))
    assert _login(relay, key=_make_rsa_idp_keys("gh")[0])[0] == 401
    unsigned = _sign_jwt(_claims(), KEY, "gh").rsplit(".", 1)[0] + "."
    for token in ("", "a.b.c", "W10.W10.W10", unsigned, None):
        assert relay.call("POST", LOGIN, {"token": token})[0] == 401


def test_audience_ignores_the_host_header(relay):
    _allow(relay, _machine(relay))
    token = _sign_jwt(_claims(aud="https://other-relay.test"), KEY, "gh")
    resp = relay.client.post(LOGIN, json={"token": token}, base_url="https://other-relay.test")
    assert resp.status_code == 401


@pytest.mark.parametrize(
    "rule, claims, allowed",
    [
        ({}, {"ref": "refs/heads/feature"}, True),
        ({"ref": "main"}, {"ref": "refs/heads/feature"}, False),
        ({"ref": "main"}, {"ref": "refs/heads/main2"}, False),
        ({"ref": "main"}, {"ref": "refs/tags/main"}, False),
        ({"ref": "main"}, {"ref": "refs/pull/3/merge"}, False),
        ({"ref": "refs/tags/v*"}, {"ref": "refs/tags/v1.2"}, True),
        ({"environment": "production"}, {"environment": "Production"}, True),
        ({"environment": "production"}, {}, False),
        ({"environment": "production", "ref": "main"}, {"environment": "production", "ref": "refs/heads/x"}, False),
        ({}, {"repository": "acme/app2"}, False),
        ({}, {"repository_id": ""}, False),
    ],
)
def test_rule_limits(relay, rule, claims, allowed):
    assert _allow(relay, _machine(relay), **rule)[0] == 201
    assert _login(relay, **claims)[0] == (200 if allowed else 403)


def test_recreated_repository_with_the_same_name_is_refused(relay):
    _allow(relay, _machine(relay))
    assert _login(relay)[0] == 200
    code, res = _login(relay, repository_id="43")
    assert code == 403 and "add it again" in res["error"]
    assert _login(relay)[0] == 200


def test_most_specific_rule_wins_and_a_tie_is_refused(relay):
    dev, prod = _machine(relay, "ci-dev", "app/dev"), _machine(relay, "ci-prod")
    _allow(relay, dev)
    _allow(relay, prod, environment="production")
    assert _login(relay)[1]["principal"]["name"] == "ci-dev"
    assert _login(relay, environment="production")[1]["principal"]["name"] == "ci-prod"
    _allow(relay, prod)
    code, res = _login(relay)
    assert code == 403 and "ci-dev, ci-prod" in res["error"]


def test_removing_the_rule_or_the_machine_ends_access(relay):
    machine = _machine(relay)
    rule = _allow(relay, machine)[1]["rule"]
    token = _login(relay)[1]["token"]
    assert relay.call("DELETE", f"{RULES}/{rule['id']}", token=relay.owner)[0] == 200
    assert relay.call("GET", "/api/v2/auth/verify", token=token)[0] == 401
    assert _login(relay)[0] == 403
    assert relay.call("DELETE", f"{RULES}/{rule['id']}", token=relay.owner)[0] == 404

    _allow(relay, machine)
    token = _login(relay)[1]["token"]
    relay.meta.offboard_principal(machine)
    assert relay.call("GET", "/api/v2/auth/verify", token=token)[0] == 401
    assert _login(relay)[0] == 403
    assert _allow(relay, machine)[0] == 404


def test_expired_sessions_do_not_pile_up(relay):
    machine = _machine(relay)
    _allow(relay, machine)
    _login(relay)
    with relay.meta._conn() as conn:
        conn.execute("UPDATE tokens SET expires_at = 1 WHERE auth_method = 'github'")
        conn.commit()
    _login(relay)
    assert len(relay.meta.list_tokens(machine)) == 1


def test_who_may_manage_rules_and_for_whom(relay):
    machine = _machine(relay)
    tokens = {}
    for role in ("org_admin", "auditor", "member"):
        tokens[role] = relay.meta.create_principal("person", role, role)
    assert _allow(relay, machine, tokens["org_admin"]["token"])[0] == 201
    for role in ("auditor", "member"):
        assert _allow(relay, machine, tokens[role]["token"])[0] == 403
        assert relay.call("DELETE", f"{RULES}/x", token=tokens[role]["token"])[0] == 403
    assert relay.call("GET", RULES, token=tokens["auditor"]["token"])[0] == 200
    assert relay.call("GET", RULES, token=tokens["member"]["token"])[0] == 403
    # A workflow must never become a person or an admin
    assert _allow(relay, tokens["member"]["principal"]["id"])[0] == 400
    assert _allow(relay, "nobody")[0] == 404
    for bad in ({"repository": "acme"}, {"repository": "a/b/c"}, {"repository": "acme/*"}, {"ref": "a b"}):
        assert _allow(relay, machine, **bad)[0] == 400


def test_guessing_is_slowed_down_and_an_outage_is_not_blamed_on_the_caller(relay, github, monkeypatch):
    monkeypatch.setattr(server_github.RelayLoginThrottle, "FREE_TRIES", 3)
    github.down = True
    assert {_login(relay)[0] for _ in range(5)} == {502}
    github.down = False
    assert [_login(relay)[0] for _ in range(4)] == [403, 403, 403, 429]


def test_a_relay_without_a_public_address_refuses(tmp_path, monkeypatch, github):
    monkeypatch.delenv("SINDUK_PUBLIC_URL", raising=False)
    relay = Relay(tmp_path)
    code, res = _allow(relay, _machine(relay))
    assert code == 409 and "SINDUK_PUBLIC_URL" in res["error"]
    assert _login(relay)[0] == 404
    assert relay.call("GET", "/api/v2/auth/methods")[1]["github_actions"] is False


@pytest.fixture
def workflow(relay, monkeypatch):
    """This process runs in a workflow job that has `id-token: write`."""
    http = RelayHttp(relay.client)
    asked = []

    def get(url, params=None, headers=None, **kw):
        if url != "https://github.test/id?v=1":
            return http.get(url, headers=headers, **kw)
        asked.append(params["audience"])
        assert headers["Authorization"] == "Bearer runner"
        token = _sign_jwt(_claims(aud=params["audience"]), KEY, "gh")
        return SimpleNamespace(status_code=200, json=lambda: {"value": token})

    fake = SimpleNamespace(exceptions=http.exceptions, get=get, post=http.post)
    monkeypatch.setattr(github_login, "requests", fake)
    monkeypatch.setattr(github_login, "_sessions", {})
    monkeypatch.setattr(sync_client, "get_sync_config", lambda: {})
    monkeypatch.setenv("ACTIONS_ID_TOKEN_REQUEST_URL", "https://github.test/id?v=1")
    monkeypatch.setenv("ACTIONS_ID_TOKEN_REQUEST_TOKEN", "runner")
    monkeypatch.setenv("SINDUK_SYNC_SERVER", RELAY + "/")
    for name in ("SINDUK_SYNC_TOKEN", "PACLI_SYNC_TOKEN"):
        monkeypatch.delenv(name, raising=False)
    return asked


def test_client_signs_in_once_and_again_when_the_session_ends(relay, workflow):
    _allow(relay, _machine(relay))
    server, token = github_login.resolve_relay_access()
    assert server == RELAY and relay.call("GET", "/api/v2/auth/verify", token=token)[0] == 200
    assert github_login.resolve_relay_access()[1] == token and workflow == [RELAY]
    github_login._sessions[RELAY] = (token, time.time() + 30)
    assert github_login.resolve_relay_access()[1] != token and len(workflow) == 2


def test_a_given_token_is_used_and_a_refusal_is_explained(relay, workflow, monkeypatch):
    with pytest.raises(ValueError, match="No rule on this relay allows Acme/App"):
        github_login.resolve_relay_access()
    count = len(workflow)
    monkeypatch.setenv("SINDUK_SYNC_TOKEN", "stored")
    assert github_login.resolve_relay_access() == (RELAY, "stored") and len(workflow) == count
    monkeypatch.delenv("SINDUK_SYNC_TOKEN")
    monkeypatch.delenv("ACTIONS_ID_TOKEN_REQUEST_URL")
    assert github_login.resolve_relay_access() == (RELAY, None)


def test_org_github_commands(relay, monkeypatch):
    http = RelayHttp(relay.client)
    http.delete = lambda url, **kw: http._call("DELETE", url, **kw)
    monkeypatch.setattr(org_mod, "requests", http)
    machine = _machine(relay)

    def run(*args):
        res = CliRunner().invoke(cli, ["org", "github", *args, "--server", RELAY, "--token", relay.owner])
        assert res.exit_code == 0, res.output
        return res.output

    assert "Any branch can use it" in run("add", machine, "acme/app")
    assert "Any branch" not in run("add", machine, "acme/site", "--ref", "main")
    listed = run("list")
    assert "acme/site  ref=refs/heads/main  environment=any  machine=ci" in listed
    for line in listed.splitlines():
        run("remove", line.split()[0])
    assert "No GitHub Actions rules" in run("list")


def test_run_reads_the_vault_with_the_github_session(relay, workflow, monkeypatch):
    import sinduk.commands.env as env_mod

    _allow(relay, _machine(relay))
    monkeypatch.setattr(env_mod, "get_machine_identity_from_env", lambda: {"user_id": "machine"})
    used = {}

    def load(vault, server, token, fernet=None):
        used.update(vault=vault, who=relay.call("GET", "/api/v2/auth/verify", token=token)[1]["name"])
        return [{"label": "API_KEY", "secret": "from-relay", "type": "token"}]

    monkeypatch.setattr(env_mod, "_load_vault_rows_from_relay", load)
    show = "import os, sys; sys.exit(0 if os.environ['API_KEY'] == 'from-relay' else 3)"
    res = CliRunner().invoke(cli, ["run", "--vault", "app/prod", "--", sys.executable, "-c", show])
    assert res.exit_code == 0, res.output
    assert used == {"vault": "app/prod", "who": "ci"}
