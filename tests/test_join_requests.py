"""
Acceptance tests for #150: join-request approval trusts only the requester's sinduk_id.

The relay (or a requester) controls every field of a join request. Approval must use the
identity decoded from the sinduk_id, with a safety code computed locally, and must refuse
when the relay's data disagrees or the identity changed since it was listed.
"""

import hashlib

import pytest
from click.testing import CliRunner
from cryptography.fernet import Fernet

from sinduk.cli import cli
from sinduk.core.identity import decode_sinduk_id, generate_device_identity

BOB = generate_device_identity("Bob", Fernet(Fernet.generate_key()))
EVE = generate_device_identity("Bob", Fernet(Fernet.generate_key()))  # same display name


def _fp(sinduk_id: str) -> str:
    return hashlib.sha256(sinduk_id.encode()).hexdigest()[:16]


def _request(sinduk_id: str, **overrides) -> dict:
    ident = decode_sinduk_id(sinduk_id)
    req = {
        "id": "req-1",
        "requester_name": ident.name,
        "requester_user_id": ident.user_id,
        "safety_code": ident.safety_code,
        "sinduk_id": sinduk_id,
    }
    req.update(overrides)
    return req


class FakeRelay:
    """Serves a scripted sequence of join-request listings and records approvals."""

    def __init__(self, *listings):
        self.listings = list(listings)
        self.resolved = []

    def get(self, url, **kw):
        return _Resp({"requests": [self.listings.pop(0) if len(self.listings) > 1 else self.listings[0]]})

    def post(self, url, json=None, **kw):
        self.resolved.append((url, json))
        return _Resp({})


class _Resp:
    status_code = 200
    text = ""

    def __init__(self, body):
        self._body = body

    def json(self):
        return self._body


@pytest.fixture
def relay_cli(monkeypatch):
    import requests

    import sinduk.commands.team as team_mod
    from sinduk.store import SecretStore

    added = []
    monkeypatch.setattr(SecretStore, "is_master_set", lambda self: True)
    monkeypatch.setattr(SecretStore, "require_fernet", lambda self, *a, **k: Fernet(Fernet.generate_key()))
    monkeypatch.setattr(team_mod, "_resolve_team_relay", lambda s, t: ("https://relay.example", "tok"))
    monkeypatch.setattr(team_mod, "_try_auto_push", lambda *a: None)
    monkeypatch.setattr(team_mod.VaultManager, "get_vault", lambda self, n: {"id": "v1"})
    monkeypatch.setattr(team_mod.VaultManager, "add_member", lambda self, *a, **k: added.append((a, k)))

    def install(relay: FakeRelay):
        monkeypatch.setattr(requests, "get", relay.get)
        monkeypatch.setattr(requests, "post", relay.post)
        return relay

    return install, added


def _approve(*extra, input=None):
    return CliRunner().invoke(cli, ["team", "approve", "prod", "req-1", *extra], input=input)


def test_requests_shows_locally_computed_safety_code_and_flags_a_mismatch(relay_cli):
    install, _ = relay_cli
    install(FakeRelay(_request(EVE["sinduk_id"], safety_code=BOB["safety_code"])))
    res = CliRunner().invoke(cli, ["team", "requests", "prod"])
    assert res.exit_code == 0, res.output
    assert EVE["safety_code"] in res.output and BOB["safety_code"] not in res.output
    assert "doesn't match" in res.output and _fp(EVE["sinduk_id"]) in res.output


def test_approve_refuses_mismatched_server_safety_code(relay_cli):
    install, added = relay_cli
    relay = install(FakeRelay(_request(EVE["sinduk_id"], safety_code=BOB["safety_code"])))
    res = _approve("--safety-code", BOB["safety_code"])
    assert res.exit_code != 0 and "Refusing" in res.output
    assert added == [] and relay.resolved == []


def test_approve_refuses_identity_swapped_after_listing(relay_cli):
    """The relay shows Bob in `requests`, then serves Eve's sinduk_id to `approve`."""
    install, added = relay_cli
    relay = install(FakeRelay(_request(EVE["sinduk_id"])))
    res = _approve("--expect", _fp(BOB["sinduk_id"]), input="y\n")
    assert res.exit_code != 0 and "different identity" in res.output
    assert added == [] and relay.resolved == []


def test_approve_refuses_wrong_safety_code_or_unconfirmed(relay_cli):
    install, added = relay_cli
    install(FakeRelay(_request(EVE["sinduk_id"])))
    assert _approve("--safety-code", BOB["safety_code"]).exit_code != 0
    assert _approve(input="n\n").exit_code != 0
    assert added == []


def test_approve_adds_exactly_the_listed_identity(relay_cli):
    install, added = relay_cli
    relay = install(FakeRelay(_request(BOB["sinduk_id"])))
    res = _approve("--expect", _fp(BOB["sinduk_id"]), "--safety-code", BOB["safety_code"])
    assert res.exit_code == 0, res.output
    ((args, kwargs),) = added
    assert args[1] == BOB["user_id"] and kwargs["target_signing_key"] == BOB["ed25519_pk"]
    assert relay.resolved and relay.resolved[0][1] == {"status": "approved"}
