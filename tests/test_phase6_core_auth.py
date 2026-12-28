"""Phase 6 Core Auth tests: relay passwords (#171), invite-only Google/OIDC SSO (#172, #120), CLI login (#118)."""

from __future__ import annotations

import base64
import json
import os
import secrets
import sqlite3
import stat
import sys
import threading
import time
import urllib.parse

import pytest
import requests
from click.testing import CliRunner
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, padding, rsa, utils
from werkzeug.serving import make_server

from sinduk import sync_client
from sinduk.cli import cli
from sinduk.server import SyncServerDB, create_sync_server_app
from sinduk.server_auth import (
    AuthSettings,
    OIDCClient,
    RelayLoginThrottle,
    auth_settings_from_env,
    hash_password,
    is_safe_cli_callback,
    verify_password,
)
from sinduk.server_v2 import SyncServerV2Store, register_v2_routes


def _b64u(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=")


def _int_b64u(val: int, length: int | None = None) -> str:
    size = length or max(1, (val.bit_length() + 7) // 8)
    return _b64u(val.to_bytes(size, "big"))


def _make_rsa_idp_keys(kid: str = "rsa-key-1"):
    priv = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    pub_nums = priv.public_key().public_numbers()
    jwk = {
        "kty": "RSA",
        "use": "sig",
        "alg": "RS256",
        "kid": kid,
        "n": _int_b64u(pub_nums.n),
        "e": _int_b64u(pub_nums.e),
    }
    return priv, jwk


def _make_ec_idp_keys(kid: str = "ec-key-1"):
    priv = ec.generate_private_key(ec.SECP256R1())
    pub_nums = priv.public_key().public_numbers()
    jwk = {
        "kty": "EC",
        "use": "sig",
        "alg": "ES256",
        "crv": "P-256",
        "kid": kid,
        "x": _int_b64u(pub_nums.x, 32),
        "y": _int_b64u(pub_nums.y, 32),
    }
    return priv, jwk


def _sign_jwt(claims: dict, priv_key, kid: str, alg: str = "RS256") -> str:
    header = {"typ": "JWT", "alg": alg, "kid": kid}
    h_b64 = _b64u(json.dumps(header, separators=(",", ":")).encode("utf-8"))
    p_b64 = _b64u(json.dumps(claims, separators=(",", ":")).encode("utf-8"))
    signing_input = f"{h_b64}.{p_b64}".encode("ascii")
    if alg == "RS256":
        sig = priv_key.sign(signing_input, padding.PKCS1v15(), hashes.SHA256())
    elif alg == "ES256":
        der_sig = priv_key.sign(signing_input, ec.ECDSA(hashes.SHA256()))
        r, s = utils.decode_dss_signature(der_sig)
        sig = r.to_bytes(32, "big") + s.to_bytes(32, "big")
    else:
        raise ValueError(f"Unsupported alg: {alg}")
    return f"{h_b64}.{p_b64}.{_b64u(sig)}"


class _FakeOIDCResponse:
    def __init__(self, status_code: int, payload: dict) -> None:
        self.status_code = status_code
        self._payload = payload
        self.text = json.dumps(payload)

    def raise_for_status(self) -> None:
        if self.status_code >= 400:
            raise requests.HTTPError(f"HTTP {self.status_code}")

    def json(self) -> dict:
        return self._payload


class _FakeIdPSession:
    """In-memory mock IdP implementing discovery, JWKS, and token endpoint."""

    def __init__(self, issuer: str, client_id: str, priv_key, jwk: dict, alg: str = "RS256") -> None:
        self.issuer = issuer.rstrip("/")
        self.client_id = client_id
        self.priv_key = priv_key
        self.jwk = jwk
        self.alg = alg
        self.pending_auth: dict[str, dict] = {}
        self.last_token_form: dict | None = None
        self.next_claims: dict = {
            "sub": "google-sub-default",
            "email": "alice@example.com",
            "email_verified": True,
            "name": "Alice Google",
        }

    def get(self, url: str, timeout: int = 10):  # noqa: ARG002
        if url == f"{self.issuer}/.well-known/openid-configuration":
            return _FakeOIDCResponse(
                200,
                {
                    "issuer": self.issuer,
                    "authorization_endpoint": f"{self.issuer}/authorize",
                    "token_endpoint": f"{self.issuer}/token",
                    "jwks_uri": f"{self.issuer}/jwks",
                },
            )
        if url == f"{self.issuer}/jwks":
            return _FakeOIDCResponse(200, {"keys": [self.jwk]})
        return _FakeOIDCResponse(404, {"error": "not_found"})

    def post(self, url: str, data: dict | None = None, timeout: int = 10):  # noqa: ARG002
        if url != f"{self.issuer}/token":
            return _FakeOIDCResponse(404, {"error": "not_found"})
        form = dict(data or {})
        self.last_token_form = form
        code = form.get("code", "")
        meta = self.pending_auth.pop(code, None)
        if not meta:
            return _FakeOIDCResponse(400, {"error": "invalid_grant"})

        # Verify S256 PKCE code_verifier against captured code_challenge
        import hashlib

        expected_challenge = _b64u(hashlib.sha256(form["code_verifier"].encode("ascii")).digest())
        if expected_challenge != meta["code_challenge"]:
            return _FakeOIDCResponse(400, {"error": "invalid_grant", "error_description": "PKCE mismatch"})

        now = int(time.time())
        claims = {
            "iss": self.issuer,
            "aud": self.client_id,
            "iat": now,
            "exp": now + 300,
            "nonce": meta["nonce"],
            **self.next_claims,
        }
        id_token = _sign_jwt(claims, self.priv_key, self.jwk["kid"], alg=self.alg)
        return _FakeOIDCResponse(200, {"access_token": "idp-access", "id_token": id_token, "token_type": "Bearer"})

    def simulate_authorize_redirect(self, auth_location: str) -> str:
        """Capture state/nonce/challenge from relay's 302 Location and return simulated IdP callback params."""
        parsed = urllib.parse.urlparse(auth_location)
        qs = urllib.parse.parse_qs(parsed.query)
        code = f"idp-code-{len(self.pending_auth) + 1}-{time.monotonic_ns()}"
        self.pending_auth[code] = {
            "nonce": qs["nonce"][0],
            "code_challenge": qs["code_challenge"][0],
            "redirect_uri": qs["redirect_uri"][0],
        }
        return urllib.parse.urlencode({"code": code, "state": qs["state"][0]})


_RUNTIME_CLIENT_VALUE = secrets.token_hex(16)


def _make_settings(
    *,
    owner_email: str = "",
    admin_emails: frozenset[str] = frozenset(),
    oidc_issuer: str = "https://accounts.google.com",
) -> AuthSettings:
    return AuthSettings(
        auth_modes=frozenset("token password oidc".split()),
        token_ttl_seconds=3600,
        owner_email=owner_email,
        owner_name="Owner",
        owner_password="",
        admin_emails=admin_emails,
        public_url="https://relay.example.com",
        oidc_issuer=oidc_issuer,
        oidc_client_id="test-client-id",
        oidc_client_secret=_RUNTIME_CLIENT_VALUE,
        oidc_redirect_uri="https://relay.example.com/api/v2/auth/oidc/callback",
        oidc_scopes="openid email profile",
    )


def _create_relay_app(tmp_path, settings: AuthSettings, session: _FakeIdPSession | None = None, name: str = "relay.db"):
    db = SyncServerDB(db_path=str(tmp_path / name))
    client = OIDCClient(settings, session=session)  # type: ignore[arg-type]
    app = create_sync_server_app(db)
    # Re-registering won't duplicate routes on create_sync_server_app; use Flask directly for custom OIDC settings.
    assert app is not None
    from flask import Flask

    custom_app = Flask("sinduk-phase6-test")
    store = register_v2_routes(custom_app, db, auth_settings=settings, oidc_client=client)
    return custom_app, db, store, client


def test_password_hashing_throttle_and_callback_validation():
    sample_phrase = secrets.token_hex(12)
    other_phrase = secrets.token_hex(12)
    hashed = hash_password(sample_phrase)
    assert hashed.startswith("argon2id$v=19$")
    assert verify_password(sample_phrase, hashed) is True
    assert verify_password(other_phrase, hashed) is False
    assert verify_password(other_phrase, "not-a-valid-hash") is False

    with pytest.raises(ValueError):
        hash_password("")

    now = [1000.0]
    throttle = RelayLoginThrottle(clock=lambda: now[0])
    assert throttle.try_after("ip:1.2.3.4") == 0
    for _ in range(4):
        throttle.failed("ip:1.2.3.4")
        assert throttle.try_after("ip:1.2.3.4") == 0
    throttle.failed("ip:1.2.3.4")
    assert throttle.try_after("ip:1.2.3.4") >= 1
    now[0] += 5.0
    assert throttle.try_after("ip:1.2.3.4") == 0
    throttle.succeeded("ip:1.2.3.4")
    assert throttle.try_after("ip:1.2.3.4") == 0

    assert is_safe_cli_callback("http://127.0.0.1:43210/callback") is True
    assert is_safe_cli_callback("http://localhost:8080/callback") is True
    assert is_safe_cli_callback("http://[::1]:9000/cb") is True
    assert is_safe_cli_callback("https://evil.example/cb") is False
    assert is_safe_cli_callback("http://127.0.0.1/no-port") is False
    assert is_safe_cli_callback("http://user@127.0.0.1:8080/cb") is False
    assert is_safe_cli_callback("http://127.0.0.1:8080/cb#frag") is False


def test_env_owner_bootstrap_password_login_expiry_and_logout(tmp_path, monkeypatch):
    owner_phrase = secrets.token_hex(12)
    bob_phrase = secrets.token_hex(12)
    bob_next_phrase = secrets.token_hex(12)
    monkeypatch.setenv("SINDUK_OWNER_EMAIL", "Boss@Example.com")
    monkeypatch.setenv("SINDUK_OWNER_NAME", "Boss")
    monkeypatch.setenv("SINDUK_OWNER_PASSWORD", owner_phrase)
    monkeypatch.setenv("SINDUK_TOKEN_TTL_SECONDS", "120")

    db = SyncServerDB(db_path=str(tmp_path / "env_owner.db"))
    app = create_sync_server_app(db)
    client = app.test_client()

    # Methods endpoint advertises enabled auth methods
    methods = client.get("/api/v2/auth/methods").get_json()
    assert methods["token"] is True
    assert methods["password"] is True
    assert methods["oidc"]["enabled"] is False

    # Admin console HTML includes auth form controls alongside token bar
    admin_html = client.get("/admin").get_data(as_text=True)
    for marker in ('id="authCard"', 'id="loginIdentifier"', 'id="loginPassword"', 'id="ssoLoginBtn"', 'id="logoutBtn"'):
        assert marker in admin_html

    # Login succeeds with case-insensitive email or username
    resp = client.post("/api/v2/auth/login", json={"identifier": "boss@example.com", "password": owner_phrase})
    assert resp.status_code == 200
    data = resp.get_json()
    assert data["auth_method"] == "password"
    assert data["principal"]["org_role"] == "owner"
    assert data["expires_at"] > int(time.time())
    tok = data["token"]

    # Issued token authenticates /api/v2 endpoints
    headers = {"Authorization": f"Bearer {tok}"}
    v = client.get("/api/v2/auth/verify", headers=headers)
    assert v.status_code == 200
    assert v.get_json()["email"] == "boss@example.com"

    # Creating an invited member with password + no static token works
    create_resp = client.post(
        "/api/v2/org/principals",
        headers=headers,
        json={
            "name": "Bob Member",
            "kind": "person",
            "org_role": "member",
            "email": "bob@example.com",
            "password": bob_phrase,
            "issue_token": False,
        },
    )
    assert create_resp.status_code == 201
    bob = create_resp.get_json()["principal"]
    assert create_resp.get_json().get("token") is None
    assert bob["email"] == "bob@example.com"

    # Wrong password returns 401 and triggers 429 after FREE_TRIES (5) failures
    for attempt in range(5):
        bad = client.post("/api/v2/auth/login", json={"identifier": "bob@example.com", "password": f"wrong-{attempt}"})
        assert bad.status_code == 401
    blocked = client.post("/api/v2/auth/login", json={"identifier": "bob@example.com", "password": bob_phrase})
    assert blocked.status_code == 429
    assert "Retry-After" in blocked.headers

    # Machine principal never allowed password login (403)
    ci_resp = client.post(
        "/api/v2/org/principals",
        headers=headers,
        json={"name": "ci-runner", "kind": "machine", "org_role": "machine"},
    )
    assert ci_resp.status_code == 201
    assert client.post("/api/v2/auth/login", json={"identifier": "ci-runner", "password": "any"}).status_code == 401

    # Password rotation by owner
    rot = client.post(
        f"/api/v2/org/principals/{bob['id']}/password",
        headers=headers,
        json={"password": bob_next_phrase},
    )
    assert rot.status_code == 200

    # Logout immediately revokes bearer token
    assert client.post("/api/v2/auth/logout", headers=headers).status_code == 200
    assert client.get("/api/v2/auth/verify", headers=headers).status_code == 401

    # Expired token enforcement
    import hashlib

    settings = auth_settings_from_env()
    store = SyncServerV2Store(db)
    short = store.issue_session_token(bob["id"], label="expiring", ttl_seconds=60, auth_method="password")
    tok_hash = hashlib.sha256(short["token"].encode("utf-8")).hexdigest()
    with sqlite3.connect(str(tmp_path / "env_owner.db")) as conn:
        conn.execute("UPDATE tokens SET expires_at = ? WHERE token_hash = ?", (int(time.time()) - 5, tok_hash))
        conn.commit()
    assert client.get("/api/v2/auth/verify", headers={"Authorization": f"Bearer {short['token']}"}).status_code == 401
    assert settings.owner_email == "boss@example.com"


@pytest.mark.parametrize("alg,key_maker", [("RS256", _make_rsa_idp_keys), ("ES256", _make_ec_idp_keys)])
def test_oidc_client_jwt_verification_and_claim_checks(alg, key_maker):
    priv, jwk = key_maker()
    settings = _make_settings()
    idp = _FakeIdPSession(settings.oidc_issuer, settings.oidc_client_id, priv, jwk, alg=alg)
    client = OIDCClient(settings, session=idp)  # type: ignore[arg-type]

    now = int(time.time())
    valid_claims = {
        "iss": "https://accounts.google.com",
        "aud": settings.oidc_client_id,
        "sub": "sub-123",
        "email": "alice@example.com",
        "email_verified": True,
        "nonce": "n-good",
        "iat": now,
        "exp": now + 300,
    }
    tok = _sign_jwt(valid_claims, priv, jwk["kid"], alg=alg)
    decoded = client.verify_id_token(tok, expected_nonce="n-good", now=now)
    assert decoded["sub"] == "sub-123"

    # Bad nonce
    with pytest.raises(ValueError, match="nonce"):
        client.verify_id_token(tok, expected_nonce="n-wrong", now=now)

    # Wrong issuer
    bad_iss = _sign_jwt({**valid_claims, "iss": "https://evil.example.com"}, priv, jwk["kid"], alg=alg)
    with pytest.raises(ValueError, match="issuer"):
        client.verify_id_token(bad_iss, expected_nonce="n-good", now=now)

    # Wrong audience
    bad_aud = _sign_jwt({**valid_claims, "aud": "other-client"}, priv, jwk["kid"], alg=alg)
    with pytest.raises(ValueError, match="audience"):
        client.verify_id_token(bad_aud, expected_nonce="n-good", now=now)

    # Expired token
    expired = _sign_jwt({**valid_claims, "exp": now - 120}, priv, jwk["kid"], alg=alg)
    with pytest.raises(ValueError, match="expired"):
        client.verify_id_token(expired, expected_nonce="n-good", now=now)

    # Tampered signature
    h, p, s = tok.split(".")
    tampered = f"{h}.{p}.{'A' * len(s)}"
    with pytest.raises(ValueError, match="signature"):
        client.verify_id_token(tampered, expected_nonce="n-good", now=now)


def test_oidc_invite_only_pkce_and_immutable_binding(tmp_path):
    priv, jwk = _make_rsa_idp_keys()
    settings = _make_settings(
        owner_email="owner@example.com",
        admin_emails=frozenset({"secadmin@example.com"}),
    )
    idp = _FakeIdPSession(settings.oidc_issuer, settings.oidc_client_id, priv, jwk, alg="RS256")
    app, db, store, _ = _create_relay_app(tmp_path, settings, session=idp)
    client = app.test_client()

    # Open redirect rejected
    assert client.get("/api/v2/auth/oidc/start?cli_callback=https://evil.example/cb").status_code == 400

    # 1. Unknown Google user is rejected cleanly (403, strict invite-only)
    idp.next_claims = {
        "sub": "sub-stranger",
        "email": "stranger@gmail.com",
        "email_verified": True,
        "name": "Stranger",
    }
    start1 = client.get("/api/v2/auth/oidc/start")
    assert start1.status_code == 302
    assert "code_challenge_method=S256" in start1.headers["Location"]
    cb1 = idp.simulate_authorize_redirect(start1.headers["Location"])
    res1 = client.get(f"/api/v2/auth/oidc/callback?{cb1}")
    assert res1.status_code == 403
    assert store.get_principal_auth_by_identifier("stranger@gmail.com") is None

    # 2. Unverified email is rejected even if in SINDUK_OWNER_EMAIL / pre-invited
    idp.next_claims = {
        "sub": "sub-owner",
        "email": "owner@example.com",
        "email_verified": False,
        "name": "Owner",
    }
    start2 = client.get("/api/v2/auth/oidc/start")
    cb2 = idp.simulate_authorize_redirect(start2.headers["Location"])
    assert client.get(f"/api/v2/auth/oidc/callback?{cb2}").status_code == 403

    # 3. SINDUK_OWNER_EMAIL with email_verified=True creates/binds owner & redirects to /admin?oidc_code=...
    idp.next_claims = {
        "sub": "sub-owner",
        "email": "owner@example.com",
        "email_verified": True,
        "name": "Alice Owner",
    }
    start3 = client.get("/api/v2/auth/oidc/start")
    cb3 = idp.simulate_authorize_redirect(start3.headers["Location"])
    res3 = client.get(f"/api/v2/auth/oidc/callback?{cb3}")
    assert res3.status_code == 302
    loc3 = urllib.parse.urlparse(res3.headers["Location"])
    assert loc3.path == "/admin"
    ex_code = urllib.parse.parse_qs(loc3.query)["oidc_code"][0]
    assert idp.last_token_form is not None and "code_verifier" in idp.last_token_form

    # Exchange single-use code for short-lived bearer token
    ex_resp = client.post("/api/v2/auth/oidc/exchange", json={"code": ex_code})
    assert ex_resp.status_code == 200
    owner_tok = ex_resp.get_json()["token"]
    assert ex_resp.get_json()["principal"]["org_role"] == "owner"
    # Second exchange with same single-use code fails
    assert client.post("/api/v2/auth/oidc/exchange", json={"code": ex_code}).status_code == 400

    # 4. Pre-invited member without static token logs in & binds immutable (idp_issuer, idp_subject)
    inv_resp = client.post(
        "/api/v2/org/principals",
        headers={"Authorization": f"Bearer {owner_tok}"},
        json={
            "name": "Invited Dev",
            "kind": "person",
            "org_role": "member",
            "email": "dev@example.com",
            "issue_token": False,
        },
    )
    assert inv_resp.status_code == 201
    dev_id = inv_resp.get_json()["principal"]["id"]

    idp.next_claims = {"sub": "sub-dev-1", "email": "dev@example.com", "email_verified": True, "name": "Dev"}
    cb4 = idp.simulate_authorize_redirect(client.get("/api/v2/auth/oidc/start").headers["Location"])
    res4 = client.get(f"/api/v2/auth/oidc/callback?{cb4}")
    assert res4.status_code == 302

    listed = client.get("/api/v2/org/principals", headers={"Authorization": f"Bearer {owner_tok}"}).get_json()[
        "principals"
    ]
    dev_row = next(p for p in listed if p["id"] == dev_id)
    assert dev_row["idp_issuer"] == "https://accounts.google.com"
    assert dev_row["idp_subject"] == "sub-dev-1"

    # Even if IdP later reports a renamed email for the same (iss, sub), maps to dev_id seamlessly
    idp.next_claims = {"sub": "sub-dev-1", "email": "dev-new@example.com", "email_verified": True, "name": "Dev"}
    cb5 = idp.simulate_authorize_redirect(client.get("/api/v2/auth/oidc/start").headers["Location"])
    res5 = client.get(f"/api/v2/auth/oidc/callback?{cb5}")
    assert res5.status_code == 302
    ex5 = client.post(
        "/api/v2/auth/oidc/exchange",
        json={"code": urllib.parse.parse_qs(urllib.parse.urlparse(res5.headers["Location"]).query)["oidc_code"][0]},
    ).get_json()
    assert ex5["principal"]["id"] == dev_id

    # Different Google subject attempting to impersonate owner@example.com is blocked
    idp.next_claims = {"sub": "sub-attacker", "email": "owner@example.com", "email_verified": True, "name": "Attacker"}
    cb6 = idp.simulate_authorize_redirect(client.get("/api/v2/auth/oidc/start").headers["Location"])
    assert client.get(f"/api/v2/auth/oidc/callback?{cb6}").status_code == 403

    # Deactivating dev_id blocks subsequent OIDC logins
    offboard_res = client.post(
        f"/api/v2/org/principals/{dev_id}/offboard",
        headers={"Authorization": f"Bearer {owner_tok}"},
    )
    assert offboard_res.status_code == 200
    idp.next_claims = {"sub": "sub-dev-1", "email": "dev-new@example.com", "email_verified": True, "name": "Dev"}
    cb7 = idp.simulate_authorize_redirect(client.get("/api/v2/auth/oidc/start").headers["Location"])
    assert client.get(f"/api/v2/auth/oidc/callback?{cb7}").status_code == 403

    # Allowlisted SINDUK_ADMIN_EMAILS auto-provisions as org_admin on first verified sign-in
    idp.next_claims = {
        "sub": "sub-secadmin",
        "email": "secadmin@example.com",
        "email_verified": True,
        "name": "Sec Admin",
    }
    cb8 = idp.simulate_authorize_redirect(client.get("/api/v2/auth/oidc/start").headers["Location"])
    res8 = client.get(f"/api/v2/auth/oidc/callback?{cb8}")
    assert res8.status_code == 302
    ex8 = client.post(
        "/api/v2/auth/oidc/exchange",
        json={"code": urllib.parse.parse_qs(urllib.parse.urlparse(res8.headers["Location"]).query)["oidc_code"][0]},
    ).get_json()
    assert ex8["principal"]["org_role"] == "org_admin"


def test_cli_org_bootstrap_login_sso_device_and_logout(tmp_path, monkeypatch):
    runner = CliRunner()
    db_file = tmp_path / "cli_auth.db"
    cli_owner_phrase = secrets.token_hex(12)
    alice_phrase = secrets.token_hex(12)

    # 1. `sinduk org bootstrap --email --password --no-token`
    boot = runner.invoke(
        cli,
        [
            "org",
            "bootstrap",
            "--db",
            str(db_file),
            "--name",
            "CLI Owner",
            "--email",
            "cli-owner@example.com",
            "--password",
            cli_owner_phrase,
            "--no-token",
        ],
    )
    assert boot.exit_code == 0, boot.output
    assert "cli-owner@example.com" in boot.output
    assert "Bearer token" not in boot.output

    # Start live WSGI server with OIDC + Password enabled
    priv, jwk = _make_rsa_idp_keys()
    settings = _make_settings(
        owner_email="cli-owner@example.com",
        oidc_issuer="https://accounts.google.com",
    )
    idp = _FakeIdPSession(settings.oidc_issuer, settings.oidc_client_id, priv, jwk, alg="RS256")
    db = SyncServerDB(db_path=str(db_file))
    from flask import Flask

    live_app = Flask("sinduk-live-cli-test")
    oidc_client = OIDCClient(settings, session=idp)  # type: ignore[arg-type]
    register_v2_routes(live_app, db, auth_settings=settings, oidc_client=oidc_client)

    httpd = make_server("127.0.0.1", 0, live_app)
    port = httpd.server_address[1]
    base_url = f"http://127.0.0.1:{port}"
    srv_thread = threading.Thread(target=httpd.serve_forever, daemon=True)
    srv_thread.start()

    try:
        # 2. Password login via `sinduk login`
        res_pw = runner.invoke(
            cli,
            [
                "login",
                "--server",
                base_url,
                "--email",
                "cli-owner@example.com",
                "--password",
                cli_owner_phrase,
            ],
        )
        assert res_pw.exit_code == 0, res_pw.output
        assert "via password" in res_pw.output
        cfg = sync_client.get_sync_config()
        assert cfg["server_url"] == base_url
        pw_tok = cfg["token"]
        assert pw_tok.startswith("sinduk_tok_")
        assert (os.stat(sync_client.SYNC_CONFIG_PATH).st_mode & 0o777) == 0o600

        # 3. `sinduk org add-principal`, `set-password`, `bind-email`
        add_res = runner.invoke(
            cli,
            [
                "org",
                "add-principal",
                "--server",
                base_url,
                "--token",
                pw_tok,
                "--name",
                "Alice",
                "--email",
                "alice@example.com",
                "--no-token",
            ],
        )
        assert add_res.exit_code == 0, add_res.output
        alice_id = add_res.output.split("(")[1].split(")")[0]

        sp_res = runner.invoke(
            cli,
            ["org", "set-password", alice_id, "--password", alice_phrase, "--server", base_url, "--token", pw_tok],
        )
        assert sp_res.exit_code == 0, sp_res.output

        be_res = runner.invoke(
            cli,
            ["org", "bind-email", alice_id, "alice2@example.com", "--server", base_url, "--token", pw_tok],
        )
        assert be_res.exit_code == 0, be_res.output
        assert "alice2@example.com" in be_res.output

        # 4. `sinduk logout` revokes token on relay and removes token from local config
        out_res = runner.invoke(cli, ["logout"])
        assert out_res.exit_code == 0, out_res.output
        assert "token" not in sync_client.get_sync_config()
        verify_res = requests.get(
            f"{base_url}/api/v2/auth/verify",
            headers={"Authorization": f"Bearer {pw_tok}"},
            timeout=5,
        )
        assert verify_res.status_code == 401

        # 5. `sinduk login --sso` browser loopback flow
        idp.next_claims = {
            "sub": "sub-cli-alice",
            "email": "alice2@example.com",
            "email_verified": True,
            "name": "Alice Two",
        }

        def _fake_browser_open(url: str) -> bool:
            def _drive():
                r1 = requests.get(url, allow_redirects=False, timeout=5)
                cb_qs = idp.simulate_authorize_redirect(r1.headers["Location"])
                r2 = requests.get(f"{base_url}/api/v2/auth/oidc/callback?{cb_qs}", allow_redirects=False, timeout=5)
                # Forward relay redirect to CLI's loopback callback
                requests.get(r2.headers["Location"], timeout=5)

            threading.Thread(target=_drive, daemon=True).start()
            return True

        monkeypatch.setattr("sinduk.commands.login.webbrowser.open", _fake_browser_open)
        sso_res = runner.invoke(cli, ["login", "--server", base_url, "--sso", "--timeout", "10"])
        assert sso_res.exit_code == 0, sso_res.output
        assert "via oidc" in sso_res.output
        sso_tok = sync_client.get_sync_config()["token"]
        me = requests.get(
            f"{base_url}/api/v2/auth/verify", headers={"Authorization": f"Bearer {sso_tok}"}, timeout=5
        ).json()
        assert me["principal_id"] == alice_id
        assert me["auth_method"] == "oidc"

        # 6. `sinduk login --sso --device` device-code flow
        idp.next_claims = {
            "sub": "sub-cli-owner",
            "email": "cli-owner@example.com",
            "email_verified": True,
            "name": "CLI Owner",
        }

        def _approve_device_later():
            time.sleep(0.25)
            # Find pending user_code from relay DB
            with sqlite3.connect(str(db_file)) as conn:
                row = conn.execute(
                    "SELECT user_code FROM oidc_device_codes WHERE status = 'pending' ORDER BY created_at DESC LIMIT 1"
                ).fetchone()
            assert row is not None
            user_code = row[0]
            r1 = requests.get(
                f"{base_url}/api/v2/auth/oidc/start?user_code={user_code}", allow_redirects=False, timeout=5
            )
            cb_qs = idp.simulate_authorize_redirect(r1.headers["Location"])
            r2 = requests.get(f"{base_url}/api/v2/auth/oidc/callback?{cb_qs}", timeout=5)
            assert r2.status_code == 200

        threading.Thread(target=_approve_device_later, daemon=True).start()
        dev_res = runner.invoke(cli, ["login", "--server", base_url, "--sso", "--device", "--timeout", "10"])
        assert dev_res.exit_code == 0, dev_res.output
        assert "via oidc" in dev_res.output
        dev_tok = sync_client.get_sync_config()["token"]
        me_owner = requests.get(
            f"{base_url}/api/v2/auth/verify", headers={"Authorization": f"Bearer {dev_tok}"}, timeout=5
        ).json()
        assert me_owner["org_role"] == "owner"
        assert stat.S_IMODE(os.stat(sync_client.SYNC_CONFIG_PATH).st_mode) == 0o600
    finally:
        httpd.shutdown()
        httpd.server_close()


def test_login_and_auth_modules_import_without_flask(monkeypatch):
    blocked = {"flask", "flask_socketio", "boto3"}
    orig_import = __import__

    def _guard(name, globals=None, locals=None, fromlist=(), level=0):  # noqa: A002
        root = name.split(".", 1)[0]
        if root in blocked:
            raise ImportError(f"Blocked optional dependency in CLI test: {name}")
        return orig_import(name, globals, locals, fromlist, level)

    saved = {
        k: sys.modules.pop(k)
        for k in list(sys.modules)
        if k.split(".", 1)[0] in blocked or "sinduk.commands.login" in k or "sinduk.server_auth" in k
    }
    try:
        monkeypatch.setattr("builtins.__import__", _guard)
        import sinduk.commands.login as login_mod
        import sinduk.server_auth as auth_mod

        assert hasattr(login_mod, "login")
        assert hasattr(login_mod, "logout")
        assert hasattr(auth_mod, "hash_password")
    finally:
        sys.modules.update(saved)
