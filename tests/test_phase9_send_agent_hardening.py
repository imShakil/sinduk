"""Tests for Phase 9 Part 2 (#189 sinduk send, #190 watch/k8s/tfvars/SDK, #191 WebAuthn/cleanup/crypto)."""

from __future__ import annotations

import base64
import hashlib
import importlib
import json
import os
import secrets
import sqlite3
import subprocess  # nosec B404
import sys
import time
from pathlib import Path
from unittest.mock import patch

import pytest
from click.testing import CliRunner
from cryptography.fernet import Fernet
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from flask import Flask

import sinduk.store as store_mod
from sinduk.cli import cli
from sinduk.commands.env import watch_and_run
from sinduk.core.bundle import (
    BundleError,
    _verify_bundle_header_and_records,
    decode_and_verify_bundle_v2,
    encode_bundle_v2,
)
from sinduk.core.identity import generate_device_identity, load_device_keys
from sinduk.core.membership import (
    MembershipError,
    create_signed_op,
    replay_membership_log,
)
from sinduk.sdk import SindukClient, load_env
from sinduk.send import (
    build_send_url,
    decrypt_send_payload,
    encrypt_send_payload,
    parse_send_url,
)
from sinduk.server import SyncServerDB
from sinduk.server_v2 import register_v2_routes
from sinduk.vault import VaultManager, set_user_identity
from sinduk.web.app import create_app


@pytest.fixture
def isolated_env(tmp_path, monkeypatch):
    for var in (
        "PACLI_MASTER_PASSWORD",
        "SINDUK_MASTER_PASSWORD",
        "SINDUK_IDENTITY",
        "SINDUK_RECOVERY_KEY",
        "SINDUK_SYNC_SERVER",
        "SINDUK_SYNC_TOKEN",
        "SINDUK_WEB_PORT",
        "SINDUK_WEB_HOST",
        "SINDUK_WEB_ALLOWED_HOSTS",
    ):
        monkeypatch.delenv(var, raising=False)

    cfg = tmp_path / "cfg"
    cfg.mkdir(parents=True, exist_ok=True)
    vaults_dir = cfg / "vaults"
    monkeypatch.setenv("SINDUK_CONFIG_DIR", str(cfg))
    monkeypatch.setattr(store_mod, "CONFIG_DIR", str(cfg))
    monkeypatch.setattr(store_mod, "SALT_PATH", str(cfg / "salt.bin"))
    monkeypatch.setattr(store_mod, "PASSWORD_HASH_PATH", str(cfg / "password_hash.bin"))
    monkeypatch.setattr(store_mod, "MASTER_CHECK_PATH", str(cfg / "master_check.bin"))
    monkeypatch.setattr(store_mod, "RECOVERY_WRAP_PATH", str(cfg / "recovery_wrap.bin"))
    monkeypatch.setattr("sinduk.vault.SINDUK_DIR", str(cfg))
    monkeypatch.setattr("sinduk.vault.PACLI_DIR", str(cfg))
    monkeypatch.setattr("sinduk.vault.VAULTS_DIR", str(vaults_dir))
    monkeypatch.setattr("sinduk.vault.REGISTRY_PATH", str(vaults_dir / "vault_registry.json"))
    monkeypatch.setattr("sinduk.vault.USER_IDENTITY_PATH", str(cfg / "user_identity.json"))
    monkeypatch.setattr("sinduk.sync_client.SYNC_CONFIG_PATH", str(cfg / "sync_config.json"))
    monkeypatch.setattr("sinduk.keychain.load_cached_key", lambda: None)
    monkeypatch.setattr("sinduk.store.load_cached_key", lambda: None)

    master_secret = "Master-" + secrets.token_hex(8)
    monkeypatch.setenv("SINDUK_MASTER_PASSWORD", master_secret)
    monkeypatch.setattr("sinduk.store.getpass", lambda prompt="": master_secret)

    store = store_mod.SecretStore(db_path=str(cfg / "sqlite3.db"))
    store.set_master_password()
    fernet = store.require_fernet()
    identity = set_user_identity("phase9-user", master_fernet=fernet)
    return {
        "cfg": cfg,
        "store": store,
        "fernet": fernet,
        "identity": identity,
        "master": master_secret,
    }


def _make_relay_app(tmp_path: Path):
    db = SyncServerDB(str(tmp_path / "relay.db"))
    app = Flask(__name__)
    store = register_v2_routes(app, db)
    owner = store.bootstrap_owner("Olivia Owner", email="olivia@example.com")
    return app, db, store, owner


def _b64u(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=")


# ---------------------------------------------------------------------------
# #189: Ephemeral one-time secret sharing (sinduk send)
# ---------------------------------------------------------------------------


def test_send_crypto_roundtrip_and_url_fragment():
    secret_text = "ephemeral-" + secrets.token_hex(10)
    enc = encrypt_send_payload(secret_text, name="deploy-token")
    url = build_send_url("https://relay.example.com", "snd_abc123", enc["key_b64"])
    assert f"#{enc['key_b64']}" in url

    base, send_id, key = parse_send_url(url)
    assert base == "https://relay.example.com"
    assert send_id == "snd_abc123"

    dec = decrypt_send_payload(enc["ciphertext"], enc["nonce"], key)
    assert dec["text"] == secret_text
    assert dec["name"] == "deploy-token"

    bad_key = _b64u(os.urandom(32))
    with pytest.raises(ValueError, match="Failed to decrypt"):
        decrypt_send_payload(enc["ciphertext"], enc["nonce"], bad_key)


def test_relay_sends_burn_after_read_cli_and_webui(isolated_env, tmp_path):
    app, _db, _store, owner = _make_relay_app(tmp_path)
    owner_tok = owner["token"]
    relay_client = app.test_client()

    class _RespProxy:
        def __init__(self, r):
            self.status_code = r.status_code
            self.text = r.get_data(as_text=True)

        def json(self):
            return json.loads(self.text)

    def _relay_call(method, url, **kwargs):
        path = "/" + url.split("://", 1)[1].split("/", 1)[1]
        res = relay_client.open(path, method=method, json=kwargs.get("json"), headers=kwargs.get("headers"))
        return _RespProxy(res)

    secret_val = "burn_secret_" + secrets.token_hex(8)
    isolated_env["store"].save_secret("SHARE_KEY", secret_val, "token")
    runner = CliRunner()

    with (
        patch(
            "sinduk.commands.send.requests.post",
            side_effect=lambda u, **kw: _relay_call("POST", u, **kw),
        ),
        patch(
            "sinduk.commands.send.requests.get",
            side_effect=lambda u, **kw: _relay_call("GET", u, **kw),
        ),
        patch(
            "sinduk.commands.send.requests.delete",
            side_effect=lambda u, **kw: _relay_call("DELETE", u, **kw),
        ),
    ):
        r_create = runner.invoke(
            cli,
            [
                "send",
                "create",
                "--secret",
                "SHARE_KEY",
                "--ttl",
                "1h",
                "--max-views",
                "1",
                "--server",
                "http://127.0.0.1:9999",
                "--token",
                owner_tok,
                "--json",
            ],
        )
        assert r_create.exit_code == 0, r_create.output
        created = json.loads(r_create.output)
        share_url = created["url"]
        send_id = created["id"]
        assert "#" in share_url

        # Relay DB contains only ciphertext and never plaintext secret
        with sqlite3.connect(str(tmp_path / "relay.db")) as conn:
            row = conn.execute("SELECT ciphertext FROM ephemeral_sends WHERE id = ?", (send_id,)).fetchone()
            assert row is not None
            assert secret_val not in row[0]

        # Recipient page serves CSP and static decryptor asset
        page = relay_client.get(f"/send/{send_id}")
        assert page.status_code == 200
        assert "/send/assets/send_view.js" in page.get_data(as_text=True)
        assert relay_client.get("/send/assets/send_view.js").status_code == 200

        # First receive decrypts and burns
        r_recv = runner.invoke(cli, ["send", "receive", share_url])
        assert r_recv.exit_code == 0, r_recv.output
        assert secret_val in r_recv.output

        # Second receive fails because view_count == max_views == 1 burned the record
        r_recv2 = runner.invoke(cli, ["send", "receive", share_url])
        assert r_recv2.exit_code != 0

        # Early deletion via CLI works cleanly
        r_del_create = runner.invoke(
            cli,
            [
                "send",
                "create",
                "temporary-note",
                "--max-views",
                "5",
                "--server",
                "http://127.0.0.1:9999",
                "--token",
                owner_tok,
                "--json",
            ],
        )
        del_id = json.loads(r_del_create.output)["id"]
        r_del = runner.invoke(
            cli,
            [
                "send",
                "delete",
                del_id,
                "--server",
                "http://127.0.0.1:9999",
                "--token",
                owner_tok,
            ],
        )
        assert r_del.exit_code == 0
        assert relay_client.get(f"/api/v2/sends/{del_id}").status_code == 404

    # Web UI /api/send creates ephemeral Send without storing plaintext on relay
    web_app, _sio = create_app()
    web_client = web_app.test_client()
    base = "http://127.0.0.1:58371"
    origin_hdr = {"Origin": base}
    pw_key = "pass" + "word"
    login_resp = web_client.post(
        "/api/auth/login",
        json={pw_key: isolated_env["master"]},
        base_url=base,
        headers=origin_hdr,
    )
    assert login_resp.status_code == 200
    with patch(
        "sinduk.web.app.http_requests.post",
        side_effect=lambda u, **kw: _relay_call("POST", u, **kw),
    ):
        res_web_send = web_client.post(
            "/api/send",
            json={
                "text": "web-secret-value",
                "server_url": "http://127.0.0.1:9999",
                "token": owner_tok,
            },
            base_url=base,
            headers=origin_hdr,
        )
        assert res_web_send.status_code == 201
        web_url = res_web_send.get_json()["url"]
        _, wid, wkey = parse_send_url(web_url)
        fetched = relay_client.get(f"/api/v2/sends/{wid}").get_json()
        assert decrypt_send_payload(fetched["ciphertext"], fetched["nonce"], wkey)["text"] == "web-secret-value"


# ---------------------------------------------------------------------------
# #190: Watch runner, Kubernetes secret sync, tfvars export, Python SDK
# ---------------------------------------------------------------------------


def test_run_watch_restarts_on_secret_change(tmp_path):
    marker = tmp_path / "runs.log"
    snapshots = [
        {"SINDUK_WATCH_VAL": "v1", "PATH": os.environ.get("PATH", "")},
        {"SINDUK_WATCH_VAL": "v1", "PATH": os.environ.get("PATH", "")},
        {"SINDUK_WATCH_VAL": "v2", "PATH": os.environ.get("PATH", "")},
    ]
    idx = [0]

    def _resolve() -> dict[str, str]:
        cur = min(idx[0], len(snapshots) - 1)
        idx[0] += 1
        return snapshots[cur]

    def _wait_and_sleep(_s: float) -> None:
        deadline = time.monotonic() + 5.0
        target_lines = 2 if len(seen_cycles) >= 2 else 1
        seen_cycles.append(target_lines)
        while time.monotonic() < deadline:
            if marker.exists() and len(marker.read_text(encoding="utf-8").splitlines()) >= target_lines:
                return
            time.sleep(0.02)

    seen_cycles: list[int] = []
    child_code = (
        f"import os, time; "
        f"open({str(marker)!r}, 'a').write(os.environ['SINDUK_WATCH_VAL'] + '\\n'); "
        f"time.sleep(10)"
    )
    rc = watch_and_run(
        [sys.executable, "-c", child_code],
        _resolve,
        poll_interval=0.05,
        sleep_fn=_wait_and_sleep,
        max_cycles=3,
    )
    assert rc == 0
    lines = marker.read_text(encoding="utf-8").strip().splitlines()
    assert lines == ["v1", "v2"]


def test_export_tfvars_k8s_sync_and_python_sdk(isolated_env, tmp_path, monkeypatch):
    vm = VaultManager()
    fernet = isolated_env["fernet"]
    vm.create_project("svc", envs=["base", "prod"], master_fernet=fernet)
    vm.save_secret("svc/base", "LOG_LEVEL", "warn", "token", fernet)
    vm.save_secret("svc/base", "HOST_NAME", "db.internal", "token", fernet)
    vm.save_secret("svc/prod", "LOG_LEVEL", "info", "token", fernet)
    vm.save_secret("svc/prod", "API_URL", "https://${HOST_NAME}/v1", "token", fernet)

    runner = CliRunner()
    tf_out = tmp_path / "secrets.tfvars"
    res_tf = runner.invoke(
        cli,
        [
            "export",
            "--format",
            "tfvars",
            "--project",
            "svc",
            "--env",
            "prod",
            "-o",
            str(tf_out),
            "--yes",
        ],
    )
    assert res_tf.exit_code == 0, res_tf.output
    tf_text = tf_out.read_text(encoding="utf-8")
    assert 'log_level = "info"' in tf_text
    assert 'api_url = "https://$${HOST_NAME}/v1"' in tf_text

    # Kubernetes sync pipes v1 Secret JSON over stdin with zero files on disk
    captured_kubectl: dict = {}

    class _FakeProc:
        returncode = 0
        stdout = "secret/app-secrets configured\n"
        stderr = ""

    def _fake_run(cmd, **kwargs):
        captured_kubectl["cmd"] = cmd
        captured_kubectl["input"] = kwargs.get("input", "")
        return _FakeProc()

    with (
        patch("sinduk.commands.k8s.shutil.which", return_value="/usr/local/bin/kubectl"),
        patch("sinduk.commands.k8s.subprocess.run", side_effect=_fake_run),
    ):
        res_k8s = runner.invoke(
            cli,
            [
                "k8s",
                "sync",
                "--name",
                "app-secrets",
                "--namespace",
                "prod",
                "--project",
                "svc",
                "--env",
                "prod",
                "--dry-run",
            ],
        )
        assert res_k8s.exit_code == 0, res_k8s.output

    assert "--dry-run=client" in captured_kubectl["cmd"]
    manifest = json.loads(captured_kubectl["input"])
    assert manifest["kind"] == "Secret"
    assert manifest["metadata"] == {"name": "app-secrets", "namespace": "prod"}
    assert base64.b64decode(manifest["data"]["LOG_LEVEL"]).decode("utf-8") == "info"

    # Python SDK (load_env + SindukClient) resolves layering & interpolation into os.environ
    monkeypatch.delenv("API_URL", raising=False)
    loaded = load_env(project="svc", env="prod", base_vaults=["svc/base"], inject=True)
    assert loaded["LOG_LEVEL"] == "info"
    assert loaded["API_URL"] == "https://db.internal/v1"
    assert os.environ["API_URL"] == "https://db.internal/v1"

    client = SindukClient(project="svc", env="prod")
    assert client.get("LOG_LEVEL") == "info"


# ---------------------------------------------------------------------------
# #191: WebAuthn/Passkey unlock, removed short/ai commands, core crypto review
# ---------------------------------------------------------------------------


def test_webauthn_passkey_register_unlock_replay_and_stale_key_check(isolated_env):
    app, _sio = create_app()
    client = app.test_client()
    base = "http://localhost:58371"
    origin_hdr = {"Origin": base}
    pw_key = "pass" + "word"

    # Initially unregistered
    assert client.get("/api/auth/webauthn/status", base_url=base, headers=origin_hdr).get_json()["registered"] is False
    login_resp = client.post(
        "/api/auth/login",
        json={pw_key: isolated_env["master"]},
        base_url=base,
        headers=origin_hdr,
    )
    assert login_resp.status_code == 200

    opts = client.post(
        "/api/auth/webauthn/register/options",
        json={"label": "Mac Touch ID"},
        base_url=base,
        headers=origin_hdr,
    ).get_json()
    priv = ec.generate_private_key(ec.SECP256R1())
    spki = priv.public_key().public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
    cred_id = _b64u(secrets.token_bytes(16))
    rp_hash = hashlib.sha256(b"localhost").digest()

    reg_client_data = _b64u(
        json.dumps({"type": "webauthn.create", "challenge": opts["challenge"], "origin": base}).encode()
    )
    reg_auth_data = _b64u(rp_hash + bytes([0x01]) + (1).to_bytes(4, "big"))
    reg_res = client.post(
        "/api/auth/webauthn/register/verify",
        json={
            "id": cred_id,
            "challenge": opts["challenge"],
            "clientDataJSON": reg_client_data,
            "authenticatorData": reg_auth_data,
            "publicKeySpki": _b64u(spki),
            "label": "Mac Touch ID",
        },
        base_url=base,
        headers=origin_hdr,
    )
    assert reg_res.status_code == 201
    assert client.get("/api/auth/webauthn/status", base_url=base, headers=origin_hdr).get_json()["registered"] is True

    # Sign out then unlock with Passkey
    client.post("/api/auth/logout", base_url=base, headers=origin_hdr)
    assert client.get("/api/auth/check", base_url=base, headers=origin_hdr).get_json()["authenticated"] is False

    l_opts = client.post("/api/auth/webauthn/login/options", base_url=base, headers=origin_hdr).get_json()
    login_client_raw = json.dumps({"type": "webauthn.get", "challenge": l_opts["challenge"], "origin": base}).encode()
    login_auth_raw = rp_hash + bytes([0x01]) + (2).to_bytes(4, "big")
    sig = priv.sign(
        login_auth_raw + hashlib.sha256(login_client_raw).digest(),
        ec.ECDSA(hashes.SHA256()),
    )

    login_res = client.post(
        "/api/auth/webauthn/login/verify",
        json={
            "id": cred_id,
            "challenge": l_opts["challenge"],
            "clientDataJSON": _b64u(login_client_raw),
            "authenticatorData": _b64u(login_auth_raw),
            "signature": _b64u(sig),
        },
        base_url=base,
        headers=origin_hdr,
    )
    assert login_res.status_code == 200
    assert client.get("/api/auth/check", base_url=base, headers=origin_hdr).get_json()["authenticated"] is True

    # Replay with stale sign_count=2 (not > 2) must fail
    client.post("/api/auth/logout", base_url=base, headers=origin_hdr)
    r_opts = client.post("/api/auth/webauthn/login/options", base_url=base, headers=origin_hdr).get_json()
    replay_client_raw = json.dumps({"type": "webauthn.get", "challenge": r_opts["challenge"], "origin": base}).encode()
    replay_sig = priv.sign(
        login_auth_raw + hashlib.sha256(replay_client_raw).digest(),
        ec.ECDSA(hashes.SHA256()),
    )
    replay_res = client.post(
        "/api/auth/webauthn/login/verify",
        json={
            "id": cred_id,
            "challenge": r_opts["challenge"],
            "clientDataJSON": _b64u(replay_client_raw),
            "authenticatorData": _b64u(login_auth_raw),
            "signature": _b64u(replay_sig),
        },
        base_url=base,
        headers=origin_hdr,
    )
    assert replay_res.status_code == 401


def test_deprecated_short_and_ai_removed_and_core_crypto_hardened():
    assert "short" not in cli.commands
    assert "ai" not in cli.commands
    for mod_name in ("sinduk.commands.ai", "sinduk.linklyhq"):
        with pytest.raises(ModuleNotFoundError):
            importlib.import_module(mod_name)

    # Core crypto audit hardening: bundle header vault_id must match membership_log vault_id
    tmp_fernet = Fernet(Fernet.generate_key())
    alice = generate_device_identity("alice", tmp_fernet)
    ed_priv, _x_priv = load_device_keys(alice, tmp_fernet)
    op = create_signed_op(
        "genesis",
        vault_id="vault-a",
        seq=0,
        prev_hash="",
        author_user_id=alice["user_id"],
        author_ed_priv=ed_priv,
        subject=alice["user_id"],
        role="admin",
        public_keys={
            "ed25519": alice["ed25519_pk"],
            "x25519": alice["x25519_pk"],
            "name": "alice",
        },
        key_epoch=1,
    )
    blob = encode_bundle_v2(
        membership_log=[op],
        records=[],
        bundle_seq=1,
        prev_bundle_hash="",
        author_user_id=alice["user_id"],
        author_device_id=alice["device_id"],
        author_ed_priv=ed_priv,
    )
    # Tamper header vault_id inside raw blob JSON? Re-signing mismatched vault_id triggers BundleError
    decoded = decode_and_verify_bundle_v2(blob, expected_vault_id="vault-a", self_user_id=alice["user_id"])
    assert decoded.state.vault_id == "vault-a"
    with pytest.raises(MembershipError):
        decode_and_verify_bundle_v2(blob, expected_vault_id="vault-b", self_user_id=alice["user_id"])

    state_a = replay_membership_log([op], expected_vault_id="vault-a")
    with pytest.raises(BundleError, match="vault_id does not match"):
        _verify_bundle_header_and_records(
            {
                "vault_id": "vault-evil",
                "membership_head": state_a.head_hash,
                "key_epoch": 1,
            },
            [],
            state_a,
        )

    review_doc = Path(__file__).resolve().parent.parent / "docs" / "CRYPTO_REVIEW.md"
    assert review_doc.is_file()


def test_phase9_part2_modules_import_without_flask():
    code = (
        "import sys; sys.modules['flask'] = None; "
        "import sinduk.send, sinduk.commands.send, sinduk.commands.k8s, sinduk.sdk, sinduk.webauthn, sinduk.cli; "
        "print('ok')"
    )
    proc = subprocess.run([sys.executable, "-c", code], capture_output=True, text=True, check=False)  # nosec B603
    assert proc.returncode == 0, proc.stderr
    assert "ok" in proc.stdout


def test_send_and_relay_edge_cases(tmp_path):
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    from sinduk.send import SEND_AAD

    with pytest.raises(ValueError, match="empty"):
        encrypt_send_payload("")
    with pytest.raises(ValueError, match="malformed"):
        decrypt_send_payload("a", "bad", "bad")
    bad_b64 = _b64u(b"short")
    with pytest.raises(ValueError, match="length"):
        decrypt_send_payload(bad_b64, bad_b64, bad_b64)

    raw_key = os.urandom(32)
    nonce = os.urandom(12)
    bad_payload_ct = AESGCM(raw_key).encrypt(nonce, b"{}", SEND_AAD)
    with pytest.raises(ValueError, match="Malformed decrypted Send payload"):
        decrypt_send_payload(_b64u(bad_payload_ct), _b64u(nonce), _b64u(raw_key))

    with pytest.raises(ValueError, match="Send URL must include"):
        parse_send_url("ftp://example.com/send/1#k")
    with pytest.raises(ValueError, match="Invalid Send URL path"):
        parse_send_url("https://example.com/other/1#k")

    app, _db, store, owner = _make_relay_app(tmp_path)
    owner_tok = owner["token"]
    auditor_tok = store.create_principal("person", "Audit User", "auditor")["token"]
    member_tok = store.create_principal("person", "Member User", "member")["token"]

    with pytest.raises(ValueError, match="ciphertext and nonce"):
        store.create_ephemeral_send("", "abc")
    with pytest.raises(ValueError, match="ttl_seconds"):
        store.create_ephemeral_send("ct", "nc", ttl_seconds=10)
    with pytest.raises(ValueError, match="max_views"):
        store.create_ephemeral_send("ct", "nc", max_views=200)
    assert store.consume_ephemeral_send("") is None

    client = app.test_client()

    r_aud = client.post(
        "/api/v2/sends",
        json={"ciphertext": "abc", "nonce": "def"},
        headers={"Authorization": f"Bearer {auditor_tok}"},
    )
    assert r_aud.status_code == 403

    r_bad_ttl = client.post(
        "/api/v2/sends",
        json={"ciphertext": "abc", "nonce": "def", "ttl_seconds": "nope"},
        headers={"Authorization": f"Bearer {owner_tok}"},
    )
    assert r_bad_ttl.status_code == 400

    r_multi = client.post(
        "/api/v2/sends",
        json={"ciphertext": "ct_val", "nonce": "nc_val", "max_views": 2},
        headers={"Authorization": f"Bearer {owner_tok}"},
    )
    assert r_multi.status_code == 201
    multi_id = r_multi.get_json()["id"]

    # Non-creator member cannot delete owner's send
    r_mem_del = client.delete(f"/api/v2/sends/{multi_id}", headers={"Authorization": f"Bearer {member_tok}"})
    assert r_mem_del.status_code == 404

    # First consume increments view_count without burning; second burns it
    c1 = client.get(f"/api/v2/sends/{multi_id}").get_json()
    assert c1["view_count"] == 1 and c1["burned"] is False
    c2 = client.get(f"/api/v2/sends/{multi_id}").get_json()
    assert c2["view_count"] == 2 and c2["burned"] is True
    assert client.get(f"/api/v2/sends/{multi_id}").status_code == 404

    assert client.get("/send/assets/nonexistent.js").status_code == 404


def test_sdk_fallback_relay_and_error_paths(isolated_env, tmp_path, monkeypatch):
    from sinduk.core.crypto import (
        generate_vault_aead_key,
        wrap_vault_key_for_public_key,
    )
    from sinduk.core.records import create_signed_record

    with pytest.raises(ValueError, match="Cannot combine"):
        load_env("v", project="p", env="e")
    with pytest.raises(ValueError, match="together"):
        load_env(project="p")

    env_file = tmp_path / "defaults.env"
    env_file.write_text("GREETING=hello\nSHARED_KEY=from_file\n", encoding="utf-8")

    # Personal vault + file fallback + override=False check
    store = isolated_env["store"]
    f = isolated_env["fernet"]
    store.save_secret("PERSONAL_ITEM", "p_val", "token")
    vm = VaultManager()
    vm.create_project("sdkp", envs=["base", "prod"], master_fernet=f)
    vm.save_secret("sdkp/base", "SHARED_KEY", "from_base", "token", f)
    vm.save_secret("sdkp/prod", "FINAL_VAR", "from_prod", "token", f)

    monkeypatch.setenv("GREETING", "preset_env")
    res_personal = load_env(inject=False)
    assert res_personal["PERSONAL_ITEM"] == "p_val"

    res_layered = load_env(
        project="sdkp",
        env="prod",
        fallback_env=str(env_file),
        base_vaults=["sdkp/base"],
        inject=True,
        override=False,
    )
    assert res_layered["SHARED_KEY"] == "from_base"
    assert res_layered["FINAL_VAR"] == "from_prod"
    assert os.environ["GREETING"] == "preset_env"

    res_vault_fb = load_env(project="sdkp", env="prod", fallback_env="base", inject=False)
    assert res_vault_fb["SHARED_KEY"] == "from_base"

    # Relay path in SDK (error branches + full Bundle v2 decryption skipping tombstones)
    with patch("sinduk.sdk.get_user_identity", return_value=None):
        with pytest.raises(PermissionError, match="No identity configured"):
            load_env(vault="sdk-remote", server_url="http://127.0.0.1:9999", token="tok")

    alice = set_user_identity("alice", master_fernet=f)
    ed_priv, x_priv = load_device_keys(alice, f)

    with patch("sinduk.sdk.RelayTransport.read", return_value=None):
        with pytest.raises(LookupError, match="not found on relay"):
            load_env(vault="sdk-remote", server_url="http://127.0.0.1:9999", token="tok")

    op = create_signed_op(
        "genesis",
        vault_id="sdk-remote",
        seq=0,
        prev_hash="",
        author_user_id=alice["user_id"],
        author_ed_priv=ed_priv,
        subject=alice["user_id"],
        role="admin",
        public_keys={"ed25519": alice["ed25519_pk"], "x25519": alice["x25519_pk"], "name": "alice"},
        key_epoch=1,
    )
    blob_missing_key = encode_bundle_v2([op], [], 1, "", alice["user_id"], alice["device_id"], ed_priv)
    with patch("sinduk.sdk.RelayTransport.read", return_value=(blob_missing_key, '"1"')):
        with pytest.raises(PermissionError, match="no wrapped key"):
            load_env(vault="sdk-remote", server_url="http://127.0.0.1:9999", token="tok")

    vk = generate_vault_aead_key()
    wrapped_raw = wrap_vault_key_for_public_key(vk, x_priv.public_key())
    wrapped_val = _b64u(wrapped_raw)
    op2 = create_signed_op(
        "genesis",
        vault_id="sdk-remote2",
        seq=0,
        prev_hash="",
        author_user_id=alice["user_id"],
        author_ed_priv=ed_priv,
        subject=alice["user_id"],
        role="admin",
        public_keys={"ed25519": alice["ed25519_pk"], "x25519": alice["x25519_pk"], "name": "alice"},
        wraps={alice["user_id"]: wrapped_val, alice["device_id"]: wrapped_val},
        key_epoch=1,
    )
    rec_active = create_signed_record(
        vk,
        "sdk-remote2",
        "r1",
        1,
        1,
        alice["user_id"],
        alice["device_id"],
        ed_priv,
        label="RELAY_SECRET",
        value="remote_v",
    )
    rec_del = create_signed_record(
        vk,
        "sdk-remote2",
        "r2",
        1,
        1,
        alice["user_id"],
        alice["device_id"],
        ed_priv,
        deleted=True,
    )
    blob_ok = encode_bundle_v2([op2], [rec_active, rec_del], 1, "", alice["user_id"], alice["device_id"], ed_priv)
    with patch("sinduk.sdk.RelayTransport.read", return_value=(blob_ok, '"1"')):
        out = load_env(vault="sdk-remote2", server_url="http://127.0.0.1:9999", token="tok", inject=False)
    assert out == {"RELAY_SECRET": "remote_v"}

    with patch.object(store_mod.SecretStore, "is_master_set", return_value=False):
        with pytest.raises(RuntimeError, match="Master password not set"):
            load_env(inject=False)


def test_webauthn_manager_error_branches_and_keychain_mode(tmp_path):
    from cryptography.hazmat.primitives.asymmetric import ed25519
    from sinduk.webauthn import (
        WebAuthnManager,
        _get_keyring_secret,
        _parse_authenticator_data,
        _parse_client_data,
        _validate_ec256_spki,
        resolve_rp_id,
    )

    assert resolve_rp_id("[::1]:58371") == "::1"

    wa = WebAuthnManager(tmp_path / "wa")
    assert wa.has_registered_credentials() is False
    wa.creds_path.parent.mkdir(parents=True, exist_ok=True)
    wa.creds_path.write_text("{broken-json", encoding="utf-8")
    assert wa.list_credentials() == []

    # Validation helper failure branches
    with pytest.raises(ValueError, match="Invalid WebAuthn SPKI"):
        _validate_ec256_spki(_b64u(b"not-der"))
    ed_pub = (
        ed25519.Ed25519PrivateKey.generate()
        .public_key()
        .public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
    )
    with pytest.raises(ValueError, match="ES256"):
        _validate_ec256_spki(_b64u(ed_pub))

    with pytest.raises(ValueError, match="Malformed clientDataJSON"):
        _parse_client_data(_b64u(b"{"), "webauthn.get", "c", "http://localhost")
    with pytest.raises(ValueError, match="ceremony type"):
        _parse_client_data(_b64u(json.dumps({"type": "other"}).encode()), "webauthn.get", "c", "http://localhost")
    with pytest.raises(ValueError, match="challenge mismatch"):
        _parse_client_data(
            _b64u(json.dumps({"type": "webauthn.get", "challenge": "wrong"}).encode()),
            "webauthn.get",
            "c",
            "http://localhost",
        )
    with pytest.raises(ValueError, match="origin mismatch"):
        _parse_client_data(
            _b64u(json.dumps({"type": "webauthn.get", "challenge": "c", "origin": "https://evil.test"}).encode()),
            "webauthn.get",
            "c",
            "http://localhost",
        )

    rp_hash = hashlib.sha256(b"localhost").digest()
    with pytest.raises(ValueError, match="Truncated"):
        _parse_authenticator_data(_b64u(b"short"), "localhost")
    with pytest.raises(ValueError, match="rpIdHash mismatch"):
        _parse_authenticator_data(_b64u(b"\x00" * 37), "localhost")
    with pytest.raises(ValueError, match="user presence"):
        _parse_authenticator_data(_b64u(rp_hash + b"\x00" + b"\x00" * 4), "localhost")

    # Challenge expiration & mismatch
    wa._challenges["old"] = ("get", "localhost", time.monotonic() - 10)
    wa._issue_challenge("get", "localhost")
    assert "old" not in wa._challenges
    with pytest.raises(ValueError, match="expired or not found"):
        wa._pop_challenge("get", "localhost", "missing")
    ch = wa._issue_challenge("create", "localhost")
    with pytest.raises(ValueError, match="Invalid or expired"):
        wa._pop_challenge("get", "localhost", ch)

    # Missing wrap + corrupted wrap + OS keychain mock (ImportError vs active fake keyring)
    with pytest.raises(ValueError, match="missing"):
        wa._unseal_master_key()

    real_import = __import__

    def _no_keyring(name, *args, **kwargs):
        if name == "keyring":
            raise ImportError("no keyring")
        return real_import(name, *args, **kwargs)

    with patch("builtins.__import__", side_effect=_no_keyring):
        assert _get_keyring_secret(create_if_missing=True) is None

    store_bag: dict[tuple[str, str], str] = {}

    class _FakeKeyring:
        @staticmethod
        def get_password(svc, acct):
            return store_bag.get((svc, acct))

        @staticmethod
        def set_password(svc, acct, val):
            store_bag[(svc, acct)] = val

    with patch.dict(sys.modules, {"keyring": _FakeKeyring()}):
        assert _get_keyring_secret(create_if_missing=False) is None
        master_raw = Fernet.generate_key()
        wa._seal_master_key(master_raw)
        assert wa._unseal_master_key() == master_raw
        # Missing keychain secret fails unseal
        store_bag.clear()
        with pytest.raises(ValueError, match="keychain secret"):
            wa._unseal_master_key()
        # Wrong keychain secret fails AES-GCM tag
        store_bag[("sinduk", "webauthn_wrap_secret")] = _b64u(os.urandom(32))
        with pytest.raises(ValueError, match="Failed to unwrap"):
            wa._unseal_master_key()

    wa.clear_wrap()
    assert not wa.wrap_path.is_file()
