"""Tests for Phase 5 issues #116 and #117:
- #116: Local Web UI request inbox (approve by signing from 127.0.0.1)
- #117: End-to-end offboarding flow (immediate relay cut-off + pending removal tracking + rotation)
"""

import base64
import os
from cryptography.fernet import Fernet
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ed25519, x25519
import pytest

import sinduk.store as store_mod
from sinduk.core.identity import _b64u_encode, derive_user_id, encode_sinduk_id
from sinduk.server import SyncServerDB, create_sync_server_app
from sinduk.server_storage import SQLiteMetaStore
from sinduk.vault import VaultManager, set_user_identity
from sinduk.web.app import create_app


@pytest.fixture
def local_web_env(tmp_path, monkeypatch):
    """Set up isolated SecretStore, VaultManager, and local Flask Web UI client."""
    config_dir = tmp_path / "sinduk"
    config_dir.mkdir(parents=True)

    db_file = str(config_dir / "sqlite3.db")
    salt_file = str(config_dir / "salt.bin")
    hash_file = str(config_dir / "password_hash.bin")

    monkeypatch.setattr(store_mod, "CONFIG_DIR", str(config_dir))
    monkeypatch.setattr(store_mod, "SALT_PATH", salt_file)
    monkeypatch.setattr(store_mod, "PASSWORD_HASH_PATH", hash_file)

    vaults_dir = str(config_dir / "vaults")
    monkeypatch.setattr("sinduk.vault.SINDUK_DIR", str(config_dir))
    monkeypatch.setattr("sinduk.vault.PACLI_DIR", str(config_dir))
    monkeypatch.setattr("sinduk.vault.VAULTS_DIR", vaults_dir)
    monkeypatch.setattr("sinduk.vault.REGISTRY_PATH", os.path.join(vaults_dir, "vault_registry.json"))
    monkeypatch.setattr("sinduk.vault.USER_IDENTITY_PATH", os.path.join(str(config_dir), "user_identity.json"))
    monkeypatch.setattr("sinduk.sync_client.SYNC_CONFIG_PATH", os.path.join(str(config_dir), "sync_config.json"))

    monkeypatch.setenv("SINDUK_MASTER_PASSWORD", "MasterPass123!")
    monkeypatch.setattr("sinduk.store.getpass", lambda prompt="": "MasterPass123!")

    store = store_mod.SecretStore(db_path=db_file)
    store.set_master_password()
    fernet = store.require_fernet()
    alice = set_user_identity("Alice", master_fernet=fernet)

    app, _socketio = create_app()
    client = app.test_client()
    headers = {"Host": "127.0.0.1:58371", "Origin": "http://127.0.0.1:58371"}
    login_res = client.post("/api/auth/login", headers=headers, json={"password": "MasterPass123!"})
    assert login_res.status_code == 200

    return {
        "tmp_path": tmp_path,
        "config_dir": config_dir,
        "store": store,
        "fernet": fernet,
        "alice": alice,
        "client": client,
        "headers": headers,
    }


def _make_bob_keys():
    bob_ed = ed25519.Ed25519PrivateKey.generate()
    bob_x = x25519.X25519PrivateKey.generate()
    ed_pk = bob_ed.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    x_pk = bob_x.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    sinduk_id = encode_sinduk_id(ed_pk, x_pk, "Bob")
    return {
        "sinduk_id": sinduk_id,
        "public_key": base64.urlsafe_b64encode(x_pk).decode("ascii"),
        "bob_x": bob_x,
        "user_id": derive_user_id(ed_pk),
        "signing_key": _b64u_encode(ed_pk),
    }


# ----------------------------------------------------------------------
# Issue #116: Local Web UI Request Inbox
# ----------------------------------------------------------------------


def test_local_web_ui_inbox_approve_add_and_reject(local_web_env):
    vm = VaultManager()
    fernet = local_web_env["fernet"]
    vm.create_project("app", envs=["prod"], master_fernet=fernet)
    vm.save_secret("app/prod", "API_KEY", "prod-val", "token", fernet)

    bob = _make_bob_keys()
    client = local_web_env["client"]
    headers = local_web_env["headers"]

    # Queue an add_member request in the local inbox
    create_res = client.post(
        "/api/vaults/app%2Fprod/inbox",
        headers=headers,
        json={"action": "add_member", "sinduk_id": bob["sinduk_id"], "role": "editor"},
    )
    assert create_res.status_code == 201, create_res.get_json()
    req = create_res.get_json()["request"]
    assert req["safety_code"]
    assert req["status"] == "pending"

    # List pending inbox items
    list_res = client.get("/api/vaults/app%2Fprod/inbox", headers=headers)
    assert list_res.status_code == 200
    assert len(list_res.get_json()["requests"]) == 1

    # Approve by signing from 127.0.0.1
    app_res = client.post(f"/api/vaults/app%2Fprod/inbox/{req['id']}/approve", headers=headers)
    assert app_res.status_code == 200, app_res.get_json()
    assert app_res.get_json()["request"]["status"] == "approved"

    members = vm.list_members("app/prod")
    assert any(m["user_id"] == req["subject_user_id"] and m["role"] == "editor" for m in members)

    # Queue another request and reject it
    rej_create = client.post(
        "/api/vaults/app%2Fprod/inbox",
        headers=headers,
        json={"action": "remove_member", "subject_user_id": req["subject_user_id"], "subject_name": "Bob"},
    )
    rej_id = rej_create.get_json()["request"]["id"]
    rej_res = client.post(f"/api/vaults/app%2Fprod/inbox/{rej_id}/reject", headers=headers)
    assert rej_res.status_code == 200
    assert rej_res.get_json()["request"]["status"] == "rejected"


# ----------------------------------------------------------------------
# Issue #117: End-to-End Offboarding Flow
# ----------------------------------------------------------------------


def test_end_to_end_offboarding_flow(local_web_env, tmp_path):
    """Runbook: org offboards Bob -> relay cut-off -> local removal + rotation -> relay status stays unproven."""
    # 1. Set up Relay v2 server with Owner and Bob
    srv_db = SyncServerDB(db_path=str(tmp_path / "relay.db"))
    srv_app = create_sync_server_app(db=srv_db)
    srv_client = srv_app.test_client()
    meta = SQLiteMetaStore(srv_db)
    meta.init_schema()
    owner = meta.bootstrap_owner("Owner", "owner-tok")
    owner_headers = {"Authorization": f"Bearer {owner['token']}"}

    bob_p = srv_client.post(
        "/api/v2/org/principals",
        headers=owner_headers,
        json={"name": "Bob", "kind": "person", "org_role": "member"},
    ).get_json()
    bob_id = bob_p["principal"]["id"]
    bob_headers = {"Authorization": f"Bearer {bob_p['token']}"}

    acl_dev_res = srv_client.post(
        "/api/v2/vaults/app%2Fdev/acl", headers=owner_headers, json={"principal_id": bob_id, "perm": "write"}
    )
    assert acl_dev_res.status_code == 200
    acl_prod_res = srv_client.post(
        "/api/v2/vaults/app%2Fprod/acl", headers=owner_headers, json={"principal_id": bob_id, "perm": "read"}
    )
    assert acl_prod_res.status_code == 200

    # 2. Set up local vaults app/dev and app/prod with Bob as member
    vm = VaultManager()
    fernet = local_web_env["fernet"]
    vm.create_project("app", envs=["dev", "prod"], master_fernet=fernet)
    bob_keys = _make_bob_keys()
    bob_fernet = Fernet(Fernet.generate_key())
    del bob_fernet  # only public key needed to add Bob

    for vname in ("app/dev", "app/prod"):
        vm.save_secret(vname, "SECRET", f"{vname}-val", "token", fernet)
        vm.add_member(
            vname,
            bob_keys["user_id"],
            "Bob",
            role="editor",
            master_fernet=fernet,
            target_public_key="x25519_pk_" + bob_keys["public_key"],
            target_signing_key=bob_keys["signing_key"],
        )

    key_dev_before = vm.get_raw_vault_key("app/dev", fernet)
    key_prod_before = vm.get_raw_vault_key("app/prod", fernet)

    # 3. Org admin triggers offboarding on Bob
    off_res = srv_client.post(f"/api/v2/org/principals/{bob_id}/offboard", headers=owner_headers)
    assert off_res.status_code == 200
    off_data = off_res.get_json()["offboarding"]
    assert off_data["status"] == "pending"
    assert len(off_data["vault_requests"]) == 2

    # Bob's relay token is immediately revoked
    assert srv_client.get("/api/v2/auth/verify", headers=bob_headers).status_code == 401

    # 4. Vault admin approves remove_member + rotation in local Web UI inbox for both vaults,
    #    then marks each relay vault_request resolved
    web_client = local_web_env["client"]
    web_headers = local_web_env["headers"]
    for vname in ("app/dev", "app/prod"):
        v_enc = vname.replace("/", "%2F")
        relay_reqs = srv_client.get(
            f"/api/v2/vaults/{v_enc}/requests?status=pending", headers=owner_headers
        ).get_json()["requests"]
        assert len(relay_reqs) == 1
        r_req = relay_reqs[0]

        local_q = web_client.post(
            f"/api/vaults/{v_enc}/inbox",
            headers=web_headers,
            json={
                "action": "remove_member",
                "subject_user_id": bob_keys["user_id"],
                "subject_name": "Bob",
            },
        ).get_json()["request"]
        app_res = web_client.post(f"/api/vaults/{v_enc}/inbox/{local_q['id']}/approve", headers=web_headers)
        assert app_res.status_code == 200
        assert app_res.get_json()["request"]["rotated"] is True

        res_relay = srv_client.post(
            f"/api/v2/vaults/{v_enc}/requests/{r_req['id']}/resolve",
            headers=owner_headers,
            json={"status": "approved"},
        )
        assert res_relay.status_code == 200

    # 5. Verify both vaults rotated keys, Bob is removed, and offboarding is now 'completed'
    vm_fresh = VaultManager()
    assert vm_fresh.get_raw_vault_key("app/dev", fernet) != key_dev_before
    assert vm_fresh.get_raw_vault_key("app/prod", fernet) != key_prod_before
    assert not any(m["user_id"] == bob_keys["user_id"] for m in vm_fresh.list_members("app/dev"))
    assert not any(m["user_id"] == bob_keys["user_id"] for m in vm_fresh.list_members("app/prod"))

    # Approving relay requests proves nothing (#153): neither vault was pushed, so there is no signed
    # removal on the relay, so offboarding stays pending until an admin explicitly forces it.
    final_off = srv_client.get("/api/v2/org/offboarding", headers=owner_headers).get_json()["offboarding"]
    assert final_off[0]["status"] == "pending"
    forced = srv_client.post(
        f"/api/v2/org/principals/{bob_id}/offboard/complete", headers=owner_headers, json={"force": True}
    )
    assert forced.get_json()["offboarding"]["status"] == "completed_unverified"


def test_inbox_and_relay_request_edge_cases_and_cli_offboard(local_web_env, tmp_path, monkeypatch):
    """Cover error branches in VaultManager inbox, web routes, Relay v2 requests, and `sinduk org offboard`."""
    from click.testing import CliRunner
    from sinduk.cli import cli

    vm = VaultManager()
    fernet = local_web_env["fernet"]
    vm.create_project("app", envs=["prod"], master_fernet=fernet)

    # VaultManager inbox validation & error branches
    with pytest.raises(ValueError, match="Unsupported request action"):
        vm.create_vault_request("app/prod", "invalid_action", "u1", "User 1")
    with pytest.raises(ValueError, match="not found"):
        vm.approve_vault_request("app/prod", "req_missing", fernet)
    with pytest.raises(ValueError, match="not found"):
        vm.reject_vault_request("app/prod", "req_missing")

    bob = _make_bob_keys()
    req = vm.create_vault_request("app/prod", "add_member", "", "", role="viewer", sinduk_id=bob["sinduk_id"])
    vm.approve_vault_request("app/prod", req["id"], fernet)
    with pytest.raises(ValueError, match="already 'approved'"):
        vm.approve_vault_request("app/prod", req["id"], fernet)

    all_reqs = vm.list_vault_requests("app/prod", status=None)
    assert len(all_reqs) == 1 and all_reqs[0]["status"] == "approved"

    # Web UI inbox error responses
    client = local_web_env["client"]
    headers = local_web_env["headers"]
    assert client.get("/api/vaults/missing_vault/inbox", headers=headers).status_code == 400
    assert client.post("/api/vaults/app%2Fprod/inbox", headers=headers, json={"action": "bad"}).status_code == 400
    assert client.post("/api/vaults/app%2Fprod/inbox/req_missing/approve", headers=headers).status_code == 400
    assert client.post("/api/vaults/app%2Fprod/inbox/req_missing/reject", headers=headers).status_code == 400

    # Relay v2 org requests & explicit vault_ids offboarding + `sinduk org offboard` CLI
    srv_db = SyncServerDB(db_path=str(tmp_path / "relay_edge.db"))
    srv_app = create_sync_server_app(db=srv_db)
    srv_client = srv_app.test_client()
    meta = SQLiteMetaStore(srv_db)
    meta.init_schema()
    owner = meta.bootstrap_owner("Owner", "owner-tok")
    owner_headers = {"Authorization": f"Bearer {owner['token']}"}

    bob_p = srv_client.post(
        "/api/v2/org/principals", headers=owner_headers, json={"name": "Bob", "kind": "person", "org_role": "member"}
    ).get_json()
    bob_id = bob_p["principal"]["id"]
    bob_headers = {"Authorization": f"Bearer {bob_p['token']}"}

    # Non-admin 403 on org requests and vault requests
    assert srv_client.post("/api/v2/org/requests", headers=bob_headers, json={}).status_code == 403
    assert srv_client.get("/api/v2/vaults/app%2Fprod/requests", headers=bob_headers).status_code == 403
    r_forbid = srv_client.post(
        "/api/v2/vaults/app%2Fprod/requests/req_1/resolve", headers=bob_headers, json={"status": "approved"}
    )
    assert r_forbid.status_code == 403

    # Admin creates org request + validation errors
    assert (
        srv_client.post("/api/v2/org/requests", headers=owner_headers, json={"vault_id": "app/prod"}).status_code == 400
    )
    r_bad_act = srv_client.post(
        "/api/v2/org/requests",
        headers=owner_headers,
        json={"vault_id": "app/prod", "action": "bad", "subject_user_id": bob_id, "subject_name": "Bob"},
    )
    assert r_bad_act.status_code == 400
    ok_req = srv_client.post(
        "/api/v2/org/requests",
        headers=owner_headers,
        json={
            "vault_id": "app/prod",
            "action": "add_member",
            "subject_user_id": bob_id,
            "subject_name": "Bob",
            "role": "editor",
            "sinduk_id": bob["sinduk_id"],
        },
    )
    assert ok_req.status_code == 201
    req_id = ok_req.get_json()["request"]["id"]

    # Resolve validation errors
    r_bad_stat = srv_client.post(
        f"/api/v2/vaults/app%2Fprod/requests/{req_id}/resolve", headers=owner_headers, json={"status": "bad"}
    )
    assert r_bad_stat.status_code == 400
    r_miss = srv_client.post(
        "/api/v2/vaults/app%2Fprod/requests/vreq_missing/resolve",
        headers=owner_headers,
        json={"status": "approved"},
    )
    assert r_miss.status_code == 404
    assert len(srv_client.get("/api/v2/vaults/app%2Fprod/requests", headers=owner_headers).get_json()["requests"]) == 1

    # Invalid vault_ids in offboard returns 400
    r_bad_off = srv_client.post(
        f"/api/v2/org/principals/{bob_id}/offboard", headers=owner_headers, json={"vault_ids": ["../bad"]}
    )
    assert r_bad_off.status_code == 400

    # CLI `sinduk org offboard`
    class _FakeResp:
        status_code = 200

        def json(self):
            return {"offboarding": {"status": "pending", "vault_requests": ["vreq_1"]}}

    monkeypatch.setattr("sinduk.commands.org.requests.post", lambda *a, **kw: _FakeResp())
    cli_res = CliRunner().invoke(
        cli,
        [
            "org",
            "offboard",
            bob_id,
            "--vaults",
            "app/prod",
            "--server",
            "https://relay.example.com",
            "--token",
            owner["token"],
        ],
    )
    assert cli_res.exit_code == 0, cli_res.output
    assert "pending_vault_requests=1" in cli_res.output
