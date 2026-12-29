"""Tests for Relay Admin Phase R1 (#227 / #228, #229): principal role/email/ID, org requests queue & UI."""

import hashlib
import secrets
import time

import pytest

from sinduk.server import SyncServerDB, create_sync_server_app
from sinduk.server_storage import SQLiteMetaStore


@pytest.fixture
def relay_ctx(tmp_path):
    db = SyncServerDB(db_path=str(tmp_path / "server.db"))
    app = create_sync_server_app(db=db)
    meta = SQLiteMetaStore(db)
    meta.init_schema()
    owner = meta.bootstrap_owner("Owner", "owner-tok")
    client = app.test_client()
    return client, meta, owner


def test_patch_principal_role_and_sinduk_user_id(relay_ctx):
    client, _meta, owner = relay_ctx
    owner_h = {"Authorization": f"Bearer {owner['token']}"}

    r_new = client.post(
        "/api/v2/org/principals",
        headers=owner_h,
        json={"name": "Alice", "kind": "person", "org_role": "member"},
    )
    assert r_new.status_code == 201
    alice = r_new.get_json()["principal"]

    # Bind sinduk_user_id and promote to org_admin in one PATCH
    r_patch = client.patch(
        f"/api/v2/org/principals/{alice['id']}",
        headers=owner_h,
        json={"org_role": "org_admin", "sinduk_user_id": "sdk_alice_001"},
    )
    assert r_patch.status_code == 200
    updated = r_patch.get_json()["principal"]
    assert updated["org_role"] == "org_admin"
    assert updated["sinduk_user_id"] == "sdk_alice_001"

    # Update sinduk_user_id alone
    r_sdk_only = client.patch(
        f"/api/v2/org/principals/{alice['id']}",
        headers=owner_h,
        json={"sinduk_user_id": "sdk_alice_002"},
    )
    assert r_sdk_only.status_code == 200
    assert r_sdk_only.get_json()["principal"]["sinduk_user_id"] == "sdk_alice_002"

    # Reject invalid sinduk_user_id prefix
    r_bad_sdk = client.patch(
        f"/api/v2/org/principals/{alice['id']}",
        headers=owner_h,
        json={"sinduk_user_id": "invalid_prefix"},
    )
    assert r_bad_sdk.status_code == 400

    # Empty body preserves existing 400 behavior
    r_empty = client.patch(f"/api/v2/org/principals/{alice['id']}", headers=owner_h, json={})
    assert r_empty.status_code == 400


def test_org_list_all_requests_and_role_gating(relay_ctx):
    client, meta, owner = relay_ctx
    owner_h = {"Authorization": f"Bearer {owner['token']}"}

    bob_res = client.post(
        "/api/v2/org/principals",
        headers=owner_h,
        json={"name": "Bob", "kind": "person", "org_role": "member"},
    )
    bob_h = {"Authorization": f"Bearer {bob_res.get_json()['token']}"}

    # Member cannot list org requests
    assert client.get("/api/v2/org/requests", headers=bob_h).status_code == 403

    # Create a vault request and a join request
    r_vreq = client.post(
        "/api/v2/org/requests",
        headers=owner_h,
        json={
            "vault_id": "app/prod",
            "action": "add_member",
            "subject_user_id": "sdk_carol",
            "subject_name": "Carol",
            "role": "editor",
        },
    )
    assert r_vreq.status_code == 201
    vreq_id = r_vreq.get_json()["request"]["id"]

    secret_plain = f"join_{secrets.token_hex(8)}"
    secret_hash = hashlib.sha256(secret_plain.encode("utf-8")).hexdigest()
    meta.create_invite(
        vault_id="app/prod",
        invite_id="inv_1",
        secret_hash=secret_hash,
        created_by=owner["principal"]["id"],
        expires_at=int(time.time()) + 3600,
    )
    meta.consume_invite_and_create_request(
        vault_id="app/prod",
        invite_id="inv_1",
        secret=secret_plain,
        requester_user_id="sdk_dan",
        requester_name="Dan",
        sinduk_id="sinduk_v1_dan",
        safety_code="1234",
    )

    r_all = client.get("/api/v2/org/requests?status=pending", headers=owner_h)
    assert r_all.status_code == 200
    data = r_all.get_json()
    assert len(data["vault_requests"]) == 1
    assert data["vault_requests"][0]["id"] == vreq_id
    assert len(data["join_requests"]) == 1
    assert data["join_requests"][0]["requester_name"] == "Dan"

    # Resolve vault request -> disappears from ?status=pending
    r_res = client.post(
        f"/api/v2/vaults/app/prod/requests/{vreq_id}/resolve",
        headers=owner_h,
        json={"status": "approved"},
    )
    assert r_res.status_code == 200
    pending_after = client.get("/api/v2/org/requests?status=pending", headers=owner_h).get_json()
    assert pending_after["vault_requests"] == []
    assert len(pending_after["join_requests"]) == 1


def test_device_issue_token_and_admin_console_r1_markup(relay_ctx):
    client, _meta, owner = relay_ctx
    owner_h = {"Authorization": f"Bearer {owner['token']}"}

    r_mem = client.post(
        "/api/v2/org/principals",
        headers=owner_h,
        json={"name": "Eve", "kind": "person", "org_role": "member"},
    )
    eve_id = r_mem.get_json()["principal"]["id"]

    r_dev = client.post(
        "/api/v2/org/devices",
        headers=owner_h,
        json={
            "device_id": "dev_eve_mac",
            "principal_id": eve_id,
            "fingerprint": "aa:bb:cc",
            "issue_token": True,
        },
    )
    assert r_dev.status_code == 201
    dev_tok = r_dev.get_json()["token"]
    assert client.get("/api/v2/auth/verify", headers={"Authorization": f"Bearer {dev_tok}"}).status_code == 200

    # Verify /admin HTML & relay_admin.js serve Phase R1 controls cleanly
    html = client.get("/admin").get_data(as_text=True)
    for marker in ('data-tab="requests"', 'id="requestsBody"', 'id="dIssueToken"', 'id="queueReqBtn"'):
        assert marker in html

    js = client.get("/admin/assets/relay_admin.js").get_data(as_text=True)
    for symbol in ("editPrincipalRole", "editPrincipalEmail", "resolveRelayRequest", "/api/v2/org/requests"):
        assert symbol in js
