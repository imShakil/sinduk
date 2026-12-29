"""Tests for Relay Admin Phase R2 (#230 / #231, #232): Vaults, Sends, Audit Filters & Webhook Ping."""

import base64
import hashlib
import json
import secrets
import struct
import time

import pytest
import requests as http_requests

from sinduk.server import SyncServerDB, create_sync_server_app
from sinduk.server_storage import SQLiteMetaStore


def _v2_blob(seq: int) -> bytes:
    header = json.dumps({"format": 2, "bundle_seq": seq}).encode("utf-8")
    return b"SINDUK\x02" + struct.pack(">I", len(header)) + header + b"{}"


@pytest.fixture
def relay_ctx(tmp_path):
    db = SyncServerDB(db_path=str(tmp_path / "server.db"))
    app = create_sync_server_app(db=db)
    meta = SQLiteMetaStore(db)
    meta.init_schema()
    owner = meta.bootstrap_owner("Owner", "owner-tok")
    client = app.test_client()
    return client, meta, owner


def test_org_vaults_metadata_and_sends_listing(relay_ctx):
    client, _meta, owner = relay_ctx
    owner_h = {"Authorization": f"Bearer {owner['token']}"}

    r_mem = client.post(
        "/api/v2/org/principals",
        headers=owner_h,
        json={"name": "Bob", "kind": "person", "org_role": "member"},
    )
    bob_id = r_mem.get_json()["principal"]["id"]
    bob_h = {"Authorization": f"Bearer {r_mem.get_json()['token']}"}

    # Member cannot inspect org vaults or sends
    assert client.get("/api/v2/org/vaults", headers=bob_h).status_code == 403
    assert client.get("/api/v2/org/sends", headers=bob_h).status_code == 403

    # Grant ACL on two vaults, push encrypted bundle to one of them
    client.post("/api/v2/vaults/app%2Fprod/acl", headers=owner_h, json={"principal_id": bob_id, "perm": "write"})
    client.post("/api/v2/vaults/app%2Fdev/acl", headers=owner_h, json={"principal_id": bob_id, "perm": "read"})

    bundle = _v2_blob(seq=1)
    r_put = client.put("/api/v2/vaults/app%2Fprod/bundle", headers=bob_h, data=bundle)
    assert r_put.status_code in (200, 201)

    # Queue pending request on app/dev
    client.post(
        "/api/v2/org/requests",
        headers=owner_h,
        json={"vault_id": "app/dev", "action": "add_member", "subject_user_id": "sdk_x", "subject_name": "X"},
    )

    r_vaults = client.get("/api/v2/org/vaults", headers=owner_h)
    assert r_vaults.status_code == 200
    vaults = {v["vault_id"]: v for v in r_vaults.get_json()["vaults"]}
    assert vaults["app/prod"]["has_bundle"] is True
    assert vaults["app/prod"]["bundle_seq"] == 1
    assert vaults["app/prod"]["size_bytes"] == len(bundle)
    assert vaults["app/prod"]["acl_count"] == 1
    assert vaults["app/dev"]["has_bundle"] is False
    assert vaults["app/dev"]["pending_requests"] == 1

    # Create encrypted ephemeral send and verify /api/v2/org/sends omits ciphertext/nonce
    ct_b64 = base64.b64encode(secrets.token_bytes(24)).decode("ascii")
    nonce_b64 = base64.b64encode(secrets.token_bytes(12)).decode("ascii")
    r_send = client.post(
        "/api/v2/sends",
        headers=bob_h,
        json={"ciphertext": ct_b64, "nonce": nonce_b64, "ttl_seconds": 3600, "max_views": 3},
    )
    assert r_send.status_code == 201
    send_id = r_send.get_json()["id"]

    r_sends = client.get("/api/v2/org/sends", headers=owner_h)
    assert r_sends.status_code == 200
    sends = r_sends.get_json()["sends"]
    assert len(sends) == 1
    assert sends[0]["id"] == send_id
    assert sends[0]["views_remaining"] == 3
    assert "ciphertext" not in sends[0]
    assert "nonce" not in sends[0]

    # Admin revoke deletes send cleanly
    assert client.delete(f"/api/v2/sends/{send_id}", headers=owner_h).status_code == 200
    assert client.get("/api/v2/org/sends", headers=owner_h).get_json()["sends"] == []


def test_audit_filters_and_webhook_test_ping(relay_ctx, monkeypatch):
    client, _meta, owner = relay_ctx
    owner_h = {"Authorization": f"Bearer {owner['token']}"}

    client.post(
        "/api/v2/org/principals",
        headers=owner_h,
        json={"name": "Carol", "kind": "person", "org_role": "member"},
    )
    # List audit filtered by action prefix
    r_audit = client.get("/api/v2/org/audit?action=org.principal.create&limit=10", headers=owner_h)
    assert r_audit.status_code == 200
    rows = r_audit.get_json()["audit"]
    assert len(rows) == 1
    assert rows[0]["action"] == "org.principal.create"

    # Webhook creation + test ping
    hook_res = client.post(
        "/api/v2/org/webhooks",
        headers=owner_h,
        json={"url": "https://hooks.example.test/relay", "events": ["bundle.pushed"]},
    )
    assert hook_res.status_code == 201
    wid = hook_res.get_json()["webhook"]["id"]

    class FakeResp:
        ok = True
        status_code = 204

    monkeypatch.setattr("sinduk.server_v2.requests.post", lambda *a, **kw: FakeResp())
    r_ok = client.post(f"/api/v2/org/webhooks/{wid}/test", headers=owner_h)
    assert r_ok.status_code == 200
    assert r_ok.get_json()["result"]["ok"] is True
    assert r_ok.get_json()["result"]["status_code"] == 204

    def _fail(*_a, **_kw):
        raise http_requests.Timeout("timed out")

    monkeypatch.setattr("sinduk.server_v2.requests.post", _fail)
    r_err = client.post(f"/api/v2/org/webhooks/{wid}/test", headers=owner_h)
    assert r_err.status_code == 200
    assert r_err.get_json()["result"]["ok"] is False
    assert "Timeout" in r_err.get_json()["result"]["error"]

    assert client.post("/api/v2/org/webhooks/missing/test", headers=owner_h).status_code == 404


def test_admin_console_r2_markup(relay_ctx):
    client, _meta, _owner = relay_ctx
    html = client.get("/admin").get_data(as_text=True)
    for marker in (
        'data-tab="vaults"',
        'data-tab="server"',
        'id="peopleFilter"',
        'id="devicesStatusFilter"',
        'id="aclFilter"',
        'id="vaultsFilter"',
        'id="tokensStatusFilter"',
        'id="tTtlCustom"',
        'id="wEventsBox"',
        'id="auditActionFilter"',
        'id="auditLoadMoreBtn"',
        'id="sendsBody"',
    ):
        assert marker in html

    js = client.get("/admin/assets/relay_admin.js").get_data(as_text=True)
    for symbol in ("/api/v2/org/vaults", "/api/v2/org/sends", "testWebhook", "revokeSend", "refreshAuditOnly"):
        assert symbol in js


def test_invite_and_join_request_for_vault_with_slash(relay_ctx):
    client, _meta, owner = relay_ctx
    owner_h = {"Authorization": f"Bearer {owner['token']}"}
    base = "/api/v2/vaults/app%2Fprod"
    secret_hash = hashlib.sha256(b"s3cret").hexdigest()

    r_inv = client.post(
        f"{base}/invites",
        headers=owner_h,
        json={"invite_id": "inv_1", "secret_hash": secret_hash, "expires_at": int(time.time()) + 600},
    )
    assert r_inv.status_code == 201, r_inv.get_json()

    r_join = client.post(
        f"{base}/join-requests",
        json={
            "invite_id": "inv_1",
            "secret": "s3cret",
            "user_id": "sdk_bob",
            "name": "Bob",
            "sinduk_id": "sinduk_id_bob",
            "safety_code": "1234",
        },
    )
    assert r_join.status_code == 201, r_join.get_json()
    request_id = r_join.get_json()["request"]["id"]

    listed = client.get(f"{base}/join-requests", headers=owner_h).get_json()
    assert listed["vault_id"] == "app/prod"
    assert [r["id"] for r in listed["requests"]] == [request_id]

    r_res = client.post(f"{base}/join-requests/{request_id}/resolve", headers=owner_h, json={"status": "approved"})
    assert r_res.status_code == 200
    assert r_res.get_json()["request"]["status"] == "approved"


def test_audit_total_and_complete_export(relay_ctx):
    client, meta, owner = relay_ctx
    headers = {"Authorization": f"Bearer {owner['token']}"}
    before = client.get("/api/v2/org/audit", headers=headers).get_json()["total"]
    for i in range(1200):
        meta.log_audit("bulk.entry" if i % 2 else "bulk.other", "v", "t")
    page = client.get("/api/v2/org/audit?limit=100", headers=headers).get_json()
    assert (len(page["audit"]), page["total"]) == (100, before + 1200)
    assert client.get("/api/v2/org/audit?action=bulk.entry", headers=headers).get_json()["total"] == 600
    exported = client.get("/api/v2/org/audit/export?format=json&action=bulk", headers=headers).get_json()
    assert exported["count"] == 1200
    assert client.get("/api/v2/org/audit/export?format=json&limit=5", headers=headers).get_json()["count"] == 5


def test_sinduk_user_id_can_be_cleared(relay_ctx):
    client, _meta, owner = relay_ctx
    headers = {"Authorization": f"Bearer {owner['token']}"}
    path = f"/api/v2/org/principals/{owner['principal']['id']}"
    for value, stored in (("sdk_a", "sdk_a"), ("", None)):
        res = client.patch(path, headers=headers, json={"sinduk_user_id": value})
        assert res.status_code == 200 and res.get_json()["principal"]["sinduk_user_id"] == stored
    assert client.patch(path, headers=headers, json={"sinduk_user_id": "x"}).status_code == 400
