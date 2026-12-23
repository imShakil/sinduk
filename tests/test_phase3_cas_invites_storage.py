"""Tests for Phase 3 #103 (CAS/409 retry, format, rate limit), #104 (invites), and #105 (storage)."""

from __future__ import annotations

import json
import struct
import threading
import time
import uuid

import pytest
from werkzeug.serving import make_server

from sinduk.core import (
    FolderTransport,
    TransportConflictError,
    decode_invite_token,
    encode_invite_token,
    generate_invite_secret,
)
from sinduk.server import SyncServerDB, create_sync_server_app
from sinduk.server_storage import BlobStore, MetaStore, SQLiteBlobStore, SQLiteMetaStore
from sinduk.server_v2 import PrincipalRateLimiter, SyncServerV2Store, register_v2_routes
from sinduk.sync_client import RelayTransport, push_with_retry


def _v2_blob(seq: int, label: str = "blob") -> bytes:
    header = json.dumps({"format": 2, "bundle_seq": seq, "label": label}).encode("utf-8")
    return b"SINDUK\x02" + struct.pack(">I", len(header)) + header + b"{}"


def _auth(token: str) -> dict[str, str]:
    return {"Authorization": f"Bearer {token}"}


def test_format_bundle_seq_and_rate_limiter(tmp_path):
    db = SyncServerDB(db_path=str(tmp_path / "srv.db"))
    from flask import Flask

    app = Flask("test_rate")
    limiter = PrincipalRateLimiter(max_requests=5, window_seconds=60)
    store = register_v2_routes(app, db, rate_limiter=limiter)
    owner = store.bootstrap_owner("Alice")
    writer = store.create_principal("person", "Bob", "member")
    vault_id = str(uuid.uuid4())
    store.grant_vault_acl(vault_id, writer["principal"]["id"], "write")

    client = app.test_client()

    # Invalid magic -> 400
    bad_resp = client.put(
        f"/api/v2/vaults/{vault_id}/bundle",
        data=b"SINDUK1not-v2",
        headers=_auth(writer["token"]),
    )
    assert bad_resp.status_code == 400

    # Valid v2 seq=2 succeeds
    r1 = client.put(
        f"/api/v2/vaults/{vault_id}/bundle",
        data=_v2_blob(2, "initial"),
        headers={**_auth(writer["token"]), "If-None-Match": "*"},
    )
    assert r1.status_code == 200
    etag1 = r1.get_json()["etag"]

    # Stale bundle_seq <= 2 -> 409 with current etag
    r_stale = client.put(
        f"/api/v2/vaults/{vault_id}/bundle",
        data=_v2_blob(2, "rollback"),
        headers={**_auth(writer["token"]), "If-Match": etag1},
    )
    assert r_stale.status_code == 409
    assert r_stale.get_json()["etag"] == etag1

    # Exceed rate limit (5 requests for writer) -> 429 with Retry-After
    for _ in range(2):
        client.get("/api/v2/auth/verify", headers=_auth(writer["token"]))
    r_limited = client.get("/api/v2/auth/verify", headers=_auth(writer["token"]))
    assert r_limited.status_code == 429
    assert "Retry-After" in r_limited.headers
    assert owner["token"] != writer["token"]


def test_push_with_retry_handles_409_and_exhaustion(tmp_path):
    transport = FolderTransport(str(tmp_path / "folder"))
    vault_id = str(uuid.uuid4())

    # Simulate a concurrent pusher modifying the vault before our first write
    calls = {"count": 0}

    def build_with_race(remote_blob):
        calls["count"] += 1
        if calls["count"] == 1:
            # Concurrent client writes first, causing our If-None-Match="*" to conflict
            transport.write(vault_id, _v2_blob(1, "other-client"), if_none_match="*")
            return _v2_blob(1, "mine-stale")
        assert remote_blob is not None
        return _v2_blob(2, "merged")

    etag, attempts = push_with_retry(transport, vault_id, build_with_race, max_retries=3)
    assert attempts == 2
    assert etag

    # Exhausting max_retries raises TransportConflictError
    def always_conflict(remote_blob):
        transport.write(vault_id, _v2_blob(99, f"race-{time.time_ns()}"))
        return _v2_blob(100, "loses")

    with pytest.raises(TransportConflictError):
        push_with_retry(transport, vault_id, always_conflict, max_retries=2)


def test_invite_token_and_join_request_flow(tmp_path):
    raw_secret, secret_hash = generate_invite_secret()
    tok = encode_invite_token(
        server_url="https://relay.example.com/",
        vault_id="vault-123",
        invite_id="inv-1",
        secret=raw_secret,
        inviter_fingerprint="abcd1234",
        expires_at=int(time.time()) + 3600,
    )
    assert tok.startswith("sinduk_inv_")
    decoded = decode_invite_token(tok)
    assert decoded.server_url == "https://relay.example.com"
    assert decoded.vault_id == "vault-123"
    assert decoded.secret == raw_secret

    with pytest.raises(ValueError):
        decode_invite_token("bad_prefix")

    db = SyncServerDB(db_path=str(tmp_path / "inv.db"))
    app = create_sync_server_app(db)
    store = SyncServerV2Store(db)
    owner = store.bootstrap_owner("Alice")
    vault_id = str(uuid.uuid4())
    store.grant_vault_acl(vault_id, owner["principal"]["id"], "owner")

    client = app.test_client()
    r_inv = client.post(
        f"/api/v2/vaults/{vault_id}/invites",
        json={"invite_id": "inv-1", "secret_hash": secret_hash, "expires_at": int(time.time()) + 3600},
        headers=_auth(owner["token"]),
    )
    assert r_inv.status_code == 201

    # Wrong secret -> 403
    r_bad = client.post(
        f"/api/v2/vaults/{vault_id}/join-requests",
        json={
            "invite_id": "inv-1",
            "secret": "wrong",
            "user_id": "u-bob",
            "name": "Bob",
            "sinduk_id": "sinduk_id_bob",
            "safety_code": "11111 22222",
        },
    )
    assert r_bad.status_code == 403

    # Valid secret -> 201 (single use)
    r_ok = client.post(
        f"/api/v2/vaults/{vault_id}/join-requests",
        json={
            "invite_id": "inv-1",
            "secret": raw_secret,
            "user_id": "u-bob",
            "name": "Bob",
            "sinduk_id": "sinduk_id_bob",
            "safety_code": "11111 22222",
        },
    )
    assert r_ok.status_code == 201
    req_id = r_ok.get_json()["request"]["id"]

    # Replay of same invite -> 409
    r_replay = client.post(
        f"/api/v2/vaults/{vault_id}/join-requests",
        json={
            "invite_id": "inv-1",
            "secret": raw_secret,
            "user_id": "u-eve",
            "name": "Eve",
            "sinduk_id": "sinduk_id_eve",
            "safety_code": "99999 00000",
        },
    )
    assert r_replay.status_code == 409

    # Owner lists and resolves
    r_list = client.get(f"/api/v2/vaults/{vault_id}/join-requests?status=pending", headers=_auth(owner["token"]))
    assert r_list.status_code == 200
    assert len(r_list.get_json()["requests"]) == 1

    r_res = client.post(
        f"/api/v2/vaults/{vault_id}/join-requests/{req_id}/resolve",
        json={"status": "approved"},
        headers=_auth(owner["token"]),
    )
    assert r_res.status_code == 200
    assert r_res.get_json()["request"]["status"] == "approved"


def test_storage_interfaces_and_relay_transport_retry(tmp_path):
    db = SyncServerDB(db_path=str(tmp_path / "storage.db"))
    meta = SQLiteMetaStore(db)
    blobs = SQLiteBlobStore(db)
    assert isinstance(meta, MetaStore)
    assert isinstance(blobs, BlobStore)

    app = create_sync_server_app(db)
    store = SyncServerV2Store(db, meta_store=meta, blob_store=blobs)
    owner = store.bootstrap_owner("Alice")
    vault_id = str(uuid.uuid4())
    store.grant_vault_acl(vault_id, owner["principal"]["id"], "owner")

    httpd = make_server("127.0.0.1", 0, app)
    port = httpd.server_port
    thread = threading.Thread(target=httpd.serve_forever, daemon=True)
    thread.start()
    try:
        t = RelayTransport(f"http://127.0.0.1:{port}", owner["token"])
        etag, attempts = push_with_retry(t, vault_id, lambda _: _v2_blob(1, "via-relay"))
        assert attempts == 1
        assert etag
    finally:
        httpd.shutdown()
