"""#153: offboarding completes only on a signed removal + rotation in the vault's bundle."""

from cryptography.fernet import Fernet

from sinduk.core.bundle import encode_bundle_v2
from sinduk.core.crypto import generate_vault_aead_key, wrap_vault_key_for_public_key
from sinduk.core.identity import _b64u_encode, generate_device_identity, load_device_keys
from sinduk.core.membership import create_signed_op, op_hash
from sinduk.core.offboarding import removal_verified
from sinduk.core.rotation import remove_member_and_rotate
from sinduk.server import SyncServerDB, create_sync_server_app
from sinduk.server_storage import SQLiteMetaStore
from tests.test_phase2_records_bundle_rotation import _setup_team

VAULT = "team%2Fprod"


def _relay(tmp_path):
    db = SyncServerDB(db_path=str(tmp_path / "relay.db"))
    client = create_sync_server_app(db=db).test_client()
    meta = SQLiteMetaStore(db)
    meta.init_schema()
    owner = meta.bootstrap_owner("Owner", "owner-tok")
    headers = {"Authorization": f"Bearer {owner['token']}"}
    meta.grant_vault_acl("team/prod", owner["principal"]["id"], "owner")
    bob = client.post(
        "/api/v2/org/principals", headers=headers, json={"name": "Bob", "kind": "person", "org_role": "member"}
    ).get_json()["principal"]
    acl = client.post(f"/api/v2/vaults/{VAULT}/acl", headers=headers, json={"principal_id": bob["id"], "perm": "write"})
    assert acl.status_code == 200
    return client, headers, bob["id"]


def _push(client, headers, log, seq, alice, a_ed, prev=""):
    blob = encode_bundle_v2(log, [], seq, prev, alice["user_id"], alice["device_id"], a_ed)
    res = client.put(f"/api/v2/vaults/{VAULT}/bundle", headers=headers, data=blob)
    assert res.status_code == 200, res.get_json()
    return blob


def _status(client, headers):
    off = client.get("/api/v2/org/offboarding", headers=headers).get_json()["offboarding"]
    assert len(off) == 1
    return off[0]


def _offboard(client, headers, bob_id, bob_user_id):
    res = client.post(
        f"/api/v2/org/principals/{bob_id}/offboard", headers=headers, json={"sinduk_user_id": bob_user_id}
    )
    assert res.status_code == 200
    return res.get_json()["offboarding"]


def test_resolving_requests_without_a_signed_removal_leaves_offboarding_pending(tmp_path):
    ctx = _setup_team()
    alice, a_ed, _ = ctx["alice"]
    bob, _, _ = ctx["bob"]
    client, headers, bob_id = _relay(tmp_path)
    _push(client, headers, ctx["log"], 1, alice, a_ed)

    off = _offboard(client, headers, bob_id, bob["user_id"])
    req_id = off["vault_requests"][0]

    res = client.post(f"/api/v2/vaults/{VAULT}/requests/{req_id}/resolve", headers=headers, json={"status": "approved"})
    assert res.status_code == 200
    status = _status(client, headers)
    assert status["status"] == "pending"
    assert status["vaults"] == [
        {"vault_id": "team/prod", "request_id": req_id, "request_status": "approved", "removal_verified": False}
    ]

    # An admin cannot simply declare it done either.
    res = client.post(f"/api/v2/org/principals/{bob_id}/offboard/complete", headers=headers)
    assert res.status_code == 409
    assert "team/prod" in res.get_json()["error"]
    assert _status(client, headers)["status"] == "pending"


def test_rejected_request_keeps_offboarding_pending(tmp_path):
    ctx = _setup_team()
    alice, a_ed, _ = ctx["alice"]
    bob, _, _ = ctx["bob"]
    client, headers, bob_id = _relay(tmp_path)
    _push(client, headers, ctx["log"], 1, alice, a_ed)
    req_id = _offboard(client, headers, bob_id, bob["user_id"])["vault_requests"][0]

    client.post(f"/api/v2/vaults/{VAULT}/requests/{req_id}/resolve", headers=headers, json={"status": "rejected"})
    assert _status(client, headers)["status"] == "pending"


def test_signed_removal_and_rotation_in_the_bundle_completes_offboarding(tmp_path):
    ctx = _setup_team()
    alice, a_ed, _ = ctx["alice"]
    bob, _, _ = ctx["bob"]
    client, headers, bob_id = _relay(tmp_path)
    _push(client, headers, ctx["log"], 1, alice, a_ed)
    _offboard(client, headers, bob_id, bob["user_id"])

    # A removal without rotation is not enough: Bob still holds the current key.
    removal_only = create_signed_op(
        "remove_member", ctx["vault_id"], 3, op_hash(ctx["log"][-1]), alice["user_id"], a_ed, bob["user_id"]
    )
    _push(client, headers, ctx["log"] + [removal_only], 2, alice, a_ed)
    assert _status(client, headers)["status"] == "pending"

    res = remove_member_and_rotate(
        ctx["log"], [], ctx["vault_key"], bob["user_id"], alice["user_id"], alice["device_id"], a_ed
    )
    _push(client, headers, res.membership_log, 3, alice, a_ed)
    # The push itself records the proof; nobody has to poll the status for it.
    meta = SQLiteMetaStore(SyncServerDB(db_path=str(tmp_path / "relay.db")))
    assert [o["status"] for o in meta.list_offboarding()] == ["completed"]
    status = _status(client, headers)
    assert status["status"] == "completed"
    assert status["vaults"][0]["removal_verified"] is True


def test_forged_vault_with_a_new_genesis_does_not_prove_removal(tmp_path):
    ctx = _setup_team()
    alice, a_ed, _ = ctx["alice"]
    bob, _, _ = ctx["bob"]
    client, headers, bob_id = _relay(tmp_path)
    _push(client, headers, ctx["log"], 1, alice, a_ed)
    _offboard(client, headers, bob_id, bob["user_id"])

    # Any writer can mint a brand-new vault that "removes" Bob; it is not the vault being offboarded.
    mf = Fernet(Fernet.generate_key())
    mallory = generate_device_identity("Mallory", mf)
    m_ed, m_x = load_device_keys(mallory, mf)
    key = generate_vault_aead_key()
    genesis = create_signed_op(
        "genesis",
        ctx["vault_id"],
        0,
        "",
        mallory["user_id"],
        m_ed,
        mallory["user_id"],
        role="admin",
        public_keys={"ed25519": mallory["ed25519_pk"], "x25519": mallory["x25519_pk"], "name": "Mallory"},
        key_epoch=1,
        wraps={mallory["user_id"]: _b64u_encode(wrap_vault_key_for_public_key(key, m_x.public_key()))},
    )
    bob_ident = ctx["bob"][0]
    add_bob = create_signed_op(
        "add_member",
        ctx["vault_id"],
        1,
        op_hash(genesis),
        mallory["user_id"],
        m_ed,
        bob_ident["user_id"],
        role="editor",
        public_keys={"ed25519": bob_ident["ed25519_pk"], "x25519": bob_ident["x25519_pk"], "name": "Bob"},
        wraps={},
    )
    forged = remove_member_and_rotate(
        [genesis, add_bob], [], key, bob["user_id"], mallory["user_id"], mallory["device_id"], m_ed
    )
    blob = _push(client, headers, forged.membership_log, 2, mallory, m_ed)

    assert removal_verified(blob, bob["user_id"])  # the log itself is a valid removal...
    assert _status(client, headers)["status"] == "pending"  # ...but not of the pinned vault


def test_forced_completion_is_recorded_as_unverified(tmp_path):
    ctx = _setup_team()
    alice, a_ed, _ = ctx["alice"]
    bob, _, _ = ctx["bob"]
    client, headers, bob_id = _relay(tmp_path)
    _push(client, headers, ctx["log"], 1, alice, a_ed)
    _offboard(client, headers, bob_id, bob["user_id"])

    res = client.post(f"/api/v2/org/principals/{bob_id}/offboard/complete", headers=headers, json={"force": True})
    assert res.status_code == 200
    assert res.get_json()["offboarding"]["status"] == "completed_unverified"
    assert _status(client, headers)["status"] == "completed_unverified"


def test_offboarding_with_no_vaults_is_never_proven(tmp_path):
    ctx = _setup_team()
    client, headers, bob_id = _relay(tmp_path)
    res = client.post(
        f"/api/v2/org/principals/{bob_id}/offboard",
        headers=headers,
        json={"sinduk_user_id": ctx["bob"][0]["user_id"], "vault_ids": []},
    )
    assert res.get_json()["offboarding"]["vault_requests"] == []
    assert _status(client, headers)["status"] == "pending"
    assert client.post(f"/api/v2/org/principals/{bob_id}/offboard/complete", headers=headers).status_code == 409


def test_complete_unknown_offboarding_is_404(tmp_path):
    client, headers, bob_id = _relay(tmp_path)
    assert client.post(f"/api/v2/org/principals/{bob_id}/offboard/complete", headers=headers).status_code == 404


def test_removal_verified_rejects_garbage_and_re_added_members():
    ctx = _setup_team()
    alice, a_ed, _ = ctx["alice"]
    bob, _, _ = ctx["bob"]
    assert not removal_verified(b"not a bundle", bob["user_id"])
    assert not removal_verified(b"", "")

    res = remove_member_and_rotate(
        ctx["log"], [], ctx["vault_key"], bob["user_id"], alice["user_id"], alice["device_id"], a_ed
    )
    log = res.membership_log
    blob = encode_bundle_v2(log, [], 2, "", alice["user_id"], alice["device_id"], a_ed)
    assert removal_verified(blob, bob["user_id"], expected_genesis=op_hash(log[0]))
    assert not removal_verified(blob, bob["user_id"], expected_genesis="other")
    assert not removal_verified(blob, ctx["carol"][0]["user_id"])  # never removed

    bob_ident = ctx["bob"][0]
    re_add = create_signed_op(
        "add_member",
        ctx["vault_id"],
        len(log),
        op_hash(log[-1]),
        alice["user_id"],
        a_ed,
        bob_ident["user_id"],
        role="viewer",
        public_keys={"ed25519": bob_ident["ed25519_pk"], "x25519": bob_ident["x25519_pk"], "name": "Bob"},
        wraps={},
    )
    blob = encode_bundle_v2(log + [re_add], [], 3, "", alice["user_id"], alice["device_id"], a_ed)
    assert not removal_verified(blob, bob["user_id"])
