"""Tests for Phase 2 #94 (records/merge), #95 (Bundle v2), and #96 (remove+rotate)."""

import pytest
from cryptography.exceptions import InvalidTag
from cryptography.fernet import Fernet
from sinduk.core.trust import BundleRollbackError
from sinduk.core.bundle import (
    BUNDLE_V2_MAGIC,
    BundleError,
    RollbackError,
    decode_and_verify_bundle_v2,
    encode_bundle_v2,
)
from sinduk.core.crypto import (
    decrypt_record_aead,
    generate_vault_aead_key,
    unwrap_vault_key_with_private_key,
    wrap_vault_key_for_public_key,
)
from sinduk.core.identity import _b64u_decode, _b64u_encode, generate_device_identity, load_device_keys
from sinduk.core.membership import create_signed_op, op_hash, replay_membership_log
from sinduk.core.records import (
    RecordError,
    compact_tombstones,
    create_signed_record,
    merge_records,
    verify_record,
)
from sinduk.core.rotation import remove_member_and_rotate


def _setup_team():
    mf_a = Fernet(Fernet.generate_key())
    mf_b = Fernet(Fernet.generate_key())
    mf_c = Fernet(Fernet.generate_key())

    alice = generate_device_identity("Alice", mf_a)
    bob = generate_device_identity("Bob", mf_b)
    carol = generate_device_identity("Carol", mf_c)

    a_ed, a_x = load_device_keys(alice, mf_a)
    b_ed, b_x = load_device_keys(bob, mf_b)
    c_ed, c_x = load_device_keys(carol, mf_c)

    vault_id = "vault-v2-test"
    vault_key = generate_vault_aead_key()

    wraps = {
        alice["user_id"]: _b64u_encode(wrap_vault_key_for_public_key(vault_key, a_x.public_key())),
        bob["user_id"]: _b64u_encode(wrap_vault_key_for_public_key(vault_key, b_x.public_key())),
        carol["user_id"]: _b64u_encode(wrap_vault_key_for_public_key(vault_key, c_x.public_key())),
    }

    op0 = create_signed_op(
        "genesis",
        vault_id,
        0,
        "",
        alice["user_id"],
        a_ed,
        alice["user_id"],
        role="admin",
        public_keys={"ed25519": alice["ed25519_pk"], "x25519": alice["x25519_pk"], "name": "Alice"},
        key_epoch=1,
        wraps={alice["user_id"]: wraps[alice["user_id"]]},
    )
    op1 = create_signed_op(
        "add_member",
        vault_id,
        1,
        op_hash(op0),
        alice["user_id"],
        a_ed,
        bob["user_id"],
        role="editor",
        public_keys={"ed25519": bob["ed25519_pk"], "x25519": bob["x25519_pk"], "name": "Bob"},
        wraps={bob["user_id"]: wraps[bob["user_id"]]},
    )
    op2 = create_signed_op(
        "add_member",
        vault_id,
        2,
        op_hash(op1),
        alice["user_id"],
        a_ed,
        carol["user_id"],
        role="viewer",
        public_keys={"ed25519": carol["ed25519_pk"], "x25519": carol["x25519_pk"], "name": "Carol"},
        wraps={carol["user_id"]: wraps[carol["user_id"]]},
    )
    log = [op0, op1, op2]
    state = replay_membership_log(log)
    return {
        "vault_id": vault_id,
        "vault_key": vault_key,
        "log": log,
        "state": state,
        "alice": (alice, a_ed, a_x),
        "bob": (bob, b_ed, b_x),
        "carol": (carol, c_ed, c_x),
    }


def test_signed_records_viewer_rejection_and_deterministic_merge():
    ctx = _setup_team()
    vid = ctx["vault_id"]
    vkey = ctx["vault_key"]
    state = ctx["state"]
    alice, a_ed, _ = ctx["alice"]
    bob, b_ed, _ = ctx["bob"]
    carol, c_ed, _ = ctx["carol"]

    # Viewer Carol forging a record must be rejected
    forged = create_signed_record(
        vkey, vid, "r1", 1, 1, carol["user_id"], carol["device_id"], c_ed, label="HACK", value="x"
    )
    assert verify_record(forged, state) is False
    with pytest.raises(RecordError):
        merge_records([], [forged], state)

    # Concurrent edits on r1 (rev=1) by Alice and Bob -> deterministic convergence
    r1_a = create_signed_record(
        vkey, vid, "r1", 1, 1, alice["user_id"], alice["device_id"], a_ed, label="DB", value="a"
    )
    r1_b = create_signed_record(vkey, vid, "r1", 1, 1, bob["user_id"], bob["device_id"], b_ed, label="DB", value="b")
    # Edit vs delete at same rev -> tombstone wins
    r2_edit = create_signed_record(
        vkey, vid, "r2", 2, 1, alice["user_id"], alice["device_id"], a_ed, label="TMP", value="v"
    )
    r2_del = create_signed_record(vkey, vid, "r2", 2, 1, bob["user_id"], bob["device_id"], b_ed, deleted=True)

    m_ab = merge_records([r1_a, r2_edit], [r1_b, r2_del], state)
    m_ba = merge_records([r1_b, r2_del], [r1_a, r2_edit], state)

    assert [r["sig"] for r in m_ab.records] == [r["sig"] for r in m_ba.records]
    assert m_ab.conflicts == ["r1", "r2"]
    r2_winner = next(r for r in m_ab.records if r["id"] == "r2")
    assert r2_winner["deleted"] is True
    assert len(m_ab.history["r1"]) == 1

    # Tombstone compaction drops >90d tombstones
    old_tomb = create_signed_record(
        vkey, vid, "r_old", 1, 1, alice["user_id"], alice["device_id"], a_ed, deleted=True, timestamp=1000
    )
    kept = compact_tombstones([r1_a, r2_del, old_tomb], max_age_days=90, now=1000 + 100 * 86400)
    assert [r["id"] for r in kept] == ["r1", "r2"]


def test_bundle_v2_verification_and_rollback_protection():
    ctx = _setup_team()
    vid = ctx["vault_id"]
    vkey = ctx["vault_key"]
    log = ctx["log"]
    alice, a_ed, _ = ctx["alice"]
    carol, c_ed, _ = ctx["carol"]

    rec = create_signed_record(
        vkey, vid, "sec1", 1, 1, alice["user_id"], alice["device_id"], a_ed, label="API_KEY", value="val1"
    )

    # Viewer Carol cannot sign a Bundle v2
    with pytest.raises(BundleError, match="editor or admin"):
        encode_bundle_v2(log, [rec], 1, "", carol["user_id"], carol["device_id"], c_ed)

    blob_v1 = encode_bundle_v2(log, [rec], 1, "", alice["user_id"], alice["device_id"], a_ed)
    assert blob_v1.startswith(BUNDLE_V2_MAGIC)

    verified1 = decode_and_verify_bundle_v2(
        blob_v1, expected_vault_id=vid, last_seen_seq=0, self_user_id=alice["user_id"]
    )
    assert verified1.header["bundle_seq"] == 1
    assert len(verified1.records) == 1

    blob_v2 = encode_bundle_v2(log, [rec], 2, verified1.bundle_hash, alice["user_id"], alice["device_id"], a_ed)
    verified2 = decode_and_verify_bundle_v2(
        blob_v2,
        expected_vault_id=vid,
        last_seen_seq=1,
        last_seen_hash=verified1.bundle_hash,
        trust=verified1.next_trust,
    )
    assert verified2.header["bundle_seq"] == 2

    # Replaying older bundle_seq=1 after seeing seq=2 must raise RollbackError
    with pytest.raises(RollbackError, match="Rollback rejected"):
        decode_and_verify_bundle_v2(
            blob_v1, expected_vault_id=vid, last_seen_seq=2, last_seen_hash=verified2.bundle_hash, allow_untrusted=True
        )
    # With pinned trust the same replay is rejected by the trust check
    with pytest.raises(BundleRollbackError):
        decode_and_verify_bundle_v2(blob_v1, expected_vault_id=vid, trust=verified2.next_trust)


def test_remove_member_and_rotate_atomicity_and_exposure_report():
    ctx = _setup_team()
    vid = ctx["vault_id"]
    old_key = ctx["vault_key"]
    log = ctx["log"]
    alice, a_ed, a_x = ctx["alice"]
    bob, _, b_x = ctx["bob"]
    carol, _, c_x = ctx["carol"]

    rec1 = create_signed_record(
        old_key, vid, "s1", 1, 1, alice["user_id"], alice["device_id"], a_ed, label="STRIPE_KEY", value="sk_live_1"
    )
    tomb = create_signed_record(old_key, vid, "s2", 2, 1, alice["user_id"], alice["device_id"], a_ed, deleted=True)

    # Atomicity: wrong old_vault_key aborts before mutating anything
    with pytest.raises(InvalidTag):
        remove_member_and_rotate(
            log, [rec1, tomb], generate_vault_aead_key(), bob["user_id"], alice["user_id"], alice["device_id"], a_ed
        )

    # Remove Bob (editor) -> rotates to epoch 2, wraps for Alice & Carol only
    res = remove_member_and_rotate(
        log, [rec1, tomb], old_key, bob["user_id"], alice["user_id"], alice["device_id"], a_ed
    )
    assert res.new_state.key_epoch == 2
    assert bob["user_id"] not in res.new_state.members
    assert bob["user_id"] not in res.new_state.wrapped_keys

    # Exposure report lists active secret STRIPE_KEY with needs_rotation=True
    assert len(res.exposure_report) == 1
    assert res.exposure_report[0].label == "STRIPE_KEY"
    assert res.exposure_report[0].needs_rotation is True

    # Carol can unwrap new_vault_key and decrypt re-encrypted s1
    carol_wrapped = _b64u_decode(res.new_state.wrapped_keys[carol["user_id"]])
    carol_unwrapped = unwrap_vault_key_with_private_key(carol_wrapped, c_x)
    assert carol_unwrapped == res.new_vault_key

    active_s1 = next(r for r in res.records if r["id"] == "s1")
    plain = decrypt_record_aead(
        carol_unwrapped,
        vid,
        "s1",
        active_s1["rev"],
        active_s1["key_epoch"],
        active_s1["ciphertext"],
        active_s1["nonce"],
    )
    assert plain["value"] == "sk_live_1"

    # Bob's old key cannot decrypt post-rotation record
    with pytest.raises(InvalidTag):
        decrypt_record_aead(
            old_key, vid, "s1", active_s1["rev"], active_s1["key_epoch"], active_s1["ciphertext"], active_s1["nonce"]
        )
    # Bob cannot unwrap Alice's new wrapped key either
    alice_wrapped = _b64u_decode(res.new_state.wrapped_keys[alice["user_id"]])
    with pytest.raises(Exception):
        unwrap_vault_key_with_private_key(alice_wrapped, b_x)
