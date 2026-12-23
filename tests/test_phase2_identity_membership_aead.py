"""Tests for Phase 2 #91 (identity), #92 (signed membership log), and #93 (AEAD records)."""

import base64
import sqlite3
import pytest
from cryptography.exceptions import InvalidTag
from cryptography.fernet import Fernet
from sinduk.core.crypto import (
    decrypt_record_aead,
    encrypt_record_aead,
    generate_vault_aead_key,
    wrap_vault_key_for_public_key,
)
from sinduk.core.identity import (
    _b64u_decode,
    _b64u_encode,
    canonical_json,
    compute_safety_code,
    decode_sinduk_id,
    generate_device_identity,
    load_device_keys,
    verify_signature,
)
from sinduk.core.membership import (
    ForkError,
    MembershipError,
    create_signed_op,
    materialize_members_db,
    op_hash,
    replay_membership_log,
)


def test_identity_generation_sinduk_id_and_safety_code():
    mf = Fernet(Fernet.generate_key())
    ident = generate_device_identity("Alice", mf, idp_binding={"issuer": "https://accounts.google.com", "sub": "u1"})

    assert ident["user_id"].startswith("sdk_")
    assert ident["device_id"].startswith("dev_")
    assert ident["sinduk_id"].startswith("sinduk_id_")

    ed_priv, x_priv = load_device_keys(ident, mf)
    decoded = decode_sinduk_id(ident["sinduk_id"])
    assert decoded.user_id == ident["user_id"]
    assert decoded.name == "Alice"
    assert decoded.safety_code == ident["safety_code"]
    assert len(decoded.safety_code.split(" ")) == 6

    # Verify idp_binding signature
    binding = dict(ident["idp_binding"])
    sig = binding.pop("sig")
    assert verify_signature(_b64u_decode(ident["ed25519_pk"]), canonical_json(binding), sig) is True

    # Safety code changes if key changes
    ident2 = generate_device_identity("Alice", mf)
    code2 = compute_safety_code(_b64u_decode(ident2["ed25519_pk"]), _b64u_decode(ident2["x25519_pk"]))
    assert code2 != decoded.safety_code

    with pytest.raises(ValueError, match="prefix"):
        decode_sinduk_id("bad_id")

    assert ed_priv is not None
    assert x_priv is not None


def test_membership_log_replay_rbacs_fork_and_materialization():
    mf_a = Fernet(Fernet.generate_key())
    mf_b = Fernet(Fernet.generate_key())
    alice = generate_device_identity("Alice", mf_a)
    bob = generate_device_identity("Bob", mf_b)

    a_ed, _a_x = load_device_keys(alice, mf_a)
    b_ed, _b_x = load_device_keys(bob, mf_b)

    vault_id = "vault-uuid-001"
    vault_key = generate_vault_aead_key()
    a_pub_info = {"ed25519": alice["ed25519_pk"], "x25519": alice["x25519_pk"], "name": "Alice"}
    b_pub_info = {"ed25519": bob["ed25519_pk"], "x25519": bob["x25519_pk"], "name": "Bob"}

    a_wrap = _b64u_encode(wrap_vault_key_for_public_key(vault_key, load_device_keys(alice, mf_a)[1].public_key()))
    b_wrap = _b64u_encode(wrap_vault_key_for_public_key(vault_key, load_device_keys(bob, mf_b)[1].public_key()))

    op0 = create_signed_op(
        "genesis",
        vault_id,
        0,
        "",
        alice["user_id"],
        a_ed,
        alice["user_id"],
        role="admin",
        public_keys=a_pub_info,
        key_epoch=1,
        wraps={alice["user_id"]: a_wrap},
    )
    op1 = create_signed_op(
        "add_member",
        vault_id,
        1,
        op_hash(op0),
        alice["user_id"],
        a_ed,
        bob["user_id"],
        role="viewer",
        public_keys=b_pub_info,
        wraps={bob["user_id"]: b_wrap},
    )
    op2 = create_signed_op(
        "set_role",
        vault_id,
        2,
        op_hash(op1),
        alice["user_id"],
        a_ed,
        bob["user_id"],
        role="editor",
    )

    state = replay_membership_log([op0, op1, op2], expected_vault_id=vault_id)
    assert state.head_seq == 2
    assert state.members[alice["user_id"]].role == "admin"
    assert state.members[bob["user_id"]].role == "editor"

    # Adversarial 1: Non-admin (Bob) forging an admin op is rejected
    forged_op = create_signed_op(
        "set_role",
        vault_id,
        3,
        op_hash(op2),
        bob["user_id"],
        b_ed,
        bob["user_id"],
        role="admin",
    )
    with pytest.raises(MembershipError, match="not an admin"):
        replay_membership_log([op0, op1, op2, forged_op])

    # Adversarial 2: Swapped role inside op1 invalidates signature
    tampered_op1 = dict(op1, role="admin")
    with pytest.raises(MembershipError, match="Invalid signature"):
        replay_membership_log([op0, tampered_op1])

    # Adversarial 3: Fork (duplicate prev_hash) raises ForkError
    fork_op = create_signed_op(
        "set_role",
        vault_id,
        2,
        op_hash(op1),
        alice["user_id"],
        a_ed,
        bob["user_id"],
        role="viewer",
    )
    with pytest.raises(ForkError, match="Fork"):
        replay_membership_log([op0, op1, op2, fork_op])

    # Materialize into SQLite members view
    conn = sqlite3.connect(":memory:")
    conn.execute(
        "CREATE TABLE members (user_id TEXT PRIMARY KEY, user_name TEXT, role TEXT, "
        "wrapped_key BLOB, added_at INTEGER, public_key TEXT)"
    )
    materialize_members_db(conn, state)
    rows = conn.execute("SELECT user_id, role FROM members ORDER BY user_name").fetchall()
    assert len(rows) == 2
    assert dict(rows)[bob["user_id"]] == "editor"
    conn.close()


def test_aead_record_encryption_and_aad_binding():
    key = generate_vault_aead_key()
    ct_b64, nonce_b64 = encrypt_record_aead(
        key,
        vault_id="v1",
        record_id="rec1",
        rev=1,
        key_epoch=1,
        label="PROD_DB_PASSWORD",
        secret_type="password",
        value="s3cr3t-val",
    )

    # Labels and types must not appear in plaintext inside ciphertext
    raw_ct = base64.urlsafe_b64decode(ct_b64 + "=" * (-len(ct_b64) % 4))
    assert b"PROD_DB_PASSWORD" not in raw_ct
    assert b"s3cr3t-val" not in raw_ct

    out = decrypt_record_aead(key, "v1", "rec1", 1, 1, ct_b64, nonce_b64)
    assert out == {"label": "PROD_DB_PASSWORD", "type": "password", "value": "s3cr3t-val"}

    # Swapping vault_id, record_id, rev, or key_epoch must fail authentication
    with pytest.raises(InvalidTag):
        decrypt_record_aead(key, "v2", "rec1", 1, 1, ct_b64, nonce_b64)
    with pytest.raises(InvalidTag):
        decrypt_record_aead(key, "v1", "rec2", 1, 1, ct_b64, nonce_b64)
    with pytest.raises(InvalidTag):
        decrypt_record_aead(key, "v1", "rec1", 2, 1, ct_b64, nonce_b64)
    with pytest.raises(InvalidTag):
        decrypt_record_aead(key, "v1", "rec1", 1, 2, ct_b64, nonce_b64)
