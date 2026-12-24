"""
Acceptance tests for #148 (genesis pinning) and #149 (membership rollback protection).

Attacks A–F are the ones reproduced in the post-merge review; each must now be rejected.
The remaining tests check that honest flows keep working under the stricter rules.
"""

import json
import os

import pytest
from cryptography.fernet import Fernet

from sinduk.core.bundle import decode_and_verify_bundle_v2, encode_bundle_v2
from sinduk.core.crypto import generate_vault_aead_key, wrap_vault_key_for_public_key
from sinduk.core.folder_sync import pull_folder_v2, push_folder_v2
from sinduk.core.identity import _b64u_encode, generate_device_identity, load_device_keys
from sinduk.core.membership import MembershipError, create_signed_op, op_hash, replay_membership_log
from sinduk.core.records import RecordError, create_signed_record, merge_records
from sinduk.core.rotation import change_role, remove_member_and_rotate
from sinduk.core.trust import (
    BundleRollbackError,
    GenesisMismatchError,
    MembershipRollbackError,
    NotAMemberError,
    TrustError,
    TrustState,
    trust_from_log,
)
from sinduk.trust_store import check_pinned_genesis, trust_from_local_state
from tests.test_phase2_records_bundle_rotation import _setup_team


def _person(name):
    mf = Fernet(Fernet.generate_key())
    ident = generate_device_identity(name, mf)
    ed, x = load_device_keys(ident, mf)
    return ident, ed, x


def _bundle(log, records, seq, author, ed, prev=""):
    return encode_bundle_v2(log, records, seq, prev, author["user_id"], author["device_id"], ed)


def _accept(blob, trust=None, self_user_id=None, expected_inviter=None):
    """Verify like a client and return (verified, next_trust)."""
    v = decode_and_verify_bundle_v2(blob, trust=trust, self_user_id=self_user_id, expected_inviter=expected_inviter)
    return v, v.next_trust


def _forged_genesis_bundle(vault_id, victim_x, seq, prev):
    """Storage attacker with no team keys builds its own genesis for the same vault_id."""
    mal, m_ed, _ = _person("Mallory")
    evil_key = generate_vault_aead_key()
    genesis = create_signed_op(
        "genesis",
        vault_id,
        0,
        "",
        mal["user_id"],
        m_ed,
        mal["user_id"],
        role="admin",
        public_keys={"ed25519": mal["ed25519_pk"], "x25519": mal["x25519_pk"], "name": "Alice"},
        key_epoch=1,
        wraps={"victim": _b64u_encode(wrap_vault_key_for_public_key(evil_key, victim_x.public_key()))},
    )
    rec = create_signed_record(
        evil_key, vault_id, "s1", 99, 1, mal["user_id"], mal["device_id"], m_ed, label="DB", value="attacker"
    )
    return _bundle([genesis], [rec], seq, mal, m_ed, prev)


# ----------------------------------------------------------------------
# Review attacks: all must now be rejected
# ----------------------------------------------------------------------


def test_A_forged_genesis_rejected_once_vault_is_pinned():
    ctx = _setup_team()
    alice, a_ed, a_x = ctx["alice"]
    rec = create_signed_record(
        ctx["vault_key"], ctx["vault_id"], "s1", 1, 1, alice["user_id"], alice["device_id"], a_ed, value="real"
    )
    v1, trust = _accept(_bundle(ctx["log"], [rec], 5, alice, a_ed), self_user_id=alice["user_id"])

    evil = _forged_genesis_bundle(ctx["vault_id"], a_x, 6, v1.bundle_hash)
    with pytest.raises(GenesisMismatchError):
        _accept(evil, trust=trust)


def test_B_removed_member_cannot_replay_pre_removal_log():
    ctx = _setup_team()
    alice, a_ed, _ = ctx["alice"]
    bob, b_ed, _ = ctx["bob"]
    rec = create_signed_record(
        ctx["vault_key"], ctx["vault_id"], "s1", 1, 1, alice["user_id"], alice["device_id"], a_ed, value="v"
    )
    res = remove_member_and_rotate(
        ctx["log"], [rec], ctx["vault_key"], bob["user_id"], alice["user_id"], alice["device_id"], a_ed
    )
    v1, trust = _accept(_bundle(res.membership_log, res.records, 10, alice, a_ed), self_user_id=alice["user_id"])

    evil_rec = create_signed_record(
        ctx["vault_key"], ctx["vault_id"], "s1", 50, 1, bob["user_id"], bob["device_id"], b_ed, value="bob-wins"
    )
    evil = _bundle(ctx["log"], [evil_rec], 11, bob, b_ed, v1.bundle_hash)
    with pytest.raises(MembershipRollbackError):
        _accept(evil, trust=trust)


def test_C_tombstone_by_removed_member_no_longer_bricks_vault():
    ctx = _setup_team()
    alice, a_ed, _ = ctx["alice"]
    bob, b_ed, _ = ctx["bob"]
    tomb = create_signed_record(
        ctx["vault_key"], ctx["vault_id"], "s2", 2, 1, bob["user_id"], bob["device_id"], b_ed, deleted=True
    )
    res = remove_member_and_rotate(
        ctx["log"], [tomb], ctx["vault_key"], bob["user_id"], alice["user_id"], alice["device_id"], a_ed
    )
    v, _ = _accept(_bundle(res.membership_log, res.records, 1, alice, a_ed), self_user_id=alice["user_id"])
    (resigned,) = v.records
    assert resigned["deleted"] and resigned["author"] == alice["user_id"] and resigned["key_epoch"] == 2


def test_D_demoted_editor_records_resigned_by_change_role():
    ctx = _setup_team()
    alice, a_ed, _ = ctx["alice"]
    bob, b_ed, _ = ctx["bob"]
    rec = create_signed_record(
        ctx["vault_key"], ctx["vault_id"], "s1", 1, 1, bob["user_id"], bob["device_id"], b_ed, label="X", value="v"
    )
    res = change_role(
        ctx["log"], [rec], ctx["vault_key"], bob["user_id"], "viewer", alice["user_id"], alice["device_id"], a_ed
    )
    assert res.resigned == ["s1"]
    v, _ = _accept(_bundle(res.membership_log, res.records, 1, alice, a_ed), self_user_id=alice["user_id"])
    assert v.records[0]["author"] == alice["user_id"] and v.records[0]["rev"] == 2

    # A demotion that skips re-signing is refused when signing the bundle
    bare = create_signed_op(
        "set_role", ctx["vault_id"], 3, op_hash(ctx["log"][-1]), alice["user_id"], a_ed, bob["user_id"], role="viewer"
    )
    with pytest.raises(RecordError):
        _bundle([*ctx["log"], bare], [rec], 1, alice, a_ed)


def test_F_first_pull_requires_this_identity_to_be_a_member():
    ctx = _setup_team()
    alice, _, a_x = ctx["alice"]
    evil = _forged_genesis_bundle(ctx["vault_id"], a_x, 1, "")
    with pytest.raises(NotAMemberError):
        _accept(evil, self_user_id=alice["user_id"])


# ----------------------------------------------------------------------
# Trust rules
# ----------------------------------------------------------------------


def test_same_seq_with_different_content_is_rejected():
    ctx = _setup_team()
    alice, a_ed, _ = ctx["alice"]
    _, trust = _accept(_bundle(ctx["log"], [], 3, alice, a_ed), self_user_id=alice["user_id"])
    rec = create_signed_record(
        ctx["vault_key"], ctx["vault_id"], "s1", 1, 1, alice["user_id"], alice["device_id"], a_ed, value="v"
    )
    with pytest.raises(BundleRollbackError):
        _accept(_bundle(ctx["log"], [rec], 3, alice, a_ed), trust=trust)
    with pytest.raises(BundleRollbackError):
        _accept(_bundle(ctx["log"], [rec], 2, alice, a_ed), trust=trust)


def test_log_that_extends_the_pinned_log_is_accepted_and_trust_advances():
    ctx = _setup_team()
    alice, a_ed, _ = ctx["alice"]
    bob = ctx["bob"][0]
    v1, trust = _accept(_bundle(ctx["log"], [], 1, alice, a_ed), self_user_id=alice["user_id"])
    res = change_role(ctx["log"], [], ctx["vault_key"], bob["user_id"], "admin", alice["user_id"], "d", a_ed)
    _, trust2 = _accept(_bundle(res.membership_log, [], 2, alice, a_ed, v1.bundle_hash), trust=trust)
    assert trust2.membership_len == trust.membership_len + 1 and trust2.bundle_seq == 2


def test_expected_inviter_must_have_added_this_identity():
    ctx = _setup_team()
    alice, a_ed, _ = ctx["alice"]
    bob = ctx["bob"][0]
    blob = _bundle(ctx["log"], [], 1, alice, a_ed)
    _accept(blob, self_user_id=bob["user_id"], expected_inviter=alice["user_id"])
    with pytest.raises(TrustError):
        _accept(blob, self_user_id=bob["user_id"], expected_inviter="sdk_someone_else")


def test_rotate_key_must_increment_epoch_by_one():
    ctx = _setup_team()
    alice, a_ed, _ = ctx["alice"]
    for bad_epoch in (1, 0, 5):
        op = create_signed_op(
            "rotate_key",
            ctx["vault_id"],
            3,
            op_hash(ctx["log"][-1]),
            alice["user_id"],
            a_ed,
            ctx["vault_id"],
            key_epoch=bad_epoch,
            wraps={alice["user_id"]: "w"},
        )
        with pytest.raises(MembershipError):
            replay_membership_log([*ctx["log"], op])


def test_add_member_subject_must_match_signing_key():
    ctx = _setup_team()
    alice, a_ed, _ = ctx["alice"]
    eve = _person("Eve")[0]
    op = create_signed_op(
        "add_member",
        ctx["vault_id"],
        3,
        op_hash(ctx["log"][-1]),
        alice["user_id"],
        a_ed,
        "sdk_not_eves_fingerprint",
        role="editor",
        public_keys={"ed25519": eve["ed25519_pk"], "x25519": eve["x25519_pk"], "name": "Eve"},
    )
    with pytest.raises(MembershipError):
        replay_membership_log([*ctx["log"], op])


def test_merge_sets_aside_local_records_from_before_a_remote_rotation():
    ctx = _setup_team()
    alice, a_ed, _ = ctx["alice"]
    bob, b_ed, _ = ctx["bob"]
    carol = ctx["carol"][0]
    old = create_signed_record(
        ctx["vault_key"], ctx["vault_id"], "s1", 1, 1, bob["user_id"], bob["device_id"], b_ed, value="v1"
    )
    res = remove_member_and_rotate(
        ctx["log"], [old], ctx["vault_key"], carol["user_id"], alice["user_id"], alice["device_id"], a_ed
    )
    local_edit = create_signed_record(
        ctx["vault_key"], ctx["vault_id"], "s9", 1, 1, bob["user_id"], bob["device_id"], b_ed, value="offline"
    )
    merged = merge_records([local_edit], res.records, res.new_state)
    assert [r["id"] for r in merged.records] == ["s1"]
    assert [r["id"] for r in merged.rejected_local] == ["s9"]


# ----------------------------------------------------------------------
# Folder transport end to end, and stored state
# ----------------------------------------------------------------------


def test_folder_pull_pins_then_rejects_a_replaced_vault(tmp_path):
    ctx = _setup_team()
    alice, a_ed, _ = ctx["alice"]
    bob, _, b_x = ctx["bob"]
    folder = str(tmp_path / "share")

    push_folder_v2(folder, "team", ctx["log"], [], 1, "", alice["user_id"], alice["device_id"], a_ed)
    first = pull_folder_v2(folder, "team", [], self_user_id=bob["user_id"])
    trust = first.trust
    assert trust is not None and trust.bundle_seq == 1

    # Whoever controls the shared folder overwrites it with a forged vault
    with open(os.path.join(folder, "team.sinduk2"), "wb") as f:
        f.write(_forged_genesis_bundle(ctx["vault_id"], b_x, 2, first.bundle_hash))
    with pytest.raises(GenesisMismatchError):
        pull_folder_v2(folder, "team", [], trust=TrustState.from_dict(json.loads(json.dumps(trust.to_dict()))))


def test_trust_is_derived_for_state_written_before_pinning_existed():
    ctx = _setup_team()
    legacy_state = {"vault_id": ctx["vault_id"], "membership_log": ctx["log"], "bundle_seq": 7, "last_bundle_hash": "h"}
    trust = trust_from_local_state(legacy_state)
    assert trust == trust_from_log(ctx["log"], replay_membership_log(ctx["log"]), 7, "h")
    assert trust_from_local_state({}) is None


def test_ci_genesis_pin(monkeypatch):
    ctx = _setup_team()
    monkeypatch.setenv("SINDUK_TRUST_GENESIS", op_hash(ctx["log"][0]))
    check_pinned_genesis(ctx["log"])
    monkeypatch.setenv("SINDUK_TRUST_GENESIS", "0" * 64)
    with pytest.raises(GenesisMismatchError):
        check_pinned_genesis(ctx["log"])


# ----------------------------------------------------------------------
# CLI folder pull (sinduk sync): trust is stored per vault and enforced
# ----------------------------------------------------------------------


def _cli_pull_env(monkeypatch, tmp_path, ident):
    import sinduk.commands.sync as sync_cmd

    monkeypatch.setattr("sinduk.vault.VAULTS_DIR", str(tmp_path / "vaults"))
    monkeypatch.setattr("sinduk.vault.REGISTRY_PATH", str(tmp_path / "vaults" / "vault_registry.json"))
    monkeypatch.setattr("sinduk.v2_sync.get_user_identity", lambda: ident)
    return sync_cmd


def _pull(sync_cmd, share):
    from sinduk.core.transport import FolderTransport
    from sinduk.v2_sync import pull_v2

    res = pull_v2("team", FolderTransport(share))
    sync_cmd._report_pull("team", res)
    return res


def _state(tmp_path, name="team"):
    with open(tmp_path / "vaults" / name / "v2_state.json", encoding="utf-8") as f:
        return json.load(f)


def test_cli_pull_pins_trust_and_refuses_a_replaced_vault(monkeypatch, tmp_path):
    ctx = _setup_team()
    alice, a_ed, _ = ctx["alice"]
    bob, _, b_x = ctx["bob"]
    sync_cmd = _cli_pull_env(monkeypatch, tmp_path, bob)
    share = str(tmp_path / "share")

    _, h1 = push_folder_v2(share, "team", ctx["log"], [], 1, "", alice["user_id"], alice["device_id"], a_ed)
    assert _pull(sync_cmd, share)
    pinned = _state(tmp_path)["trust"]
    assert pinned["genesis_hash"] == op_hash(ctx["log"][0]) and pinned["bundle_seq"] == 1

    with open(os.path.join(share, "team.sinduk2"), "wb") as f:
        f.write(_forged_genesis_bundle(ctx["vault_id"], b_x, 2, h1))
    with pytest.raises(GenesisMismatchError):
        _pull(sync_cmd, share)
    assert _state(tmp_path)["trust"] == pinned  # nothing from the forged bundle was saved


def test_cli_first_pull_refuses_vault_this_identity_is_not_in(monkeypatch, tmp_path):
    ctx = _setup_team()
    alice, a_ed, _ = ctx["alice"]
    outsider = _person("Outsider")[0]
    sync_cmd = _cli_pull_env(monkeypatch, tmp_path, outsider)
    share = str(tmp_path / "share")
    push_folder_v2(share, "team", ctx["log"], [], 1, "", alice["user_id"], alice["device_id"], a_ed)
    with pytest.raises(NotAMemberError):
        _pull(sync_cmd, share)


def test_cli_first_pull_honours_ci_genesis_pin(monkeypatch, tmp_path):
    ctx = _setup_team()
    alice, a_ed, _ = ctx["alice"]
    sync_cmd = _cli_pull_env(monkeypatch, tmp_path, ctx["bob"][0])
    share = str(tmp_path / "share")
    push_folder_v2(share, "team", ctx["log"], [], 1, "", alice["user_id"], alice["device_id"], a_ed)
    monkeypatch.setenv("SINDUK_TRUST_GENESIS", "f" * 64)
    with pytest.raises(GenesisMismatchError):
        _pull(sync_cmd, share)


def test_cli_pull_sets_aside_local_edits_invalidated_by_rotation(monkeypatch, tmp_path, capsys):
    ctx = _setup_team()
    alice, a_ed, _ = ctx["alice"]
    bob, b_ed, _ = ctx["bob"]
    carol = ctx["carol"][0]
    sync_cmd = _cli_pull_env(monkeypatch, tmp_path, bob)
    share = str(tmp_path / "share")

    _, h1 = push_folder_v2(share, "team", ctx["log"], [], 1, "", alice["user_id"], alice["device_id"], a_ed)
    _pull(sync_cmd, share)

    # Bob edits offline at epoch 1 while Alice removes Carol and rotates to epoch 2
    state = _state(tmp_path)
    offline = create_signed_record(
        ctx["vault_key"], ctx["vault_id"], "s9", 1, 1, bob["user_id"], bob["device_id"], b_ed, value="offline"
    )
    state["records"] = [offline]
    with open(tmp_path / "vaults" / "team" / "v2_state.json", "w", encoding="utf-8") as f:
        json.dump(state, f)
    res = remove_member_and_rotate(
        ctx["log"], [], ctx["vault_key"], carol["user_id"], alice["user_id"], alice["device_id"], a_ed
    )
    push_folder_v2(share, "team", res.membership_log, [], 2, h1, alice["user_id"], alice["device_id"], a_ed)

    _pull(sync_cmd, share)
    after = _state(tmp_path)
    assert after["records"] == [] and [r["id"] for r in after["rejected_records"]] == ["s9"]
    assert after["trust"]["key_epoch"] == 2
    assert "set aside: s9" in capsys.readouterr().out
