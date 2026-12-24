"""Atomic member removal with mandatory key rotation and exposure reporting."""

from dataclasses import dataclass, field
from typing import Any, Optional
from cryptography.hazmat.primitives.asymmetric import ed25519, x25519
from .crypto import decrypt_record_aead, generate_vault_aead_key, wrap_vault_key_for_public_key
from .identity import _b64u_encode
from .membership import MembershipError, MembershipState, create_signed_op, op_hash, replay_membership_log
from .records import WRITE_ROLES, create_signed_record


@dataclass(frozen=True)
class ExposedSecret:
    record_id: str
    label: str
    secret_type: str
    rev: int
    needs_rotation: bool = True


@dataclass
class RemovalRotationResult:
    membership_log: list[dict[str, Any]]
    records: list[dict[str, Any]]
    new_state: MembershipState
    new_vault_key: bytes
    exposure_report: list[ExposedSecret] = field(default_factory=list)


def remove_member_and_rotate(
    membership_log: list[dict[str, Any]],
    records: list[dict[str, Any]],
    old_vault_key: bytes,
    target_user_id: str,
    admin_user_id: str,
    admin_device_id: str,
    admin_ed_priv: ed25519.Ed25519PrivateKey,
    timestamp: Optional[int] = None,
) -> RemovalRotationResult:
    """
    Atomically remove target_user_id, rotate to a fresh AEAD key epoch,
    re-encrypt all active records, and return an exposure report.
    Aborts without mutating inputs if any active record fails to decrypt.
    """
    if target_user_id == admin_user_id:
        raise MembershipError("Admin cannot remove themselves during remove_member_and_rotate.")

    state = replay_membership_log(membership_log)
    if target_user_id not in state.members:
        raise MembershipError(f"User '{target_user_id}' is not an active member.")

    remove_op = create_signed_op(
        "remove_member",
        vault_id=state.vault_id,
        seq=state.head_seq + 1,
        prev_hash=state.head_hash,
        author_user_id=admin_user_id,
        author_ed_priv=admin_ed_priv,
        subject=target_user_id,
        timestamp=timestamp,
    )
    return _rotate_after(
        membership_log, [remove_op], records, old_vault_key, admin_user_id, admin_device_id, admin_ed_priv, timestamp
    )


def revoke_device_and_rotate(
    membership_log: list[dict[str, Any]],
    records: list[dict[str, Any]],
    old_vault_key: bytes,
    target_user_id: str,
    device_id: str,
    admin_user_id: str,
    admin_device_id: str,
    admin_ed_priv: ed25519.Ed25519PrivateKey,
    timestamp: Optional[int] = None,
) -> RemovalRotationResult:
    """Revoke one linked device of target_user_id and rotate, so that device can't read new writes."""
    state = replay_membership_log(membership_log)
    member = state.members.get(target_user_id)
    if member is None or device_id not in member.devices:
        raise MembershipError(f"Device '{device_id}' is not an active device of '{target_user_id}'.")
    keys = member.devices[device_id]
    revoke_op = create_signed_op(
        "revoke_device",
        vault_id=state.vault_id,
        seq=state.head_seq + 1,
        prev_hash=state.head_hash,
        author_user_id=admin_user_id,
        author_ed_priv=admin_ed_priv,
        subject=target_user_id,
        public_keys={
            "ed25519": _b64u_encode(keys["ed25519"]),
            "x25519": _b64u_encode(keys["x25519"]),
            "name": device_id,
        },
        timestamp=timestamp,
    )
    return _rotate_after(
        membership_log, [revoke_op], records, old_vault_key, admin_user_id, admin_device_id, admin_ed_priv, timestamp
    )


def rotate_vault_key(
    membership_log: list[dict[str, Any]],
    records: list[dict[str, Any]],
    old_vault_key: bytes,
    admin_user_id: str,
    admin_device_id: str,
    admin_ed_priv: ed25519.Ed25519PrivateKey,
    timestamp: Optional[int] = None,
) -> RemovalRotationResult:
    """Rotate to a fresh key epoch without changing membership."""
    return _rotate_after(
        membership_log, [], records, old_vault_key, admin_user_id, admin_device_id, admin_ed_priv, timestamp
    )


def wraps_for_state(state: MembershipState, vault_key: bytes) -> dict[str, str]:
    """Wrap vault_key for every member (keyed by user_id) and every linked device (keyed by device_id)."""
    wraps: dict[str, str] = {}
    for uid, member in state.members.items():
        wraps[uid] = _b64u_encode(
            wrap_vault_key_for_public_key(vault_key, x25519.X25519PublicKey.from_public_bytes(member.x25519_pk))
        )
        for dev_id, dev in member.devices.items():
            wraps[dev_id] = _b64u_encode(
                wrap_vault_key_for_public_key(vault_key, x25519.X25519PublicKey.from_public_bytes(dev["x25519"]))
            )
    return wraps


def _rotate_after(
    membership_log: list[dict[str, Any]],
    pre_ops: list[dict[str, Any]],
    records: list[dict[str, Any]],
    old_vault_key: bytes,
    admin_user_id: str,
    admin_device_id: str,
    admin_ed_priv: ed25519.Ed25519PrivateKey,
    timestamp: Optional[int],
) -> RemovalRotationResult:
    """
    Append pre_ops, then a rotate_key op wrapping a fresh key for everyone still in the vault,
    and re-sign every record at the new epoch. Nothing is mutated if a record fails to decrypt.
    """
    old_state = replay_membership_log(membership_log)
    staged = replay_membership_log([*membership_log, *pre_ops], expected_vault_id=old_state.vault_id)
    new_epoch = staged.key_epoch + 1
    new_vault_key = generate_vault_aead_key()

    # 1. Decrypt all active records under old_vault_key before building anything
    plain_by_id: dict[str, dict[str, str]] = {}
    exposure_report: list[ExposedSecret] = []
    for rec in records:
        if rec.get("deleted"):
            continue
        plain = decrypt_record_aead(
            old_vault_key,
            vault_id=old_state.vault_id,
            record_id=str(rec["id"]),
            rev=int(rec["rev"]),
            key_epoch=int(rec["key_epoch"]),
            ciphertext_b64=rec["ciphertext"],
            nonce_b64=rec["nonce"],
        )
        plain_by_id[str(rec["id"])] = plain
        exposure_report.append(ExposedSecret(str(rec["id"]), plain["label"], plain["type"], int(rec["rev"])))

    # 2. rotate_key wraps the new key for every remaining member and device
    prev_hash = op_hash(pre_ops[-1]) if pre_ops else old_state.head_hash
    rotate_op = create_signed_op(
        "rotate_key",
        vault_id=old_state.vault_id,
        seq=staged.head_seq + 1,
        prev_hash=prev_hash,
        author_user_id=admin_user_id,
        author_ed_priv=admin_ed_priv,
        subject=old_state.vault_id,
        key_epoch=new_epoch,
        wraps=wraps_for_state(staged, new_vault_key),
        timestamp=timestamp,
    )
    new_log = [*membership_log, *pre_ops, rotate_op]
    new_state = replay_membership_log(new_log, expected_vault_id=old_state.vault_id)

    # 3. Re-encrypt and re-sign every record under new_epoch, tombstones included, so each
    #    record is authored by a current writer at the current epoch (see verify_record).
    new_records = _resign_records(
        records,
        plain_by_id,
        new_vault_key,
        old_state.vault_id,
        new_epoch,
        admin_user_id,
        admin_device_id,
        admin_ed_priv,
        timestamp,
    )
    return RemovalRotationResult(
        membership_log=new_log,
        records=new_records,
        new_state=new_state,
        new_vault_key=new_vault_key,
        exposure_report=exposure_report,
    )


def _resign_records(
    records: list[dict[str, Any]],
    plain_by_id: dict[str, dict[str, str]],
    vault_key: bytes,
    vault_id: str,
    key_epoch: int,
    admin_user_id: str,
    admin_device_id: str,
    admin_ed_priv: ed25519.Ed25519PrivateKey,
    timestamp: Optional[int],
) -> list[dict[str, Any]]:
    """Re-sign records as the admin at rev+1; records in plain_by_id are re-encrypted, tombstones stay empty."""
    out: list[dict[str, Any]] = []
    for rec in records:
        rid = str(rec["id"])
        plain = plain_by_id.get(rid)
        if not rec.get("deleted") and plain is None:
            out.append(dict(rec))
            continue
        out.append(
            create_signed_record(
                vault_key,
                vault_id=vault_id,
                record_id=rid,
                rev=int(rec["rev"]) + 1,
                key_epoch=key_epoch,
                author_user_id=admin_user_id,
                author_device_id=admin_device_id,
                author_ed_priv=admin_ed_priv,
                label=plain["label"] if plain else "",
                secret_type=plain["type"] if plain else "token",
                value=plain["value"] if plain else "",
                deleted=bool(rec.get("deleted")),
                timestamp=timestamp,
            )
        )
    return out


@dataclass
class RoleChangeResult:
    membership_log: list[dict[str, Any]]
    records: list[dict[str, Any]]
    new_state: MembershipState
    resigned: list[str] = field(default_factory=list)


def change_role(
    membership_log: list[dict[str, Any]],
    records: list[dict[str, Any]],
    vault_key: bytes,
    target_user_id: str,
    new_role: str,
    admin_user_id: str,
    admin_device_id: str,
    admin_ed_priv: ed25519.Ed25519PrivateKey,
    timestamp: Optional[int] = None,
) -> RoleChangeResult:
    """
    Append a signed set_role op. When a writer is demoted to a read-only role, re-sign their
    records as the admin so every record stays authored by a current writer.
    """
    state = replay_membership_log(membership_log)
    if target_user_id not in state.members:
        raise MembershipError(f"User '{target_user_id}' is not an active member.")

    op = create_signed_op(
        "set_role",
        vault_id=state.vault_id,
        seq=state.head_seq + 1,
        prev_hash=state.head_hash,
        author_user_id=admin_user_id,
        author_ed_priv=admin_ed_priv,
        subject=target_user_id,
        role=new_role,
        timestamp=timestamp,
    )
    new_log = [*membership_log, op]
    new_state = replay_membership_log(new_log, expected_vault_id=state.vault_id)

    was_writer = state.members[target_user_id].role in WRITE_ROLES
    if not was_writer or new_role in WRITE_ROLES:
        return RoleChangeResult(new_log, [dict(r) for r in records], new_state)

    authored = [r for r in records if r.get("author") == target_user_id]
    plain_by_id = {
        str(r["id"]): decrypt_record_aead(
            vault_key,
            vault_id=state.vault_id,
            record_id=str(r["id"]),
            rev=int(r["rev"]),
            key_epoch=int(r["key_epoch"]),
            ciphertext_b64=r["ciphertext"],
            nonce_b64=r["nonce"],
        )
        for r in authored
        if not r.get("deleted")
    }
    resigned_records = {
        str(r["id"]): r
        for r in _resign_records(
            authored,
            plain_by_id,
            vault_key,
            state.vault_id,
            state.key_epoch,
            admin_user_id,
            admin_device_id,
            admin_ed_priv,
            timestamp,
        )
    }
    out = [resigned_records.get(str(r["id"]), dict(r)) for r in records]
    return RoleChangeResult(new_log, out, new_state, resigned=sorted(resigned_records))
