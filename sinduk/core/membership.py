"""Signed, hash-chained membership log and materialized members view."""

import hashlib
import sqlite3
import time
from dataclasses import dataclass, field
from typing import Any, Optional
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ed25519
from .identity import (
    _b64u_decode,
    _b64u_encode,
    canonical_json,
    derive_user_id,
    sign_bytes,
    verify_signature,
)

VALID_ROLES = {"viewer", "editor", "admin"}
VALID_OP_TYPES = {
    "genesis",
    "add_member",
    "remove_member",
    "set_role",
    "add_device",
    "revoke_device",
    "rotate_key",
}


class MembershipError(ValueError):
    """Raised when a membership operation or log fails cryptographic or RBAC validation."""


class ForkError(MembershipError):
    """Raised when a membership log fork (two ops sharing prev_hash) is detected."""


@dataclass
class MemberRecord:
    user_id: str
    name: str
    role: str
    ed25519_pk: bytes
    x25519_pk: bytes
    added_at: int
    devices: dict[str, dict[str, bytes]] = field(default_factory=dict)


@dataclass
class MembershipState:
    vault_id: str
    head_hash: str
    head_seq: int
    key_epoch: int
    members: dict[str, MemberRecord] = field(default_factory=dict)
    wrapped_keys: dict[str, str] = field(default_factory=dict)


def op_hash(op: dict[str, Any]) -> str:
    """Compute SHA-256 hex digest over the full signed operation."""
    return hashlib.sha256(canonical_json(op)).hexdigest()


def _signable_op_bytes(op: dict[str, Any]) -> bytes:
    unsigned = {k: v for k, v in op.items() if k != "sig"}
    return canonical_json(unsigned)


def create_signed_op(
    op_type: str,
    vault_id: str,
    seq: int,
    prev_hash: str,
    author_user_id: str,
    author_ed_priv: ed25519.Ed25519PrivateKey,
    subject: str,
    role: Optional[str] = None,
    public_keys: Optional[dict[str, str]] = None,
    key_epoch: Optional[int] = None,
    wraps: Optional[dict[str, str]] = None,
    timestamp: Optional[int] = None,
) -> dict[str, Any]:
    """Construct and sign a membership operation with author_ed_priv."""
    if op_type not in VALID_OP_TYPES:
        raise MembershipError(f"Unknown op type: {op_type}")
    author_pk_raw = author_ed_priv.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    op: dict[str, Any] = {
        "seq": seq,
        "prev_hash": prev_hash,
        "vault_id": vault_id,
        "type": op_type,
        "subject": subject,
        "author": author_user_id,
        "author_pk": _b64u_encode(author_pk_raw),
        "timestamp": int(timestamp if timestamp is not None else time.time()),
    }
    if role is not None:
        op["role"] = role
    if public_keys is not None:
        op["public_keys"] = public_keys
    if key_epoch is not None:
        op["key_epoch"] = key_epoch
    if wraps is not None:
        op["wraps"] = wraps

    op["sig"] = sign_bytes(author_ed_priv, _signable_op_bytes(op))
    return op


def _decode_member_keys(public_keys: Optional[dict]) -> tuple[bytes, bytes, str]:
    if not isinstance(public_keys, dict):
        raise MembershipError("Missing public_keys in membership operation.")
    ed_pk = _b64u_decode(public_keys["ed25519"])
    x_pk = _b64u_decode(public_keys["x25519"])
    name = str(public_keys.get("name", "")).strip() or "member"
    if len(ed_pk) != 32 or len(x_pk) != 32:
        raise MembershipError("Member public keys must be 32 raw bytes each.")
    return ed_pk, x_pk, name


def _apply_genesis(op: dict[str, Any]) -> MembershipState:
    if op.get("seq") != 0 or op.get("prev_hash") != "":
        raise MembershipError("Genesis op must have seq=0 and empty prev_hash.")
    author_pk = _b64u_decode(op["author_pk"])
    if op.get("author") != derive_user_id(author_pk):
        raise MembershipError("Genesis author does not match author_pk fingerprint.")
    if not verify_signature(author_pk, _signable_op_bytes(op), op.get("sig", "")):
        raise MembershipError("Invalid genesis signature.")

    ed_pk, x_pk, name = _decode_member_keys(op.get("public_keys"))
    subject = op["subject"]
    _require_subject_matches_key(subject, ed_pk)
    state = MembershipState(
        vault_id=op["vault_id"],
        head_hash=op_hash(op),
        head_seq=0,
        key_epoch=int(op.get("key_epoch") or 1),
    )
    state.members[subject] = MemberRecord(
        user_id=subject,
        name=name,
        role="admin",
        ed25519_pk=ed_pk,
        x25519_pk=x_pk,
        added_at=int(op.get("timestamp", 0)),
    )
    if isinstance(op.get("wraps"), dict):
        state.wrapped_keys = dict(op["wraps"])
    return state


def _verify_admin_op(state: MembershipState, op: dict[str, Any]) -> None:
    if op.get("vault_id") != state.vault_id:
        raise MembershipError("Op vault_id mismatch.")
    if op.get("seq") != state.head_seq + 1:
        raise MembershipError(f"Expected seq {state.head_seq + 1}, got {op.get('seq')}.")
    if op.get("prev_hash") != state.head_hash:
        raise ForkError("Membership log fork or broken hash chain detected.")

    author = op.get("author", "")
    author_member = state.members.get(author)
    if not author_member:
        raise MembershipError(f"Author '{author}' is not a member at seq {op.get('seq')}.")
    # Members may link their own devices; everything else (including revoking a device,
    # which must rotate the key) needs an admin.
    self_link = op.get("type") == "add_device" and op.get("subject") == author
    if author_member.role != "admin" and not self_link:
        raise MembershipError(f"Author '{author}' is not an admin at seq {op.get('seq')}.")

    author_pk = _b64u_decode(op["author_pk"])
    if author_pk not in member_signing_keys(author_member):
        raise MembershipError("Op author_pk is not a registered key of its author.")
    if not verify_signature(author_pk, _signable_op_bytes(op), op.get("sig", "")):
        raise MembershipError(f"Invalid signature on op seq {op.get('seq')}.")


def member_signing_keys(member: MemberRecord) -> list[bytes]:
    """Ed25519 keys that may sign for a member: their identity key and each active linked device."""
    return [member.ed25519_pk, *(dev["ed25519"] for dev in member.devices.values())]


def device_signing_key(member: MemberRecord, device_id: str) -> Optional[bytes]:
    """The key a record or bundle signed by device_id must verify with, or None if unknown."""
    if device_id in member.devices:
        return member.devices[device_id]["ed25519"]
    return None


def _require_subject_matches_key(subject: str, ed_pk: bytes) -> None:
    """A member's user_id is the fingerprint of their signing key; keys can't be registered under another ID."""
    if subject != derive_user_id(ed_pk):
        raise MembershipError(f"Subject '{subject}' does not match the fingerprint of its Ed25519 key.")


def _handle_add_member(state: MembershipState, op: dict[str, Any]) -> None:
    subject = op["subject"]
    role = op.get("role", "viewer")
    if role not in VALID_ROLES:
        raise MembershipError(f"Invalid role: {role}")
    ed_pk, x_pk, name = _decode_member_keys(op.get("public_keys"))
    _require_subject_matches_key(subject, ed_pk)
    state.members[subject] = MemberRecord(
        user_id=subject,
        name=name,
        role=role,
        ed25519_pk=ed_pk,
        x25519_pk=x_pk,
        added_at=int(op.get("timestamp", 0)),
    )
    if isinstance(op.get("wraps"), dict):
        state.wrapped_keys.update(op["wraps"])


def _handle_remove_member(state: MembershipState, op: dict[str, Any]) -> None:
    subject = op["subject"]
    state.members.pop(subject, None)
    state.wrapped_keys.pop(subject, None)


def _handle_set_role(state: MembershipState, op: dict[str, Any]) -> None:
    subject = op["subject"]
    role = op.get("role", "")
    if role not in VALID_ROLES or subject not in state.members:
        raise MembershipError(f"Cannot set role '{role}' for '{subject}'.")
    state.members[subject].role = role


def _handle_rotate_key(state: MembershipState, op: dict[str, Any]) -> None:
    new_epoch = op.get("key_epoch")
    if not isinstance(new_epoch, int) or new_epoch != state.key_epoch + 1:
        raise MembershipError(f"rotate_key must move to epoch {state.key_epoch + 1}, got {new_epoch!r}.")
    if not isinstance(op.get("wraps"), dict) or not op["wraps"]:
        raise MembershipError("rotate_key must carry wraps for the remaining members.")
    state.key_epoch = new_epoch
    state.wrapped_keys = dict(op["wraps"])


def _handle_add_device(state: MembershipState, op: dict[str, Any]) -> None:
    subject = op["subject"]
    if subject not in state.members:
        raise MembershipError(f"Unknown member '{subject}' for add_device.")
    ed_pk, x_pk, dev_id = _decode_member_keys(op.get("public_keys"))
    state.members[subject].devices[dev_id] = {"ed25519": ed_pk, "x25519": x_pk}
    if isinstance(op.get("wraps"), dict):
        state.wrapped_keys.update(op["wraps"])


def _handle_revoke_device(state: MembershipState, op: dict[str, Any]) -> None:
    subject = op["subject"]
    if subject in state.members:
        dev_id = str((op.get("public_keys") or {}).get("name", ""))
        state.members[subject].devices.pop(dev_id, None)
        state.wrapped_keys.pop(dev_id, None)


_OP_HANDLERS = {
    "add_member": _handle_add_member,
    "remove_member": _handle_remove_member,
    "set_role": _handle_set_role,
    "rotate_key": _handle_rotate_key,
    "add_device": _handle_add_device,
    "revoke_device": _handle_revoke_device,
}


def _apply_op_mutation(state: MembershipState, op: dict[str, Any]) -> None:
    op_type = op["type"]
    handler = _OP_HANDLERS.get(op_type)
    if handler is None:
        raise MembershipError(f"Unsupported op type in chain: {op_type}")
    handler(state, op)


def replay_membership_log(ops: list[dict[str, Any]], expected_vault_id: Optional[str] = None) -> MembershipState:
    """Verify every signature and hash link in ops and return the resulting MembershipState."""
    if not ops:
        raise MembershipError("Membership log cannot be empty.")

    seen_prev_hashes: set[str] = set()
    first = ops[0]
    if first.get("type") != "genesis":
        raise MembershipError("First membership operation must be 'genesis'.")
    if expected_vault_id and first.get("vault_id") != expected_vault_id:
        raise MembershipError("Genesis vault_id does not match expected vault_id.")

    seen_prev_hashes.add(first.get("prev_hash", ""))
    state = _apply_genesis(first)

    for op in ops[1:]:
        prev_h = op.get("prev_hash", "")
        if prev_h in seen_prev_hashes:
            raise ForkError(f"Fork detected: duplicate prev_hash '{prev_h}'.")
        seen_prev_hashes.add(prev_h)
        _verify_admin_op(state, op)
        _apply_op_mutation(state, op)
        state.head_seq = op["seq"]
        state.head_hash = op_hash(op)

    return state


def materialize_members_db(conn: sqlite3.Connection, state: MembershipState) -> None:
    """Write the replayed MembershipState into the local materialized 'members' view table."""
    conn.execute("DELETE FROM members")
    for member in state.members.values():
        wrapped = state.wrapped_keys.get(member.user_id, "").encode("ascii")
        conn.execute(
            "INSERT INTO members (user_id, user_name, role, wrapped_key, added_at, public_key) "
            "VALUES (?, ?, ?, ?, ?, ?)",
            (
                member.user_id,
                member.name,
                member.role,
                wrapped,
                member.added_at,
                _b64u_encode(member.x25519_pk),
            ),
        )
    conn.commit()
