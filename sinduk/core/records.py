"""Signed AEAD records, revisions, tombstones, and deterministic merge rules."""

import hashlib
import time
from dataclasses import dataclass, field
from typing import Any, Optional
from cryptography.hazmat.primitives.asymmetric import ed25519
from .crypto import encrypt_record_aead
from .identity import canonical_json, sign_bytes, verify_signature
from .membership import MembershipState, device_signing_key

WRITE_ROLES = {"editor", "admin"}
DEFAULT_RECORD_TYPE = "token"


class RecordError(ValueError):
    """Raised when a signed record fails signature or role validation."""


def _signable_record_bytes(record: dict[str, Any]) -> bytes:
    unsigned = {k: v for k, v in record.items() if k != "sig"}
    return canonical_json(unsigned)


def create_signed_record(
    vault_key: bytes,
    vault_id: str,
    record_id: str,
    rev: int,
    key_epoch: int,
    author_user_id: str,
    author_device_id: str,
    author_ed_priv: ed25519.Ed25519PrivateKey,
    label: str = "",
    secret_type: str = DEFAULT_RECORD_TYPE,
    value: str = "",
    deleted: bool = False,
    timestamp: Optional[int] = None,
) -> dict[str, Any]:
    """Create and Ed25519-sign an encrypted record (or tombstone when deleted=True)."""
    if deleted:
        ciphertext, nonce = "", ""
    else:
        ciphertext, nonce = encrypt_record_aead(
            vault_key,
            vault_id=vault_id,
            record_id=record_id,
            rev=rev,
            key_epoch=key_epoch,
            label=label,
            secret_type=secret_type,
            value=value,
        )

    rec: dict[str, Any] = {
        "id": record_id,
        "ciphertext": ciphertext,
        "nonce": nonce,
        "key_epoch": key_epoch,
        "rev": rev,
        "author": author_user_id,
        "author_device": author_device_id,
        "updated_at": int(timestamp if timestamp is not None else time.time()),
        "deleted": deleted,
    }
    rec["sig"] = sign_bytes(author_ed_priv, _signable_record_bytes(rec))
    return rec


def verify_record(record: dict[str, Any], state: MembershipState) -> bool:
    """
    Verify a record against the current membership state.

    The author must currently hold a write role (editor/admin), the record must be at the
    current key epoch, and the Ed25519 signature must be valid. Admins keep every record valid:
    removing a member rotates the key and re-signs all records (tombstones included), and
    demoting a writer re-signs that writer's records. So a record by a removed or demoted
    member, or from an older epoch, is never legitimately in a bundle.
    """
    author = record.get("author", "")
    member = state.members.get(author)
    if not member or member.role not in WRITE_ROLES:
        return False
    if int(record.get("key_epoch", -1)) != state.key_epoch:
        return False
    return verify_member_signature(
        member, record.get("author_device", ""), _signable_record_bytes(record), record.get("sig", "")
    )


def verify_member_signature(member, author_device: str, payload: bytes, sig: str) -> bool:
    """
    A member signs with their identity key, or with a linked device's key. A record or bundle
    names the device in author_device; a linked device's signature must use that device's key.
    """
    device_key = device_signing_key(member, author_device)
    if device_key is not None:
        return verify_signature(device_key, payload, sig)
    return verify_signature(member.ed25519_pk, payload, sig)


def _sig_tiebreak(record: dict[str, Any]) -> str:
    return hashlib.sha256(str(record.get("sig", "")).encode("ascii")).hexdigest()


def _resolve_same_rev(
    current: dict[str, Any], candidate: dict[str, Any]
) -> tuple[dict[str, Any], dict[str, Any], bool]:
    """Resolve two valid records with equal rev. Returns (winner, loser, is_conflict)."""
    if current.get("sig") == candidate.get("sig"):
        return current, candidate, False

    if bool(current.get("deleted")) != bool(candidate.get("deleted")):
        if candidate.get("deleted"):
            return candidate, current, True
        return current, candidate, True

    if _sig_tiebreak(candidate) < _sig_tiebreak(current):
        return candidate, current, True
    return current, candidate, True


@dataclass
class MergeResult:
    records: list[dict[str, Any]]
    conflicts: list[str] = field(default_factory=list)
    history: dict[str, list[dict[str, Any]]] = field(default_factory=dict)
    # Local records no longer valid under the merged state (e.g. written before a remote
    # key rotation). They are kept out of the result and must be re-applied by a writer.
    rejected_local: list[dict[str, Any]] = field(default_factory=list)


def merge_records(
    local_records: list[dict[str, Any]],
    remote_records: list[dict[str, Any]],
    state: MembershipState,
) -> MergeResult:
    """
    Deterministically merge local and remote signed records verified against state.

    Every remote record must be valid (RecordError otherwise). Local records that are no
    longer valid under state are returned in ``rejected_local`` instead of failing the merge.
    """
    valid_local, rejected_local = _partition_valid(local_records, remote_records, state)

    winners: dict[str, dict[str, Any]] = {}
    history: dict[str, list[dict[str, Any]]] = {}
    conflicts: set[str] = set()
    for rec in [*valid_local, *remote_records]:
        rid = str(rec["id"])
        existing = winners.get(rid)
        winner, loser, is_conflict = (rec, None, False) if existing is None else _pick_winner(existing, rec)
        winners[rid] = winner
        if loser is not None:
            history.setdefault(rid, []).append(loser)
        if is_conflict:
            conflicts.add(rid)

    ordered = [winners[k] for k in sorted(winners)]
    return MergeResult(records=ordered, conflicts=sorted(conflicts), history=history, rejected_local=rejected_local)


def _partition_valid(
    local_records: list[dict[str, Any]],
    remote_records: list[dict[str, Any]],
    state: MembershipState,
) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    """Require every remote record to be valid; split local records into (valid, rejected)."""
    for rec in remote_records:
        if not verify_record(rec, state):
            raise RecordError(f"Record '{rec.get('id')}' failed signature or role verification.")
    checked = [(rec, verify_record(rec, state)) for rec in local_records]
    return [rec for rec, ok in checked if ok], [rec for rec, ok in checked if not ok]


def _pick_winner(
    existing: dict[str, Any], candidate: dict[str, Any]
) -> tuple[dict[str, Any], Optional[dict[str, Any]], bool]:
    """Return (winner, loser to keep in history or None, is_conflict) for two versions of a record."""
    if int(candidate["rev"]) > int(existing["rev"]):
        return candidate, existing, False
    if int(candidate["rev"]) < int(existing["rev"]):
        return existing, candidate, False
    winner, loser, is_conflict = _resolve_same_rev(existing, candidate)
    return winner, (loser if is_conflict else None), is_conflict


def compact_tombstones(
    records: list[dict[str, Any]],
    max_age_days: int = 90,
    now: Optional[int] = None,
) -> list[dict[str, Any]]:
    """Drop tombstones older than max_age_days while keeping all active records."""
    cutoff = int(now if now is not None else time.time()) - (max_age_days * 86400)
    return [r for r in records if not r.get("deleted") or int(r.get("updated_at", 0)) >= cutoff]
