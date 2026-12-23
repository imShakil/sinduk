"""Signed AEAD records, revisions, tombstones, and deterministic merge rules."""

import hashlib
import time
from dataclasses import dataclass, field
from typing import Any, Optional
from cryptography.hazmat.primitives.asymmetric import ed25519
from .crypto import encrypt_record_aead
from .identity import canonical_json, sign_bytes, verify_signature
from .membership import MembershipState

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
    """Verify record author has write role (editor/admin) in state and valid Ed25519 signature."""
    author = record.get("author", "")
    member = state.members.get(author)
    if not member or member.role not in WRITE_ROLES:
        return False
    return verify_signature(member.ed25519_pk, _signable_record_bytes(record), record.get("sig", ""))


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


def merge_records(
    local_records: list[dict[str, Any]],
    remote_records: list[dict[str, Any]],
    state: MembershipState,
) -> MergeResult:
    """Deterministically merge local and remote signed records verified against state."""
    winners: dict[str, dict[str, Any]] = {}
    history: dict[str, list[dict[str, Any]]] = {}
    conflicts: set[str] = set()

    for rec in [*local_records, *remote_records]:
        if not verify_record(rec, state):
            raise RecordError(f"Record '{rec.get('id')}' failed signature or role verification.")
        rid = str(rec["id"])
        existing = winners.get(rid)
        if existing is None:
            winners[rid] = rec
            continue

        if int(rec["rev"]) > int(existing["rev"]):
            history.setdefault(rid, []).append(existing)
            winners[rid] = rec
        elif int(rec["rev"]) < int(existing["rev"]):
            history.setdefault(rid, []).append(rec)
        else:
            winner, loser, is_conflict = _resolve_same_rev(existing, rec)
            winners[rid] = winner
            if is_conflict:
                conflicts.add(rid)
                history.setdefault(rid, []).append(loser)

    ordered = [winners[k] for k in sorted(winners)]
    return MergeResult(records=ordered, conflicts=sorted(conflicts), history=history)


def compact_tombstones(
    records: list[dict[str, Any]],
    max_age_days: int = 90,
    now: Optional[int] = None,
) -> list[dict[str, Any]]:
    """Drop tombstones older than max_age_days while keeping all active records."""
    cutoff = int(now if now is not None else time.time()) - (max_age_days * 86400)
    return [r for r in records if not r.get("deleted") or int(r.get("updated_at", 0)) >= cutoff]
