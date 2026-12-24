"""Server-side proof that a member was removed from a vault (#153).

The relay cannot decrypt records, but the membership log in a Bundle v2 is signed plaintext.
Offboarding a person from a vault counts as done only when the vault's current bundle verifies
and its log removes that person with a signed ``remove_member`` followed by a ``rotate_key``.
Approving or rejecting a relay-side request proves nothing.
"""

from __future__ import annotations

from typing import Optional

from .bundle import BundleError, decode_and_verify_bundle_v2
from .membership import MembershipError, op_hash
from .records import RecordError


def bundle_genesis_hash(blob: bytes) -> str:
    """The genesis op hash of a bundle's log, or "" if the blob is not a verifiable Bundle v2."""
    try:
        verified = decode_and_verify_bundle_v2(blob, allow_untrusted=True)
    except (BundleError, MembershipError, RecordError, ValueError):
        return ""
    return op_hash(verified.membership_log[0]) if verified.membership_log else ""


def removal_verified(blob: bytes, subject_user_id: str, expected_genesis: Optional[str] = None) -> bool:
    """
    True if ``blob`` is a valid Bundle v2 whose signed log removes ``subject_user_id`` and then
    rotates the vault key, and the subject is not a member again at the head of the log.

    ``expected_genesis`` (the vault's genesis hash recorded when offboarding began) guards against
    a writer uploading a freshly forged vault whose log merely looks like a removal.
    """
    if not subject_user_id:
        return False
    try:
        verified = decode_and_verify_bundle_v2(blob, allow_untrusted=True)
    except (BundleError, MembershipError, RecordError, ValueError):
        return False
    log = verified.membership_log
    if not log or (expected_genesis and op_hash(log[0]) != expected_genesis):
        return False
    if subject_user_id in verified.state.members:
        return False

    removed_at = max(
        (i for i, op in enumerate(log) if op.get("type") == "remove_member" and op.get("subject") == subject_user_id),
        default=-1,
    )
    if removed_at < 0:
        return False
    return any(op.get("type") == "rotate_key" for op in log[removed_at + 1 :])
