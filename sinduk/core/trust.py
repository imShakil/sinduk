"""
Per-vault trust state: what a client has already accepted, so storage can't rewind or replace it.

A client pins, per vault:

- ``genesis_hash``       the first membership op it trusted (#148): a bundle with a
                         different genesis for the same vault_id is a different vault.
- ``membership_head`` /  the last op and length of the log it trusted (#149): a new log
  ``membership_len``     must contain that op at that position, i.e. extend the old log.
- ``key_epoch``          epochs only move forward.
- ``bundle_seq`` /       a bundle older than the last one seen is a rollback; the same
  ``bundle_hash``        seq with different content is equivocation.

On the first pull of a vault there is nothing pinned yet. The client then requires
that it is itself a member of the bundle's log, and (when known, e.g. from an invite)
that the member who added it is the expected inviter. After that, the trust state is
written and every later bundle is checked against it.
"""

from __future__ import annotations

from dataclasses import asdict, dataclass
from typing import Any, Optional

from .membership import MembershipState, op_hash


class TrustError(ValueError):
    """A bundle contradicts what this client has already accepted for the vault."""


class GenesisMismatchError(TrustError):
    """The bundle's membership log starts from a different genesis than the pinned one."""


class MembershipRollbackError(TrustError):
    """The bundle's membership log does not extend the log this client already accepted."""


class BundleRollbackError(TrustError):
    """The bundle is older than, or conflicts with, the last bundle this client accepted."""


class NotAMemberError(TrustError):
    """This client is not a member of the bundle's membership log."""


@dataclass
class TrustState:
    vault_id: str
    genesis_hash: str
    membership_head: str
    membership_len: int
    key_epoch: int
    bundle_seq: int = 0
    bundle_hash: str = ""

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)

    @classmethod
    def from_dict(cls, data: Optional[dict[str, Any]]) -> Optional["TrustState"]:
        """Load trust state; returns None when data holds no pinned genesis."""
        if not data or not data.get("genesis_hash"):
            return None
        return cls(
            vault_id=str(data["vault_id"]),
            genesis_hash=str(data["genesis_hash"]),
            membership_head=str(data["membership_head"]),
            membership_len=int(data["membership_len"]),
            key_epoch=int(data["key_epoch"]),
            bundle_seq=int(data.get("bundle_seq", 0)),
            bundle_hash=str(data.get("bundle_hash", "")),
        )


def trust_from_log(
    membership_log: list[dict[str, Any]],
    state: MembershipState,
    bundle_seq: int = 0,
    bundle_hash: str = "",
) -> TrustState:
    """Build the trust state to pin after accepting a verified log (and optionally a bundle)."""
    return TrustState(
        vault_id=state.vault_id,
        genesis_hash=op_hash(membership_log[0]),
        membership_head=state.head_hash,
        membership_len=len(membership_log),
        key_epoch=state.key_epoch,
        bundle_seq=bundle_seq,
        bundle_hash=bundle_hash,
    )


def _adder_of(membership_log: list[dict[str, Any]], user_id: str) -> Optional[str]:
    """Return the author of the op that made user_id a member (genesis or add_member)."""
    for op in membership_log:
        if op.get("subject") == user_id and op.get("type") in ("genesis", "add_member"):
            return str(op.get("author", ""))
    return None


def check_first_contact(
    membership_log: list[dict[str, Any]],
    state: MembershipState,
    self_user_id: Optional[str],
    expected_inviter: Optional[str] = None,
    self_device_id: Optional[str] = None,
) -> None:
    """
    Checks for a vault with nothing pinned yet: this client must be a member, added by the
    inviter. A linked device (self_device_id) must be listed as a device of exactly the account
    it was told it belongs to (self_user_id), so storage can't make it adopt another owner.
    """
    if self_device_id:
        owner = device_owner(state, self_device_id)
        if not self_user_id or owner != self_user_id:
            raise NotAMemberError(
                f"This device ({self_device_id}) is not linked to '{self_user_id or '?'}' in vault '{state.vault_id}'."
            )
        return
    if not self_user_id:
        raise NotAMemberError("No local identity to check membership against; refusing an unpinned vault.")
    if self_user_id not in state.members:
        raise NotAMemberError(f"This identity ({self_user_id}) is not a member of vault '{state.vault_id}'.")
    if expected_inviter:
        adder = _adder_of(membership_log, self_user_id)
        if adder != expected_inviter:
            raise TrustError(
                f"Membership in vault '{state.vault_id}' was granted by '{adder}', not the expected inviter "
                f"'{expected_inviter}'."
            )


def device_owner(state: MembershipState, device_id: str) -> Optional[str]:
    """The member a linked device belongs to, or None."""
    return next((uid for uid, m in state.members.items() if device_id in m.devices), None)


def check_extends_trust(
    membership_log: list[dict[str, Any]],
    state: MembershipState,
    trust: TrustState,
    bundle_seq: Optional[int] = None,
    bundle_hash: str = "",
) -> None:
    """Checks for a vault already pinned: same genesis, log extends the pinned log, nothing rolls back."""
    if state.vault_id != trust.vault_id:
        raise TrustError(f"Bundle is for vault '{state.vault_id}', expected '{trust.vault_id}'.")
    if not membership_log or op_hash(membership_log[0]) != trust.genesis_hash:
        raise GenesisMismatchError(
            f"Vault '{trust.vault_id}' has a different genesis than the one this client trusts. "
            "It may have been replaced by whoever controls the storage."
        )
    if len(membership_log) < trust.membership_len or op_hash(membership_log[trust.membership_len - 1]) != (
        trust.membership_head
    ):
        raise MembershipRollbackError(
            f"Membership log for vault '{trust.vault_id}' does not extend the log this client already accepted "
            f"({trust.membership_len} ops). It may be an older or rewritten log."
        )
    if state.key_epoch < trust.key_epoch:
        raise MembershipRollbackError(
            f"Key epoch {state.key_epoch} is older than the accepted epoch {trust.key_epoch}."
        )
    if bundle_seq is None:
        return
    if bundle_seq < trust.bundle_seq:
        raise BundleRollbackError(f"Rollback rejected: bundle_seq {bundle_seq} < last accepted {trust.bundle_seq}.")
    if bundle_seq == trust.bundle_seq and trust.bundle_hash and bundle_hash != trust.bundle_hash:
        raise BundleRollbackError(f"Two different bundles claim bundle_seq {bundle_seq} for vault '{trust.vault_id}'.")
