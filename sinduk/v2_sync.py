"""
Bundle v2 sync over any Transport: the relay's /api/v2, a shared folder, or S3 (#146).

This is the only way ``sinduk sync`` and the web UI's auto-sync move a vault. A bundle is signed
by its author and its records are encrypted under the vault key, which only members' own keys
unwrap. Whoever stores it, including a relay operator who sees every bearer token, cannot read
the secrets.
"""

from __future__ import annotations

import hashlib
import json
import os
import struct
from dataclasses import dataclass, field
from typing import Any

import click

from .core.bundle import BUNDLE_V2_MAGIC, compute_record_digest, encode_bundle_v2
from .core.folder_sync import FolderPullResult, merge_bundle_v2
from .core.identity import load_device_keys
from .core.membership import replay_membership_log
from .core.transport import Transport, TransportConflictError
from .core.trust import BundleRollbackError, MembershipRollbackError, trust_from_log
from .trust_store import check_pinned_genesis, trust_from_local_state
from .v2_vault import V2Vault, is_v2, state_path
from .vault import VaultManager, get_user_identity, linked_device_id


class MembershipForkError(click.ClickException):
    """Local membership changes are unpushed and the shared copy changed too."""


@dataclass
class PullOutcome:
    bundle_seq: int
    records: int
    up_to_date: bool = False
    conflicts: list[str] = field(default_factory=list)
    set_aside: list[str] = field(default_factory=list)


@dataclass
class PushOutcome:
    bundle_seq: int
    etag: str
    updated: bool
    merged_remote: bool = False
    attempts: int = 1


def _sha256(blob: bytes) -> str:
    return hashlib.sha256(blob).hexdigest()


def bundle_header(blob: bytes) -> dict[str, Any]:
    """The bundle's signed header (unverified; for display and change detection only)."""
    offset = len(BUNDLE_V2_MAGIC)
    if not blob.startswith(BUNDLE_V2_MAGIC) or len(blob) < offset + 4:
        return {}
    header_len = struct.unpack(">I", blob[offset : offset + 4])[0]
    try:
        return json.loads(blob[offset + 4 : offset + 4 + header_len].decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError):
        return {}


def _content_id(membership_head: Any, record_digest: Any) -> str:
    return f"{membership_head}:{record_digest}"


def _local_content_id(state: dict[str, Any]) -> str:
    head = replay_membership_log(state["membership_log"]).head_hash
    return _content_id(head, compute_record_digest(state.get("records", [])))


def local_sync_state(vault_dir: str) -> str:
    """
    Whether deleting this local copy would lose anything: "synced" (a shared copy had exactly
    this content), "changed" (there are changes since the last sync) or "never" (never shared).
    """
    if not is_v2(vault_dir):
        return "never"
    state = V2Vault(vault_dir).state
    if not state.get("last_bundle_hash"):
        return "never"
    return "synced" if state.get("synced_content") == _local_content_id(state) else "changed"


def _merge_remote(v2: V2Vault, vault_name: str, blob: bytes) -> FolderPullResult | None:
    """Verify ``blob`` against pinned trust and merge it into the state (caller holds the lock).

    Returns None when there is nothing new and local membership changes are waiting to be pushed.
    """
    local_state = v2.state
    trust = trust_from_local_state(local_state)
    identity = get_user_identity() or {}
    res = merge_bundle_v2(
        blob,
        local_records=local_state.get("records", []),
        expected_vault_id=local_state.get("vault_id"),
        trust=trust,
        self_user_id=identity.get("user_id"),
        self_device_id=linked_device_id(identity),
    )
    if trust is None:
        check_pinned_genesis(res.membership_log)
    unpushed_ops = trust is not None and len(local_state.get("membership_log", [])) > trust.membership_len
    if unpushed_ops and trust is not None and res.bundle_hash != trust.bundle_hash:
        raise MembershipForkError(
            f"Vault '{vault_name}' has membership changes that aren't pushed, and the shared copy changed too. "
            "Membership forks aren't merged: an admin must redo one side's member changes."
        )
    if unpushed_ops:
        return None
    # Local records the remote log no longer accepts (e.g. written before a key rotation)
    # are kept aside instead of being dropped, so their author can re-create them.
    header = bundle_header(blob)
    rejected = [*local_state.get("rejected_records", []), *res.merge.rejected_local]
    v2.state = {
        **local_state,
        "vault_id": local_state.get("vault_id") or res.membership_log[0]["vault_id"],
        "membership_log": res.membership_log,
        "records": res.merge.records,
        "bundle_seq": res.bundle_seq,
        "last_bundle_hash": res.bundle_hash,
        "trust": res.trust.to_dict(),
        "rejected_records": rejected,
        "synced_content": _content_id(header.get("membership_head"), header.get("record_digest")),
    }
    return res


def pull_v2(
    vault_name: str, transport: Transport, store_fernet=None, remote_id: str | None = None
) -> PullOutcome | None:
    """
    Fetch the vault's bundle, verify it against what this client trusts, and merge it into the
    local v2 state, then rebuild the local view. Returns None if the transport has no bundle.
    """
    current = transport.read(remote_id or vault_name)
    if current is None:
        return None
    blob = current[0]

    vm = VaultManager()
    vault_dir = vm._get_vault_dir(vault_name)
    if vm.get_vault(vault_name) is not None and os.path.exists(vault_dir):
        vm._require_v2(vault_name)  # never merge into, or overwrite, an unsupported local vault
    os.makedirs(vault_dir, mode=0o700, exist_ok=True)
    first_contact = not is_v2(vault_dir)
    if first_contact:
        with open(state_path(vault_dir), "x", encoding="utf-8") as f:
            f.write("{}")
    try:
        with V2Vault.editing(vault_dir) as v2:
            already_seen = not first_contact and _sha256(blob) == v2.state.get("last_bundle_hash")
            res = _merge_remote(v2, vault_name, blob)
            seq = int(v2.state.get("bundle_seq", 0))
            count = len(v2.state.get("records", []))
    except BaseException:
        if first_contact:
            os.remove(state_path(vault_dir))
        raise
    if res is None:
        return PullOutcome(bundle_seq=seq, records=count, up_to_date=True)

    genesis = res.membership_log[0]
    vm.adopt_v2_vault(vault_name, genesis["vault_id"], genesis["author"])
    if store_fernet is not None:
        vm.refresh_v2_view(vault_name, store_fernet)
    return PullOutcome(
        bundle_seq=res.bundle_seq,
        records=len(res.merge.records),
        up_to_date=already_seen,
        conflicts=list(res.merge.conflicts),
        set_aside=[str(r.get("id")) for r in res.merge.rejected_local],
    )


def _remote_matches_local(blob: bytes, state: dict[str, Any]) -> bool:
    """The remote bundle is the one this client last synced and carries exactly its current content."""
    if _sha256(blob) != state.get("last_bundle_hash"):
        return False
    header = bundle_header(blob)
    head = replay_membership_log(state["membership_log"]).head_hash
    return header.get("membership_head") == head and header.get("record_digest") == compute_record_digest(
        state.get("records", [])
    )


def _sign_next_bundle(state: dict[str, Any], identity: dict, ed_priv) -> tuple[bytes, int]:
    """Sign the state as the bundle after the last synced one. Returns (blob, its bundle_seq)."""
    next_seq = int(state.get("bundle_seq", 0)) + 1
    blob = encode_bundle_v2(
        membership_log=state["membership_log"],
        records=state.get("records", []),
        bundle_seq=next_seq,
        prev_bundle_hash=state.get("last_bundle_hash", ""),
        author_user_id=identity["user_id"],
        author_device_id=identity["device_id"],
        author_ed_priv=ed_priv,
    )
    return blob, next_seq


def _record_pushed(v2: V2Vault, blob: bytes, seq: int) -> None:
    """Advance the local state to the bundle just written: its seq, hash and the trust it pins."""
    state = v2.state
    new_hash = _sha256(blob)
    log = state["membership_log"]
    v2.state = {
        **state,
        "bundle_seq": seq,
        "last_bundle_hash": new_hash,
        "synced_content": _local_content_id(state),
        "trust": trust_from_log(log, replay_membership_log(log), seq, new_hash).to_dict(),
    }


def _attempt_push(
    v2: V2Vault,
    transport: Transport,
    remote_id: str,
    vault_name: str,
    identity: dict,
    ed_priv,
    replace_older: bool = False,
) -> tuple[PushOutcome | None, bool]:
    """
    One read -> merge -> sign -> conditional write round, under the caller's lock.
    Returns (outcome, merged_remote); the outcome is None when another writer got there first.
    """
    current = transport.read(remote_id)
    etag = None
    merged = False
    if current is not None:
        blob, etag = current
        if _remote_matches_local(blob, v2.state):
            return PushOutcome(bundle_seq=int(v2.state.get("bundle_seq", 0)), etag=etag, updated=False), False
        if _sha256(blob) != v2.state.get("last_bundle_hash"):
            try:
                merged = _merge_remote(v2, vault_name, blob) is not None
            except (BundleRollbackError, MembershipRollbackError):
                # The shared copy went back in time, e.g. a relay restored from a backup. Our newer
                # state already contains it, so on request it is simply written over the old copy.
                older = int(bundle_header(blob).get("bundle_seq", 0)) < int(v2.state.get("bundle_seq", 0))
                if not (replace_older and older):
                    raise

    new_blob, next_seq = _sign_next_bundle(v2.state, identity, ed_priv)
    try:
        new_etag = transport.write(remote_id, new_blob, if_match=etag, if_none_match="*" if current is None else None)
    except TransportConflictError:
        return None, merged
    _record_pushed(v2, new_blob, next_seq)
    return PushOutcome(bundle_seq=next_seq, etag=new_etag, updated=True), merged


def push_v2(
    vault_name: str,
    transport: Transport,
    store_fernet,
    remote_id: str | None = None,
    max_retries: int = 3,
    replace_older: bool = False,
) -> PushOutcome:
    """
    Sign the vault's current state as the next bundle and write it with optimistic concurrency.
    If the shared copy moved, it is verified and merged first; on a write conflict this repeats.
    A shared copy older than this one is refused as a rollback unless replace_older is set.
    """
    vm = VaultManager()
    vault_dir = vm._get_vault_dir(vault_name)
    vm._require_v2(vault_name)
    identity = get_user_identity()
    ed_priv, _ = load_device_keys(identity, store_fernet)

    merged = False
    outcome: PushOutcome | None = None
    with V2Vault.editing(vault_dir) as v2:
        for attempt in range(1, max_retries + 2):
            outcome, merged_now = _attempt_push(
                v2, transport, remote_id or vault_name, vault_name, identity, ed_priv, replace_older
            )
            merged = merged or merged_now
            if outcome is not None:
                outcome.attempts, outcome.merged_remote = attempt, merged
                break
    if outcome is None:
        raise TransportConflictError(
            f"Could not push '{vault_name}': the shared copy kept changing ({max_retries + 1} attempts)."
        )
    if merged and store_fernet is not None:
        vm.refresh_v2_view(vault_name, store_fernet)
    return outcome
