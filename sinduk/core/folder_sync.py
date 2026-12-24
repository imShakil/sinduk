"""Bundle v2 folder sync transport (--to / --from) with fork detection."""

import hashlib
import os
from dataclasses import dataclass
from typing import Any
from cryptography.hazmat.primitives.asymmetric import ed25519
from .bundle import BundleError, decode_and_verify_bundle_v2, encode_bundle_v2
from .records import MergeResult, merge_records
from .trust import TrustState

BUNDLE_V2_EXT = ".sinduk2"


class FolderForkError(BundleError):
    """Raised when a concurrent writer modified the folder bundle since last pull/push."""


@dataclass
class FolderPullResult:
    bundle_seq: int
    bundle_hash: str
    membership_log: list[dict[str, Any]]
    merge: MergeResult
    trust: TrustState


def folder_bundle_path(directory: str, vault_name: str) -> str:
    """Return the Bundle v2 path inside directory for vault_name."""
    return os.path.join(os.path.expanduser(directory), f"{vault_name}{BUNDLE_V2_EXT}")


def push_folder_v2(
    target_dir: str,
    vault_name: str,
    membership_log: list[dict[str, Any]],
    records: list[dict[str, Any]],
    bundle_seq: int,
    prev_bundle_hash: str,
    author_user_id: str,
    author_device_id: str,
    author_ed_priv: ed25519.Ed25519PrivateKey,
) -> tuple[str, str]:
    """
    Write a signed Bundle v2 to target_dir, detecting concurrent writers via prev_bundle_hash.
    Returns (file_path, new_bundle_hash).
    """
    out_dir = os.path.expanduser(target_dir)
    path = folder_bundle_path(out_dir, vault_name)
    os.makedirs(os.path.dirname(path), exist_ok=True)

    if os.path.exists(path):
        with open(path, "rb") as f:
            existing_bytes = f.read()
        existing_hash = hashlib.sha256(existing_bytes).hexdigest()
        if existing_hash != prev_bundle_hash:
            raise FolderForkError(
                f"Folder fork detected at '{path}': remote bundle changed since last sync. Pull and merge first."
            )

    blob = encode_bundle_v2(
        membership_log=membership_log,
        records=records,
        bundle_seq=bundle_seq,
        prev_bundle_hash=prev_bundle_hash,
        author_user_id=author_user_id,
        author_device_id=author_device_id,
        author_ed_priv=author_ed_priv,
    )
    tmp_path = path + ".tmp"
    with open(tmp_path, "wb") as f:
        f.write(blob)
    os.replace(tmp_path, path)
    return path, hashlib.sha256(blob).hexdigest()


def pull_folder_v2(
    source_dir: str,
    vault_name: str,
    local_records: list[dict[str, Any]],
    expected_vault_id: str | None = None,
    last_seen_seq: int = 0,
    last_seen_hash: str = "",
    trust: TrustState | None = None,
    self_user_id: str | None = None,
    expected_inviter: str | None = None,
    self_device_id: str | None = None,
) -> FolderPullResult:
    """Read, verify, check rollback protection, and deterministically merge a folder Bundle v2."""
    path = folder_bundle_path(source_dir, vault_name)
    if not os.path.exists(path):
        raise FileNotFoundError(f"Bundle v2 file not found: {path}")

    with open(path, "rb") as f:
        blob = f.read()
    return merge_bundle_v2(
        blob,
        local_records,
        expected_vault_id=expected_vault_id,
        last_seen_seq=last_seen_seq,
        last_seen_hash=last_seen_hash,
        trust=trust,
        self_user_id=self_user_id,
        expected_inviter=expected_inviter,
        self_device_id=self_device_id,
    )


def merge_bundle_v2(
    blob: bytes,
    local_records: list[dict[str, Any]],
    expected_vault_id: str | None = None,
    last_seen_seq: int = 0,
    last_seen_hash: str = "",
    trust: TrustState | None = None,
    self_user_id: str | None = None,
    expected_inviter: str | None = None,
    self_device_id: str | None = None,
) -> FolderPullResult:
    """Verify a Bundle v2 from any transport against pinned trust and merge it with local records."""
    verified = decode_and_verify_bundle_v2(
        blob,
        expected_vault_id=expected_vault_id,
        last_seen_seq=last_seen_seq,
        last_seen_hash=last_seen_hash,
        trust=trust,
        self_user_id=self_user_id,
        expected_inviter=expected_inviter,
        self_device_id=self_device_id,
    )
    merged = merge_records(local_records, verified.records, verified.state)
    return FolderPullResult(
        bundle_seq=int(verified.header["bundle_seq"]),
        bundle_hash=verified.bundle_hash,
        membership_log=verified.membership_log,
        merge=merged,
        trust=verified.next_trust,
    )
