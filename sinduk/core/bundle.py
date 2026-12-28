"""Encrypted bundle encode/decode primitives for sinduk (v1 personal & v2 signed team)."""

import hashlib
import json
import os
import struct
from dataclasses import dataclass
from typing import Any, Optional
from cryptography.hazmat.primitives.asymmetric import ed25519
from .crypto import derive_fernet
from .identity import canonical_json, sign_bytes
from .membership import MembershipState, replay_membership_log
from .records import WRITE_ROLES, RecordError, verify_member_signature, verify_record
from .trust import TrustError, TrustState, check_extends_trust, check_first_contact, trust_from_log

BUNDLE_MAGIC = b"SINDUK1"
BUNDLE_V2_MAGIC = b"SINDUK\x02"
BUNDLE_SALT_SIZE = 16


class BundleError(ValueError):
    """Raised when a Bundle v2 fails structural or cryptographic verification."""


class RollbackError(BundleError):
    """Raised when a received Bundle v2 is older than the client's seen bundle_seq."""


@dataclass
class VerifiedBundleV2:
    header: dict[str, Any]
    bundle_hash: str
    membership_log: list[dict[str, Any]]
    records: list[dict[str, Any]]
    state: MembershipState
    next_trust: TrustState


def encode_bundle(payload: bytes, password: str, salt: bytes | None = None) -> bytes:
    """Encrypt a payload with a password-derived key and prepend SINDUK1 magic + salt."""
    bundle_salt = salt if salt is not None else os.urandom(BUNDLE_SALT_SIZE)
    bundle_fernet = derive_fernet(password, bundle_salt)
    encrypted = bundle_fernet.encrypt(payload)
    return BUNDLE_MAGIC + bundle_salt + encrypted


def decode_bundle(blob: bytes, password: str, fallback_salt: bytes | None = None) -> bytes:
    """Decrypt a SINDUK1 bundle (or legacy raw Fernet blob using fallback_salt)."""
    if blob.startswith(BUNDLE_MAGIC) and len(blob) > len(BUNDLE_MAGIC) + BUNDLE_SALT_SIZE:
        salt = blob[len(BUNDLE_MAGIC) : len(BUNDLE_MAGIC) + BUNDLE_SALT_SIZE]
        ciphertext = blob[len(BUNDLE_MAGIC) + BUNDLE_SALT_SIZE :]
    else:
        if fallback_salt is None:
            raise ValueError("Invalid bundle format: missing SINDUK1 header and no fallback salt provided.")
        salt = fallback_salt
        ciphertext = blob

    bundle_fernet = derive_fernet(password, salt)
    try:
        return bundle_fernet.decrypt(ciphertext)
    except Exception as exc:
        raise ValueError("Wrong backup password or corrupted file.") from exc


def compute_record_digest(records: list[dict[str, Any]]) -> str:
    """Compute canonical SHA-256 hex digest over sorted record list."""
    ordered = sorted(records, key=lambda r: str(r.get("id", "")))
    return hashlib.sha256(canonical_json(ordered)).hexdigest()


def encode_bundle_v2(
    membership_log: list[dict[str, Any]],
    records: list[dict[str, Any]],
    bundle_seq: int,
    prev_bundle_hash: str,
    author_user_id: str,
    author_device_id: str,
    author_ed_priv: ed25519.Ed25519PrivateKey,
) -> bytes:
    """Construct, sign, and serialize a SINDUK\\x02 team bundle."""
    state = replay_membership_log(membership_log)
    member = state.members.get(author_user_id)
    if not member or member.role not in WRITE_ROLES:
        raise BundleError(f"Author '{author_user_id}' must be editor or admin to sign a bundle.")
    invalid = [str(r.get("id")) for r in records if not verify_record(r, state)]
    if invalid:
        raise RecordError(f"Refusing to sign a bundle with records invalid under its membership log: {invalid}")

    header: dict[str, Any] = {
        "format": 2,
        "vault_id": state.vault_id,
        "bundle_seq": bundle_seq,
        "prev_bundle_hash": prev_bundle_hash,
        "membership_head": state.head_hash,
        "key_epoch": state.key_epoch,
        "record_digest": compute_record_digest(records),
        "author": author_user_id,
        "author_device": author_device_id,
    }
    unsigned_header = canonical_json(header)
    header["sig"] = sign_bytes(author_ed_priv, unsigned_header)

    header_bytes = canonical_json(header)
    body_bytes = canonical_json({"membership_log": membership_log, "records": records})
    return BUNDLE_V2_MAGIC + struct.pack(">I", len(header_bytes)) + header_bytes + body_bytes


def _unpack_bundle_v2(blob: bytes) -> tuple[dict[str, Any], dict[str, Any]]:
    if not blob.startswith(BUNDLE_V2_MAGIC) or len(blob) < len(BUNDLE_V2_MAGIC) + 4:
        raise BundleError("Invalid Bundle v2 magic or truncated header.")

    offset = len(BUNDLE_V2_MAGIC)
    header_len = struct.unpack(">I", blob[offset : offset + 4])[0]
    offset += 4
    if len(blob) < offset + header_len:
        raise BundleError("Truncated Bundle v2 header.")

    header = json.loads(blob[offset : offset + header_len].decode("utf-8"))
    body = json.loads(blob[offset + header_len :].decode("utf-8"))
    if header.get("format") != 2:
        raise BundleError(f"Unsupported bundle format: {header.get('format')}")
    return header, body


def _verify_bundle_header_and_records(
    header: dict[str, Any], records: list[dict[str, Any]], state: MembershipState
) -> None:
    if header.get("vault_id") != state.vault_id:
        raise BundleError("Bundle header vault_id does not match membership_log.")
    if header.get("membership_head") != state.head_hash:
        raise BundleError("Bundle membership_head does not match membership_log.")
    if int(header.get("key_epoch", 0)) != state.key_epoch:
        raise BundleError("Bundle key_epoch does not match membership state.")

    author = header.get("author", "")
    member = state.members.get(author)
    if not member or member.role not in WRITE_ROLES:
        raise BundleError("Bundle author is not an editor or admin.")

    unsigned_header = {k: v for k, v in header.items() if k != "sig"}
    if not verify_member_signature(
        member, header.get("author_device", ""), canonical_json(unsigned_header), header.get("sig", "")
    ):
        raise BundleError("Invalid Bundle v2 header signature.")

    if header.get("record_digest") != compute_record_digest(records):
        raise BundleError("Bundle record_digest mismatch.")

    for rec in records:
        if not verify_record(rec, state):
            raise RecordError(f"Invalid record '{rec.get('id')}' in bundle.")


def decode_and_verify_bundle_v2(
    blob: bytes,
    expected_vault_id: Optional[str] = None,
    last_seen_seq: int = 0,
    last_seen_hash: str = "",
    trust: Optional[TrustState] = None,
    self_user_id: Optional[str] = None,
    expected_inviter: Optional[str] = None,
    allow_untrusted: bool = False,
    self_device_id: Optional[str] = None,
) -> VerifiedBundleV2:
    """
    Parse and cryptographically verify a SINDUK\\x02 bundle, then check it against what this client trusts.

    - ``trust`` (pinned state for this vault): the bundle must keep the same genesis, extend the
      pinned membership log, and not roll back the key epoch or bundle_seq (#148, #149).
    - no ``trust`` but ``self_user_id``: first contact; this identity must be a member, added by
      ``expected_inviter`` when given. A newly linked device passes ``self_device_id`` instead and
      must be listed as a device of some member.
    - neither: refused (TrustError), unless ``allow_untrusted=True`` asks for an internal
      consistency check only, e.g. for inspection. Never act on such a bundle's contents.

    The returned ``next_trust`` is the state to persist after accepting the bundle.
    """
    if trust is None and not self_user_id and not self_device_id and not allow_untrusted:
        raise TrustError("Bundle verification needs the pinned trust state or this client's identity.")
    header, body = _unpack_bundle_v2(blob)
    membership_log = body.get("membership_log", [])
    records = body.get("records", [])
    vault_id = expected_vault_id or (trust.vault_id if trust else None) or header.get("vault_id")
    state = replay_membership_log(membership_log, expected_vault_id=vault_id)
    _verify_bundle_header_and_records(header, records, state)

    bundle_seq = int(header.get("bundle_seq", 0))
    bundle_hash = hashlib.sha256(blob).hexdigest()
    is_rollback = bundle_seq < last_seen_seq or (bundle_seq == last_seen_seq and bundle_hash != last_seen_hash)
    if last_seen_seq > 0 and is_rollback:
        raise RollbackError(f"Rollback rejected: bundle_seq {bundle_seq} < last seen {last_seen_seq}.")

    if trust is not None:
        check_extends_trust(membership_log, state, trust, bundle_seq=bundle_seq, bundle_hash=bundle_hash)
    elif self_user_id or self_device_id:
        check_first_contact(membership_log, state, self_user_id, expected_inviter, self_device_id)

    return VerifiedBundleV2(
        header=header,
        bundle_hash=bundle_hash,
        membership_log=membership_log,
        records=records,
        state=state,
        next_trust=trust_from_log(membership_log, state, bundle_seq=bundle_seq, bundle_hash=bundle_hash),
    )
