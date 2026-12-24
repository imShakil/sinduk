"""
Local persistence of per-vault trust state (see core/trust.py).

Vaults kept locally store their trust state in ``v2_state.json``. Vaults only read
from a relay (``sinduk env`` / ``sinduk run``, e.g. in CI with a machine identity)
store it in ``<config dir>/trust/<vault_id>.json`` (``store.CONFIG_DIR``).

CI runners usually start with an empty config directory, so nothing is pinned and
every run would be first contact. Set ``SINDUK_TRUST_GENESIS`` to the vault's genesis
hash (shown by ``sinduk team vault-info``) to pin it anyway.
"""

from __future__ import annotations

import json
import os
from typing import Any, Optional

from .core.membership import MembershipError, replay_membership_log
from .core.transport import validate_vault_id
from .core.trust import GenesisMismatchError, TrustState, trust_from_log

TRUST_GENESIS_ENV = "SINDUK_TRUST_GENESIS"


def trust_from_local_state(local_state: dict[str, Any]) -> Optional[TrustState]:
    """
    Trust state stored in a v2_state.json, or derived from its membership log for state
    written before trust pinning existed.
    """
    trust = TrustState.from_dict(local_state.get("trust"))
    if trust is not None:
        return trust
    log = local_state.get("membership_log") or []
    if not log:
        return None
    try:
        state = replay_membership_log(log, expected_vault_id=local_state.get("vault_id"))
    except MembershipError:
        return None
    return trust_from_log(
        log,
        state,
        bundle_seq=int(local_state.get("bundle_seq", 0)),
        bundle_hash=str(local_state.get("last_bundle_hash", "")),
    )


def _trust_path(vault_id: str) -> str:
    from . import store

    return os.path.join(store.CONFIG_DIR, "trust", f"{validate_vault_id(vault_id).replace('/', '__')}.json")


def load_trust(vault_id: str) -> Optional[TrustState]:
    path = _trust_path(vault_id)
    if not os.path.exists(path):
        return None
    with open(path, "r", encoding="utf-8") as f:
        return TrustState.from_dict(json.load(f))


def save_trust(trust: TrustState) -> None:
    path = _trust_path(trust.vault_id)
    os.makedirs(os.path.dirname(path), mode=0o700, exist_ok=True)
    tmp = path + ".tmp"
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        json.dump(trust.to_dict(), f, indent=2)
    os.replace(tmp, path)


def check_pinned_genesis(membership_log: list[dict[str, Any]]) -> None:
    """Enforce SINDUK_TRUST_GENESIS on first contact, when set."""
    from .core.membership import op_hash

    pinned = (os.environ.get(TRUST_GENESIS_ENV) or "").strip()
    if pinned and (not membership_log or op_hash(membership_log[0]) != pinned):
        raise GenesisMismatchError(
            f"Vault genesis does not match {TRUST_GENESIS_ENV}. The relay may be serving a different vault."
        )
