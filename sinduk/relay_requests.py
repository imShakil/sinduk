"""
Membership requests waiting on the relay, approved here by a vault admin.

The relay holds no vault key, so it can only pass requests on. Everything it says about a person is
checked against their sinduk_id, and a request is marked approved only once the signed change is synced.
"""

from __future__ import annotations

import base64
import hashlib
from typing import Any
from urllib.parse import quote

import requests  # type: ignore

from .core.identity import _b64u_encode, decode_sinduk_id
from .sync_client import _normalize_and_validate_server_url, auto_push_vault, resolve_server_params
from .vault import VaultManager, _normalize_x25519_pk, get_user_identity

KINDS = {"join": "join-requests", "member": "requests"}


class RelayRequestError(ValueError):
    """A relay request that can't be read or acted on; the message is meant for the user."""


def check_request_identity(req: dict) -> dict:
    """
    Decode a request's sinduk_id locally (#150). The relay and requester control every field, so
    the identity, name and safety code come only from the sinduk_id; other fields that disagree
    with it are reported as problems.
    """
    ident = decode_sinduk_id(req.get("sinduk_id", ""))
    problems = []
    if req.get("safety_code") and req["safety_code"] != ident.safety_code:
        problems.append("the relay's safety code doesn't match this sinduk_id")
    claimed = req.get("requester_user_id") or req.get("subject_user_id") or ""
    # An org admin may queue a request under a relay principal ID, which says nothing about the identity
    if claimed and claimed != ident.user_id and ("requester_user_id" in req or claimed.startswith("sdk_")):
        problems.append("the relay's user id doesn't match this sinduk_id")
    fingerprint = hashlib.sha256(req["sinduk_id"].strip().encode("utf-8")).hexdigest()[:16]
    return {"identity": ident, "problems": problems, "fingerprint": fingerprint}


def account_hint(req: dict) -> str:
    """
    What the relay says about the requester's account. Only a hint: whoever opened the invite link first has
    their key on that account, so a verified email doesn't show that the key is that person's.
    """
    email = str(req.get("account_email") or "")
    if not email or not email.isprintable():
        return ""
    return f"{email} ({'signed in with SSO' if req.get('account_email_verified') is True else 'not confirmed by SSO'})"


def _call(method: str, path: str, body: dict | None = None) -> dict[str, Any]:
    server_url, token = resolve_server_params()
    if not server_url or not token:
        raise RelayRequestError("No sync server is set up yet.")
    base, err = _normalize_and_validate_server_url(server_url)
    if err or not base:
        raise RelayRequestError(err or "Invalid relay server URL.")
    headers = {"Authorization": f"Bearer {token}"}
    try:
        if method == "GET":
            resp = requests.get(base + path, headers=headers, timeout=5)  # NOSONAR - validated relay URL
        else:
            resp = requests.post(base + path, headers=headers, json=body, timeout=15)  # NOSONAR - validated relay URL
    except requests.exceptions.RequestException as exc:
        raise RelayRequestError("The relay could not be reached.") from exc
    try:
        payload = resp.json()
    except ValueError:
        payload = None
    if resp.status_code == 403:
        raise RelayRequestError("Your relay account needs Owner access to this vault to handle its requests.")
    if resp.status_code >= 400 or not isinstance(payload, dict):
        detail = payload.get("error") if isinstance(payload, dict) else None
        raise RelayRequestError(f"The relay refused: {detail or f'HTTP {resp.status_code}'}")
    return payload


def _path(vault_name: str, kind: str) -> str:
    if kind not in KINDS:
        raise RelayRequestError(f"Unknown request kind: {kind!r}")
    return f"/api/v2/vaults/{quote(vault_name, safe='')}/{KINDS[kind]}"


def _describe(kind: str, req: dict) -> dict:
    """The parts of a relay request a vault admin decides on."""
    action = "add_member" if kind == "join" else str(req.get("action", ""))
    item = {
        "id": req["id"],
        "kind": kind,
        "action": action,
        "name": str(req.get("requester_name") or req.get("subject_name") or ""),
        "role": str(req.get("role") or "viewer"),
        "created_at": req.get("created_at"),
        "user_id": "",
        "safety_code": "",
        "fingerprint": "",
        "account": account_hint(req),
        "problems": [],
    }
    if action == "remove_member":
        item["user_id"] = str(req.get("member_user_id") or "")
        return item
    if not req.get("sinduk_id"):
        item["problems"] = ["it has no Sinduk ID, so ask them for it and use Add Member"]
        return item
    try:
        checked = check_request_identity(req)
    except ValueError:
        item["problems"] = ["its Sinduk ID can't be read"]
        return item
    ident = checked["identity"]
    item.update(
        name=ident.name,
        user_id=ident.user_id,
        safety_code=ident.safety_code,
        fingerprint=checked["fingerprint"],
        problems=checked["problems"],
    )
    return item


def _fetch(vault_name: str, kind: str) -> list[dict]:
    return _call("GET", _path(vault_name, kind) + "?status=pending").get("requests") or []


def list_relay_requests(vault_name: str) -> list[dict]:
    """Pending join and add/remove requests for a vault, newest first. Empty when no relay is set up."""
    if not all(resolve_server_params()):
        return []
    items = [_describe(kind, req) for kind in KINDS for req in _fetch(vault_name, kind)]
    return sorted(items, key=lambda x: x["created_at"] or 0, reverse=True)


def _resolve(vault_name: str, kind: str, request_id: str, status: str) -> None:
    _call("POST", f"{_path(vault_name, kind)}/{quote(request_id, safe='')}/resolve", {"status": status})


def reject_relay_request(vault_name: str, kind: str, request_id: str) -> None:
    _resolve(vault_name, kind, request_id, "rejected")


def approve_relay_request(
    vm: VaultManager,
    vault_name: str,
    kind: str,
    request_id: str,
    fernet,
    *,
    fingerprint: str = "",
    role: str = "viewer",
    member_id: str = "",
) -> dict:
    """
    Sign the change, sync it, then mark the request approved on the relay.

    ``fingerprint`` pins the identity whose safety code the admin compared. For a removal,
    ``member_id`` is the member the admin chose: the relay's word is only a suggestion.
    """
    req = next((r for r in _fetch(vault_name, kind) if r["id"] == request_id), None)
    if req is None:
        raise RelayRequestError("This request is no longer pending on the relay.")
    item = _describe(kind, req)
    members = {m["user_id"]: m for m in vm.list_members(vault_name)}
    if item["action"] == "remove_member":
        # Already gone when an earlier attempt failed to sync: finish that one
        if not member_id:
            raise RelayRequestError("Choose which member to remove.")
        if member_id in members:
            vm.remove_member(vault_name, member_id, master_fernet=fernet)
    elif item["action"] == "add_member":
        if item["problems"]:
            raise RelayRequestError(f"This request can't be approved: {'; '.join(item['problems'])}.")
        if fingerprint != item["fingerprint"]:
            raise RelayRequestError("This request now carries a different identity. Reload and compare the code again.")
        _add(vm, vault_name, req["sinduk_id"], role, members, fernet)
    else:
        raise RelayRequestError(f"Unsupported request: {item['action']!r}")

    push = auto_push_vault(vault_name, fernet)
    if not push.get("synced"):
        raise RelayRequestError(
            "The change is saved on this computer but could not be synced: "
            f"{push.get('error') or 'no sync server is set up'}. Approve again to finish."
        )
    _resolve(vault_name, kind, request_id, "approved")
    return {**item, "status": "approved"}


def _add(vm: VaultManager, vault_name: str, sinduk_id: str, role: str, members: dict, fernet) -> None:
    ident = decode_sinduk_id(sinduk_id)
    public_key = base64.urlsafe_b64encode(ident.x25519_pk).decode("ascii")
    current = members.get(ident.user_id)
    if current is not None:
        # The user ID covers only the signing key, so the encryption key has to match too
        if _normalize_x25519_pk(current.get("public_key")) != _normalize_x25519_pk(public_key):
            raise RelayRequestError(f"{ident.name} is already a member with a different key.")
        return
    vm.add_member(
        vault_name,
        ident.user_id,
        ident.name,
        role,
        fernet,
        target_public_key=public_key,
        target_signing_key=_b64u_encode(ident.ed25519_pk),
    )


def removable_members(vm: VaultManager, vault_name: str) -> list[dict]:
    me = get_user_identity().get("user_id")
    return [
        {"user_id": m["user_id"], "name": m["user_name"]} for m in vm.list_members(vault_name) if m["user_id"] != me
    ]
