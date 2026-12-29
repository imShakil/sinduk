"""Relay endpoints for inviting a person with one link, and the page that link opens (#238, #239)."""

from __future__ import annotations

from flask import Flask, Response, g, jsonify, request, send_from_directory

from .core.identity import decode_sinduk_id
from .core.transport import TransportError
from .invite_storage import InviteGoneError
from .server_auth import AuthSettings, RelayLoginThrottle
from .server_v2 import (
    _ERR_FORBIDDEN,
    _ERR_OWNER_ONLY_ROLE,
    _MIME_HTML,
    _ORG_AUDIT_VAULT,
    SyncServerV2Store,
    _can_manage_org_principals,
    _can_read_org_metadata,
    _resolve_client_ip,
)

DEFAULT_TTL_HOURS = 7 * 24
MAX_TTL_HOURS = 30 * 24
_ERR_NOT_FOUND = "Invite not found"


def _ttl_seconds(body: dict) -> int:
    try:
        hours = int(body.get("ttl_hours") or DEFAULT_TTL_HOURS)
    except (TypeError, ValueError) as exc:
        raise ValueError("ttl_hours must be a whole number") from exc
    if not 1 <= hours <= MAX_TTL_HOURS:
        raise ValueError(f"ttl_hours must be between 1 and {MAX_TTL_HOURS}")
    return hours * 3600


def _with_link(created: dict, settings: AuthSettings) -> dict:
    # The secret is in the fragment, which browsers never send to a server
    base = settings.public_url or request.url_root.rstrip("/")
    return {"invite": created["invite"], "url": f"{base}/join/{created['invite']['id']}#{created['secret']}"}


def _log_invite_event(store: SyncServerV2Store, action: str, detail: str) -> None:
    store.log_audit(action, _ORG_AUDIT_VAULT, g.v2_identity.token_label, g.v2_identity.principal_id, detail)


def _invite_manage_refusal(store: SyncServerV2Store, invite_id: str):
    """Why this caller may not change the invite, or None."""
    if not _can_manage_org_principals(g.v2_identity):
        return jsonify({"error": _ERR_FORBIDDEN}), 403
    invite = store.meta.get_org_invite(invite_id)
    if invite is None:
        return jsonify({"error": _ERR_NOT_FOUND}), 404
    person = store.get_principal(invite["principal_id"]) or invite
    if person["org_role"] in ("owner", "org_admin") and g.v2_identity.org_role != "owner":
        return jsonify({"error": "Only the owner can manage an invite for an owner or org admin"}), 403
    return None


def _handle_list_org_invites(store: SyncServerV2Store):
    if not _can_read_org_metadata(g.v2_identity):
        return jsonify({"error": _ERR_FORBIDDEN}), 403
    return jsonify({"invites": store.meta.list_org_invites()})


def _handle_create_org_invite(store: SyncServerV2Store, settings: AuthSettings):
    identity = g.v2_identity
    if not _can_manage_org_principals(identity):
        return jsonify({"error": _ERR_FORBIDDEN}), 403
    body = request.get_json(silent=True) or {}
    org_role = str(body.get("org_role") or "member").strip()
    if org_role in ("owner", "org_admin") and identity.org_role != "owner":
        return jsonify({"error": _ERR_OWNER_ONLY_ROLE}), 403
    vaults = body.get("vaults") or []
    if not isinstance(vaults, list) or not all(isinstance(v, dict) for v in vaults):
        return jsonify({"error": "vaults must be a list of {vault_id, perm}"}), 400
    try:
        created = store.meta.create_org_invite(
            name=str(body.get("name") or ""),
            email=str(body.get("email") or "").strip() or None,
            org_role=org_role,
            vaults=[{"vault_id": str(v.get("vault_id", "")), "perm": str(v.get("perm", ""))} for v in vaults],
            created_by=identity.principal_id or identity.token_label,
            ttl_seconds=_ttl_seconds(body),
        )
    except (ValueError, TransportError) as e:
        return jsonify({"error": str(e)}), 400
    _log_invite_event(store, "org.invite.create", f"{created['invite']['principal_id']}:{org_role}")
    return jsonify(_with_link(created, settings)), 201


def _handle_resend_org_invite(store: SyncServerV2Store, settings: AuthSettings, invite_id: str):
    err = _invite_manage_refusal(store, invite_id)
    if err is not None:
        return err
    try:
        created = store.meta.resend_org_invite(invite_id, _ttl_seconds(request.get_json(silent=True) or {}))
    except InviteGoneError as e:
        return jsonify({"error": str(e)}), 409
    except ValueError as e:
        return jsonify({"error": str(e)}), 400
    _log_invite_event(store, "org.invite.resend", created["invite"]["principal_id"])
    return jsonify(_with_link(created, settings))


def _handle_cancel_org_invite(store: SyncServerV2Store, invite_id: str):
    err = _invite_manage_refusal(store, invite_id)
    if err is not None:
        return err
    try:
        invite = store.meta.cancel_org_invite(invite_id)
    except InviteGoneError as e:
        return jsonify({"error": str(e)}), 409
    _log_invite_event(store, "org.invite.cancel", invite["principal_id"])
    return jsonify({"invite": invite})


def _register_manage_routes(app: Flask, store: SyncServerV2Store, require_auth, settings: AuthSettings) -> None:
    @app.route("/api/v2/org/invites", methods=["GET"])
    @require_auth
    def list_org_invites_route():
        return _handle_list_org_invites(store)

    @app.route("/api/v2/org/invites", methods=["POST"])
    @require_auth
    def create_org_invite_route():
        return _handle_create_org_invite(store, settings)

    @app.route("/api/v2/org/invites/<invite_id>/resend", methods=["POST"])
    @require_auth
    def resend_org_invite_route(invite_id: str):
        return _handle_resend_org_invite(store, settings, invite_id)

    @app.route("/api/v2/org/invites/<invite_id>/cancel", methods=["POST"])
    @require_auth
    def cancel_org_invite_route(invite_id: str):
        return _handle_cancel_org_invite(store, invite_id)


def _run_throttled_invite_action(throttle: RelayLoginThrottle, action):
    """Run action(invite_id, secret, body); wrong secrets are slowed down per address."""
    key = f"invite:{_resolve_client_ip() or 'unknown'}"
    wait = throttle.try_after(key)
    if wait:
        resp = jsonify({"error": f"Too many attempts. Try again in {wait}s.", "retry_after": wait})
        resp.headers["Retry-After"] = str(wait)
        return resp, 429
    body = request.get_json(silent=True) or {}
    try:
        result = action(str(body.get("invite_id") or ""), str(body.get("secret") or ""), body)
    except PermissionError as e:
        throttle.failed(key)
        return jsonify({"error": str(e)}), 404
    except InviteGoneError as e:
        return jsonify({"error": str(e)}), 410
    except ValueError as e:
        return jsonify({"error": str(e)}), 400
    throttle.succeeded(key)
    return jsonify(result)


def _redeem_org_invite_action(
    store: SyncServerV2Store, settings: AuthSettings, invite_id: str, secret: str, body: dict
):
    sinduk_id = str(body.get("sinduk_id") or "").strip()
    sso_ttl = settings.token_ttl_seconds if settings.oidc_enabled else None
    ident = decode_sinduk_id(sinduk_id)
    res = store.meta.redeem_org_invite(invite_id, secret, sinduk_id, ident, sso_ttl_seconds=sso_ttl)
    person = res["principal"]
    store.log_audit("org.invite.redeem", _ORG_AUDIT_VAULT, f"invite:{person['name']}", person["id"], person["id"])
    for req in res["join_requests"]:
        store.log_audit("join_request.submit", req["vault_id"], person["name"], person["id"], req["id"])
        store.dispatch_webhooks(
            "request.created",
            {"vault_id": req["vault_id"], "request_id": req["id"], "action": "join_request"},
        )
    return res


def _handle_join_page():
    from .server_console import JOIN_VIEW_HTML
    from .web.csp import CONTENT_SECURITY_POLICY

    headers = {
        "Content-Security-Policy": CONTENT_SECURITY_POLICY,
        "X-Content-Type-Options": "nosniff",
        "Referrer-Policy": "no-referrer",
    }
    return Response(JOIN_VIEW_HTML, status=200, mimetype=_MIME_HTML, headers=headers)


def _handle_join_asset(name: str):
    from .server_console import ADMIN_ASSETS_DIR, JOIN_ASSETS

    if name not in JOIN_ASSETS:
        return jsonify({"error": "Not found"}), 404
    return send_from_directory(ADMIN_ASSETS_DIR, name)


def _register_public_routes(app: Flask, store: SyncServerV2Store, settings: AuthSettings) -> None:
    throttle = RelayLoginThrottle()

    @app.route("/api/v2/join/info", methods=["POST"])
    def join_info_route():
        return _run_throttled_invite_action(
            throttle,
            lambda invite_id, secret, _body: {
                **store.meta.describe_org_invite(invite_id, secret),
                "password_login": settings.password_enabled,
            },
        )

    @app.route("/api/v2/join/redeem", methods=["POST"])
    def join_redeem_route():
        return _run_throttled_invite_action(
            throttle,
            lambda invite_id, secret, body: _redeem_org_invite_action(store, settings, invite_id, secret, body),
        )

    @app.route("/join/<invite_id>", methods=["GET"])
    def join_page_route(invite_id: str):  # noqa: ARG001 - read by the page's script
        return _handle_join_page()

    @app.route("/join/assets/<path:name>", methods=["GET"])
    def join_asset_route(name: str):
        return _handle_join_asset(name)


def register_org_invite_routes(app: Flask, store: SyncServerV2Store, require_auth, settings: AuthSettings) -> None:
    _register_manage_routes(app, store, require_auth, settings)
    _register_public_routes(app, store, settings)
