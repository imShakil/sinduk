"""Relay endpoints that let GitHub Actions sign in with its own identity instead of a stored token (#121)."""

from __future__ import annotations

from dataclasses import replace
from typing import Any

import requests  # type: ignore
from flask import Flask, g, jsonify, request

from .log import get_logger
from .server_auth import AuthSettings, OIDCClient, RelayLoginThrottle
from .server_v2 import (
    _ERR_FORBIDDEN,
    _ORG_AUDIT_VAULT,
    SyncServerV2Store,
    _can_manage_org_principals,
    _can_read_org_metadata,
    _resolve_client_ip,
)

GITHUB_ISSUER = "https://token.actions.githubusercontent.com"
_ERR_NO_PUBLIC_URL = "Set SINDUK_PUBLIC_URL on the relay to use GitHub Actions sign-in."
logger = get_logger("sinduk.server_github")


class GitHubTokenVerifier(OIDCClient):
    """
    Checks the identity token of a workflow run. Its audience must be this relay's public address: a token made
    for another relay, whose admin has seen it, must not work here. That address is never taken from the request.
    """

    REQUIRED_ENDPOINTS = ("jwks_uri",)

    def __init__(self, settings: AuthSettings, session: requests.Session | None = None) -> None:
        super().__init__(replace(settings, oidc_issuer=GITHUB_ISSUER, oidc_client_id=settings.public_url), session)

    def verify(self, token: str) -> dict[str, Any]:
        claims = self.verify_signed_claims(token)
        self.validate_standard_claims(claims)
        return claims


def _log_github_rule_event(store: SyncServerV2Store, action: str, rule: dict[str, Any]) -> None:
    detail = f"{rule['principal_id']}:{rule['repository']}"
    store.log_audit(action, _ORG_AUDIT_VAULT, g.v2_identity.token_label, g.v2_identity.principal_id, detail)


def _handle_list_github_rules(store: SyncServerV2Store):
    if not _can_read_org_metadata(g.v2_identity):
        return jsonify({"error": _ERR_FORBIDDEN}), 403
    return jsonify({"rules": store.meta.list_github_rules()})


def _handle_create_github_rule(store: SyncServerV2Store, settings: AuthSettings):
    if not _can_manage_org_principals(g.v2_identity):
        return jsonify({"error": _ERR_FORBIDDEN}), 403
    if not settings.public_url:
        return jsonify({"error": _ERR_NO_PUBLIC_URL}), 409
    body = request.get_json(silent=True) or {}
    machine = store.get_principal(str(body.get("principal_id") or ""))
    if machine is None or not machine["active"]:
        return jsonify({"error": "Machine not found"}), 404
    if machine["kind"] != "machine" or machine["org_role"] in ("owner", "org_admin"):
        return jsonify({"error": "Only a machine without an admin role can sign in from GitHub Actions"}), 400
    try:
        rule = store.meta.create_github_rule(
            principal_id=machine["id"],
            repository=str(body.get("repository") or ""),
            ref=str(body.get("ref") or ""),
            environment=str(body.get("environment") or ""),
            created_by=g.v2_identity.principal_id or g.v2_identity.token_label,
        )
    except ValueError as e:
        return jsonify({"error": str(e)}), 400
    _log_github_rule_event(store, "org.github_rule.create", rule)
    return jsonify({"rule": rule}), 201


def _handle_delete_github_rule(store: SyncServerV2Store, rule_id: str):
    if not _can_manage_org_principals(g.v2_identity):
        return jsonify({"error": _ERR_FORBIDDEN}), 403
    try:
        rule = store.meta.delete_github_rule(rule_id)
    except LookupError as e:
        return jsonify({"error": str(e)}), 404
    _log_github_rule_event(store, "org.github_rule.delete", rule)
    return jsonify({"status": "deleted", "id": rule_id})


def _register_rule_routes(app: Flask, store: SyncServerV2Store, require_auth, settings: AuthSettings) -> None:
    @app.route("/api/v2/org/github-rules", methods=["GET"])
    @require_auth
    def list_github_rules_route():
        return _handle_list_github_rules(store)

    @app.route("/api/v2/org/github-rules", methods=["POST"])
    @require_auth
    def create_github_rule_route():
        return _handle_create_github_rule(store, settings)

    @app.route("/api/v2/org/github-rules/<rule_id>", methods=["DELETE"])
    @require_auth
    def delete_github_rule_route(rule_id: str):
        return _handle_delete_github_rule(store, rule_id)


def _register_login_route(
    app: Flask, store: SyncServerV2Store, settings: AuthSettings, verifier: GitHubTokenVerifier
) -> None:
    throttle = RelayLoginThrottle()

    @app.route("/api/v2/auth/github", methods=["POST"])
    def github_login_route():
        if not settings.public_url:
            return jsonify({"error": _ERR_NO_PUBLIC_URL}), 404
        key = f"github:{_resolve_client_ip() or 'unknown'}"
        wait = throttle.try_after(key)
        if wait:
            resp = jsonify({"error": f"Too many attempts. Try again in {wait}s.", "retry_after": wait})
            resp.headers["Retry-After"] = str(wait)
            return resp, 429
        body = request.get_json(silent=True) or {}
        try:
            claims = verifier.verify(str(body.get("token") or ""))
        except requests.RequestException as e:
            logger.warning("GitHub signing keys unavailable: %s", e)
            return jsonify({"error": "The relay could not reach GitHub to check this workflow."}), 502
        except ValueError as e:
            throttle.failed(key)
            return jsonify({"error": f"GitHub identity refused: {e}. This relay is {settings.public_url}"}), 401

        run = f"{claims.get('repository')}@{claims.get('ref')} run {claims.get('run_id')}"
        try:
            issued = store.meta.login_github_workflow(claims)
        except PermissionError as e:
            throttle.failed(key)
            store.log_audit("auth.login.github.denied", _ORG_AUDIT_VAULT, "github", detail=run)
            return jsonify({"error": str(e)}), 403
        throttle.succeeded(key)
        store.log_audit("auth.login.github", _ORG_AUDIT_VAULT, "github", issued["principal"]["id"], run)
        return jsonify(issued)


def register_github_routes(
    app: Flask,
    store: SyncServerV2Store,
    require_auth,
    settings: AuthSettings,
    verifier: GitHubTokenVerifier | None = None,
) -> None:
    _register_rule_routes(app, store, require_auth, settings)
    _register_login_route(app, store, settings, verifier or GitHubTokenVerifier(settings))
