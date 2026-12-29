"""Sign in to a relay from GitHub Actions with the workflow's own identity, so no relay token is stored (#121)."""

from __future__ import annotations

import os
import time

import requests  # type: ignore

from . import sync_client

_sessions: dict[str, tuple[str, float]] = {}


def resolve_relay_access(server_url: str | None = None, token: str | None = None) -> tuple[str | None, str | None]:
    """Like resolve_server_params. Without a token, a workflow that has `id-token: write` signs in on its own."""
    server, resolved = sync_client.resolve_server_params(server_url, token)
    if server and not resolved and os.environ.get("ACTIONS_ID_TOKEN_REQUEST_URL"):
        resolved = _github_session(server)
    return server, resolved


def _github_session(server_url: str) -> str:
    base, err = sync_client._normalize_and_validate_server_url(server_url)
    if err or not base:
        raise ValueError(err or "Invalid relay server URL.")
    token, expires_at = _sessions.get(base, ("", 0.0))
    if expires_at > time.time() + 60:
        return token
    try:
        issued = requests.get(
            os.environ["ACTIONS_ID_TOKEN_REQUEST_URL"],
            params={"audience": base},
            headers={"Authorization": f"Bearer {os.environ.get('ACTIONS_ID_TOKEN_REQUEST_TOKEN', '')}"},
            timeout=15,
        )
        if issued.status_code >= 400:
            raise ValueError(f"GitHub did not issue an identity for this workflow (HTTP {issued.status_code}).")
        resp = requests.post(  # NOSONAR - validated relay URL
            f"{base}/api/v2/auth/github", json={"token": issued.json()["value"]}, timeout=15
        )
    except requests.exceptions.RequestException as exc:
        raise ValueError(f"Could not sign in to {base} from GitHub Actions: {type(exc).__name__}.") from exc
    if resp.status_code >= 400:
        raise ValueError(f"GitHub Actions sign-in failed: {sync_client.summarize_http_response(resp)}")
    session = resp.json()
    _sessions[base] = (session["token"], float(session["expires_at"]))
    return session["token"]
