"""Minimal Flask-free Python SDK (`sinduk.sdk`) for loading decrypted secrets directly into Python apps."""

from __future__ import annotations

import os
from collections.abc import Sequence
from pathlib import Path
from typing import Any

from .envops import extract_injectable_value, parse_env_file, resolve_env_interpolation
from .exporters import _safe_env_key
from .store import SecretStore
from .github_login import resolve_relay_access
from .sync_client import RelayTransport
from .trust_store import check_pinned_genesis, load_trust, save_trust
from .vault import VaultManager, get_user_identity, linked_device_id, load_identity_keys
from .core.bundle import decode_and_verify_bundle_v2
from .core.crypto import decrypt_record_aead, unwrap_vault_key_with_private_key
from .core.identity import _b64u_decode, get_machine_identity_from_env


def _resolve_sdk_vault(vault: str | None, project: str | None, env: str | None) -> str | None:
    if vault and (project or env):
        raise ValueError("Cannot combine vault with project/env.")
    if bool(project) != bool(env):
        raise ValueError("Both project and env must be provided together.")
    if project and env:
        return f"{project.strip().lower()}/{env.strip().lower()}"
    return vault


def _load_relay_rows_sdk(
    vault_id: str,
    server_url: str,
    token: str,
    fernet: Any = None,
) -> list[dict[str, Any]]:
    identity = get_user_identity()
    if not identity:
        raise PermissionError("No identity configured. Set SINDUK_IDENTITY or run 'sinduk team init'.")
    res = RelayTransport(server_url, token).read(vault_id)
    if res is None:
        raise LookupError(f"Vault '{vault_id}' not found on relay '{server_url}'.")
    blob, _etag = res
    trust = load_trust(vault_id)
    device_id = linked_device_id(identity)
    verified = decode_and_verify_bundle_v2(
        blob,
        expected_vault_id=vault_id,
        trust=trust,
        self_user_id=identity.get("user_id"),
        self_device_id=device_id,
    )
    if trust is None:
        check_pinned_genesis(verified.membership_log)
    save_trust(verified.next_trust)
    user_id = identity["user_id"]
    wrapped = verified.state.wrapped_keys.get(device_id or user_id)
    if not wrapped:
        raise PermissionError(f"Identity '{user_id}' has no wrapped key in vault '{vault_id}'.")
    priv = load_identity_keys(identity, fernet)[1]
    wrapped_bytes = wrapped.encode("utf-8") if wrapped.startswith("x25519_wrap:") else _b64u_decode(wrapped)
    vault_key = unwrap_vault_key_with_private_key(wrapped_bytes, priv)
    rows: list[dict[str, Any]] = []
    for rec in verified.records:
        if rec.get("deleted"):
            continue
        item = decrypt_record_aead(
            vault_key,
            vault_id=verified.state.vault_id,
            record_id=rec["id"],
            rev=int(rec["rev"]),
            key_epoch=int(rec["key_epoch"]),
            ciphertext_b64=rec["ciphertext"],
            nonce_b64=rec["nonce"],
        )
        rows.append({"label": item["label"], "secret": item["value"], "type": item.get("type", "token")})
    return rows


def _collect_sdk_rows(
    target_vault: str | None,
    server_url: str | None,
    token: str | None,
    password: str | None,
) -> list[dict[str, Any]]:
    from .exporters import collect_personal_export_rows, collect_vault_export_rows

    machine = get_machine_identity_from_env()
    if target_vault and machine is not None:
        fernet = None
        store = None
    else:
        store = SecretStore()
        if not store.is_master_set():
            raise RuntimeError("Master password not set. Run 'sinduk init' or set SINDUK_IDENTITY.")
        fernet = store.require_fernet(password=password, interactive=False)

    if not target_vault:
        return collect_personal_export_rows(store)

    resolved_server, resolved_token = resolve_relay_access(server_url, token)
    explicit_remote = bool(server_url or os.environ.get("SINDUK_SYNC_SERVER"))
    if resolved_server and resolved_token and (explicit_remote or VaultManager().get_vault(target_vault) is None):
        return _load_relay_rows_sdk(target_vault, resolved_server, resolved_token, fernet=fernet)
    return collect_vault_export_rows(VaultManager(), target_vault, fernet)


def _merge_vault_rows(
    layered: dict[str, str],
    vault_id: str | None,
    server_url: str | None,
    token: str | None,
    password: str | None,
) -> None:
    for r in _collect_sdk_rows(vault_id, server_url, token, password):
        layered[_safe_env_key(r["label"])] = extract_injectable_value(r["secret"], r.get("type"))


def _apply_fallback_env(
    layered: dict[str, str],
    fallback_env: str,
    project: str | None,
    server_url: str | None,
    token: str | None,
    password: str | None,
) -> None:
    fb = fallback_env.strip()
    if Path(fb).is_file():
        layered.update({_safe_env_key(e.label): e.secret for e in parse_env_file(fb)})
        return
    fb_vault = fb if ("/" in fb or not project) else f"{project.strip().lower()}/{fb.lower()}"
    _merge_vault_rows(layered, fb_vault, server_url, token, password)


def _inject_os_environ(resolved: dict[str, str], *, override: bool) -> None:
    for key, val in resolved.items():
        if override or key not in os.environ:
            os.environ[key] = val


def load_env(
    vault: str | None = None,
    *,
    project: str | None = None,
    env: str | None = None,
    base_vaults: Sequence[str] = (),
    fallback_env: str | None = None,
    server_url: str | None = None,
    token: str | None = None,
    interpolate: bool = True,
    strict_interpolate: bool = False,
    inject: bool = True,
    override: bool = True,
    password: str | None = None,
) -> dict[str, str]:
    """Decrypt secrets strictly in memory, resolve ${VAR} references, and optionally inject into os.environ."""
    target_vault = _resolve_sdk_vault(vault, project, env)
    layered: dict[str, str] = {}
    if fallback_env:
        _apply_fallback_env(layered, fallback_env, project, server_url, token, password)

    for bv in base_vaults:
        _merge_vault_rows(layered, bv.strip(), server_url, token, password)

    _merge_vault_rows(layered, target_vault, server_url, token, password)

    resolved = (
        resolve_env_interpolation(layered, fallback=os.environ, strict=strict_interpolate) if interpolate else layered
    )
    if inject:
        _inject_os_environ(resolved, override=override)
    return resolved


class SindukClient:
    """Lightweight SDK client for loading and retrieving decrypted secrets in Python applications."""

    def __init__(
        self,
        *,
        vault: str | None = None,
        project: str | None = None,
        env: str | None = None,
        server_url: str | None = None,
        token: str | None = None,
        password: str | None = None,
    ) -> None:
        self.vault = vault
        self.project = project
        self.env = env
        self.server_url = server_url
        self.token = token
        self.password = password

    def load_env(self, *, inject: bool = True, override: bool = True) -> dict[str, str]:
        return load_env(
            self.vault,
            project=self.project,
            env=self.env,
            server_url=self.server_url,
            token=self.token,
            inject=inject,
            override=override,
            password=self.password,
        )

    def get(self, key: str, default: str | None = None) -> str | None:
        values = self.load_env(inject=False)
        safe = _safe_env_key(key)
        return values.get(key, values.get(safe, default))
