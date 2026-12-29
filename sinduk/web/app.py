from __future__ import annotations

import os
import base64
import ipaddress
import math
import re
import threading
import time
import uuid
from cryptography.fernet import Fernet
from flask import Flask, Response, render_template, request, jsonify, session
from flask_socketio import SocketIO, emit, join_room, leave_room
from werkzeug.middleware.proxy_fix import ProxyFix
from functools import wraps
from datetime import datetime
from urllib.parse import urlparse
import requests as http_requests  # type: ignore
from ..core.identity import (
    _b64u_encode,
    create_device_pairing_code,
    create_machine_identity,
    create_recovery_identity,
    decode_device_pairing_code,
    decode_sinduk_id,
)
from ..envops import clone_vault_secrets, compute_label_diff, format_env_template
from ..exporters import (
    EXPORT_FORMATS,
    _safe_env_key,
    collect_personal_export_rows,
    collect_vault_export_rows,
    format_export_payload,
)
from ..importers import (
    apply_import_changes,
    collect_existing_by_label,
    parse_env,
    parse_import_content,
    plan_import_operations,
)
from ..master_rekey import RekeyError, probe_master_key
from ..send import build_send_url, encrypt_send_payload
from ..store import MasterKeyError, SecretStore, _get_master_check_path, MASTER_CHECK_PLAINTEXT
from ..vault import VaultManager, get_user_identity, linked_device_id, save_linked_device_identity, set_user_identity
from ..health import analyze_vault_health, generate_passphrase
from ..helpers import extract_secret_metadata, parse_secret_payload, generate_secure_password
from ..totp import generate_totp, parse_totp_input
from ..webauthn import WebAuthnManager, resolve_rp_id
from ..log import get_logger
from .csp import CONTENT_SECURITY_POLICY
from .ssh_handler import SSHConnectionManager

logger = get_logger("sinduk.web")
ERR_SECRET_NOT_FOUND = "Secret not found"
_ERR_TRASH_UNSUPPORTED = "Trash not supported"
_ERR_NOT_CONFIGURED = "Not configured"
_ERR_PASSWORD_MIN_LEN = "Password must be at least 6 characters"
_ERR_NO_IDENTITY = "Create your identity first."
_ERR_INVALID_RELAY_RESP = "Invalid relay response"
_DEFAULT_PASSKEY_LABEL = "Sinduk Passkey"
_DT_FMT = "%Y-%m-%d %H:%M"
_K_EXPIRES_AT = "expires_at"
_K_NEEDS_ROTATION = "needs_rotation"
_K_HAS_TOTP = "has_totp"


DEFAULT_WEB_PORT = 58371
DEFAULT_INACTIVITY_MINUTES = 15


def _is_specific_non_loopback_host(host: str | None) -> bool:
    if not host:
        return False
    h = host.strip().lower()
    if h in ("127.0.0.1", "localhost"):
        return False
    try:
        ip = ipaddress.ip_address(h)
        return not (ip.is_loopback or ip.is_unspecified)
    except ValueError:
        return True


def _normalize_allowed_host_entry(raw_item: str) -> set[str]:
    item = raw_item.strip().lower()
    if not item:
        return set()
    if "://" in item:
        parsed = urlparse(item)
        item = (parsed.netloc or parsed.path).strip().lower()
    else:
        item = item.split("/", 1)[0].strip()
    if not item:
        return set()
    has_port = (":" in item and not item.startswith("[")) or "]:" in item
    if has_port:
        return {item}
    return {item, f"{item}:80", f"{item}:443"}


def _parse_allowed_hosts_env() -> set[str]:
    raw = os.environ.get("SINDUK_WEB_ALLOWED_HOSTS", "")
    hosts: set[str] = set()
    for part in raw.split(","):
        hosts.update(_normalize_allowed_host_entry(part))
    return hosts


def _build_allowed_hosts(host: str | None = None, port: int | str | None = None) -> set[str]:
    extra = _parse_allowed_hosts_env()
    if port is not None:
        p = str(port)
        allowed = {"127.0.0.1", "localhost", f"127.0.0.1:{p}", f"localhost:{p}"}
        if _is_specific_non_loopback_host(host) and host is not None:
            clean = host.strip().lower()
            allowed.update({clean, f"{clean}:{p}"})
        return allowed | extra
    return {"127.0.0.1", "localhost", f"127.0.0.1:{DEFAULT_WEB_PORT}", f"localhost:{DEFAULT_WEB_PORT}"} | extra


def _register_host_allowlist(app, allowed_hosts: set[str] | None = None):
    hosts = {h.lower() for h in (allowed_hosts or _build_allowed_hosts())}

    @app.before_request
    def _enforce_host_allowlist():
        host_header = (request.headers.get("Host") or "").strip().lower()
        if host_header not in hosts:
            logger.warning("Rejected request with disallowed Host header: %r", host_header)
            return jsonify({"error": "Forbidden: invalid Host header"}), 403
        return None


def create_app():
    app = Flask(__name__, template_folder="templates", static_folder="static")
    app.secret_key = os.urandom(32)

    app.config["SESSION_PERMANENT"] = False
    app.config["SESSION_COOKIE_SECURE"] = os.environ.get("SINDUK_WEB_SESSION_COOKIE_SECURE", "").strip().lower() in (
        "1",
        "true",
        "yes",
    )
    app.config["SESSION_COOKIE_HTTPONLY"] = True
    app.config["SESSION_COOKIE_SAMESITE"] = "Lax"

    inactivity_minutes = int(os.environ.get("SINDUK_WEB_INACTIVITY_MINUTES", str(DEFAULT_INACTIVITY_MINUTES)))
    app.config["INACTIVITY_TIMEOUT_SECONDS"] = max(1, inactivity_minutes * 60)

    bound_host = os.environ.get("SINDUK_WEB_HOST")
    bound_port = os.environ.get("SINDUK_WEB_PORT")
    allowed_hosts = _build_allowed_hosts(host=bound_host, port=bound_port)

    trust_proxy = os.environ.get("SINDUK_WEB_TRUST_PROXY", "").strip().lower() in ("1", "true", "yes")
    if trust_proxy:
        app.wsgi_app = ProxyFix(app.wsgi_app, x_for=1, x_proto=1, x_host=1, x_port=1)  # type: ignore[method-assign]

    store = SecretStore()
    ssh_manager = SSHConnectionManager()
    vault_manager = VaultManager()
    socketio = SocketIO(app)  # type: ignore

    _register_host_allowlist(app, allowed_hosts)
    _register_csrf_same_origin_protection(app)
    _register_security_headers(app)
    require_auth = _build_require_auth(store, app)

    _register_page_routes(app)
    _register_auth_routes(app, store)
    _register_webauthn_routes(app, store, require_auth)
    _register_personal_recovery_routes(app, store, require_auth)
    _register_secret_routes(app, store, require_auth)
    _register_backup_routes(app, store, require_auth, vault_manager)
    _register_import_export_routes(app, store, vault_manager, require_auth)
    _register_send_routes(app, store, vault_manager, require_auth)
    _register_ssh_rest_routes(app, store, ssh_manager, require_auth, vault_manager)
    _register_socket_handlers(socketio, store, ssh_manager, vault_manager)
    _register_vault_routes(app, store, vault_manager, require_auth)
    _register_sync_routes(app, store, vault_manager, require_auth)

    return app, socketio


def _is_same_origin(source_url, host_url):
    if not source_url:
        return False
    source = urlparse(source_url)
    host = urlparse(host_url)
    return source.scheme == host.scheme and source.netloc == host.netloc


def _register_csrf_same_origin_protection(app):
    @app.before_request
    def _csrf_same_origin_protection():
        if request.method not in ("POST", "PUT", "PATCH", "DELETE"):
            return None
        if request.path.startswith("/socket.io"):
            return None

        origin = request.headers.get("Origin")
        referer = request.headers.get("Referer")
        request_source = origin or referer

        if _is_same_origin(request_source, request.host_url):
            return None

        logger.warning(
            "Rejected due to CSRF origin check failure: path=%s origin=%s referer=%s",
            request.path,
            origin,
            referer,
        )
        return jsonify({"error": "CSRF validation failed"}), 403


def _enforce_inactivity_lock(store, app) -> bool:
    """Drop store.fernet if inactivity timeout has elapsed. Returns True if locked."""
    if store.fernet is None:
        return False
    timeout = app.config.get("INACTIVITY_TIMEOUT_SECONDS", DEFAULT_INACTIVITY_MINUTES * 60)
    last_activity = getattr(store, "_last_activity", None)
    if last_activity is not None and (time.monotonic() - last_activity) > timeout:
        store.fernet = None
        store._last_activity = None
        session.clear()
        return True
    return False


def _build_require_auth(store, app=None):
    def require_auth(f):
        @wraps(f)
        def decorated(*args, **kwargs):
            if "authenticated" not in session:
                return jsonify({"error": "Unauthorized"}), 401
            if app is not None and _enforce_inactivity_lock(store, app):
                return jsonify({"error": "Session locked due to inactivity. Please sign in again."}), 401
            if store.fernet is None:
                session.clear()
                return jsonify({"error": "Session expired. Please sign in again."}), 401
            store._last_activity = time.monotonic()
            return f(*args, **kwargs)

        return decorated

    return require_auth


_ALLOWED_SECRET_TYPES = ("password", "token", "ssh", "note")


def _safe_secret_metadata(raw_secret: str | None, item_type: str | None = None) -> dict:
    if not raw_secret:
        return {
            "folder": "",
            "tags": [],
            "uris": [],
            _K_EXPIRES_AT: None,
            _K_HAS_TOTP: False,
            _K_NEEDS_ROTATION: False,
        }
    meta = extract_secret_metadata(raw_secret, item_type or "")
    return {
        "folder": meta["folder"],
        "tags": meta["tags"],
        "uris": meta["uris"],
        _K_EXPIRES_AT: meta[_K_EXPIRES_AT],
        _K_HAS_TOTP: meta[_K_HAS_TOTP],
        _K_NEEDS_ROTATION: meta[_K_NEEDS_ROTATION],
    }


def _validate_secret_payload_totp(secret_raw: str, secret_type: str) -> None:
    meta = extract_secret_metadata(secret_raw, secret_type)
    if meta["totp"]:
        parse_totp_input(meta["totp"])


def _serialize_secret_row(secret_row, meta: dict | None = None):
    payload = {
        "id": secret_row[0],
        "label": secret_row[1],
        "type": secret_row[2],
        "creation_time": secret_row[3],
        "update_time": secret_row[4],
        "creation_date": datetime.fromtimestamp(secret_row[3]).strftime(_DT_FMT),
        "update_date": datetime.fromtimestamp(secret_row[4]).strftime(_DT_FMT),
    }
    if meta:
        payload.update(meta)
    return payload


def _serialize_vault_secret_row(s, meta: dict | None = None):
    payload = {
        "id": s[0],
        "label": s[1],
        "type": s[2],
        "created_by": s[3],
        "creation_time": s[4],
        "update_time": s[5],
        "creation_date": (datetime.fromtimestamp(s[4]).strftime(_DT_FMT) if s[4] else ""),
        "update_date": (datetime.fromtimestamp(s[5]).strftime(_DT_FMT) if s[5] else ""),
    }
    if meta:
        payload.update(meta)
    return payload


def _register_security_headers(app):
    """Only this app's own scripts may run, so text from a synced vault can never execute."""

    @app.after_request
    def _security_headers(resp):
        resp.headers.setdefault("Content-Security-Policy", CONTENT_SECURITY_POLICY)
        resp.headers.setdefault("X-Content-Type-Options", "nosniff")
        resp.headers.setdefault("Referrer-Policy", "same-origin")
        return resp


def _register_page_routes(app):
    @app.route("/", methods=["GET"])
    def index():
        return render_template("index.html")


def _register_auth_routes(app, store):
    throttle = LoginThrottle()
    _register_setup_status_route(app, store)
    _register_setup_init_route(app, store)
    _register_auth_check_route(app, store)
    _register_auth_login_route(app, store, throttle)
    _register_auth_recover_route(app, store, throttle)
    _register_auth_logout_route(app)
    _register_auth_security_routes(app, store, _build_require_auth(store, app))


def _register_auth_security_routes(app, store, require_auth):
    @app.route("/api/auth/security", methods=["GET"])
    @require_auth
    def auth_security_info():
        timeout_sec = int(app.config.get("INACTIVITY_TIMEOUT_SECONDS", DEFAULT_INACTIVITY_MINUTES * 60))
        return jsonify({"inactivity_minutes": max(1, timeout_sec // 60)})

    @app.route("/api/auth/lock", methods=["POST"])
    @require_auth
    def auth_lock_now():
        store.fernet = None
        store._raw_key = None
        store._last_activity = None
        session.clear()
        return jsonify({"success": True})

    @app.route("/api/auth/change-password", methods=["POST"])
    @require_auth
    def auth_change_password():
        data = request.get_json(silent=True) or {}
        current_pw = str(data.get("current_password") or "")
        new_pw = str(data.get("new_password") or "")
        confirm = str(data.get("confirm") or "")
        if not current_pw:
            return jsonify({"error": "Current master password is required"}), 400
        if len(new_pw) < 6:
            return jsonify({"error": _ERR_PASSWORD_MIN_LEN}), 400
        if new_pw != confirm:
            return jsonify({"error": "New passwords do not match"}), 400
        if not store.verify_master_password(current_pw):
            return jsonify({"error": "Current master password is incorrect"}), 401
        try:
            store.require_fernet(current_pw)
            store.change_master_password(new_pw)
        except (ValueError, RuntimeError, RekeyError) as exc:
            return jsonify({"error": str(exc)}), 400
        _mark_web_authenticated(store)
        return jsonify({"success": True, "message": "Master password changed and data re-encrypted."})


def _register_setup_status_route(app, store):
    @app.route("/api/setup/status", methods=["GET"])
    def setup_status():
        return jsonify({"configured": store.is_master_set()})


def _register_setup_init_route(app, store):
    @app.route("/api/setup/init", methods=["POST"])
    def setup_init():
        if store.is_master_set():
            return jsonify({"error": "Already configured"}), 400  # Noncompliant

        data = request.get_json() or {}
        password = data.get("password", "")
        if len(password) < 6:
            return jsonify({"error": _ERR_PASSWORD_MIN_LEN}), 400

        confirm = data.get("confirm", "")
        if password != confirm:
            return jsonify({"error": "Passwords do not match"}), 400  # Noncompliant

        store.initialize_master_password(password)
        _mark_web_authenticated(store)
        payload: dict = {"success": True}
        if hasattr(store, "create_personal_recovery_key"):
            try:
                rec = store.create_personal_recovery_key()
                payload["recovery_key"] = rec["token"]
                payload["recovery_key_id"] = rec["key_id"]
            except Exception as exc:
                logger.warning("Could not create personal recovery key during setup: %s", exc)
        logger.info("Master password set via Web UI.")
        return jsonify(payload)


def _register_auth_check_route(app, store):
    @app.route("/api/auth/check", methods=["GET"])
    def check_auth():
        authenticated = "authenticated" in session and store.fernet is not None
        if not authenticated and "authenticated" in session and store.fernet is None:
            session.clear()
        return jsonify(
            {
                "authenticated": authenticated,
                "configured": store.is_master_set(),
            }
        )


class LoginThrottle:
    """Slow down password guessing: after a few failures each new try waits twice as long."""

    FREE_TRIES = 5
    MAX_WAIT = 300

    def __init__(self, clock=time.monotonic):
        self._clock = clock
        self._failures = 0
        self._blocked_until = 0.0
        self._lock = threading.Lock()

    def try_after(self) -> int:
        """Seconds until another attempt is allowed (0 = now)."""
        with self._lock:
            return max(0, math.ceil(self._blocked_until - self._clock()))

    def failed(self) -> None:
        with self._lock:
            self._failures += 1
            extra = self._failures - self.FREE_TRIES
            if extra >= 0:
                self._blocked_until = self._clock() + min(2 ** min(extra, 10), self.MAX_WAIT)

    def succeeded(self) -> None:
        with self._lock:
            self._failures, self._blocked_until = 0, 0.0


def _mark_web_authenticated(store) -> None:
    session.permanent = False
    session["authenticated"] = True
    store._last_activity = time.monotonic()


def _throttle_wait_response(throttle: LoginThrottle):
    wait = throttle.try_after()
    if not wait:
        return None
    error = f"Too many wrong attempts. Try again in {wait} second{'s' if wait != 1 else ''}."
    response = jsonify({"error": error, "retry_after": wait})
    response.headers["Retry-After"] = str(wait)
    return response, 429


def _register_auth_login_route(app, store, throttle: LoginThrottle | None = None):
    # One counter for the whole app: it guards a single password, whoever is guessing.
    active_throttle = throttle or LoginThrottle()

    @app.route("/api/auth/login", methods=["POST"])
    def login():
        data = request.get_json() or {}
        password = data.get("password")
        if not password:
            return jsonify({"error": "Password required"}), 400
        if not store.is_master_set():
            return jsonify({"error": _ERR_NOT_CONFIGURED, "configured": False}), 400
        blocked = _throttle_wait_response(active_throttle)
        if blocked is not None:
            return blocked
        if store.verify_master_password(password):
            active_throttle.succeeded()
            store.require_fernet(password)
            _mark_web_authenticated(store)
            return jsonify({"success": True})
        active_throttle.failed()
        return jsonify({"error": "Invalid master password"}), 401


def _register_auth_recover_route(app, store, throttle: LoginThrottle):
    @app.route("/api/auth/recover", methods=["POST"])
    def recover_master():
        if not store.is_master_set():
            return jsonify({"error": _ERR_NOT_CONFIGURED, "configured": False}), 400
        blocked = _throttle_wait_response(throttle)
        if blocked is not None:
            return blocked
        if not hasattr(store, "recover_with_personal_key"):
            return jsonify({"error": "Personal recovery key is not supported on this store."}), 400

        data = request.get_json() or {}
        recovery_key = (data.get("recovery_key") or "").strip()
        new_password = data.get("new_password") or ""
        confirm = data.get("confirm") or ""
        rotate = bool(data.get("rotate", False))

        if not recovery_key:
            return jsonify({"error": "Personal recovery key is required"}), 400
        if len(new_password) < 6:
            return jsonify({"error": _ERR_PASSWORD_MIN_LEN}), 400
        if new_password != confirm:
            return jsonify({"error": "Passwords do not match"}), 400

        try:
            res = store.recover_with_personal_key(recovery_key, new_password, rotate=rotate)
        except MasterKeyError as exc:
            throttle.failed()
            return jsonify({"error": str(exc)}), 401
        except (ValueError, RuntimeError, RekeyError) as exc:
            return jsonify({"error": str(exc)}), 400

        throttle.succeeded()
        _mark_web_authenticated(store)
        return jsonify(
            {
                "success": True,
                "rotated": bool(res.get("rotated")),
                "recovery_key": res.get("token"),
                "key_id": res.get("key_id", ""),
            }
        )


def _register_personal_recovery_routes(app, store, require_auth):
    @app.route("/api/recovery/personal", methods=["GET"])
    @require_auth
    def personal_recovery_status():
        if not hasattr(store, "get_personal_recovery_status"):
            return jsonify({"configured": False})
        return jsonify(store.get_personal_recovery_status())

    @app.route("/api/recovery/personal", methods=["POST"])
    @require_auth
    def rotate_personal_recovery():
        if not hasattr(store, "create_personal_recovery_key"):
            return jsonify({"error": "Personal recovery keys are not supported."}), 400
        try:
            rec = store.create_personal_recovery_key()
        except Exception as exc:
            return jsonify({"error": str(exc)}), 400
        return jsonify(
            {
                "success": True,
                "recovery_key": rec["token"],
                "key_id": rec["key_id"],
                "created_at": rec["created_at"],
            }
        )


def _register_auth_logout_route(app):
    @app.route("/api/auth/logout", methods=["POST"])
    def logout():
        session.clear()
        return jsonify({"success": True})


def _register_secret_routes(app, store, require_auth):
    _register_get_secrets_route(app, store, require_auth)
    _register_get_secret_route(app, store, require_auth)
    _register_reveal_secret_route(app, store, require_auth)
    _register_create_secret_route(app, store, require_auth)
    _register_update_secret_route(app, store, require_auth)
    _register_delete_secret_route(app, store, require_auth)
    _register_search_secrets_route(app, store, require_auth)
    _register_generate_password_route(app, require_auth)
    _register_personal_totp_route(app, store, require_auth)
    _register_personal_history_routes(app, store, require_auth)
    _register_personal_trash_routes(app, store, require_auth)
    _register_health_route(app, store, require_auth)


def _parse_bool_query_arg(name: str, default: bool) -> bool:
    raw = request.args.get(name)
    if raw is None:
        return default
    return raw.strip().lower() not in ("0", "false", "no", "off")


def _register_generate_password_route(app, require_auth):
    @app.route("/api/tools/generate-password", methods=["GET"])
    @require_auth
    def generate_pwd():
        try:
            mode = (request.args.get("mode", "password") or "password").strip().lower()
            if mode == "passphrase":
                words = max(3, min(request.args.get("words", 5, type=int), 20))
                separator = request.args.get("separator", "-")
                capitalize = request.args.get("capitalize") in ("1", "true", "yes")
                include_number = request.args.get("number") in ("1", "true", "yes")
                phrase = generate_passphrase(
                    words=words,
                    separator=separator,
                    capitalize=capitalize,
                    include_number=include_number,
                )
                return jsonify({"password": phrase, "mode": "passphrase"})
            length = request.args.get("length", 20, type=int)
            length = max(8, min(length, 128))
            pwd = generate_secure_password(
                length,
                uppercase=_parse_bool_query_arg("uppercase", True),
                lowercase=_parse_bool_query_arg("lowercase", True),
                digits=_parse_bool_query_arg("digits", True),
                special=_parse_bool_query_arg("special", True),
                avoid_ambiguous=_parse_bool_query_arg("avoid_ambiguous", False),
            )
            return jsonify({"password": pwd, "mode": "password"})
        except ValueError as ve:
            return jsonify({"error": str(ve)}), 400
        except Exception as e:
            logger.error(f"Error generating password: {e}")
            return jsonify({"error": str(e)}), 500


def _collect_store_decrypted_map(store) -> dict[str, dict]:
    if not hasattr(store, "list_secrets_decrypted") or getattr(store, "fernet", None) is None:
        return {}
    try:
        return {row["id"]: row for row in store.list_secrets_decrypted()}
    except Exception:
        return {}


def _matches_web_tag_folder(meta: dict | None, tag_filter: str, folder_filter: str) -> bool:
    if not tag_filter and not folder_filter:
        return True
    if not meta:
        return False
    if tag_filter and not any(t.lower() == tag_filter for t in meta.get("tags", [])):
        return False
    if folder_filter:
        item_folder = (meta.get("folder") or "").strip().lower().strip("/")
        if item_folder != folder_filter and not item_folder.startswith(folder_filter + "/"):
            return False
    return True


def _register_get_secrets_route(app, store, require_auth):
    @app.route("/api/secrets", methods=["GET"])
    @require_auth
    def get_secrets():
        try:
            secrets = store.list_secrets()
            dec_map = _collect_store_decrypted_map(store)
            tag_filter = (request.args.get("tag") or "").strip().lower()
            folder_filter = (request.args.get("folder") or "").strip().lower().strip("/")
            serialized = []
            for s in secrets:
                dec = dec_map.get(s[0])
                meta = _safe_secret_metadata(dec["secret"], dec["type"]) if dec else None
                if not _matches_web_tag_folder(meta, tag_filter, folder_filter):
                    continue
                serialized.append(_serialize_secret_row(s, meta=meta))
            return jsonify({"secrets": serialized})
        except Exception as e:
            logger.error(f"Error getting secrets: {e}")
            return jsonify({"error": str(e)}), 500


def _register_get_secret_route(app, store, require_auth):
    @app.route("/api/secrets/<secret_id>", methods=["GET"])
    @require_auth
    def get_secret(secret_id):
        try:
            secret = store.get_secret_by_id(secret_id)
            if secret:
                return jsonify(
                    {
                        "id": secret.get("id"),
                        "label": secret.get("label"),
                        "type": secret.get("type"),
                        "creation_time": secret.get("creation_time"),
                        "update_time": secret.get("update_time"),
                        "metadata": _safe_secret_metadata(secret.get("secret"), secret.get("type", "")),
                    }
                )
            return jsonify({"error": ERR_SECRET_NOT_FOUND}), 404
        except Exception as e:
            logger.error("Error getting secret: %s", e)
            return jsonify({"error": str(e)}), 500


def _register_reveal_secret_route(app, store, require_auth):
    @app.route("/api/secrets/<secret_id>/reveal", methods=["GET"])
    @require_auth
    def reveal_secret(secret_id):
        try:
            secret = store.get_secret_by_id(secret_id)
            if secret:
                return jsonify(
                    {
                        "secret": secret.get("secret"),
                        "type": secret.get("type"),
                        "label": secret.get("label"),
                        "metadata": _safe_secret_metadata(secret.get("secret"), secret.get("type", "")),
                    }
                )
            return jsonify({"error": ERR_SECRET_NOT_FOUND}), 404
        except Exception as e:
            logger.error("Error revealing secret: %s", e)
            return jsonify({"error": str(e)}), 500


def _register_create_secret_route(app, store, require_auth):
    @app.route("/api/secrets", methods=["POST"])
    @require_auth
    def create_secret():
        try:
            data = request.get_json()
            label = data.get("label", "").strip()
            secret = data.get("secret", "").strip()
            secret_type = data.get("type", "password")
            if not label or not secret:
                return jsonify({"error": "Label and secret are required"}), 400
            if secret_type not in _ALLOWED_SECRET_TYPES:
                return jsonify({"error": "Invalid secret type"}), 400
            try:
                _validate_secret_payload_totp(secret, secret_type)
            except ValueError as ve:
                return jsonify({"error": str(ve)}), 400
            store.save_secret(label, secret, secret_type)
            return jsonify({"success": True, "message": "Secret created"}), 201
        except Exception as e:
            logger.error(f"Error creating secret: {e}")
            return jsonify({"error": str(e)}), 500


def _register_update_secret_route(app, store, require_auth):
    @app.route("/api/secrets/<secret_id>", methods=["PUT"])
    @require_auth
    def update_secret(secret_id):
        try:
            data = request.get_json()
            secret = data.get("secret", "").strip()
            if not secret:
                return jsonify({"error": "Secret value is required"}), 400
            try:
                _validate_secret_payload_totp(secret, "")
            except ValueError as ve:
                return jsonify({"error": str(ve)}), 400
            store.update_secret(secret_id, secret)
            return jsonify({"success": True, "message": "Secret updated"})
        except Exception as e:
            logger.error("Error updating secret: %s", e)
            return jsonify({"error": str(e)}), 500


def _register_delete_secret_route(app, store, require_auth):
    @app.route("/api/secrets/<secret_id>", methods=["DELETE"])
    @require_auth
    def delete_secret(secret_id):
        try:
            store.delete_secret(secret_id)
            return jsonify({"success": True, "message": "Secret deleted"})
        except Exception as e:
            logger.error("Error deleting secret: %s", e)
            return jsonify({"error": str(e)}), 500


def _register_personal_totp_route(app, store, require_auth):
    @app.route("/api/secrets/<secret_id>/totp", methods=["GET"])
    @require_auth
    def get_secret_totp(secret_id):
        try:
            secret = store.get_secret_by_id(secret_id)
            if not secret:
                return jsonify({"error": ERR_SECRET_NOT_FOUND}), 404
            meta = extract_secret_metadata(secret.get("secret", ""), secret.get("type", ""))
            if not meta["totp"]:
                return jsonify({"error": "No TOTP seed configured"}), 404
            return jsonify(generate_totp(meta["totp"]))
        except ValueError as ve:
            return jsonify({"error": str(ve)}), 400
        except Exception as e:
            logger.error("Error generating TOTP: %s", e)
            return jsonify({"error": str(e)}), 500


def _register_personal_history_get_route(app, store, require_auth):
    @app.route("/api/secrets/<secret_id>/history", methods=["GET"])
    @require_auth
    def get_secret_history_api(secret_id):
        try:
            if not hasattr(store, "get_secret_history"):
                return jsonify({"revisions": []})
            revs = store.get_secret_history(secret_id)
            for rev in revs:
                rev["created_date"] = (
                    datetime.fromtimestamp(rev["created_at"]).strftime(_DT_FMT) if rev.get("created_at") else ""
                )
            return jsonify({"revisions": revs})
        except Exception as e:
            logger.error("Error fetching secret history: %s", e)
            return jsonify({"error": str(e)}), 500


def _register_personal_rollback_route(app, store, require_auth):
    @app.route("/api/secrets/<secret_id>/rollback", methods=["POST"])
    @require_auth
    def rollback_secret_api(secret_id):
        try:
            if not hasattr(store, "rollback_secret"):
                return jsonify({"error": "History rollback not supported"}), 501
            data = request.get_json(silent=True) or {}
            version = data.get("version") or data.get("rev")
            res = store.rollback_secret(secret_id, version=int(version) if version is not None else None)
            return jsonify({"success": True, "result": res})
        except ValueError as ve:
            return jsonify({"error": str(ve)}), 400
        except Exception as e:
            logger.error("Error rolling back secret: %s", e)
            return jsonify({"error": str(e)}), 500


def _register_personal_history_routes(app, store, require_auth):
    _register_personal_history_get_route(app, store, require_auth)
    _register_personal_rollback_route(app, store, require_auth)


def _register_trash_list_route(app, store, require_auth):
    @app.route("/api/trash", methods=["GET"])
    @require_auth
    def list_trash_api():
        try:
            if not hasattr(store, "list_trash"):
                return jsonify({"items": []})
            items = [
                {
                    "id": sid,
                    "label": label,
                    "type": stype,
                    "creation_time": ctime,
                    "update_time": utime,
                    "deleted_at": deleted_at,
                    "deleted_date": (datetime.fromtimestamp(deleted_at).strftime(_DT_FMT) if deleted_at else ""),
                }
                for sid, label, stype, ctime, utime, deleted_at in store.list_trash()
            ]
            return jsonify({"items": items})
        except Exception as e:
            logger.error(f"Error listing trash: {e}")
            return jsonify({"error": str(e)}), 500


def _register_trash_restore_route(app, store, require_auth):
    @app.route("/api/trash/<secret_id>/restore", methods=["POST"])
    @require_auth
    def restore_trash_api(secret_id):
        try:
            if not hasattr(store, "restore_secret"):
                return jsonify({"error": _ERR_TRASH_UNSUPPORTED}), 501
            if store.restore_secret(secret_id):
                return jsonify({"success": True, "message": "Secret restored"})
            return jsonify({"error": ERR_SECRET_NOT_FOUND}), 404
        except Exception as e:
            logger.error("Error restoring trashed secret: %s", e)
            return jsonify({"error": str(e)}), 500


def _register_trash_purge_routes(app, store, require_auth):
    @app.route("/api/trash/<secret_id>", methods=["DELETE"])
    @require_auth
    def purge_trash_item_api(secret_id):
        try:
            if not hasattr(store, "purge_secret"):
                return jsonify({"error": _ERR_TRASH_UNSUPPORTED}), 501
            count = store.purge_secret(secret_id)
            if count:
                return jsonify({"success": True, "purged": count})
            return jsonify({"error": ERR_SECRET_NOT_FOUND}), 404
        except Exception as e:
            logger.error("Error purging trashed secret: %s", e)
            return jsonify({"error": str(e)}), 500

    @app.route("/api/trash", methods=["DELETE"])
    @require_auth
    def empty_trash_api():
        try:
            if not hasattr(store, "purge_secret"):
                return jsonify({"error": _ERR_TRASH_UNSUPPORTED}), 501
            count = store.purge_secret(None)
            return jsonify({"success": True, "purged": count})
        except Exception as e:
            logger.error(f"Error emptying trash: {e}")
            return jsonify({"error": str(e)}), 500


def _register_personal_trash_routes(app, store, require_auth):
    _register_trash_list_route(app, store, require_auth)
    _register_trash_restore_route(app, store, require_auth)
    _register_trash_purge_routes(app, store, require_auth)


def _make_health_item(
    sid: str, label: str, stype: str, raw_secret: str, source: str, force_rotation: bool = False
) -> dict:
    meta = extract_secret_metadata(raw_secret, stype)
    return {
        "id": sid,
        "label": label,
        "secret_type": stype,
        "secret": meta["primary"],
        _K_EXPIRES_AT: meta[_K_EXPIRES_AT],
        _K_NEEDS_ROTATION: force_rotation or meta[_K_NEEDS_ROTATION],
        "folder": meta["folder"],
        "source": source,
    }


def _collect_vault_health_items(store, vault_manager, vault_name: str) -> list[dict]:
    items: list[dict] = []
    fernet = getattr(store, "fernet", None)
    for sid, label, stype, _by, _c, _u in vault_manager.list_secrets(vault_name):
        rec = vault_manager.get_secret_by_id(vault_name, sid, fernet)
        if rec:
            items.append(
                _make_health_item(
                    sid,
                    label,
                    rec.get("type", stype),
                    rec.get("secret", ""),
                    vault_name,
                    force_rotation=bool(rec.get(_K_NEEDS_ROTATION)),
                )
            )
    return items


def _collect_personal_health_items(store) -> list[dict]:
    if hasattr(store, "list_secrets_decrypted") and getattr(store, "fernet", None) is not None:
        return [
            _make_health_item(row["id"], row["label"], row["type"], row["secret"], "personal")
            for row in store.list_secrets_decrypted()
        ]
    items: list[dict] = []
    for sid, label, stype, _c, _u in store.list_secrets():
        rec = store.get_secret_by_id(sid)
        if rec:
            items.append(_make_health_item(sid, label, rec.get("type", stype), rec.get("secret", ""), "personal"))
    return items


def _build_health_items_for_web(store, vault_manager, vault_name: str) -> list[dict]:
    if vault_name and vault_manager is not None:
        return _collect_vault_health_items(store, vault_manager, vault_name)
    return _collect_personal_health_items(store)


def _register_health_route(app, store, require_auth):
    @app.route("/api/tools/health", methods=["GET"])
    @require_auth
    def vault_health_api():
        try:
            vault_name = (request.args.get("vault") or "").strip()
            check_hibp = request.args.get("hibp") in ("1", "true", "yes")
            vm = app.config.get("SINDUK_VAULT_MANAGER")
            items = _build_health_items_for_web(store, vm, vault_name)
            return jsonify(analyze_vault_health(items, check_hibp=check_hibp))
        except (PermissionError, ValueError) as e:
            return jsonify({"error": str(e)}), 403
        except Exception as e:
            logger.error(f"Error running vault health audit: {e}")
            return jsonify({"error": str(e)}), 500


def _search_personal_rows(store, query: str) -> list[dict]:
    dec_map = _collect_store_decrypted_map(store)
    results = []
    for row in store.list_secrets():
        if query not in row[1].lower():
            continue
        dec = dec_map.get(row[0])
        meta = _safe_secret_metadata(dec["secret"], dec["type"]) if dec else None
        item = _serialize_secret_row(row, meta=meta)
        item["vault"] = ""
        item["vault_label"] = "Personal Store"
        results.append(item)
    return results


def _extract_vault_secret_meta(vault_manager, vname: str, secret_id: str, fallback_type: str, fernet):
    if fernet is None:
        return None
    try:
        rec = vault_manager.get_secret_by_id(vname, secret_id, fernet)
        if rec:
            return _safe_secret_metadata(rec.get("secret"), rec.get("type", fallback_type))
    except Exception:
        return None
    return None


def _search_vault_rows(store, vault_manager, query: str) -> list[dict]:
    if vault_manager is None:
        return []
    fernet = getattr(store, "fernet", None)
    results = []
    for v in vault_manager.list_vaults():
        vname = v["name"]
        try:
            rows = vault_manager.list_secrets(vname)
        except (PermissionError, ValueError):
            continue
        for s in rows:
            if query not in s[1].lower():
                continue
            meta = _extract_vault_secret_meta(vault_manager, vname, s[0], s[2], fernet)
            item = _serialize_vault_secret_row(s, meta=meta)
            item["vault"] = vname
            item["vault_label"] = vname
            item["role"] = v.get("role", "viewer")
            results.append(item)
    return results


def _register_search_secrets_route(app, store, require_auth):
    @app.route("/api/secrets/search", methods=["GET"])
    @require_auth
    def search_secrets():
        try:
            query = request.args.get("q", "").strip().lower()
            if not query:
                return jsonify({"secrets": []})
            scope = request.args.get("scope", "personal").strip().lower()
            if scope == "all":
                vm = app.config.get("SINDUK_VAULT_MANAGER")
                results = _search_personal_rows(store, query) + _search_vault_rows(store, vm, query)
                return jsonify({"secrets": results})
            secrets = store.list_secrets()
            filtered = [_serialize_secret_row(s) for s in secrets if query in s[1].lower()]
            return jsonify({"secrets": filtered})
        except Exception as e:
            logger.error(f"Error searching secrets: {e}")
            return jsonify({"error": str(e)}), 500


_EXPORT_FILE_META = {
    "json": (".json", "application/json"),
    "csv": (".csv", "text/csv; charset=utf-8"),
    "env": (".env", "text/plain; charset=utf-8"),
    "k8s-yaml": ("-k8s.yaml", "application/yaml; charset=utf-8"),
    "tfvars": (".tfvars", "text/plain; charset=utf-8"),
}


def _safe_download_stem(vault_name: str | None) -> str:
    if not vault_name:
        return "sinduk_personal"
    cleaned = re.sub(r"[^A-Za-z0-9._-]+", "-", vault_name).strip("-")
    return f"sinduk_{cleaned or 'vault'}"


def _build_import_preview_items(new_items, changed_items, skipped_items) -> list[dict]:
    items = [
        {"label": e.label, "type": e.secret_type, "action": "new", "folder": e.folder, "has_totp": bool(e.totp)}
        for e in new_items
    ]
    items.extend(
        {
            "label": e.label,
            "type": e.secret_type,
            "action": "changed",
            "folder": e.folder,
            "has_totp": bool(e.totp),
        }
        for _, e in changed_items
    )
    items.extend(
        {
            "label": e.label,
            "type": e.secret_type,
            "action": "skipped",
            "folder": e.folder,
            "has_totp": bool(e.totp),
        }
        for e in skipped_items
    )
    return items


def _prepare_import_plan(store, vault_manager, data: dict, filter_selected: bool = False):
    content = data.get("content") or ""
    if not isinstance(content, str) or not content.strip():
        raise ValueError("Import content is required.")
    fmt = (data.get("format") or "auto").strip() or "auto"
    filename = (data.get("filename") or "").strip()
    vault_name = (data.get("vault_name") or "").strip() or None

    resolved_fmt, entries = parse_import_content(content, fmt=fmt, filename=filename)
    if filter_selected and isinstance(data.get("selected_labels"), list):
        wanted = {str(x) for x in data["selected_labels"]}
        entries = [e for e in entries if e.label in wanted]

    existing = collect_existing_by_label(store, vault_name, store.fernet, vault_manager=vault_manager)
    new_items, changed_items, skipped_items = plan_import_operations(existing, entries)
    return vault_name, resolved_fmt, entries, new_items, changed_items, skipped_items


def _register_import_preview_route(app, store, vault_manager, require_auth):
    @app.route("/api/import/preview", methods=["POST"])
    @require_auth
    def api_import_preview():
        try:
            data = request.get_json(silent=True) or {}
            vault_name, resolved_fmt, entries, new_items, changed_items, skipped_items = _prepare_import_plan(
                store, vault_manager, data
            )
            items = _build_import_preview_items(new_items, changed_items, skipped_items)
            return jsonify(
                {
                    "success": True,
                    "format": resolved_fmt,
                    "target": vault_name or "personal",
                    "counts": {
                        "total": len(entries),
                        "new": len(new_items),
                        "changed": len(changed_items),
                        "skipped": len(skipped_items),
                    },
                    "items": items,
                }
            )
        except PermissionError as e:
            return jsonify({"error": str(e)}), 403
        except ValueError as e:
            return jsonify({"error": str(e)}), 400
        except Exception as e:
            logger.error(f"Import preview failed: {e}")
            return jsonify({"error": str(e)}), 500


def _register_import_apply_route(app, store, vault_manager, require_auth):
    @app.route("/api/import/apply", methods=["POST"])
    @require_auth
    def api_import_apply():
        try:
            data = request.get_json(silent=True) or {}
            update_existing = bool(data.get("update_existing", True))
            vault_name, resolved_fmt, _entries, new_items, changed_items, skipped_items = _prepare_import_plan(
                store, vault_manager, data, filter_selected=True
            )
            to_update = changed_items if update_existing else []
            stats = apply_import_changes(
                store, vault_name, store.fernet, new_items, to_update, vault_manager=vault_manager
            )
            if vault_name and (new_items or to_update):
                from ..sync_client import auto_push_vault

                auto_push_vault(vault_name, store.fernet)
            skipped_count = len(skipped_items) + (0 if update_existing else len(changed_items))
            return jsonify(
                {
                    "success": True,
                    "format": resolved_fmt,
                    "target": vault_name or "personal",
                    "imported": stats["imported"],
                    "updated": stats["updated"],
                    "skipped": skipped_count,
                }
            )
        except PermissionError as e:
            return jsonify({"error": str(e)}), 403
        except ValueError as e:
            return jsonify({"error": str(e)}), 400
        except Exception as e:
            logger.error(f"Import apply failed: {e}")
            return jsonify({"error": str(e)}), 500


def _register_export_data_route(app, store, vault_manager, require_auth):
    @app.route("/api/export", methods=["POST"])
    @require_auth
    def api_export_data():
        try:
            data = request.get_json(silent=True) or {}
            fmt = (data.get("format") or "json").strip().lower()
            if fmt not in EXPORT_FORMATS:
                return jsonify({"error": f"Unsupported export format: {fmt}"}), 400
            vault_name = (data.get("vault_name") or "").strip() or None
            k8s_name = (data.get("k8s_name") or "sinduk-secrets").strip() or "sinduk-secrets"
            rows = (
                collect_vault_export_rows(vault_manager, vault_name, store.fernet)
                if vault_name
                else collect_personal_export_rows(store)
            )
            payload = format_export_payload(rows, fmt, k8s_name=k8s_name)
            ext, mimetype = _EXPORT_FILE_META[fmt]
            filename = f"{_safe_download_stem(vault_name)}{ext}"
            return Response(
                payload.encode("utf-8"),
                mimetype=mimetype,
                headers={"Content-Disposition": f"attachment; filename={filename}"},
            )
        except PermissionError as e:
            return jsonify({"error": str(e)}), 403
        except ValueError as e:
            return jsonify({"error": str(e)}), 400
        except Exception as e:
            logger.error(f"Data export failed: {e}")
            return jsonify({"error": str(e)}), 500


def _register_import_export_routes(app, store, vault_manager, require_auth):
    _register_import_preview_route(app, store, vault_manager, require_auth)
    _register_import_apply_route(app, store, vault_manager, require_auth)
    _register_export_data_route(app, store, vault_manager, require_auth)


def _register_backup_export_route(app, store, require_auth, vault_manager=None):
    @app.route("/api/backup/export", methods=["POST"])
    @require_auth
    def api_backup_export():
        try:
            data = request.get_json(silent=True) or {}
            backup_password = data.get("password", "")
            vault_name = (data.get("vault_name") or "").strip() or None
            if len(backup_password) < 6:
                return jsonify({"error": "Backup password must be at least 6 characters"}), 400
            if vault_name:
                if vault_manager is None:
                    return jsonify({"error": "Vault backups not configured"}), 501
                blob = vault_manager.export_vault_backup(vault_name, backup_password, store.fernet)
                filename = f"{_safe_download_stem(vault_name)}_backup.sinduk"
            else:
                blob = store.export_encrypted_backup(backup_password)
                filename = "sinduk_backup.sinduk"
            return Response(
                blob,
                mimetype="application/octet-stream",
                headers={"Content-Disposition": f"attachment; filename={filename}"},
            )
        except PermissionError as e:
            return jsonify({"error": str(e)}), 403
        except ValueError as e:
            return jsonify({"error": str(e)}), 400
        except Exception as e:
            logger.error(f"Backup export failed: {e}")
            return jsonify({"error": str(e)}), 500


def _register_backup_import_route(app, store, require_auth, vault_manager=None):
    @app.route("/api/backup/import", methods=["POST"])
    @require_auth
    def api_backup_import():
        try:
            backup_password = request.form.get("password", "")
            overwrite = request.form.get("overwrite", "false").lower() == "true"
            vault_name = (request.form.get("vault_name") or "").strip() or None
            if "file" not in request.files:
                return jsonify({"error": "No file uploaded"}), 400
            file_obj = request.files["file"]
            blob = file_obj.read()
            if vault_name:
                if vault_manager is None:
                    return jsonify({"error": "Vault backups not configured"}), 501
                stats = vault_manager.import_vault_backup(
                    vault_name, blob, backup_password, store.fernet, merge=not overwrite
                )
                from ..sync_client import auto_push_vault

                auto_push_vault(vault_name, store.fernet)
            else:
                stats = store.import_encrypted_backup(blob, backup_password, merge=not overwrite)
            return jsonify({"success": True, **stats})
        except PermissionError as e:
            return jsonify({"error": str(e)}), 403
        except ValueError as e:
            return jsonify({"error": str(e)}), 400
        except Exception as e:
            logger.error(f"Backup import failed: {e}")
            return jsonify({"error": str(e)}), 500


def _register_backup_routes(app, store, require_auth, vault_manager=None):
    _register_backup_export_route(app, store, require_auth, vault_manager)
    _register_backup_import_route(app, store, require_auth, vault_manager)


def _register_ssh_rest_routes(app, store, ssh_manager, require_auth, vault_manager=None):
    _register_ssh_connect_route(app, store, ssh_manager, require_auth, vault_manager)
    _register_ssh_disconnect_route(app, ssh_manager, require_auth)
    _register_ssh_execute_route(app, ssh_manager, require_auth)
    _register_ssh_output_route(app, ssh_manager, require_auth)


def _register_ssh_connect_route(app, store, ssh_manager, require_auth, vault_manager=None):
    @app.route("/api/ssh/connect", methods=["POST"])
    @require_auth
    def ssh_connect():
        try:
            data = request.get_json() or {}
            hostname, username, port, password, key_id, ssh_key = _extract_ssh_params(data)
            vault_name = (data.get("vault_name") or "").strip() or None

            if key_id and not hostname:
                result = _resolve_stored_ssh(store, key_id, vault_manager=vault_manager, vault_name=vault_name)
                if isinstance(result, str) and result.startswith("error:"):
                    return jsonify({"error": result[6:]}), 400
                # Unpack host details from the stored secret.
                # `password` retains whatever the user typed in the modal —
                # this is the fix for Bug 1: password was silently dropped here.
                username, hostname, port = result

            if not hostname or not username:
                return jsonify({"error": "Hostname and username are required"}), 400

            key_filename = _resolve_key(store, ssh_key, key_id, vault_manager=vault_manager, vault_name=vault_name)

            connection_id = str(uuid.uuid4())
            success = ssh_manager.create_connection(connection_id, hostname, username, port, password, key_filename)
            if success:
                return (
                    jsonify(
                        {
                            "success": True,
                            "connection_id": connection_id,
                            "message": f"Connected to {username}@{hostname}",
                        }
                    ),
                    201,
                )
            return (
                jsonify({"error": "SSH connection failed. Check credentials and host."}),
                400,
            )
        except Exception as e:
            logger.error(f"SSH connect error: {e}")
            return jsonify({"error": str(e)}), 500


def _register_ssh_disconnect_route(app, ssh_manager, require_auth):
    @app.route("/api/ssh/disconnect/<connection_id>", methods=["POST"])
    @require_auth
    def ssh_disconnect(connection_id):
        try:
            ssh_manager.close_connection(connection_id)
            return jsonify({"success": True})
        except Exception as e:
            return jsonify({"error": str(e)}), 500


def _register_ssh_execute_route(app, ssh_manager, require_auth):
    @app.route("/api/ssh/execute", methods=["POST"])
    @require_auth
    def ssh_execute():
        try:
            data = request.get_json()
            connection_id = data.get("connection_id")
            command = data.get("command", "")
            if not connection_id:
                return jsonify({"error": "connection_id required"}), 400

            terminal = ssh_manager.get_connection(connection_id)
            if not terminal:
                return jsonify({"error": "Connection not found or timed out"}), 404

            if terminal.send_command(command + "\n"):
                import time

                timeout = 2
                start = time.time()
                output = ""

                while time.time() - start < timeout:
                    chunk = terminal.get_output()
                    if chunk:
                        output += chunk
                        break
                    time.sleep(0.05)
                return jsonify({"success": True, "output": output})
            return jsonify({"error": "Failed to send command"}), 400
        except Exception as e:
            return jsonify({"error": str(e)}), 500


def _register_ssh_output_route(app, ssh_manager, require_auth):
    @app.route("/api/ssh/output/<connection_id>", methods=["GET"])
    @require_auth
    def ssh_get_output(connection_id):
        """Poll endpoint for SSH output - used by REST fallback mode."""
        try:
            terminal = ssh_manager.get_connection(connection_id)
            if not terminal:
                return jsonify({"output": "", "disconnected": True})
            output = terminal.get_output()
            return jsonify(
                {
                    "output": output,
                    "connected": terminal.connected,
                    "disconnected": not terminal.connected,
                }
            )
        except Exception as e:
            return jsonify({"output": "", "disconnected": True, "error": str(e)})


def _register_socket_handlers(socketio, store, ssh_manager, vault_manager=None):
    _register_socket_connect_handler(socketio)
    _register_socket_disconnect_handler(socketio)
    _register_socket_ssh_connect_handler(socketio, store, ssh_manager, vault_manager)
    _register_socket_ssh_command_handler(socketio, ssh_manager)
    _register_socket_ssh_disconnect_handler(socketio, ssh_manager)


def _register_socket_connect_handler(socketio):
    @socketio.on("connect")
    def handle_connect():
        emit("response", {"data": "Connected"})


def _register_socket_disconnect_handler(socketio):
    @socketio.on("disconnect")
    def handle_disconnect():
        logger.info("WebSocket client disconnected")


def _resolve_ws_ssh_params(store, vault_manager, data: dict):
    hostname, username, port, password, key_id, ssh_key = _extract_ssh_params(data)
    vault_name = (data.get("vault_name") or "").strip() or None
    if key_id and not hostname:
        result = _resolve_stored_ssh(store, key_id, vault_manager=vault_manager, vault_name=vault_name)
        if isinstance(result, str) and result.startswith("error:"):
            raise ValueError(result[6:])
        username, hostname, port = result
    if not hostname or not username:
        raise ValueError("Hostname and username required")
    ws_key_id = key_id if (ssh_key is None and key_id) else None
    key_filename = _resolve_key(store, ssh_key, ws_key_id, vault_manager=vault_manager, vault_name=vault_name)
    return hostname, username, port, password, key_filename


def _register_socket_ssh_connect_handler(socketio, store, ssh_manager, vault_manager=None):
    @socketio.on("ssh_connect")
    def handle_ssh_connect(data):
        if "authenticated" not in session:
            emit("error", {"message": "Unauthorized"})
            return
        if store.fernet is None:
            session.clear()
            emit("error", {"message": "Session expired. Please sign in again."})
            return
        try:
            hostname, username, port, password, key_filename = _resolve_ws_ssh_params(store, vault_manager, data or {})
            connection_id = str(uuid.uuid4())
            if ssh_manager.create_connection(connection_id, hostname, username, port, password, key_filename):
                join_room(connection_id)
                emit(
                    "ssh_connected",
                    {
                        "connection_id": connection_id,
                        "message": f"Connected to {username}@{hostname}:{port}",
                    },
                )
                _start_output_streaming(socketio, ssh_manager, connection_id)
                return
            emit("error", {"message": "SSH connection failed. Check credentials and host."})
        except ValueError as ve:
            emit("error", {"message": str(ve)})
        except Exception as e:
            logger.error(f"WS SSH connect error: {e}")
            emit("error", {"message": str(e)})


def _register_socket_ssh_command_handler(socketio, ssh_manager):
    @socketio.on("ssh_command")
    def handle_ssh_command(data):
        try:
            connection_id = data.get("connection_id")
            command = data.get("command", "")
            if not connection_id:
                emit("error", {"message": "connection_id required"})
                return

            terminal = ssh_manager.get_connection(connection_id)
            if not terminal:
                emit("error", {"message": "Connection not found or timed out"})
                return

            terminal.send_command(command + "\n")
        except Exception as e:
            emit("error", {"message": str(e)})


def _register_socket_ssh_disconnect_handler(socketio, ssh_manager):
    @socketio.on("ssh_disconnect")
    def handle_ssh_disconnect(data):
        try:
            connection_id = data.get("connection_id")
            if connection_id:
                ssh_manager.close_connection(connection_id)
                leave_room(connection_id)
                emit(
                    "ssh_disconnected",
                    {
                        "connection_id": connection_id,
                        "message": "Disconnected",
                    },
                )
        except Exception as e:
            emit("error", {"message": str(e)})


# ------------------------------------------------------------------
# Helpers
# ------------------------------------------------------------------


def _extract_ssh_params(data):
    """Extract SSH connection parameters from request data."""
    hostname = data.get("hostname")
    username = data.get("username")
    port = data.get("port", 22)
    password = data.get("password")
    key_id = data.get("key_id")
    ssh_key = data.get("ssh_key")
    try:
        port = int(port)
    except (TypeError, ValueError):
        port = 22
    return hostname, username, port, password, key_id, ssh_key


def _lookup_secret_for_web(store, vault_manager, key_id: str, vault_name: str | None = None):
    if vault_name and vault_manager is not None:
        return vault_manager.get_secret_by_id(vault_name, key_id, getattr(store, "fernet", None))
    return store.get_secret_by_id(key_id)


def _resolve_stored_ssh(store, key_id, vault_manager=None, vault_name: str | None = None):
    """
    Parse a stored SSH secret into (username, hostname, port).
    Returns error string on failure.
    """
    secret = _lookup_secret_for_web(store, vault_manager, key_id, vault_name=vault_name)
    if not secret:
        return "error:SSH server not found"

    ssh_data = secret.get("secret", "")
    parsed = parse_secret_payload(ssh_data, "ssh")
    username = parsed.get("user", "")
    hostname = parsed.get("host", "")
    port = parsed.get("port", 22)

    try:
        port = int(port)
    except (TypeError, ValueError):
        port = 22

    if not username or not hostname:
        return "error:SSH secret is missing username or hostname"

    return username, hostname, port


def _write_temp_pem(key_text: str) -> str:
    import tempfile

    normalized = key_text.strip().replace("\r\n", "\n") + "\n"
    with tempfile.NamedTemporaryFile(mode="w", delete=False, suffix=".pem") as f:
        f.write(normalized)
        path = f.name
    os.chmod(path, 0o600)
    return path


def _resolve_key(store, ssh_key_text, key_id, vault_manager=None, vault_name: str | None = None):
    """Normalize and store SSH key safely."""
    if ssh_key_text:
        return _write_temp_pem(ssh_key_text)

    if not key_id:
        return None

    secret = _lookup_secret_for_web(store, vault_manager, key_id, vault_name=vault_name)
    if not secret:
        return None

    raw_text = str(secret.get("secret") or "").strip()
    if not raw_text:
        return None
    if "-----BEGIN" in raw_text or ":" not in raw_text:
        return _write_temp_pem(raw_text)

    parsed = parse_secret_payload(raw_text, "ssh")
    key_ref = str(parsed.get("key") or "").strip()
    if not key_ref:
        return None
    if "-----BEGIN" in key_ref:
        return _write_temp_pem(key_ref)
    return os.path.expanduser(key_ref)


def _start_output_streaming(socketio, ssh_manager, connection_id):
    """
    Background thread that continuously reads SSH output and pushes it
    to the WebSocket room.
    """
    import threading
    import time

    def stream():
        while True:
            terminal = ssh_manager.get_connection(connection_id)
            if not terminal or not terminal.connected:
                socketio.emit(
                    "ssh_disconnected",
                    {"connection_id": connection_id, "message": "Connection closed"},
                    to=connection_id,
                )
                break
            output = terminal.get_output()
            if output:
                socketio.emit(
                    "ssh_output",
                    {"connection_id": connection_id, "output": output},
                    to=connection_id,
                )
            time.sleep(0.1)

    t = threading.Thread(target=stream, daemon=True)
    t.start()


# ------------------------------------------------------------------
# Vault / Team Routes (Phase 3)
# ------------------------------------------------------------------


def _register_vault_routes(app, store, vault_manager, require_auth):
    """Register all vault/team API endpoints."""
    _register_identity_routes(app, store, require_auth)
    _register_device_routes(app, store, vault_manager, require_auth)
    _register_vault_crud_routes(app, store, vault_manager, require_auth)
    _register_project_and_env_routes(app, store, vault_manager, require_auth)
    _register_vault_secrets_routes(app, store, vault_manager, require_auth)
    _register_vault_members_routes(app, store, vault_manager, require_auth)
    _register_vault_inbox_routes(app, store, vault_manager, require_auth)
    _register_relay_requests_routes(app, store, vault_manager, require_auth)
    _register_vault_audit_routes(app, vault_manager, require_auth)


def _resolve_pair_target_vaults(vault_manager, vault_name: str, all_vaults: bool) -> list[str]:
    if vault_name:
        return [vault_name]
    if all_vaults:
        return [v["name"] for v in vault_manager.list_vaults()]
    return []


def _register_device_status_route(app, require_auth):
    @app.route("/api/devices/status", methods=["GET"])
    @require_auth
    def devices_status_route():
        identity = get_user_identity() or {}
        return jsonify(
            {
                "user_id": identity.get("user_id", ""),
                "user_name": identity.get("user_name", ""),
                "device_id": linked_device_id(identity) or "",
                "device_name": identity.get("device_name", ""),
                "linked_device": bool(identity.get("linked_device")),
                "safety_code": identity.get("safety_code", ""),
            }
        )


def _register_device_pair_start_route(app, store, require_auth):
    @app.route("/api/devices/pair/start", methods=["POST"])
    @require_auth
    def devices_pair_start_route():
        import socket

        data = request.get_json(silent=True) or {}
        existing = get_user_identity()
        if existing.get("user_id") and not bool(data.get("force", False)):
            return (
                jsonify({"error": f"This device already has identity {existing['user_id']}. Pass force to replace."}),
                409,
            )
        dev_name = str(data.get("device_name") or "").strip() or socket.gethostname() or "new-device"
        try:
            pairing = create_device_pairing_code(dev_name, store.fernet)
            save_linked_device_identity(pairing, backup_existing=bool(existing))
        except (ValueError, RuntimeError) as exc:
            return jsonify({"error": str(exc)}), 400
        return (
            jsonify(
                {
                    "success": True,
                    "device_id": pairing["device_id"],
                    "device_name": pairing["device_name"],
                    "safety_code": pairing["safety_code"],
                    "pairing_code": pairing["pairing_code"],
                }
            ),
            201,
        )


def _register_device_pair_decode_route(app, require_auth):
    @app.route("/api/devices/pair/decode", methods=["POST"])
    @require_auth
    def devices_pair_decode_route():
        data = request.get_json(silent=True) or {}
        code = str(data.get("pairing_code") or "").strip()
        try:
            info = decode_device_pairing_code(code)
            return jsonify(
                {
                    "device_id": info["device_id"],
                    "device_name": info["device_name"],
                    "safety_code": info["safety_code"],
                }
            )
        except ValueError as exc:
            return jsonify({"error": str(exc)}), 400


def _register_device_pair_authorize_route(app, store, vault_manager, require_auth):
    @app.route("/api/devices/pair/authorize", methods=["POST"])
    @require_auth
    def devices_pair_authorize_route():
        data = request.get_json(silent=True) or {}
        identity = get_user_identity()
        if not identity.get("user_id"):
            return jsonify({"error": _ERR_NO_IDENTITY}), 400
        code = str(data.get("pairing_code") or "").strip()
        vault_name = str(data.get("vault_name") or "").strip()
        all_vaults = bool(data.get("all_vaults", False))
        try:
            dev = decode_device_pairing_code(code)
        except ValueError as exc:
            return jsonify({"error": str(exc)}), 400
        targets = _resolve_pair_target_vaults(vault_manager, vault_name, all_vaults)
        if not targets:
            return jsonify({"error": "Choose a vault or select all vaults to authorize this device."}), 400
        linked, skipped = _link_device_targets(vault_manager, targets, dev, identity["user_id"], store.fernet)
        return jsonify(
            {
                "success": True,
                "device_id": dev["device_id"],
                "device_name": dev["device_name"],
                "safety_code": dev["safety_code"],
                "linked": linked,
                "skipped": skipped,
            }
        )


def _register_vault_device_routes(app, store, vault_manager, require_auth):
    @app.route("/api/vaults/<path:vault_name>/devices", methods=["GET"])
    @require_auth
    def list_vault_devices_route(vault_name):
        try:
            return jsonify({"devices": vault_manager.list_devices(vault_name)})
        except (PermissionError, ValueError) as exc:
            return jsonify({"error": str(exc)}), 403

    @app.route("/api/vaults/<path:vault_name>/devices/<device_id>/revoke", methods=["POST"])
    @require_auth
    def revoke_vault_device_route(vault_name, device_id):
        try:
            res = vault_manager.revoke_device(vault_name, device_id, store.fernet)
            from ..sync_client import auto_push_vault

            auto_push_vault(vault_name, store.fernet)
            return jsonify({"success": True, "result": res})
        except (PermissionError, ValueError) as exc:
            return jsonify({"error": str(exc)}), 400


def _register_device_routes(app, store, vault_manager, require_auth):
    _register_device_status_route(app, require_auth)
    _register_device_pair_start_route(app, store, require_auth)
    _register_device_pair_decode_route(app, require_auth)
    _register_device_pair_authorize_route(app, store, vault_manager, require_auth)
    _register_vault_device_routes(app, store, vault_manager, require_auth)


def _link_device_targets(vault_manager, targets, dev, user_id, fernet):
    from ..sync_client import auto_push_vault

    linked, skipped = [], []
    for vname in targets:
        try:
            res = vault_manager.link_device(
                vname,
                target_user_id=user_id,
                device_id=dev["device_id"],
                device_name=dev["device_name"],
                ed25519_pk=dev["ed25519_pk"],
                x25519_pk=dev["x25519_pk"],
                master_fernet=fernet,
            )
            auto_push_vault(vname, fernet)
            linked.append(res)
        except (ValueError, PermissionError) as exc:
            skipped.append({"vault": vname, "error": str(exc)})
    return linked, skipped


def _register_machine_identity_route(app, store, vault_manager, require_auth):
    @app.route("/api/vaults/<path:vault_name>/identity/machine", methods=["POST"])
    @require_auth
    def create_machine_identity_route(vault_name):
        data = request.get_json(silent=True) or {}
        machine_name = str(data.get("machine_name") or "").strip()
        role = str(data.get("role") or "viewer").strip().lower()
        if not machine_name:
            return jsonify({"error": "Machine name is required"}), 400
        if role not in ("viewer", "editor"):
            return jsonify({"error": "Role must be viewer or editor"}), 400
        try:
            machine = create_machine_identity(machine_name)
            vault_manager.add_member(
                vault_name,
                machine["user_id"],
                machine["user_name"],
                role=role,
                master_fernet=store.fernet,
                target_public_key=machine["public_key"],
                target_signing_key=machine.get("ed25519_pk"),
            )
            from ..sync_client import auto_push_vault

            auto_push_vault(vault_name, store.fernet)
            return (
                jsonify(
                    {
                        "success": True,
                        "user_id": machine["user_id"],
                        "user_name": machine["user_name"],
                        "vault": vault_name,
                        "role": role,
                        "SINDUK_IDENTITY": machine["token"],
                    }
                ),
                201,
            )
        except (PermissionError, ValueError, RuntimeError) as exc:
            return jsonify({"error": str(exc)}), 400


def _parse_project_envs_param(raw_envs) -> list[str]:
    if isinstance(raw_envs, list):
        envs = [str(e).strip().lower() for e in raw_envs if str(e).strip()]
    elif isinstance(raw_envs, str):
        envs = [e.strip().lower() for e in raw_envs.split(",") if e.strip()]
    else:
        envs = []
    return envs or ["dev", "staging", "prod"]


def _parse_label_filter_set(raw) -> set[str]:
    if isinstance(raw, list):
        return {str(item).strip() for item in raw if str(item).strip()}
    if isinstance(raw, str):
        return {item.strip() for item in raw.split(",") if item.strip()}
    return set()


def _register_create_project_route(app, store, vault_manager, require_auth):
    @app.route("/api/projects", methods=["POST"])
    @require_auth
    def create_project_route():
        try:
            data = request.get_json(silent=True) or {}
            name = str(data.get("name") or "").strip().lower()
            description = str(data.get("description") or "").strip()
            if not name:
                return jsonify({"error": "Project name is required"}), 400
            if not get_user_identity():
                return jsonify({"reason": "no_identity", "error": _ERR_NO_IDENTITY}), 400
            envs = _parse_project_envs_param(data.get("envs"))
            created = vault_manager.create_project(name, envs=envs, description=description, master_fernet=store.fernet)
            from ..sync_client import auto_push_vault

            for meta in created:
                auto_push_vault(meta["name"], store.fernet)
            return jsonify({"success": True, "project": name, "vaults": created}), 201
        except (ValueError, RuntimeError) as e:
            return jsonify({"error": str(e)}), 400
        except Exception as e:
            logger.error("Error creating project: %s", e)
            return jsonify({"error": str(e)}), 500


def _register_env_diff_route(app, vault_manager, require_auth):
    @app.route("/api/env/diff", methods=["POST"])
    @require_auth
    def env_diff_route():
        try:
            data = request.get_json(silent=True) or {}
            vault_a = str(data.get("vault_a") or "").strip()
            vault_b = str(data.get("vault_b") or "").strip()
            env_content = data.get("env_content")
            if not vault_a:
                return jsonify({"error": "Source vault is required"}), 400
            rows_a = vault_manager.list_secrets(vault_a)
            if env_content is not None:
                entries_b = parse_env(str(env_content))
                keys_a = [_safe_env_key(r[1]) for r in rows_a]
                keys_b = [_safe_env_key(e.label) for e in entries_b]
                label_b = str(data.get("file_name") or ".env").strip() or ".env"
            else:
                if not vault_b:
                    return jsonify({"error": "Target vault or .env file content is required"}), 400
                rows_b = vault_manager.list_secrets(vault_b)
                keys_a = [r[1] for r in rows_a]
                keys_b = [r[1] for r in rows_b]
                label_b = vault_b
            return jsonify({"label_a": vault_a, "label_b": label_b, **compute_label_diff(keys_a, keys_b)})
        except (PermissionError, ValueError, RuntimeError) as e:
            return jsonify({"error": str(e)}), 400
        except Exception as e:
            logger.error("Error computing env diff: %s", e)
            return jsonify({"error": str(e)}), 500


def _register_env_template_route(app, store, vault_manager, require_auth):
    @app.route("/api/env/template", methods=["POST"])
    @require_auth
    def env_template_route():
        try:
            data = request.get_json(silent=True) or {}
            personal = bool(data.get("personal", False))
            vault_name = str(data.get("vault_name") or "").strip()
            placeholder = str(data.get("placeholder") or "")
            if personal or not vault_name:
                labels = [row[1] for row in store.list_secrets()]
            else:
                labels = [row[1] for row in vault_manager.list_secrets(vault_name)]
            content = format_env_template(labels, placeholder=placeholder)
            return jsonify({"filename": ".env.example", "content": content, "key_count": len(set(labels))})
        except (PermissionError, ValueError, RuntimeError) as e:
            return jsonify({"error": str(e)}), 400
        except Exception as e:
            logger.error("Error generating env template: %s", e)
            return jsonify({"error": str(e)}), 500


def _register_env_clone_route(app, store, vault_manager, require_auth):
    @app.route("/api/env/clone", methods=["POST"])
    @require_auth
    def env_clone_route():
        try:
            data = request.get_json(silent=True) or {}
            src_vault = str(data.get("from_vault") or "").strip()
            dst_vault = str(data.get("to_vault") or "").strip()
            if not src_vault or not dst_vault:
                return jsonify({"error": "Both source and target vaults are required"}), 400
            dry_run = bool(data.get("dry_run", False))
            overwrite = bool(data.get("overwrite", False))
            res = clone_vault_secrets(
                vault_manager,
                src_vault,
                dst_vault,
                store.fernet,
                only_set=_parse_label_filter_set(data.get("only")),
                exclude_set=_parse_label_filter_set(data.get("exclude")),
                overwrite=overwrite,
                dry_run=dry_run,
            )
            if not dry_run and (res["created"] + res["updated"]) > 0:
                from ..sync_client import auto_push_vault

                auto_push_vault(dst_vault, store.fernet)
            return jsonify({"success": True, "dry_run": dry_run, "from_vault": src_vault, "to_vault": dst_vault, **res})
        except (PermissionError, ValueError, RuntimeError) as e:
            return jsonify({"error": str(e)}), 400
        except Exception as e:
            logger.error("Error cloning environment: %s", e)
            return jsonify({"error": str(e)}), 500


def _register_project_and_env_routes(app, store, vault_manager, require_auth):
    _register_create_project_route(app, store, vault_manager, require_auth)
    _register_env_diff_route(app, vault_manager, require_auth)
    _register_env_template_route(app, store, vault_manager, require_auth)
    _register_env_clone_route(app, store, vault_manager, require_auth)


def _register_list_vaults_route(app, vault_manager, require_auth):
    @app.route("/api/vaults", methods=["GET"])
    @require_auth
    def list_vaults():
        try:
            from ..sync_client import resolve_server_params

            active_server, _ = resolve_server_params()
            include_all = request.args.get("all") == "1"
            vaults = vault_manager.list_vaults(server_url=active_server, include_all=include_all)
            return jsonify({"vaults": vaults})
        except Exception as e:
            logger.error(f"Error listing vaults: {e}")
            return jsonify({"error": str(e)}), 500


def _register_create_vault_route(app, store, vault_manager, require_auth):
    @app.route("/api/vaults", methods=["POST"])
    @require_auth
    def create_vault():
        try:
            data = request.get_json()
            name = data.get("name", "").strip().lower()
            description = data.get("description", "").strip()
            if not name:
                return jsonify({"error": "Vault name is required"}), 400
            if not get_user_identity():
                return jsonify({"reason": "no_identity", "error": _ERR_NO_IDENTITY}), 400
            meta = vault_manager.create_vault(name, description=description, master_fernet=store.fernet)
            from ..sync_client import auto_push_vault

            auto_push_vault(name, store.fernet)
            return jsonify({"success": True, "vault": meta}), 201
        except (ValueError, RuntimeError) as e:
            return jsonify({"error": str(e)}), 400
        except Exception as e:
            logger.error(f"Error creating vault: {e}")
            return jsonify({"error": str(e)}), 500


def _register_get_vault_route(app, vault_manager, require_auth):
    @app.route("/api/vaults/<path:vault_name>", methods=["GET"])
    @require_auth
    def get_vault(vault_name):
        try:
            meta = vault_manager.get_vault(vault_name)
            if not meta:
                return jsonify({"error": "Vault not found"}), 404
            members = vault_manager.list_members(vault_name)
            return jsonify({"vault": meta, "members": members})
        except PermissionError as e:
            return jsonify({"error": str(e)}), 403


def _register_delete_vault_route(app, vault_manager, require_auth):
    @app.route("/api/vaults/<path:vault_name>", methods=["DELETE"])
    @require_auth
    def delete_vault(vault_name):
        """Remove this computer's copy; ?lose_unsynced=1 is needed when nothing else has its content."""
        from ..v2_sync import local_sync_state

        try:
            if vault_manager.get_vault(vault_name) is None:
                return jsonify({"error": f"Vault '{vault_name}' not found"}), 404
            state = local_sync_state(vault_manager._get_vault_dir(vault_name))
            if state != "synced" and request.args.get("lose_unsynced") != "1":
                return jsonify({"error": "This vault has content that isn't synced", "sync_state": state}), 409
            vault_manager.delete_vault(vault_name)
            return jsonify({"success": True, "message": f"Vault '{vault_name}' removed from this computer"})
        except Exception as e:
            logger.error(f"Error removing vault: {e}")
            return jsonify({"error": str(e)}), 500


def _register_vault_crud_routes(app, store, vault_manager, require_auth):
    """Register vault CRUD endpoints."""
    _register_list_vaults_route(app, vault_manager, require_auth)
    _register_create_vault_route(app, store, vault_manager, require_auth)
    _register_get_vault_route(app, vault_manager, require_auth)
    _register_delete_vault_route(app, vault_manager, require_auth)


def _register_vault_secrets_routes(app, store, vault_manager, require_auth):
    """Register vault secrets endpoints."""
    app.config["SINDUK_VAULT_MANAGER"] = vault_manager
    _register_list_vault_secrets_route(app, store, vault_manager, require_auth)
    _register_create_vault_secret_route(app, store, vault_manager, require_auth)
    _register_reveal_vault_secret_route(app, store, vault_manager, require_auth)
    _register_update_vault_secret_route(app, store, vault_manager, require_auth)
    _register_delete_vault_secret_route(app, store, vault_manager, require_auth)
    _register_vault_totp_route(app, store, vault_manager, require_auth)
    _register_vault_history_routes(app, store, vault_manager, require_auth)
    _register_vault_trash_routes(app, store, vault_manager, require_auth)


def _register_list_vault_secrets_route(app, store, vault_manager, require_auth):
    @app.route("/api/vaults/<path:vault_name>/secrets", methods=["GET"])
    @require_auth
    def list_vault_secrets(vault_name):
        try:
            secrets = vault_manager.list_secrets(vault_name)
            fernet = getattr(store, "fernet", None)
            tag_filter = (request.args.get("tag") or "").strip().lower()
            folder_filter = (request.args.get("folder") or "").strip().lower().strip("/")
            serialized = []
            for s in secrets:
                meta = None
                if fernet is not None:
                    try:
                        rec = vault_manager.get_secret_by_id(vault_name, s[0], fernet)
                        if rec:
                            meta = _safe_secret_metadata(rec.get("secret"), rec.get("type", s[2]))
                    except Exception:
                        meta = None
                if not _matches_web_tag_folder(meta, tag_filter, folder_filter):
                    continue
                serialized.append(_serialize_vault_secret_row(s, meta=meta))
            return jsonify({"secrets": serialized})
        except (PermissionError, ValueError) as e:
            return jsonify({"error": str(e)}), 403
        except Exception as e:
            logger.error(f"Error listing vault secrets: {e}")
            return jsonify({"error": str(e)}), 500


def _register_create_vault_secret_route(app, store, vault_manager, require_auth):
    @app.route("/api/vaults/<path:vault_name>/secrets", methods=["POST"])
    @require_auth
    def create_vault_secret(vault_name):
        try:
            data = request.get_json()
            label = data.get("label", "").strip()
            secret = data.get("secret", "").strip()
            secret_type = data.get("type", "password")
            if not label or not secret:
                return jsonify({"error": "Label and secret are required"}), 400
            if secret_type not in _ALLOWED_SECRET_TYPES:
                return jsonify({"error": "Invalid secret type"}), 400
            try:
                _validate_secret_payload_totp(secret, secret_type)
            except ValueError as ve:
                return jsonify({"error": str(ve)}), 400
            vault_manager.save_secret(vault_name, label, secret, secret_type, store.fernet)
            from ..sync_client import auto_push_vault

            auto_push_vault(vault_name, store.fernet)
            return jsonify({"success": True, "message": "Secret created in vault"}), 201
        except (PermissionError, ValueError) as e:
            return jsonify({"error": str(e)}), 403
        except Exception as e:
            logger.error(f"Error creating vault secret: {e}")
            return jsonify({"error": str(e)}), 500


def _register_reveal_vault_secret_route(app, store, vault_manager, require_auth):
    @app.route("/api/vaults/<path:vault_name>/secrets/<secret_id>/reveal", methods=["GET"])
    @require_auth
    def reveal_vault_secret(vault_name, secret_id):
        try:
            secret = vault_manager.get_secret_by_id(vault_name, secret_id, store.fernet)
            if secret:
                return jsonify(
                    {
                        "secret": secret.get("secret"),
                        "type": secret.get("type"),
                        "label": secret.get("label"),
                        "metadata": _safe_secret_metadata(secret.get("secret"), secret.get("type", "")),
                    }
                )
            return jsonify({"error": ERR_SECRET_NOT_FOUND}), 404
        except (PermissionError, ValueError) as e:
            logger.warning("Reveal vault secret %s/%s denied: %s", vault_name, secret_id, e)
            return jsonify({"error": str(e)}), 403
        except Exception as e:
            logger.error(f"Error revealing vault secret: {e}")
            return jsonify({"error": str(e)}), 500


def _register_update_vault_secret_route(app, store, vault_manager, require_auth):
    @app.route("/api/vaults/<path:vault_name>/secrets/<secret_id>", methods=["PUT"])
    @require_auth
    def update_vault_secret(vault_name, secret_id):
        try:
            data = request.get_json()
            secret = data.get("secret", "").strip()
            if not secret:
                return jsonify({"error": "Secret value is required"}), 400
            try:
                _validate_secret_payload_totp(secret, "")
            except ValueError as ve:
                return jsonify({"error": str(ve)}), 400
            vault_manager.update_secret(vault_name, secret_id, secret, store.fernet)
            from ..sync_client import auto_push_vault

            auto_push_vault(vault_name, store.fernet)
            return jsonify({"success": True, "message": "Secret updated"})
        except (PermissionError, ValueError) as e:
            return jsonify({"error": str(e)}), 403
        except Exception as e:
            logger.error(f"Error updating vault secret: {e}")
            return jsonify({"error": str(e)}), 500


def _register_vault_totp_route(app, store, vault_manager, require_auth):
    @app.route("/api/vaults/<path:vault_name>/secrets/<secret_id>/totp", methods=["GET"])
    @require_auth
    def get_vault_secret_totp(vault_name, secret_id):
        try:
            secret = vault_manager.get_secret_by_id(vault_name, secret_id, store.fernet)
            if not secret:
                return jsonify({"error": ERR_SECRET_NOT_FOUND}), 404
            meta = extract_secret_metadata(secret.get("secret", ""), secret.get("type", ""))
            if not meta["totp"]:
                return jsonify({"error": "No TOTP seed configured"}), 404
            return jsonify(generate_totp(meta["totp"]))
        except (PermissionError, ValueError) as e:
            return jsonify({"error": str(e)}), 400
        except Exception as e:
            logger.error(f"Error generating vault TOTP: {e}")
            return jsonify({"error": str(e)}), 500


def _resolve_vault_secret_label_for_history(vault_manager, vault_name: str, secret_id: str) -> str | None:
    secrets = vault_manager.list_secrets(vault_name)
    label = next((row[1] for row in secrets if row[0] == secret_id), None)
    if label:
        return label
    deleted = vault_manager.list_deleted_secrets(vault_name)
    return next((item["label"] for item in deleted if item["id"] == secret_id), None)


def _register_vault_history_get_route(app, vault_manager, require_auth):
    @app.route("/api/vaults/<path:vault_name>/secrets/<secret_id>/history", methods=["GET"])
    @require_auth
    def get_vault_secret_history_api(vault_name, secret_id):
        try:
            label = _resolve_vault_secret_label_for_history(vault_manager, vault_name, secret_id)
            if not label:
                return jsonify({"error": ERR_SECRET_NOT_FOUND}), 404
            revs = vault_manager.get_secret_history(vault_name, secret_id)
            formatted = [
                {
                    "version": r.get("rev"),
                    "rev": r.get("rev"),
                    "label": r.get("label") or label,
                    "actor": r.get("author") or "-",
                    "deleted": r.get("deleted", False),
                    "created_at": r.get("updated_at"),
                    "created_date": (
                        datetime.fromtimestamp(r["updated_at"]).strftime(_DT_FMT) if r.get("updated_at") else ""
                    ),
                }
                for r in revs
            ]
            return jsonify({"revisions": formatted})
        except (PermissionError, ValueError) as e:
            return jsonify({"error": str(e)}), 403
        except Exception as e:
            logger.error(f"Error fetching vault history: {e}")
            return jsonify({"error": str(e)}), 500


def _register_vault_rollback_route(app, store, vault_manager, require_auth):
    @app.route("/api/vaults/<path:vault_name>/secrets/<secret_id>/rollback", methods=["POST"])
    @require_auth
    def rollback_vault_secret_api(vault_name, secret_id):
        try:
            data = request.get_json(silent=True) or {}
            rev = data.get("version") or data.get("rev")
            if rev is None:
                return jsonify({"error": "Revision number is required"}), 400
            label = _resolve_vault_secret_label_for_history(vault_manager, vault_name, secret_id)
            if not label:
                return jsonify({"error": ERR_SECRET_NOT_FOUND}), 404
            res = vault_manager.rollback_secret(vault_name, secret_id, int(rev), store.fernet)
            from ..sync_client import auto_push_vault

            auto_push_vault(vault_name, store.fernet)
            return jsonify({"success": True, "result": res})
        except (PermissionError, ValueError) as e:
            return jsonify({"error": str(e)}), 400
        except Exception as e:
            logger.error(f"Error rolling back vault secret: {e}")
            return jsonify({"error": str(e)}), 500


def _register_vault_history_routes(app, store, vault_manager, require_auth):
    _register_vault_history_get_route(app, vault_manager, require_auth)
    _register_vault_rollback_route(app, store, vault_manager, require_auth)


def _register_vault_trash_list_route(app, vault_manager, require_auth):
    @app.route("/api/vaults/<path:vault_name>/trash", methods=["GET"])
    @require_auth
    def list_vault_trash_api(vault_name):
        try:
            raw_items = vault_manager.list_deleted_secrets(vault_name)
            items = [
                {
                    **item,
                    "deleted_date": (
                        datetime.fromtimestamp(item["deleted_at"]).strftime(_DT_FMT) if item.get("deleted_at") else ""
                    ),
                    "restorable": item.get("restore_rev") is not None,
                }
                for item in raw_items
            ]
            return jsonify({"items": items})
        except (PermissionError, ValueError) as e:
            return jsonify({"error": str(e)}), 403
        except Exception as e:
            logger.error(f"Error listing vault trash: {e}")
            return jsonify({"error": str(e)}), 500


def _register_vault_trash_restore_route(app, store, vault_manager, require_auth):
    @app.route("/api/vaults/<path:vault_name>/trash/<secret_id>/restore", methods=["POST"])
    @require_auth
    def restore_vault_trash_api(vault_name, secret_id):
        try:
            res = vault_manager.restore_deleted_secret(vault_name, secret_id, store.fernet)
            from ..sync_client import auto_push_vault

            auto_push_vault(vault_name, store.fernet)
            return jsonify({"success": True, "result": res})
        except PermissionError as e:
            return jsonify({"error": str(e)}), 403
        except ValueError as e:
            return jsonify({"error": str(e)}), 400
        except Exception as e:
            logger.error(f"Error restoring vault secret: {e}")
            return jsonify({"error": str(e)}), 500


def _register_vault_trash_routes(app, store, vault_manager, require_auth):
    _register_vault_trash_list_route(app, vault_manager, require_auth)
    _register_vault_trash_restore_route(app, store, vault_manager, require_auth)


def _register_delete_vault_secret_route(app, store, vault_manager, require_auth):
    @app.route("/api/vaults/<path:vault_name>/secrets/<secret_id>", methods=["DELETE"])
    @require_auth
    def delete_vault_secret(vault_name, secret_id):
        try:
            vault_manager.delete_secret(vault_name, secret_id, master_fernet=store.fernet)
            if store.fernet:
                from ..sync_client import auto_push_vault

                auto_push_vault(vault_name, store.fernet)
            return jsonify({"success": True, "message": "Secret deleted"})
        except (PermissionError, ValueError) as e:
            return jsonify({"error": str(e)}), 403
        except Exception as e:
            logger.error(f"Error deleting vault secret: {e}")
            return jsonify({"error": str(e)}), 500


def _register_vault_members_routes(app, store, vault_manager, require_auth):
    """Register vault member management endpoints."""
    _register_list_vault_members_route(app, vault_manager, require_auth)
    _register_add_vault_member_route(app, store, vault_manager, require_auth)
    _register_remove_vault_member_route(app, store, vault_manager, require_auth)
    _register_set_vault_member_role_route(app, store, vault_manager, require_auth)
    _register_vault_recovery_route(app, store, vault_manager, require_auth)
    _register_vault_crypto_routes(app, store, vault_manager, require_auth)


def _register_list_vault_members_route(app, vault_manager, require_auth):
    @app.route("/api/vaults/<path:vault_name>/members", methods=["GET"])
    @require_auth
    def list_vault_members(vault_name):
        try:
            members = vault_manager.list_members(vault_name)
            admin_count = sum(1 for m in members if m.get("role") == "admin")
            return jsonify({"members": members, "admin_count": admin_count, "needs_recovery": admin_count < 2})
        except PermissionError as e:
            return jsonify({"error": str(e)}), 403
        except ValueError as e:
            return jsonify({"error": str(e)}), 404
        except Exception as e:
            return jsonify({"error": str(e)}), 500


def _register_vault_recovery_route(app, store, vault_manager, require_auth):
    @app.route("/api/vaults/<path:vault_name>/recovery-key", methods=["POST"])
    @require_auth
    def create_vault_recovery_key(vault_name):
        try:
            rec = create_recovery_identity()
            vault_manager.add_member(
                vault_name,
                rec["user_id"],
                "recovery",
                "admin",
                store.fernet,
                target_public_key=rec["public_key"],
                target_signing_key=rec.get("ed25519_pk"),
            )
            from ..sync_client import auto_push_vault

            auto_push_vault(vault_name, store.fernet)
            return (
                jsonify(
                    {
                        "success": True,
                        "vault": vault_name,
                        "user_id": rec["user_id"],
                        "recovery_key": rec["token"],
                    }
                ),
                201,
            )
        except (PermissionError, ValueError, RuntimeError) as exc:
            return jsonify({"error": str(exc)}), 403
        except Exception as exc:
            logger.error("Error creating vault recovery key: %s", exc)
            return jsonify({"error": str(exc)}), 500


def _register_add_vault_member_route(app, store, vault_manager, require_auth):
    @app.route("/api/vaults/<path:vault_name>/members", methods=["POST"])
    @require_auth
    def add_vault_member(vault_name):
        try:
            data = request.get_json()
            sinduk_id = data.get("sinduk_id", "").strip()
            if not sinduk_id:
                return jsonify({"error": "sinduk_id is required"}), 400
            member = decode_sinduk_id(sinduk_id)
            user_name = data.get("user_name", "").strip() or member.name
            role = data.get("role", "viewer")
            vault_manager.add_member(
                vault_name,
                member.user_id,
                user_name,
                role,
                store.fernet,
                target_public_key=base64.urlsafe_b64encode(member.x25519_pk).decode("ascii"),
                target_signing_key=_b64u_encode(member.ed25519_pk),
            )
            from ..sync_client import auto_push_vault

            auto_push_vault(vault_name, store.fernet)
            return (
                jsonify({"success": True, "message": f"Added {user_name} as {role}"}),
                201,
            )
        except (PermissionError, ValueError) as e:
            return jsonify({"error": str(e)}), 403
        except Exception as e:
            logger.error(f"Error adding vault member: {e}")
            return jsonify({"error": str(e)}), 500


def _register_remove_vault_member_route(app, store, vault_manager, require_auth):
    @app.route("/api/vaults/<path:vault_name>/members/<user_id>", methods=["DELETE"])
    @require_auth
    def remove_vault_member(vault_name, user_id):
        try:
            vault_manager.remove_member(vault_name, user_id, master_fernet=store.fernet)
            if store.fernet:
                from ..sync_client import auto_push_vault

                auto_push_vault(vault_name, store.fernet)
            return jsonify({"success": True, "message": "Member removed"})
        except (PermissionError, ValueError) as e:
            return jsonify({"error": str(e)}), 403
        except Exception as e:
            return jsonify({"error": str(e)}), 500


def _register_set_vault_member_role_route(app, store, vault_manager, require_auth):
    @app.route("/api/vaults/<path:vault_name>/members/<user_id>/role", methods=["PUT"])
    @require_auth
    def set_vault_member_role(vault_name, user_id):
        try:
            data = request.get_json()
            role = data.get("role", "")
            if not role:
                return jsonify({"error": "Role is required"}), 400
            vault_manager.set_member_role(vault_name, user_id, role, master_fernet=store.fernet)
            if store.fernet:
                from ..sync_client import auto_push_vault

                auto_push_vault(vault_name, store.fernet)
            return jsonify({"success": True, "message": f"Role updated to {role}"})
        except (PermissionError, ValueError) as e:
            return jsonify({"error": str(e)}), 403
        except Exception as e:
            return jsonify({"error": str(e)}), 500


def _register_rotate_vault_key_route(app, store, vault_manager, require_auth):
    @app.route("/api/vaults/<path:vault_name>/rotate-key", methods=["POST"])
    @require_auth
    def rotate_vault_key_route(vault_name):
        try:
            res = vault_manager.rotate_vault_key(vault_name, store.fernet)
            from ..sync_client import auto_push_vault

            auto_push_vault(vault_name, store.fernet)
            return jsonify({"success": True, "details": res})
        except (PermissionError, ValueError) as e:
            return jsonify({"error": str(e)}), 403
        except Exception as e:
            logger.error(f"Error rotating vault key: {e}")
            return jsonify({"error": str(e)}), 500


def _register_vault_crypto_routes(app, store, vault_manager, require_auth):
    _register_rotate_vault_key_route(app, store, vault_manager, require_auth)
    _register_machine_identity_route(app, store, vault_manager, require_auth)


def _register_vault_inbox_routes(app, store, vault_manager, require_auth):
    @app.route("/api/vaults/<path:vault_name>/inbox", methods=["GET"])
    @require_auth
    def list_vault_inbox(vault_name):
        status = request.args.get("status", "pending")
        try:
            reqs = vault_manager.list_vault_requests(vault_name, status=status or None)
            return jsonify({"requests": reqs})
        except (ValueError, PermissionError) as e:
            return jsonify({"error": str(e)}), 400

    @app.route("/api/vaults/<path:vault_name>/inbox", methods=["POST"])
    @require_auth
    def create_vault_inbox_request(vault_name):
        data = request.get_json(silent=True) or {}
        try:
            req = vault_manager.create_vault_request(
                vault_name,
                action=str(data.get("action", "")).strip(),
                subject_user_id=str(data.get("subject_user_id", "")).strip(),
                subject_name=str(data.get("subject_name", "")).strip(),
                role=str(data.get("role", "viewer")).strip() or "viewer",
                sinduk_id=str(data.get("sinduk_id", "")).strip(),
                safety_code=str(data.get("safety_code", "")).strip(),
                requested_by=str(data.get("requested_by", "org")).strip() or "org",
            )
            return jsonify({"request": req}), 201
        except (ValueError, PermissionError) as e:
            return jsonify({"error": str(e)}), 400

    @app.route("/api/vaults/<path:vault_name>/inbox/<request_id>/approve", methods=["POST"])
    @require_auth
    def approve_vault_inbox_request(vault_name, request_id):
        try:
            fernet = store.require_fernet()
            res = vault_manager.approve_vault_request(vault_name, request_id, fernet)
            return jsonify({"request": res}), 200
        except (ValueError, PermissionError, RuntimeError) as e:
            return jsonify({"error": str(e)}), 400

    @app.route("/api/vaults/<path:vault_name>/inbox/<request_id>/reject", methods=["POST"])
    @require_auth
    def reject_vault_inbox_request(vault_name, request_id):
        try:
            res = vault_manager.reject_vault_request(vault_name, request_id)
            return jsonify({"request": res}), 200
        except (ValueError, PermissionError) as e:
            return jsonify({"error": str(e)}), 400


def _register_relay_requests_routes(app, store, vault_manager, require_auth):
    """Join and membership requests waiting on the relay, signed and synced from this computer."""
    from ..relay_requests import (
        RelayRequestError,
        approve_relay_request,
        list_relay_requests,
        reject_relay_request,
        removable_members,
    )

    @app.route("/api/vaults/<path:vault_name>/relay-requests", methods=["GET"])
    @require_auth
    def list_relay_requests_route(vault_name):
        try:
            reqs = list_relay_requests(vault_name)
        except RelayRequestError as e:
            return jsonify({"requests": [], "members": [], "note": str(e)})
        return jsonify({"requests": reqs, "members": removable_members(vault_manager, vault_name), "note": ""})

    @app.route("/api/vaults/<path:vault_name>/relay-requests/<kind>/<request_id>/approve", methods=["POST"])
    @require_auth
    def approve_relay_request_route(vault_name, kind, request_id):
        data = request.get_json(silent=True) or {}
        try:
            res = approve_relay_request(
                vault_manager,
                vault_name,
                kind,
                request_id,
                store.require_fernet(),
                fingerprint=str(data.get("fingerprint", "")),
                role=str(data.get("role") or "viewer"),
                member_id=str(data.get("member_id", "")),
            )
            return jsonify({"request": res})
        except (ValueError, PermissionError, RuntimeError) as e:
            return jsonify({"error": str(e)}), 400

    @app.route("/api/vaults/<path:vault_name>/relay-requests/<kind>/<request_id>/reject", methods=["POST"])
    @require_auth
    def reject_relay_request_route(vault_name, kind, request_id):
        try:
            reject_relay_request(vault_name, kind, request_id)
            return jsonify({"success": True})
        except RelayRequestError as e:
            return jsonify({"error": str(e)}), 400


def _register_vault_audit_log_route(app, vault_manager, require_auth):
    @app.route("/api/vaults/<path:vault_name>/audit", methods=["GET"])
    @require_auth
    def vault_audit_log(vault_name):
        try:
            limit = request.args.get("limit", 50, type=int)
            entries = vault_manager.get_audit_log(vault_name, limit=limit)
            # Enrich with formatted timestamps
            for e in entries:
                if e.get("timestamp"):
                    e["timestamp_formatted"] = datetime.fromtimestamp(e["timestamp"]).strftime("%Y-%m-%d %H:%M:%S")
            return jsonify({"entries": entries})
        except (PermissionError, ValueError) as e:
            return jsonify({"error": str(e)}), 403
        except Exception as e:
            logger.error(f"Error getting audit log: {e}")
            return jsonify({"error": str(e)}), 500


def _register_vault_identity_route(app, vault_manager, require_auth):
    @app.route("/api/vaults/<path:vault_name>/identity", methods=["GET"])
    @require_auth
    def vault_identity(vault_name):
        """Return the current user's identity and role in this vault."""
        identity = get_user_identity()
        if not identity:
            return jsonify({"error": "No team identity set"}), 400
        members = vault_manager.list_members(vault_name)
        my_role = None
        for m in members:
            if m["user_id"] == identity["user_id"]:
                my_role = m["role"]
                break
        return jsonify(
            {
                "user_id": identity["user_id"],
                "user_name": identity["user_name"],
                "role": my_role,
            }
        )


def _register_identity_routes(app, store, require_auth):
    def _public(identity: dict) -> dict:
        return {k: identity.get(k, "") for k in ("user_id", "user_name", "sinduk_id", "safety_code")}

    @app.route("/api/identity", methods=["GET"])
    @require_auth
    def get_identity_route():
        """The public identity to send to a vault admin (empty fields if not created yet)."""
        return jsonify(_public(get_user_identity()))

    @app.route("/api/identity", methods=["POST"])
    @require_auth
    def create_identity_route():
        name = str((request.get_json(silent=True) or {}).get("user_name", "")).strip()
        if not name:
            return jsonify({"error": "Name is required"}), 400
        if get_user_identity().get("sinduk_id"):
            return jsonify({"error": "This computer already has an identity"}), 409
        return jsonify(_public(set_user_identity(name, master_fernet=store.fernet))), 201


def _register_vault_audit_routes(app, vault_manager, require_auth):
    """Register vault audit and identity endpoints."""
    _register_vault_audit_log_route(app, vault_manager, require_auth)
    _register_vault_identity_route(app, vault_manager, require_auth)


def _mask_token(token):
    """Return a masked representation of a bearer token."""
    if not token:
        return ""
    if len(token) > 8:
        return token[:8] + "..."
    return "(set)"


def _register_get_sync_config_route(app, require_auth):
    @app.route("/api/sync/config", methods=["GET"])
    @require_auth
    def get_sync_config_route():
        from ..sync_client import resolve_server_params, validate_sync_server

        server_url, token = resolve_server_params()
        if not server_url:
            return jsonify(
                {
                    "server_url": "",
                    "has_token": False,
                    "token_masked": "",
                    "connected": False,
                    "token_valid": None,
                    "error": None,
                }
            )
        check = validate_sync_server(server_url, token, timeout=2)
        connected = bool(check.get("ok")) and (check.get("token_valid") is not False)
        return jsonify(
            {
                "server_url": server_url or "",
                "has_token": bool(token),
                "token_masked": _mask_token(token),
                "connected": connected,
                "token_valid": check.get("token_valid"),
                "error": check.get("error"),
            }
        )


def _register_set_sync_config_route(app, require_auth):
    @app.route("/api/sync/config", methods=["POST"])
    @require_auth
    def set_sync_config_route():
        from ..sync_client import resolve_server_params, set_sync_config, validate_sync_server

        data = request.get_json() or {}
        server_url = data.get("server_url", "").strip() or None
        token = data.get("token", "").strip() or None
        saved_url, saved_token = resolve_server_params(server_url, token)
        test = validate_sync_server(saved_url or "", saved_token)
        if not test["ok"]:
            return jsonify({"error": test["error"]}), 400
        cfg = set_sync_config(server_url=server_url, token=token)
        return jsonify({"success": True, "config": {"server_url": cfg.get("server_url", "")}})


_SYNC_ERRORS = {
    "no_config": "No sync server is set up yet.",
    "not_found": (
        "This vault isn't on the sync server yet, or your token has no access to it. "
        "Push it first, or ask your org admin to grant you access to this vault."
    ),
}


def _sync_failure(res: dict):
    reason = res.get("reason", "error")
    error = res.get("error") or _SYNC_ERRORS.get(reason, "The sync server did not respond.")
    return jsonify({"success": False, "reason": reason, "error": error}), 400


def _register_sync_both_route(app, store, vault_manager, require_auth):
    @app.route("/api/vaults/<path:vault_name>/sync", methods=["POST"])
    @require_auth
    def sync_both_route(vault_name):
        """Pull the team's changes, then send ours if this member may write."""
        from ..sync_client import auto_pull_vault, auto_push_vault

        try:
            pull = auto_pull_vault(vault_name, store.fernet)
            if not pull.get("synced") and pull.get("reason") != "not_found":
                return _sync_failure(pull)
            pulled = bool(pull.get("synced")) and not pull.get("up_to_date")
            pushed = False
            if vault_manager.can_write(vault_name):
                push = auto_push_vault(vault_name, store.fernet)
                if not push.get("synced"):
                    return _sync_failure(push)
                pushed = bool(push.get("updated"))
            elif not pull.get("synced"):
                return _sync_failure(pull)
            return jsonify({"success": True, "result": {"pulled": pulled, "pushed": pushed}})
        except Exception as e:
            logger.error(f"Sync failed for vault: {e}")
            return jsonify({"error": str(e)}), 500


def _register_sync_push_route(app, store, require_auth):
    @app.route("/api/vaults/<path:vault_name>/sync/push", methods=["POST"])
    @require_auth
    def sync_push_route(vault_name):
        from ..sync_client import auto_push_vault

        try:
            res = auto_push_vault(vault_name, store.fernet)
            if res.get("synced"):
                return jsonify({"success": True, "result": res})
            return _sync_failure(res)
        except Exception as e:
            return jsonify({"error": str(e)}), 500


def _register_sync_pull_route(app, store, require_auth):
    @app.route("/api/vaults/<path:vault_name>/sync/pull", methods=["POST"])
    @require_auth
    def sync_pull_route(vault_name):
        from ..sync_client import auto_pull_vault

        try:
            res = auto_pull_vault(vault_name, store.fernet)
            if res.get("synced"):
                return jsonify({"success": True, "result": res})
            return _sync_failure(res)
        except Exception as e:
            return jsonify({"error": str(e)}), 500


def _register_sync_status_route(app, vault_manager, require_auth):
    @app.route("/api/vaults/<path:vault_name>/sync/status", methods=["GET"])
    @require_auth
    def sync_status_route(vault_name):
        from ..sync_client import get_relay_bundle_status, resolve_server_params

        try:
            local_st = vault_manager.get_sync_status(vault_name) or {}
            server_url, token = resolve_server_params()
            server_st = None
            if server_url and token:
                try:
                    server_st = get_relay_bundle_status(vault_name, server_url, token)
                except Exception as e:
                    server_st = {"error": str(e)}
            return jsonify({"local": local_st, "server": server_st})
        except Exception as e:
            return jsonify({"error": str(e)}), 500


def _resolve_clean_relay_url(raw_url: str | None) -> tuple[str | None, str | None]:
    from ..sync_client import _normalize_and_validate_server_url, resolve_server_params

    candidate, _ = resolve_server_params(raw_url or None, None)
    if not candidate:
        return None, "Relay server URL is required."
    clean, err = _normalize_and_validate_server_url(candidate)
    if err or not clean:
        return None, err or "Invalid relay server URL."
    return clean, None


def _parse_relay_json_response(resp):
    from ..sync_client import summarize_http_response

    try:
        return resp.json(), None
    except ValueError:
        return None, f"Relay error (HTTP {resp.status_code}): {summarize_http_response(resp)}"


def _relay_auth_call(method: str, raw_url: str, path: str, *, json_body: dict | None = None, timeout: int = 10):
    clean_url, err = _resolve_clean_relay_url(raw_url)
    if err or not clean_url:
        return None, None, 0, (jsonify({"error": err}), 400)
    target = f"{clean_url}{path}"
    try:
        if method == "GET":
            resp = http_requests.get(target, timeout=timeout)  # NOSONAR - pythonsecurity:S5144: validated relay URL
        else:
            resp = http_requests.post(
                target, json=json_body, timeout=timeout
            )  # NOSONAR - pythonsecurity:S5144: validated relay URL
    except Exception as exc:
        return clean_url, None, 0, (jsonify({"error": f"Could not reach relay ({clean_url}): {exc}"}), 502)
    payload, parse_err = _parse_relay_json_response(resp)
    if parse_err or not isinstance(payload, dict):
        return clean_url, None, resp.status_code, (jsonify({"error": parse_err or _ERR_INVALID_RELAY_RESP}), 502)
    return clean_url, payload, resp.status_code, None


def _register_sync_methods_route(app, require_auth):
    @app.route("/api/sync/methods", methods=["POST"])
    @require_auth
    def sync_auth_methods_route():
        data = request.get_json(silent=True) or {}
        clean_url, payload, status, err_resp = _relay_auth_call(
            "GET", str(data.get("server_url") or "").strip(), "/api/v2/auth/methods", timeout=5
        )
        if err_resp is not None:
            return err_resp
        if status >= 400:
            return jsonify({"error": payload.get("error") or f"Relay HTTP {status}"}), status
        return jsonify({"server_url": clean_url, **payload})


def _register_sync_login_route(app, require_auth):
    @app.route("/api/sync/login", methods=["POST"])
    @require_auth
    def sync_password_login_route():
        from ..sync_client import set_sync_config

        data = request.get_json(silent=True) or {}
        identifier = str(data.get("identifier") or "").strip()
        pw = str(data.get("password") or "")
        if not identifier or not pw:
            return jsonify({"error": "Email/username and relay password are required."}), 400
        clean_url, payload, status, err_resp = _relay_auth_call(
            "POST",
            str(data.get("server_url") or "").strip(),
            "/api/v2/auth/login",
            json_body={"identifier": identifier, "password": pw},
            timeout=15,
        )
        if err_resp is not None:
            return err_resp
        if status >= 400:
            return jsonify({"error": payload.get("error") or f"Relay login failed ({status})"}), status
        token = str(payload.get("token") or "").strip()
        if not token:
            return jsonify({"error": "Relay response did not include a token."}), 502
        set_sync_config(server_url=clean_url, token=token)
        return jsonify({"success": True, "server_url": clean_url, "principal": payload.get("principal") or {}})


def _register_sync_sso_device_start_route(app, require_auth):
    @app.route("/api/sync/sso/device/start", methods=["POST"])
    @require_auth
    def sync_sso_device_start_route():
        data = request.get_json(silent=True) or {}
        clean_url, payload, status, err_resp = _relay_auth_call(
            "POST", str(data.get("server_url") or "").strip(), "/api/v2/auth/oidc/device/start", json_body={}
        )
        if err_resp is not None:
            return err_resp
        if status >= 400:
            return jsonify({"error": payload.get("error") or f"Relay HTTP {status}"}), status
        return jsonify({"server_url": clean_url, **payload})


def _handle_sso_device_poll_response(clean_url: str, payload: dict, status: int):
    from ..sync_client import set_sync_config

    if status == 200 and payload.get("token"):
        set_sync_config(server_url=clean_url, token=str(payload["token"]).strip())
        return jsonify({"status": "complete", "principal": payload.get("principal") or {}})
    err_code = payload.get("error")
    if err_code in ("authorization_pending", "slow_down"):
        return jsonify({"status": "pending", "error": err_code})
    return jsonify({"status": "error", "error": payload.get("error_description") or err_code or "SSO failed"}), 400


def _register_sync_sso_device_poll_route(app, require_auth):
    @app.route("/api/sync/sso/device/poll", methods=["POST"])
    @require_auth
    def sync_sso_device_poll_route():
        data = request.get_json(silent=True) or {}
        device_code = str(data.get("device_code") or "").strip()
        if not device_code:
            return jsonify({"error": "device_code is required."}), 400
        clean_url, payload, status, err_resp = _relay_auth_call(
            "POST",
            str(data.get("server_url") or "").strip(),
            "/api/v2/auth/oidc/device/token",
            json_body={"device_code": device_code},
        )
        if err_resp is not None:
            return err_resp
        return _handle_sso_device_poll_response(clean_url, payload, status)


def _register_sync_sso_routes(app, require_auth):
    _register_sync_sso_device_start_route(app, require_auth)
    _register_sync_sso_device_poll_route(app, require_auth)


def _register_sync_logout_route(app, require_auth):
    @app.route("/api/sync/logout", methods=["POST"])
    @require_auth
    def sync_logout_route():
        from ..sync_client import clear_sync_token, resolve_server_params

        srv, tok = resolve_server_params()
        clean_url, _ = _resolve_clean_relay_url(srv)
        if clean_url and tok:
            try:
                http_requests.post(  # NOSONAR - pythonsecurity:S5144: validated user-configured relay URL
                    f"{clean_url}/api/v2/auth/logout",
                    headers={"Authorization": f"Bearer {tok}"},
                    timeout=5,
                )
            except Exception as exc:
                logger.debug("Best-effort relay logout failed: %s", exc)
        clear_sync_token()
        return jsonify({"success": True})


def _register_sync_auth_routes(app, require_auth):
    _register_sync_methods_route(app, require_auth)
    _register_sync_login_route(app, require_auth)
    _register_sync_sso_routes(app, require_auth)
    _register_sync_logout_route(app, require_auth)


def _register_sync_routes(app, store, vault_manager, require_auth):
    """Register sync configuration and manual sync trigger endpoints."""
    _register_get_sync_config_route(app, require_auth)
    _register_set_sync_config_route(app, require_auth)
    _register_sync_auth_routes(app, require_auth)
    _register_sync_both_route(app, store, vault_manager, require_auth)
    _register_sync_push_route(app, store, require_auth)
    _register_sync_pull_route(app, store, require_auth)
    _register_sync_status_route(app, vault_manager, require_auth)


def _resolve_send_secret_text(store, vault_manager, data: dict) -> tuple[str, str]:
    raw_text = data.get("text")
    title = str(data.get("name") or "").strip()
    if raw_text:
        return str(raw_text), title
    secret_id = str(data.get("secret_id") or "").strip()
    vault_name = str(data.get("vault_name") or "").strip()
    if not secret_id:
        raise ValueError("Secret text or secret_id is required.")
    item = (
        vault_manager.get_secret_by_id(vault_name, secret_id, store.fernet)
        if vault_name
        else store.get_secret_by_id(secret_id)
    )
    if not item:
        raise LookupError(ERR_SECRET_NOT_FOUND)
    meta = extract_secret_metadata(str(item["secret"]), item_type=str(item.get("type") or ""))
    val = meta["primary"] or meta["note"] or str(item["secret"])
    return val, title or str(item.get("label") or "")


def _post_send_to_relay(
    clean_url: str,
    token: str,
    enc: dict[str, str],
    ttl_seconds: int,
    max_views: int,
):
    from ..sync_client import summarize_http_response

    try:
        resp = http_requests.post(
            f"{clean_url}/api/v2/sends",
            json={
                "ciphertext": enc["ciphertext"],
                "nonce": enc["nonce"],
                "ttl_seconds": ttl_seconds,
                "max_views": max_views,
            },
            headers={"Authorization": f"Bearer {token}"},
            timeout=15,
        )
    except Exception as exc:
        return jsonify({"error": f"Could not reach relay server ({clean_url}): {exc}"}), 502

    try:
        payload = resp.json()
    except ValueError:
        return jsonify({"error": f"Relay error (HTTP {resp.status_code}): {summarize_http_response(resp)}"}), 502

    if resp.status_code >= 400:
        err_msg = payload.get("error") if isinstance(payload, dict) else None
        return jsonify({"error": err_msg or f"Relay HTTP {resp.status_code}"}), resp.status_code
    return (
        jsonify(
            {
                "id": payload["id"],
                "url": build_send_url(clean_url, payload["id"], enc["key_b64"]),
                "expires_at": payload["expires_at"],
                "max_views": payload["max_views"],
            }
        ),
        201,
    )


def _register_send_routes(app, store, vault_manager, require_auth):
    @app.route("/api/send", methods=["POST"])
    @require_auth
    def create_web_send():
        from ..sync_client import _normalize_and_validate_server_url, resolve_server_params

        data = request.get_json() or {}
        server_url, token = resolve_server_params(data.get("server_url"), data.get("token"))
        if not server_url or not token:
            return (
                jsonify(
                    {
                        "error": "No sync relay server configured. Add one in Sync settings first.",
                        "reason": "no_config",
                    }
                ),
                400,
            )
        clean_url, err = _normalize_and_validate_server_url(server_url)
        if err or not clean_url:
            return jsonify({"error": err or "Invalid sync server URL."}), 400

        try:
            text, title = _resolve_send_secret_text(store, vault_manager, data)
            ttl_seconds = int(data.get("ttl_seconds") or 86400)
            max_views = int(data.get("max_views") or 1)
            enc = encrypt_send_payload(text, name=title)
        except LookupError as exc:
            return jsonify({"error": str(exc)}), 404
        except (TypeError, ValueError) as exc:
            return jsonify({"error": str(exc)}), 400

        return _post_send_to_relay(clean_url, token, enc, ttl_seconds, max_views)


def _verify_unwrapped_master_key(store, raw_key: bytes) -> bool:
    check_path = _get_master_check_path()
    try:
        fernet = Fernet(raw_key)
    except Exception:
        return False
    if os.path.exists(check_path):
        try:
            with open(check_path, "rb") as f:
                return fernet.decrypt(f.read().strip()) == MASTER_CHECK_PLAINTEXT
        except Exception:
            return False
    return probe_master_key(os.path.dirname(store.db_path), fernet) is not False


def _handle_webauthn_register_options(wa: WebAuthnManager):
    body = request.get_json(silent=True) or {}
    rp_id = resolve_rp_id(request.host)
    label = str(body.get("label") or _DEFAULT_PASSKEY_LABEL).strip()
    return jsonify(wa.begin_registration(rp_id, label=label))


def _handle_webauthn_register_verify(wa: WebAuthnManager, store):
    body = request.get_json(silent=True) or {}
    raw_key = getattr(store, "_raw_key", None)
    if not raw_key:
        return jsonify({"error": "Unlock with master password first."}), 400
    rp_id = resolve_rp_id(request.host)
    expected_origin = request.host_url.rstrip("/")
    try:
        entry = wa.complete_registration(
            credential_id=str(body.get("id") or ""),
            client_data_b64=str(body.get("clientDataJSON") or ""),
            authenticator_data_b64=str(body.get("authenticatorData") or ""),
            public_key_spki_b64=str(body.get("publicKeySpki") or ""),
            challenge=str(body.get("challenge") or ""),
            rp_id=rp_id,
            expected_origin=expected_origin,
            raw_fernet_key=raw_key,
            label=str(body.get("label") or _DEFAULT_PASSKEY_LABEL),
        )
    except ValueError as exc:
        return jsonify({"error": str(exc)}), 400
    return jsonify({"success": True, "credential": {"id": entry["id"], "label": entry["label"]}}), 201


def _handle_webauthn_login_options(wa: WebAuthnManager, store):
    if not store.is_master_set():
        return jsonify({"error": _ERR_NOT_CONFIGURED}), 400
    rp_id = resolve_rp_id(request.host)
    try:
        opts = wa.begin_authentication(rp_id)
    except LookupError as exc:
        return jsonify({"error": str(exc)}), 404
    return jsonify(opts)


def _handle_webauthn_login_verify(wa: WebAuthnManager, store, throttle: LoginThrottle):
    blocked = _throttle_wait_response(throttle)
    if blocked is not None:
        return blocked
    body = request.get_json(silent=True) or {}
    rp_id = resolve_rp_id(request.host)
    expected_origin = request.host_url.rstrip("/")
    try:
        raw_key = wa.complete_authentication(
            credential_id=str(body.get("id") or ""),
            client_data_b64=str(body.get("clientDataJSON") or ""),
            authenticator_data_b64=str(body.get("authenticatorData") or ""),
            signature_b64=str(body.get("signature") or ""),
            challenge=str(body.get("challenge") or ""),
            rp_id=rp_id,
            expected_origin=expected_origin,
        )
    except LookupError as exc:
        throttle.failed()
        return jsonify({"error": str(exc)}), 404
    except ValueError as exc:
        throttle.failed()
        return jsonify({"error": str(exc)}), 401

    if not _verify_unwrapped_master_key(store, raw_key):
        wa.clear_wrap()
        throttle.failed()
        return jsonify({"error": "Master password changed; re-register Passkey after signing in."}), 401
    throttle.succeeded()
    store._set_key(raw_key)
    _mark_web_authenticated(store)
    return jsonify({"success": True})


def _register_webauthn_routes(app, store, require_auth):
    wa = WebAuthnManager(os.path.dirname(store.db_path))
    throttle = LoginThrottle()

    @app.route("/api/auth/webauthn/status", methods=["GET"])
    def webauthn_status():
        return jsonify(wa.status())

    @app.route("/api/auth/webauthn/register/options", methods=["POST"])
    @require_auth
    def webauthn_register_options():
        return _handle_webauthn_register_options(wa)

    @app.route("/api/auth/webauthn/register/verify", methods=["POST"])
    @require_auth
    def webauthn_register_verify():
        return _handle_webauthn_register_verify(wa, store)

    @app.route("/api/auth/webauthn/login/options", methods=["POST"])
    def webauthn_login_options():
        return _handle_webauthn_login_options(wa, store)

    @app.route("/api/auth/webauthn/login/verify", methods=["POST"])
    def webauthn_login_verify():
        return _handle_webauthn_login_verify(wa, store, throttle)

    @app.route("/api/auth/webauthn/credentials/<cred_id>", methods=["DELETE"])
    @require_auth
    def webauthn_delete_credential(cred_id: str):
        if not wa.remove_credential(cred_id):
            return jsonify({"error": "Passkey credential not found"}), 404
        return jsonify({"success": True})
