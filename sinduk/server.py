"""
Self-hosted zero-knowledge relay/sync server for sinduk teams.

The server only stores and routes encrypted blobs. It has no key derivation material,
passwords, or access to plaintext secrets.
"""

import os
import sqlite3
from contextlib import contextmanager
from flask import Flask, jsonify
from werkzeug.middleware.proxy_fix import ProxyFix
from .log import get_logger
from .private_files import ensure_private_file

logger = get_logger("sinduk.server")

_CONFIG_DIR = os.path.expanduser((os.environ.get("SINDUK_CONFIG_DIR") or "~/.config/sinduk").strip())
_DEFAULT_SERVER_DIR = os.path.expanduser(
    (os.environ.get("SINDUK_SERVER_DIR") or os.path.join(_CONFIG_DIR, "server")).strip()
)
SERVER_DIR = _DEFAULT_SERVER_DIR
_DEFAULT_SERVER_DB_PATH = os.path.join(SERVER_DIR, "server.db")
SERVER_DB_PATH = _DEFAULT_SERVER_DB_PATH

# SQLite tuning: wait up to this long for a write lock instead of failing immediately.
SQLITE_BUSY_TIMEOUT_MS = 5000
# Maximum accepted request body (encrypted vault bundle). Override with SINDUK_SERVER_MAX_UPLOAD_MB.
DEFAULT_MAX_UPLOAD_MB = 10


class SyncServerDB:
    """Database store for the self-hosted sync server."""

    def __init__(self, db_path: str | None = None):
        # Resolved here, not in the signature, so tests that redirect SERVER_DB_PATH are honoured.
        if db_path is not None:
            resolved = db_path
        else:
            env_db = os.environ.get("SINDUK_SERVER_DB", "").strip()
            if env_db:
                resolved = env_db
            elif SERVER_DB_PATH != _DEFAULT_SERVER_DB_PATH:
                resolved = SERVER_DB_PATH
            elif SERVER_DIR != _DEFAULT_SERVER_DIR:
                resolved = os.path.join(SERVER_DIR, "server.db")
            else:
                resolved = SERVER_DB_PATH
        self.db_path = os.path.expanduser(resolved)
        os.makedirs(os.path.dirname(self.db_path), mode=0o700, exist_ok=True)
        ensure_private_file(self.db_path)  # token hashes, names and access rules
        self._init_db()

    @contextmanager
    def _get_conn(self):
        """
        Open a short-lived connection, run the block in a transaction, and always close it.

        sqlite3's own context manager only commits/rolls back; it never closes the
        connection, which leaks a handle per request under load.
        """
        conn = sqlite3.connect(self.db_path, timeout=SQLITE_BUSY_TIMEOUT_MS / 1000)
        try:
            conn.execute(f"PRAGMA busy_timeout={SQLITE_BUSY_TIMEOUT_MS}")
            with conn:
                yield conn
        finally:
            conn.close()

    def _init_db(self):
        with self._get_conn() as conn:
            # WAL lets readers proceed while a push is being written (persistent per DB file).
            conn.execute("PRAGMA journal_mode=WAL")
            conn.execute("""
                CREATE TABLE IF NOT EXISTS tokens (
                    id TEXT PRIMARY KEY,
                    name TEXT NOT NULL,
                    token_hash TEXT NOT NULL,
                    role TEXT NOT NULL DEFAULT 'member',
                    created_at INTEGER NOT NULL,
                    active INTEGER NOT NULL DEFAULT 1
                )
            """)
            conn.execute("""
                CREATE TABLE IF NOT EXISTS server_audit (
                    id TEXT PRIMARY KEY,
                    token_id TEXT,
                    vault_name TEXT,
                    action TEXT NOT NULL,
                    ip TEXT,
                    timestamp INTEGER NOT NULL
                )
            """)
            conn.commit()

    def list_tokens(self) -> list[dict]:
        """List all tokens."""
        with self._get_conn() as conn:
            rows = conn.execute(
                "SELECT id, name, role, created_at, active FROM tokens ORDER BY created_at DESC"
            ).fetchall()
            return [
                {
                    "id": r[0],
                    "name": r[1],
                    "role": r[2],
                    "created_at": r[3],
                    "active": bool(r[4]),
                }
                for r in rows
            ]

    def revoke_token(self, token_id: str) -> bool:
        """Revoke a token."""
        with self._get_conn() as conn:
            cursor = conn.execute("UPDATE tokens SET active = 0 WHERE id = ?", (token_id,))
            conn.commit()
            return cursor.rowcount > 0


def _register_common_routes(app: Flask) -> None:
    @app.route("/health", methods=["GET"])
    def health():
        return jsonify({"status": "ok", "service": "sinduk-sync-server"})


def _max_upload_bytes() -> int:
    """Resolve the request body limit; oversized pushes get HTTP 413."""
    raw = os.environ.get("SINDUK_SERVER_MAX_UPLOAD_MB", "")
    try:
        mb = int(raw) if raw else DEFAULT_MAX_UPLOAD_MB
    except ValueError:
        logger.warning(f"Invalid SINDUK_SERVER_MAX_UPLOAD_MB={raw!r}; using {DEFAULT_MAX_UPLOAD_MB}")
        mb = DEFAULT_MAX_UPLOAD_MB
    return max(mb, 1) * 1024 * 1024


def create_sync_server_app(db: SyncServerDB | None = None) -> Flask:
    """
    Create Flask application for the sync server.

    Security Note (CSRF Exemption):
        CSRF protection is not applicable here because this is a purely stateless REST API
        consumed by CLI clients and automated sync jobs. Authentication relies exclusively
        on custom HTTP headers (`Authorization: Bearer <token>`), with no
        cookie-based ambient session credentials.
    """
    if db is None:
        db = SyncServerDB()

    app = Flask("sinduk_sync_server")  # NOSONAR - python:S4502: Stateless REST API using Bearer token auth
    app.config["MAX_CONTENT_LENGTH"] = _max_upload_bytes()
    trust_proxy = os.environ.get("SINDUK_SERVER_TRUST_PROXY", "").strip().lower() in ("1", "true", "yes")
    if trust_proxy:
        app.wsgi_app = ProxyFix(app.wsgi_app, x_for=1, x_proto=1, x_host=1, x_port=1)  # type: ignore[method-assign]
    _register_common_routes(app)
    from .server_v2 import register_v2_routes

    register_v2_routes(app, db)
    return app
