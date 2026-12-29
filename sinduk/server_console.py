"""Relay admin console pages for sinduk-server (/admin)."""

import os

_WEB_DIR = os.path.join(os.path.dirname(__file__), "web")
ADMIN_ASSETS_DIR = os.path.join(_WEB_DIR, "static")

# The relay serves only what the console needs, not the client UI that lives in the same folder.
_SHARED_ASSETS = frozenset(
    {
        "logo.svg",
        "ui.css",
        "vendor/syne-latin-wght-normal.woff2",
        "vendor/jetbrains-mono-latin-wght-normal.woff2",
    }
)

ADMIN_ASSETS = _SHARED_ASSETS | {"icons.js", "ui.js", "relay_admin.css", "relay_admin.js"}
SEND_ASSETS = _SHARED_ASSETS | {"send_view.js"}
JOIN_ASSETS = _SHARED_ASSETS | {"join_view.css", "join_view.js"}

with open(os.path.join(_WEB_DIR, "templates", "relay_admin.html"), "r", encoding="utf-8") as _f:
    ADMIN_CONSOLE_HTML = _f.read()

with open(os.path.join(_WEB_DIR, "templates", "send_view.html"), "r", encoding="utf-8") as _f:
    SEND_VIEW_HTML = _f.read()

with open(os.path.join(_WEB_DIR, "templates", "join_view.html"), "r", encoding="utf-8") as _f:
    JOIN_VIEW_HTML = _f.read()
