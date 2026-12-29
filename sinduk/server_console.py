"""Relay admin console pages for sinduk-server (/admin)."""

import os

_WEB_DIR = os.path.join(os.path.dirname(__file__), "web")
ADMIN_ASSETS_DIR = os.path.join(_WEB_DIR, "static")

# The relay serves only what the console needs, not the client UI that lives in the same folder.
ADMIN_ASSETS = frozenset(
    {
        "logo.svg",
        "icons.js",
        "ui.css",
        "ui.js",
        "relay_admin.css",
        "relay_admin.js",
        "vendor/syne-latin-wght-normal.woff2",
        "vendor/jetbrains-mono-latin-wght-normal.woff2",
    }
)

SEND_ASSETS = frozenset(
    {
        "logo.svg",
        "ui.css",
        "send_view.js",
        "vendor/syne-latin-wght-normal.woff2",
        "vendor/jetbrains-mono-latin-wght-normal.woff2",
    }
)

JOIN_ASSETS = frozenset(
    {
        "logo.svg",
        "ui.css",
        "join_view.css",
        "join_view.js",
        "vendor/syne-latin-wght-normal.woff2",
        "vendor/jetbrains-mono-latin-wght-normal.woff2",
    }
)

with open(os.path.join(_WEB_DIR, "templates", "relay_admin.html"), "r", encoding="utf-8") as _f:
    ADMIN_CONSOLE_HTML = _f.read()

with open(os.path.join(_WEB_DIR, "templates", "send_view.html"), "r", encoding="utf-8") as _f:
    SEND_VIEW_HTML = _f.read()

with open(os.path.join(_WEB_DIR, "templates", "join_view.html"), "r", encoding="utf-8") as _f:
    JOIN_VIEW_HTML = _f.read()
