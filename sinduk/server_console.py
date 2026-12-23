"""Relay Admin Console HTML loader for sinduk-server (/admin)."""

import os

_TEMPLATE_PATH = os.path.join(os.path.dirname(__file__), "web", "templates", "relay_admin.html")
with open(_TEMPLATE_PATH, "r", encoding="utf-8") as _f:
    ADMIN_CONSOLE_HTML = _f.read()
