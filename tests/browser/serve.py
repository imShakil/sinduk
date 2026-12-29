"""Throwaway client web UI (58471) and relay (58480) for the browser checks. Started by run.sh."""

import os
import sys
import threading

if not os.path.exists(os.path.join(os.environ["HOME"], ".sinduk-browser-test")):
    sys.exit("Refusing to run: start this through run.sh, which sets up a throwaway HOME.")

os.environ["SINDUK_PUBLIC_URL"] = "http://127.0.0.1:58480"
os.environ["SINDUK_WEB_HOST"], os.environ["SINDUK_WEB_PORT"] = "127.0.0.1", "58471"

from sinduk.server import SyncServerDB, create_sync_server_app  # noqa: E402
from sinduk.server_v2 import SyncServerV2Store  # noqa: E402
from sinduk.web.app import create_app  # noqa: E402

db = SyncServerDB()
owner = SyncServerV2Store(db).bootstrap_owner("Olivia Owner")
with open(os.path.join(os.environ["HOME"], "owner.tok"), "w", encoding="utf-8") as f:
    f.write(owner["token"])

relay = create_sync_server_app(db)
threading.Thread(target=lambda: relay.run("127.0.0.1", 58480, threaded=True), daemon=True).start()

app, socketio = create_app()
socketio.run(app, host="127.0.0.1", port=58471, allow_unsafe_werkzeug=True)
