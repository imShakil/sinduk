"""The invited person's computer: `new_member.py join <link>` or `new_member.py read <vault> <label>`."""

import os
import sys

if not os.path.exists(os.path.join(os.environ["HOME"], ".sinduk-browser-test")):
    sys.exit("Refusing to run: this needs a throwaway HOME.")
os.environ["SINDUK_MASTER_PASSWORD"] = "Bobs-Horse-9!x"

import sinduk.store as store_mod  # noqa: E402

setattr(store_mod, "getpass", lambda *_: os.environ["SINDUK_MASTER_PASSWORD"])  # there is no terminal to ask on

from sinduk.cli import cli  # noqa: E402

if sys.argv[1] == "join":
    cli(["join", sys.argv[2], "--yes"])
else:
    from sinduk.vault import VaultManager

    vault, label = sys.argv[2:]
    cli(["sync", "pull", vault], standalone_mode=False)
    secret = VaultManager().get_secrets_by_label(vault, label, store_mod.SecretStore().require_fernet())[0]["secret"]
    print("SECRET=" + secret)
