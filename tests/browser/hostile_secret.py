"""Store a secret whose id, label and type contain script, as a malicious teammate could."""

from sinduk.store import SecretStore
from sinduk.vault import VaultManager

fernet = SecretStore().require_fernet(password="Correct-Horse-9!x", interactive=False)
script = """x');window.pwned=1;('"><img src=x onerror=window.pwned=1>"""
label = "evil <img src=x onerror=window.pwned=1>"
VaultManager()._v2_change("team-infra", fernet, lambda v, signer, key: v.put(signer, key, script, label, script, "v"))
