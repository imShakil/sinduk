"""Fixed test vectors and isolation checks for sinduk.core.crypto and sinduk.core.bundle."""

import ast
import base64
from pathlib import Path
import pytest
from cryptography.hazmat.primitives.asymmetric import x25519
from sinduk.core.crypto import (
    derive_fernet_key,
    wrap_vault_key_for_public_key,
    unwrap_vault_key_with_private_key,
)
from sinduk.core.bundle import BUNDLE_MAGIC, encode_bundle, decode_bundle


def test_core_modules_have_no_cli_web_or_network_imports():
    """core/crypto.py and core/bundle.py must remain pure (no click, flask, or requests)."""
    forbidden = {"click", "flask", "flask_socketio", "requests", "paramiko"}
    core_dir = Path(__file__).resolve().parent.parent / "sinduk" / "core"

    for fname in ("crypto.py", "bundle.py"):
        tree = ast.parse((core_dir / fname).read_text(encoding="utf-8"))
        imported = set()
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                imported.update(alias.name.split(".")[0] for alias in node.names)
            elif isinstance(node, ast.ImportFrom) and node.module:
                imported.add(node.module.split(".")[0])
        assert imported.isdisjoint(forbidden), f"{fname} imported forbidden modules: {imported & forbidden}"


def test_fixed_pbkdf2_fernet_key_vector():
    salt = b"0123456789abcdef"
    expected = b"F5KA862KRMGulyF1yV5BRPKzeiwOyruSgfarnZHK3B8="
    assert derive_fernet_key("vector-password", salt, iterations=390000) == expected


def test_fixed_x25519_wrap_and_frozen_vector():
    rec_priv = x25519.X25519PrivateKey.from_private_bytes(bytes(range(1, 33)))
    eph_priv = x25519.X25519PrivateKey.from_private_bytes(bytes(range(33, 65)))
    raw_vault_key = base64.urlsafe_b64encode(b"A" * 32)

    wrapped = wrap_vault_key_for_public_key(raw_vault_key, rec_priv.public_key(), ephemeral_priv=eph_priv)
    expected_prefix_and_eph = bytes.fromhex(
        "5832353531393a5869aff450549732cbaaed5e5df9b30a6da31cb0e5742bad5ad4a1a768f1a67b"
    )
    assert wrapped[:39] == expected_prefix_and_eph
    assert unwrap_vault_key_with_private_key(wrapped, rec_priv) == raw_vault_key

    # Frozen historical wrapped key vector must continue to unwrap identically
    frozen_wrapped = bytes.fromhex(
        "5832353531393a5869aff450549732cbaaed5e5df9b30a6da31cb0e5742bad5ad4a1a768f1a67b"
        "67414141414142724b35575a6a747953756d69584a4c47674f31766c623967326a3069365f5a6a"
        "4537494f684f475766746470455145566a344973666d6179796b7966704171576553677a344f37"
        "4275482d484347772d62434962386e5631504b4875595963727057795463336e70794d78717247"
        "4a34624c4232535a51674b62737a644c42463165756b62"
    )
    assert unwrap_vault_key_with_private_key(frozen_wrapped, rec_priv) == raw_vault_key


def test_fixed_bundle_encode_and_frozen_decode_vector():
    salt = b"0123456789abcdef"
    payload = b'{"hello":"world"}'

    bundle = encode_bundle(payload, "vector-password", salt=salt)
    assert bundle[:23] == BUNDLE_MAGIC + salt
    assert decode_bundle(bundle, "vector-password") == payload

    # Frozen SINDUK1 bundle vector must continue to decode identically
    frozen_bundle = bytes.fromhex(
        "53494e44554b313031323334353637383961626364656667414141414142724b35575a434d6b30"
        "456265634c436d6951367279506c2d5f792d546d502d2d514e6332574b4b5f554c5a34667a734e"
        "687565495f4b697170456743354b567443446548785773354979513358586136446449566e6847"
        "41706775306d58486d59666f67366c45707276416b754e32303d"
    )
    assert decode_bundle(frozen_bundle, "vector-password") == payload

    with pytest.raises(ValueError, match="Wrong backup password"):
        decode_bundle(frozen_bundle, "wrong-password")
