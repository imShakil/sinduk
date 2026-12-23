"""Tests for Phase 4 issues #111 and #112:
- #111: Machine identities (SINDUK_IDENTITY) and GitHub Action (action.yml)
- #112: sinduk history, sinduk rollback, and history/tombstone compaction
"""

import json
import os
import sys
import time

import pytest
import yaml  # type: ignore[import-untyped]
from click.testing import CliRunner

import sinduk.store as store_mod
from sinduk.cli import cli
from sinduk.core.identity import (
    MACHINE_IDENTITY_PREFIX,
    create_machine_identity,
    decode_machine_identity,
)
from sinduk.vault import VaultManager, set_user_identity


@pytest.fixture
def isolated_env(tmp_path, monkeypatch):
    """Isolate SecretStore and VaultManager paths into tmp_path."""
    config_dir = tmp_path / "sinduk"
    config_dir.mkdir(parents=True)

    db_file = str(config_dir / "sqlite3.db")
    salt_file = str(config_dir / "salt.bin")
    hash_file = str(config_dir / "password_hash.bin")

    monkeypatch.setattr(store_mod, "CONFIG_DIR", str(config_dir))
    monkeypatch.setattr(store_mod, "SALT_PATH", salt_file)
    monkeypatch.setattr(store_mod, "PASSWORD_HASH_PATH", hash_file)

    vaults_dir = str(config_dir / "vaults")
    monkeypatch.setattr("sinduk.vault.SINDUK_DIR", str(config_dir))
    monkeypatch.setattr("sinduk.vault.PACLI_DIR", str(config_dir))
    monkeypatch.setattr("sinduk.vault.VAULTS_DIR", vaults_dir)
    monkeypatch.setattr("sinduk.vault.REGISTRY_PATH", os.path.join(vaults_dir, "vault_registry.json"))
    monkeypatch.setattr("sinduk.vault.USER_IDENTITY_PATH", os.path.join(str(config_dir), "user_identity.json"))
    monkeypatch.setattr("sinduk.sync_client.SYNC_CONFIG_PATH", os.path.join(str(config_dir), "sync_config.json"))

    monkeypatch.setenv("SINDUK_MASTER_PASSWORD", "MasterPass123!")
    monkeypatch.setattr("sinduk.store.getpass", lambda prompt="": "MasterPass123!")

    store = store_mod.SecretStore(db_path=db_file)
    store.set_master_password()
    fernet = store.require_fernet()
    identity = set_user_identity("Alice", master_fernet=fernet)

    return {
        "tmp_path": tmp_path,
        "config_dir": config_dir,
        "vaults_dir": vaults_dir,
        "store": store,
        "fernet": fernet,
        "identity": identity,
        "hash_file": hash_file,
    }


# ----------------------------------------------------------------------
# Issue #111: Machine identities (SINDUK_IDENTITY) & GitHub Action
# ----------------------------------------------------------------------


def test_machine_identity_encode_decode_roundtrip():
    machine = create_machine_identity("ci-prod")
    assert machine["token"].startswith(MACHINE_IDENTITY_PREFIX)
    decoded = decode_machine_identity(machine["token"])
    assert decoded["user_id"] == machine["user_id"]
    assert decoded["user_name"] == "ci-prod"
    assert decoded["kind"] == "machine"
    assert decoded["public_key"] == machine["public_key"]

    with pytest.raises(ValueError):
        decode_machine_identity("bad_prefix_123")


def test_machine_identity_run_without_master_password(isolated_env, monkeypatch, tmp_path):
    vm = VaultManager()
    fernet = isolated_env["fernet"]
    vm.create_project("app", envs=["dev", "prod"], master_fernet=fernet)
    vm.save_secret("app/dev", "DEV_ONLY", "dev-val", "token", fernet)
    vm.save_secret("app/prod", "PROD_SECRET", "prod-ci-value", "token", fernet)

    runner = CliRunner()
    res = runner.invoke(
        cli,
        ["identity", "create", "--machine", "ci-prod", "--project", "app", "--env", "prod", "--json"],
    )
    assert res.exit_code == 0
    payload = json.loads(res.output)
    assert payload["vault"] == "app/prod"
    assert payload["role"] == "viewer"
    token = payload["SINDUK_IDENTITY"]

    # Simulate CI runner: no master password, no password_hash.bin, only SINDUK_IDENTITY
    monkeypatch.delenv("SINDUK_MASTER_PASSWORD", raising=False)
    if os.path.exists(isolated_env["hash_file"]):
        os.remove(isolated_env["hash_file"])
    monkeypatch.setenv("SINDUK_IDENTITY", token)

    out_file = tmp_path / "ci_out.txt"
    py_cmd = f"import os; open({str(out_file)!r}, 'w').write(os.environ['PROD_SECRET'])"
    res_run = runner.invoke(
        cli,
        ["run", "--project", "app", "--env", "prod", "--", sys.executable, "-c", py_cmd],
    )
    assert res_run.exit_code == 0
    assert out_file.read_text() == "prod-ci-value"

    # Machine identity for app/prod cannot access app/dev
    res_denied = runner.invoke(
        cli,
        ["run", "--project", "app", "--env", "dev", "--", sys.executable, "-c", "print('nope')"],
    )
    assert res_denied.exit_code != 0

    # Machine identity added as viewer cannot write to app/prod
    with pytest.raises(PermissionError):
        VaultManager().save_secret("app/prod", "HACK", "val", "token", fernet)


def test_github_action_yaml_is_valid():
    action_path = os.path.join(os.path.dirname(os.path.dirname(__file__)), "action.yml")
    assert os.path.isfile(action_path)
    with open(action_path, "r", encoding="utf-8") as f:
        data = yaml.safe_load(f)
    assert data["runs"]["using"] == "composite"
    assert "identity" in data["inputs"]
    assert "command" in data["inputs"]
    assert "server" in data["inputs"]
    assert "token" in data["inputs"]


def test_run_loads_secrets_from_sinduk_relay_api_in_memory(tmp_path, monkeypatch):
    """Verify `sinduk run` fetches & decrypts a Bundle v2 from the Sinduk Relay API with zero local DB."""
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric import ed25519, x25519
    from sinduk.core.bundle import encode_bundle_v2
    from sinduk.core.crypto import wrap_vault_key_for_public_key
    from sinduk.core.identity import _b64u_decode, _b64u_encode, derive_user_id
    from sinduk.core.membership import create_signed_op, op_hash, replay_membership_log
    from sinduk.core.records import create_signed_record

    # Admin creates a signed v2 bundle for vault 'app/prod' and adds a machine identity as viewer
    admin_ed = ed25519.Ed25519PrivateKey.generate()
    admin_x = x25519.X25519PrivateKey.generate()
    admin_ed_pk = admin_ed.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    admin_x_pk = admin_x.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    admin_uid = derive_user_id(admin_ed_pk)

    machine = create_machine_identity("ci-prod")
    m_x_pk = _b64u_decode(machine["x25519_pk"])

    vault_key = os.urandom(32)
    admin_wrap = _b64u_encode(wrap_vault_key_for_public_key(vault_key, admin_x.public_key()))
    machine_wrap = _b64u_encode(
        wrap_vault_key_for_public_key(vault_key, x25519.X25519PublicKey.from_public_bytes(m_x_pk))
    )

    op0 = create_signed_op(
        op_type="genesis",
        vault_id="app/prod",
        seq=0,
        prev_hash="",
        author_user_id=admin_uid,
        author_ed_priv=admin_ed,
        subject=admin_uid,
        role="admin",
        public_keys={
            "ed25519": _b64u_encode(admin_ed_pk),
            "x25519": _b64u_encode(admin_x_pk),
            "name": "Admin",
        },
        key_epoch=1,
        wraps={admin_uid: admin_wrap},
    )
    op1 = create_signed_op(
        op_type="add_member",
        vault_id="app/prod",
        seq=1,
        prev_hash=op_hash(op0),
        author_user_id=admin_uid,
        author_ed_priv=admin_ed,
        subject=machine["user_id"],
        role="viewer",
        public_keys={
            "ed25519": machine["ed25519_pk"],
            "x25519": machine["x25519_pk"],
            "name": "ci-prod",
        },
        wraps={machine["user_id"]: machine_wrap},
    )
    state = replay_membership_log([op0, op1], expected_vault_id="app/prod")
    rec = create_signed_record(
        vault_key=vault_key,
        vault_id="app/prod",
        record_id="rec_1",
        rev=1,
        key_epoch=state.key_epoch,
        author_user_id=admin_uid,
        author_device_id="dev_admin",
        author_ed_priv=admin_ed,
        label="STRIPE_API_KEY",
        secret_type="token",
        value="sk_live_from_api",
    )
    blob = encode_bundle_v2(
        membership_log=[op0, op1],
        records=[rec],
        bundle_seq=1,
        prev_bundle_hash="",
        author_user_id=admin_uid,
        author_device_id="dev_admin",
        author_ed_priv=admin_ed,
    )

    # Fresh CI runner: empty config dir, no master password, no local vault.db
    empty_cfg = tmp_path / "fresh_ci_cfg"
    empty_cfg.mkdir()
    monkeypatch.setattr(store_mod, "CONFIG_DIR", str(empty_cfg))
    monkeypatch.setattr(store_mod, "PASSWORD_HASH_PATH", str(empty_cfg / "password_hash.bin"))
    monkeypatch.setattr("sinduk.vault.VAULTS_DIR", str(empty_cfg / "vaults"))
    monkeypatch.setattr("sinduk.vault.REGISTRY_PATH", str(empty_cfg / "vaults" / "vault_registry.json"))
    monkeypatch.setattr("sinduk.vault.USER_IDENTITY_PATH", str(empty_cfg / "user_identity.json"))
    monkeypatch.delenv("SINDUK_MASTER_PASSWORD", raising=False)

    monkeypatch.setenv("SINDUK_IDENTITY", machine["token"])
    monkeypatch.setenv("SINDUK_SYNC_SERVER", "https://relay.example.com")
    monkeypatch.setenv("SINDUK_SYNC_TOKEN", "relay_bearer_tok")

    monkeypatch.setattr(
        "sinduk.commands.env.RelayTransport.read",
        lambda self, vid: (blob, "etag-1") if vid == "app/prod" else None,
    )

    out_file = tmp_path / "api_secret.txt"
    py_cmd = f"import os; open({str(out_file)!r}, 'w').write(os.environ['STRIPE_API_KEY'])"
    res = CliRunner().invoke(
        cli,
        ["run", "--project", "app", "--env", "prod", "--", sys.executable, "-c", py_cmd],
    )
    assert res.exit_code == 0, res.output
    assert out_file.read_text() == "sk_live_from_api"


# ----------------------------------------------------------------------
# Issue #112: sinduk history, sinduk rollback, and compaction
# ----------------------------------------------------------------------


def test_history_and_rollback_creates_new_revision(isolated_env):
    vm = VaultManager()
    fernet = isolated_env["fernet"]
    vm.create_project("app", envs=["prod"], master_fernet=fernet)

    sid = vm.save_secret("app/prod", "API_KEY", "v1-secret", "token", fernet)
    vm.update_secret("app/prod", sid, "v2-secret", fernet)
    vm.update_secret("app/prod", sid, "v3-secret", fernet)

    runner = CliRunner()
    res_hist = runner.invoke(cli, ["history", "API_KEY", "--project", "app", "--env", "prod", "--json"])
    assert res_hist.exit_code == 0
    revs = json.loads(res_hist.output)
    assert [r["rev"] for r in revs] == [3, 2, 1]
    assert "v1-secret" not in res_hist.output
    assert "v3-secret" not in res_hist.output

    # Rollback to rev 1 -> creates rev 4
    res_rb = runner.invoke(
        cli,
        ["rollback", "API_KEY", "--rev", "1", "--project", "app", "--env", "prod"],
    )
    assert res_rb.exit_code == 0
    assert "created rev 4" in res_rb.output

    current = vm.get_secret("app/prod", sid, fernet)
    assert current is not None
    assert current["secret"] == "v1-secret"

    revs_after = vm.get_secret_history("app/prod", "API_KEY")
    assert [r["rev"] for r in revs_after] == [4, 3, 2, 1]


def test_rollback_restores_deleted_secret_and_rejects_tombstone(isolated_env):
    vm = VaultManager()
    fernet = isolated_env["fernet"]
    vm.create_project("app", envs=["prod"], master_fernet=fernet)

    sid = vm.save_secret("app/prod", "TEMP_KEY", "original-val", "token", fernet)
    vm.delete_secret("app/prod", sid)
    assert vm.get_secret("app/prod", sid, fernet) is None

    # Rolling back to tombstone rev 2 fails
    with pytest.raises(ValueError, match="tombstone"):
        vm.rollback_secret("app/prod", "TEMP_KEY", rev=2, master_fernet=fernet)

    # Rolling back to rev 1 restores the secret as rev 3
    res = vm.rollback_secret("app/prod", "TEMP_KEY", rev=1, master_fernet=fernet)
    assert res["new_rev"] == 3
    restored = vm.get_secret("app/prod", sid, fernet)
    assert restored is not None
    assert restored["secret"] == "original-val"


def test_compaction_caps_revisions_and_prunes_old_tombstones(isolated_env):
    vm = VaultManager()
    fernet = isolated_env["fernet"]
    vm.create_project("app", envs=["prod"], master_fernet=fernet)

    sid = vm.save_secret("app/prod", "ROTATE_KEY", "v1", "token", fernet)
    for i in range(2, 7):
        vm.update_secret("app/prod", sid, f"v{i}", fernet)

    # Create an old tombstone (>90 days) and a recent tombstone (<90 days)
    old_sid = vm.save_secret("app/prod", "OLD_DEAD", "x", "token", fernet)
    vm.delete_secret("app/prod", old_sid)
    recent_sid = vm.save_secret("app/prod", "RECENT_DEAD", "y", "token", fernet)
    vm.delete_secret("app/prod", recent_sid)

    conn = vm._get_vault_conn("app/prod")
    old_ts = int(time.time()) - (100 * 86400)
    conn.execute("UPDATE secret_revisions SET updated_at = ? WHERE vault_secret_id = ?", (old_ts, old_sid))
    conn.commit()

    runner = CliRunner()
    res = runner.invoke(
        cli,
        ["compact", "--project", "app", "--env", "prod", "--keep", "2", "--tombstone-days", "90"],
    )
    assert res.exit_code == 0

    revs = vm.get_secret_history("app/prod", "ROTATE_KEY")
    assert [r["rev"] for r in revs] == [6, 5]

    # Old tombstone pruned; recent tombstone kept
    old_rows = conn.execute(
        "SELECT * FROM secret_revisions WHERE vault_secret_id = ? AND deleted = 1", (old_sid,)
    ).fetchall()
    recent_rows = conn.execute(
        "SELECT * FROM secret_revisions WHERE vault_secret_id = ? AND deleted = 1", (recent_sid,)
    ).fetchall()
    assert len(old_rows) == 0
    assert len(recent_rows) == 1
