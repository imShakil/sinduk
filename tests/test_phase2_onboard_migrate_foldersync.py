"""Tests for Phase 2 #97 (direct onboarding), #98 (local key cache & migrate), #99 (folder sync v2)."""

import json
import os
import sqlite3
from click.testing import CliRunner
from cryptography.fernet import Fernet
import pytest


def test_d6_local_key_cache_does_not_overwrite_members_wrapped_key(monkeypatch, tmp_path):
    from sinduk.vault import VaultManager, set_user_identity, X25519_WRAP_PREFIX

    sinduk_dir = tmp_path / "home"
    monkeypatch.setattr("sinduk.vault.SINDUK_DIR", str(sinduk_dir))
    monkeypatch.setattr("sinduk.vault.VAULTS_DIR", str(sinduk_dir / "vaults"))
    monkeypatch.setattr("sinduk.vault.REGISTRY_PATH", str(sinduk_dir / "vaults" / "vault_registry.json"))
    monkeypatch.setattr("sinduk.vault.USER_IDENTITY_PATH", str(sinduk_dir / "user_identity.json"))

    alice_fernet = Fernet(Fernet.generate_key())
    set_user_identity("Alice", master_fernet=alice_fernet)

    bob_dir = tmp_path / "bob_home"
    bob_fernet = Fernet(Fernet.generate_key())
    monkeypatch.setattr("sinduk.vault.USER_IDENTITY_PATH", str(bob_dir / "user_identity.json"))
    bob_id = set_user_identity("Bob", master_fernet=bob_fernet)

    monkeypatch.setattr("sinduk.vault.USER_IDENTITY_PATH", str(sinduk_dir / "user_identity.json"))
    vm = VaultManager()
    vm.create_vault("d6-vault", master_fernet=alice_fernet)
    vm.add_member("d6-vault", bob_id["user_id"], "Bob", "editor", alice_fernet, target_public_key=bob_id["public_key"])

    # Unlock as Bob: should cache in local_key_cache, leaving members.wrapped_key as X25519:
    monkeypatch.setattr("sinduk.vault.USER_IDENTITY_PATH", str(bob_dir / "user_identity.json"))
    vm_bob = VaultManager()
    vm_bob.unlock_vault("d6-vault", bob_fernet)

    db_path = os.path.join(vm_bob._get_vault_dir("d6-vault"), "vault.db")
    conn = sqlite3.connect(db_path)
    member_wrap = conn.execute("SELECT wrapped_key FROM members WHERE user_id = ?", (bob_id["user_id"],)).fetchone()[0]
    cache_row = conn.execute(
        "SELECT wrapped_key FROM local_key_cache WHERE user_id = ?", (bob_id["user_id"],)
    ).fetchone()
    conn.close()

    assert bytes(member_wrap).startswith(X25519_WRAP_PREFIX)
    assert cache_row is not None


def test_team_add_member_via_sinduk_id_and_migrate_command(monkeypatch, tmp_path):
    import sinduk.store as store_mod
    from sinduk.cli import cli
    from sinduk.core.identity import generate_device_identity
    from sinduk.vault import VaultManager, set_user_identity

    sinduk_dir = tmp_path / "cli_home"
    monkeypatch.setattr(store_mod, "SALT_PATH", str(sinduk_dir / "salt.bin"))
    monkeypatch.setattr(store_mod, "PASSWORD_HASH_PATH", str(sinduk_dir / "password_hash.bin"))
    monkeypatch.setattr("sinduk.vault.SINDUK_DIR", str(sinduk_dir))
    monkeypatch.setattr("sinduk.vault.VAULTS_DIR", str(sinduk_dir / "vaults"))
    monkeypatch.setattr("sinduk.vault.REGISTRY_PATH", str(sinduk_dir / "vaults" / "vault_registry.json"))
    monkeypatch.setattr("sinduk.vault.USER_IDENTITY_PATH", str(sinduk_dir / "user_identity.json"))

    orig_init = store_mod.SecretStore.__init__
    monkeypatch.setattr(
        store_mod.SecretStore,
        "__init__",
        lambda self, db_path=None: orig_init(self, db_path=db_path or str(sinduk_dir / "sqlite3.db")),
    )

    s = store_mod.SecretStore()
    s.initialize_master_password("pw")
    monkeypatch.setenv("SINDUK_MASTER_PASSWORD", "pw")

    fernet = s.require_fernet(password="pw", interactive=False)
    set_user_identity("Alice", master_fernet=fernet)
    vm = VaultManager()
    vm.create_vault("mig-vault", master_fernet=fernet)
    vm.save_secret("mig-vault", "DB_PASS", "secret123", "password", fernet)
    vm.add_member("mig-vault", "legacy-no-pk", "LegacyUser", "viewer", fernet, target_public_key=None)

    bob_ident = generate_device_identity("Bob", Fernet(Fernet.generate_key()))

    runner = CliRunner()
    res_add = runner.invoke(
        cli, ["team", "add-member", "mig-vault", "--id", bob_ident["sinduk_id"], "--role", "editor"]
    )
    assert res_add.exit_code == 0
    assert "Safety code" in res_add.output
    assert "Added Bob" in res_add.output

    # Run sinduk migrate mig-vault
    res_mig = runner.invoke(cli, ["migrate", "mig-vault"])
    assert res_mig.exit_code == 0
    assert "Migrated vault 'mig-vault'" in res_mig.output
    assert "legacy-no-pk" in res_mig.output

    v2_state_path = os.path.join(vm._get_vault_dir("mig-vault"), "v2_state.json")
    assert os.path.exists(v2_state_path)
    state = json.loads(open(v2_state_path, encoding="utf-8").read())
    assert state["pending_rekey"] == ["legacy-no-pk"]
    assert len(state["records"]) == 1


def test_folder_sync_v2_round_trip_fork_detection_and_three_client_convergence(tmp_path):
    from sinduk.core.crypto import generate_vault_aead_key, wrap_vault_key_for_public_key
    from sinduk.core.folder_sync import FolderForkError, pull_folder_v2, push_folder_v2
    from sinduk.core.identity import _b64u_encode, generate_device_identity, load_device_keys
    from sinduk.core.membership import create_signed_op, op_hash
    from sinduk.core.records import create_signed_record

    mf_a, mf_b, mf_c = Fernet(Fernet.generate_key()), Fernet(Fernet.generate_key()), Fernet(Fernet.generate_key())
    alice = generate_device_identity("Alice", mf_a)
    bob = generate_device_identity("Bob", mf_b)
    carol = generate_device_identity("Carol", mf_c)

    a_ed, a_x = load_device_keys(alice, mf_a)
    b_ed, b_x = load_device_keys(bob, mf_b)
    c_ed, c_x = load_device_keys(carol, mf_c)

    vid = "vault-folder-v2"
    vkey = generate_vault_aead_key()
    wraps = {
        alice["user_id"]: _b64u_encode(wrap_vault_key_for_public_key(vkey, a_x.public_key())),
        bob["user_id"]: _b64u_encode(wrap_vault_key_for_public_key(vkey, b_x.public_key())),
        carol["user_id"]: _b64u_encode(wrap_vault_key_for_public_key(vkey, c_x.public_key())),
    }

    op0 = create_signed_op(
        "genesis",
        vid,
        0,
        "",
        alice["user_id"],
        a_ed,
        alice["user_id"],
        role="admin",
        public_keys={"ed25519": alice["ed25519_pk"], "x25519": alice["x25519_pk"], "name": "Alice"},
        key_epoch=1,
        wraps={alice["user_id"]: wraps[alice["user_id"]]},
    )
    op1 = create_signed_op(
        "add_member",
        vid,
        1,
        op_hash(op0),
        alice["user_id"],
        a_ed,
        bob["user_id"],
        role="editor",
        public_keys={"ed25519": bob["ed25519_pk"], "x25519": bob["x25519_pk"], "name": "Bob"},
        wraps={bob["user_id"]: wraps[bob["user_id"]]},
    )
    op2 = create_signed_op(
        "add_member",
        vid,
        2,
        op_hash(op1),
        alice["user_id"],
        a_ed,
        carol["user_id"],
        role="editor",
        public_keys={"ed25519": carol["ed25519_pk"], "x25519": carol["x25519_pk"], "name": "Carol"},
        wraps={carol["user_id"]: wraps[carol["user_id"]]},
    )
    log = [op0, op1, op2]

    shared_dir = str(tmp_path / "shared_sync")
    r_a = create_signed_record(vkey, vid, "k1", 1, 1, alice["user_id"], alice["device_id"], a_ed, label="A", value="1")
    _, h1 = push_folder_v2(shared_dir, "team-v2", log, [r_a], 1, "", alice["user_id"], alice["device_id"], a_ed)

    # Bob pulls seq=1, then pushes seq=2 with r_b
    bob_pull = pull_folder_v2(shared_dir, "team-v2", local_records=[], self_user_id=bob["user_id"])
    assert bob_pull.bundle_seq == 1
    r_b = create_signed_record(vkey, vid, "k2", 1, 1, bob["user_id"], bob["device_id"], b_ed, label="B", value="2")
    _, h2 = push_folder_v2(
        shared_dir,
        "team-v2",
        bob_pull.membership_log,
        [*bob_pull.merge.records, r_b],
        2,
        bob_pull.bundle_hash,
        bob["user_id"],
        bob["device_id"],
        b_ed,
    )

    # Carol (still at stale h1) tries to push -> FolderForkError
    r_c = create_signed_record(vkey, vid, "k3", 1, 1, carol["user_id"], carol["device_id"], c_ed, label="C", value="3")
    with pytest.raises(FolderForkError, match="Folder fork detected"):
        push_folder_v2(shared_dir, "team-v2", log, [r_a, r_c], 2, h1, carol["user_id"], carol["device_id"], c_ed)

    # Carol pulls h2, merges r_c, pushes seq=3 -> Alice & Bob pull and converge
    carol_pull = pull_folder_v2(shared_dir, "team-v2", local_records=[r_c], self_user_id=carol["user_id"])
    assert carol_pull.bundle_seq == 2
    assert {r["id"] for r in carol_pull.merge.records} == {"k1", "k2", "k3"}

    _, h3 = push_folder_v2(
        shared_dir,
        "team-v2",
        carol_pull.membership_log,
        carol_pull.merge.records,
        3,
        h2,
        carol["user_id"],
        carol["device_id"],
        c_ed,
    )
    alice_final = pull_folder_v2(
        shared_dir, "team-v2", local_records=[r_a], last_seen_seq=1, last_seen_hash=h1, self_user_id=alice["user_id"]
    )
    bob_final = pull_folder_v2(shared_dir, "team-v2", local_records=[r_a, r_b], trust=bob_pull.trust)
    assert [r["sig"] for r in alice_final.merge.records] == [r["sig"] for r in bob_final.merge.records]
    assert alice_final.bundle_hash == h3
