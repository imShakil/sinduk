"""
Acceptance tests for #147 (v2 state is the live store of a vault) and the
removal/rotation part of #151.

Two clients, Alice and Bob, each with their own config dir, share a folder. Every change
on one is visible to the other after a Bundle v2 push/pull, and each client's members
table equals the replayed log.
"""

import contextlib
import json
import os
import sqlite3

import pytest
from cryptography.fernet import Fernet

import sinduk.store as store_mod
import sinduk.vault as vault_mod
from sinduk.core.crypto import decrypt_record_aead, unwrap_vault_key_with_private_key
from sinduk.core.identity import _b64u_decode, load_device_keys
from sinduk.core.membership import replay_membership_log
from sinduk.core.transport import FolderTransport
from sinduk.v2_sync import pull_v2, push_v2
from sinduk.v2_vault import V2Vault, V2VaultError, state_digest


class Client:
    """One machine: its own config dir, identity and master key."""

    def __init__(self, root, name):
        self.name = name
        self.dir = root / name
        self.fernet = Fernet(Fernet.generate_key())
        with self.active():
            vault_mod.set_user_identity(name, master_fernet=self.fernet)

    @contextlib.contextmanager
    def active(self):
        saved = {k: getattr(vault_mod, k) for k in ("SINDUK_DIR", "VAULTS_DIR", "REGISTRY_PATH", "USER_IDENTITY_PATH")}
        saved_cfg = store_mod.CONFIG_DIR
        vault_mod.SINDUK_DIR = str(self.dir)
        vault_mod.VAULTS_DIR = str(self.dir / "vaults")
        vault_mod.REGISTRY_PATH = str(self.dir / "vaults" / "vault_registry.json")
        vault_mod.USER_IDENTITY_PATH = str(self.dir / "user_identity.json")
        store_mod.CONFIG_DIR = str(self.dir)
        try:
            yield vault_mod.VaultManager()
        finally:
            for k, v in saved.items():
                setattr(vault_mod, k, v)
            store_mod.CONFIG_DIR = saved_cfg

    @property
    def identity(self):
        with open(self.dir / "user_identity.json", encoding="utf-8") as f:
            return json.load(f)

    def push(self, vault, share):
        with self.active():
            push_v2(vault, FolderTransport(str(share)), self.fernet)

    def pull(self, vault, share):
        with self.active():
            assert pull_v2(vault, FolderTransport(str(share)), self.fernet)

    def secrets(self, vault):
        with self.active() as vm:
            return {
                s[1]: vm.get_secrets_by_label(vault, s[1], self.fernet)[0]["secret"] for s in vm.list_secrets(vault)
            }

    def members(self, vault):
        with self.active() as vm:
            return {m["user_id"]: m["role"] for m in vm.list_members(vault)}

    def state(self, vault):
        with self.active() as vm:
            return V2Vault(vm._get_vault_dir(vault))


@pytest.fixture
def team(tmp_path, monkeypatch):
    alice, bob, carol = (Client(tmp_path, n) for n in ("alice", "bob", "carol"))
    with alice.active() as vm:
        vm.create_vault("prod", master_fernet=alice.fernet)
        vm.save_secret("prod", "DB_URL", "postgres://v1", "token", alice.fernet)
    return alice, bob, carol, tmp_path / "share"


def _add(admin, vault, member, role):
    ident = member.identity
    with admin.active() as vm:
        vm.add_member(
            vault,
            ident["user_id"],
            member.name,
            role,
            admin.fernet,
            target_public_key=ident["x25519_pk"],
            target_signing_key=ident["ed25519_pk"],
        )


def _members_match_log(client, vault):
    ms = client.state(vault).membership()
    assert client.members(vault) == {uid: m.role for uid, m in ms.members.items()}


# ----------------------------------------------------------------------
# #147 acceptance
# ----------------------------------------------------------------------


def test_creator_can_read_a_new_vault(team):
    alice, *_ = team
    assert alice.secrets("prod") == {"DB_URL": "postgres://v1"}
    _members_match_log(alice, "prod")


def test_every_change_on_a_reaches_b(team):
    alice, bob, carol, share = team
    _add(alice, "prod", bob, "editor")
    alice.push("prod", share)
    bob.pull("prod", share)
    assert bob.secrets("prod") == {"DB_URL": "postgres://v1"}
    _members_match_log(bob, "prod")

    with alice.active() as vm:
        api_id = vm.save_secret("prod", "API_KEY", "k1", "token", alice.fernet)
        db_id = vm.get_secrets_by_label("prod", "DB_URL", alice.fernet)[0]["id"]
        vm.update_secret("prod", db_id, "postgres://v2", alice.fernet)
        vm.delete_secret("prod", api_id, master_fernet=alice.fernet)
    _add(alice, "prod", carol, "viewer")
    alice.push("prod", share)
    bob.pull("prod", share)
    assert bob.secrets("prod") == {"DB_URL": "postgres://v2"}
    assert carol.identity["user_id"] in bob.members("prod")
    _members_match_log(bob, "prod")

    # and back: Bob (editor) writes, Alice sees it
    with bob.active() as vm:
        vm.save_secret("prod", "FROM_BOB", "b1", "token", bob.fernet)
    bob.push("prod", share)
    alice.pull("prod", share)
    assert alice.secrets("prod")["FROM_BOB"] == "b1"


def test_writes_are_signed_records_not_just_sqlite(team):
    alice, *_ = team
    with alice.active() as vm:
        vm.save_secret("prod", "NEW", "n1", "token", alice.fernet)
    v2 = alice.state("prod")
    key = v2.vault_key(_signer(alice))
    ms = v2.membership()
    labels = set()
    for rec in v2.records:
        plain = decrypt_record_aead(
            key, ms.vault_id, rec["id"], int(rec["rev"]), int(rec["key_epoch"]), rec["ciphertext"], rec["nonce"]
        )
        labels.add(plain["label"])
    assert labels == {"DB_URL", "NEW"}


def test_viewer_cannot_write(team):
    alice, bob, _, share = team
    _add(alice, "prod", bob, "viewer")
    alice.push("prod", share)
    bob.pull("prod", share)
    with bob.active() as vm, pytest.raises(PermissionError):
        vm.save_secret("prod", "X", "x", "token", bob.fernet)


def test_view_is_rebuilt_after_an_interrupted_change(team):
    alice, *_ = team
    with alice.active() as vm:
        vault_dir = vm._get_vault_dir("prod")
        signer = _signer(alice)
        with V2Vault.editing(vault_dir) as v2:  # state saved, view never rebuilt (simulated crash)
            v2.put(signer, v2.vault_key(signer), "crash1", "AFTER_CRASH", "token", "c1")
    with alice.active() as fresh:
        assert fresh.get_secrets_by_label("prod", "AFTER_CRASH", alice.fernet)[0]["secret"] == "c1"
        conn = sqlite3.connect(os.path.join(vault_dir, "vault.db"))
        assert conn.execute("SELECT v FROM v2_view WHERE k='digest'").fetchone()[0] == state_digest(
            alice.state("prod").state
        )


def test_history_and_rollback_survive_rotation(team):
    alice, *_ = team
    with alice.active() as vm:
        db_id = vm.get_secrets_by_label("prod", "DB_URL", alice.fernet)[0]["id"]
        vm.update_secret("prod", db_id, "postgres://v2", alice.fernet)
        vm.rotate_vault_key("prod", alice.fernet)
        hist = vm.get_secret_history("prod", "DB_URL")
        oldest = min(h["rev"] for h in hist)
        vm.rollback_secret("prod", "DB_URL", oldest, alice.fernet)
        assert vm.get_secrets_by_label("prod", "DB_URL", alice.fernet)[0]["secret"] == "postgres://v1"
    assert alice.state("prod").membership().key_epoch == 2


def test_pull_refuses_membership_fork(team):
    import click

    alice, bob, carol, share = team
    _add(alice, "prod", bob, "admin")
    alice.push("prod", share)
    bob.pull("prod", share)
    _add(bob, "prod", carol, "viewer")  # Bob's unpushed membership change
    with alice.active() as vm:
        vm.set_member_role("prod", bob.identity["user_id"], "editor", master_fernet=alice.fernet)
    alice.push("prod", share)
    with pytest.raises(click.ClickException, match="Membership forks"):
        bob.pull("prod", share)


def test_pull_never_overwrites_an_unsupported_local_vault(team):
    alice, bob, _, share = team
    _add(alice, "prod", bob, "editor")
    alice.push("prod", share)
    with bob.active() as vm:
        vm.create_vault("prod", master_fernet=bob.fernet)
        vm.save_secret("prod", "MINE", "local", "token", bob.fernet)
        vault_dir = vm._get_vault_dir("prod")
        os.remove(os.path.join(vault_dir, "v2_state.json"))  # what a v2.1.0 vault looks like
    with pytest.raises(ValueError, match="no longer supported"):
        bob.pull("prod", share)
    conn = sqlite3.connect(os.path.join(vault_dir, "vault.db"))
    assert conn.execute("SELECT label FROM secrets").fetchall() == [("MINE",)]


def test_failed_first_pull_leaves_no_state_behind(team):
    alice, bob, _, share = team
    alice.push("prod", share)  # Bob was never added
    with pytest.raises(Exception):
        bob.pull("prod", share)
    with bob.active() as vm:
        assert not os.path.exists(os.path.join(vm._get_vault_dir("prod"), "v2_state.json"))


def test_new_identity_has_a_sinduk_id_and_one_encryption_key(tmp_path):
    c = Client(tmp_path, "dana")
    ident = c.identity
    assert ident["sinduk_id"].startswith("sinduk_id_") and ident["user_id"].startswith("sdk_")
    import base64

    assert base64.urlsafe_b64decode(ident["public_key"]) == _b64u_decode(ident["x25519_pk"])


def test_add_member_needs_a_signing_key(team):
    alice, *_ = team
    with alice.active() as vm, pytest.raises(V2VaultError, match="sinduk_id"):
        vm.add_member("prod", "legacy-user", "Legacy", "viewer", alice.fernet, target_public_key=None)


# ----------------------------------------------------------------------
# #151: removal and device revocation rotate the synced key
# ----------------------------------------------------------------------


def test_removed_member_cannot_read_new_secrets_and_exposure_is_reported(team):
    alice, bob, _, share = team
    _add(alice, "prod", bob, "editor")
    alice.push("prod", share)
    bob.pull("prod", share)
    bob_old_state = bob.state("prod")

    with alice.active() as vm:
        res = vm.remove_member("prod", bob.identity["user_id"], master_fernet=alice.fernet)
        vm.save_secret("prod", "AFTER_REMOVAL", "s3cret", "token", alice.fernet)
    assert res["exposed"] == ["DB_URL"]
    v2 = alice.state("prod")
    assert v2.state["needs_rotation"] == [r["id"] for r in v2.records if not r.get("deleted")][:1]
    alice.push("prod", share)

    # Bob is out of the new log: no wrap for him, so his keys can't open the new epoch
    ms = v2.membership()
    assert bob.identity["user_id"] not in ms.members and bob.identity["user_id"] not in ms.wrapped_keys
    old_wrap = bob_old_state.membership().wrapped_keys[bob.identity["user_id"]]
    _, bob_x = load_device_keys(bob.identity, bob.fernet)
    old_key = unwrap_vault_key_with_private_key(_b64u_decode(old_wrap), bob_x)
    new_rec = next(r for r in v2.records if r["key_epoch"] == ms.key_epoch and not r.get("deleted"))
    with pytest.raises(Exception):
        decrypt_record_aead(
            old_key,
            ms.vault_id,
            new_rec["id"],
            int(new_rec["rev"]),
            ms.key_epoch,
            new_rec["ciphertext"],
            new_rec["nonce"],
        )
    # his next pull is refused and his local copy is cleared
    with pytest.raises(PermissionError, match="no longer a member"):
        bob.pull("prod", share)
    with bob.active() as vm:
        conn = sqlite3.connect(os.path.join(vm._get_vault_dir("prod"), "vault.db"))
        assert conn.execute("SELECT COUNT(*) FROM secrets").fetchone()[0] == 0


def test_updating_a_flagged_secret_clears_needs_rotation(team):
    alice, bob, *_ = team
    _add(alice, "prod", bob, "viewer")
    with alice.active() as vm:
        vm.remove_member("prod", bob.identity["user_id"], master_fernet=alice.fernet)
        db_id = vm.get_secrets_by_label("prod", "DB_URL", alice.fernet)[0]["id"]
        assert alice.state("prod").state["needs_rotation"] == [db_id]
        vm.update_secret("prod", db_id, "postgres://rotated", alice.fernet)
    assert alice.state("prod").state["needs_rotation"] == []


def test_plain_rotate_flags_nothing(team):
    alice, *_ = team
    with alice.active() as vm:
        vm.rotate_vault_key("prod", alice.fernet)
    assert alice.state("prod").state.get("needs_rotation", []) == []


def test_removal_requires_the_master_password(team):
    alice, bob, *_ = team
    _add(alice, "prod", bob, "viewer")
    with alice.active() as vm, pytest.raises(PermissionError):
        vm.remove_member("prod", bob.identity["user_id"])


def _signer(client):
    from sinduk.v2_vault import Signer

    ident = client.identity
    ed, x = load_device_keys(ident, client.fernet)
    return Signer(ident["user_id"], ident["device_id"], ed, x)


def test_members_table_is_exactly_the_log(team):
    alice, bob, carol, _ = team
    _add(alice, "prod", bob, "editor")
    _add(alice, "prod", carol, "viewer")
    with alice.active() as vm:
        vm.set_member_role("prod", carol.identity["user_id"], "editor", master_fernet=alice.fernet)
        vm.remove_member("prod", bob.identity["user_id"], master_fernet=alice.fernet)
    _members_match_log(alice, "prod")
    assert replay_membership_log(alice.state("prod").log).key_epoch == 2


def test_newer_client_can_repair_a_shared_copy_restored_from_a_backup(team):
    from sinduk.core.trust import TrustError

    alice, bob, carol, share = team
    shared = FolderTransport(str(share))
    _add(alice, "prod", bob, "editor")
    alice.push("prod", share)
    backup = shared.read("prod")[0]
    bob.pull("prod", share)
    _add(alice, "prod", carol, "viewer")
    with alice.active() as vm:
        vm.save_secret("prod", "NEW", "after-backup", "token", alice.fernet)
    alice.push("prod", share)

    shared.write("prod", backup, if_match=shared.read("prod")[1])  # the restore
    with alice.active():
        with pytest.raises(TrustError):  # still refused by default: it could be an attack
            push_v2("prod", shared, alice.fernet)
        assert push_v2("prod", shared, alice.fernet, replace_older=True).updated
    bob.pull("prod", share)
    assert bob.secrets("prod")["NEW"] == "after-backup"
    assert carol.identity["user_id"] in bob.members("prod")


def test_replace_older_never_overwrites_a_copy_that_is_not_older(team):
    alice, bob, _, share = team
    shared = FolderTransport(str(share))
    _add(alice, "prod", bob, "editor")
    alice.push("prod", share)
    bob.pull("prod", share)
    with bob.active() as vm:
        vm.save_secret("prod", "FROM_BOB", "b", "token", bob.fernet)
    bob.push("prod", share)
    with alice.active() as vm:
        vm.save_secret("prod", "FROM_ALICE", "a", "token", alice.fernet)
        push_v2("prod", shared, alice.fernet, replace_older=True)  # newer copy: merged as usual
    assert {"FROM_BOB", "FROM_ALICE"} <= set(alice.secrets("prod"))


def test_sync_state_tells_whether_the_local_copy_is_the_only_one(team):
    from sinduk.v2_sync import local_sync_state

    alice, bob, _, share = team

    def state(client):
        with client.active() as vm:
            return local_sync_state(vm._get_vault_dir("prod"))

    assert state(alice) == "never"
    _add(alice, "prod", bob, "viewer")
    alice.push("prod", share)
    bob.pull("prod", share)
    assert (state(alice), state(bob)) == ("synced", "synced")
    with alice.active() as vm:
        vm.save_secret("prod", "NEW", "n", "token", alice.fernet)
    assert state(alice) == "changed"
    alice.pull("prod", share)  # pulling doesn't send the change
    assert state(alice) == "changed"
    alice.push("prod", share)
    assert state(alice) == "synced"

    # Any member may drop their own copy, and get it back
    bob.pull("prod", share)
    with bob.active() as vm:
        vm.delete_vault("prod")
        assert vm.get_vault("prod") is None
    bob.pull("prod", share)
    assert bob.secrets("prod")["NEW"] == "n"
