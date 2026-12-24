"""
Acceptance tests for #152: linking a second device, using it, and revoking it.

Alice's laptop (A) links her new desktop (B). B keeps its own keys, encrypted under its own
master key, and acts for Alice: it pulls, decrypts and writes. After A revokes B, B can't
pull or decrypt anything written afterwards, and a relay token bound to B stops working.
"""

import os
import uuid

import pytest
from cryptography.fernet import Fernet

import sinduk.vault as vault_mod
from sinduk.core.crypto import decrypt_record_aead, unwrap_vault_key_with_private_key
from sinduk.core.identity import _b64u_decode, create_device_pairing_code, load_device_keys
from sinduk.core.membership import MembershipError, create_signed_op, replay_membership_log
from sinduk.core.trust import NotAMemberError
from tests.test_v2_live_state import Client, _add


@pytest.fixture
def setup(tmp_path, monkeypatch):
    monkeypatch.setenv("SINDUK_NO_MIGRATE_HINT", "1")
    alice, bob = Client(tmp_path, "alice"), Client(tmp_path, "bob")
    with alice.active() as vm:
        vm.create_vault("prod", master_fernet=alice.fernet)
        vm.save_secret("prod", "DB_URL", "postgres://a", "token", alice.fernet)
        vm.migrate_vault_to_v2("prod", alice.fernet)
    desktop = Client(tmp_path, "desktop")
    return alice, bob, desktop, tmp_path / "share"


def _start_link(device: Client) -> dict:
    """Step 1 on the new device: its keys, kept encrypted under its own master key."""
    with device.active():
        pairing = create_device_pairing_code("desktop", device.fernet)
        vault_mod.save_linked_device_identity(pairing, backup_existing=True)
    return pairing


def _link(owner: Client, device: Client, share, vault="prod"):
    """Steps 1–3: new device pairs, owner links and pushes, device sets its owner."""
    pairing = _start_link(device)
    with owner.active() as vm:
        vm.link_device(
            vault,
            target_user_id=owner.identity["user_id"],
            device_id=pairing["device_id"],
            device_name=pairing["device_name"],
            ed25519_pk=pairing["ed25519_pk"],
            x25519_pk=pairing["x25519_pk"],
            master_fernet=owner.fernet,
        )
    owner.push(vault, share)
    with device.active():
        vault_mod.set_linked_device_owner(owner.identity["user_id"])
    return pairing


def test_linked_device_pulls_decrypts_writes_and_is_cut_off_after_revoke(setup):
    alice, _, desktop, share = setup
    pairing = _link(alice, desktop, share)

    desktop.pull("prod", share)
    assert desktop.secrets("prod") == {"DB_URL": "postgres://a"}

    # The desktop writes as Alice, signed with its own device key; Alice accepts it
    with desktop.active() as vm:
        vm.save_secret("prod", "FROM_DESKTOP", "d1", "token", desktop.fernet)
    desktop.push("prod", share)
    alice.pull("prod", share)
    assert alice.secrets("prod")["FROM_DESKTOP"] == "d1"
    rec = next(r for r in alice.state("prod").records if r["author_device"] == pairing["device_id"])
    assert rec["author"] == alice.identity["user_id"]

    # Revoke: rotation re-signs the desktop's records, so the vault stays valid
    desktop_old = desktop.state("prod")
    with alice.active() as vm:
        res = vm.revoke_device("prod", pairing["device_id"], alice.fernet)
        vm.save_secret("prod", "AFTER_REVOKE", "s3cret", "token", alice.fernet)
        assert vm.list_devices("prod")[0]["status"] == "revoked"
    assert res["status"] == "revoked"
    alice.push("prod", share)

    with pytest.raises(PermissionError, match="revoked"):
        desktop.pull("prod", share)

    # The desktop's old key can't open records written after revocation
    ms = alice.state("prod").membership()
    assert pairing["device_id"] not in ms.wrapped_keys
    _, x_priv = load_device_keys(desktop.identity, desktop.fernet)
    old_key = unwrap_vault_key_with_private_key(
        _b64u_decode(desktop_old.membership().wrapped_keys[pairing["device_id"]]), x_priv
    )
    new_rec = next(r for r in alice.state("prod").records if r["key_epoch"] == ms.key_epoch and not r["deleted"])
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


def test_device_refuses_a_vault_linking_it_to_another_owner(setup):
    """Whoever controls storage can't make a fresh device adopt another account."""
    alice, bob, desktop, share = setup
    _add(alice, "prod", bob, "admin")
    alice.push("prod", share)
    bob.pull("prod", share)
    pairing = _start_link(desktop)
    with bob.active() as vm:  # Bob links the desktop's public key under *his* account
        vm.link_device(
            "prod",
            target_user_id=bob.identity["user_id"],
            device_id=pairing["device_id"],
            device_name="desktop",
            ed25519_pk=pairing["ed25519_pk"],
            x25519_pk=pairing["x25519_pk"],
            master_fernet=bob.fernet,
        )
    bob.push("prod", share)
    with desktop.active():
        vault_mod.set_linked_device_owner(alice.identity["user_id"])  # the desktop expects Alice
    with pytest.raises(NotAMemberError):
        desktop.pull("prod", share)
    with pytest.raises(NotAMemberError):  # nor with no owner set
        with desktop.active():
            vault_mod.set_linked_device_owner("")
        desktop.pull("prod", share)


def test_pairing_never_exposes_private_keys(setup):
    _, _, desktop, _ = setup
    pairing = _start_link(desktop)
    assert not {"ed25519_sk", "x25519_sk"} & set(pairing)
    stored = desktop.identity
    assert stored["linked_device"] and stored["user_id"] == ""
    assert desktop.fernet.decrypt(stored["encrypted_ed25519_sk"].encode())  # under its own master key
    assert any(p.name.startswith("user_identity.json.bak-") for p in desktop.dir.iterdir())  # old identity kept


def test_member_may_link_own_device_but_not_someone_elses(setup):
    alice, bob, desktop, share = setup
    _add(alice, "prod", bob, "editor")
    alice.push("prod", share)
    bob.pull("prod", share)
    pairing = _start_link(desktop)
    with bob.active() as vm:
        vm.link_device(  # an editor links their own device
            "prod",
            target_user_id=bob.identity["user_id"],
            device_id=pairing["device_id"],
            device_name="desktop",
            ed25519_pk=pairing["ed25519_pk"],
            x25519_pk=pairing["x25519_pk"],
            master_fernet=bob.fernet,
        )
        with pytest.raises(PermissionError):  # but can't link one for Alice
            vm.link_device(
                "prod",
                target_user_id=alice.identity["user_id"],
                device_id="dev_x",
                device_name="x",
                ed25519_pk=pairing["ed25519_pk"],
                x25519_pk=pairing["x25519_pk"],
                master_fernet=bob.fernet,
            )
        with pytest.raises(PermissionError):  # nor revoke (revoking rotates, which needs an admin)
            vm.revoke_device("prod", pairing["device_id"], bob.fernet)
    assert pairing["device_id"] in bob.state("prod").membership().members[bob.identity["user_id"]].devices


def test_log_rejects_device_ops_by_non_admins_for_others():
    from tests.test_phase2_records_bundle_rotation import _setup_team

    ctx = _setup_team()
    bob, b_ed, _ = ctx["bob"]  # editor
    alice = ctx["alice"][0]
    pairing = create_device_pairing_code("d", Fernet(Fernet.generate_key()))
    head = replay_membership_log(ctx["log"])
    for subject, op_type in ((alice["user_id"], "add_device"), (bob["user_id"], "revoke_device")):
        op = create_signed_op(
            op_type,
            ctx["vault_id"],
            head.head_seq + 1,
            head.head_hash,
            bob["user_id"],
            b_ed,
            subject,
            public_keys={"ed25519": pairing["ed25519_pk"], "x25519": pairing["x25519_pk"], "name": "d"},
        )
        with pytest.raises(MembershipError):
            replay_membership_log([*ctx["log"], op])


def test_linking_a_v1_vault_is_refused(setup):
    alice, _, desktop, _ = setup
    pairing = _start_link(desktop)
    with alice.active() as vm:
        vm.create_vault("legacy", master_fernet=alice.fernet)
        with pytest.raises(ValueError, match="migrate"):
            vm.link_device(
                "legacy",
                target_user_id=alice.identity["user_id"],
                device_id=pairing["device_id"],
                device_name="desktop",
                ed25519_pk=pairing["ed25519_pk"],
                x25519_pk=pairing["x25519_pk"],
                master_fernet=alice.fernet,
            )


def test_revoke_all_reports_per_vault_and_continues(setup):
    from sinduk.commands.device import _revoke_device_in_vaults

    alice, bob, desktop, share = setup
    pairing = _link(alice, desktop, share)
    with alice.active() as vm:
        vm.create_vault("other", master_fernet=alice.fernet)
        revoked, failed = _revoke_device_in_vaults(
            vm, ["other", "prod"], pairing["device_id"], alice.fernet, strict=False
        )
    assert [r["vault"] for r in revoked] == ["prod"]
    assert failed and failed[0][0] == "other"


# ----------------------------------------------------------------------
# Relay: a device-bound token stops working when the device is revoked
# ----------------------------------------------------------------------


def test_relay_device_token_is_cut_off_on_revoke(tmp_path):
    from sinduk.server import SyncServerDB, create_sync_server_app
    from sinduk.server_v2 import SyncServerV2Store

    db = SyncServerDB(db_path=str(tmp_path / "relay.db"))
    app = create_sync_server_app(db)
    store = SyncServerV2Store(db)
    owner = store.bootstrap_owner("Alice")
    client = app.test_client()
    auth = {"Authorization": f"Bearer {owner['token']}"}

    reg = client.post(
        "/api/v2/org/devices",
        json={
            "device_id": "dev_desktop",
            "principal_id": owner["principal"]["id"],
            "fingerprint": "fp",
            "issue_token": True,
        },
        headers=auth,
    )
    assert reg.status_code == 201, reg.get_json()
    dev_auth = {"Authorization": f"Bearer {reg.get_json()['token']}"}
    vault = str(uuid.uuid4())
    assert client.get(f"/api/v2/vaults/{vault}/bundle", headers=dev_auth).status_code != 401

    assert client.post("/api/v2/org/devices/dev_desktop/revoke", headers=auth).status_code == 200
    assert client.get(f"/api/v2/vaults/{vault}/bundle", headers=dev_auth).status_code == 401
    # the owner's own token is unaffected
    assert client.get(f"/api/v2/vaults/{vault}/bundle", headers=auth).status_code != 401
    assert os.path.exists(tmp_path / "relay.db")


def test_relay_auth_checks_device_status_itself(tmp_path):
    """Even if a bound token were still marked active, a revoked device's token is refused."""
    import sqlite3

    from sinduk.server import SyncServerDB, create_sync_server_app
    from sinduk.server_v2 import SyncServerV2Store

    db = SyncServerDB(db_path=str(tmp_path / "relay.db"))
    app = create_sync_server_app(db)
    store = SyncServerV2Store(db)
    owner = store.bootstrap_owner("Alice")
    store.register_device("dev_x", owner["principal"]["id"], "fp")
    token = store.issue_device_token("dev_x")
    client = app.test_client()
    url = f"/api/v2/vaults/{uuid.uuid4()}/bundle"
    assert client.get(url, headers={"Authorization": f"Bearer {token}"}).status_code != 401
    with sqlite3.connect(tmp_path / "relay.db") as conn:
        conn.execute("UPDATE devices SET status = 'revoked' WHERE id = 'dev_x'")
    assert client.get(url, headers={"Authorization": f"Bearer {token}"}).status_code == 401


def test_revoke_device_op_drops_the_devices_wrap():
    from tests.test_phase2_records_bundle_rotation import _setup_team

    ctx = _setup_team()
    alice, a_ed, _ = ctx["alice"]
    pairing = create_device_pairing_code("d", Fernet(Fernet.generate_key()))
    keys = {"ed25519": pairing["ed25519_pk"], "x25519": pairing["x25519_pk"], "name": pairing["device_id"]}
    head = replay_membership_log(ctx["log"])
    add = create_signed_op(
        "add_device",
        ctx["vault_id"],
        head.head_seq + 1,
        head.head_hash,
        alice["user_id"],
        a_ed,
        alice["user_id"],
        public_keys=keys,
        wraps={pairing["device_id"]: "w"},
    )
    mid = replay_membership_log([*ctx["log"], add])
    assert pairing["device_id"] in mid.wrapped_keys
    revoke = create_signed_op(
        "revoke_device",
        ctx["vault_id"],
        mid.head_seq + 1,
        mid.head_hash,
        alice["user_id"],
        a_ed,
        alice["user_id"],
        public_keys=keys,
    )
    end = replay_membership_log([*ctx["log"], add, revoke])
    assert pairing["device_id"] not in end.wrapped_keys
    assert pairing["device_id"] not in end.members[alice["user_id"]].devices


def test_pairing_code_safety_code_is_derived_from_its_keys():
    """A forged code can't show the real device's safety code next to other keys."""
    import base64 as b64

    from sinduk.core.identity import PAIRING_CODE_PREFIX, canonical_json, decode_device_pairing_code

    real = create_device_pairing_code("desktop", Fernet(Fernet.generate_key()))
    evil = create_device_pairing_code("desktop", Fernet(Fernet.generate_key()))

    def forge(**fields):
        payload = {
            k: real[k] for k in ("v", "kind", "device_id", "device_name", "user_id", "safety_code", "created_at")
        }
        payload.update(ed25519_pk=evil["ed25519_pk"], x25519_pk=evil["x25519_pk"], **fields)
        return PAIRING_CODE_PREFIX + b64.urlsafe_b64encode(canonical_json(payload)).decode().rstrip("=")

    with pytest.raises(ValueError, match="device_id"):
        decode_device_pairing_code(forge())
    shown = decode_device_pairing_code(forge(device_id=evil["device_id"]))
    assert shown["safety_code"] == evil["safety_code"] != real["safety_code"]
    assert decode_device_pairing_code(real["pairing_code"])["safety_code"] == real["safety_code"]
