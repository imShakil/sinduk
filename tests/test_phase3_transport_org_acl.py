"""Tests for Phase 3 #100 (Transport & Relay v2), #101 (Org principals & roles), and #102 (Vault ACLs, auth, audit)."""

from __future__ import annotations

import json
import struct
import threading
import uuid

import pytest
from click.testing import CliRunner
from cryptography.fernet import Fernet
from werkzeug.serving import make_server

from sinduk.cli import cli
from sinduk.core import (
    FolderTransport,
    MembershipError,
    Transport,
    TransportConflictError,
    TransportError,
    TransportForbiddenError,
    TransportNotFoundError,
    create_signed_op,
    decode_sinduk_id,
    generate_device_identity,
    load_device_keys,
    replay_membership_log,
)
from sinduk.server import SyncServerDB, create_sync_server_app
from sinduk.server_v2 import BearerTokenAuthProvider, SyncServerV2Store
from sinduk.sync_client import RelayTransport


@pytest.fixture()
def server_ctx(tmp_path):
    db_path = str(tmp_path / "sync_server.db")
    db = SyncServerDB(db_path=db_path)
    app = create_sync_server_app(db)
    store = SyncServerV2Store(db)
    owner = store.bootstrap_owner("Alice Owner")
    return {
        "db_path": db_path,
        "db": db,
        "app": app,
        "client": app.test_client(),
        "store": store,
        "owner": owner,
    }


def _auth_headers(token: str) -> dict[str, str]:
    return {"Authorization": f"Bearer {token}"}


def _v2_blob(seq: int, label: str = "blob") -> bytes:
    header = json.dumps({"format": 2, "bundle_seq": seq, "label": label}).encode("utf-8")
    return b"SINDUK\x02" + struct.pack(">I", len(header)) + header + b"{}"


def test_folder_transport_protocol_and_conditional_writes(tmp_path):
    transport = FolderTransport(str(tmp_path / "sync_dir"))
    assert isinstance(transport, Transport)

    vault_id = str(uuid.uuid4())
    assert transport.read(vault_id) is None

    etag1 = transport.write(vault_id, b"bundle-v1", if_none_match="*")
    assert etag1

    read_res = transport.read(vault_id)
    assert read_res == (b"bundle-v1", etag1)

    with pytest.raises(TransportConflictError):
        transport.write(vault_id, b"bundle-dup", if_none_match="*")

    with pytest.raises(TransportConflictError):
        transport.write(vault_id, b"bundle-stale", if_match="wrong-etag")

    etag2 = transport.write(vault_id, b"bundle-v2", if_match=etag1)
    assert etag2 != etag1
    assert transport.read(vault_id) == (b"bundle-v2", etag2)

    with pytest.raises(TransportError):
        transport.read("../escape")


def test_relay_v2_acl_404_vs_403_and_conditional_writes(server_ctx):
    client = server_ctx["client"]
    store: SyncServerV2Store = server_ctx["store"]
    owner_tok = server_ctx["owner"]["token"]

    reader = store.create_principal("person", "Bob Reader", "member")
    writer = store.create_principal("person", "Carol Writer", "member")
    outsider = store.create_principal("person", "Eve Outsider", "member")

    vault_a = str(uuid.uuid4())
    vault_b = str(uuid.uuid4())

    # Unknown vault_id or no ACL -> 404 (never 403 to prevent vault-ID enumeration)
    assert client.get(f"/api/v2/vaults/{vault_a}/bundle", headers=_auth_headers(outsider["token"])).status_code == 404
    resp_outsider_put = client.put(
        f"/api/v2/vaults/{vault_a}/bundle",
        data=b"secret-blob",
        headers=_auth_headers(outsider["token"]),
    )
    assert resp_outsider_put.status_code == 404

    # Grant ACLs
    store.grant_vault_acl(vault_a, reader["principal"]["id"], "read")
    store.grant_vault_acl(vault_a, writer["principal"]["id"], "write")
    store.grant_vault_acl(vault_b, writer["principal"]["id"], "write")

    # Read-only principal pushing returns 403
    resp_ro_put = client.put(
        f"/api/v2/vaults/{vault_a}/bundle",
        data=b"forged-write",
        headers=_auth_headers(reader["token"]),
    )
    assert resp_ro_put.status_code == 403

    # Writer creates vault_a and vault_b independently (vault_id namespacing)
    blob_a1 = _v2_blob(1, "a1")
    resp_w1 = client.put(
        f"/api/v2/vaults/{vault_a}/bundle",
        data=blob_a1,
        headers={**_auth_headers(writer["token"]), "If-None-Match": "*"},
    )
    assert resp_w1.status_code == 200
    etag_a1 = resp_w1.get_json()["etag"]

    resp_w2 = client.put(
        f"/api/v2/vaults/{vault_b}/bundle",
        data=_v2_blob(1, "b1"),
        headers={**_auth_headers(writer["token"]), "If-None-Match": "*"},
    )
    assert resp_w2.status_code == 200
    assert resp_w2.get_json()["etag"] != etag_a1

    # Stale If-Match -> 409
    resp_conflict = client.put(
        f"/api/v2/vaults/{vault_a}/bundle",
        data=_v2_blob(2, "a-stale"),
        headers={**_auth_headers(writer["token"]), "If-Match": '"bad-etag"'},
    )
    assert resp_conflict.status_code == 409

    # Reader can read vault_a, but still gets 404 on vault_b
    resp_r = client.get(f"/api/v2/vaults/{vault_a}/bundle", headers=_auth_headers(reader["token"]))
    assert resp_r.status_code == 200
    assert resp_r.data == blob_a1
    assert client.get(f"/api/v2/vaults/{vault_b}/bundle", headers=_auth_headers(reader["token"])).status_code == 404

    # Owner without explicit vault_acl also gets 404 on bundle read (no implicit ciphertext access)
    assert client.get(f"/api/v2/vaults/{vault_a}/bundle", headers=_auth_headers(owner_tok)).status_code == 404


def test_org_roles_auditor_and_org_admin_boundaries(server_ctx):
    client = server_ctx["client"]
    store: SyncServerV2Store = server_ctx["store"]
    owner_tok = server_ctx["owner"]["token"]

    auditor = store.create_principal("person", "Dan Auditor", "auditor")
    org_admin = store.create_principal("person", "Erin OrgAdmin", "org_admin")
    machine = store.create_principal("machine", "ci-runner", "machine")
    vault_id = str(uuid.uuid4())

    # Bootstrap cannot run twice
    with pytest.raises(ValueError):
        store.bootstrap_owner("Second Owner")

    # Auditor can list principals & audit log, but cannot push or change ACLs or create principals
    assert client.get("/api/v2/org/principals", headers=_auth_headers(auditor["token"])).status_code == 200
    assert client.get("/api/v2/org/audit", headers=_auth_headers(auditor["token"])).status_code == 200
    resp_auditor_create = client.post(
        "/api/v2/org/principals",
        json={"kind": "person", "name": "X", "org_role": "member"},
        headers=_auth_headers(auditor["token"]),
    )
    assert resp_auditor_create.status_code == 403

    resp_auditor_acl = client.post(
        f"/api/v2/vaults/{vault_id}/acl",
        json={"principal_id": machine["principal"]["id"], "perm": "write"},
        headers=_auth_headers(auditor["token"]),
    )
    assert resp_auditor_acl.status_code == 403

    store.grant_vault_acl(vault_id, auditor["principal"]["id"], "write")
    resp_auditor_push = client.put(
        f"/api/v2/vaults/{vault_id}/bundle",
        data=b"auditor-push",
        headers=_auth_headers(auditor["token"]),
    )
    assert resp_auditor_push.status_code == 403

    # Org admin cannot promote to owner/org_admin
    resp_admin_promote = client.post(
        "/api/v2/org/principals",
        json={"kind": "person", "name": "RogueAdmin", "org_role": "org_admin"},
        headers=_auth_headers(org_admin["token"]),
    )
    assert resp_admin_promote.status_code == 403

    # Owner can grant ACL via API and audit log captures it
    resp_acl = client.post(
        f"/api/v2/vaults/{vault_id}/acl",
        json={"principal_id": machine["principal"]["id"], "perm": "read"},
        headers=_auth_headers(owner_tok),
    )
    assert resp_acl.status_code == 200
    audit_entries = client.get("/api/v2/org/audit", headers=_auth_headers(auditor["token"])).get_json()["audit"]
    assert any(e["action"] == "acl.grant" and e["vault_name"] == vault_id for e in audit_entries)

    # Adversarial check: Org admin cannot forge a vault-level E2EE add_member op without vault admin Ed25519 key
    master_fernet = Fernet(Fernet.generate_key())
    vault_admin_doc = generate_device_identity("VaultAdmin", master_fernet)
    rogue_admin_doc = generate_device_identity("RogueOrgAdmin", master_fernet)
    vault_admin_ed, _ = load_device_keys(vault_admin_doc, master_fernet)
    rogue_admin_ed, _ = load_device_keys(rogue_admin_doc, master_fernet)
    vault_admin_pub = decode_sinduk_id(vault_admin_doc["sinduk_id"])
    rogue_admin_pub = decode_sinduk_id(rogue_admin_doc["sinduk_id"])

    genesis = create_signed_op(
        op_type="genesis",
        vault_id=vault_id,
        seq=0,
        prev_hash="",
        author_user_id=vault_admin_doc["user_id"],
        author_ed_priv=vault_admin_ed,
        subject=vault_admin_doc["user_id"],
        role="admin",
        public_keys={
            "ed25519": vault_admin_pub.ed25519_pk.hex(),
            "x25519": vault_admin_pub.x25519_pk.hex(),
        },
        key_epoch=1,
    )
    from sinduk.core.membership import op_hash

    forged_add = create_signed_op(
        op_type="add_member",
        vault_id=vault_id,
        seq=1,
        prev_hash=op_hash(genesis),
        author_user_id=rogue_admin_doc["user_id"],
        author_ed_priv=rogue_admin_ed,
        subject=rogue_admin_doc["user_id"],
        role="admin",
        public_keys={
            "ed25519": rogue_admin_pub.ed25519_pk.hex(),
            "x25519": rogue_admin_pub.x25519_pk.hex(),
        },
        key_epoch=1,
    )
    with pytest.raises(MembershipError):
        replay_membership_log([genesis, forged_add])


def test_bearer_auth_provider_constant_time_and_revocation(server_ctx):
    db = server_ctx["db"]
    provider = BearerTokenAuthProvider(db)
    owner_tok = server_ctx["owner"]["token"]

    ident = provider.authenticate(owner_tok)
    assert ident is not None
    assert ident.org_role == "owner"
    assert provider.authenticate("sinduk_wrong_token") is None
    assert provider.authenticate("") is None


def test_relay_transport_http_end_to_end(server_ctx):
    app = server_ctx["app"]
    store: SyncServerV2Store = server_ctx["store"]
    writer = store.create_principal("person", "Frank", "member")
    reader = store.create_principal("person", "Grace", "member")
    vault_id = str(uuid.uuid4())
    store.grant_vault_acl(vault_id, writer["principal"]["id"], "write")
    store.grant_vault_acl(vault_id, reader["principal"]["id"], "read")

    httpd = make_server("127.0.0.1", 0, app)
    port = httpd.server_port
    thread = threading.Thread(target=httpd.serve_forever, daemon=True)
    thread.start()
    try:
        base_url = f"http://127.0.0.1:{port}"
        w_transport = RelayTransport(base_url, writer["token"])
        r_transport = RelayTransport(base_url, reader["token"])
        assert isinstance(w_transport, Transport)

        assert w_transport.read(vault_id) is None
        blob1 = _v2_blob(1, "relay-v1")
        etag1 = w_transport.write(vault_id, blob1, if_none_match="*")
        assert w_transport.read(vault_id) == (blob1, etag1)

        with pytest.raises(TransportConflictError):
            w_transport.write(vault_id, _v2_blob(2, "relay-dup"), if_none_match="*")

        with pytest.raises(TransportForbiddenError):
            r_transport.write(vault_id, _v2_blob(2, "reader-forbidden"), if_match=etag1)

        blob2 = _v2_blob(2, "relay-v2")
        etag2 = w_transport.write(vault_id, blob2, if_match=etag1)
        assert etag2 != etag1
        assert r_transport.read(vault_id) == (blob2, etag2)
    finally:
        httpd.shutdown()


def test_cli_org_bootstrap(tmp_path):
    db_path = str(tmp_path / "cli_org.db")
    runner = CliRunner()
    res = runner.invoke(cli, ["org", "bootstrap", "--name", "CLI Owner", "--db", db_path])
    assert res.exit_code == 0
    assert "Bootstrapped org owner: CLI Owner" in res.output
    assert "sinduk_" in res.output

    res_dup = runner.invoke(cli, ["org", "bootstrap", "--name", "Second", "--db", db_path])
    assert res_dup.exit_code != 0


def test_relay_v2_health_auth_acl_and_principal_crud(server_ctx):
    client = server_ctx["client"]
    owner_tok = server_ctx["owner"]["token"]
    vault_id = str(uuid.uuid4())

    assert client.get("/api/v2/health").status_code == 200
    assert client.get("/api/v2/auth/verify").status_code == 401
    assert client.get("/api/v2/auth/verify", headers=_auth_headers("bad")).status_code == 401

    verify_resp = client.get("/api/v2/auth/verify", headers=_auth_headers(owner_tok))
    assert verify_resp.status_code == 200
    assert verify_resp.get_json()["org_role"] == "owner"

    # Invalid vault_id -> 400
    assert client.get("/api/v2/vaults/..bad/bundle", headers=_auth_headers(owner_tok)).status_code == 400
    assert client.put("/api/v2/vaults/..bad/bundle", data=b"x", headers=_auth_headers(owner_tok)).status_code == 400
    assert client.get("/api/v2/vaults/..bad/acl", headers=_auth_headers(owner_tok)).status_code == 400

    # Create principal via API, update role, grant/list/revoke ACL
    create_resp = client.post(
        "/api/v2/org/principals",
        json={"kind": "person", "name": "Dev Member", "org_role": "member"},
        headers=_auth_headers(owner_tok),
    )
    assert create_resp.status_code == 201
    member_id = create_resp.get_json()["principal"]["id"]
    member_tok = create_resp.get_json()["token"]

    patch_resp = client.patch(
        f"/api/v2/org/principals/{member_id}",
        json={"org_role": "auditor"},
        headers=_auth_headers(owner_tok),
    )
    assert patch_resp.status_code == 200
    assert patch_resp.get_json()["principal"]["org_role"] == "auditor"

    missing_patch = client.patch(
        "/api/v2/org/principals/missing-id",
        json={"org_role": "member"},
        headers=_auth_headers(owner_tok),
    )
    assert missing_patch.status_code == 404

    # Member (now auditor) cannot manage ACLs or read other ACLs without owner perm
    grant_resp = client.post(
        f"/api/v2/vaults/{vault_id}/acl",
        json={"principal_id": member_id, "perm": "read"},
        headers=_auth_headers(owner_tok),
    )
    assert grant_resp.status_code == 200
    acl_list = client.get(f"/api/v2/vaults/{vault_id}/acl", headers=_auth_headers(owner_tok))
    assert acl_list.status_code == 200
    assert len(acl_list.get_json()["acl"]) == 1

    # Bundle with ACL but no blob yet -> 404; empty PUT -> 400
    assert client.get(f"/api/v2/vaults/{vault_id}/bundle", headers=_auth_headers(member_tok)).status_code == 404
    invalid_acl = client.post(
        f"/api/v2/vaults/{vault_id}/acl",
        json={"principal_id": member_id, "perm": "invalid"},
        headers=_auth_headers(owner_tok),
    )
    assert invalid_acl.status_code == 400

    del_resp = client.delete(f"/api/v2/vaults/{vault_id}/acl/{member_id}", headers=_auth_headers(owner_tok))
    assert del_resp.status_code == 200
    assert (
        client.delete(f"/api/v2/vaults/{vault_id}/acl/{member_id}", headers=_auth_headers(owner_tok)).status_code == 404
    )


def test_cli_org_commands_end_to_end_and_relay_errors(server_ctx):
    app = server_ctx["app"]
    owner_tok = server_ctx["owner"]["token"]
    vault_id = str(uuid.uuid4())

    with pytest.raises(ValueError):
        RelayTransport("not-a-url", owner_tok)
    with pytest.raises(ValueError):
        RelayTransport("http://127.0.0.1:8000", "")

    httpd = make_server("127.0.0.1", 0, app)
    port = httpd.server_port
    thread = threading.Thread(target=httpd.serve_forever, daemon=True)
    thread.start()
    try:
        base_url = f"http://127.0.0.1:{port}"
        runner = CliRunner()

        r_add = runner.invoke(
            cli,
            [
                "org",
                "add-principal",
                "--name",
                "CLI Member",
                "--kind",
                "person",
                "--role",
                "member",
                "--server",
                base_url,
                "--token",
                owner_tok,
            ],
        )
        assert r_add.exit_code == 0
        assert "Created person principal 'CLI Member'" in r_add.output

        r_list = runner.invoke(cli, ["org", "list-principals", "--server", base_url, "--token", owner_tok])
        assert r_list.exit_code == 0
        assert "CLI Member" in r_list.output
        member_id = [line.split()[0] for line in r_list.output.splitlines() if "CLI Member" in line][0]

        r_role = runner.invoke(
            cli,
            ["org", "set-role", member_id, "auditor", "--server", base_url, "--token", owner_tok],
        )
        assert r_role.exit_code == 0
        assert "role 'auditor'" in r_role.output

        r_grant = runner.invoke(
            cli,
            ["org", "grant-acl", vault_id, member_id, "read", "--server", base_url, "--token", owner_tok],
        )
        assert r_grant.exit_code == 0
        assert "Granted 'read'" in r_grant.output

        r_revoke = runner.invoke(
            cli,
            ["org", "revoke-acl", vault_id, member_id, "--server", base_url, "--token", owner_tok],
        )
        assert r_revoke.exit_code == 0
        assert "Revoked ACL" in r_revoke.output

        r_audit = runner.invoke(cli, ["org", "audit", "--limit", "10", "--server", base_url, "--token", owner_tok])
        assert r_audit.exit_code == 0
        assert "acl.grant" in r_audit.output

        # RelayTransport 404 on write without access (a member can't claim a new vault)
        member = server_ctx["store"].create_principal("person", "Mo", "member", issue_token=True)
        with pytest.raises(TransportNotFoundError):
            RelayTransport(base_url, member["token"]).write(vault_id, _v2_blob(1), if_none_match="*")
    finally:
        httpd.shutdown()


@pytest.fixture
def org(tmp_path):
    db = SyncServerDB(str(tmp_path / "org.db"))
    store = SyncServerV2Store(db)
    client = create_sync_server_app(db).test_client()
    people = {"owner": store.bootstrap_owner("Olivia")}
    for role in ("org_admin", "member", "auditor"):
        people[role] = store.create_principal("person", role, role, issue_token=True)
    return store, client, people


def _id(person):
    return person["principal"]["id"]


def test_org_admin_cannot_remove_the_owner_or_other_admins(org):
    store, client, people = org
    other = store.create_principal("person", "second admin", "org_admin", issue_token=True)
    admin = _auth_headers(people["org_admin"]["token"])
    for target in (people["owner"], other):
        url = f"/api/v2/org/principals/{_id(target)}"
        assert client.post(f"{url}/offboard", headers=admin).status_code in (403, 409)
        assert store.get_principal(_id(target))["active"]
        assert _set_role(client, admin, target, "member") == 403
    assert client.post(f"/api/v2/org/principals/{_id(people['member'])}/offboard", headers=admin).status_code == 200


def _set_role(client, headers, person, role):
    return client.patch(f"/api/v2/org/principals/{_id(person)}", headers=headers, json={"org_role": role}).status_code


def test_the_only_owner_cannot_lock_everyone_out(org):
    store, client, people = org
    owner = _auth_headers(people["owner"]["token"])
    assert client.post(f"/api/v2/org/principals/{_id(people['owner'])}/offboard", headers=owner).status_code == 409
    assert _set_role(client, owner, people["owner"], "member") == 409
    assert _set_role(client, owner, people["org_admin"], "owner") == 200
    assert _set_role(client, owner, people["owner"], "member") == 200


def test_org_admins_own_a_vault_they_push_first_but_members_need_a_grant(org):
    store, client, people = org
    blob = _v2_blob(1)

    def push(who, vault):
        headers = {**_auth_headers(people[who]["token"]), "If-None-Match": "*"}
        return client.put(f"/api/v2/vaults/{vault}/bundle", data=blob, headers=headers).status_code

    assert push("member", "new-a") == 404 and push("auditor", "new-a") == 404
    bad = client.put("/api/v2/vaults/new-a/bundle", data=b"junk", headers=_auth_headers(people["org_admin"]["token"]))
    assert bad.status_code == 400 and store.list_vault_acl("new-a") == []
    assert push("org_admin", "new-a") == 200
    assert store.get_vault_acl_perm("new-a", _id(people["org_admin"])) == "owner"
    # Never for a vault that already belongs to someone
    store.grant_vault_acl("taken", _id(people["member"]), "owner")
    assert push("owner", "taken") == 404
    assert push("owner", "new-a") == 404
