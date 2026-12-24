"""
Tests for Web UI vault and team API endpoints (Phase 3).
"""

import os
import re
import pytest
from flask import Flask
from cryptography.fernet import Fernet

import sinduk.vault as vault_mod
import sinduk.web.app as web_app
from sinduk.core.identity import generate_device_identity
from sinduk.vault import VaultManager, set_user_identity
from sinduk.store import SecretStore


@pytest.fixture(autouse=True)
def isolated_pacli_dir(tmp_path, monkeypatch):
    test_config = str(tmp_path / "sinduk_config")
    os.makedirs(test_config, exist_ok=True)

    monkeypatch.setattr("sinduk.vault.PACLI_DIR", test_config)
    monkeypatch.setattr("sinduk.vault.VAULTS_DIR", os.path.join(test_config, "vaults"))
    monkeypatch.setattr("sinduk.vault.REGISTRY_PATH", os.path.join(test_config, "vaults", "vault_registry.json"))
    monkeypatch.setattr("sinduk.vault.USER_IDENTITY_PATH", os.path.join(test_config, "user_identity.json"))

    store_salt_path = os.path.join(test_config, "salt.bin")
    store_hash_path = os.path.join(test_config, "password_hash.bin")
    monkeypatch.setattr("sinduk.store.SALT_PATH", store_salt_path)
    monkeypatch.setattr("sinduk.store.PASSWORD_HASH_PATH", store_hash_path)

    return test_config


@pytest.fixture
def master_fernet():
    return Fernet(Fernet.generate_key())


@pytest.fixture
def user_identity(isolated_pacli_dir):
    return set_user_identity("WebUser")


@pytest.fixture
def app_client(isolated_pacli_dir, master_fernet, user_identity):
    store = SecretStore()
    store.fernet = master_fernet
    vault_manager = VaultManager()

    app = Flask(__name__)
    app.secret_key = "test-secret"
    require_auth = web_app._build_require_auth(store)
    web_app._register_csrf_same_origin_protection(app)
    web_app._register_vault_routes(app, store, vault_manager, require_auth)
    web_app._register_sync_routes(app, store, vault_manager, require_auth)

    client = app.test_client()

    with client.session_transaction() as sess:
        sess["authenticated"] = True

    return client, vault_manager, store


class TestVaultWebApi:
    HEADERS = {"Origin": "http://localhost"}
    BASE_URL = "http://localhost"

    def test_list_vaults_empty(self, app_client):
        client, _, _ = app_client
        res = client.get("/api/vaults", base_url=self.BASE_URL)
        assert res.status_code == 200
        data = res.get_json()
        assert "vaults" in data
        assert len(data["vaults"]) == 0

    def test_create_and_list_vault(self, app_client, master_fernet):
        client, vm, store = app_client

        # Create vault
        res = client.post(
            "/api/vaults",
            json={"name": "frontend-team", "description": "UI secrets"},
            headers=self.HEADERS,
            base_url=self.BASE_URL,
        )
        assert res.status_code == 201
        data = res.get_json()
        assert data["success"] is True
        assert data["vault"]["name"] == "frontend-team"

        # List vaults
        res_list = client.get("/api/vaults", base_url=self.BASE_URL)
        assert res_list.status_code == 200
        vaults = res_list.get_json()["vaults"]
        assert len(vaults) == 1
        assert vaults[0]["name"] == "frontend-team"

    def test_get_vault_details(self, app_client, master_fernet):
        client, vm, store = app_client
        vm.create_vault("backend-team", description="API keys", master_fernet=master_fernet)

        res = client.get("/api/vaults/backend-team", base_url=self.BASE_URL)
        assert res.status_code == 200
        data = res.get_json()
        assert data["vault"]["name"] == "backend-team"
        assert len(data["members"]) == 1

    def test_vault_secrets_crud(self, app_client, master_fernet):
        client, vm, store = app_client
        vm.create_vault("sec-team", master_fernet=master_fernet)

        # 1. Create secret in vault
        res_create = client.post(
            "/api/vaults/sec-team/secrets",
            json={"label": "db-prod", "secret": "user:pass999", "type": "password"},
            headers=self.HEADERS,
            base_url=self.BASE_URL,
        )
        assert res_create.status_code == 201

        # 2. List secrets
        res_list = client.get("/api/vaults/sec-team/secrets", base_url=self.BASE_URL)
        assert res_list.status_code == 200
        secrets = res_list.get_json()["secrets"]
        assert len(secrets) == 1
        sec_id = secrets[0]["id"]
        assert secrets[0]["label"] == "db-prod"

        # 3. Reveal secret
        res_reveal = client.get(f"/api/vaults/sec-team/secrets/{sec_id}/reveal", base_url=self.BASE_URL)
        assert res_reveal.status_code == 200
        assert res_reveal.get_json()["secret"] == "user:pass999"

        # 4. Update secret
        res_update = client.put(
            f"/api/vaults/sec-team/secrets/{sec_id}",
            json={"secret": "user:newpass"},
            headers=self.HEADERS,
            base_url=self.BASE_URL,
        )
        assert res_update.status_code == 200

        # Verify update
        res_reveal2 = client.get(f"/api/vaults/sec-team/secrets/{sec_id}/reveal", base_url=self.BASE_URL)
        assert res_reveal2.get_json()["secret"] == "user:newpass"

        # 5. Delete secret
        res_del = client.delete(f"/api/vaults/sec-team/secrets/{sec_id}", headers=self.HEADERS, base_url=self.BASE_URL)
        assert res_del.status_code == 200

        # Verify deleted
        res_list2 = client.get("/api/vaults/sec-team/secrets", base_url=self.BASE_URL)
        assert len(res_list2.get_json()["secrets"]) == 0

    def test_vault_members_and_audit(self, app_client, master_fernet):
        client, vm, store = app_client
        vm.create_vault("mem-team", master_fernet=master_fernet)

        bob = generate_device_identity("Bob", Fernet(Fernet.generate_key()))

        # 0. A bare user ID has no signing key, so it can't join a v2 vault
        res_bare = client.post(
            "/api/vaults/mem-team/members",
            json={"user_id": "usr_bob123", "user_name": "Bob", "role": "editor"},
            headers=self.HEADERS,
            base_url=self.BASE_URL,
        )
        assert res_bare.status_code == 400
        assert "sinduk_id" in res_bare.get_json()["error"]

        # 1. Add member by sinduk_id; the display name comes from it
        res_add = client.post(
            "/api/vaults/mem-team/members",
            json={"sinduk_id": bob["sinduk_id"], "role": "editor"},
            headers=self.HEADERS,
            base_url=self.BASE_URL,
        )
        assert res_add.status_code == 201

        # 2. List members
        res_mems = client.get("/api/vaults/mem-team/members", base_url=self.BASE_URL)
        assert res_mems.status_code == 200
        mems = res_mems.get_json()["members"]
        assert len(mems) == 2

        # 3. Update member role
        res_role = client.put(
            f"/api/vaults/mem-team/members/{bob['user_id']}/role",
            json={"role": "admin"},
            headers=self.HEADERS,
            base_url=self.BASE_URL,
        )
        assert res_role.status_code == 200

        # 4. Audit log
        res_audit = client.get("/api/vaults/mem-team/audit", base_url=self.BASE_URL)
        assert res_audit.status_code == 200
        entries = res_audit.get_json()["entries"]
        assert len(entries) >= 2
        actions = {e["action"] for e in entries}
        assert "create_vault" in actions
        assert "add_member" in actions

        # 5. Remove member
        res_rem = client.delete(
            f"/api/vaults/mem-team/members/{bob['user_id']}", headers=self.HEADERS, base_url=self.BASE_URL
        )
        assert res_rem.status_code == 200

        # 6. Remove the vault: refused while this is the only copy, unless that is accepted
        refused = client.delete("/api/vaults/mem-team", headers=self.HEADERS, base_url=self.BASE_URL)
        assert refused.status_code == 409 and refused.get_json()["sync_state"] == "never"
        res_del_vault = client.delete(
            "/api/vaults/mem-team?lose_unsynced=1", headers=self.HEADERS, base_url=self.BASE_URL
        )
        assert res_del_vault.status_code == 200

    def test_vault_identity_endpoint(self, app_client, master_fernet):
        client, vm, store = app_client
        vm.create_vault("id-team", master_fernet=master_fernet)

        res = client.get("/api/vaults/id-team/identity", base_url=self.BASE_URL)
        assert res.status_code == 200
        data = res.get_json()
        assert data["user_name"] == "WebUser"
        assert data["role"] == "admin"

    def test_sync_endpoints(self, app_client, master_fernet, monkeypatch):
        client, vm, store = app_client
        monkeypatch.setattr("sinduk.sync_client.validate_sync_server", lambda *a, **k: {"ok": True, "error": None})
        vm.create_vault("sync-web-vault", master_fernet=master_fernet)

        # 1. Get sync config (empty by default)
        res_cfg = client.get("/api/sync/config", base_url=self.BASE_URL)
        assert res_cfg.status_code == 200
        assert "server_url" in res_cfg.get_json()

        # 2. Set sync config
        res_set = client.post(
            "/api/sync/config",
            json={"server_url": "http://127.0.0.1:58380", "token": "sinduk_tok_test123"},
            headers=self.HEADERS,
            base_url=self.BASE_URL,
        )
        assert res_set.status_code == 200
        assert res_set.get_json()["success"] is True

        # 3. Vault sync status
        res_st = client.get("/api/vaults/sync-web-vault/sync/status", base_url=self.BASE_URL)
        assert res_st.status_code == 200
        assert "local" in res_st.get_json()

    def test_sync_reports_why_it_failed_and_syncs_both_ways(self, app_client, master_fernet, monkeypatch, tmp_path):
        from sinduk import sync_client
        from sinduk.core.transport import FolderTransport

        client, vm, store = app_client
        vm.create_vault("both", master_fernet=master_fernet)

        def sync():
            return client.post("/api/vaults/both/sync", headers=self.HEADERS, base_url=self.BASE_URL)

        res = sync()
        assert res.status_code == 400 and res.get_json()["reason"] == "no_config"
        assert "No sync server" in res.get_json()["error"]

        shared = FolderTransport(str(tmp_path / "relay"))
        monkeypatch.setattr(sync_client, "resolve_server_params", lambda *a, **k: ("http://relay.test", "tok"))
        monkeypatch.setattr(sync_client, "RelayTransport", lambda *a, **k: shared)
        pull = client.post("/api/vaults/both/sync/pull", headers=self.HEADERS, base_url=self.BASE_URL).get_json()
        assert pull["reason"] == "not_found" and "isn't on the sync server yet" in pull["error"]

        assert sync().get_json()["result"] == {"pulled": False, "pushed": True}
        assert sync().get_json()["result"] == {"pulled": False, "pushed": False}

        # A viewer pulls but never tries to push
        monkeypatch.setattr(VaultManager, "can_write", lambda *a: False)
        monkeypatch.setattr(sync_client, "auto_push_vault", lambda *a: pytest.fail("viewer must not push"))
        assert sync().get_json()["success"] is True

    def test_identity_is_created_once_and_exposes_only_public_fields(self, app_client):
        client, _, _ = app_client
        os.remove(vault_mod.USER_IDENTITY_PATH)
        kwargs = {"headers": self.HEADERS, "base_url": self.BASE_URL}
        assert client.get("/api/identity", base_url=self.BASE_URL).get_json()["sinduk_id"] == ""
        blocked = client.post("/api/vaults", json={"name": "x"}, **kwargs)
        assert blocked.status_code == 400 and blocked.get_json()["reason"] == "no_identity"

        assert client.post("/api/identity", json={"user_name": " "}, **kwargs).status_code == 400
        created = client.post("/api/identity", json={"user_name": "Dana"}, **kwargs)
        assert created.status_code == 201
        assert set(created.get_json()) == {"user_id", "user_name", "sinduk_id", "safety_code"}
        assert created.get_json()["sinduk_id"].startswith("sinduk_id_")
        assert client.post("/api/identity", json={"user_name": "Eve"}, **kwargs).status_code == 409


STATIC = os.path.join(os.path.dirname(web_app.__file__), "static")
TEMPLATES = os.path.join(os.path.dirname(web_app.__file__), "templates")


def test_pages_allow_only_their_own_scripts(tmp_path):
    from sinduk.server import SyncServerDB, create_sync_server_app

    app, _ = web_app.create_app()
    relay = create_sync_server_app(SyncServerDB(str(tmp_path / "relay.db"))).test_client()
    for res in (app.test_client().get("/", base_url="http://127.0.0.1:58371"), relay.get("/admin")):
        assert res.status_code == 200
        policy = res.headers["Content-Security-Policy"]
        assert "script-src 'self';" in policy and "default-src 'none'" in policy


def test_markup_has_no_inline_scripts_or_outside_resources():
    """Both would be blocked by the policy, so the feature would silently break."""
    names = [os.path.join(TEMPLATES, n) for n in os.listdir(TEMPLATES)]
    names += [os.path.join(STATIC, n) for n in os.listdir(STATIC) if n.endswith((".js", ".css"))]
    for name in names:
        with open(name, encoding="utf-8") as f:
            text = f.read()
        assert not re.search(r"""\son(click|change|input|keydown|submit|load|error)=["']""", text), name
        assert not re.search(r"<script(?![^>]*\ssrc=)", text), name
        assert not re.search(r"""(src|href)=["']https?://|@import|url\(["']?https?://""", text), name


def test_relay_serves_only_the_admin_console_assets(tmp_path):
    from sinduk.server import SyncServerDB, create_sync_server_app
    from sinduk.server_console import ADMIN_ASSETS

    client = create_sync_server_app(SyncServerDB(str(tmp_path / "relay.db"))).test_client()
    for name in ADMIN_ASSETS:
        assert client.get(f"/admin/assets/{name}").status_code == 200, name
    for name in ("app.js", "../templates/index.html", "../../store.py"):
        assert client.get(f"/admin/assets/{name}").status_code == 404


def test_every_icon_used_exists():
    def read(*parts):
        with open(os.path.join(*parts), encoding="utf-8") as f:
            return f.read()

    known = set(re.findall(r"^  '([\w-]+)':", read(STATIC, "icons.js"), re.M))
    used = set()
    for name in ("index.html", "relay_admin.html"):
        used |= set(re.findall(r'data-icon="([\w-]+)"', read(TEMPLATES, name)))
    used |= set(re.findall(r"icon\('([\w-]+)'\)", read(STATIC, "app.js")))
    assert used and used <= known


def test_login_throttle_doubles_the_wait_and_resets_on_success():
    now = [100.0]
    throttle = web_app.LoginThrottle(clock=lambda: now[0])
    for _ in range(4):
        throttle.failed()
    assert throttle.try_after() == 0
    waits = []
    for _ in range(12):
        throttle.failed()
        waits.append(throttle.try_after())
        now[0] += waits[-1]
        assert throttle.try_after() == 0
    assert waits[:4] == [1, 2, 4, 8] and waits[-1] == throttle.MAX_WAIT
    throttle.succeeded()
    throttle.failed()
    assert throttle.try_after() == 0


def test_login_is_refused_while_throttled_even_with_the_right_password(monkeypatch):
    checked = []

    class Store:
        fernet = None

        def is_master_set(self):
            return True

        def verify_master_password(self, password):
            checked.append(password)
            return password == "right"

        def require_fernet(self, password):
            self.fernet = object()

    app = Flask(__name__)
    app.secret_key = "x"
    web_app._register_auth_login_route(app, Store())
    client = app.test_client()
    for _ in range(5):
        assert client.post("/api/auth/login", json={"password": "wrong"}).status_code == 401
    res = client.post("/api/auth/login", json={"password": "right"})
    assert res.status_code == 429 and int(res.headers["Retry-After"]) >= 1
    assert "right" not in checked


def test_sync_settings_are_saved_only_if_the_server_answers(app_client):
    from sinduk.sync_client import get_sync_config

    client, _, _ = app_client
    kwargs = {"headers": TestVaultWebApi.HEADERS, "base_url": TestVaultWebApi.BASE_URL}
    res = client.post("/api/sync/config", json={"server_url": "http://relay.example.com", "token": "t"}, **kwargs)
    assert res.status_code == 400 and "plain http" in res.get_json()["error"]
    assert get_sync_config() == {}
