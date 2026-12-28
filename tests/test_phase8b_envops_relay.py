"""Tests for Phase 8B (#182 EnvOps, #183 Secret Leak Scanner, #184 Relay Tokens/CIDR/Audit/Webhooks)."""

from __future__ import annotations

import hashlib
import hmac
import json
import secrets
import shutil
import sqlite3
import struct
import subprocess  # nosec B404
import sys
import time
from pathlib import Path
from unittest.mock import patch

import pytest
from click.testing import CliRunner
from flask import Flask

import sinduk.store as store_mod
from sinduk import cli as root_cli_module
from sinduk.cli import cli
from sinduk.envops import format_env_template, resolve_env_interpolation
from sinduk.scanner import build_known_secrets, parse_git_staged_additions, scan_files
from sinduk.server import SyncServerDB
from sinduk.server_v2 import register_v2_routes
from sinduk.vault import VaultManager, set_user_identity


@pytest.fixture
def isolated_env(tmp_path, monkeypatch):
    for var in (
        "PACLI_MASTER_PASSWORD",
        "SINDUK_MASTER_PASSWORD",
        "SINDUK_IDENTITY",
        "SINDUK_RECOVERY_KEY",
        "SINDUK_SYNC_SERVER",
        "SINDUK_SYNC_TOKEN",
        "SINDUK_WEBHOOK_ALLOW_HTTP",
        "SINDUK_SERVER_TRUST_PROXY",
    ):
        monkeypatch.delenv(var, raising=False)

    cfg = tmp_path / "cfg"
    cfg.mkdir(parents=True, exist_ok=True)
    vaults_dir = cfg / "vaults"
    monkeypatch.setenv("SINDUK_CONFIG_DIR", str(cfg))
    monkeypatch.setattr(store_mod, "CONFIG_DIR", str(cfg))
    monkeypatch.setattr(store_mod, "SALT_PATH", str(cfg / "salt.bin"))
    monkeypatch.setattr(store_mod, "PASSWORD_HASH_PATH", str(cfg / "password_hash.bin"))
    monkeypatch.setattr(store_mod, "MASTER_CHECK_PATH", str(cfg / "master_check.bin"))
    monkeypatch.setattr(store_mod, "RECOVERY_WRAP_PATH", str(cfg / "recovery_wrap.bin"))
    monkeypatch.setattr("sinduk.vault.SINDUK_DIR", str(cfg))
    monkeypatch.setattr("sinduk.vault.PACLI_DIR", str(cfg))
    monkeypatch.setattr("sinduk.vault.VAULTS_DIR", str(vaults_dir))
    monkeypatch.setattr("sinduk.vault.REGISTRY_PATH", str(vaults_dir / "vault_registry.json"))
    monkeypatch.setattr("sinduk.vault.USER_IDENTITY_PATH", str(cfg / "user_identity.json"))
    monkeypatch.setattr("sinduk.sync_client.SYNC_CONFIG_PATH", str(cfg / "sync_config.json"))
    monkeypatch.setattr("sinduk.keychain.load_cached_key", lambda: None)
    monkeypatch.setattr("sinduk.store.load_cached_key", lambda: None)

    master_secret = "Master-" + secrets.token_hex(8)
    monkeypatch.setenv("SINDUK_MASTER_PASSWORD", master_secret)
    monkeypatch.setattr("sinduk.store.getpass", lambda prompt="": master_secret)

    store = store_mod.SecretStore(db_path=str(cfg / "sqlite3.db"))
    store.set_master_password()
    fernet = store.require_fernet()

    identity = set_user_identity("phase8b-tester", master_fernet=fernet)
    return {
        "cfg": cfg,
        "store": store,
        "fernet": fernet,
        "identity": identity,
        "master": master_secret,
    }


def _v2_bundle(seq: int) -> bytes:
    header = json.dumps({"format": 2, "bundle_seq": seq}).encode("utf-8")
    return b"SINDUK\x02" + struct.pack(">I", len(header)) + header + b"{}"


# ---------------------------------------------------------------------------
# #182: Infisical-style EnvOps (interpolation, layering, diff --file, template, clone)
# ---------------------------------------------------------------------------


def test_interpolation_multi_hop_defaults_and_cycle_detection():
    values = {
        "DB_HOST": "db.internal",
        "DB_PORT": "5432",
        "DSN": "postgres://app@${DB_HOST}:${DB_PORT}/${DB_NAME:-appdb}",
        "SERVICE_URL": "${DSN}?sslmode=require",
    }
    resolved = resolve_env_interpolation(values)
    assert resolved["DSN"] == "postgres://app@db.internal:5432/appdb"
    assert resolved["SERVICE_URL"] == "postgres://app@db.internal:5432/appdb?sslmode=require"

    with pytest.raises(ValueError, match="Circular secret interpolation"):
        resolve_env_interpolation({"A": "${B}", "B": "${A}"})

    with pytest.raises(ValueError, match="Unresolved secret reference"):
        resolve_env_interpolation({"URI": "https://${MISSING_HOST}/api"}, strict=True)

    non_strict = resolve_env_interpolation({"URI": "https://${MISSING_HOST}/api"}, strict=False)
    assert non_strict["URI"] == "https://${MISSING_HOST}/api"


def test_sinduk_run_layering_and_interpolation(isolated_env, tmp_path):
    vm = VaultManager()
    fernet = isolated_env["fernet"]
    vm.create_project("app", envs=["base", "prod"], master_fernet=fernet)
    vm.create_vault("shared/common", master_fernet=fernet)

    fallback_file = tmp_path / ".env.defaults"
    fallback_file.write_text("LOG_LEVEL=warn\nAPP_REGION=us-east\nDB_HOST=fallback.local\n", encoding="utf-8")

    vm.save_secret("shared/common", "DB_HOST", "shared.db.internal", "token", fernet)
    vm.save_secret("app/prod", "DB_NAME", "prod_main", "token", fernet)
    vm.save_secret("app/prod", "LOG_LEVEL", "info", "token", fernet)
    vm.save_secret(
        "app/prod",
        "DATABASE_URL",
        "postgres://${DB_HOST}/${DB_NAME}?region=${APP_REGION}",
        "token",
        fernet,
    )

    out_file = tmp_path / "env_dump.json"
    py_cmd = (
        "import json, os; "
        f"open({str(out_file)!r}, 'w').write(json.dumps("
        "{k: os.environ.get(k) for k in ('LOG_LEVEL', 'APP_REGION', 'DB_HOST', 'DATABASE_URL')}))"
    )
    res = CliRunner().invoke(
        cli,
        [
            "run",
            "--project",
            "app",
            "--env",
            "prod",
            "--base-vault",
            "shared/common",
            "--fallback-env",
            str(fallback_file),
            "--clean-env",
            "--",
            sys.executable,
            "-c",
            py_cmd,
        ],
    )
    assert res.exit_code == 0, res.output
    captured = json.loads(out_file.read_text())
    assert captured["LOG_LEVEL"] == "info"  # prod overrides fallback
    assert captured["APP_REGION"] == "us-east"  # inherited from fallback
    assert captured["DB_HOST"] == "shared.db.internal"  # base-vault overrides fallback
    assert captured["DATABASE_URL"] == "postgres://shared.db.internal/prod_main?region=us-east"


def test_env_diff_file_template_and_clone(isolated_env, tmp_path):
    vm = VaultManager()
    fernet = isolated_env["fernet"]
    vm.create_project("svc", envs=["dev", "staging"], master_fernet=fernet)
    secret_a = "dev-secret-" + secrets.token_hex(6)
    secret_b = "dev-only-" + secrets.token_hex(6)
    existing_staging = "stay-staging-" + secrets.token_hex(6)

    vm.save_secret("svc/dev", "API_KEY", secret_a, "token", fernet)
    vm.save_secret("svc/dev", "NEW_FLAG", secret_b, "token", fernet)
    vm.save_secret("svc/staging", "API_KEY", existing_staging, "token", fernet)

    local_env = tmp_path / ".env"
    local_env.write_text("API_KEY=local-placeholder\nLOCAL_ONLY=1\n", encoding="utf-8")

    runner = CliRunner()
    res_diff = runner.invoke(cli, ["env", "diff", "svc", "dev", "--file", str(local_env), "--json"])
    assert res_diff.exit_code == 0, res_diff.output
    payload = json.loads(res_diff.output)
    assert payload["missing_in_b"] == ["NEW_FLAG"]
    assert payload["missing_in_a"] == ["LOCAL_ONLY"]
    assert payload["common"] == ["API_KEY"]
    assert secret_a not in res_diff.output
    assert "local-placeholder" not in res_diff.output

    tmpl_path = tmp_path / ".env.example"
    res_tmpl = runner.invoke(cli, ["env", "template", "svc", "dev", "--output", str(tmpl_path)])
    assert res_tmpl.exit_code == 0, res_tmpl.output
    tmpl_text = tmpl_path.read_text(encoding="utf-8")
    assert "API_KEY=\n" in tmpl_text
    assert "NEW_FLAG=\n" in tmpl_text
    assert secret_a not in tmpl_text
    assert "API_KEY=" in format_env_template(["API_KEY"])

    # Dry run must not mutate staging
    res_dry = runner.invoke(cli, ["env", "clone", "svc", "dev", "staging", "--dry-run"])
    assert res_dry.exit_code == 0
    assert "1 created, 0 updated, 1 skipped" in res_dry.output
    assert len(vm.list_secrets("svc/staging")) == 1

    # Clone without --overwrite creates only NEW_FLAG and leaves API_KEY unchanged
    res_clone = runner.invoke(cli, ["env", "clone", "svc", "dev", "staging"])
    assert res_clone.exit_code == 0
    assert "1 created, 0 updated, 1 skipped" in res_clone.output
    staging_map: dict[str, str] = {}
    for row in vm.list_secrets("svc/staging"):
        item = vm.get_secret_by_id("svc/staging", row[0], fernet)
        assert item is not None
        staging_map[row[1]] = str(item["secret"])
    assert staging_map["API_KEY"] == existing_staging
    assert staging_map["NEW_FLAG"] == secret_b

    # Clone with --overwrite updates API_KEY
    res_over = runner.invoke(cli, ["env", "clone", "--from", "svc/dev", "--to", "svc/staging", "--overwrite"])
    assert res_over.exit_code == 0
    staging_map2: dict[str, str] = {}
    for row in vm.list_secrets("svc/staging"):
        item = vm.get_secret_by_id("svc/staging", row[0], fernet)
        assert item is not None
        staging_map2[row[1]] = str(item["secret"])
    assert staging_map2["API_KEY"] == secret_a


# ---------------------------------------------------------------------------
# #183: Secret Leak Scanner (`sinduk scan`) + Flask-free import check
# ---------------------------------------------------------------------------


def test_secret_leak_scanner_files_and_staged_git(isolated_env, tmp_path, monkeypatch):
    store = isolated_env["store"]
    leaked_personal = "pk_personal_" + secrets.token_hex(12)
    leaked_vault = "vp_secret_" + secrets.token_hex(12)
    store.save_secret("PERSONAL_API_KEY", leaked_personal, "token")

    vm = VaultManager()
    vm.create_vault("sec-team", master_fernet=isolated_env["fernet"])
    vm.save_secret("sec-team", "TEAM_TOKEN", leaked_vault, "token", isolated_env["fernet"])

    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "config.py").write_text(f"API_KEY = {leaked_personal!r}\n", encoding="utf-8")
    (repo / "safe.txt").write_text("just normal documentation\n", encoding="utf-8")

    runner = CliRunner()
    monkeypatch.chdir(repo)

    res_scan = runner.invoke(cli, ["scan", str(repo), "--json"])
    assert res_scan.exit_code == 1
    data = json.loads(res_scan.output)
    assert data["clean"] is False
    assert any(f["label"] == "PERSONAL_API_KEY" for f in data["findings"])
    # Plaintext secrets must NEVER appear in output
    assert leaked_personal not in res_scan.output

    # Test --hook-config output
    res_hook = runner.invoke(cli, ["scan", "--hook-config"])
    assert res_hook.exit_code == 0
    assert "sinduk scan --staged" in res_hook.output

    # Test --staged against real temporary git repo
    git_exe = shutil.which("git")
    assert git_exe is not None
    subprocess.run([git_exe, "init"], cwd=repo, check=True, capture_output=True)
    subprocess.run([git_exe, "config", "user.email", "ci@example.com"], cwd=repo, check=True)
    subprocess.run([git_exe, "config", "user.name", "CI"], cwd=repo, check=True)
    (repo / "app.env").write_text(f"TEAM_SECRET={leaked_vault}\n", encoding="utf-8")
    subprocess.run([git_exe, "add", "app.env", "safe.txt"], cwd=repo, check=True)

    res_staged = runner.invoke(cli, ["scan", "--staged"])
    assert res_staged.exit_code == 1
    assert "TEAM_TOKEN" in res_staged.output
    assert leaked_vault not in res_staged.output

    # Replace staged file with safe placeholder and re-verify clean exit
    (repo / "app.env").write_text("TEAM_SECRET=changeme\n", encoding="utf-8")
    subprocess.run([git_exe, "add", "app.env"], cwd=repo, check=True)
    res_clean = runner.invoke(cli, ["scan", "--staged"])
    assert res_clean.exit_code == 0
    assert "Clean" in res_clean.output

    # Unit checks for diff parsing and .sindukignore
    diff_map = parse_git_staged_additions("diff --git a/x b/x\n+++ b/x\n@@ -0,0 +10,2 @@\n+line1\n+line2\n")
    assert diff_map["x"] == [(10, "line1"), (11, "line2")]
    known = build_known_secrets([("vault:t", "SECRET", leaked_vault, "token")])
    (repo / ".sindukignore").write_text("ignored.txt\n", encoding="utf-8")
    (repo / "ignored.txt").write_text(leaked_vault, encoding="utf-8")
    ignored_findings, _ = scan_files([repo / "ignored.txt"], known)
    assert ignored_findings == []


def test_phase8b_modules_import_without_flask():
    code = (
        "import sys; sys.modules['flask'] = None; "
        "import sinduk.envops, sinduk.scanner, sinduk.commands.env, sinduk.commands.scan, sinduk.cli; "
        "print('ok')"
    )
    proc = subprocess.run([sys.executable, "-c", code], capture_output=True, text=True, check=False)  # nosec B603
    assert proc.returncode == 0, proc.stderr
    assert "ok" in proc.stdout
    assert hasattr(root_cli_module, "cli")


# ---------------------------------------------------------------------------
# #184: Relay Tokens, CIDR Allowlists, Audit Export, Webhooks, /admin UI
# ---------------------------------------------------------------------------


def _make_relay_app(tmp_path: Path):
    db = SyncServerDB(str(tmp_path / "relay.db"))
    app = Flask(__name__)
    store = register_v2_routes(app, db)
    owner = store.bootstrap_owner("Olivia Owner", email="olivia@example.com")
    return app, db, store, owner


def test_relay_token_lifecycle_and_cidr_allowlists(tmp_path, monkeypatch):
    app, _db, store, owner = _make_relay_app(tmp_path)
    owner_tok = owner["token"]
    client = app.test_client()

    alice = store.create_principal("person", "Alice", "member", issue_token=False, email="alice@example.com")[
        "principal"
    ]
    org_adm = store.create_principal("person", "Adam Admin", "org_admin", issue_token=True, email="adam@example.com")
    adm_tok = org_adm["token"]

    # Invalid CIDR rejected cleanly
    bad_cidr = client.post(
        "/api/v2/org/tokens",
        json={"principal_id": alice["id"], "label": "bad", "allowed_cidrs": ["not-a-cidr"]},
        headers={"Authorization": f"Bearer {owner_tok}"},
    )
    assert bad_cidr.status_code == 400

    # org_admin cannot mint token for owner
    escalated = client.post(
        "/api/v2/org/tokens",
        json={"principal_id": owner["principal"]["id"], "label": "sneaky"},
        headers={"Authorization": f"Bearer {adm_tok}"},
    )
    assert escalated.status_code == 403

    # Mint CIDR-restricted token with TTL
    issued_res = client.post(
        "/api/v2/org/tokens",
        json={
            "principal_id": alice["id"],
            "label": "ci-subnet",
            "ttl_seconds": 3600,
            "allowed_cidrs": ["10.20.0.0/16"],
        },
        headers={"Authorization": f"Bearer {owner_tok}"},
    )
    assert issued_res.status_code == 201
    issued_data = issued_res.get_json()
    alice_tok = issued_data["token"]
    tok_id = issued_data["token_info"]["id"]
    assert issued_data["token_info"]["allowed_cidrs"] == ["10.20.0.0/16"]
    assert issued_data["token_info"]["status"] == "active"

    # Disallowed IP gets 403; allowed IP succeeds
    denied = client.get(
        "/api/v2/auth/verify",
        headers={"Authorization": f"Bearer {alice_tok}"},
        environ_base={"REMOTE_ADDR": "192.168.1.50"},
    )
    assert denied.status_code == 403

    allowed = client.get(
        "/api/v2/auth/verify",
        headers={"Authorization": f"Bearer {alice_tok}"},
        environ_base={"REMOTE_ADDR": "10.20.5.7"},
    )
    assert allowed.status_code == 200

    # Trusted proxy mode reads X-Forwarded-For right-most client IP safely
    monkeypatch.setenv("SINDUK_SERVER_TRUST_PROXY", "1")
    proxy_ok = client.get(
        "/api/v2/auth/verify",
        headers={"Authorization": f"Bearer {alice_tok}", "X-Forwarded-For": "1.2.3.4, 10.20.9.9"},
        environ_base={"REMOTE_ADDR": "127.0.0.1"},
    )
    assert proxy_ok.status_code == 200

    # Listing tokens never exposes token_hash or raw token string
    list_res = client.get("/api/v2/org/tokens", headers={"Authorization": f"Bearer {owner_tok}"})
    assert list_res.status_code == 200
    assert "token_hash" not in list_res.get_data(as_text=True)
    assert alice_tok not in list_res.get_data(as_text=True)

    # Revoke individual token without deactivating Alice
    rev_res = client.post(
        f"/api/v2/org/tokens/{tok_id}/revoke",
        headers={"Authorization": f"Bearer {owner_tok}"},
    )
    assert rev_res.status_code == 200
    assert rev_res.get_json()["token"]["status"] == "revoked"
    after_rev = client.get(
        "/api/v2/auth/verify",
        headers={"Authorization": f"Bearer {alice_tok}"},
        environ_base={"REMOTE_ADDR": "10.20.5.7"},
    )
    assert after_rev.status_code == 401
    alice_meta = store.get_principal(alice["id"])
    assert alice_meta is not None
    assert alice_meta["active"] is True

    # Expired token visibility and rejection
    exp_issued = store.issue_token_for_principal(alice["id"], "short-lived", ttl_seconds=1)
    exp_id = exp_issued["token_info"]["id"]
    with sqlite3.connect(str(tmp_path / "relay.db")) as conn:
        conn.execute("UPDATE tokens SET expires_at = ? WHERE id = ?", (int(time.time()) - 10, exp_id))
        conn.commit()
    exp_meta = store.get_token_by_id(exp_id)
    assert exp_meta is not None
    assert exp_meta["status"] == "expired"
    assert (
        client.get("/api/v2/auth/verify", headers={"Authorization": f"Bearer {exp_issued['token']}"}).status_code == 401
    )


def test_relay_audit_export_csv_formula_safety_and_webhooks(tmp_path, monkeypatch):
    app, _db, store, owner = _make_relay_app(tmp_path)
    owner_tok = owner["token"]
    client = app.test_client()

    # Inject formula-like string in audit detail to verify CSV neutralization
    store.log_audit("org.test", "_org", '=HYPERLINK("http://evil")', owner["principal"]["id"], detail="+SUM(1,2)")

    res_csv = client.get(
        "/api/v2/org/audit/export?format=csv&limit=50",
        headers={"Authorization": f"Bearer {owner_tok}"},
    )
    assert res_csv.status_code == 200
    assert res_csv.headers["Content-Disposition"] == 'attachment; filename="sinduk-audit-log.csv"'
    csv_text = res_csv.get_data(as_text=True)
    assert "'=HYPERLINK" in csv_text
    assert "'+SUM(1,2)" in csv_text

    res_json = client.get(
        "/api/v2/org/audit/export?format=json&limit=50",
        headers={"Authorization": f"Bearer {owner_tok}"},
    )
    assert res_json.status_code == 200
    assert len(json.loads(res_json.get_data(as_text=True))["audit"]) >= 1

    # Webhook SSRF protections
    for unsafe_url in (
        "file:///etc/passwd",
        "http://169.254.169.254/latest/meta-data/",
        "https://user:pass@hooks.example.com/wh",
        "http://external-plain.example.com/wh",
    ):
        bad_wh = client.post(
            "/api/v2/org/webhooks",
            json={"url": unsafe_url, "events": ["bundle.pushed"]},
            headers={"Authorization": f"Bearer {owner_tok}"},
        )
        assert bad_wh.status_code == 400, f"Expected 400 for {unsafe_url}"

    # Create valid HTTPS webhook with HMAC signing secret
    signing_secret = "whsec_" + secrets.token_hex(8)
    wh_res = client.post(
        "/api/v2/org/webhooks",
        json={
            "url": "https://hooks.example.test/sinduk",
            "events": ["bundle.pushed", "request.created", "principal.offboarded"],
            "signing_secret": signing_secret,
        },
        headers={"Authorization": f"Bearer {owner_tok}"},
    )
    assert wh_res.status_code == 201
    hook = wh_res.get_json()["webhook"]
    assert hook["has_signing_secret"] is True

    # GET webhooks never leaks signing_secret
    wh_list = client.get("/api/v2/org/webhooks", headers={"Authorization": f"Bearer {owner_tok}"})
    assert signing_secret not in wh_list.get_data(as_text=True)

    delivered: list[dict] = []

    def _fake_post(url, data=None, headers=None, timeout=None, allow_redirects=None):
        delivered.append({"url": url, "data": data, "headers": dict(headers or {}), "allow_redirects": allow_redirects})

    monkeypatch.setattr("sinduk.server_v2.requests.post", _fake_post)

    # Trigger bundle.pushed
    put_res = client.put(
        "/api/v2/vaults/app%2Fprod/bundle",
        data=_v2_bundle(1),
        headers={"Authorization": f"Bearer {owner_tok}", "If-None-Match": "*"},
    )
    assert put_res.status_code == 200
    assert len(delivered) == 1
    assert delivered[0]["allow_redirects"] is False
    assert delivered[0]["headers"]["X-Sinduk-Event"] == "bundle.pushed"
    expected_sig = (
        "sha256=" + hmac.new(signing_secret.encode("utf-8"), delivered[0]["data"], hashlib.sha256).hexdigest()
    )
    assert delivered[0]["headers"]["X-Sinduk-Signature"] == expected_sig
    body_json = json.loads(delivered[0]["data"].decode("utf-8"))
    assert body_json["data"]["vault_id"] == "app/prod"
    assert "ciphertext" not in delivered[0]["data"].decode("utf-8")

    # Trigger request.created and principal.offboarded
    bob = store.create_principal("person", "Bob", "member", issue_token=False)["principal"]
    client.post(
        "/api/v2/org/requests",
        json={"vault_id": "app/prod", "action": "add_member", "subject_user_id": "sdk_bob", "subject_name": "Bob"},
        headers={"Authorization": f"Bearer {owner_tok}"},
    )
    client.post(
        f"/api/v2/org/principals/{bob['id']}/offboard", json={}, headers={"Authorization": f"Bearer {owner_tok}"}
    )
    assert [d["headers"]["X-Sinduk-Event"] for d in delivered] == [
        "bundle.pushed",
        "request.created",
        "principal.offboarded",
    ]

    # Deleting webhook stops future deliveries & test console HTML exposes new tabs
    del_res = client.delete(f"/api/v2/org/webhooks/{hook['id']}", headers={"Authorization": f"Bearer {owner_tok}"})
    assert del_res.status_code == 200
    hooks_after = client.get("/api/v2/org/webhooks", headers={"Authorization": f"Bearer {owner_tok}"}).get_json()
    assert hooks_after["webhooks"] == []

    admin_html = client.get("/admin").get_data(as_text=True)
    assert 'data-tab="tokens"' in admin_html
    assert 'data-tab="webhooks"' in admin_html
    assert "exportAuditCsvBtn" in admin_html


def test_org_cli_tokens_audit_export_and_webhooks(tmp_path):
    app, _db, store, owner = _make_relay_app(tmp_path)
    owner_tok = owner["token"]
    alice = store.create_principal("person", "Alice", "member", issue_token=False)["principal"]
    client = app.test_client()

    class _RespProxy:
        def __init__(self, r):
            self.status_code = r.status_code
            self.text = r.get_data(as_text=True)

        def json(self):
            return json.loads(self.text)

    def _dispatch(method, url, **kwargs):
        path = "/" + url.split("://", 1)[1].split("/", 1)[1]
        if kwargs.get("params"):
            res = client.open(path, method=method, query_string=kwargs["params"], headers=kwargs.get("headers"))
        else:
            res = client.open(path, method=method, json=kwargs.get("json"), headers=kwargs.get("headers"))
        return _RespProxy(res)

    runner = CliRunner()
    with (
        patch("sinduk.commands.org.requests.get", side_effect=lambda u, **kw: _dispatch("GET", u, **kw)),
        patch("sinduk.commands.org.requests.post", side_effect=lambda u, **kw: _dispatch("POST", u, **kw)),
        patch("sinduk.commands.org.requests.delete", side_effect=lambda u, **kw: _dispatch("DELETE", u, **kw)),
    ):
        r_tok = runner.invoke(
            cli,
            [
                "org",
                "token",
                "create",
                alice["id"],
                "--label",
                "cli-ci",
                "--ttl",
                "7d",
                "--allowed-cidr",
                "10.0.0.0/8",
                "--server",
                "http://127.0.0.1:9999",
                "--token",
                owner_tok,
            ],
        )
        assert r_tok.exit_code == 0, r_tok.output
        assert "cli-ci" in r_tok.output

        r_list = runner.invoke(
            cli,
            ["org", "token", "list", "--server", "http://127.0.0.1:9999", "--token", owner_tok],
        )
        assert r_list.exit_code == 0
        assert "10.0.0.0/8" in r_list.output
        tok_id = next(t["id"] for t in store.list_tokens(alice["id"]) if t["name"] == "cli-ci")

        r_rev = runner.invoke(
            cli,
            ["org", "token", "revoke", tok_id, "--server", "http://127.0.0.1:9999", "--token", owner_tok],
        )
        assert r_rev.exit_code == 0

        out_csv = tmp_path / "audit.csv"
        r_exp = runner.invoke(
            cli,
            [
                "org",
                "audit",
                "--export",
                "csv",
                "-o",
                str(out_csv),
                "--server",
                "http://127.0.0.1:9999",
                "--token",
                owner_tok,
            ],
        )
        assert r_exp.exit_code == 0
        assert "token_label" in out_csv.read_text(encoding="utf-8")

        r_wh_create = runner.invoke(
            cli,
            [
                "org",
                "webhook",
                "create",
                "https://hooks.example.test/org",
                "--events",
                "bundle.pushed",
                "--server",
                "http://127.0.0.1:9999",
                "--token",
                owner_tok,
            ],
        )
        assert r_wh_create.exit_code == 0
        r_wh_list = runner.invoke(
            cli,
            ["org", "webhook", "list", "--server", "http://127.0.0.1:9999", "--token", owner_tok],
        )
        assert "https://hooks.example.test/org" in r_wh_list.output
        wh_id = store.list_webhooks()[0]["id"]
        r_wh_del = runner.invoke(
            cli,
            ["org", "webhook", "delete", wh_id, "--server", "http://127.0.0.1:9999", "--token", owner_tok],
        )
        assert r_wh_del.exit_code == 0
