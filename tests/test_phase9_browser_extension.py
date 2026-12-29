"""Tests for Phase 9 (#186-#188): Native Messaging host (sinduk-nm), browser CLI, and MV3 extension."""

from __future__ import annotations

import io
import json
import secrets
import subprocess  # nosec B404
import sys
from pathlib import Path
from unittest.mock import patch

import pytest
from click.testing import CliRunner

import sinduk.store as store_mod
from sinduk.browser_host import (
    HOST_NAME,
    BrowserHost,
    match_tab_uris,
    read_native_message,
    registrable_domain,
    serve_stdio,
    write_native_message,
)
from sinduk.cli import cli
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
    monkeypatch.setattr("sinduk.browser_host.load_cached_key", lambda: None)

    master_secret = "Master-" + secrets.token_hex(8)
    monkeypatch.setenv("SINDUK_MASTER_PASSWORD", master_secret)
    monkeypatch.setattr("sinduk.store.getpass", lambda prompt="": master_secret)

    store = store_mod.SecretStore(db_path=str(cfg / "sqlite3.db"))
    store.set_master_password()
    fernet = store.require_fernet()
    identity = set_user_identity("ext-tester", master_fernet=fernet)
    return {
        "cfg": cfg,
        "store": store,
        "fernet": fernet,
        "identity": identity,
        "master": master_secret,
    }


def test_domain_matching_and_downgrade_protection():
    assert registrable_domain("login.example.com") == "example.com"
    assert registrable_domain("auth.portal.co.uk") == "portal.co.uk"
    assert registrable_domain("127.0.0.1") == "127.0.0.1"

    assert match_tab_uris("https://app.example.com/login", ["https://app.example.com"]) == "exact"
    assert match_tab_uris("https://sub.example.com/login", ["https://example.com"]) == "domain"
    assert match_tab_uris("https://evil.co.uk", ["https://app.co.uk"]) is None

    # Refuse https:// -> http:// downgrade
    assert match_tab_uris("http://app.example.com/login", ["https://app.example.com"]) is None
    assert match_tab_uris("chrome://settings", ["https://example.com"]) is None


def test_native_messaging_stdio_framing_and_idle_lock(isolated_env):
    now = [100.0]
    host = BrowserHost(idle_timeout_seconds=60, clock=lambda: now[0])

    # Locked initially
    assert host.handle_request({"action": "status"})["unlocked"] is False
    assert host.handle_request({"action": "list_items"})["ok"] is False

    # Wrong password rejected
    bad = host.handle_request({"action": "unlock", "password": "wrong-" + secrets.token_hex(4)})
    assert bad["ok"] is False

    # Unlock via stdio loop
    in_buf = io.BytesIO()
    write_native_message(in_buf, {"action": "unlock", "request_id": 1, "password": isolated_env["master"]})
    write_native_message(in_buf, {"action": "generate_password", "request_id": 2, "passphrase": True, "words": 4})
    in_buf.seek(0)
    out_buf = io.BytesIO()
    assert serve_stdio(host=host, stdin=in_buf, stdout=out_buf) == 0

    out_buf.seek(0)
    r1 = read_native_message(out_buf)
    r2 = read_native_message(out_buf)
    assert r1 is not None and r1["ok"] is True and r1["unlocked"] is True
    assert r2 is not None and r2["ok"] is True and len(r2["value"].split("-")) == 4

    # Advance clock past idle timeout -> automatically locks
    now[0] += 61.0
    assert host.handle_request({"action": "status"})["unlocked"] is False


def test_browser_host_crud_totp_and_team_autopush(isolated_env):
    vm = VaultManager()
    vm.create_vault("team/app", master_fernet=isolated_env["fernet"])
    host = BrowserHost()
    assert host.handle_request({"action": "unlock", "password": isolated_env["master"]})["ok"] is True

    # 1. Save password with TOTP into Personal Store
    pw_val = "Secret-" + secrets.token_hex(6)
    save_pw = host.handle_request(
        {
            "action": "save_item",
            "vault": "personal",
            "type": "password",
            "label": "github",
            "username": "octocat",
            "password": pw_val,
            "domain": "https://github.com",
            "totp": "JBSWY3DPEHPK3PXP",
            "tags": ["dev"],
        }
    )
    assert save_pw["ok"] is True
    pw_id = save_pw["id"]

    # Match tab returns login + active 6-digit TOTP
    matched = host.handle_request({"action": "match_tab", "url": "https://gist.github.com/login"})
    assert matched["ok"] is True
    assert len(matched["matches"]) == 1
    assert matched["matches"][0]["username"] == "octocat"
    assert len(matched["matches"][0]["totp_code"]) == 6

    totp_res = host.handle_request({"action": "get_totp", "vault": "personal", "id": pw_id})
    assert totp_res["ok"] is True and len(totp_res["code"]) == 6

    # 2. Save token & SSH items manually
    tok_val = "tok_" + secrets.token_hex(8)
    with patch("sinduk.browser_host.auto_push_vault", return_value={"pushed": True, "reason": "ok"}) as mock_push:
        save_tok = host.handle_request(
            {
                "action": "save_item",
                "vault": "team/app",
                "type": "token",
                "label": "stripe-live",
                "secret": tok_val,
                "domain": "dashboard.stripe.com",
            }
        )
        assert save_tok["ok"] is True and save_tok["pushed"] is True
        mock_push.assert_called_once()

    save_ssh = host.handle_request(
        {
            "action": "save_item",
            "vault": "personal",
            "type": "ssh",
            "label": "prod-bastion",
            "ssh_user": "deploy",
            "ssh_host": "10.0.1.5",
            "ssh_port": 2222,
            "ssh_key_path": "~/.ssh/id_ed25519",
        }
    )
    assert save_ssh["ok"] is True

    # 3. Search/filter list_items
    ssh_list = host.handle_request({"action": "list_items", "item_type": "ssh", "query": "bastion"})
    assert ssh_list["ok"] is True and len(ssh_list["items"]) == 1
    assert ssh_list["items"][0]["ssh_port"] == 2222

    # 4. Update & soft-delete
    upd = host.handle_request(
        {
            "action": "update_item",
            "vault": "personal",
            "id": pw_id,
            "type": "password",
            "username": "octocat",
            "password": "New-" + pw_val,
            "domain": "https://github.com",
        }
    )
    assert upd["ok"] is True
    deleted = host.handle_request({"action": "delete_item", "vault": "personal", "id": pw_id})
    assert deleted["ok"] is True and deleted["deleted"] is True
    assert host.handle_request({"action": "match_tab", "url": "https://github.com"})["matches"] == []


def test_browser_cli_install_uninstall_and_extension_manifest(tmp_path):
    runner = CliRunner()
    manifest_dir = tmp_path / "manifests"

    # Chromium requires --extension-id
    missing_id = runner.invoke(cli, ["browser", "install-host", "--chrome", "--manifest-dir", str(manifest_dir)])
    assert missing_id.exit_code != 0

    res_chrome = runner.invoke(
        cli,
        [
            "browser",
            "install-host",
            "--chrome",
            "--extension-id",
            "abcdefghijklmnopabcdefghijklmnop",
            "--manifest-dir",
            str(manifest_dir),
        ],
    )
    assert res_chrome.exit_code == 0, res_chrome.output
    manifest_file = manifest_dir / f"{HOST_NAME}.json"
    data = json.loads(manifest_file.read_text(encoding="utf-8"))
    assert data["allowed_origins"] == ["chrome-extension://abcdefghijklmnopabcdefghijklmnop/"]
    assert data["type"] == "stdio"

    res_status = runner.invoke(cli, ["browser", "status", "--manifest-dir", str(manifest_dir)])
    assert res_status.exit_code == 0 and "installed" in res_status.output

    res_ff = runner.invoke(cli, ["browser", "install-host", "--firefox", "--manifest-dir", str(manifest_dir)])
    assert res_ff.exit_code == 0
    ff_data = json.loads(manifest_file.read_text(encoding="utf-8"))
    assert ff_data["allowed_extensions"] == ["sinduk@sinduk.dev"]

    res_un = runner.invoke(cli, ["browser", "uninstall-host", "--chrome", "--manifest-dir", str(manifest_dir)])
    assert res_un.exit_code == 0 and not manifest_file.exists()

    # Verify MV3 extension structure on disk
    ext_dir = Path(__file__).resolve().parent.parent / "extension"
    manifest = json.loads((ext_dir / "manifest.json").read_text(encoding="utf-8"))
    assert manifest["manifest_version"] == 3
    assert manifest["version"] == "3.2.0"
    assert "nativeMessaging" in manifest["permissions"]
    assert manifest["content_scripts"][0]["all_frames"] is False
    for asset in (
        "background.js",
        "content.js",
        "shared.js",
        "popup.html",
        "popup.css",
        "popup.js",
        "icons/icon128.png",
    ):
        assert (ext_dir / asset).is_file(), f"Missing extension asset: {asset}"

    # Ensure Web UI URL defaults consistently point to DEFAULT_WEB_PORT (58371)
    for ui_file in ("shared.js", "popup.html", "popup.js"):
        txt = (ext_dir / ui_file).read_text(encoding="utf-8")
        assert "127.0.0.1:58371" in txt
        assert "127.0.0.1:5000" not in txt

    # Unlock state lives in the host process: background owns one connection and the popup routes through it.
    scripts = {n: (ext_dir / n).read_text(encoding="utf-8") for n in ("shared.js", "background.js", "popup.js")}
    assert "chrome.runtime.connectNative(" in scripts["background.js"]
    assert all("chrome.runtime.sendNativeMessage(" not in txt for txt in scripts.values())
    assert "connectNative(" not in scripts["popup.js"]
    assert "sinduk browser install-host --firefox" in scripts["popup.js"]

    # Verify extension packager builds clean Chrome (no Gecko keys) & Firefox zips
    import importlib.util
    import zipfile

    pkg_spec = importlib.util.spec_from_file_location(
        "package_extension", ext_dir.parent / "scripts" / "package_extension.py"
    )
    assert pkg_spec is not None and pkg_spec.loader is not None
    pkg_mod = importlib.util.module_from_spec(pkg_spec)
    sys.modules["package_extension"] = pkg_mod
    pkg_spec.loader.exec_module(pkg_mod)

    out_dir = tmp_path / "dist"
    chrome_zip = pkg_mod.package_extension("chrome", extension_dir=ext_dir, output_dir=out_dir)
    firefox_zip = pkg_mod.package_extension("firefox", extension_dir=ext_dir, output_dir=out_dir)
    assert chrome_zip.is_file() and firefox_zip.is_file()

    with zipfile.ZipFile(chrome_zip) as zf:
        c_manifest = json.loads(zf.read("manifest.json").decode("utf-8"))
        assert "browser_specific_settings" not in c_manifest
        assert "key" not in c_manifest
        assert c_manifest["background"] == {"service_worker": "background.js"}
        assert "icons/icon128.png" in zf.namelist()
        assert "logo.svg" not in zf.namelist()

    with zipfile.ZipFile(firefox_zip) as zf:
        f_manifest = json.loads(zf.read("manifest.json").decode("utf-8"))
        gecko = f_manifest["browser_specific_settings"]["gecko"]
        assert gecko["data_collection_permissions"] == {"required": ["none"]}
        # Firefox does not support background.service_worker; shared.js must load first.
        assert f_manifest["background"] == {"scripts": ["shared.js", "background.js"]}


def test_start_web_ui_action(tmp_path, monkeypatch):
    import socket

    from sinduk.browser_host import _is_tcp_port_open
    from sinduk.commands import web as web_cmd

    # 0. Real TCP loopback probe (bound socket -> True, closed ephemeral port -> False)
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as srv:
        srv.bind(("127.0.0.1", 0))
        srv.listen(1)
        open_port = srv.getsockname()[1]
        assert _is_tcp_port_open("127.0.0.1", open_port) is True
    assert _is_tcp_port_open("127.0.0.1", open_port) is False

    host = BrowserHost()

    # 1. External / non-loopback URL never spawns a local process
    ext_res = host.handle_request({"action": "start_web_ui", "url": "https://vault.example.com"})
    assert ext_res["ok"] is True
    assert ext_res["started"] is False
    assert ext_res["reason"] == "external_url"

    # 2. Already running loopback port returns immediately
    with patch("sinduk.browser_host._is_tcp_port_open", return_value=True):
        already = host.handle_request({"action": "start_web_ui", "url": "http://127.0.0.1:58371"})
        assert already["ok"] is True
        assert already["started"] is False
        assert already["running"] is True

    # 3. Missing [web] extra surfaces clear install error
    monkeypatch.setattr(web_cmd, "create_app", None)
    with patch("sinduk.browser_host._is_tcp_port_open", return_value=False):
        no_web = host.handle_request({"action": "start_web_ui"})
        assert no_web["ok"] is False
        assert "sinduk[web]" in no_web["error"]

    # 4. When not running and [web] installed, spawns daemon & waits until port opens
    monkeypatch.setattr(web_cmd, "create_app", lambda: None)
    monkeypatch.setattr(web_cmd, "WEB_STATE_DIR", str(tmp_path))
    monkeypatch.setattr(web_cmd, "WEB_PID_PATH", str(tmp_path / "webui.pid"))
    monkeypatch.setattr(web_cmd, "WEB_STATE_PATH", str(tmp_path / "webui_state.json"))
    monkeypatch.setattr(web_cmd, "WEB_LOG_PATH", str(tmp_path / "webui.log"))

    class _FakeProc:
        pid = 4242

        @staticmethod
        def poll():
            return None

    calls = [0]

    def _port_sequence(_h, _p, timeout=0.25):
        calls[0] += 1
        return calls[0] >= 2

    with (
        patch("sinduk.browser_host._is_tcp_port_open", side_effect=_port_sequence),
        patch("sinduk.browser_host.subprocess.Popen", return_value=_FakeProc()) as mock_popen,
    ):
        started = host.handle_request({"action": "start_web_ui"})
        assert started["ok"] is True
        assert started["started"] is True
        assert started["running"] is True
        assert started["pid"] == 4242
        assert started["url"] == f"http://127.0.0.1:{web_cmd.WEB_DEFAULT_PORT}"
        mock_popen.assert_called_once()

    # 5. Exited-early child raises clear RuntimeError & clears state files
    class _DeadProc:
        pid = 4343

        @staticmethod
        def poll():
            return 1

    with (
        patch("sinduk.browser_host._is_tcp_port_open", return_value=False),
        patch("sinduk.browser_host.subprocess.Popen", return_value=_DeadProc()),
        patch("sinduk.browser_host.time.sleep"),
    ):
        dead_res = host.handle_request({"action": "start_web_ui"})
        assert dead_res["ok"] is False
        assert "exited early" in dead_res["error"]

    # 6. Slow-starting child that doesn't open port within 3s returns started=True, running=False
    ticks = iter([100.0, 101.0, 104.0])
    slow_host = BrowserHost(clock=lambda: next(ticks))
    with (
        patch("sinduk.browser_host._is_tcp_port_open", return_value=False),
        patch("sinduk.browser_host.subprocess.Popen", return_value=_FakeProc()),
        patch("sinduk.browser_host.time.sleep"),
    ):
        slow_res = slow_host.handle_request({"action": "start_web_ui"})
        assert slow_res["ok"] is True
        assert slow_res["started"] is True
        assert slow_res["running"] is False


def test_browser_host_generator_options():
    host = BrowserHost()

    # Alphanumeric mixed case (no special characters, avoid ambiguous)
    alnum = host.handle_request(
        {
            "action": "generate_password",
            "length": 24,
            "uppercase": True,
            "lowercase": True,
            "digits": True,
            "special": False,
            "avoid_ambiguous": True,
        }
    )
    assert alnum["ok"] is True and alnum["kind"] == "password"
    assert len(alnum["value"]) == 24
    assert alnum["value"].isalnum()
    assert not any(c in "O0oIl1|" for c in alnum["value"])

    # Passphrase with custom separator & no capitalization/digits
    phrase = host.handle_request(
        {
            "action": "generate_password",
            "passphrase": True,
            "words": 5,
            "separator": "_",
            "capitalize": False,
            "include_number": False,
        }
    )
    assert phrase["ok"] is True and phrase["kind"] == "passphrase"
    parts = phrase["value"].split("_")
    assert len(parts) == 5
    assert all(p.islower() and p.isalpha() for p in parts)


def test_phase9_modules_import_without_flask():
    code = (
        "import sys; sys.modules['flask'] = None; "
        "import sinduk.browser_host, sinduk.commands.browser, sinduk.cli; "
        "print('ok')"
    )
    proc = subprocess.run([sys.executable, "-c", code], capture_output=True, text=True, check=False)  # nosec B603
    assert proc.returncode == 0, proc.stderr
    assert "ok" in proc.stdout
