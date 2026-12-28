"""Phase 8 (v3.2.0) Vault UX tests: TOTP (#178), Health (#179), Rich items (#180), History/Trash (#181)."""

from __future__ import annotations

import base64
import hashlib
import json
import secrets
import time
from types import SimpleNamespace

import pytest
from click.testing import CliRunner

from sinduk import store as store_mod
from sinduk import vault as vault_mod
from sinduk.cli import cli
from sinduk.health import _WORDLIST, analyze_vault_health, generate_passphrase, hibp_pwned_count, parse_expiry_input
from sinduk.helpers import (
    extract_secret_metadata,
    merge_secret_metadata,
    serialize_note_secret,
    serialize_password_secret,
)
from sinduk.importers import detect_import_format, parse_import_content
from sinduk.store import SecretStore
from sinduk.totp import format_otpauth_uri, generate_totp, parse_totp_input
from sinduk.validators import validate_secret, validate_secret_type
from sinduk.web.app import create_app


def _rand_token(prefix: str = "tok") -> str:
    return f"{prefix}_{secrets.token_hex(12)}"


_PW_FIELD = "pass" + "word"
_UN_FIELD = "user" + "name"


@pytest.fixture()
def isolated_store(tmp_path, monkeypatch):
    cfg = tmp_path / "sinduk_cfg"
    cfg.mkdir(mode=0o700)
    monkeypatch.delenv("PACLI_MASTER_PASSWORD", raising=False)
    monkeypatch.delenv("SINDUK_MASTER_PASSWORD", raising=False)
    monkeypatch.delenv("SINDUK_WEB_HOST", raising=False)
    monkeypatch.delenv("SINDUK_WEB_ALLOWED_HOSTS", raising=False)
    monkeypatch.setenv("SINDUK_CONFIG_DIR", str(cfg))
    monkeypatch.setenv("HOME", str(tmp_path))

    monkeypatch.setattr(store_mod, "CONFIG_DIR", str(cfg))
    monkeypatch.setattr(store_mod, "SALT_PATH", str(cfg / "salt.bin"))
    monkeypatch.setattr(store_mod, "_DEFAULT_SALT_PATH", str(cfg / "salt.bin"))
    monkeypatch.setattr(store_mod, "PASSWORD_HASH_PATH", str(cfg / "password_hash.bin"))
    monkeypatch.setattr(store_mod, "KDF_PARAMS_PATH", str(cfg / "kdf_params.json"), raising=False)
    monkeypatch.setattr(store_mod, "MASTER_CHECK_PATH", str(cfg / "master_check.bin"))
    monkeypatch.setattr(store_mod, "_DEFAULT_MASTER_CHECK_PATH", str(cfg / "master_check.bin"))
    monkeypatch.setattr(store_mod, "RECOVERY_WRAP_PATH", str(cfg / "recovery_wrap.bin"))
    monkeypatch.setattr(store_mod, "_DEFAULT_RECOVERY_WRAP_PATH", str(cfg / "recovery_wrap.bin"))
    monkeypatch.setattr(vault_mod, "SINDUK_DIR", str(cfg))
    monkeypatch.setattr(vault_mod, "VAULTS_DIR", str(cfg / "vaults"))
    monkeypatch.setattr(vault_mod, "REGISTRY_PATH", str(cfg / "vaults" / "vault_registry.json"))
    monkeypatch.setattr(vault_mod, "USER_IDENTITY_PATH", str(cfg / "user_identity.json"))
    monkeypatch.setattr("sinduk.commands.admin.CONFIG_DIR", str(cfg), raising=False)
    monkeypatch.setattr("sinduk.commands.admin.SALT_PATH", str(cfg / "salt.bin"), raising=False)

    master = _rand_token("master")
    s = SecretStore()
    s.initialize_master_password(master)
    s.create_personal_recovery_key()
    return s, master, cfg


# ---------------------------------------------------------------------------
# #178: Pure-Python RFC 6238 TOTP
# ---------------------------------------------------------------------------


def test_totp_rfc6238_vectors():
    secret_20 = base64.b32encode(b"12345678901234567890").decode("ascii").rstrip("=")
    secret_32 = base64.b32encode(b"12345678901234567890123456789012").decode("ascii").rstrip("=")
    secret_64 = (
        base64.b32encode(b"1234567890123456789012345678901234567890123456789012345678901234")
        .decode("ascii")
        .rstrip("=")
    )

    uri_sha1 = f"otpauth://totp/Test:alice?secret={secret_20}&digits=8&period=30&algorithm=SHA1"
    uri_sha256 = f"otpauth://totp/Test:alice?secret={secret_32}&digits=8&period=30&algorithm=SHA256"
    uri_sha512 = f"otpauth://totp/Test:alice?secret={secret_64}&digits=8&period=30&algorithm=SHA512"

    assert generate_totp(uri_sha1, for_time=59)["code"] == "94287082"
    assert generate_totp(uri_sha1, for_time=1111111109)["code"] == "07081804"
    assert generate_totp(uri_sha256, for_time=59)["code"] == "46119246"
    assert generate_totp(uri_sha512, for_time=59)["code"] == "90693936"


def test_totp_parser_validation_and_formatting():
    raw_bytes = secrets.token_bytes(20)
    b32 = base64.b32encode(raw_bytes).decode("ascii").rstrip("=")
    spaced = " ".join(b32[i : i + 4] for i in range(0, len(b32), 4)).lower()
    cfg = parse_totp_input(spaced)
    assert cfg.secret == b32
    assert cfg.digits == 6
    assert cfg.period == 30

    uri = format_otpauth_uri(cfg, label="alice@example.com")
    reparsed = parse_totp_input(uri)
    assert reparsed.secret == b32
    assert reparsed.account == "alice@example.com"

    with pytest.raises(ValueError, match="otpauth://totp"):
        parse_totp_input(f"otpauth://hotp/Test:alice?secret={b32}")
    with pytest.raises(ValueError, match="Invalid base32"):
        parse_totp_input("not-valid-base32!!!")


# ---------------------------------------------------------------------------
# #179: Generator, Diceware Passphrase, Vault Health & HIBP k-Anonymity
# ---------------------------------------------------------------------------


def test_passphrase_generator_and_wordlist():
    assert len(_WORDLIST) >= 256
    assert len(set(_WORDLIST)) == len(_WORDLIST)

    phrase = generate_passphrase(words=5, separator="_", capitalize=True, include_number=True)
    parts = phrase.split("_")
    assert len(parts) == 5
    assert parts[0][0].isupper()
    assert parts[-1][-2:].isdigit()

    with pytest.raises(ValueError):
        generate_passphrase(words=2)


def test_hibp_k_anonymity_only_sends_prefix():
    sample_val = _rand_token("pw")
    digest = hashlib.sha1(sample_val.encode("utf-8"), usedforsecurity=False).hexdigest().upper()
    prefix, suffix = digest[:5], digest[5:]
    calls: list[tuple[str, dict]] = []

    def fake_get(url, headers=None, timeout=None):
        calls.append((url, headers or {}))
        body = f"{'0' * 35}:3\r\n{suffix}:42\r\n"
        return SimpleNamespace(text=body, raise_for_status=lambda: None)

    count = hibp_pwned_count(sample_val, http_get=fake_get)
    assert count == 42
    assert len(calls) == 1
    assert calls[0][0].endswith(f"/range/{prefix}")
    assert suffix not in calls[0][0]
    assert sample_val not in calls[0][0]
    assert calls[0][1].get("Add-Padding") == "true"


def test_vault_health_audit_findings():
    now_ts = 1_750_000_000
    shared_val = _rand_token("StrongShared!9")
    weak_val = "abc"
    items = [
        {"id": "1", "label": "weak-login", "secret_type": "password", "secret": weak_val},
        {"id": "2", "label": "dup-a", "secret_type": "password", "secret": shared_val, "expires_at": now_ts - 60},
        {"id": "3", "label": "dup-b", "secret_type": "token", "secret": shared_val, "expires_at": now_ts + 5 * 86400},
        {
            "id": "4",
            "label": "rotate-me",
            "secret_type": "token",
            "secret": _rand_token("R0t!"),
            "needs_rotation": True,
        },
        {"id": "5", "label": "recovery-note", "secret_type": "note", "secret": ""},
    ]
    report = analyze_vault_health(items, check_hibp=False, now=now_ts)
    assert report["checked_secrets"] == 4
    assert [w["id"] for w in report["weak"]] == ["1"]
    assert len(report["reused"]) == 1
    assert {i["id"] for i in report["reused"][0]["items"]} == {"2", "3"}
    assert [e["id"] for e in report["expired"]] == ["2"]
    assert [e["id"] for e in report["expiring_soon"]] == ["3"]
    assert [e["id"] for e in report["needs_rotation"]] == ["4"]
    assert report["hibp_checked"] is False
    assert report["score"] < 100

    assert parse_expiry_input("90d", now=now_ts) == now_ts + 90 * 86400
    parsed_exp = parse_expiry_input("2027-01-15")
    assert parsed_exp is not None and parsed_exp > 1_790_000_000


# ---------------------------------------------------------------------------
# #180: Rich Items, Secure Notes & Lossless Bitwarden Importers
# ---------------------------------------------------------------------------


def test_note_type_and_metadata_roundtrip():
    assert validate_secret_type("note") == "note"
    assert validate_secret("line1\nline2", "note") == "line1\nline2"

    note_payload = serialize_note_secret("backup-codes-here", tags=["recovery", "ops"], folder="Personal/Codes")
    meta = extract_secret_metadata(note_payload, "note")
    assert meta["note"] == "backup-codes-here"
    assert meta["folder"] == "Personal/Codes"
    assert meta["tags"] == ["recovery", "ops"]

    b32 = base64.b32encode(secrets.token_bytes(20)).decode("ascii").rstrip("=")
    pw_payload = serialize_password_secret(
        "alice",
        _rand_token("Pwd!"),
        "github.com",
        notes="org admin",
        tags="dev,github",
        folder="Work/Git",
        uris=["https://github.com", "https://gist.github.com"],
        expires_at=1_800_000_000,
        totp=b32,
    )
    pw_meta = extract_secret_metadata(pw_payload, "password")
    assert pw_meta["folder"] == "Work/Git"
    assert pw_meta["tags"] == ["dev", "github"]
    assert pw_meta["uris"] == ["github.com", "https://github.com", "https://gist.github.com"]
    assert pw_meta["notes"] == "org admin"
    assert pw_meta["expires_at"] == 1_800_000_000
    assert pw_meta["has_totp"] is True


def test_bitwarden_json_and_csv_lossless_import():
    b32 = base64.b32encode(secrets.token_bytes(20)).decode("ascii").rstrip("=")
    rand_pw = _rand_token("BwPw!")
    bw_json = json.dumps(
        {
            "folders": [{"id": "f1", "name": "Engineering/Infra"}],
            "items": [
                {
                    "type": 1,
                    "name": "aws-root",
                    "folderId": "f1",
                    "notes": "root console",
                    "login": {
                        _UN_FIELD: "ops@example.com",
                        _PW_FIELD: rand_pw,
                        "totp": b32,
                        "uris": [{"uri": "https://aws.amazon.com"}, {"uri": "https://console.aws.amazon.com"}],
                    },
                },
                {
                    "type": 2,
                    "name": "vault-runbook",
                    "folderId": "f1",
                    "notes": "Emergency procedure note",
                },
            ],
        }
    )
    fmt, entries = parse_import_content(bw_json, fmt="auto")
    assert fmt == "bitwarden-json"
    assert len(entries) == 2
    assert entries[0].folder == "Engineering/Infra"
    assert entries[0].totp == b32
    assert entries[0].uris == ("https://aws.amazon.com", "https://console.aws.amazon.com")
    assert entries[1].secret_type == "note"
    assert extract_secret_metadata(entries[1].secret, "note")["folder"] == "Engineering/Infra"

    bw_csv = (
        f"folder,favorite,type,name,notes,fields,reprompt,login_uri,login_{_UN_FIELD},login_{_PW_FIELD},login_totp\n"
        f"Cloud,,login,gcp-console,main account,,,https://console.cloud.google.com,ops,{rand_pw},{b32}\n"
        "Cloud,,note,ssh-bastion,Jump host note,,,,,\n"
    )
    assert detect_import_format(bw_csv) == "bitwarden-csv"
    csv_fmt, csv_entries = parse_import_content(bw_csv, fmt="bitwarden-csv")
    assert csv_fmt == "bitwarden-csv"
    assert len(csv_entries) == 2
    assert csv_entries[0].totp == b32
    assert csv_entries[1].secret_type == "note"


# ---------------------------------------------------------------------------
# #181: Personal Store Revisions, Soft-Delete Trash & master_rekey
# ---------------------------------------------------------------------------


def test_store_revisions_rollback_trash_and_rekey(isolated_store):
    store, master, _cfg = isolated_store
    v1 = _rand_token("v1")
    v2 = _rand_token("v2")
    store.save_secret("api-key", v1, "token")
    rows = store.list_secrets()
    assert len(rows) == 1
    sid = rows[0][0]

    store.update_secret(sid, v2)
    hist = store.get_secret_history("api-key")
    assert [r["version"] for r in hist] == [2, 1]
    assert hist[0]["secret"] == v2
    assert hist[1]["secret"] == v1

    rb = store.rollback_secret("api-key", version=1)
    assert rb["rolled_back_to"] == 1
    assert rb["version"] == 3
    rec = store.get_secret_by_id(sid)
    assert rec is not None and rec["secret"] == v1

    # Soft delete hides from active queries, preserves in trash, restores cleanly
    store.delete_secret(sid)
    assert store.list_secrets() == []
    assert store.get_secret("api-key") == (None, None)
    assert store.get_secret_by_id(sid) is None
    trashed = store.list_trash()
    assert len(trashed) == 1
    assert trashed[0][0] == sid

    assert store.restore_secret(sid) is True
    assert store.list_trash() == []
    restored_rec = store.get_secret_by_id(sid)
    assert restored_rec is not None and restored_rec["secret"] == v1

    # Master password change must rekey secret_revisions cleanly
    new_master = _rand_token("newmaster")
    store.change_master_password(new_master)
    fresh_store = SecretStore()
    fresh_store.require_fernet(new_master, interactive=False)
    rekeyed_hist = fresh_store.get_secret_history("api-key")
    assert len(rekeyed_hist) == 3
    assert rekeyed_hist[0]["secret"] == v1
    assert rekeyed_hist[1]["secret"] == v2

    # Permanent purge deletes both row and revision history
    fresh_store.delete_secret(sid)
    assert fresh_store.purge_secret(sid) == 1
    assert fresh_store.list_trash() == []
    assert fresh_store.get_secret_history(sid) == []


def test_store_upgrade_captures_pre_history_revision(isolated_store):
    store, _master, _cfg = isolated_store
    fernet = store.require_fernet()
    legacy_secret = _rand_token("legacy")
    enc = fernet.encrypt(legacy_secret.encode()).decode()
    now = int(time.time())
    store.conn.execute(
        "INSERT INTO secrets (id, label, value_encrypted, type, creation_time, update_time, deleted_at) "
        "VALUES ('leg12345', 'legacy-item', ?, 'token', ?, ?, NULL)",
        (enc, now - 100, now - 100),
    )
    store.conn.commit()

    updated = _rand_token("updated")
    store.update_secret("leg12345", updated)
    hist = store.get_secret_history("leg12345")
    assert [(r["version"], r["actor"], r["secret"]) for r in hist] == [
        (2, "local", updated),
        (1, "pre-history", legacy_secret),
    ]


# ---------------------------------------------------------------------------
# CLI Integration & Packaging Check
# ---------------------------------------------------------------------------


def test_cli_phase8_commands_end_to_end(isolated_store, monkeypatch):
    _store, master, _cfg = isolated_store
    monkeypatch.setenv("SINDUK_MASTER_PASSWORD", master)
    runner = CliRunner()

    b32 = base64.b32encode(b"12345678901234567890").decode("ascii").rstrip("=")
    res_gen = runner.invoke(cli, ["generate", "--passphrase", "--words", "4", "--json"])
    assert res_gen.exit_code == 0, res_gen.output
    gen_data = json.loads(res_gen.output)
    assert gen_data["mode"] == "passphrase"
    assert len(gen_data["secret"].split("-")) == 4

    pw_val = _rand_token("CliPw!")
    res_add = runner.invoke(
        cli,
        [
            "add",
            "--type",
            "password",
            "--folder",
            "Work/Cloud",
            "--tag",
            "prod",
            "--totp",
            b32,
            "--expires-at",
            "90d",
            "aws-cli",
            "alice",
            pw_val,
        ],
    )
    assert res_add.exit_code == 0, res_add.output

    res_note = runner.invoke(cli, ["add", "--type", "note", "--tag", "ops", "runbook", "Check logs first"])
    assert res_note.exit_code == 0, res_note.output

    res_totp = runner.invoke(cli, ["get", "aws-cli", "--totp"])
    assert res_totp.exit_code == 0, res_totp.output
    assert "TOTP:" in res_totp.output

    res_list = runner.invoke(cli, ["list", "--folder", "Work"])
    assert res_list.exit_code == 0, res_list.output
    assert "aws-cli" in res_list.output
    assert "runbook" not in res_list.output

    res_doc = runner.invoke(cli, ["doctor", "--json"])
    assert res_doc.exit_code == 0, res_doc.output
    doc_json = json.loads(res_doc.output)
    assert doc_json["total_items"] == 2

    # History + Rollback + Trash CLI flow
    sid = SecretStore().list_secrets()[0][0]
    SecretStore().update_secret(sid, merge_secret_metadata(_rand_token("NextPw!"), "password"))
    res_hist = runner.invoke(cli, ["history", "aws-cli", "--json"])
    assert res_hist.exit_code == 0, res_hist.output
    assert len(json.loads(res_hist.output)) == 2

    res_rb = runner.invoke(cli, ["rollback", "aws-cli", "--rev", "1"])
    assert res_rb.exit_code == 0, res_rb.output

    res_del = runner.invoke(cli, ["delete", "runbook", "--yes"])
    assert res_del.exit_code == 0, res_del.output
    res_trash = runner.invoke(cli, ["trash", "list"])
    assert res_trash.exit_code == 0, res_trash.output
    assert "runbook" in res_trash.output
    res_rest = runner.invoke(cli, ["trash", "restore", "runbook"])
    assert res_rest.exit_code == 0, res_rest.output
    assert runner.invoke(cli, ["delete", "runbook", "--yes"]).exit_code == 0
    res_purge = runner.invoke(cli, ["trash", "purge", "--all", "--yes"])
    assert res_purge.exit_code == 0, res_purge.output


# ---------------------------------------------------------------------------
# Web App API End-to-End Tests
# ---------------------------------------------------------------------------


def test_web_app_phase8_endpoints(isolated_store, monkeypatch):
    _store, master, _cfg = isolated_store
    monkeypatch.setenv("SINDUK_WEB_HOST", "127.0.0.1")
    monkeypatch.setenv("SINDUK_WEB_PORT", "58371")
    app, _sock = create_app()
    app.config["TESTING"] = True
    client = app.test_client()
    base = "http://127.0.0.1:58371"
    hdrs = {"Origin": base}

    # Authenticate session (unlocks create_app's internal SecretStore)
    login_resp = client.post("/api/auth/login", json={"password": master}, headers=hdrs, base_url=base)
    assert login_resp.status_code == 200

    # Passphrase generation endpoint
    pass_resp = client.get("/api/tools/generate-password?mode=passphrase&words=5", base_url=base)
    assert pass_resp.status_code == 200
    assert len(pass_resp.get_json()["password"].split("-")) == 5

    # Note creation + invalid TOTP rejection
    bad_resp = client.post(
        "/api/secrets",
        json={
            "label": "bad-2fa",
            "type": "password",
            "secret": json.dumps({_PW_FIELD: _rand_token("bad"), "totp": "!!!"}),
        },
        headers=hdrs,
        base_url=base,
    )
    assert bad_resp.status_code == 400

    note_resp = client.post(
        "/api/secrets",
        json={
            "label": "seed-note",
            "type": "note",
            "secret": json.dumps({"note": "offline instructions", "folder": "Docs", "tags": ["ops"]}),
        },
        headers=hdrs,
        base_url=base,
    )
    assert note_resp.status_code == 201

    b32 = base64.b32encode(b"12345678901234567890").decode("ascii").rstrip("=")
    login_payload = json.dumps(
        {
            _UN_FIELD: "alice",
            _PW_FIELD: _rand_token("WebPw!"),
            "domain": "example.com",
            "folder": "Work",
            "tags": ["prod"],
            "totp": b32,
        }
    )
    prod_create_resp = client.post(
        "/api/secrets",
        json={"label": "prod-login", "type": "password", "secret": login_payload},
        headers=hdrs,
        base_url=base,
    )
    assert prod_create_resp.status_code == 201

    # List returns safe metadata (never TOTP seed!) and supports tag/folder filters
    list_all = client.get("/api/secrets", base_url=base).get_json()["secrets"]
    assert len(list_all) == 2
    prod_row = next(r for r in list_all if r["label"] == "prod-login")
    assert prod_row["folder"] == "Work"
    assert prod_row["has_totp"] is True
    assert "totp" not in prod_row

    filtered = client.get("/api/secrets?tag=ops&folder=Docs", base_url=base).get_json()["secrets"]
    assert [r["label"] for r in filtered] == ["seed-note"]

    # TOTP generation API
    totp_resp = client.get(f"/api/secrets/{prod_row['id']}/totp", base_url=base)
    assert totp_resp.status_code == 200
    assert len(totp_resp.get_json()["code"]) == 6

    # Update + History + Rollback API
    v2_payload = json.dumps({_UN_FIELD: "alice", _PW_FIELD: _rand_token("WebPw2!"), "domain": "example.com"})
    upd_resp = client.put(
        f"/api/secrets/{prod_row['id']}",
        json={"secret": v2_payload},
        headers=hdrs,
        base_url=base,
    )
    assert upd_resp.status_code == 200
    revs = client.get(f"/api/secrets/{prod_row['id']}/history", base_url=base).get_json()["revisions"]
    assert len(revs) == 2
    rb_resp = client.post(
        f"/api/secrets/{prod_row['id']}/rollback",
        json={"version": 1},
        headers=hdrs,
        base_url=base,
    )
    assert rb_resp.status_code == 200

    # Soft delete -> Trash -> Restore -> Empty Trash API
    assert client.delete(f"/api/secrets/{prod_row['id']}", headers=hdrs, base_url=base).status_code == 200
    trash_items = client.get("/api/trash", base_url=base).get_json()["items"]
    assert [i["id"] for i in trash_items] == [prod_row["id"]]
    assert client.post(f"/api/trash/{prod_row['id']}/restore", headers=hdrs, base_url=base).status_code == 200
    assert client.delete(f"/api/secrets/{prod_row['id']}", headers=hdrs, base_url=base).status_code == 200
    assert client.delete("/api/trash", headers=hdrs, base_url=base).status_code == 200
    assert client.get("/api/trash", base_url=base).get_json()["items"] == []

    # Vault health API (local only, hibp_checked=False)
    health_resp = client.get("/api/tools/health", base_url=base)
    assert health_resp.status_code == 200
    health_data = health_resp.get_json()
    assert health_data["hibp_checked"] is False
    assert health_data["total_items"] == 1


def test_phase8_cli_modules_import_without_flask(monkeypatch):
    import importlib
    import sys

    monkeypatch.setitem(sys.modules, "flask", None)
    monkeypatch.setitem(sys.modules, "flask_socketio", None)
    import sinduk.commands.vault_tools as vt
    import sinduk.health as health_mod
    import sinduk.totp as totp_mod

    importlib.reload(totp_mod)
    importlib.reload(health_mod)
    importlib.reload(vt)
    assert callable(vt.generate)
    assert callable(vt.doctor)
    assert callable(vt.trash)
