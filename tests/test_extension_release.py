"""Releasing the browser extension: versions from tags, and submissions checked against a local stand-in store."""

import base64
import hashlib
import hmac
import importlib.util
import json
import sys
import threading
import zipfile
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import pytest
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa

SCRIPTS = Path(__file__).resolve().parent.parent / "scripts"


def _load(name):
    spec = importlib.util.spec_from_file_location(name, SCRIPTS / f"{name}.py")
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


packager = _load("package_extension")
publisher = _load("publish_extension")


class Store:
    """Answers "METHOD /path" with queued (status, headers, JSON) replies; the last one repeats."""

    def __init__(self):
        self.replies = {}
        self.requests = []
        store = self

        class Handler(BaseHTTPRequestHandler):
            def _answer(self):
                body = self.rfile.read(int(self.headers.get("Content-Length") or 0))
                route = f"{self.command} {self.path}"
                store.requests.append((route, dict(self.headers), body))
                queue = store.replies.get(route) or [(404, {}, {"error": "unexpected request"})]
                status, headers, payload = queue.pop(0) if len(queue) > 1 else queue[0]
                data = json.dumps(payload).encode()
                self.send_response(status)
                for key, value in {**headers, "Content-Length": str(len(data))}.items():
                    self.send_header(key, value)
                self.end_headers()
                self.wfile.write(data)

            do_GET = do_POST = _answer

            def log_message(self, *args):
                pass

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.url = f"http://127.0.0.1:{self.server.server_port}"
        threading.Thread(target=self.server.serve_forever, daemon=True).start()

    def on(self, route, *replies):
        self.replies[route] = [r if isinstance(r, tuple) else (200, {}, r) for r in replies]

    @property
    def routes(self):
        return [route for route, _, _ in self.requests]


@pytest.fixture
def store(monkeypatch):
    fake = Store()
    monkeypatch.setattr(publisher, "CHROME_API", f"{fake.url}/chrome")
    monkeypatch.setattr(publisher, "GOOGLE_TOKEN_URL", f"{fake.url}/token")
    monkeypatch.setattr(publisher, "AMO_API", f"{fake.url}/amo")
    monkeypatch.setattr(publisher, "EDGE_API", f"{fake.url}/edge")
    monkeypatch.setattr(publisher, "POLL_INTERVAL_SECONDS", 0)
    for names in publisher.CREDENTIALS.values():
        for name in names:
            monkeypatch.delenv(name, raising=False)
    yield fake
    fake.server.shutdown()
    fake.server.server_close()


@pytest.fixture
def package(tmp_path):
    return packager.package_extension("chrome", output_dir=tmp_path, version="v9.8.7")


def _decode(part):
    return base64.urlsafe_b64decode(part + "=" * (-len(part) % 4))


@pytest.mark.parametrize("tag, version", [("v3.4.0", "3.4.0"), ("3.4.0", "3.4.0"), ("v3.4.0-rc1", "3.4.0")])
def test_version_comes_from_the_release_tag(tmp_path, tag, version):
    for target in packager.SUPPORTED_TARGETS:
        built = packager.package_extension(target, output_dir=tmp_path, version=tag)
        assert built.name == f"sinduk-{target}-{version}.zip"
        with zipfile.ZipFile(built) as zf:
            assert json.loads(zf.read("manifest.json"))["version"] == version


def test_edge_package_has_no_firefox_settings(tmp_path):
    with zipfile.ZipFile(packager.package_extension("edge", output_dir=tmp_path)) as zf:
        manifest = json.loads(zf.read("manifest.json"))
    assert "browser_specific_settings" not in manifest
    assert manifest["background"] == {"service_worker": "background.js"}


@pytest.mark.parametrize("tag", ["main", "v3.4", "v3.4.0.1x", ""])
def test_other_refs_are_not_versions(tag):
    with pytest.raises(ValueError):
        packager.store_version(tag)


@pytest.mark.parametrize("name", sorted(publisher.PUBLISHERS))
def test_store_without_credentials_is_skipped_but_half_configured_fails(name, store, package, monkeypatch, capsys):
    assert publisher.main([name, str(package)]) == 0
    assert "skipped" in capsys.readouterr().out
    monkeypatch.setenv(publisher.CREDENTIALS[name][0], "value")
    assert publisher.main([name, str(package)]) == 1
    assert publisher.CREDENTIALS[name][1] in capsys.readouterr().out
    assert store.requests == []


@pytest.fixture
def chrome_key(monkeypatch):
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    pem = key.private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()
    ).decode()
    monkeypatch.setenv("CHROME_PUBLISHER_ID", "pub")
    monkeypatch.setenv("CHROME_EXTENSION_ID", "ext")
    monkeypatch.setenv("CHROME_SERVICE_ACCOUNT_KEY", json.dumps({"client_email": "ci@example.com", "private_key": pem}))
    return key


ITEM = "/chrome/v2/publishers/pub/items/ext"
CHROME_UPLOAD = "POST /chrome/upload/v2/publishers/pub/items/ext:upload"


def test_chrome_uploads_waits_and_submits(store, package, chrome_key, capsys):
    store.on("POST /token", {"access_token": "tok"})
    store.on(CHROME_UPLOAD, {"uploadState": "UPLOAD_IN_PROGRESS"})
    store.on(f"GET {ITEM}:fetchStatus", {"lastAsyncUploadState": "IN_PROGRESS"}, {"lastAsyncUploadState": "SUCCEEDED"})
    store.on(f"POST {ITEM}:publish", {"state": "PENDING_REVIEW"})

    assert publisher.main(["chrome", str(package)]) == 0
    assert "PENDING_REVIEW" in capsys.readouterr().out
    assert store.routes[-1] == f"POST {ITEM}:publish"

    from urllib.parse import parse_qs

    head, claims, signature = parse_qs(store.requests[0][2].decode())["assertion"][0].split(".")
    chrome_key.public_key().verify(_decode(signature), f"{head}.{claims}".encode(), padding.PKCS1v15(), hashes.SHA256())
    assert json.loads(_decode(claims))["iss"] == "ci@example.com"
    _, headers, body = store.requests[1]
    assert headers["Authorization"] == "Bearer tok" and body == package.read_bytes()


def test_chrome_failed_upload_is_never_submitted(store, package, chrome_key, capsys):
    store.on("POST /token", {"access_token": "tok"})
    store.on(CHROME_UPLOAD, {"uploadState": "FAILED"})
    assert publisher.main(["chrome", str(package)]) == 1
    assert "FAILED" in capsys.readouterr().out
    assert not any(route.endswith(":publish") for route in store.routes)


def test_unusable_chrome_key_is_reported_without_showing_it(store, package, chrome_key, monkeypatch, capsys):
    for bad in ("PRIVATE-not-json", json.dumps({"client_email": "a", "private_key": "PRIVATE-not-pem"})):
        monkeypatch.setenv("CHROME_SERVICE_ACCOUNT_KEY", bad)
        assert publisher.main(["chrome", str(package)]) == 1
        captured = capsys.readouterr()
        assert "CHROME_SERVICE_ACCOUNT_KEY" in captured.out and "PRIVATE" not in captured.out + captured.err


@pytest.fixture
def amo(monkeypatch):
    monkeypatch.setenv("AMO_JWT_ISSUER", "user:1:2")
    monkeypatch.setenv("AMO_JWT_SECRET", "shh")


VERSIONS = f"POST /amo/addon/{publisher.FIREFOX_ADDON_ID}/versions/"


def test_firefox_validates_then_submits(store, package, amo):
    store.on("POST /amo/upload/", (201, {}, {"uuid": "u1", "processed": False}))
    store.on("GET /amo/upload/u1/", {"processed": False}, {"processed": True, "valid": True})
    store.on(VERSIONS, (201, {}, {"id": 1}))
    assert publisher.main(["firefox", str(package)]) == 0

    assert store.routes == ["POST /amo/upload/", "GET /amo/upload/u1/", "GET /amo/upload/u1/", VERSIONS]
    assert b"listed" in store.requests[0][2] and package.read_bytes() in store.requests[0][2]
    assert json.loads(store.requests[-1][2]) == {"upload": "u1"}
    ids = set()
    for _, headers, _ in store.requests:
        head, claims, signature = headers["Authorization"].removeprefix("JWT ").split(".")
        assert _decode(signature) == hmac.new(b"shh", f"{head}.{claims}".encode(), hashlib.sha256).digest()
        decoded = json.loads(_decode(claims))
        assert decoded["iss"] == "user:1:2" and decoded["exp"] - decoded["iat"] <= 300
        ids.add(decoded["jti"])
    assert len(ids) == 4


def test_firefox_reports_why_validation_failed(store, package, amo, capsys):
    messages = [{"type": "error", "message": "Bad manifest"}, {"type": "warning", "message": "Old API"}]
    store.on("POST /amo/upload/", (201, {}, {"uuid": "u1"}))
    store.on("GET /amo/upload/u1/", {"processed": True, "valid": False, "validation": {"messages": messages}})
    assert publisher.main(["firefox", str(package)]) == 1
    out = capsys.readouterr().out
    assert "Bad manifest" in out and "Old API" not in out
    assert VERSIONS not in store.routes


@pytest.fixture
def edge(monkeypatch):
    for name, value in (("EDGE_PRODUCT_ID", "prod"), ("EDGE_CLIENT_ID", "client"), ("EDGE_API_KEY", "key")):
        monkeypatch.setenv(name, value)


def test_edge_uploads_then_submits(store, package, edge):
    store.on("POST /edge/prod/submissions/draft/package", (202, {"Location": "op1"}, {}))
    store.on(
        "GET /edge/prod/submissions/draft/package/operations/op1", {"status": "InProgress"}, {"status": "Succeeded"}
    )
    store.on("POST /edge/prod/submissions", (202, {"Location": "op2"}, {}))
    store.on("GET /edge/prod/submissions/operations/op2", {"status": "Succeeded"})
    assert publisher.main(["edge", str(package)]) == 0
    assert store.routes[-1] == "GET /edge/prod/submissions/operations/op2"
    assert store.requests[0][2] == package.read_bytes()
    assert all(h["Authorization"] == "ApiKey key" and h["X-ClientID"] == "client" for _, h, _ in store.requests)


def test_edge_refusal_and_http_errors_fail_the_job(store, package, edge, capsys):
    upload = "POST /edge/prod/submissions/draft/package"
    store.on(upload, (401, {}, {"message": "key expired"}))
    assert publisher.main(["edge", str(package)]) == 1
    assert "HTTP 401" in capsys.readouterr().out

    store.on(upload, (202, {"Location": "op1"}, {}))
    store.on("GET /edge/prod/submissions/draft/package/operations/op1", {"status": "Succeeded"})
    store.on("POST /edge/prod/submissions", (202, {"Location": "op2"}, {}))
    store.on(
        "GET /edge/prod/submissions/operations/op2",
        {"status": "Failed", "errorCode": "InProgressSubmission", "message": "In review"},
    )
    assert publisher.main(["edge", str(package)]) == 1
    assert "InProgressSubmission" in capsys.readouterr().out
