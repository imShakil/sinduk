from sinduk.web.app import create_app


def test_web_app_allows_proxy_host_and_https_origin(monkeypatch, tmp_path):
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.setenv("SINDUK_WEB_HOST", "0.0.0.0")
    monkeypatch.setenv("SINDUK_WEB_PORT", "58371")
    monkeypatch.setenv("SINDUK_WEB_ALLOWED_HOSTS", "sinduk.mhosen.com")
    monkeypatch.setenv("SINDUK_WEB_TRUST_PROXY", "1")

    app, _ = create_app()
    client = app.test_client()

    # Allowed proxied Host header
    resp = client.get("/", headers={"Host": "sinduk.mhosen.com"})
    assert resp.status_code == 200

    # Disallowed Host header is still rejected
    bad_host = client.get("/", headers={"Host": "evil.example.com"})
    assert bad_host.status_code == 403

    # POST with matching https Origin behind ProxyFix passes CSRF check (fails auth, not 403 CSRF)
    post_resp = client.post(
        "/api/secrets",
        json={},
        headers={
            "Host": "sinduk.mhosen.com",
            "Origin": "https://sinduk.mhosen.com",
            "X-Forwarded-Proto": "https",
            "X-Forwarded-Host": "sinduk.mhosen.com",
        },
    )
    assert post_resp.status_code != 403


def test_web_app_session_cookie_secure_env(monkeypatch, tmp_path):
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.delenv("SINDUK_WEB_SESSION_COOKIE_SECURE", raising=False)
    app_default, _ = create_app()
    assert app_default.config["SESSION_COOKIE_SECURE"] is False

    monkeypatch.setenv("SINDUK_WEB_SESSION_COOKIE_SECURE", "1")
    app_secure, _ = create_app()
    assert app_secure.config["SESSION_COOKIE_SECURE"] is True


def test_web_app_normalizes_allowed_host_urls_and_default_ports(monkeypatch, tmp_path):
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.setenv("SINDUK_WEB_HOST", "0.0.0.0")
    monkeypatch.setenv("SINDUK_WEB_PORT", "58371")
    monkeypatch.setenv("SINDUK_WEB_ALLOWED_HOSTS", "https://sinduk.example.com/, api.example.com:8443")
    monkeypatch.setenv("SINDUK_WEB_TRUST_PROXY", "1")

    app, _ = create_app()
    client = app.test_client()

    assert client.get("/", headers={"Host": "sinduk.example.com"}).status_code == 200
    assert client.get("/", headers={"Host": "sinduk.example.com:443"}).status_code == 200
    assert client.get("/", headers={"Host": "api.example.com:8443"}).status_code == 200
    assert client.get("/", headers={"Host": "127.0.0.1"}).status_code == 200
    assert client.get("/", headers={"Host": "api.example.com"}).status_code == 403
