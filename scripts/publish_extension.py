#!/usr/bin/env python3
"""Submit a packaged Sinduk extension zip to the Chrome Web Store, Firefox Add-ons or Edge Add-ons.

Each store reads its credentials from the environment. With none set the store is skipped, so releases work
before a store is configured. The stores only accept updates here: the first version is submitted by hand.
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import hmac
import json
import os
import sys
import time
import uuid
from pathlib import Path
from typing import Any, Callable

import requests
from requests.adapters import HTTPAdapter
from urllib3.util.retry import Retry

CHROME_API = "https://chromewebstore.googleapis.com"
CHROME_SCOPE = "https://www.googleapis.com/auth/chromewebstore"
GOOGLE_TOKEN_URL = "https://oauth2.googleapis.com/token"  # nosec B105
AMO_API = "https://addons.mozilla.org/api/v5/addons"
EDGE_API = "https://api.addons.microsoftedge.microsoft.com/v1/products"
FIREFOX_ADDON_ID = "sinduk@sinduk.dev"
# Google's reference uses both spellings.
IN_PROGRESS = ("IN_PROGRESS", "UPLOAD_IN_PROGRESS")

CREDENTIALS = {
    "chrome": ("CHROME_PUBLISHER_ID", "CHROME_EXTENSION_ID", "CHROME_SERVICE_ACCOUNT_KEY"),
    "firefox": ("AMO_JWT_ISSUER", "AMO_JWT_SECRET"),
    "edge": ("EDGE_PRODUCT_ID", "EDGE_CLIENT_ID", "EDGE_API_KEY"),
}

REQUEST_TIMEOUT_SECONDS = 120
POLL_INTERVAL_SECONDS = 5
POLL_TIMEOUT_SECONDS = 600


class PublishError(Exception):
    """The store refused the package or did not answer as documented."""


def make_session() -> requests.Session:
    """Retry status checks on temporary errors. Uploads and submissions (POST) are never repeated."""
    session = requests.Session()
    retry = Retry(
        total=5,
        backoff_factor=1,
        status_forcelist=(429, 502, 503, 504),
        allowed_methods=("GET",),
        raise_on_status=False,
    )
    session.mount("https://", HTTPAdapter(max_retries=retry))
    return session


def _request(session: requests.Session, method: str, url: str, step: str, **kwargs: Any) -> requests.Response:
    resp = session.request(method, url, timeout=REQUEST_TIMEOUT_SECONDS, **kwargs)
    if not resp.ok:
        raise PublishError(f"{step} failed (HTTP {resp.status_code}): {resp.text[:2000]}")
    return resp


def _poll(check: Callable[[], dict[str, Any] | None], step: str) -> dict[str, Any]:
    """Call `check` until it returns a result instead of None."""
    deadline = time.monotonic() + POLL_TIMEOUT_SECONDS
    while True:
        result = check()
        if result is not None:
            return result
        if time.monotonic() >= deadline:
            raise PublishError(f"{step} did not finish within {POLL_TIMEOUT_SECONDS} seconds")
        time.sleep(POLL_INTERVAL_SECONDS)


def _jwt(alg: str, claims: dict[str, Any], sign: Callable[[bytes], bytes]) -> str:
    def encode(raw: bytes) -> str:
        return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")

    body = ".".join(encode(json.dumps(part).encode("utf-8")) for part in ({"alg": alg, "typ": "JWT"}, claims))
    return f"{body}.{encode(sign(body.encode('ascii')))}"


def _google_access_token(session: requests.Session, service_account_json: str) -> str:
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import padding, rsa

    try:
        account = json.loads(service_account_json)
        email = account["client_email"]
        key = serialization.load_pem_private_key(account["private_key"].encode("utf-8"), password=None)
    except (ValueError, KeyError, TypeError, AttributeError):
        # `from None`: the original error could quote part of the key in the public log.
        raise PublishError("CHROME_SERVICE_ACCOUNT_KEY is not a service account JSON key") from None
    if not isinstance(key, rsa.RSAPrivateKey):
        raise PublishError("CHROME_SERVICE_ACCOUNT_KEY must hold an RSA key")
    rsa_key = key
    now = int(time.time())
    claims = {"iss": email, "scope": CHROME_SCOPE, "aud": GOOGLE_TOKEN_URL, "iat": now, "exp": now + 3600}
    assertion = _jwt("RS256", claims, lambda data: rsa_key.sign(data, padding.PKCS1v15(), hashes.SHA256()))
    grant = {"grant_type": "urn:ietf:params:oauth:grant-type:jwt-bearer", "assertion": assertion}
    return str(_request(session, "POST", GOOGLE_TOKEN_URL, "Google sign-in", data=grant).json()["access_token"])


def publish_chrome(session: requests.Session, package: Path, creds: dict[str, str]) -> str:
    token = _google_access_token(session, creds["CHROME_SERVICE_ACCOUNT_KEY"])
    headers = {"Authorization": f"Bearer {token}"}
    item = f"v2/publishers/{creds['CHROME_PUBLISHER_ID']}/items/{creds['CHROME_EXTENSION_ID']}"

    upload = _request(
        session,
        "POST",
        f"{CHROME_API}/upload/{item}:upload",
        "Chrome upload",
        headers={**headers, "Content-Type": "application/zip"},
        data=package.read_bytes(),
    ).json()
    state = upload.get("uploadState")

    def upload_state() -> dict[str, Any] | None:
        status = _request(session, "GET", f"{CHROME_API}/{item}:fetchStatus", "Chrome status", headers=headers).json()
        return None if status.get("lastAsyncUploadState") in IN_PROGRESS else status

    if state in IN_PROGRESS:
        state = _poll(upload_state, "Chrome upload").get("lastAsyncUploadState")
    if state != "SUCCEEDED":
        raise PublishError(f"Chrome upload ended as {state}")

    result = _request(session, "POST", f"{CHROME_API}/{item}:publish", "Chrome submission", headers=headers).json()
    if result.get("state") in ("REJECTED", "CANCELLED"):
        raise PublishError(f"Chrome submission ended as {result['state']}")
    return f"submitted to the Chrome Web Store ({result.get('state', 'state not reported')})"


def publish_firefox(session: requests.Session, package: Path, creds: dict[str, str]) -> str:
    def headers() -> dict[str, str]:
        # Mozilla accepts tokens for five minutes at most and wants a new jti each time.
        now = int(time.time())
        claims = {"iss": creds["AMO_JWT_ISSUER"], "jti": uuid.uuid4().hex, "iat": now, "exp": now + 240}
        secret = creds["AMO_JWT_SECRET"].encode("utf-8")
        token = _jwt("HS256", claims, lambda data: hmac.new(secret, data, hashlib.sha256).digest())
        return {"Authorization": f"JWT {token}"}

    upload = _request(
        session,
        "POST",
        f"{AMO_API}/upload/",
        "Firefox upload",
        headers=headers(),
        files={"upload": (package.name, package.read_bytes(), "application/zip")},
        data={"channel": "listed"},
    ).json()

    def validated() -> dict[str, Any] | None:
        url = f"{AMO_API}/upload/{upload['uuid']}/"
        detail = _request(session, "GET", url, "Firefox validation", headers=headers()).json()
        return detail if detail.get("processed") else None

    detail = _poll(validated, "Firefox validation")
    if not detail.get("valid"):
        messages = (detail.get("validation") or {}).get("messages") or []
        errors = [str(m.get("message")) for m in messages if m.get("type") == "error"]
        raise PublishError(f"Firefox validation failed: {'; '.join(errors) or 'no reason given'}")

    _request(
        session,
        "POST",
        f"{AMO_API}/addon/{FIREFOX_ADDON_ID}/versions/",
        "Firefox submission",
        headers=headers(),
        json={"upload": upload["uuid"]},
    )
    return "submitted to Firefox Add-ons"


def publish_edge(session: requests.Session, package: Path, creds: dict[str, str]) -> str:
    headers = {"Authorization": f"ApiKey {creds['EDGE_API_KEY']}", "X-ClientID": creds["EDGE_CLIENT_ID"]}
    submissions = f"{EDGE_API}/{creds['EDGE_PRODUCT_ID']}/submissions"

    def run(url: str, step: str, content_type: str, body: bytes) -> None:
        started = _request(
            session, "POST", url, step, headers={**headers, "Content-Type": content_type}, data=body
        ).headers.get("Location", "")
        operation = started.rstrip("/").rsplit("/", 1)[-1]
        if not operation:
            raise PublishError(f"{step} returned no operation ID")

        def finished() -> dict[str, Any] | None:
            status = _request(session, "GET", f"{url}/operations/{operation}", step, headers=headers).json()
            return None if status.get("status") == "InProgress" else status

        result = _poll(finished, step)
        if result.get("status") != "Succeeded":
            details = [result.get("errorCode"), result.get("message"), result.get("errors")]
            raise PublishError(f"{step} failed: {' - '.join(str(d) for d in details if d)}")

    run(f"{submissions}/draft/package", "Edge upload", "application/zip", package.read_bytes())
    run(submissions, "Edge submission", "text/plain", b"Automated release. Source: https://github.com/imShakil/sinduk")
    return "submitted to Edge Add-ons"


PUBLISHERS = {"chrome": publish_chrome, "firefox": publish_firefox, "edge": publish_edge}


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Submit a packaged Sinduk extension zip to a browser store.")
    parser.add_argument("store", choices=sorted(PUBLISHERS))
    parser.add_argument("package", type=Path)
    args = parser.parse_args(argv)

    creds = {name: os.environ.get(name, "").strip() for name in CREDENTIALS[args.store]}
    missing = [name for name, value in creds.items() if not value]
    if len(missing) == len(creds):
        print(f"::warning::{args.store}: skipped, this store is not set up ({', '.join(missing)})")
        return 0
    if missing:
        print(f"::error::{args.store}: missing {', '.join(missing)}")
        return 1
    if not args.package.is_file():
        print(f"::error::{args.store}: no such package: {args.package}")
        return 1

    try:
        outcome = PUBLISHERS[args.store](make_session(), args.package, creds)
    except (PublishError, requests.RequestException) as exc:
        # A workflow command ends at the first line break.
        print(f"::error::{args.store}: {' '.join(str(exc).split())}")
        return 1
    print(f"{args.package.name} {outcome}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
