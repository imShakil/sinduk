"""Authentication helpers for Relay v2: Argon2id passwords, login throttling, and OIDC/PKCE."""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
import secrets
import threading
import time
import urllib.parse
from dataclasses import dataclass
from typing import Any

import requests  # type: ignore
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, ed25519, padding, rsa, utils
from cryptography.hazmat.primitives.kdf.argon2 import Argon2id

from .core.crypto import ARGON2_ITERATIONS, ARGON2_LANES, ARGON2_MEMORY_COST
from .log import get_logger

logger = get_logger("sinduk.server_auth")

DEFAULT_TOKEN_TTL_SECONDS = 28800  # 8 hours
DEFAULT_GOOGLE_ISSUER = "https://accounts.google.com"
DEFAULT_OIDC_SCOPES = "openid email profile"
_DUMMY_SALT = b"sinduk-dummy-salt"
_DUMMY_HASH: str | None = None
_DUMMY_LOCK = threading.Lock()


def _b64u_encode(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=")


def _b64u_decode(text: str) -> bytes:
    pad = len(text) % 4
    if pad:
        text += "=" * (4 - pad)
    return base64.urlsafe_b64decode(text.encode("ascii"))


def hash_password(
    password: str,
    iterations: int = ARGON2_ITERATIONS,
    lanes: int = ARGON2_LANES,
    memory_cost: int = ARGON2_MEMORY_COST,
    salt: bytes | None = None,
) -> str:
    """Hash a password with Argon2id into a self-describing PHC-like string."""
    if not password:
        raise ValueError("Password cannot be empty")
    salt_bytes = salt if salt is not None else os.urandom(16)
    kdf = Argon2id(salt=salt_bytes, length=32, iterations=iterations, lanes=lanes, memory_cost=memory_cost)
    dk = kdf.derive(password.encode("utf-8"))
    return f"argon2id$v=19$i={iterations}$l={lanes}$m={memory_cost}${_b64u_encode(salt_bytes)}${_b64u_encode(dk)}"


def verify_password(password: str, encoded_hash: str) -> bool:
    """Verify a password against an encoded Argon2id hash in constant time."""
    if not password or not encoded_hash:
        return False
    try:
        scheme, version, iters_s, lanes_s, mem_s, salt_b64, dk_b64 = encoded_hash.split("$")
        if scheme != "argon2id" or version != "v=19":
            return False
        iterations = int(iters_s.split("=", 1)[1])
        lanes = int(lanes_s.split("=", 1)[1])
        memory_cost = int(mem_s.split("=", 1)[1])
        salt = _b64u_decode(salt_b64)
        expected_dk = _b64u_decode(dk_b64)
        kdf = Argon2id(
            salt=salt,
            length=len(expected_dk),
            iterations=iterations,
            lanes=lanes,
            memory_cost=memory_cost,
        )
        candidate_dk = kdf.derive(password.encode("utf-8"))
        return hmac.compare_digest(candidate_dk, expected_dk)
    except Exception:
        return False


def dummy_password_verify(password: str) -> None:
    """Spend the same Argon2id time on unknown accounts to prevent timing enumeration."""
    global _DUMMY_HASH
    with _DUMMY_LOCK:
        if _DUMMY_HASH is None:
            _DUMMY_HASH = hash_password("sinduk-dummy-password-do-not-use", salt=_DUMMY_SALT)
        target = _DUMMY_HASH
    verify_password(password or "x", target)


class RelayLoginThrottle:
    """Exponential backoff per login key (e.g. IP + identifier)."""

    FREE_TRIES = 5
    MAX_WAIT = 300
    MAX_BUCKETS = 10000

    def __init__(self, clock=time.monotonic) -> None:
        self._clock = clock
        self._entries: dict[str, tuple[int, float]] = {}
        self._lock = threading.Lock()

    def try_after(self, key: str) -> int:
        now = self._clock()
        with self._lock:
            _, blocked_until = self._entries.get(key, (0, 0.0))
            return max(0, int(blocked_until - now + 0.9999)) if blocked_until > now else 0

    def failed(self, key: str) -> None:
        now = self._clock()
        with self._lock:
            if key not in self._entries and len(self._entries) >= self.MAX_BUCKETS:
                oldest = next(iter(self._entries))
                self._entries.pop(oldest, None)
            failures, _ = self._entries.get(key, (0, 0.0))
            failures += 1
            extra = failures - self.FREE_TRIES
            blocked_until = now + min(2 ** min(extra, 10), self.MAX_WAIT) if extra >= 0 else 0.0
            self._entries[key] = (failures, blocked_until)

    def succeeded(self, key: str) -> None:
        with self._lock:
            self._entries.pop(key, None)


@dataclass(frozen=True)
class AuthSettings:
    """Relay v2 authentication settings resolved from environment variables."""

    auth_modes: frozenset[str]
    token_ttl_seconds: int
    owner_email: str
    owner_name: str
    owner_password: str
    admin_emails: frozenset[str]
    public_url: str
    oidc_issuer: str
    oidc_client_id: str
    oidc_client_secret: str
    oidc_redirect_uri: str
    oidc_scopes: str

    @property
    def password_enabled(self) -> bool:
        return "password" in self.auth_modes

    @property
    def oidc_enabled(self) -> bool:
        return "oidc" in self.auth_modes and bool(self.oidc_client_id and self.oidc_client_secret)

    @property
    def oidc_provider_name(self) -> str:
        return "google" if self.oidc_issuer.rstrip("/") == DEFAULT_GOOGLE_ISSUER else "oidc"

    @property
    def oidc_provider_label(self) -> str:
        return "Sign in with Google" if self.oidc_provider_name == "google" else "Sign in with SSO"


def _parse_email_list(raw: str) -> frozenset[str]:
    return frozenset(item.strip().lower() for item in raw.split(",") if item.strip())


def auth_settings_from_env() -> AuthSettings:
    """Read Relay v2 authentication settings from environment variables."""
    raw_modes = os.environ.get("SINDUK_AUTH_MODES", "token,password,oidc")
    modes = frozenset(m.strip().lower() for m in raw_modes.split(",") if m.strip())

    raw_ttl = os.environ.get("SINDUK_TOKEN_TTL_SECONDS", "").strip()
    ttl = DEFAULT_TOKEN_TTL_SECONDS
    if raw_ttl:
        try:
            parsed_ttl = int(raw_ttl)
            if parsed_ttl >= 60:
                ttl = parsed_ttl
            else:
                logger.warning("SINDUK_TOKEN_TTL_SECONDS=%r below 60; using %s", raw_ttl, DEFAULT_TOKEN_TTL_SECONDS)
        except ValueError:
            logger.warning("Invalid SINDUK_TOKEN_TTL_SECONDS=%r; using %s", raw_ttl, DEFAULT_TOKEN_TTL_SECONDS)

    client_id = (os.environ.get("SINDUK_OIDC_CLIENT_ID") or os.environ.get("SINDUK_GOOGLE_CLIENT_ID") or "").strip()
    client_secret = (
        os.environ.get("SINDUK_OIDC_CLIENT_SECRET") or os.environ.get("SINDUK_GOOGLE_CLIENT_SECRET") or ""
    ).strip()
    issuer = (os.environ.get("SINDUK_OIDC_ISSUER") or (DEFAULT_GOOGLE_ISSUER if client_id else "")).strip().rstrip("/")
    public_url = os.environ.get("SINDUK_PUBLIC_URL", "").strip().rstrip("/")
    redirect_uri = os.environ.get("SINDUK_OIDC_REDIRECT_URI", "").strip()
    if not redirect_uri and public_url:
        redirect_uri = f"{public_url}/api/v2/auth/oidc/callback"

    return AuthSettings(
        auth_modes=modes,
        token_ttl_seconds=ttl,
        owner_email=os.environ.get("SINDUK_OWNER_EMAIL", "").strip().lower(),
        owner_name=os.environ.get("SINDUK_OWNER_NAME", "Owner").strip() or "Owner",
        owner_password=os.environ.get("SINDUK_OWNER_PASSWORD", ""),
        admin_emails=_parse_email_list(os.environ.get("SINDUK_ADMIN_EMAILS", "")),
        public_url=public_url,
        oidc_issuer=issuer,
        oidc_client_id=client_id,
        oidc_client_secret=client_secret,
        oidc_redirect_uri=redirect_uri,
        oidc_scopes=os.environ.get("SINDUK_OIDC_SCOPES", DEFAULT_OIDC_SCOPES).strip() or DEFAULT_OIDC_SCOPES,
    )


def is_safe_cli_callback(url: str) -> bool:
    """Allow CLI OAuth callbacks strictly on loopback http://127.0.0.1|localhost|[::1]:<port>/..."""
    if not url:
        return False
    parsed = urllib.parse.urlparse(url)
    if parsed.scheme != "http" or not parsed.netloc or parsed.fragment:
        return False
    if parsed.username or parsed.password:
        return False
    host = (parsed.hostname or "").lower()
    if host not in ("127.0.0.1", "localhost", "::1"):
        return False
    try:
        port = parsed.port
    except ValueError:
        return False
    return port is not None and 1 <= port <= 65535


def build_pkce_pair() -> tuple[str, str]:
    """Generate a PKCE (code_verifier, S256 code_challenge) pair."""
    verifier = secrets.token_urlsafe(48)
    digest = hashlib.sha256(verifier.encode("ascii")).digest()
    return verifier, _b64u_encode(digest)


def _int_from_b64u(val: str) -> int:
    return int.from_bytes(_b64u_decode(val), "big")


def _jwk_to_public_key(jwk: dict[str, Any]):
    kty = jwk.get("kty")
    if kty == "RSA":
        n = _int_from_b64u(jwk["n"])
        e = _int_from_b64u(jwk["e"])
        return rsa.RSAPublicNumbers(e, n).public_key()
    if kty == "EC":
        crv_map = {
            "P-256": ec.SECP256R1(),
            "P-384": ec.SECP384R1(),
            "P-521": ec.SECP521R1(),
        }
        curve = crv_map.get(jwk.get("crv", ""))
        if curve is None:
            raise ValueError(f"Unsupported EC curve: {jwk.get('crv')!r}")
        x = _int_from_b64u(jwk["x"])
        y = _int_from_b64u(jwk["y"])
        return ec.EllipticCurvePublicNumbers(x, y, curve).public_key()
    if kty == "OKP" and jwk.get("crv") == "Ed25519":
        return ed25519.Ed25519PublicKey.from_public_bytes(_b64u_decode(jwk["x"]))
    raise ValueError(f"Unsupported JWK type: {kty!r}")


def _verify_jwt_signature(signing_input: bytes, signature: bytes, alg: str, pub_key) -> None:
    if alg in ("RS256", "RS384", "RS512"):
        hash_alg = {"RS256": hashes.SHA256(), "RS384": hashes.SHA384(), "RS512": hashes.SHA512()}[alg]
        if not isinstance(pub_key, rsa.RSAPublicKey):
            raise ValueError("JWK key type mismatch for RSA signature")
        pub_key.verify(signature, signing_input, padding.PKCS1v15(), hash_alg)
        return
    if alg in ("ES256", "ES384", "ES512"):
        hash_alg, coord_len = {
            "ES256": (hashes.SHA256(), 32),
            "ES384": (hashes.SHA384(), 48),
            "ES512": (hashes.SHA512(), 66),
        }[alg]
        if not isinstance(pub_key, ec.EllipticCurvePublicKey):
            raise ValueError("JWK key type mismatch for EC signature")
        if len(signature) != 2 * coord_len:
            raise ValueError("Invalid ECDSA signature length")
        r = int.from_bytes(signature[:coord_len], "big")
        s = int.from_bytes(signature[coord_len:], "big")
        der_sig = utils.encode_dss_signature(r, s)
        pub_key.verify(der_sig, signing_input, ec.ECDSA(hash_alg))
        return
    if alg == "EdDSA":
        if not isinstance(pub_key, ed25519.Ed25519PublicKey):
            raise ValueError("JWK key type mismatch for EdDSA signature")
        pub_key.verify(signature, signing_input)
        return
    raise ValueError(f"Unsupported JWT signing algorithm: {alg!r}")


class OIDCClient:
    """Minimal OIDC Authorization Code + PKCE client backed by requests and cryptography."""

    _CACHE_TTL = 3600
    REQUIRED_ENDPOINTS: tuple[str, ...] = ("authorization_endpoint", "token_endpoint", "jwks_uri")

    def __init__(self, settings: AuthSettings, session: requests.Session | None = None) -> None:
        self.settings = settings
        self.session = session or requests.Session()
        self._lock = threading.Lock()
        self._discovery: dict[str, Any] | None = None
        self._discovery_at = 0.0
        self._jwks: list[dict[str, Any]] = []
        self._jwks_at = 0.0

    def discover(self, force_refresh: bool = False) -> dict[str, Any]:
        now = time.monotonic()
        with self._lock:
            if not force_refresh and self._discovery is not None and (now - self._discovery_at) < self._CACHE_TTL:
                return self._discovery
        url = f"{self.settings.oidc_issuer.rstrip('/')}/.well-known/openid-configuration"
        resp = self.session.get(url, timeout=10)
        resp.raise_for_status()
        doc = resp.json()
        for key in self.REQUIRED_ENDPOINTS:
            if not doc.get(key):
                raise ValueError(f"OIDC discovery document missing '{key}'")
        with self._lock:
            self._discovery = doc
            self._discovery_at = now
        return doc

    def fetch_jwks(self, force_refresh: bool = False) -> list[dict[str, Any]]:
        now = time.monotonic()
        with self._lock:
            if not force_refresh and self._jwks and (now - self._jwks_at) < self._CACHE_TTL:
                return self._jwks
        doc = self.discover(force_refresh=force_refresh)
        resp = self.session.get(doc["jwks_uri"], timeout=10)
        resp.raise_for_status()
        keys = resp.json().get("keys")
        if not isinstance(keys, list) or not keys:
            raise ValueError("OIDC JWKS response contained no keys")
        with self._lock:
            self._jwks = keys
            self._jwks_at = now
        return keys

    def build_authorization_url(self, state: str, nonce: str, code_challenge: str, redirect_uri: str) -> str:
        doc = self.discover()
        params = {
            "response_type": "code",
            "client_id": self.settings.oidc_client_id,
            "redirect_uri": redirect_uri,
            "scope": self.settings.oidc_scopes,
            "state": state,
            "nonce": nonce,
            "code_challenge": code_challenge,
            "code_challenge_method": "S256",
        }
        if self.settings.oidc_provider_name == "google":
            params["prompt"] = "select_account"
        return f"{doc['authorization_endpoint']}?{urllib.parse.urlencode(params)}"

    def exchange_code(self, code: str, code_verifier: str, redirect_uri: str) -> dict[str, Any]:
        doc = self.discover()
        resp = self.session.post(
            doc["token_endpoint"],
            data={
                "grant_type": "authorization_code",
                "code": code,
                "redirect_uri": redirect_uri,
                "client_id": self.settings.oidc_client_id,
                "client_secret": self.settings.oidc_client_secret,
                "code_verifier": code_verifier,
            },
            timeout=10,
        )
        if resp.status_code >= 400:
            raise ValueError(f"OIDC token exchange failed ({resp.status_code}): {resp.text}")
        return resp.json()

    def _select_jwk(self, kid: str | None, keys: list[dict[str, Any]]) -> dict[str, Any] | None:
        if kid:
            for item in keys:
                if item.get("kid") == kid:
                    return item
            return None
        for item in keys:
            if item.get("use", "sig") == "sig":
                return item
        return keys[0] if keys else None

    def verify_id_token(self, id_token: str, expected_nonce: str, now: int | None = None) -> dict[str, Any]:
        """Verify ID token signature, issuer, audience, expiration, and nonce."""
        claims = self.verify_signed_claims(id_token)
        self._validate_claims(claims, expected_nonce=expected_nonce, now=now)
        return claims

    def verify_signed_claims(self, id_token: str) -> dict[str, Any]:
        """The token's claims, if the issuer signed them. The claims themselves are not checked yet."""
        parts = id_token.split(".")
        if len(parts) != 3:
            raise ValueError("Malformed JWT id_token")
        header_b64, payload_b64, sig_b64 = parts
        header = json.loads(_b64u_decode(header_b64).decode("utf-8"))
        claims = json.loads(_b64u_decode(payload_b64).decode("utf-8"))
        if not isinstance(header, dict) or not isinstance(claims, dict):
            raise ValueError("Malformed JWT id_token")

        alg = header.get("alg", "")
        kid = header.get("kid")
        keys = self.fetch_jwks()
        jwk = self._select_jwk(kid, keys)
        if jwk is None:
            keys = self.fetch_jwks(force_refresh=True)
            jwk = self._select_jwk(kid, keys)
        if jwk is None:
            raise ValueError("No matching JWK found for id_token")

        pub_key = _jwk_to_public_key(jwk)
        signing_input = f"{header_b64}.{payload_b64}".encode("ascii")
        signature = _b64u_decode(sig_b64)
        try:
            _verify_jwt_signature(signing_input, signature, alg, pub_key)
        except InvalidSignature as exc:
            raise ValueError("Invalid id_token signature") from exc
        return claims

    def _validate_issuer(self, claims: dict[str, Any]) -> None:
        expected_iss = self.settings.oidc_issuer.rstrip("/")
        raw_iss = str(claims.get("iss", "")).rstrip("/")
        allowed_issuers = {expected_iss}
        if expected_iss == DEFAULT_GOOGLE_ISSUER:
            allowed_issuers.add("accounts.google.com")
        if raw_iss not in allowed_issuers:
            raise ValueError(f"Unexpected id_token issuer: {raw_iss!r}")

    def _validate_audience(self, claims: dict[str, Any]) -> None:
        aud = claims.get("aud")
        cid = self.settings.oidc_client_id
        if isinstance(aud, list):
            if cid not in aud:
                raise ValueError("id_token audience mismatch")
            if len(aud) > 1 and claims.get("azp") != cid:
                raise ValueError("id_token authorized party mismatch")
            return
        if aud != cid:
            raise ValueError("id_token audience mismatch")

    def validate_standard_claims(self, claims: dict[str, Any], now: int | None = None) -> None:
        """Check who issued the token, for whom, and that it is valid now."""
        current = int(time.time()) if now is None else now
        self._validate_issuer(claims)
        self._validate_audience(claims)

        exp = claims.get("exp")
        if exp is None or int(exp) <= current - 60:
            raise ValueError("id_token has expired")
        nbf = claims.get("nbf")
        if nbf is not None and int(nbf) > current + 60:
            raise ValueError("id_token not yet valid")

    def _validate_claims(self, claims: dict[str, Any], expected_nonce: str, now: int | None = None) -> None:
        self.validate_standard_claims(claims, now=now)
        nonce = str(claims.get("nonce", ""))
        if not expected_nonce or not hmac.compare_digest(nonce, expected_nonce):
            raise ValueError("id_token nonce mismatch")
        if not claims.get("sub"):
            raise ValueError("id_token missing subject")
