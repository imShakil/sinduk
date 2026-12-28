"""Optional FIDO2/WebAuthn ES256 passkey quick-unlock helper for local `sinduk web`."""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
import secrets
import time
from pathlib import Path
from typing import Any

from cryptography.exceptions import InvalidSignature, InvalidTag
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from .private_files import ensure_private_file

_CHALLENGE_TTL_SECONDS = 120
_WRAP_AAD = b"sinduk-webauthn-wrap-v1"
_WRAP_INFO = b"sinduk-webauthn-key-v1"
_KEYRING_SERVICE = "sinduk"
_KEYRING_ACCOUNT = "webauthn_wrap_secret"
_DEFAULT_PASSKEY_LABEL = "Sinduk Passkey"


def _b64u_encode(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=")


def _b64u_decode(text: str) -> bytes:
    clean = (text or "").strip()
    pad = (-len(clean)) % 4
    if pad:
        clean += "=" * pad
    return base64.urlsafe_b64decode(clean.encode("ascii"))


def resolve_rp_id(host_header: str) -> str:
    """Extract WebAuthn Relying Party ID (hostname without port) from HTTP Host."""
    cleaned = (host_header or "").strip()
    if cleaned.startswith("["):
        end = cleaned.find("]")
        if end != -1:
            return cleaned[1:end].lower()
    return cleaned.split(":", 1)[0].lower() or "localhost"


def _get_keyring_secret(create_if_missing: bool = False) -> bytes | None:
    try:
        import keyring  # type: ignore
    except ImportError:
        return None
    try:
        existing = keyring.get_password(_KEYRING_SERVICE, _KEYRING_ACCOUNT)
        if existing:
            return _b64u_decode(existing)
        if not create_if_missing:
            return None
        new_secret = os.urandom(32)
        keyring.set_password(_KEYRING_SERVICE, _KEYRING_ACCOUNT, _b64u_encode(new_secret))
        return new_secret
    except Exception:
        return None


def _derive_wrap_key(secret_material: bytes, salt: bytes) -> bytes:
    return HKDF(
        algorithm=hashes.SHA256(),
        length=32,
        salt=salt,
        info=_WRAP_INFO,
    ).derive(secret_material)


def _validate_ec256_spki(spki_b64: str) -> ec.EllipticCurvePublicKey:
    try:
        pub = serialization.load_der_public_key(_b64u_decode(spki_b64))
    except Exception as exc:
        raise ValueError("Invalid WebAuthn SPKI public key") from exc
    if not isinstance(pub, ec.EllipticCurvePublicKey) or not isinstance(pub.curve, ec.SECP256R1):
        raise ValueError("Only ES256 (P-256) WebAuthn credentials are supported")
    return pub


def _parse_client_data(
    client_data_b64: str, expected_type: str, expected_challenge: str, expected_origin: str
) -> bytes:
    raw = _b64u_decode(client_data_b64)
    try:
        data = json.loads(raw.decode("utf-8"))
    except ValueError as exc:
        raise ValueError("Malformed clientDataJSON") from exc
    if data.get("type") != expected_type:
        raise ValueError("Unexpected WebAuthn ceremony type")
    if not hmac.compare_digest(str(data.get("challenge") or ""), expected_challenge):
        raise ValueError("WebAuthn challenge mismatch")
    actual_origin = str(data.get("origin") or "").rstrip("/")
    if expected_origin and actual_origin != expected_origin.rstrip("/"):
        raise ValueError("WebAuthn origin mismatch")
    return raw


def _parse_authenticator_data(auth_data_b64: str, rp_id: str) -> tuple[bytes, int, int]:
    raw = _b64u_decode(auth_data_b64)
    if len(raw) < 37:
        raise ValueError("Truncated authenticatorData")
    expected_rp_hash = hashlib.sha256(rp_id.encode("utf-8")).digest()
    if not hmac.compare_digest(raw[:32], expected_rp_hash):
        raise ValueError("WebAuthn rpIdHash mismatch")
    flags = raw[32]
    if not (flags & 0x01):
        raise ValueError("WebAuthn user presence check failed")
    sign_count = int.from_bytes(raw[33:37], "big")
    return raw, flags, sign_count


class WebAuthnManager:
    """Manage local ES256 WebAuthn passkeys and sealed master-key unlock blobs."""

    def __init__(self, config_dir: str | Path) -> None:
        self.config_dir = Path(config_dir)
        self.creds_path = self.config_dir / "webauthn_credentials.json"
        self.wrap_path = self.config_dir / "webauthn_wrap.bin"
        self._challenges: dict[str, tuple[str, str, float]] = {}

    def _issue_challenge(self, kind: str, rp_id: str) -> str:
        now = time.monotonic()
        expired = [c for c, (_k, _rp, exp) in self._challenges.items() if exp <= now]
        for c in expired:
            del self._challenges[c]
        challenge = _b64u_encode(secrets.token_bytes(32))
        self._challenges[challenge] = (kind, rp_id, now + _CHALLENGE_TTL_SECONDS)
        return challenge

    def _pop_challenge(self, kind: str, rp_id: str, challenge: str) -> None:
        rec = self._challenges.pop(challenge, None)
        if rec is None:
            raise ValueError("WebAuthn challenge expired or not found")
        rec_kind, rec_rp, exp = rec
        if rec_kind != kind or rec_rp != rp_id or time.monotonic() > exp:
            raise ValueError("Invalid or expired WebAuthn challenge")

    def list_credentials(self) -> list[dict[str, Any]]:
        if not self.creds_path.is_file():
            return []
        try:
            data = json.loads(self.creds_path.read_text(encoding="utf-8"))
        except ValueError:
            return []
        return list(data) if isinstance(data, list) else []

    def _save_credentials(self, creds: list[dict[str, Any]]) -> None:
        self.config_dir.mkdir(parents=True, exist_ok=True)
        self.creds_path.write_text(json.dumps(creds, indent=2), encoding="utf-8")
        ensure_private_file(str(self.creds_path))

    def has_registered_credentials(self) -> bool:
        return bool(self.list_credentials()) and self.wrap_path.is_file()

    def status(self) -> dict[str, Any]:
        creds = self.list_credentials()
        return {
            "supported": True,
            "registered": bool(creds) and self.wrap_path.is_file(),
            "count": len(creds),
            "credentials": [
                {
                    "id": c["id"],
                    "label": c.get("label") or "Passkey",
                    "rp_id": c.get("rp_id") or "",
                    "created_at": c.get("created_at"),
                }
                for c in creds
            ],
        }

    def begin_registration(self, rp_id: str, label: str = _DEFAULT_PASSKEY_LABEL) -> dict[str, Any]:
        challenge = self._issue_challenge("create", rp_id)
        exclude = [{"type": "public-key", "id": c["id"]} for c in self.list_credentials()]
        return {
            "challenge": challenge,
            "rp": {"name": "Sinduk Local Vault", "id": rp_id},
            "user": {
                "id": _b64u_encode(hashlib.sha256(rp_id.encode("utf-8")).digest()[:16]),
                "name": "sinduk-local",
                "displayName": label.strip() or "Sinduk Local Vault",
            },
            "pubKeyCredParams": [{"type": "public-key", "alg": -7}],
            "timeout": 60000,
            "attestation": "none",
            "authenticatorSelection": {
                "authenticatorAttachment": "platform",
                "userVerification": "preferred",
                "residentKey": "preferred",
            },
            "excludeCredentials": exclude,
        }

    def _seal_master_key(self, raw_fernet_key: bytes) -> None:
        salt = os.urandom(16)
        nonce = os.urandom(12)
        kr_secret = _get_keyring_secret(create_if_missing=True)
        if kr_secret is not None:
            secret_material = kr_secret
            envelope_secret = ""
        else:
            local_secret = os.urandom(32)
            secret_material = local_secret
            envelope_secret = _b64u_encode(local_secret)

        aes_key = _derive_wrap_key(secret_material, salt)
        ct = AESGCM(aes_key).encrypt(nonce, raw_fernet_key, _WRAP_AAD)
        payload: dict[str, Any] = {
            "v": 1,
            "mode": "keychain" if kr_secret is not None else "local",
            "salt": _b64u_encode(salt),
            "nonce": _b64u_encode(nonce),
            "ct": _b64u_encode(ct),
        }
        if envelope_secret:
            payload["k"] = envelope_secret
        self.config_dir.mkdir(parents=True, exist_ok=True)
        self.wrap_path.write_text(json.dumps(payload), encoding="utf-8")
        ensure_private_file(str(self.wrap_path))

    def _unseal_master_key(self) -> bytes:
        if not self.wrap_path.is_file():
            raise ValueError("Passkey unlock key wrap is missing; unlock with master password.")
        data = json.loads(self.wrap_path.read_text(encoding="utf-8"))
        salt = _b64u_decode(data["salt"])
        nonce = _b64u_decode(data["nonce"])
        ct = _b64u_decode(data["ct"])
        if data.get("mode") == "keychain":
            kr_secret = _get_keyring_secret(create_if_missing=False)
            if kr_secret is None:
                raise ValueError("OS keychain secret for Passkey unlock is unavailable.")
            secret_material = kr_secret
        else:
            secret_material = _b64u_decode(data["k"])

        aes_key = _derive_wrap_key(secret_material, salt)
        try:
            return AESGCM(aes_key).decrypt(nonce, ct, _WRAP_AAD)
        except InvalidTag as exc:
            raise ValueError("Failed to unwrap master key via Passkey.") from exc

    def clear_wrap(self) -> None:
        if self.wrap_path.is_file():
            self.wrap_path.unlink()

    def complete_registration(
        self,
        *,
        credential_id: str,
        client_data_b64: str,
        authenticator_data_b64: str,
        public_key_spki_b64: str,
        challenge: str,
        rp_id: str,
        expected_origin: str,
        raw_fernet_key: bytes,
        label: str = _DEFAULT_PASSKEY_LABEL,
    ) -> dict[str, Any]:
        self._pop_challenge("create", rp_id, challenge)
        _parse_client_data(client_data_b64, "webauthn.create", challenge, expected_origin)
        _raw_auth, _flags, sign_count = _parse_authenticator_data(authenticator_data_b64, rp_id)
        _validate_ec256_spki(public_key_spki_b64)

        creds = [c for c in self.list_credentials() if c["id"] != credential_id]
        entry = {
            "id": credential_id,
            "label": label.strip() or _DEFAULT_PASSKEY_LABEL,
            "rp_id": rp_id,
            "origin": expected_origin,
            "public_key_spki": public_key_spki_b64,
            "sign_count": sign_count,
            "created_at": int(time.time()),
        }
        creds.append(entry)
        self._save_credentials(creds)
        self._seal_master_key(raw_fernet_key)
        return entry

    def begin_authentication(self, rp_id: str) -> dict[str, Any]:
        creds = [c for c in self.list_credentials() if c.get("rp_id") == rp_id]
        if not creds or not self.wrap_path.is_file():
            raise LookupError("No passkey registered for this host.")
        challenge = self._issue_challenge("get", rp_id)
        return {
            "challenge": challenge,
            "rpId": rp_id,
            "timeout": 60000,
            "userVerification": "preferred",
            "allowCredentials": [{"type": "public-key", "id": c["id"]} for c in creds],
        }

    def complete_authentication(
        self,
        *,
        credential_id: str,
        client_data_b64: str,
        authenticator_data_b64: str,
        signature_b64: str,
        challenge: str,
        rp_id: str,
        expected_origin: str,
    ) -> bytes:
        self._pop_challenge("get", rp_id, challenge)
        creds = self.list_credentials()
        cred = next((c for c in creds if c["id"] == credential_id and c.get("rp_id") == rp_id), None)
        if cred is None:
            raise LookupError("Unknown passkey credential.")

        client_raw = _parse_client_data(client_data_b64, "webauthn.get", challenge, expected_origin)
        auth_raw, _flags, sign_count = _parse_authenticator_data(authenticator_data_b64, rp_id)

        prev_count = int(cred.get("sign_count") or 0)
        if (prev_count > 0 or sign_count > 0) and sign_count <= prev_count:
            raise ValueError("Passkey signature counter did not advance (possible cloned authenticator).")

        pub = _validate_ec256_spki(cred["public_key_spki"])
        signed_payload = auth_raw + hashlib.sha256(client_raw).digest()
        try:
            pub.verify(_b64u_decode(signature_b64), signed_payload, ec.ECDSA(hashes.SHA256()))
        except InvalidSignature as exc:
            raise ValueError("Invalid passkey signature.") from exc

        cred["sign_count"] = sign_count
        self._save_credentials(creds)
        return self._unseal_master_key()

    def remove_credential(self, credential_id: str) -> bool:
        creds = self.list_credentials()
        remaining = [c for c in creds if c["id"] != credential_id]
        if len(remaining) == len(creds):
            return False
        self._save_credentials(remaining)
        if not remaining:
            self.clear_wrap()
        return True
