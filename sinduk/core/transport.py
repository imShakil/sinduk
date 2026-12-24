"""Unified Transport interface and local FolderTransport for sinduk."""

from __future__ import annotations

import hashlib
import os
import re
import tempfile
from typing import Protocol, runtime_checkable

_SAFE_VAULT_ID_RE = re.compile(r"^[A-Za-z0-9._-]+(?:/[A-Za-z0-9._-]+)?$")


class TransportError(Exception):
    """Base exception for transport failures."""


class TransportConflictError(TransportError):
    """Raised when a conditional write fails due to version/ETag mismatch or existing object."""


class TransportNotFoundError(TransportError):
    """Raised when a target vault or resource is not found or not accessible."""


class TransportForbiddenError(TransportError):
    """Raised when the caller lacks permission to perform the requested transport operation."""


def validate_vault_id(vault_id: str) -> str:
    """Validate that vault_id is a non-empty, path-safe identifier (UUID or slug)."""
    cleaned = (vault_id or "").strip()
    if not cleaned or not _SAFE_VAULT_ID_RE.match(cleaned) or ".." in cleaned:
        raise TransportError(f"Invalid vault_id: {vault_id!r}")
    return cleaned


@runtime_checkable
class Transport(Protocol):
    """Unified byte-level transport for encrypted vault bundles keyed by vault_id."""

    def read(self, vault_id: str) -> tuple[bytes, str] | None:
        """Read (bundle_bytes, etag) for vault_id, or None if the bundle does not exist yet."""
        ...

    def write(
        self,
        vault_id: str,
        blob: bytes,
        if_match: str | None = None,
        if_none_match: str | None = None,
    ) -> str:
        """Conditionally write bundle_bytes for vault_id and return the new ETag."""
        ...


def _sha256_etag(blob: bytes) -> str:
    """Compute a deterministic quoted-free SHA-256 ETag string for a bundle."""
    return hashlib.sha256(blob).hexdigest()


class FolderTransport:
    """Filesystem-backed Transport storing `<vault_id>.sinduk2` bundles in a shared directory."""

    def __init__(self, base_dir: str) -> None:
        self.base_dir = os.path.abspath(os.path.expanduser(base_dir))

    def _bundle_path(self, vault_id: str) -> str:
        safe_id = validate_vault_id(vault_id)
        return os.path.join(self.base_dir, f"{safe_id}.sinduk2")

    def read(self, vault_id: str) -> tuple[bytes, str] | None:
        path = self._bundle_path(vault_id)
        if not os.path.exists(path):
            return None
        with open(path, "rb") as f:
            data = f.read()
        return data, _sha256_etag(data)

    def write(
        self,
        vault_id: str,
        blob: bytes,
        if_match: str | None = None,
        if_none_match: str | None = None,
    ) -> str:
        path = self._bundle_path(vault_id)
        os.makedirs(os.path.dirname(path), exist_ok=True)  # "project/env" ids live in a subfolder

        existing_etag: str | None = None
        if os.path.exists(path):
            with open(path, "rb") as f:
                existing_etag = _sha256_etag(f.read())

        if if_none_match == "*" and existing_etag is not None:
            raise TransportConflictError(f"Vault bundle already exists for {vault_id}")

        if if_match is not None:
            if existing_etag is None or existing_etag != if_match.strip('"'):
                raise TransportConflictError(
                    f"ETag mismatch for {vault_id}: expected {if_match!r}, got {existing_etag!r}"
                )

        fd, tmp_path = tempfile.mkstemp(prefix=".sinduk-tmp-", dir=os.path.dirname(path))
        try:
            with os.fdopen(fd, "wb") as f:
                f.write(blob)
            os.replace(tmp_path, path)
        except Exception:
            if os.path.exists(tmp_path):
                os.unlink(tmp_path)
            raise

        return _sha256_etag(blob)
