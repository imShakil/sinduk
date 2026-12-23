"""S3-compatible Transport with conditional writes (requires the [s3] extra: boto3)."""

from __future__ import annotations

from typing import Any

from .core.transport import (
    TransportConflictError,
    TransportError,
    TransportForbiddenError,
    TransportNotFoundError,
    validate_vault_id,
)


def _error_code(exc: Exception) -> str:
    response = getattr(exc, "response", None)
    if isinstance(response, dict):
        err = response.get("Error", {})
        if isinstance(err, dict) and err.get("Code"):
            return str(err["Code"])
        meta = response.get("ResponseMetadata", {})
        if isinstance(meta, dict) and meta.get("HTTPStatusCode"):
            return str(meta["HTTPStatusCode"])
    return ""


class S3Transport:
    """S3-compatible bucket Transport using conditional PutObject (`IfMatch` / `IfNoneMatch`)."""

    def __init__(self, bucket: str, prefix: str = "", client: Any | None = None) -> None:
        clean_bucket = (bucket or "").strip()
        if not clean_bucket:
            raise ValueError("S3 bucket name is required")
        self.bucket = clean_bucket
        self.prefix = prefix.strip("/")
        if client is not None:
            self.client = client
        else:
            try:
                import boto3  # type: ignore
            except ImportError as exc:
                raise TransportError(
                    "boto3 is required for S3Transport. Install with: pip install 'sinduk[s3]'"
                ) from exc
            self.client = boto3.client("s3")

    def object_key(self, vault_id: str) -> str:
        """Build the S3 object key `<prefix>/<vault_id>/bundle`."""
        safe_id = validate_vault_id(vault_id)
        if self.prefix:
            return f"{self.prefix}/{safe_id}/bundle"
        return f"{safe_id}/bundle"

    def read(self, vault_id: str) -> tuple[bytes, str] | None:
        key = self.object_key(vault_id)
        try:
            resp = self.client.get_object(Bucket=self.bucket, Key=key)
        except Exception as exc:
            code = _error_code(exc)
            if code in ("NoSuchKey", "404", "NotFound"):
                return None
            if code in ("AccessDenied", "403"):
                raise TransportForbiddenError(f"S3 access denied reading {key}") from exc
            if code in ("NoSuchBucket",):
                raise TransportNotFoundError(f"S3 bucket not found: {self.bucket}") from exc
            raise TransportError(f"S3 read failed for {key}: {exc}") from exc

        blob = resp["Body"].read()
        etag = str(resp.get("ETag", "")).strip('"')
        return blob, etag

    def write(
        self,
        vault_id: str,
        blob: bytes,
        if_match: str | None = None,
        if_none_match: str | None = None,
    ) -> str:
        key = self.object_key(vault_id)
        kwargs: dict[str, Any] = {
            "Bucket": self.bucket,
            "Key": key,
            "Body": blob,
            "ContentType": "application/octet-stream",
        }
        if if_match is not None:
            kwargs["IfMatch"] = if_match.strip('"')
        if if_none_match is not None:
            kwargs["IfNoneMatch"] = if_none_match

        try:
            resp = self.client.put_object(**kwargs)
        except Exception as exc:
            code = _error_code(exc)
            if code in ("412", "PreconditionFailed", "ConditionalRequestConflict", "409"):
                raise TransportConflictError(f"S3 conditional write conflict for {key}") from exc
            if code in ("AccessDenied", "403"):
                raise TransportForbiddenError(f"S3 access denied writing {key}") from exc
            if code in ("NoSuchBucket", "404"):
                raise TransportNotFoundError(f"S3 bucket not found: {self.bucket}") from exc
            raise TransportError(f"S3 write failed for {key}: {exc}") from exc

        return str(resp.get("ETag", "")).strip('"')
