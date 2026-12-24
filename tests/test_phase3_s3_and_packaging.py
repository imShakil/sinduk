"""Tests for Phase 3 #106 (S3Transport) and #107 (extras, sinduk-server, v1 deprecation)."""

from __future__ import annotations

import io
import json
import os
import struct
import subprocess  # nosec B404
import sys
import uuid

import pytest

from sinduk.core import Transport, TransportConflictError, TransportForbiddenError, TransportNotFoundError
from sinduk.s3_transport import S3Transport
from sinduk.sync_client import push_with_retry


class _FakeS3Error(Exception):
    def __init__(self, code: str) -> None:
        super().__init__(code)
        self.response = {"Error": {"Code": code}}


class _FakeS3Client:
    def __init__(self) -> None:
        self.objects: dict[str, tuple[bytes, str]] = {}
        self.counter = 0

    def get_object(self, Bucket: str, Key: str) -> dict:
        if Key not in self.objects:
            raise _FakeS3Error("NoSuchKey")
        data, etag = self.objects[Key]
        return {"Body": io.BytesIO(data), "ETag": f'"{etag}"'}

    def put_object(self, Bucket: str, Key: str, Body: bytes, **kwargs) -> dict:
        if Bucket == "forbidden-bucket":
            raise _FakeS3Error("AccessDenied")
        if Bucket == "missing-bucket":
            raise _FakeS3Error("NoSuchBucket")

        existing = self.objects.get(Key)
        if kwargs.get("IfNoneMatch") == "*" and existing is not None:
            raise _FakeS3Error("PreconditionFailed")
        if "IfMatch" in kwargs:
            if existing is None or existing[1] != kwargs["IfMatch"]:
                raise _FakeS3Error("PreconditionFailed")

        self.counter += 1
        new_etag = f"etag-{self.counter}"
        self.objects[Key] = (Body, new_etag)
        return {"ETag": f'"{new_etag}"'}


def _v2_blob(seq: int) -> bytes:
    header = json.dumps({"format": 2, "bundle_seq": seq}).encode("utf-8")
    return b"SINDUK\x02" + struct.pack(">I", len(header)) + header + b"{}"


def test_s3_transport_conditional_writes_and_retry():
    client = _FakeS3Client()
    transport = S3Transport(bucket="my-bucket", prefix="org/prod", client=client)
    assert isinstance(transport, Transport)

    vault_id = str(uuid.uuid4())
    assert transport.object_key(vault_id) == f"org/prod/{vault_id}/bundle"
    assert transport.read(vault_id) is None

    etag1 = transport.write(vault_id, _v2_blob(1), if_none_match="*")
    assert transport.read(vault_id) == (_v2_blob(1), etag1)

    blob2 = _v2_blob(2)
    with pytest.raises(TransportConflictError):
        transport.write(vault_id, blob2, if_none_match="*")
    with pytest.raises(TransportConflictError):
        transport.write(vault_id, blob2, if_match="wrong-etag")

    etag, attempts = push_with_retry(transport, vault_id, lambda _: blob2)
    assert attempts == 1
    assert etag != etag1

    blob3 = _v2_blob(3)
    forbidden = S3Transport(bucket="forbidden-bucket", client=client)
    with pytest.raises(TransportForbiddenError):
        forbidden.write(vault_id, blob3)

    missing = S3Transport(bucket="missing-bucket", client=client)
    with pytest.raises(TransportNotFoundError):
        missing.write(vault_id, blob3)


def test_pyproject_extras_and_base_cli_without_flask_or_boto3():
    pyproject_path = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "pyproject.toml"))
    with open(pyproject_path, "rb") as f:
        tomllib = pytest.importorskip("tomllib")  # Python 3.11+
        data = tomllib.load(f)

    base_deps = " ".join(data["project"]["dependencies"]).lower()
    assert "flask" not in base_deps
    assert "boto3" not in base_deps

    extras = data["project"]["optional-dependencies"]
    assert "web" in extras
    assert "server" in extras
    assert "s3" in extras
    assert data["project"]["scripts"]["sinduk-server"] == "sinduk.commands.server:server"

    # Verify importing sinduk.cli succeeds even when flask and boto3 are blocked
    script = (
        "import sys; "
        "sys.meta_path.insert(0, type('Blocker', (), {"
        "'find_spec': staticmethod(lambda name, *a, **kw: (_ for _ in ()).throw(ImportError(name)) "
        "if name.split('.')[0] in ('flask', 'flask_socketio', 'boto3') else None)"
        "})()); "
        "import sinduk.cli; "
        "print('OK')"
    )
    proc = subprocess.run([sys.executable, "-c", script], capture_output=True, text=True, check=True)  # nosec B603
    assert proc.stdout.strip() == "OK"
