"""Multi-format secret exporters (.env, JSON, CSV, Kubernetes Secret YAML)."""

import base64
import csv
import datetime
import io
import json
import os
import re
import shlex

EXPORT_FORMATS = ("json", "csv", "env", "k8s-yaml", "tfvars")


def _safe_env_key(label: str) -> str:
    cleaned = re.sub(r"\W", "_", label.strip(), flags=re.ASCII)
    if cleaned and cleaned[0].isdigit():
        cleaned = f"_{cleaned}"
    return cleaned or "SECRET"


def _safe_k8s_key(label: str) -> str:
    cleaned = re.sub(r"[^A-Za-z0-9._-]", "_", label.strip())
    return cleaned or "secret"


def format_export_payload(export_data: list[dict], fmt: str, k8s_name: str = "sinduk-secrets") -> str:
    """Serialize exported secrets into json, csv, env, or k8s-yaml."""
    if fmt == "json":
        return json.dumps(export_data, indent=2) + "\n"

    if fmt == "csv":
        buf = io.StringIO()
        writer = csv.DictWriter(buf, fieldnames=["id", "label", "secret", "type", "created", "updated"])
        writer.writeheader()
        writer.writerows(export_data)
        return buf.getvalue()

    if fmt == "env":
        lines = [f"{_safe_env_key(item['label'])}={shlex.quote(str(item['secret']))}" for item in export_data]
        return ("\n".join(lines) + "\n") if lines else ""

    if fmt == "k8s-yaml":
        lines = [
            "apiVersion: v1",
            "kind: Secret",
            "metadata:",
            f"  name: {k8s_name}",
            "type: Opaque",
            "data:",
        ]
        for item in export_data:
            key = _safe_k8s_key(item["label"])
            b64_val = base64.b64encode(str(item["secret"]).encode("utf-8")).decode("ascii")
            lines.append(f"  {key}: {b64_val}")
        return "\n".join(lines) + "\n"

    if fmt == "tfvars":
        lines = []
        for item in export_data:
            key = _safe_env_key(item["label"]).lower()
            escaped = str(item["secret"]).replace("${", "$${").replace("%{", "%%{")
            lines.append(f"{key} = {json.dumps(escaped)}")
        return ("\n".join(lines) + "\n") if lines else ""

    raise ValueError(f"Unsupported export format: {fmt}")


def write_secret_file_0600(path: str, content: str) -> None:
    """Write plaintext export file with restrictive 0600 permissions."""
    parent = os.path.dirname(os.path.abspath(path))
    if parent:
        os.makedirs(parent, exist_ok=True)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            f.write(content)
    finally:
        os.chmod(path, 0o600)


def collect_personal_export_rows(store) -> list[dict]:
    """Collect decrypted rows from personal SecretStore."""
    rows = []
    for sid, label, stype, ctime, utime in store.list_secrets():
        secret_data = store.get_secret_by_id(sid)
        if secret_data:
            rows.append(
                {
                    "id": sid,
                    "label": label,
                    "secret": secret_data["secret"],
                    "type": stype,
                    "created": datetime.datetime.fromtimestamp(ctime).isoformat() if ctime else None,
                    "updated": datetime.datetime.fromtimestamp(utime).isoformat() if utime else None,
                }
            )
    return rows


def collect_vault_export_rows(vault_manager, vault_name: str, fernet) -> list[dict]:
    """Collect decrypted rows from a team vault."""
    rows = []
    for sid, label, stype, _created_by, ctime, utime in vault_manager.list_secrets(vault_name):
        secret_data = vault_manager.get_secret_by_id(vault_name, sid, fernet)
        if secret_data:
            rows.append(
                {
                    "id": sid,
                    "label": label,
                    "secret": secret_data["secret"],
                    "type": stype,
                    "created": datetime.datetime.fromtimestamp(ctime).isoformat() if ctime else None,
                    "updated": datetime.datetime.fromtimestamp(utime).isoformat() if utime else None,
                }
            )
    return rows
