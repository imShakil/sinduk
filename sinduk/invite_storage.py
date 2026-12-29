"""SQLite storage for person invites: one link that connects a new member and asks for their vaults (#238)."""

from __future__ import annotations

import hashlib
import hmac
import json
import secrets
import time
import uuid
from typing import Any

from .core.identity import PublicIdentity
from .core.transport import validate_vault_id

INVITE_ROLES = ("owner", "org_admin", "member", "auditor")
INVITE_TOKEN_TTL_SECONDS = 30 * 24 * 3600
# The vault role a vault admin is offered for each relay permission. Never admin: that is theirs to choose.
VAULT_ROLE_FOR_PERM = {"read": "viewer", "write": "editor", "owner": "editor"}


class InviteGoneError(ValueError):
    """The link was right once, but is used, expired or cancelled."""


def _hash(secret: str) -> str:
    return hashlib.sha256(secret.encode("utf-8")).hexdigest()


class OrgInvitesMixin:
    """Part of SQLiteMetaStore, which provides _conn, _insert_token and create_principal."""

    def _init_org_invites_schema(self, conn) -> None:
        conn.execute("""
            CREATE TABLE IF NOT EXISTS org_invites (
                id TEXT PRIMARY KEY,
                principal_id TEXT NOT NULL,
                secret_hash TEXT NOT NULL,
                name TEXT NOT NULL,
                email TEXT,
                org_role TEXT NOT NULL,
                vaults TEXT NOT NULL DEFAULT '[]',
                created_by TEXT NOT NULL,
                created_at INTEGER NOT NULL,
                expires_at INTEGER NOT NULL,
                redeemed_at INTEGER,
                cancelled_at INTEGER
            )
            """)
        columns = {r[1] for r in conn.execute("PRAGMA table_info(join_requests)").fetchall()}
        if "role" not in columns:
            conn.execute("ALTER TABLE join_requests ADD COLUMN role TEXT NOT NULL DEFAULT 'viewer'")

    def create_org_invite(
        self,
        name: str,
        email: str | None,
        org_role: str,
        vaults: list[dict[str, str]],
        created_by: str,
        ttl_seconds: int,
    ) -> dict[str, Any]:
        """
        Create the person's account without any way to sign in, and a one-time link secret for it.
        The account exists right away so that an invited email can also use SSO.
        """
        if org_role not in INVITE_ROLES:
            raise ValueError(f"Invalid role for an invite: {org_role!r}")
        access: dict[str, str] = {}
        for item in vaults:
            perm = item.get("perm", "")
            if perm not in VAULT_ROLE_FOR_PERM:
                raise ValueError(f"Invalid ACL permission: {perm!r}")
            access[validate_vault_id(item.get("vault_id", ""))] = perm
        person = self.create_principal(  # type: ignore[attr-defined]
            kind="person", name=name, org_role=org_role, issue_token=False, email=email
        )["principal"]

        invite_id, secret, now = f"inv_{uuid.uuid4().hex[:16]}", secrets.token_urlsafe(24), int(time.time())
        with self._conn() as conn:  # type: ignore[attr-defined]
            for vault_id, perm in access.items():
                conn.execute(
                    "INSERT INTO vault_acl (vault_id, principal_id, perm, granted_at) VALUES (?, ?, ?, ?)",
                    (vault_id, person["id"], perm, now),
                )
            conn.execute(
                """
                INSERT INTO org_invites
                    (id, principal_id, secret_hash, name, email, org_role, vaults, created_by, created_at, expires_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    invite_id,
                    person["id"],
                    _hash(secret),
                    person["name"],
                    person["email"],
                    org_role,
                    json.dumps([{"vault_id": v, "perm": p} for v, p in access.items()]),
                    created_by,
                    now,
                    now + ttl_seconds,
                ),
            )
            conn.commit()
        return {"invite": self.get_org_invite(invite_id), "secret": secret}

    def _invite_view(self, conn, row) -> dict[str, Any]:
        """An invite without its secret hash, plus how far the person has got."""
        invite = {k: row[k] for k in row.keys() if k != "secret_hash"}
        invite["vaults"] = json.loads(row["vaults"])
        latest = {
            r["vault_id"]: r["status"]
            for r in conn.execute(
                "SELECT vault_id, status FROM join_requests WHERE invite_id = ? ORDER BY created_at, rowid",
                (row["id"],),
            )
        }
        invite["waiting_vaults"] = sorted(v for v, status in latest.items() if status == "pending")
        invite["rejected_vaults"] = sorted(v for v, status in latest.items() if status == "rejected")
        if row["cancelled_at"]:
            invite["status"] = "cancelled"
        elif row["redeemed_at"]:
            invite["status"] = "waiting" if invite["waiting_vaults"] else "ready"
        else:
            invite["status"] = "expired" if row["expires_at"] <= time.time() else "invited"
        return invite

    def list_org_invites(self) -> list[dict[str, Any]]:
        with self._conn() as conn:  # type: ignore[attr-defined]
            rows = conn.execute("SELECT * FROM org_invites ORDER BY created_at DESC, rowid DESC").fetchall()
            return [self._invite_view(conn, r) for r in rows]

    def get_org_invite(self, invite_id: str) -> dict[str, Any] | None:
        with self._conn() as conn:  # type: ignore[attr-defined]
            row = conn.execute("SELECT * FROM org_invites WHERE id = ?", (invite_id,)).fetchone()
            return self._invite_view(conn, row) if row else None

    def resend_org_invite(self, invite_id: str, ttl_seconds: int) -> dict[str, Any]:
        """A new link for the same invite; the old one stops working. Also reconnects someone who already joined."""
        secret = secrets.token_urlsafe(24)
        with self._conn() as conn:  # type: ignore[attr-defined]
            cur = conn.execute(
                """
                UPDATE org_invites SET secret_hash = ?, expires_at = ?, redeemed_at = NULL
                WHERE id = ? AND cancelled_at IS NULL
                  AND EXISTS (SELECT 1 FROM principals p WHERE p.id = principal_id AND p.active = 1)
                """,
                (_hash(secret), int(time.time()) + ttl_seconds, invite_id),
            )
            if cur.rowcount != 1:
                raise InviteGoneError("This invite was cancelled, or the person has been offboarded.")
            conn.commit()
        return {"invite": self.get_org_invite(invite_id), "secret": secret}

    def cancel_org_invite(self, invite_id: str) -> dict[str, Any]:
        """Stop an unused link, and drop the account it was for unless that is already in use another way."""
        with self._conn() as conn:  # type: ignore[attr-defined]
            cur = conn.execute(
                "UPDATE org_invites SET cancelled_at = ? "
                "WHERE id = ? AND redeemed_at IS NULL AND cancelled_at IS NULL",
                (int(time.time()), invite_id),
            )
            if cur.rowcount != 1:
                raise InviteGoneError("Only an invite that was not used yet can be cancelled. Offboard them instead.")
            pid = conn.execute("SELECT principal_id FROM org_invites WHERE id = ?", (invite_id,)).fetchone()[0]
            unused = conn.execute(
                """
                SELECT 1 FROM principals p WHERE p.id = ? AND p.active = 1
                  AND p.idp_subject IS NULL AND p.sinduk_user_id IS NULL
                  AND NOT EXISTS (SELECT 1 FROM tokens WHERE principal_id = p.id)
                  AND NOT EXISTS (SELECT 1 FROM devices WHERE principal_id = p.id)
                  AND NOT EXISTS (SELECT 1 FROM principal_credentials WHERE principal_id = p.id)
                """,
                (pid,),
            ).fetchone()
            if unused:
                conn.execute("DELETE FROM vault_acl WHERE principal_id = ?", (pid,))
                conn.execute("DELETE FROM principals WHERE id = ?", (pid,))
            conn.commit()
        return self.get_org_invite(invite_id) or {}

    @staticmethod
    def _usable_invite(conn, invite_id: str, secret: str):
        """The invite row, if this is its current secret and it can still be used."""
        row = conn.execute("SELECT * FROM org_invites WHERE id = ?", (invite_id,)).fetchone()
        if row is None or not hmac.compare_digest(_hash(secret), row["secret_hash"]):
            raise PermissionError("This invite link is not valid. It may have been replaced by a newer one.")
        if row["cancelled_at"]:
            raise InviteGoneError("This invite was cancelled.")
        if row["redeemed_at"]:
            raise InviteGoneError("This invite was already used.")
        if row["expires_at"] <= time.time():
            raise InviteGoneError("This invite has expired.")
        person = conn.execute("SELECT * FROM principals WHERE id = ?", (row["principal_id"],)).fetchone()
        if person is None or not person["active"]:
            raise InviteGoneError("This invite was cancelled.")
        return row, person

    def describe_org_invite(self, invite_id: str, secret: str) -> dict[str, Any]:
        """What the invited person sees before accepting."""
        with self._conn() as conn:  # type: ignore[attr-defined]
            row, person = self._usable_invite(conn, invite_id, secret)
            inviter = conn.execute("SELECT name FROM principals WHERE id = ?", (row["created_by"],)).fetchone()
            return {
                "name": person["name"],
                "invited_by": inviter["name"] if inviter else row["created_by"],
                "expires_at": row["expires_at"],
                "vaults": [v["vault_id"] for v in json.loads(row["vaults"])],
            }

    def redeem_org_invite(
        self, invite_id: str, secret: str, sinduk_id: str, ident: PublicIdentity, sso_ttl_seconds: int | None = None
    ) -> dict[str, Any]:
        """
        Link the person's identity, open a join request per vault and issue a token, all or nothing.

        ``sso_ttl_seconds`` is set when the relay has SSO. Someone who can sign in with it gets a token no longer
        than an SSO session, so that disabling them at the identity provider also ends their relay access.
        """
        now = int(time.time())
        opened = []
        with self._conn() as conn:  # type: ignore[attr-defined]
            row, person = self._usable_invite(conn, invite_id, secret)
            if person["sinduk_user_id"] and person["sinduk_user_id"] != ident.user_id:
                raise InviteGoneError("This account is already linked to a different Sinduk identity.")
            # Of two people using the link at once, only one gets past this
            cur = conn.execute(
                "UPDATE org_invites SET redeemed_at = ? WHERE id = ? AND secret_hash = ? AND redeemed_at IS NULL",
                (now, invite_id, row["secret_hash"]),
            )
            if cur.rowcount != 1:
                raise InviteGoneError("This invite was already used.")
            conn.execute("UPDATE principals SET sinduk_user_id = ? WHERE id = ?", (ident.user_id, person["id"]))
            perms = dict(
                conn.execute("SELECT vault_id, perm FROM vault_acl WHERE principal_id = ?", (person["id"],)).fetchall()
            )
            for vault_id in (v["vault_id"] for v in json.loads(row["vaults"])):
                known = conn.execute(
                    "SELECT 1 FROM join_requests WHERE vault_id = ? AND requester_user_id = ? AND sinduk_id = ? "
                    "AND status IN ('pending', 'approved')",
                    (vault_id, ident.user_id, sinduk_id),
                ).fetchone()
                if vault_id not in perms or known:
                    continue
                request_id = str(uuid.uuid4())
                conn.execute(
                    """
                    INSERT INTO join_requests (id, vault_id, invite_id, requester_user_id, requester_name,
                                               sinduk_id, safety_code, status, created_at, role)
                    VALUES (?, ?, ?, ?, ?, ?, ?, 'pending', ?, ?)
                    """,
                    (
                        request_id,
                        vault_id,
                        invite_id,
                        ident.user_id,
                        ident.name,
                        sinduk_id,
                        ident.safety_code,
                        now,
                        VAULT_ROLE_FOR_PERM[perms[vault_id]],
                    ),
                )
                opened.append({"id": request_id, "vault_id": vault_id})
            uses_sso = bool(sso_ttl_seconds and (person["email"] or person["idp_subject"]))
            token, expires_at, _ = self._insert_token(  # type: ignore[attr-defined]
                conn,
                principal_id=person["id"],
                label=f"invite:{person['name']}",
                role=person["org_role"],
                ttl_seconds=sso_ttl_seconds if uses_sso else INVITE_TOKEN_TTL_SECONDS,
                auth_method="invite",
            )
            conn.commit()
        return {
            "token": token,
            "expires_at": expires_at,
            "sso": uses_sso,
            "principal": {"id": person["id"], "name": person["name"], "org_role": person["org_role"]},
            "vaults": sorted(perms),
            "join_requests": opened,
        }
