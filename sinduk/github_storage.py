"""SQLite storage for GitHub Actions rules: which workflow may sign in as which machine (#121)."""

from __future__ import annotations

import re
import time
import uuid
from fnmatch import fnmatchcase
from typing import Any

GITHUB_TOKEN_TTL_SECONDS = 15 * 60
GITHUB_AUTH_METHOD = "github"
_REPOSITORY = re.compile(r"[A-Za-z0-9-]+/[A-Za-z0-9._-]+")


def _clean_ref(ref: str) -> str:
    """`main` means the branch; tags and patterns are written in full, such as refs/tags/v*."""
    ref = ref.strip()
    if any(ch.isspace() for ch in ref):
        raise ValueError("A branch or tag can't contain spaces")
    return ref if not ref or ref.startswith("refs/") else f"refs/heads/{ref}"


class GitHubRulesMixin:
    """Part of SQLiteMetaStore, which provides _conn and _insert_token."""

    def _init_github_rules_schema(self, conn) -> None:
        conn.execute("""
            CREATE TABLE IF NOT EXISTS github_rules (
                id TEXT PRIMARY KEY,
                principal_id TEXT NOT NULL,
                repository TEXT NOT NULL,
                repository_id TEXT,
                ref TEXT NOT NULL DEFAULT '',
                environment TEXT NOT NULL DEFAULT '',
                created_by TEXT NOT NULL,
                created_at INTEGER NOT NULL,
                last_used_at INTEGER
            )
            """)

    def create_github_rule(
        self, principal_id: str, repository: str, ref: str, environment: str, created_by: str
    ) -> dict[str, Any]:
        repository, environment = repository.strip().lower(), environment.strip()
        if not _REPOSITORY.fullmatch(repository):
            raise ValueError("Repository must look like owner/name")
        rule_id = f"ghr_{uuid.uuid4().hex[:12]}"
        with self._conn() as conn:  # type: ignore[attr-defined]
            conn.execute(
                "INSERT INTO github_rules (id, principal_id, repository, ref, environment, created_by, created_at) "
                "VALUES (?, ?, ?, ?, ?, ?, ?)",
                (rule_id, principal_id, repository, _clean_ref(ref), environment, created_by, int(time.time())),
            )
            conn.commit()
        return next(r for r in self.list_github_rules() if r["id"] == rule_id)

    def list_github_rules(self) -> list[dict[str, Any]]:
        with self._conn() as conn:  # type: ignore[attr-defined]
            rows = conn.execute("""
                SELECT r.*, p.name AS principal_name, p.active AS principal_active
                FROM github_rules r JOIN principals p ON p.id = r.principal_id
                ORDER BY r.created_at DESC, r.rowid DESC
                """).fetchall()
            return [{**dict(r), "principal_active": bool(r["principal_active"])} for r in rows]

    def delete_github_rule(self, rule_id: str) -> dict[str, Any]:
        """Remove a rule and end the sessions its machine got from GitHub."""
        with self._conn() as conn:  # type: ignore[attr-defined]
            row = conn.execute("SELECT * FROM github_rules WHERE id = ?", (rule_id,)).fetchone()
            if row is None:
                raise LookupError("GitHub Actions rule not found")
            conn.execute("DELETE FROM github_rules WHERE id = ?", (rule_id,))
            conn.execute(
                "UPDATE tokens SET active = 0 WHERE principal_id = ? AND auth_method = ?",
                (row["principal_id"], GITHUB_AUTH_METHOD),
            )
            conn.commit()
            return dict(row)

    def login_github_workflow(self, claims: dict[str, Any]) -> dict[str, Any]:
        """
        Issue a short token for the machine whose rule matches these claims, which must already be verified.

        The most specific rule wins. The repository's numeric ID is remembered on first use, so nobody gets in
        by registering the name of a deleted or renamed repository.
        """
        repository, repository_id = str(claims.get("repository") or ""), str(claims.get("repository_id") or "")
        ref, environment = str(claims.get("ref") or ""), str(claims.get("environment") or "")
        now = int(time.time())
        with self._conn() as conn:  # type: ignore[attr-defined]
            rules = conn.execute(
                """
                SELECT r.*, p.name, p.org_role FROM github_rules r JOIN principals p ON p.id = r.principal_id
                WHERE r.repository = ? AND p.active = 1 AND p.kind = 'machine'
                """,
                (repository.lower(),),
            ).fetchall()

            def allows(rule) -> bool:
                if rule["environment"] and rule["environment"].lower() != environment.lower():
                    return False
                return not rule["ref"] or fnmatchcase(ref, rule["ref"])

            matching = [r for r in rules if allows(r)]
            if not matching:
                where = f" and environment {environment}" if environment else ""
                raise PermissionError(f"No rule on this relay allows {repository} at {ref}{where}.")

            def weight(rule) -> tuple[bool, bool]:
                return bool(rule["environment"]), bool(rule["ref"])

            best = max(weight(r) for r in matching)
            matching = [r for r in matching if weight(r) == best]
            if len({r["principal_id"] for r in matching}) > 1:
                names = ", ".join(sorted({r["name"] for r in matching}))
                raise PermissionError(f"This workflow matches rules for several machines: {names}.")
            rule = matching[0]
            if not repository_id or (rule["repository_id"] and rule["repository_id"] != repository_id):
                raise PermissionError(
                    f"{repository} is not the repository this rule was first used with. "
                    "If you recreated it, remove the rule and add it again."
                )
            conn.execute(
                "UPDATE github_rules SET last_used_at = ?, repository_id = ? WHERE id = ?",
                (now, repository_id, rule["id"]),
            )
            # Every run gets its own token, so drop the ones that ran out
            conn.execute(
                "DELETE FROM tokens WHERE principal_id = ? AND auth_method = ? AND expires_at <= ?",
                (rule["principal_id"], GITHUB_AUTH_METHOD, now),
            )
            token, expires_at, _ = self._insert_token(  # type: ignore[attr-defined]
                conn,
                principal_id=rule["principal_id"],
                label=f"github:{repository}",
                role=rule["org_role"],
                ttl_seconds=GITHUB_TOKEN_TTL_SECONDS,
                auth_method=GITHUB_AUTH_METHOD,
            )
            conn.commit()
        return {
            "token": token,
            "expires_at": expires_at,
            "principal": {"id": rule["principal_id"], "name": rule["name"]},
        }
