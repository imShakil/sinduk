"""Client-side secret leak scanner for staged git diffs, .env files, and workspace trees."""

from __future__ import annotations

import hashlib
import os
import re
import shutil
import subprocess  # nosec B404
from collections.abc import Iterable, Sequence
from dataclasses import dataclass
from pathlib import Path

from .helpers import extract_secret_metadata

DEFAULT_MIN_SECRET_LENGTH = 8
DEFAULT_SKIP_DIRS = frozenset(
    {
        ".git",
        ".hg",
        ".svn",
        ".venv",
        "venv",
        "node_modules",
        "__pycache__",
        ".pytest_cache",
        ".mypy_cache",
        ".ruff_cache",
        "dist",
        "build",
    }
)
_HUNK_RE = re.compile(r"^@@ -\d+(?:,\d+)? \+(\d+)(?:,\d+)? @@")
_BUILTIN_TOKEN_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("sinduk_bearer_token", re.compile(r"\bsinduk_tok_[A-Za-z0-9_-]{24,}\b")),
    ("sinduk_recovery_key", re.compile(r"\bsinduk_prec_[A-Za-z0-9_-]{24,}\b")),
    ("sinduk_machine_identity", re.compile(r"\bSINDUK_IDENTITY=[A-Za-z0-9_+/=-]{24,}\b")),
)
_PRE_COMMIT_CONFIG = """\
repos:
  - repo: local
    hooks:
      - id: sinduk-secret-scan
        name: Sinduk Secret Leak Scan
        entry: sinduk scan --staged
        language: system
        pass_filenames: false
"""


@dataclass(frozen=True)
class KnownSecret:
    """In-memory secret descriptor (never emitted in scan findings)."""

    source: str
    label: str
    value: str
    fingerprint: str


@dataclass(frozen=True)
class ScanFinding:
    """Redacted leak finding (never contains the raw secret value or raw line)."""

    path: str
    line: int
    source: str
    label: str
    rule: str
    fingerprint: str

    def to_dict(self) -> dict[str, str | int]:
        return {
            "path": self.path,
            "line": self.line,
            "source": self.source,
            "label": self.label,
            "rule": self.rule,
            "fingerprint": self.fingerprint,
        }


def secret_fingerprint(value: str) -> str:
    """Return a short, non-reversible SHA-256 fingerprint prefix for reporting."""
    digest = hashlib.sha256(value.encode("utf-8")).hexdigest()[:8]
    return f"sha256:{digest}"


def extract_secret_candidates(
    raw: str,
    item_type: str | None = None,
    min_length: int = DEFAULT_MIN_SECRET_LENGTH,
) -> list[str]:
    """Extract scannable plaintext candidate values from a decrypted secret payload."""
    meta = extract_secret_metadata(raw, item_type=item_type)
    raw_candidates: list[str] = []
    if meta["primary"]:
        raw_candidates.append(str(meta["primary"]))
    if meta["totp"]:
        raw_candidates.append(str(meta["totp"]))
    if meta["raw_dict"] is None and item_type == "note" and raw:
        raw_candidates.extend(line.strip() for line in raw.splitlines() if line.strip())
    elif meta["raw_dict"] is not None and item_type == "note" and meta["note"]:
        raw_candidates.extend(line.strip() for line in str(meta["note"]).splitlines() if line.strip())

    seen: set[str] = set()
    result: list[str] = []
    for cand in raw_candidates:
        if len(cand) >= min_length and cand not in seen:
            seen.add(cand)
            result.append(cand)
    return result


def build_known_secrets(
    rows: Iterable[tuple[str, str, str, str | None]],
    *,
    min_length: int = DEFAULT_MIN_SECRET_LENGTH,
) -> list[KnownSecret]:
    """Build deduplicated KnownSecret entries from (source, label, raw_secret, type) tuples."""
    known: list[KnownSecret] = []
    seen_pairs: set[tuple[str, str, str]] = set()
    for source, label, raw_secret, stype in rows:
        for val in extract_secret_candidates(raw_secret, stype, min_length=min_length):
            key = (source, label, val)
            if key in seen_pairs:
                continue
            seen_pairs.add(key)
            known.append(KnownSecret(source=source, label=label, value=val, fingerprint=secret_fingerprint(val)))
    return known


def _looks_non_placeholder(token_text: str) -> bool:
    suffix = token_text.split("_", 2)[-1] if "_" in token_text else token_text
    if len(set(suffix)) < 6:
        return False
    lowered = token_text.lower()
    return "example" not in lowered and "placeholder" not in lowered


def _match_builtin_patterns(
    path_label: str,
    line_no: int,
    line: str,
    matched_values: set[str],
) -> list[ScanFinding]:
    findings: list[ScanFinding] = []
    for rule_name, pattern in _BUILTIN_TOKEN_PATTERNS:
        for match in pattern.finditer(line):
            val = match.group(0)
            if val in matched_values or not _looks_non_placeholder(val):
                continue
            findings.append(
                ScanFinding(
                    path=path_label,
                    line=line_no,
                    source="pattern",
                    label=rule_name,
                    rule=rule_name,
                    fingerprint=secret_fingerprint(val),
                )
            )
    return findings


def _match_line_secrets(
    path_label: str,
    line_no: int,
    line: str,
    secrets: Sequence[KnownSecret],
    check_patterns: bool,
) -> list[ScanFinding]:
    findings: list[ScanFinding] = []
    matched_values: set[str] = set()
    for item in secrets:
        if item.value in line:
            matched_values.add(item.value)
            findings.append(
                ScanFinding(
                    path=path_label,
                    line=line_no,
                    source=item.source,
                    label=item.label,
                    rule="known_secret",
                    fingerprint=item.fingerprint,
                )
            )
    if check_patterns:
        findings.extend(_match_builtin_patterns(path_label, line_no, line, matched_values))
    return findings


def scan_lines(
    path_label: str,
    lines: Iterable[tuple[int, str]],
    secrets: Sequence[KnownSecret],
    *,
    check_patterns: bool = True,
) -> list[ScanFinding]:
    """Scan numbered text lines against known secrets and Sinduk token patterns."""
    findings: list[ScanFinding] = []
    for line_no, text in lines:
        if not text:
            continue
        findings.extend(_match_line_secrets(path_label, line_no, text, secrets, check_patterns))
    return findings


def _is_binary_bytes(raw: bytes) -> bool:
    return b"\x00" in raw[:4096]


def _load_ignore_globs(root: Path) -> list[str]:
    ignore_file = root / ".sindukignore"
    if not ignore_file.is_file():
        return []
    return [
        line.strip()
        for line in ignore_file.read_text(encoding="utf-8", errors="ignore").splitlines()
        if line.strip() and not line.strip().startswith("#")
    ]


def _is_ignored(rel_path: str, ignore_globs: Sequence[str]) -> bool:
    p = Path(rel_path)
    return any(p.match(pattern) or rel_path == pattern for pattern in ignore_globs)


def _walk_directory_files(target: Path, skip_dirs: frozenset[str]) -> list[Path]:
    files: list[Path] = []
    for root_str, dirnames, filenames in os.walk(target):
        dirnames[:] = sorted(d for d in dirnames if d not in skip_dirs)
        for fname in sorted(filenames):
            files.append(Path(root_str) / fname)
    return files


def _iter_scannable_files(
    paths: Sequence[str | Path],
    skip_dirs: frozenset[str],
) -> list[Path]:
    collected: list[Path] = []
    seen: set[Path] = set()
    for raw_path in paths:
        target = Path(raw_path)
        if not target.exists():
            raise FileNotFoundError(f"Scan path not found: {raw_path}")
        candidates = [target] if target.is_file() else _walk_directory_files(target, skip_dirs)
        for candidate in candidates:
            resolved = candidate.resolve()
            if resolved not in seen:
                seen.add(resolved)
                collected.append(candidate)
    return collected


def _read_text_file_safe(path: Path) -> str | None:
    try:
        raw = path.read_bytes()
    except OSError:
        return None
    if _is_binary_bytes(raw):
        return None
    return raw.decode("utf-8", errors="replace")


def scan_files(
    paths: Sequence[str | Path],
    secrets: Sequence[KnownSecret],
    *,
    skip_dirs: frozenset[str] = DEFAULT_SKIP_DIRS,
    check_patterns: bool = True,
) -> tuple[list[ScanFinding], int]:
    """Scan files and directories cleanly, returning redacted findings and file count."""
    ignore_globs = _load_ignore_globs(Path.cwd())
    findings: list[ScanFinding] = []
    scanned = 0
    for file_path in _iter_scannable_files(paths, skip_dirs):
        rel = str(file_path)
        if _is_ignored(rel, ignore_globs):
            continue
        text = _read_text_file_safe(file_path)
        if text is None:
            continue
        scanned += 1
        findings.extend(
            scan_lines(
                rel,
                enumerate(text.splitlines(), start=1),
                secrets,
                check_patterns=check_patterns,
            )
        )
    return findings, scanned


def parse_git_staged_additions(diff_text: str) -> dict[str, list[tuple[int, str]]]:
    """Extract added lines with target line numbers per file from `git diff --cached -U0` output."""
    per_file: dict[str, list[tuple[int, str]]] = {}
    current_file: str | None = None
    next_line = 1
    for raw_line in diff_text.splitlines():
        if raw_line.startswith("+++ b/"):
            current_file = raw_line[6:]
            continue
        if raw_line.startswith("+++ "):
            current_file = None
            continue
        hunk_match = _HUNK_RE.match(raw_line)
        if hunk_match:
            next_line = int(hunk_match.group(1))
            continue
        if raw_line.startswith("+") and not raw_line.startswith("+++") and current_file:
            per_file.setdefault(current_file, []).append((next_line, raw_line[1:]))
            next_line += 1
    return per_file


def scan_staged_diff(
    secrets: Sequence[KnownSecret],
    *,
    repo_root: str | Path | None = None,
    check_patterns: bool = True,
) -> tuple[list[ScanFinding], int]:
    """Scan staged git additions without printing plaintext secrets."""
    git_exe = shutil.which("git")
    if not git_exe:
        raise RuntimeError("git executable not found in PATH.")
    proc = subprocess.run(  # nosec B603
        [git_exe, "diff", "--cached", "-U0", "--no-color"],
        cwd=str(repo_root) if repo_root else None,
        capture_output=True,
        text=True,
        check=False,
    )
    if proc.returncode not in (0, 1):
        err = proc.stderr.strip() or f"git diff exited with {proc.returncode}"
        raise RuntimeError(err)

    staged_map = parse_git_staged_additions(proc.stdout)
    findings: list[ScanFinding] = []
    for path_label, lines in staged_map.items():
        findings.extend(scan_lines(path_label, lines, secrets, check_patterns=check_patterns))
    return findings, len(staged_map)


def pre_commit_hook_config() -> str:
    """Return a ready-to-use .pre-commit-config.yaml snippet for `sinduk scan --staged`."""
    return _PRE_COMMIT_CONFIG
