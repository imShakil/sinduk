#!/usr/bin/env python3
"""Package the Sinduk MV3 extension into clean Chrome, Firefox and Edge store zips."""

from __future__ import annotations

import argparse
import json
import re
import struct
import zipfile
from pathlib import Path

ROOT_DIR = Path(__file__).resolve().parent.parent
DEFAULT_EXTENSION_DIR = ROOT_DIR / "extension"
DEFAULT_DIST_DIR = ROOT_DIR / "dist"

MANIFEST_NAME = "manifest.json"
REQUIRED_FILES = (
    MANIFEST_NAME,
    "background.js",
    "content.js",
    "shared.js",
    "popup.html",
    "popup.css",
    "popup.js",
    "icons/icon16.png",
    "icons/icon48.png",
    "icons/icon128.png",
)
ICON_DIMENSIONS = {
    "icons/icon16.png": (16, 16),
    "icons/icon48.png": (48, 48),
    "icons/icon128.png": (128, 128),
}
EXCLUDED_NAMES = {".DS_Store", "Thumbs.db", "logo.svg"}
SUPPORTED_TARGETS = ("chrome", "firefox", "edge")


def _validate_png_size(path: Path, expected: tuple[int, int]) -> None:
    data = path.read_bytes()
    if len(data) < 24 or data[:8] != b"\x89PNG\r\n\x1a\n":
        raise ValueError(f"Invalid PNG header: {path}")
    width, height = struct.unpack(">II", data[16:24])
    if (width, height) != expected:
        raise ValueError(f"Icon {path.name} has size {width}x{height}, expected {expected[0]}x{expected[1]}")


def validate_extension_dir(extension_dir: Path = DEFAULT_EXTENSION_DIR) -> dict[str, object]:
    """Validate MV3 manifest metadata, required runtime assets, and icon dimensions."""
    if not extension_dir.is_dir():
        raise FileNotFoundError(f"Extension directory not found: {extension_dir}")

    for rel in REQUIRED_FILES:
        fpath = extension_dir / rel
        if not fpath.is_file():
            raise FileNotFoundError(f"Missing required extension asset: {rel}")
        if rel in ICON_DIMENSIONS:
            _validate_png_size(fpath, ICON_DIMENSIONS[rel])

    manifest = json.loads((extension_dir / MANIFEST_NAME).read_text(encoding="utf-8"))
    if manifest.get("manifest_version") != 3:
        raise ValueError(f"{MANIFEST_NAME} must specify manifest_version = 3")
    version = str(manifest.get("version") or "").strip()
    if not version:
        raise ValueError(f"{MANIFEST_NAME} version must be non-empty")
    return manifest


def store_version(tag: str) -> str:
    """`v3.4.0` or `v3.4.0-rc1` -> `3.4.0`: extension versions may only contain numbers."""
    match = re.fullmatch(r"v?(\d+\.\d+\.\d+)([-+].+)?", tag.strip())
    if not match:
        raise ValueError(f"Not a release version: {tag!r}")
    return match.group(1)


def _manifest_for_target(manifest: dict[str, object], target: str) -> bytes:
    cleaned = dict(manifest)
    if target in ("chrome", "edge"):
        # Chromium shows warnings for Gecko keys and the stores reject pre-populated public keys.
        cleaned.pop("browser_specific_settings", None)
        cleaned.pop("key", None)
    elif target == "firefox":
        # Firefox has no extension service workers; it runs MV3 backgrounds as event pages.
        cleaned["background"] = {"scripts": ["shared.js", "background.js"]}
    return (json.dumps(cleaned, indent=2) + "\n").encode("utf-8")


def _iter_runtime_files(extension_dir: Path) -> list[Path]:
    files: list[Path] = []
    for path in sorted(extension_dir.rglob("*")):
        if not path.is_file():
            continue
        if path.name in EXCLUDED_NAMES or path.name.startswith(".") or "__pycache__" in path.parts:
            continue
        if path.name == MANIFEST_NAME and path.parent == extension_dir:
            continue
        files.append(path)
    return files


def package_extension(
    target: str,
    *,
    extension_dir: Path = DEFAULT_EXTENSION_DIR,
    output_dir: Path = DEFAULT_DIST_DIR,
    version: str | None = None,
) -> Path:
    """Validate and build `dist/sinduk-<target>-<version>.zip` for Store upload.

    `version` (a release tag) replaces the one in the manifest.
    """
    norm_target = target.strip().lower()
    if norm_target not in SUPPORTED_TARGETS:
        raise ValueError(f"Unsupported target {target!r}; choose from {SUPPORTED_TARGETS}")

    manifest = validate_extension_dir(extension_dir)
    if version:
        manifest = {**manifest, "version": store_version(version)}
    version = str(manifest["version"]).strip()
    output_dir.mkdir(parents=True, exist_ok=True)
    archive_path = output_dir / f"sinduk-{norm_target}-{version}.zip"

    manifest_bytes = _manifest_for_target(manifest, norm_target)
    fixed_ts = (2026, 1, 1, 0, 0, 0)

    with zipfile.ZipFile(archive_path, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        m_info = zipfile.ZipInfo(MANIFEST_NAME, date_time=fixed_ts)
        m_info.external_attr = 0o644 << 16
        zf.writestr(m_info, manifest_bytes)

        for fpath in _iter_runtime_files(extension_dir):
            rel = fpath.relative_to(extension_dir).as_posix()
            z_info = zipfile.ZipInfo(rel, date_time=fixed_ts)
            z_info.external_attr = 0o644 << 16
            zf.writestr(z_info, fpath.read_bytes())

    return archive_path


def main(argv: list[str] | None = None) -> None:
    parser = argparse.ArgumentParser(description="Package Sinduk browser extension for Chrome, Firefox and Edge.")
    parser.add_argument("--target", choices=[*SUPPORTED_TARGETS, "all"], default="chrome")
    parser.add_argument("--extension-dir", type=Path, default=DEFAULT_EXTENSION_DIR)
    parser.add_argument("--output-dir", type=Path, default=DEFAULT_DIST_DIR)
    parser.add_argument("--version", help="Release tag to use as the version, instead of the one in the manifest.")
    parser.add_argument("--verify-only", action="store_true", help="Validate without creating zip files.")
    args = parser.parse_args(argv)

    manifest = validate_extension_dir(args.extension_dir)
    if args.verify_only:
        print(f"Verified Sinduk extension v{manifest['version']} ({args.extension_dir})")
        return

    targets = list(SUPPORTED_TARGETS) if args.target == "all" else [args.target]
    for t in targets:
        built = package_extension(t, extension_dir=args.extension_dir, output_dir=args.output_dir, version=args.version)
        print(f"Built {built} ({built.stat().st_size} bytes)")


if __name__ == "__main__":
    main()
