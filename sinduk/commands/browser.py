"""CLI commands for installing and inspecting the Sinduk browser extension Native Messaging host."""

from __future__ import annotations

import json
import os
import platform
import shutil
import sys
from pathlib import Path

import click

from ..browser_host import HOST_NAME

DEFAULT_FIREFOX_EXTENSION_ID = "sinduk@sinduk.dev"
_CHROMIUM_BROWSERS = ("chrome", "chromium", "edge", "brave")
_ALL_BROWSERS = (*_CHROMIUM_BROWSERS, "firefox")


def _native_manifest_dirs(system_name: str | None = None) -> dict[str, Path]:
    sys_name = (system_name or platform.system()).lower()
    home = Path.home()
    if sys_name == "darwin":
        app_sup = home / "Library" / "Application Support"
        return {
            "chrome": app_sup / "Google" / "Chrome" / "NativeMessagingHosts",
            "chromium": app_sup / "Chromium" / "NativeMessagingHosts",
            "edge": app_sup / "Microsoft Edge" / "NativeMessagingHosts",
            "brave": app_sup / "BraveSoftware" / "Brave-Browser" / "NativeMessagingHosts",
            "firefox": app_sup / "Mozilla" / "NativeMessagingHosts",
        }
    if sys_name == "windows":
        local_app = (
            Path(os.environ.get("LOCALAPPDATA") or (home / "AppData" / "Local")) / "Sinduk" / "NativeMessagingHosts"
        )
        return {b: local_app / b for b in _ALL_BROWSERS}
    cfg = home / ".config"
    return {
        "chrome": cfg / "google-chrome" / "NativeMessagingHosts",
        "chromium": cfg / "chromium" / "NativeMessagingHosts",
        "edge": cfg / "microsoft-edge" / "NativeMessagingHosts",
        "brave": cfg / "BraveSoftware" / "Brave-Browser" / "NativeMessagingHosts",
        "firefox": home / ".mozilla" / "native-messaging-hosts",
    }


def resolve_host_executable(config_dir: Path | None = None) -> str:
    """Resolve `sinduk-nm` binary or create a small wrapper invoking `sys.executable -m sinduk.browser_host`."""
    found = shutil.which("sinduk-nm")
    if found:
        return found
    base_dir = config_dir or Path(
        os.path.expanduser((os.environ.get("SINDUK_CONFIG_DIR") or "~/.config/sinduk").strip())
    )
    base_dir.mkdir(parents=True, exist_ok=True)
    if os.name == "nt":
        wrapper = base_dir / "sinduk-nm.bat"
        wrapper.write_text(f'@echo off\r\n"{sys.executable}" -m sinduk.browser_host %*\r\n', encoding="utf-8")
        return str(wrapper)
    wrapper = base_dir / "sinduk-nm"
    wrapper.write_text(f'#!/usr/bin/env sh\nexec "{sys.executable}" -m sinduk.browser_host "$@"\n', encoding="utf-8")
    os.chmod(wrapper, 0o700)
    return str(wrapper)


def build_native_manifest(
    browser_name: str,
    host_path: str,
    *,
    extension_ids: tuple[str, ...] = (),
    firefox_id: str = DEFAULT_FIREFOX_EXTENSION_ID,
) -> dict[str, object]:
    """Build Chrome/Edge/Brave or Firefox Native Messaging host manifest JSON."""
    manifest: dict[str, object] = {
        "name": HOST_NAME,
        "description": "Sinduk zero-knowledge browser extension Native Messaging bridge",
        "path": host_path,
        "type": "stdio",
    }
    if browser_name == "firefox":
        manifest["allowed_extensions"] = [firefox_id]
        return manifest
    origins = [f"chrome-extension://{eid.strip().rstrip('/')}/" for eid in extension_ids if eid.strip()]
    if not origins:
        raise ValueError("Pass --extension-id <id> for Chromium-based browsers.")
    manifest["allowed_origins"] = origins
    return manifest


def _selected_browsers(chrome: bool, chromium: bool, edge: bool, brave: bool, firefox: bool) -> list[str]:
    selected = [
        name
        for name, enabled in (
            ("chrome", chrome),
            ("chromium", chromium),
            ("edge", edge),
            ("brave", brave),
            ("firefox", firefox),
        )
        if enabled
    ]
    return selected or ["chrome"]


@click.group()
def browser():
    """🌐 Manage the Sinduk browser extension Native Messaging host."""


@browser.command("install-host")
@click.option("--chrome", is_flag=True, default=False, help="Install manifest for Google Chrome (default).")
@click.option("--chromium", is_flag=True, default=False, help="Install manifest for Chromium.")
@click.option("--edge", is_flag=True, default=False, help="Install manifest for Microsoft Edge.")
@click.option("--brave", is_flag=True, default=False, help="Install manifest for Brave.")
@click.option("--firefox", is_flag=True, default=False, help="Install manifest for Firefox.")
@click.option(
    "--extension-id",
    "extension_ids",
    multiple=True,
    help="Pinned Chromium extension ID (from chrome://extensions).",
)
@click.option(
    "--firefox-id",
    default=DEFAULT_FIREFOX_EXTENSION_ID,
    show_default=True,
    help="Firefox add-on ID for allowed_extensions.",
)
@click.option("--manifest-dir", default=None, help="Override target manifest directory (for testing/custom profiles).")
def install_host(chrome, chromium, edge, brave, firefox, extension_ids, firefox_id, manifest_dir):
    """Install the `com.sinduk.host` Native Messaging manifest for your browser."""
    targets = _selected_browsers(chrome, chromium, edge, brave, firefox)
    host_path = resolve_host_executable()
    dirs = _native_manifest_dirs()

    for bname in targets:
        try:
            manifest = build_native_manifest(bname, host_path, extension_ids=extension_ids, firefox_id=firefox_id)
        except ValueError as exc:
            raise click.ClickException(str(exc)) from exc
        dest_dir = Path(manifest_dir) if manifest_dir else dirs[bname]
        dest_dir.mkdir(parents=True, exist_ok=True)
        dest_file = dest_dir / f"{HOST_NAME}.json"
        dest_file.write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
        click.echo(f"✅ Installed {bname} host manifest: {dest_file}")

    click.echo(f"   Host executable: {host_path}")


@browser.command("uninstall-host")
@click.option("--chrome", is_flag=True, default=False, help="Remove Chrome host manifest.")
@click.option("--chromium", is_flag=True, default=False, help="Remove Chromium host manifest.")
@click.option("--edge", is_flag=True, default=False, help="Remove Edge host manifest.")
@click.option("--brave", is_flag=True, default=False, help="Remove Brave host manifest.")
@click.option("--firefox", is_flag=True, default=False, help="Remove Firefox host manifest.")
@click.option("--all", "remove_all", is_flag=True, default=False, help="Remove manifests for all supported browsers.")
@click.option("--manifest-dir", default=None, help="Override manifest directory.")
def uninstall_host(chrome, chromium, edge, brave, firefox, remove_all, manifest_dir):
    """Remove installed `com.sinduk.host` Native Messaging manifests."""
    targets = list(_ALL_BROWSERS) if remove_all else _selected_browsers(chrome, chromium, edge, brave, firefox)
    dirs = _native_manifest_dirs()
    removed = 0
    for bname in targets:
        dest_dir = Path(manifest_dir) if manifest_dir else dirs[bname]
        dest_file = dest_dir / f"{HOST_NAME}.json"
        if dest_file.is_file():
            dest_file.unlink()
            removed += 1
            click.echo(f"🗑️ Removed {bname} host manifest: {dest_file}")
    if removed == 0:
        click.echo("ℹ️ No installed host manifests found for selected browser(s).")


@browser.command("status")
@click.option("--manifest-dir", default=None, help="Override manifest directory to inspect.")
def browser_status(manifest_dir):
    """Show installed Native Messaging host manifests and executable path."""
    dirs = _native_manifest_dirs()
    click.echo(f"Native Messaging Host: {HOST_NAME}")
    click.echo(f"Executable: {shutil.which('sinduk-nm') or '(wrapper generated on install-host)'}")
    for bname in _ALL_BROWSERS:
        dest_dir = Path(manifest_dir) if manifest_dir else dirs[bname]
        dest_file = dest_dir / f"{HOST_NAME}.json"
        state = f"installed ({dest_file})" if dest_file.is_file() else "not installed"
        click.echo(f"  {bname:9s}: {state}")
