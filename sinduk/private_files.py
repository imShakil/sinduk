"""Keep sinduk's own files readable only by the user who owns them."""

import os
import stat


def ensure_private_dir(path: str) -> None:
    """Create a directory only its owner can enter, tightening one made by an older version."""
    os.makedirs(path, mode=0o700, exist_ok=True)
    _tighten(path, 0o700)


def ensure_private_file(path: str) -> None:
    """Create an empty owner-only file, or tighten an existing one. For files opened by sqlite."""
    os.close(os.open(path, os.O_RDWR | os.O_CREAT, 0o600))
    _tighten(path, 0o600)


def write_private(path: str, text: str) -> None:
    """Replace a file's content atomically; the result is readable only by its owner."""
    ensure_private_dir(os.path.dirname(path))
    tmp = f"{path}.tmp"
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        f.write(text)
    os.replace(tmp, path)


def _tighten(path: str, mode: int) -> None:
    try:
        if stat.S_IMODE(os.stat(path).st_mode) & 0o077:
            os.chmod(path, mode)
    except OSError:
        pass  # not ours to change (e.g. a mounted volume); access is up to whoever set it up
