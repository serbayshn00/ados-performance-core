"""Path safety guards against symlink and NTFS reparse-point traversal."""
from __future__ import annotations

import stat
from pathlib import Path

FILE_ATTRIBUTE_REPARSE_POINT = 0x0400


class PathSecurityError(ValueError):
    """Raised when a path violates local-file or reparse-point safety checks."""


def is_reparse_point(path: Path) -> bool:
    """Return True if path is a symlink or Windows NTFS reparse point/junction."""
    try:
        metadata = path.lstat()
    except FileNotFoundError:
        return False
    except OSError:
        return True
    return stat.S_ISLNK(metadata.st_mode) or bool(
        getattr(metadata, "st_file_attributes", 0) & FILE_ATTRIBUTE_REPARSE_POINT
    )


def assert_no_reparse_in_chain(path: Path, stop_at: Path | None = None) -> None:
    """Reject symlinks/junctions on path and its parent chain up to stop_at (or root)."""
    cur = path
    stop_resolved = str(stop_at).casefold() if stop_at is not None else None
    seen: set[str] = set()
    while True:
        key = str(cur).casefold()
        if key in seen:
            break
        seen.add(key)
        if is_reparse_point(cur):
            raise PathSecurityError(f"Reparse point / symlink rejected: {cur}")
        if stop_resolved is not None and key == stop_resolved:
            break
        parent = cur.parent
        if parent == cur:
            break
        cur = parent
