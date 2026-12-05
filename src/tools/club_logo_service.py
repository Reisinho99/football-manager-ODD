"""Optional, read-only TCM24 logo access for the local FMODD web UI.

The graphics directory is never modified. The index is cached for the process
lifetime; restart the experimental app after changing the graphics pack.
"""
from __future__ import annotations

from functools import lru_cache
import os
from pathlib import Path
import threading

from tools.club_logo_index import LogoIndex, index_club_logos


def graphics_root() -> Path:
    """FM24 default, overridable with FMODD_LOGO_GRAPHICS_ROOT."""
    configured = os.environ.get("FMODD_LOGO_GRAPHICS_ROOT", "").strip()
    if configured:
        return Path(configured).expanduser()
    return Path.home() / "Documents" / "Sports Interactive" / "Football Manager 2024" / "graphics"


_INDEX_BUILD_LOCK = threading.Lock()


@lru_cache(maxsize=4)
def _load_index(root: str) -> LogoIndex:
    return index_club_logos(root)


def logo_index() -> LogoIndex:
    # The HTTP server is threaded: lru_cache alone may run the first index
    # build concurrently for every initial image request. Serialize cache
    # population so hundreds of logo GETs scan TCM24 only once.
    with _INDEX_BUILD_LOCK:
        return _load_index(str(graphics_root().resolve()))


def logo_status() -> dict[str, int | bool | str]:
    root = graphics_root()
    if not root.is_dir():
        return {
            "configured": False,
            "logo_count": 0,
            "config_files": 0,
            "conflicts": 0,
            "rejected_records": 0,
            "reason": "FM24 graphics folder not found; no logo pack scanned",
        }
    index = logo_index()
    return {
        "configured": True,
        "logo_count": len(index.logos),
        "config_files": index.config_files,
        "conflicts": len(index.conflicts),
        "rejected_records": index.rejected_records,
        "reason": "ok" if index.logos else "No valid TCM club mappings found",
    }


def logo_for_verified_club_uid(raw_uid: str | None) -> Path | None:
    """Only numeric *club* UIDs are accepted; never treat a team UID as a club UID."""
    value = str(raw_uid or "").strip()
    if not value.isascii() or not value.isdecimal() or len(value) > 12:
        return None
    return logo_index().resolve(value)
