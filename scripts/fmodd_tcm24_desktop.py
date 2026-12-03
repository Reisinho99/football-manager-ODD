"""Isolated Windows desktop preview of FMODD.

Uses the existing WebView2 host but never reads/writes the official FMODD data
directory. The migration of official progress must be a separate, opt-in action.
"""
from __future__ import annotations

import os
from pathlib import Path
import sys


def main() -> int:
    if sys.platform != "win32":
        raise SystemExit("FMODD Desktop Preview requires Windows.")
    trial_root = Path(os.environ.get("USERPROFILE") or Path.home()) / "Documents" / "FMODD-TCM24-Experimental"
    trial_root.mkdir(parents=True, exist_ok=True)
    os.environ["FMODD_DATA_ROOT"] = str(trial_root)
    os.environ.setdefault(
        "FMODD_LOGO_GRAPHICS_ROOT",
        str(Path.home() / "Documents" / "Sports Interactive" / "Football Manager 2024" / "graphics"),
    )
    from fmodd_desktop import main as desktop_main
    return desktop_main()


if __name__ == "__main__":
    raise SystemExit(main())
