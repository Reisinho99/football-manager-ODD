"""FM24 TCM24 experimental browser runtime (no Python installation needed).

Keeps all experimental wallet/account data away from the original FMODD by
setting FMODD_DATA_ROOT before importing the application. This is intentionally
a browser UI, not the protected release's desktop WebView2 host.
"""
from __future__ import annotations

import os
from pathlib import Path
import sys


def main() -> int:
    if sys.platform != "win32":
        raise SystemExit("The FMODD experimental package requires Windows.")
    trial_root = Path(os.environ.get("USERPROFILE") or Path.home()) / "Documents" / "FMODD-TCM24-Experimental"
    trial_root.mkdir(parents=True, exist_ok=True)
    # Override any inherited account path: never point this preview at the
    # official FMODD wallet and account data.
    os.environ["FMODD_DATA_ROOT"] = str(trial_root)
    os.environ.setdefault(
        "FMODD_LOGO_GRAPHICS_ROOT",
        str(Path.home() / "Documents" / "Sports Interactive" / "Football Manager 2024" / "graphics"),
    )
    from fm_odds_web import main as server_main
    sys.argv = [sys.argv[0], "--port", "7857", "--keep-alive"]
    if os.environ.get("FMODD_TCM24_NO_BROWSER") == "1":
        sys.argv.append("--no-browser")
    return server_main()


if __name__ == "__main__":
    raise SystemExit(main())
