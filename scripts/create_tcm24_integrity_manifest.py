"""Generate integrity hashes for the experimental, unsigned Windows package.

Output is a build artifact and must not be committed. Only accepts the two
natively compiled libraries made by the current GitHub Actions job.
"""
from __future__ import annotations

import hashlib
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
LIBRARIES = {
    "tools/fmodd_native_core.dll": ROOT / "src/build/rust_native/fmodd_native_core.dll",
    "tools/fmodd_hook_core.dll": ROOT / "src/build/cpp_native/fmodd_hook_core.dll",
}


def main() -> None:
    expected = {}
    for name, path in LIBRARIES.items():
        expected[name] = hashlib.sha256(path.read_bytes()).hexdigest()
    destination = ROOT / "src/tools/_release_integrity.py"
    source = '''"""Generated checksums for this unsigned experimental package only."""
from pathlib import Path
import hashlib

EXPECTED = ''' + repr(expected) + '''


def verify_native_library(path, packaged_name):
    expected = EXPECTED.get(packaged_name)
    if not expected:
        return ["Native library not included in experimental manifest"]
    try:
        actual = hashlib.sha256(Path(path).read_bytes()).hexdigest()
    except OSError:
        return ["Native library could not be read"]
    return [] if actual == expected else ["Native library checksum mismatch"]


def verify_packaged_files(asset_root):
    root = Path(asset_root)
    errors = []
    for packaged_name in EXPECTED:
        errors.extend(verify_native_library(root / packaged_name, packaged_name))
    return errors
'''
    destination.write_text(source, encoding="utf-8")
    print("Experimental native integrity manifest generated")


if __name__ == "__main__":
    main()
