"""FM24 TCM24 service tests: no game process or installed pack needed."""
import os
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
from tools.club_logo_service import (
    _load_index, graphics_root, logo_for_verified_club_uid, logo_status,
)


class FM24ClubLogoServiceTests(unittest.TestCase):
    def setUp(self):
        _load_index.cache_clear()

    def tearDown(self):
        _load_index.cache_clear()

    def test_missing_folder_is_optional(self):
        with tempfile.TemporaryDirectory() as tmp:
            with patch.dict(os.environ, {"FMODD_LOGO_GRAPHICS_ROOT": str(Path(tmp) / "missing")}):
                self.assertFalse(logo_status()["configured"])
                self.assertEqual(logo_status()["logo_count"], 0)

    def test_only_explicit_verified_club_uid_works(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            country = root / "Portugal" / "clubs"
            country.mkdir(parents=True)
            (country / "123.png").write_bytes(b"logo bytes")
            (country / "config.xml").write_text(
                '<list><record from="123" to="graphics/pictures/club/123/logo"/></list>', encoding="utf-8"
            )
            with patch.dict(os.environ, {"FMODD_LOGO_GRAPHICS_ROOT": str(root)}):
                self.assertEqual(graphics_root(), root)
                self.assertEqual(logo_status()["logo_count"], 1)
                self.assertEqual(logo_for_verified_club_uid("123"), (country / "123.png").resolve())
                for invalid in ("", "abc", "-1", "../123", "123.png", "0123x", "1" * 50):
                    self.assertIsNone(logo_for_verified_club_uid(invalid))
                self.assertIsNone(logo_for_verified_club_uid("456"))


if __name__ == "__main__":
    unittest.main()
