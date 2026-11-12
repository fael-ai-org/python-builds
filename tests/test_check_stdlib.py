"""Keep runtime import verification independent of desktop browser availability."""
import os
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
from check_stdlib import import_module_subprocess


class ImportSideEffectTests(unittest.TestCase):
    def test_antigravity_import_succeeds_without_a_browser(self):
        self.assertIsNone(import_module_subprocess(sys.executable, "antigravity", 5))

    def test_antigravity_still_executes_and_reports_real_import_failures(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            (root / "webbrowser.py").write_text(
                "def open(*args, **kwargs):\n raise RuntimeError('browser-launch-attempted')\n")
            (root / "antigravity.py").write_text(
                "import webbrowser\nwebbrowser.open('https://example.invalid')\n"
                "raise RuntimeError('module-import-executed')\n")
            with patch.dict(os.environ, {"PYTHONPATH": str(root)}):
                error = import_module_subprocess(sys.executable, "antigravity", 5)
            self.assertEqual(error, "RuntimeError: module-import-executed")

    def test_other_import_failures_are_not_suppressed(self):
        error = import_module_subprocess(sys.executable, "missing_module_fixture_836f", 5)
        self.assertIn("ModuleNotFoundError", error)


if __name__ == "__main__":
    unittest.main()
