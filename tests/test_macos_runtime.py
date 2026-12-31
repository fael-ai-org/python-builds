"""Check relocated ARM64 libraries after the last binary mutation."""
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import call, patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
from build_portable import strip_binaries


class MacRuntimeTests(unittest.TestCase):
    def test_only_bundled_arm64_dylibs_are_signed_after_strip(self):
        with tempfile.TemporaryDirectory() as folder, patch("build_portable.run") as run:
            root = Path(folder)
            lib = root / "lib" / "bundled-dylibs" / "libz.dylib"
            lib.parent.mkdir(parents=True)
            lib.touch()
            other = root / "other.dylib"
            other.touch()
            strip_binaries(root, "macos", target_arch="arm64")
            self.assertEqual(run.call_args_list, [
                call(["strip", "-S", str(lib)]),
                call(["codesign", "--force", "--sign", "-", str(lib)]),
                call(["codesign", "--verify", "--strict", str(lib)]),
                call(["strip", "-S", str(other)]),
            ])
            run.reset_mock()
            strip_binaries(root, "macos", target_arch="x86_64")
            self.assertEqual(run.call_args_list, [
                call(["strip", "-S", str(lib)]), call(["strip", "-S", str(other)]),
            ])
