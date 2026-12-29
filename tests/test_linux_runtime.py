"""Native ELF regression: bundled and host versions must coexist after relocation."""
from __future__ import annotations

import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
from build_portable import (bundle_linux_runtime_dependencies, require_pie_embedding_headers,
                            unix_build_env, verify_linux_pie_embedding)
from linux_runtime import configure_linux_runtime, validate_linux_runtime


class EmbeddingFlagsTests(unittest.TestCase):
    def test_dependency_scan_uses_build_sqlite_search_path(self):
        with tempfile.TemporaryDirectory() as raw:
            root = Path(raw)
            prefix = root / "sqlite3"
            (prefix / "include").mkdir(parents=True)
            (prefix / "lib").mkdir()
            python = root / "python"
            python.mkdir()
            binary = python / "_sqlite3.so"
            binary.touch()
            with patch("build_portable.manylinux_internal_prefix", return_value=prefix):
                env = unix_build_env("linux", "3.10.22")
            self.assertEqual(env["LD_LIBRARY_PATH"].split(os.pathsep)[0], str(prefix / "lib"))
            with patch("build_portable.subprocess.run") as run:
                run.return_value.stdout = ""
                bundle_linux_runtime_dependencies(python, env=env)
                run.assert_called_once_with(["ldd", str(binary)], env=env, capture_output=True,
                                            text=True, check=True)

    def test_reject_incomplete_or_shared_embedding_proofs(self):
        good = "Type: DYN (Position-Independent Executable file)\n INTERP 0x1\n GNU_RELRO 0x2\n 0x1 (FLAGS) BIND_NOW"
        good += ("\n GNU_STACK 0 0 0 0 0 RW 0x10\n LOAD 0 0 0 0 0 R E 0x1000"
                 "\n LOAD 0 0 0 0 0 RW 0x1000")
        require_pie_embedding_headers(good)
        require_pie_embedding_headers(good.replace("(FLAGS) BIND_NOW", "(FLAGS_1) Flags: NOW PIE"))
        for invalid in (
            "", good.replace("Type:", "Missing:"), good.replace("DYN", "EXEC"),
            good.replace("INTERP", "NOTE"), good.replace("GNU_RELRO", "NOTE"),
            good.replace("GNU_STACK", "NOTE"), good.replace("RW 0x10", "RWE 0x10", 1),
            good.replace("R E", "RWE"), good.replace("RW 0x1000", "RW E 0x1000"),
            good.replace("BIND_NOW", "ORIGIN"), good + "\n 0x16 (TEXTREL) 0x0",
            good + "\n 0x1 (NEEDED) Shared library: [libpython3.14.so.1.0]",
        ):
            with self.subTest(invalid=invalid), self.assertRaisesRegex(RuntimeError, "PIE embedding"):
                require_pie_embedding_headers(invalid)

    def test_pic_stays_in_the_linux_interpreter_build(self):
        with patch.dict(os.environ, {"CFLAGS": "-O2", "CFLAGS_NODIST": "-fstack-protector-strong"}):
            env = unix_build_env("linux", "3.14.10")
            self.assertEqual(env["CFLAGS_NODIST"], "-fstack-protector-strong -fPIC")
            self.assertEqual(env["CFLAGS"], "-O2")
            self.assertEqual(os.environ["CFLAGS_NODIST"], "-fstack-protector-strong")
            self.assertEqual(unix_build_env("windows", "3.14.10")["CFLAGS_NODIST"],
                             "-fstack-protector-strong")


@unittest.skipUnless(sys.platform.startswith("linux"), "Linux ELF test")
class LinuxRuntimeTests(unittest.TestCase):
    def setUp(self):
        for tool in ("cc", "patchelf", "readelf"):
            self.assertIsNotNone(shutil.which(tool), f"Linux regression requires {tool}")

    def test_embedding_links_installed_static_library_without_publishing_probe(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            (root / "bin").mkdir()
            (root / "lib").mkdir()
            (root / "Programs").mkdir()
            interpreter = root / "bin" / "python3"
            interpreter.symlink_to(sys.executable)
            import sysconfig
            library = root / "lib" / sysconfig.get_config_var("LIBRARY")
            src = root / "entry.c"
            src.write_text("extern int value(void); int main(void) { return value(); }")
            subprocess.run(["cc", "-fPIE", "-c", str(src), "-o", str(root / "Programs/python.o")],
                           check=True)
            src.write_text("int value(void) { return 0; }")
            subprocess.run(["cc", "-fPIC", "-c", str(src), "-o", str(root / "value.o")], check=True)
            env = {**os.environ, "CC": "cc"}
            with self.assertRaisesRegex(RuntimeError, "missing"):
                verify_linux_pie_embedding(root, root, env)
            subprocess.run(["ar", "rcs", str(library), str(root / "value.o")], check=True)
            before = set(root.rglob("*"))
            verify_linux_pie_embedding(root, root, env)
            self.assertEqual(set(root.rglob("*")), before)
            other = root / "lib" / "python3.fixture" / "config-test" / library.name
            other.parent.mkdir(parents=True)
            shutil.copyfile(library, other)
            verify_linux_pie_embedding(root, root, env)
            other.write_bytes(b"stale archive")
            with self.assertRaisesRegex(RuntimeError, "Inconsistent"):
                verify_linux_pie_embedding(root, root, env)

    def library(self, source, output, *options):
        subprocess.run(["cc", "-shared", "-fPIC", str(source), "-o", str(output), *options],
                       check=True, capture_output=True, text=True)

    def fixture(self, root, *, large_alignment=False):
        alignment = ["-Wl,-z,max-page-size=0x200000"] if large_alignment else []
        package, host = root / "python", root / "host"
        lib = package / "lib"
        extension = lib / "python3.fixture/lib-dynload/consumer.so"
        extension.parent.mkdir(parents=True)
        (package / "bin").mkdir()
        host.mkdir()
        source = root / "dependency.c"
        source.write_text("int dependency_value(void) { return VALUE; }\n")
        for directory, version, value in ((lib, "OLD_1", 1), (host, "NEW_2", 2)):
            versions = directory / "versions.map"
            versions.write_text(version + " { global: dependency_value; local: *; };\n")
            self.library(source, directory / "libfixture.so.1", f"-DVALUE={value}",
                         "-Wl,-soname,libfixture.so.1", f"-Wl,--version-script={versions}", *alignment)
        consumer = root / "consumer.c"
        consumer.write_text("extern int dependency_value(void); int result(void) { return dependency_value(); }\n")
        self.library(consumer, extension, f"-L{lib}", "-l:libfixture.so.1", "-Wl,-rpath,$ORIGIN/../..", *alignment)
        self.library(consumer, host / "libhost.so", f"-L{host}", "-l:libfixture.so.1", "-Wl,-rpath,$ORIGIN", *alignment)
        return package, host, extension.relative_to(package)

    def load(self, extension, host, reverse=False):
        paths = [(str(extension), 1), (str(host / "libhost.so"), 2)]
        if reverse:
            paths.reverse()
        code = "import ctypes\n" + "\n".join(
            f"assert ctypes.CDLL({path!r}).result() == {value}" for path, value in paths)
        return subprocess.run([sys.executable, "-I", "-c", code], capture_output=True, text=True)

    def test_private_dependencies_coexist_with_host_versions_in_both_orders_after_relocation(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            package, host, extension = self.fixture(root)
            broken = self.load(package / extension, host)
            self.assertNotEqual(broken.returncode, 0)
            self.assertIn("NEW_2", broken.stderr)
            configure_linux_runtime(package)
            moved = root / "relocated python"
            package.rename(moved)
            self.assertFalse((moved / "lib/libfixture.so.1").exists())
            self.assertTrue(validate_linux_runtime(moved)["passed"])
            for reverse in (False, True):
                run = self.load(moved / extension, host, reverse)
                self.assertEqual(run.returncode, 0, run.stderr)

    def test_conflicting_sonames_fail_before_artifact_mutation(self):
        with tempfile.TemporaryDirectory() as temporary:
            package, _, _ = self.fixture(Path(temporary))
            original = package / "lib/libfixture.so.1"
            alias = package / "lib/libfixture.so"
            alias.write_bytes(original.read_bytes() + b"different-build")
            with self.assertRaisesRegex(RuntimeError, "Conflicting bundled library identity"):
                configure_linux_runtime(package)
            self.assertTrue(original.exists())
            self.assertTrue(alias.exists())

    def test_large_segment_alignment_survives_dependency_and_string_table_growth(self):
        with tempfile.TemporaryDirectory() as temporary:
            package, host, extension = self.fixture(Path(temporary), large_alignment=True)
            configure_linux_runtime(package)
            self.assertTrue(validate_linux_runtime(package)["passed"])
            run = self.load(package / extension, host)
            self.assertEqual(run.returncode, 0, run.stderr)

    def test_library_without_soname_receives_private_identity(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            package, _, _ = self.fixture(root)
            source = root / "unnamed.c"
            source.write_text("int result(void) { return 42; }\n")
            self.library(source, package / "lib/libunnamed.so")
            configure_linux_runtime(package)
            libraries = list((package / "lib").glob("libpyportable-*-libunnamed.so"))
            self.assertEqual(len(libraries), 1)
            code = f"import ctypes; assert ctypes.CDLL({str(libraries[0])!r}).result() == 42"
            run = subprocess.run([sys.executable, "-I", "-c", code], capture_output=True, text=True)
            self.assertEqual(run.returncode, 0, run.stderr)
            self.assertTrue(validate_linux_runtime(package)["passed"])

    def test_compiler_object_files_are_preserved_without_elf_rewriting(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            package, _, _ = self.fixture(root)
            source = root / "object.c"
            source.write_text("int value(void) { return 42; }\n")
            target = package / "lib/python.o"
            subprocess.run(["cc", "-c", str(source), "-o", str(target)], check=True)
            original = target.read_bytes()
            configure_linux_runtime(package)
            self.assertEqual(target.read_bytes(), original)
            self.assertTrue(validate_linux_runtime(package)["passed"])

    def test_validation_rejects_launcher_environment_leak_and_generic_libraries(self):
        with tempfile.TemporaryDirectory() as temporary:
            package, _, _ = self.fixture(Path(temporary))
            result = validate_linux_runtime(package)
            self.assertFalse(result["passed"])
            configure_linux_runtime(package)
            (package / "bin/python3").write_text("#!/bin/sh\nexport LD_LIBRARY_PATH=bad\n")
            result = validate_linux_runtime(package)
            self.assertFalse(result["passed"])
            self.assertTrue(any("launcher" in failure for failure in result["failures"]))


if __name__ == "__main__":
    unittest.main()
