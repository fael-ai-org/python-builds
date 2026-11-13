"""Focused packaging journey and refusal paths for dependency licensing."""
import hashlib
import io
import json
import os
import shutil
from pathlib import Path
import sys
import tempfile
import tarfile
import unittest
from unittest.mock import patch
import zipfile

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
from build_portable import package
import build_portable
from distribution_licenses import (
    MANIFEST, install_materials, license_snapshot, seal_signed_licenses, validate_licenses, _licenses,
)


class DistributionLicenseTests(unittest.TestCase):
    def test_reviewed_gcc_exception_keeps_unexcepted_copyleft_requirements(self):
        for expression, succeeds in [
            ("dtoa AND MIT", True),
            ("TCL AND (GPL-3.0-or-later WITH GCC-exception-3.1)", True),
            ("GPL-3.0-or-later AND (GPL-3.0-or-later WITH GCC-exception-3.1)", False),
        ]:
            with self.subTest(expression=expression), tempfile.TemporaryDirectory() as tmp:
                runtime, materials, manifest = self.fixture(Path(tmp), expression)
                component = manifest['components'][0]
                component['obligations']['notice'] = component['license_files']
                (materials / MANIFEST).write_text(json.dumps(manifest), encoding='utf-8')
                if succeeds:
                    self.assertTrue(install_materials(runtime, materials)['passed'])
                else:
                    with self.assertRaisesRegex(ValueError, 'corresponding source'):
                        install_materials(runtime, materials)

    def test_unknown_or_unbound_exceptions_are_rejected(self):
        for expression in ['GPL-3.0-only WITH Unknown-exception', 'MIT WITH GCC-exception-3.1',
                           '(GPL-3.0-only) WITH GCC-exception-3.1', 'GPL-3.0-only WITH']:
            with self.subTest(expression=expression), self.assertRaises(ValueError):
                _licenses(expression)
        with tempfile.TemporaryDirectory() as tmp:
            runtime, materials, _ = self.fixture(Path(tmp), 'GPL-3.0-only WITH GCC-exception-3.1')
            with self.assertRaisesRegex(ValueError, 'eligibility evidence'):
                install_materials(runtime, materials)

    def fixture(self, base, license_name="PSF-2.0"):
        runtime, materials = base / "runtime", base / "materials"
        (runtime / "python").mkdir(parents=True)
        (runtime / "python/python.exe").write_bytes(b"MZfixture-signed-native-bytes")
        (materials / "licenses").mkdir(parents=True)
        text = materials / "licenses/LICENSE.txt"
        text.write_text("fixture license terms", encoding="utf-8")
        record = {"path": "licenses/LICENSE.txt", "sha256": hashlib.sha256(text.read_bytes()).hexdigest()}
        metadata = {"python_version": "3.13.18", "target_os": "windows", "target_arch": "x86_64",
                    "source_sha256": "a" * 64, "cpython_tag_commit_sha": "b" * 40}
        (runtime / "METADATA.json").write_text(json.dumps(metadata), encoding="utf-8")
        manifest = {"schema_version": 1, "distribution": metadata, "components": [{
            "id": "cpython" if license_name == "PSF-2.0" else "sample-gpl-library",
            "version": "3.13.18", "license": license_name,
            "origin": {"url": "https://example.org/source.tar.gz", "sha256": "a" * 64},
            "files": ["python/python.exe"], "license_files": [record], "obligations": {},
            "file_sha256": {"python/python.exe": hashlib.sha256(
                (runtime / "python/python.exe").read_bytes()).hexdigest()},
        }]}
        (materials / MANIFEST).write_text(json.dumps(manifest), encoding="utf-8")
        return runtime, materials, manifest

    def test_materials_package_extract_validate_preserves_signed_binary(self):
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            runtime, materials, _ = self.fixture(base)
            original = (runtime / "python/python.exe").read_bytes()
            result = install_materials(runtime, materials)
            self.assertEqual(result["native_files"], 1)
            archive = package(runtime, base / "dist", "python-fixture", "windows")
            with zipfile.ZipFile(archive) as source:
                self.assertEqual(source.read("python/python.exe"), original)
                self.assertIn(MANIFEST, source.namelist())
                self.assertIn("licenses/LICENSE.txt", source.namelist())
                source.extractall(base / "extracted")
            self.assertTrue(validate_licenses(base / "extracted")["passed"])

    def test_unreviewed_native_dependency_blocks_packaging(self):
        with tempfile.TemporaryDirectory() as tmp:
            runtime, materials, _ = self.fixture(Path(tmp))
            install_materials(runtime, materials)
            (runtime / "python/unknown.dll").write_bytes(b"MZunknown")
            with self.assertRaisesRegex(ValueError, "lack reviewed licensing"):
                package(runtime, Path(tmp) / "dist", "unsafe", "windows")
            self.assertFalse((Path(tmp) / "dist/unsafe.zip").exists())

    def test_missing_or_changed_license_and_unknown_version_are_rejected(self):
        for mutation in ("missing", "changed", "version", "source", "path"):
            with self.subTest(mutation=mutation), tempfile.TemporaryDirectory() as tmp:
                runtime, materials, manifest = self.fixture(Path(tmp))
                component = manifest["components"][0]
                if mutation == "missing":
                    (materials / "licenses/LICENSE.txt").unlink()
                elif mutation == "changed":
                    (materials / "licenses/LICENSE.txt").write_text("different terms")
                elif mutation == "version":
                    component["version"] = ""
                elif mutation == "source":
                    component["origin"]["sha256"] = "not-a-hash"
                else:
                    component["files"] = ["../elsewhere.dll"]
                (materials / MANIFEST).write_text(json.dumps(manifest), encoding="utf-8")
                with self.assertRaises(ValueError):
                    install_materials(runtime, materials)

    def test_copyleft_requires_source_and_build_and_lgpl_relinking_materials(self):
        for license_name in ("GPL-2.0-or-later", "GPL-3.0-only", "LGPL-2.1-or-later"):
            with self.subTest(license_name=license_name), tempfile.TemporaryDirectory() as tmp:
                runtime, materials, manifest = self.fixture(Path(tmp), license_name)
                with self.assertRaisesRegex(ValueError, "corresponding source"):
                    install_materials(runtime, materials)
                self.assertFalse((runtime / MANIFEST).exists())
                component = manifest["components"][0]
                source = materials / "licenses/source.tar.gz"
                with tarfile.open(source, "w:gz") as archive:
                    member = tarfile.TarInfo("source/fixture.c")
                    member.size = len(b"fixture source")
                    archive.addfile(member, io.BytesIO(b"fixture source"))
                record = {"path": "licenses/source.tar.gz",
                          "sha256": hashlib.sha256(source.read_bytes()).hexdigest()}
                component["origin"]["sha256"] = record["sha256"]
                component["obligations"] = {"corresponding-source": [record],
                                            "build-instructions": component["license_files"]}
                if license_name.startswith("LGPL"):
                    component["obligations"]["relinking-information"] = component["license_files"]
                (materials / MANIFEST).write_text(json.dumps(manifest), encoding="utf-8")
                self.assertTrue(install_materials(runtime, materials)["passed"])

    def test_materials_cannot_overwrite_runtime_binaries(self):
        with tempfile.TemporaryDirectory() as tmp:
            runtime, materials, manifest = self.fixture(Path(tmp))
            component = manifest["components"][0]
            component["license_files"][0]["path"] = "python/python.exe"
            (materials / "python").mkdir()
            (materials / "python/python.exe").write_bytes(b"replacement")
            component["license_files"][0]["sha256"] = hashlib.sha256(b"replacement").hexdigest()
            (materials / MANIFEST).write_text(json.dumps(manifest), encoding="utf-8")
            original = (runtime / "python/python.exe").read_bytes()
            with self.assertRaisesRegex(ValueError, "under licenses"):
                install_materials(runtime, materials)
            self.assertEqual((runtime / "python/python.exe").read_bytes(), original)

    def test_license_text_cannot_be_used_as_corresponding_source(self):
        with tempfile.TemporaryDirectory() as tmp:
            runtime, materials, manifest = self.fixture(Path(tmp))
            install_materials(runtime, materials)
            item = manifest["components"][0]
            item["id"] = "sample-gpl-library"
            item["license"] = "GPL-3.0-or-later"
            item["origin"]["sha256"] = item["license_files"][0]["sha256"]
            item["obligations"] = {"corresponding-source": item["license_files"],
                                    "build-instructions": item["license_files"]}
            (runtime / MANIFEST).write_text(json.dumps(manifest), encoding="utf-8")
            with self.assertRaisesRegex(ValueError, "not a placeholder"):
                validate_licenses(runtime)

    def test_noncanonical_licenses_and_stale_source_context_are_rejected_before_writes(self):
        for mutation in ["GPL v3", "gpl-3.0-only", "Unknown-License", "source", "version", "native"]:
            with self.subTest(mutation=mutation), tempfile.TemporaryDirectory() as tmp:
                runtime, materials, manifest = self.fixture(Path(tmp))
                if mutation == "source":
                    manifest["distribution"]["source_sha256"] = "c" * 64
                elif mutation == "version":
                    manifest["distribution"]["python_version"] = "3.13.19"
                elif mutation == "native":
                    (runtime / "python/python.exe").write_bytes(b"MZdifferent-dependency-build")
                else:
                    manifest["components"][0]["license"] = mutation
                (materials / MANIFEST).write_text(json.dumps(manifest), encoding="utf-8")
                with self.assertRaises(ValueError):
                    install_materials(runtime, materials)
                self.assertFalse((runtime / MANIFEST).exists())
                self.assertFalse((runtime / "licenses").exists())

    def test_failed_copy_rolls_back_only_owned_files_and_can_retry(self):
        with tempfile.TemporaryDirectory() as tmp:
            runtime, materials, _ = self.fixture(Path(tmp))
            (runtime / "licenses").mkdir()
            unrelated = runtime / "licenses/keep.txt"
            unrelated.write_bytes(b"another owner's content")
            with patch("distribution_licenses.shutil.copyfileobj", side_effect=OSError("fixture failure")):
                with self.assertRaises(OSError):
                    install_materials(runtime, materials)
            self.assertFalse((runtime / MANIFEST).exists())
            self.assertFalse((runtime / "licenses/LICENSE.txt").exists())
            self.assertEqual(unrelated.read_bytes(), b"another owner's content")
            self.assertTrue(install_materials(runtime, materials)["passed"])

    @unittest.skipIf(os.name == "nt", "POSIX symlink; Windows has its own junction regression")
    def test_material_destination_link_cannot_escape_runtime(self):
        with tempfile.TemporaryDirectory() as tmp:
            runtime, materials, _ = self.fixture(Path(tmp))
            outside = Path(tmp) / "outside"
            outside.mkdir()
            (runtime / "licenses").symlink_to(outside, target_is_directory=True)
            with self.assertRaisesRegex(ValueError, "escape"):
                install_materials(runtime, materials)
            self.assertEqual(list(outside.iterdir()), [])

    @unittest.skipUnless(os.name == "nt", "Windows junction")
    def test_windows_junction_cannot_redirect_material_writes(self):
        import subprocess
        with tempfile.TemporaryDirectory() as tmp:
            runtime, materials, _ = self.fixture(Path(tmp))
            outside = Path(tmp) / "outside"
            outside.mkdir()
            subprocess.run(["cmd", "/c", "mklink", "/J", str(runtime / "licenses"), str(outside)],
                           check=True, capture_output=True)
            with self.assertRaisesRegex(ValueError, "escape"):
                install_materials(runtime, materials)
            self.assertEqual(list(outside.iterdir()), [])

    def test_verified_signing_preserves_source_hashes_and_binds_final_bytes(self):
        with tempfile.TemporaryDirectory() as tmp:
            runtime, materials, manifest = self.fixture(Path(tmp))
            install_materials(runtime, materials)
            snapshot = license_snapshot(runtime)
            binary = runtime / "python/python.exe"
            binary.write_bytes(binary.read_bytes() + b"fixture-verified-signature")
            with self.assertRaisesRegex(ValueError, "unsigned native"):
                seal_signed_licenses(runtime, snapshot, [])
            stale = runtime / (MANIFEST + ".signing.tmp")
            stale.write_bytes(b"unrelated interrupted file")
            with self.assertRaises(FileExistsError):
                seal_signed_licenses(runtime, snapshot, ["python/python.exe"])
            self.assertEqual(stale.read_bytes(), b"unrelated interrupted file")
            stale.unlink()
            seal_signed_licenses(runtime, snapshot, ["python/python.exe"])
            result = json.loads((runtime / MANIFEST).read_text())
            self.assertEqual(result["components"][0]["file_sha256"], manifest["components"][0]["file_sha256"])
            self.assertEqual(result["signed_file_sha256"]["python/python.exe"], hashlib.sha256(binary.read_bytes()).hexdigest())
            self.assertTrue(validate_licenses(runtime, allow_signed=True)["passed"])
            with self.assertRaisesRegex(ValueError, "signed-file"):
                validate_licenses(runtime)

    @unittest.skipIf(os.name == "nt", "POSIX runtime aliases")
    def test_verified_signing_covers_only_aliases_of_the_verified_target(self):
        with tempfile.TemporaryDirectory() as tmp:
            runtime, materials, manifest = self.fixture(Path(tmp))
            alias = runtime / "python/python3"
            alias.symlink_to("python.exe")
            component = manifest["components"][0]
            component["files"].append("python/python3")
            component["file_sha256"]["python/python3"] = component["file_sha256"]["python/python.exe"]
            (materials / MANIFEST).write_text(json.dumps(manifest), encoding="utf-8")
            install_materials(runtime, materials)
            snapshot = license_snapshot(runtime)
            binary = runtime / "python/python.exe"
            binary.write_bytes(binary.read_bytes() + b"verified-signature")
            seal_signed_licenses(runtime, snapshot, ["python/python.exe"])
            result = json.loads((runtime / MANIFEST).read_text())
            self.assertEqual(set(result["signed_file_sha256"]), {"python/python.exe", "python/python3"})
            self.assertTrue(validate_licenses(runtime, allow_signed=True)["passed"])

    def test_fresh_build_writes_metadata_before_installing_and_packaging_materials(self):
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            runtime, materials, manifest = self.fixture(base)
            source = b"fixture authenticated source"
            manifest["distribution"]["source_sha256"] = hashlib.sha256(source).hexdigest()
            manifest["components"][0]["origin"]["sha256"] = hashlib.sha256(source).hexdigest()
            (materials / MANIFEST).write_text(json.dumps(manifest), encoding="utf-8")

            def compile_fixture(version, arch, stage):
                shutil.copytree(runtime / "python", stage / "python")
                (stage / ("Python-" + version + ".tgz")).write_bytes(source)

            def smoke_fixture(stage, target):
                self.assertTrue((stage / "METADATA.json").is_file())
                self.assertTrue(validate_licenses(stage)["passed"])

            args = ["build_portable.py", "3.13", "--python-version", "3.13.18",
                    "--target-os", "windows", "--target-arch", "x86_64",
                    "--cpython-tag", "v3.13.18", "--cpython-tag-commit-sha", "b" * 40,
                    "--license-materials", str(materials), "--output-dir", "dist"]
            with patch.object(sys, "argv", args), patch.object(build_portable.Path, "cwd", return_value=base), \
                    patch.object(build_portable, "ensure_windows_admin"), \
                    patch.object(build_portable, "build_windows", side_effect=compile_fixture), \
                    patch.object(build_portable, "smoke_test", side_effect=smoke_fixture):
                build_portable.main()
            archive = base / "dist/python-3.13.18-windows-x86_64.zip"
            with zipfile.ZipFile(archive) as output:
                self.assertEqual(output.read("python/python.exe"), (runtime / "python/python.exe").read_bytes())
                self.assertIn(MANIFEST, output.namelist())


if __name__ == "__main__":
    unittest.main()
