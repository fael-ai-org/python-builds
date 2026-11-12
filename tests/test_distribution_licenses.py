"""Focused packaging journey and refusal paths for dependency licensing."""
import hashlib
import io
import json
from pathlib import Path
import sys
import tempfile
import tarfile
import unittest
import zipfile

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
from build_portable import package
from distribution_licenses import MANIFEST, install_materials, validate_licenses


class DistributionLicenseTests(unittest.TestCase):
    def fixture(self, base, license_name="PSF-2.0"):
        runtime, materials = base / "runtime", base / "materials"
        (runtime / "python").mkdir(parents=True)
        (runtime / "python/python.exe").write_bytes(b"MZfixture-signed-native-bytes")
        (materials / "licenses").mkdir(parents=True)
        text = materials / "licenses/LICENSE.txt"
        text.write_text("fixture license terms", encoding="utf-8")
        record = {"path": "licenses/LICENSE.txt", "sha256": hashlib.sha256(text.read_bytes()).hexdigest()}
        manifest = {"schema_version": 1, "components": [{
            "id": "cpython", "version": "3.13.18", "license": license_name,
            "origin": {"url": "https://example.org/source.tar.gz", "sha256": "a" * 64},
            "files": ["python/python.exe"], "license_files": [record], "obligations": {},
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
                component = manifest["components"][0]
                source = runtime / "licenses/source.tar.gz"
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
                (runtime / MANIFEST).write_text(json.dumps(manifest), encoding="utf-8")
                self.assertTrue(validate_licenses(runtime)["passed"])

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
            item["license"] = "GPL-3.0-or-later"
            item["origin"]["sha256"] = item["license_files"][0]["sha256"]
            item["obligations"] = {"corresponding-source": item["license_files"],
                                    "build-instructions": item["license_files"]}
            (runtime / MANIFEST).write_text(json.dumps(manifest), encoding="utf-8")
            with self.assertRaisesRegex(ValueError, "not a placeholder"):
                validate_licenses(runtime)


if __name__ == "__main__":
    unittest.main()
