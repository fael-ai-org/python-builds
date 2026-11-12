"""Source-policy identity binding and post-compilation measurement contract."""
import hashlib
import io
import json
from pathlib import Path
import sys
import tarfile
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
from build_license_policy import BuildLicenseCollector, POLICY, homebrew_identity, rpm_identity
from distribution_licenses import MANIFEST, validate_licenses


class BuildLicensePolicyTests(unittest.TestCase):
    def fixture(self, base):
        stage, materials = base / "stage", base / "materials"
        stage.mkdir()
        (materials / "licenses").mkdir(parents=True)
        text = b"Example license terms."
        (materials / "licenses/LICENSE.txt").write_bytes(text)
        source = stage / "Python-3.13.18.tgz"
        with tarfile.open(source, "w:gz") as package:
            for name, content in {"Modules/Setup.stdlib.in": b"@MODULE__HASHLIB_TRUE@_hashlib _hashopenssl.c\n", "Modules/_hashopenssl.c": b"/* source fixture */"}.items():
                member = tarfile.TarInfo("Python-3.13.18/" + name)
                member.size = len(content)
                package.addfile(member, io.BytesIO(content))
        context = {"python_version": "3.13.18", "target_os": "linux", "target_arch": "x86_64", "source_sha256": hashlib.sha256(source.read_bytes()).hexdigest(), "cpython_tag_commit_sha": "b" * 40}
        identity = {"kind": "cpython-source", "source_sha256": context["source_sha256"], "cpython_tag_commit_sha": context["cpython_tag_commit_sha"]}
        policy = {"schema_version": 1, "kind": "build-source-policy", "distribution": context, "components": [{
            "id": "cpython", "version": context["python_version"], "license": "PSF-2.0",
            "origin": {"url": "https://example.org/Python.tgz", "sha256": context["source_sha256"]},
            "provenance": identity, "output_patterns": ["python/bin/python*", "python/lib/python*/lib-dynload/*"],
            "license_files": [{"path": "licenses/LICENSE.txt", "sha256": hashlib.sha256(text).hexdigest()}], "obligations": {},
        }]}
        self.save(materials, policy)
        (stage / "METADATA.json").write_text(json.dumps(context), encoding="utf-8")
        return stage, materials, source, context, policy

    def save(self, materials, policy):
        (materials / POLICY).write_text(json.dumps(policy), encoding="utf-8")

    def built(self, stage, source, collector):
        src = stage / "Python-3.13.18"
        collector.register_source(source, src)
        src.mkdir()
        (src / "python").write_bytes(b"\x7fELFcompiled-original")
        destination = stage / "python/bin/python3.13"
        destination.parent.mkdir(parents=True)
        destination.write_bytes((src / "python").read_bytes())
        collector.capture_cpython(stage, "linux")
        return destination

    def test_final_hashes_are_measured_after_relocation_or_strip(self):
        with tempfile.TemporaryDirectory() as tmp:
            stage, materials, source, context, _ = self.fixture(Path(tmp))
            collector = BuildLicenseCollector(materials, context)
            destination = self.built(stage, source, collector)
            destination.write_bytes(b"\x7fELFstripped-output")
            collector.install(stage)
            manifest = json.loads((stage / MANIFEST).read_text())
            component = manifest["components"][0]
            name = "python/bin/python3.13"
            self.assertEqual(component["file_sha256"][name], hashlib.sha256(destination.read_bytes()).hexdigest())
            self.assertNotEqual(component["file_sha256"][name], component["build_provenance"]["inputs"][name]["input_sha256"])
            self.assertTrue(validate_licenses(stage)["passed"])

    def test_new_native_output_is_not_implicitly_first_party(self):
        with tempfile.TemporaryDirectory() as tmp:
            stage, materials, source, context, _ = self.fixture(Path(tmp))
            collector = BuildLicenseCollector(materials, context)
            self.built(stage, source, collector)
            (stage / "python/bin/unknown").write_bytes(b"\x7fELFunknown")
            with self.assertRaisesRegex(ValueError, "Unrecorded"):
                collector.install(stage)
            self.assertFalse((stage / MANIFEST).exists())

    def test_final_path_patterns_apply_after_relocation_and_reject_ambiguous_owners(self):
        with tempfile.TemporaryDirectory() as tmp:
            stage, materials, source, context, policy = self.fixture(Path(tmp))
            component = policy["components"][0]
            component["output_patterns"] = ["python/bin/final-python"]
            self.save(materials, policy)
            collector = BuildLicenseCollector(materials, context)
            destination = self.built(stage, source, collector)
            observed = collector.observed.pop(destination.relative_to(stage).as_posix())
            final = destination.with_name("final-python")
            destination.rename(final)
            collector.observed[final.relative_to(stage).as_posix()] = observed
            duplicate = dict(component, id="duplicate-owner")
            collector.policy["components"].append(duplicate)
            with self.assertRaisesRegex(ValueError, "exactly one"):
                collector.install(stage)
            self.assertFalse((stage / MANIFEST).exists())
            collector.policy["components"].pop()
            collector.install(stage)
            self.assertTrue(validate_licenses(stage)["passed"])

    def test_wrong_target_and_predicted_hash_inventory_rejected_before_build(self):
        with tempfile.TemporaryDirectory() as tmp:
            _, materials, _, context, policy = self.fixture(Path(tmp))
            with self.assertRaisesRegex(ValueError, "target"):
                BuildLicenseCollector(materials, {**context, "target_arch": "arm64"})
            policy["components"][0]["file_sha256"] = {"future-file": "a" * 64}
            self.save(materials, policy)
            with self.assertRaisesRegex(ValueError, "predict"):
                BuildLicenseCollector(materials, context)

    def test_modified_source_archive_and_reused_source_tree_rejected(self):
        with tempfile.TemporaryDirectory() as tmp:
            stage, materials, source, context, _ = self.fixture(Path(tmp))
            collector = BuildLicenseCollector(materials, context)
            src = stage / "Python-3.13.18"
            src.mkdir()
            with self.assertRaisesRegex(ValueError, "fresh"):
                collector.register_source(source, src)
            source.write_bytes(source.read_bytes() + b"tamper")
            with self.assertRaisesRegex(ValueError, "differs"):
                collector.register_source(source, stage / "new-source")

    def test_canonical_module_owner_from_setup_supports_different_source_name(self):
        with tempfile.TemporaryDirectory() as tmp:
            stage, materials, source, context, _ = self.fixture(Path(tmp))
            collector = BuildLicenseCollector(materials, context)
            src = stage / "Python-3.13.18"
            collector.register_source(source, src)
            compiled = src / "Modules/_hashlib.cpython-313-x86_64-linux-gnu.so"
            compiled.parent.mkdir(parents=True)
            compiled.write_bytes(b"\x7fELFmodule")
            destination = stage / "python/lib/python3.13/lib-dynload" / compiled.name
            destination.parent.mkdir(parents=True)
            destination.write_bytes(compiled.read_bytes())
            collector.capture_cpython(stage, "linux")
            self.assertIn(destination.relative_to(stage).as_posix(), collector.observed)

    def test_exact_dependency_identity_mismatch_rejected(self):
        with tempfile.TemporaryDirectory() as tmp:
            stage, materials, _, context, _ = self.fixture(Path(tmp))
            collector = BuildLicenseCollector(materials, context)
            dependency = stage / "external.so"
            dependency.write_bytes(b"\x7fELFexternal")
            with patch("build_license_policy.rpm_identity", return_value={"kind": "rpm", "name": "example", "version": "2"}):
                with self.assertRaisesRegex(ValueError, "reviewed dependency identity"):
                    collector.copied_dependency(stage, dependency, stage / "python/lib/example.so", "linux")

    def test_installed_rpm_modified_bytes_rejected(self):
        with tempfile.TemporaryDirectory() as tmp:
            source = Path(tmp) / "example.so"
            source.write_bytes(b"modified")
            with patch("build_license_policy._output", side_effect=["example\n0\n1.0\n1\nx86_64\nexample-1.0-1.src.rpm\nExample", "8\n" + str(source) + "\t" + "a" * 64]):
                with self.assertRaisesRegex(ValueError, "differs from package"):
                    rpm_identity(source)

    def test_homebrew_recipe_and_version_are_bound_but_receipt_timestamp_is_measurement(self):
        with tempfile.TemporaryDirectory() as tmp:
            prefix = Path(tmp) / "Cellar/example/1.2.3"
            (prefix / "lib").mkdir(parents=True)
            source = prefix / "lib/example.dylib"
            source.write_bytes(b"native")
            (prefix / ".brew").mkdir()
            (prefix / ".brew/example.rb").write_text('url "https://example.org/source.tar.gz"\nsha256 "' + "a" * 64 + '"\nbottle do\n sha256 "' + "b" * 64 + '"\nend\n')
            receipt = {"source": {"tap": "example/core", "spec": "stable", "versions": {"stable": "1.2.3"}}, "poured_from_bottle": True, "time": 1}
            path = prefix / "INSTALL_RECEIPT.json"
            path.write_text(json.dumps(receipt))
            identity, measurement = homebrew_identity(source)
            receipt["time"] = 2
            path.write_text(json.dumps(receipt))
            second, changed = homebrew_identity(source)
            self.assertEqual(identity, second)
            self.assertNotEqual(measurement, changed)
            self.assertEqual(identity["cellar_version"], "1.2.3")


if __name__ == "__main__":
    unittest.main()
