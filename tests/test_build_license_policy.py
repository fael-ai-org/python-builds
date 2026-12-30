"""Source-policy identity binding and post-compilation measurement contract."""
import hashlib
import io
import json
from pathlib import Path
import sys
import tarfile
import tempfile
import unittest
import zipfile
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
from build_license_policy import BuildLicenseCollector, POLICY, homebrew_identity, rpm_identity
from distribution_licenses import MANIFEST, validate_licenses


class BuildLicensePolicyTests(unittest.TestCase):
    def fixture(self, base, wheels=None, *, version="3.13.18", members=None):
        stage, materials = base / "stage", base / "materials"
        stage.mkdir()
        (materials / "licenses").mkdir(parents=True)
        text = b"Example license terms."
        (materials / "licenses/LICENSE.txt").write_bytes(text)
        source = stage / f"Python-{version}.tgz"
        with tarfile.open(source, "w:gz") as package:
            for name, content in (members or {"Modules/Setup.stdlib.in": b"@MODULE__HASHLIB_TRUE@_hashlib _hashopenssl.c\n", "Modules/_hashopenssl.c": b"/* source fixture */"}).items():
                member = tarfile.TarInfo(f"Python-{version}/" + name)
                member.size = len(content)
                package.addfile(member, io.BytesIO(content))
            for name, content in (wheels or {}).items():
                member = tarfile.TarInfo(f"Python-{version}/Lib/ensurepip/_bundled/" + name)
                member.size = len(content)
                package.addfile(member, io.BytesIO(content))
        context = {"python_version": version, "target_os": "linux", "target_arch": "x86_64", "source_sha256": hashlib.sha256(source.read_bytes()).hexdigest(), "cpython_tag_commit_sha": "b" * 40}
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

    def test_mac_31411_source_matches_both_policies_before_extraction(self):
        import build_portable
        materials = Path(__file__).resolve().parents[1] / "config/distribution-licenses"
        for arch in ("arm64", "x86_64"):
            with self.subTest(arch=arch), tempfile.TemporaryDirectory() as tmp:
                stage = Path(tmp)
                policy = materials / f"python-3.14.11-macos-{arch}"
                context = {"python_version": "3.14.11", "target_os": "macos", "target_arch": arch}
                collector = BuildLicenseCollector(policy, context)
                with (patch.object(build_portable, "download_verified_source", side_effect=AssertionError),
                      patch.object(tarfile.TarFile, "extractall", side_effect=InterruptedError) as extract):
                    with self.assertRaises(InterruptedError):
                        build_portable.build_unix("3.14.11", stage, "macos", arch, collector=collector)
                    extract.assert_called_once_with(stage)
                    staged = stage / "Python-3.14.11.tgz"
                    self.assertEqual(build_portable.sha256sum(staged), collector.policy["distribution"]["source_sha256"])
                    collector.policy["distribution"]["source_sha256"] = "0" * 64
                    with self.assertRaisesRegex(ValueError, "source archive differs"):
                        build_portable.build_unix("3.14.11", stage, "macos", arch, collector=collector)
                    extract.assert_called_once()

    def test_macos_build_executable_matches_configured_suffix_and_bytes(self):
        for suffix in ("", ".exe"):
            with self.subTest(suffix=suffix), tempfile.TemporaryDirectory() as tmp:
                stage, materials, source, context, policy = self.fixture(Path(tmp))
                context["target_os"] = "macos"
                self.save(materials, policy)
                collector = BuildLicenseCollector(materials, context)
                src = stage / "Python-3.13.18"
                collector.register_source(source, src)
                src.mkdir()
                makefile = src / "Makefile"
                makefile.write_text("BUILDEXE=\t" + suffix + "\n", encoding="utf-8")
                destination = stage / "python/bin/python3.13"
                destination.parent.mkdir(parents=True)
                destination.write_bytes(b"\xcf\xfa\xed\xfeinterpreter")
                (src / ("python" if suffix else "python.exe")).write_bytes(destination.read_bytes())
                with self.assertRaisesRegex(ValueError, "Missing canonical"):
                    collector.capture_cpython(stage, "macos")
                makefile.write_text("BUILDEXE=../other\n", encoding="utf-8")
                with self.assertRaisesRegex(ValueError, "suffix"):
                    collector.capture_cpython(stage, "macos")
                makefile.write_text("BUILDEXE=\t" + suffix + "\n", encoding="utf-8")
                (src / ("python" + suffix)).write_bytes(destination.read_bytes())
                collector.capture_cpython(stage, "macos")

    def test_linux_bundled_launchers_bind_member_path_and_digest(self):
        for package, member in (("setuptools", "setuptools/cli-arm64.exe"),
                                ("pip", "pip/_vendor/distlib/t32.exe")):
            with self.subTest(package=package), tempfile.TemporaryDirectory() as tmp:
                buffer = io.BytesIO()
                with zipfile.ZipFile(buffer, "w") as wheel:
                    wheel.writestr(package + "-1.dist-info/METADATA", f"Name: {package}\nVersion: 1\n")
                    wheel.writestr(package + "/_vendor/inner-1.dist-info/METADATA", "Name: inner\nVersion: 1\n")
                    wheel.writestr(member, b"MZlauncher")
                filename = package + "-1-py3-none-any.whl"
                stage, materials, source, context, policy = self.fixture(Path(tmp), {filename: buffer.getvalue()})
                digest = hashlib.sha256(buffer.getvalue()).hexdigest()
                identity = dict(policy["components"][0]["provenance"], kind="cpython-bundled-wheel",
                                wheel=filename, wheel_sha256=digest, name=package, version="1")
                path = "python/lib/python3.13/site-packages/" + member
                policy["components"].append(dict(policy["components"][0], id=package, version="1",
                    origin={"url": "https://example.org/" + filename, "sha256": digest},
                    provenance=identity, output_patterns=[path]))
                self.save(materials, policy)
                collector = BuildLicenseCollector(materials, context)
                self.built(stage, source, collector)
                target = stage / path
                target.parent.mkdir(parents=True)
                target.write_bytes(b"MZaltered")
                with self.assertRaisesRegex(ValueError, "ownership"):
                    collector.capture_cpython(stage, "linux")
                target.write_bytes(b"MZlauncher")
                other = target.rename(target.with_name("gui.exe"))
                with self.assertRaisesRegex(ValueError, "ownership"):
                    collector.capture_cpython(stage, "linux")
                other.rename(target)
                collector.capture_cpython(stage, "linux")
                collector.install(stage)
                self.assertTrue(validate_licenses(stage)["passed"])

    def test_competing_top_level_wheel_owners_are_rejected(self):
        with tempfile.TemporaryDirectory() as tmp:
            buffer = io.BytesIO()
            with zipfile.ZipFile(buffer, "w") as wheel:
                for name in ("first", "second"):
                    wheel.writestr(name + "-1.dist-info/METADATA", f"Name: {name}\nVersion: 1\n")
            stage, materials, source, context, _ = self.fixture(
                Path(tmp), {"first-1-py3-none-any.whl": buffer.getvalue()})
            with self.assertRaisesRegex(ValueError, "unique package metadata"):
                BuildLicenseCollector(materials, context).register_source(source, stage / "source")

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

    def test_legacy_setup_module_names_still_require_identical_build_bytes(self):
        members = {"setup.py": b"# legacy setup", "Modules/_hashopenssl.c": b"hash",
                   "Modules/_sqlite/module.c": b"sqlite"}
        with tempfile.TemporaryDirectory() as tmp:
            stage, materials, source, context, _ = self.fixture(
                Path(tmp), version="3.10.22", members=members)
            collector = BuildLicenseCollector(materials, context)
            src = stage / "Python-3.10.22"
            collector.register_source(source, src)
            built = src / "build/lib.linux-x86_64-3.10"
            installed = stage / "python/lib/python3.10/lib-dynload"
            built.mkdir(parents=True)
            installed.mkdir(parents=True)
            for name in ("_hashlib.so", "_sqlite3.so"):
                (built / name).write_bytes(b"\x7fELF" + name.encode())
                (installed / name).write_bytes((built / name).read_bytes())
            collector.capture_cpython(stage, "linux")
            self.assertEqual(len(collector.observed), 2)
            (installed / "_hashlib.so").write_bytes(b"\x7fELFchanged")
            collector.observed.clear()
            with self.assertRaisesRegex(ValueError, "Missing canonical"):
                collector.capture_cpython(stage, "linux")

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

    @unittest.skipIf(sys.platform == "win32", "Linux RPM directory aliases")
    def test_rpm_directory_alias_requires_unique_owner_and_unchanged_bytes(self):
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp).resolve()
            lib = base / "usr/lib64"
            lib.mkdir(parents=True)
            alias = base / "lib64"
            alias.symlink_to(lib, target_is_directory=True)
            source = lib / "libreadline.so.6.2"
            source.write_bytes(b"package member")
            owner = "readline\n0\n6.2\n11\nx86_64\nreadline.src.rpm\nExample"
            checksum = hashlib.sha256(source.read_bytes()).hexdigest()
            row = str(alias / source.name) + "\t" + checksum
            with patch("build_license_policy._output", side_effect=[owner, "8\n" + row]):
                self.assertEqual(rpm_identity(source)["name"], "readline")
            for bad in (row + "\n" + str(source) + "\t" + checksum,
                        str(base / source.name) + "\t" + checksum, row + "0"):
                with patch("build_license_policy._output", side_effect=[owner, "8\n" + bad]):
                    with self.assertRaises(ValueError):
                        rpm_identity(source)

    def test_same_digest_aliases_follow_exact_linux_rename_map(self):
        with tempfile.TemporaryDirectory() as tmp:
            stage, materials, _, context, _ = self.fixture(Path(tmp))
            collector = BuildLicenseCollector(materials, context)
            lib = stage / "python/lib"
            lib.mkdir(parents=True)
            names = ("libsqlite3.so", "libsqlite3.so.0", "libsqlite3.so.3.54.1")
            renamed = {n: "libpyportable-" + "a" * 16 + "-" + n for n in names}
            for old, new in renamed.items():
                (lib / new).write_bytes(b"relocated")
                collector.observed["python/lib/" + old] = ({"kind": "rpm"}, {"input_sha256": "a" * 64})
            for bad in ({}, {names[0]: "libpyportable-" + "b" * 16 + "-" + names[0]}):
                with self.assertRaisesRegex(ValueError, "Cannot bind"):
                    collector.linux_relocated(stage, bad)
            collector.linux_relocated(stage, renamed)
            self.assertEqual(set(collector.observed), {"python/lib/" + p for p in renamed.values()})

    def test_installed_rpm_modified_bytes_rejected(self):
        with tempfile.TemporaryDirectory() as tmp:
            source = Path(tmp) / "example.so"
            source.write_bytes(b"modified")
            with patch("build_license_policy._output", side_effect=["example\n0\n1.0\n1\nx86_64\nexample-1.0-1.src.rpm\nExample", "8\n" + str(source) + "\t" + "a" * 64]):
                with self.assertRaisesRegex(ValueError, "differs from package"):
                    rpm_identity(source)

    def test_windows_sqlite_requires_reviewed_sources_and_matching_build_output(self):
        with tempfile.TemporaryDirectory() as tmp:
            project = "PCbuild/sqlite3.vcxproj"
            stage, materials, source, context, policy = self.fixture(
                Path(tmp), members={project: b"project"})
            context["target_os"] = "windows"
            inputs = {"sqlite3.c": b"code", "sqlite3.h": b"header", "sqlite3ext.h": b"ext"}
            identity = {"kind": "source-build", "component": "sqlite", "version": "3.50.4",
                        "source_sha256": "c" * 64, "directory": "sqlite-3.50.4.0",
                        "members": {k: hashlib.sha256(v).hexdigest() for k, v in inputs.items()},
                        "cpython": {k: context[k] for k in ("source_sha256", "cpython_tag_commit_sha")}}
            policy["components"].append(dict(
                policy["components"][0], id="sqlite", version="3.50.4", provenance=identity,
                origin={"url": "https://example.org/sqlite.zip", "sha256": "c" * 64},
                output_patterns=["python/sqlite3.dll"]))
            self.save(materials, policy)
            collector = BuildLicenseCollector(materials, context)
            src = stage / "source"
            collector.register_source(source, src)
            directory = src / "externals/sqlite-3.50.4.0"
            directory.mkdir(parents=True)
            for name, data in inputs.items():
                (directory / name).write_bytes(data)
            output = src / "PCbuild/amd64/sqlite3.dll"
            output.parent.mkdir(parents=True)
            (src / project).write_bytes(b"project")
            output.write_bytes(b"MZcompiled")
            dll = stage / "python/sqlite3.dll"
            dll.parent.mkdir()
            dll.write_bytes(output.read_bytes())
            collector.capture_cpython(stage, "windows")
            self.assertEqual(collector.observed["python/sqlite3.dll"][0], identity)
            for path in [directory / "sqlite3.c", directory / "sqlite3.h", src / project, output]:
                with self.subTest(file=path.name):
                    original = path.read_bytes()
                    path.write_bytes(b"changed")
                    fresh = BuildLicenseCollector(materials, context)
                    fresh.source_dir = src
                    fresh.source_members = collector.source_members
                    with self.assertRaises(ValueError):
                        fresh.capture_cpython(stage, "windows")
                    path.write_bytes(original)

    @unittest.skipUnless(sys.platform == "win32", "requires native Authenticode")
    def test_reviewed_vcruntime_identity_uses_embedded_certificate(self):
        materials = Path(__file__).resolve().parents[1] / "config/distribution-licenses/python-3.14.11-windows-x86_64"
        policy = json.loads((materials / POLICY).read_text(encoding="utf-8"))
        collector = BuildLicenseCollector(materials, policy["distribution"])
        matched = 0
        with tempfile.TemporaryDirectory() as tmp:
            collector.source_dir = Path(tmp)
            for component in policy["components"]:
                if not component["id"].startswith("vcruntime"):
                    continue
                dll = Path(sys.base_prefix) / Path(component["output_patterns"][0]).name
                expected = component["provenance"]
                if not dll.is_file() or hashlib.sha256(dll.read_bytes()).hexdigest() != expected["input_sha256"]:
                    continue
                actual = collector.windows_external_identity(dll, expected["input_sha256"])
                for key in ("signature_status", "signer_thumbprint", "signer_subject"):
                    self.assertEqual(actual[key], expected[key])
                matched += 1
        if not matched:
            self.skipTest("interpreter uses a different VC runtime build")

    def test_homebrew_distinguishes_stable_source_livecheck_and_tk(self):
        with tempfile.TemporaryDirectory() as tmp:
            prefix = Path(tmp) / "Cellar/tcl-tk/9.1.0"
            (prefix / ".brew").mkdir(parents=True)
            recipe = prefix / ".brew/tcl-tk.rb"
            source = prefix / "lib/libtcl.dylib"
            (prefix / "INSTALL_RECEIPT.json").write_text(json.dumps({
                "source": {"tap": "homebrew/core", "spec": "stable", "versions": {"stable": "9.1.0"}},
                "poured_from_bottle": True,
            }))
            root = '  url "https://example.org/tcl"\n'
            body = ('class TclTk < Formula\n' + root + '  sha256 "' + 'a' * 64 + '"\n'
                    '  livecheck do\n    url "https://example.org/feed"\n  end\n'
                    '  resource "tk" do\n    url "https://example.org/tk"\n'
                    '    sha256 "' + 'b' * 64 + '"\n  end\nend\n')
            recipe.write_text(body)
            identity, _ = homebrew_identity(source)
            self.assertEqual(identity["source_url"], "https://example.org/tcl")
            self.assertEqual(identity["tk_resource"], {"url": "https://example.org/tk", "sha256": "b" * 64})
            for invalid in (body.replace(root, root * 2), body.replace(root, ""),
                            body.replace("b" * 64, "bad"), body.replace('resource "tk"', 'resource "other"')):
                recipe.write_text(invalid)
                with self.assertRaises(ValueError):
                    homebrew_identity(source)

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
