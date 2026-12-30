"""Bind reviewed component obligations to measured build inputs and outputs.

The source policy contains stable input identities, never predicted compiler
output hashes. The final distribution inventory is measured after relocation.
"""
from __future__ import annotations

import copy
from email.parser import BytesParser
import fnmatch
import hashlib
import io
import json
import os
from pathlib import Path, PurePosixPath
import re
import shutil
import subprocess
import tarfile
import tempfile
import zipfile
from urllib.parse import urlsplit

from distribution_licenses import MANIFEST, _CONTEXT, _digest, _file, _material, _licenses, install_materials, native_files, requires_copyleft_source

POLICY = "BUILD-LICENSE-POLICY.json"


def _runtime_natives(stage: Path) -> set[str]:
    return native_files(stage)


def _relative(value: str) -> str:
    if not isinstance(value, str) or not value or "\\" in value or ":" in value:
        raise ValueError("Policy paths must be relative POSIX paths")
    path = PurePosixPath(value)
    if path.is_absolute() or any(part in {"", ".", ".."} for part in value.split("/")):
        raise ValueError("Policy paths must remain inside the distribution")
    return value


def _output(command: list[str], **kwargs) -> str:
    return subprocess.check_output(command, text=True, stderr=subprocess.PIPE, **kwargs).strip()


def rpm_identity(source: Path) -> dict:
    """Identify and authenticate the exact installed package member being copied."""
    names = ("name", "epoch", "version", "release", "arch", "source_rpm", "vendor")
    values = _output(["rpm", "-qf", "--qf", "%{NAME}\n%{EPOCHNUM}\n%{VERSION}\n%{RELEASE}\n%{ARCH}\n%{SOURCERPM}\n%{VENDOR}", str(source)]).splitlines()
    if len(values) != len(names) or not all(values):
        raise ValueError("Missing unambiguous RPM dependency identity")
    owner = dict(zip(names, values))
    records = _output(["rpm", "-qf", "--qf", "%{FILEDIGESTALGO}\n[%{FILENAMES}\t%{FILEDIGESTS}\n]", str(source)]).splitlines()
    algorithms = {"1": "md5", "2": "sha1", "8": "sha256", "9": "sha384", "10": "sha512"}
    algorithm = algorithms.get(records[0] if records else "")
    # Merged-/usr systems can record /lib64 while the loader resolves
    # /usr/lib64. Resolve only the directory, never a different leaf.
    expected = []
    for line in records[1:]:
        filename, separator, checksum = line.partition("\t")
        member = Path(filename)
        if separator and member.is_absolute() and member.name == source.name:
            if member.parent.resolve() == source.parent.resolve():
                expected.append(checksum)
    if not algorithm or len(expected) != 1 or not expected[0]:
        raise ValueError("RPM dependency has no supported installed-file digest")
    digest = hashlib.new(algorithm)
    with source.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(chunk)
    if digest.hexdigest() != expected[0].lower():
        raise ValueError("Installed RPM dependency differs from package metadata")
    return {"kind": "rpm", **owner}


def homebrew_identity(source: Path) -> tuple[dict, dict]:
    parts = source.parts
    if "Cellar" not in parts:
        raise ValueError("Missing resolved Homebrew Cellar dependency identity")
    index = parts.index("Cellar")
    if len(parts) <= index + 3:
        raise ValueError("Invalid Homebrew dependency location")
    formula, version = parts[index + 1:index + 3]
    prefix = Path(*parts[:index + 3])
    receipt_path = prefix / "INSTALL_RECEIPT.json"
    recipe_path = prefix / ".brew" / (formula + ".rb")
    receipt = json.loads(receipt_path.read_text(encoding="utf-8"))
    origin = receipt.get("source", {})
    if not all(origin.get(key) for key in ("tap", "spec", "versions")):
        raise ValueError("Homebrew receipt lacks source identity")
    recipe = recipe_path.read_text(encoding="utf-8")
    # Formula bodies use two spaces. Nested livecheck URLs are update feeds,
    # not source archives. Do not select the first of multiple stable URLs.
    indent = "  " if re.search(r"^class \w+ < Formula\s*$", recipe, re.M) else ""
    def field(name: str, pattern: str, body: str, pad: str) -> str:
        lines = re.findall(r"^" + pad + name + r"\b([^\n]*)", body, re.M)
        match = re.fullmatch(r'\s+"(' + pattern + r')"\s*', lines[0]) if len(lines) == 1 else None
        if not match:
            raise ValueError("Homebrew formula requires an unambiguous pinned source URL and hash")
        return match[1]

    source_url = field("url", r'https://[^"\s#]+', recipe, indent)
    source_hash = field("sha256", "[0-9a-f]{64}", recipe, indent)
    if origin["spec"] != "stable" or not origin["versions"].get("stable"):
        raise ValueError("Homebrew formula requires an unambiguous pinned source URL and hash")
    identity = {"kind": "homebrew", "formula": formula, "cellar_version": version,
                "tap": origin["tap"], "spec": origin["spec"], "versions": origin["versions"],
                "tap_git_head": origin.get("tap_git_head"), "formula_sha256": _digest(recipe_path),
                "source_url": source_url, "source_sha256": source_hash,
                "poured_from_bottle": receipt.get("poured_from_bottle")}
    if formula == "tcl-tk":
        resources = re.findall(r'^  resource "tk" do\n(.*?)^  end\s*$', recipe, re.M | re.S)
        if len(resources) != 1:
            raise ValueError("Missing unique Tk source resource")
        identity["tk_resource"] = {
            "url": field("url", r'https://[^"\s#]+', resources[0], "    "),
            "sha256": field("sha256", "[0-9a-f]{64}", resources[0], "    "),
        }
    if not isinstance(identity["poured_from_bottle"], bool):
        raise ValueError("Homebrew receipt lacks bottle/build identity")
    # The recipe digest pins its bottle checksums too; never claim to know which
    # bottle archive was poured when the receipt does not contain that hash.
    return identity, {"receipt_sha256": _digest(receipt_path)}


class BuildLicenseCollector:
    def __init__(self, materials: Path, context: dict):
        self.materials = materials.resolve()
        self.policy = json.loads((self.materials / POLICY).read_text(encoding="utf-8"))
        if self.policy.get("schema_version") != 1 or self.policy.get("kind") != "build-source-policy":
            raise ValueError("Unsupported build licensing source policy")
        distribution = self.policy.get("distribution", {})
        if set(distribution) != set(_CONTEXT) or any(not isinstance(distribution.get(k), str) or not distribution[k] for k in _CONTEXT):
            raise ValueError("Policy requires exact source and target context")
        if any(distribution.get(k) != v for k, v in context.items()):
            raise ValueError("Source policy does not match this build target")
        if not re.fullmatch("[0-9a-f]{64}", distribution["source_sha256"]) or not re.fullmatch("[0-9a-f]{40}", distribution["cpython_tag_commit_sha"]):
            raise ValueError("Policy source hashes are invalid")
        components = self.policy.get("components")
        if not isinstance(components, list) or not components:
            raise ValueError("Policy requires reviewed components")
        ids = set()
        for component in components:
            if not isinstance(component, dict) or not isinstance(component.get("id"), str) or component["id"] in ids:
                raise ValueError("Policy component identifiers must be unique")
            ids.add(component["id"])
            _licenses(component.get("license"))
            if not isinstance(component.get("provenance"), dict) or not component["provenance"].get("kind"):
                raise ValueError("Every policy component needs exact input provenance")
            provenance = component["provenance"]
            origin = component.get("origin", {})
            url = urlsplit(origin.get("url", ""))
            if url.scheme != "https" or not url.hostname or url.username or url.password or not re.fullmatch("[0-9a-f]{64}", origin.get("sha256", "")):
                raise ValueError("Policy requires authenticated component source provenance")
            if not re.fullmatch(r"[0-9][0-9A-Za-z.+_~:-]*", component.get("version", "")):
                raise ValueError("Policy requires exact component versions")
            kind = provenance["kind"]
            if kind not in {"cpython-source", "cpython-bundled-wheel", "rpm", "homebrew", "source-build", "reviewed-native-input", "windows-external"}:
                raise ValueError("Unsupported dependency provenance kind")
            if kind in {"cpython-source", "homebrew", "source-build"} and provenance.get("source_sha256") != origin["sha256"]:
                raise ValueError("Component origin differs from measured source provenance")
            if kind == "cpython-bundled-wheel" and (provenance.get("wheel_sha256") != origin["sha256"] or provenance.get("version") != component["version"]):
                raise ValueError("Bundled wheel differs from its reviewed package identity")
            if kind in {"rpm", "source-build"} and component["version"] != provenance.get("version"):
                raise ValueError("Component version differs from measured dependency identity")
            if kind == "homebrew" and component["version"] != provenance.get("versions", {}).get(provenance.get("spec")):
                raise ValueError("Component version differs from Homebrew source version")
            if kind == "cpython-source" and (provenance != {"kind": kind, **{key: distribution[key] for key in ("source_sha256", "cpython_tag_commit_sha")}} or component["version"] != distribution["python_version"]):
                raise ValueError("CPython component differs from the build source context")
            selectors = component.get("output_patterns")
            if not isinstance(selectors, list) or not selectors:
                raise ValueError("Every policy component needs explicit output patterns")
            for selector in selectors:
                _relative(selector)
            if "files" in component or "file_sha256" in component:
                raise ValueError("Source policy must not predict compiled output hashes")
            if not isinstance(component.get("license_files"), list) or not component["license_files"] or not isinstance(component.get("obligations"), dict):
                raise ValueError("Policy requires license texts and explicit obligations")
            licenses = _licenses(component["license"])
            obligations = component["obligations"]
            if requires_copyleft_source(licenses) and not all(obligations.get(name) for name in ("corresponding-source", "build-instructions")):
                raise ValueError("Copyleft policy requires source and build instructions")
            if any(name.startswith("LGPL-") for name in licenses) and not obligations.get("relinking-information"):
                raise ValueError("LGPL policy requires relinking information")
            records = list(component["license_files"])
            for name, group in obligations.items():
                if name not in {"corresponding-source", "build-instructions", "relinking-information", "installation-information", "change-notice", "attribution", "notice"} or not isinstance(group, list) or not group:
                    raise ValueError("Unknown or empty policy distribution obligation")
                records.extend(group)
            if not records:
                raise ValueError("Policy component requires reviewed legal materials")
            for record in records:
                if not record.get("path", "").startswith("licenses/"):
                    raise ValueError("Policy legal material must be under licenses/")
                _material(self.materials, record)
        self.observed: dict[str, tuple[dict, dict]] = {}
        self.source_members: dict[str, str] = {}
        self.wheel_members: dict[tuple[str, str], dict] = {}
        self.module_owners: set[str] = set()
        self.source_dir: Path | None = None
        self.source_builds: dict[Path, dict] = {}

    def register_source(self, archive: Path, source_dir: Path) -> None:
        if _digest(archive) != self.policy["distribution"]["source_sha256"]:
            raise ValueError("CPython source archive differs from reviewed source identity")
        if source_dir.exists():
            raise ValueError("Source-policy builds require a fresh CPython source directory")
        self.source_dir = source_dir.resolve()
        prefix = "Python-" + self.policy["distribution"]["python_version"] + "/"
        with tarfile.open(archive, "r:gz") as package:
            for member in package:
                if not member.isfile() or not member.name.startswith(prefix):
                    continue
                relative = _relative(member.name[len(prefix):])
                stream = package.extractfile(member)
                assert stream is not None
                if relative in {"Modules/Setup.stdlib.in", "Modules/Setup.bootstrap.in"}:
                    data = stream.read()
                    for line in data.decode("utf-8").splitlines():
                        line = re.sub(r"@[A-Z0-9_]+@", "", line).strip()
                        if not line or line.startswith(("#", "*")):
                            continue
                        tokens = line.split()
                        if re.fullmatch(r"[A-Za-z_][A-Za-z_0-9]*", tokens[0]) and any(token.endswith(".c") for token in tokens[1:]):
                            self.module_owners.add(tokens[0])
                    stream = io.BytesIO(data)
                if relative.startswith("Lib/ensurepip/_bundled/") and relative.endswith(".whl"):
                    data = stream.read()
                    wheel_hash = hashlib.sha256(data).hexdigest()
                    with zipfile.ZipFile(io.BytesIO(data)) as wheel:
                        metadata_names = [n for n in wheel.namelist()
                                          if n.count("/") == 1 and n.endswith(".dist-info/METADATA")]
                        if len(metadata_names) != 1:
                            raise ValueError("Bundled wheel lacks unique package metadata")
                        metadata = BytesParser().parsebytes(wheel.read(metadata_names[0]))
                        if not metadata.get("Name") or not metadata.get("Version"):
                            raise ValueError("Bundled wheel lacks package version identity")
                        for item in wheel.infolist():
                            if item.is_dir():
                                continue
                            payload = wheel.read(item)
                            if payload[:2] == b"MZ":
                                key = (_relative(item.filename), hashlib.sha256(payload).hexdigest())
                                if key in self.wheel_members:
                                    raise ValueError("Ambiguous bundled native wheel member")
                                self.wheel_members[key] = {
                                    "kind": "cpython-bundled-wheel", "wheel": PurePosixPath(relative).name,
                                    "wheel_sha256": wheel_hash, "name": metadata["Name"],
                                    "version": metadata["Version"], **self._source_identity()}
                digest = hashlib.sha256()
                if relative.endswith(".whl") and relative.startswith("Lib/ensurepip/_bundled/"):
                    digest.update(data)
                else:
                    for chunk in iter(lambda: stream.read(1024 * 1024), b""):
                        digest.update(chunk)
                self.source_members[relative] = digest.hexdigest()
        # CPython 3.10 declares these extensions in setup.py, before Setup.stdlib.in.
        # Bind the two exceptional names to exact paths in the reviewed archive.
        if prefix.startswith("Python-3.10.") and "setup.py" in self.source_members:
            for module, owner in (("_hashlib", "Modules/_hashopenssl.c"),
                                  ("_sqlite3", "Modules/_sqlite/module.c")):
                if owner in self.source_members:
                    self.module_owners.add(module)

    def _source_identity(self) -> dict:
        return {key: self.policy["distribution"][key] for key in ("source_sha256", "cpython_tag_commit_sha")}

    def authenticate_source_build(self, component: str, version: str, archive: Path, prefix: Path) -> None:
        identity = {"kind": "source-build", "component": component, "version": version,
                    "source_sha256": _digest(archive)}
        matches = [c for c in self.policy["components"] if c["provenance"] == identity and c.get("origin", {}).get("sha256") == identity["source_sha256"]]
        if len(matches) != 1:
            raise ValueError("Missing reviewed source-build identity: " + component + " " + version)
        self.source_builds[prefix.resolve()] = identity

    def _record(self, stage: Path, destination: Path, identity: dict, measurement: dict) -> None:
        relative = destination.relative_to(stage).as_posix()
        candidates = [c for c in self.policy["components"] if c["provenance"] == identity]
        if not candidates:
            raise ValueError("Missing reviewed dependency identity for " + relative + ": " + json.dumps(identity, sort_keys=True))
        previous = self.observed.get(relative)
        value = (identity, measurement)
        if previous is not None and previous != value:
            raise ValueError("Conflicting build inputs for " + relative)
        self.observed[relative] = value

    def copied_dependency(self, stage: Path, source: Path, destination: Path, target_os: str) -> None:
        source = source.resolve(strict=True)
        raw = _digest(source)
        measurement = {"input_sha256": raw}
        identity = None
        for prefix, candidate in self.source_builds.items():
            if source.is_relative_to(prefix):
                identity = candidate
        if identity is None and target_os == "macos":
            identity, extra = homebrew_identity(source)
            measurement.update(extra)
        elif identity is None and target_os == "linux":
            try:
                identity = rpm_identity(source)
            except (OSError, subprocess.CalledProcessError):
                identity = {"kind": "reviewed-native-input", "input_sha256": raw}
                # Only an explicit exact-hash policy can permit unowned inputs.
        elif identity is None:
            identity = self.windows_external_identity(source, raw)
        self._record(stage, destination, identity, measurement)

    def windows_external_identity(self, source: Path, raw: str) -> dict:
        if self.source_dir is None:
            raise ValueError("CPython source identity must precede Windows dependencies")
        matches = [p for p in (self.source_dir / "externals").rglob(source.name) if p.is_file() and _digest(p) == raw]
        external_paths = sorted({p.relative_to(self.source_dir).as_posix() for p in matches})
        # Vendor inputs outside externals are still exact-hash pinned, with
        # independently measured Authenticode and PE version identity.
        # PowerShell 7 can pass incompatible module paths to Windows PowerShell.
        script = (
            "$ErrorActionPreference='Stop'; "
            "$env:PSModulePath=Join-Path $PSHOME 'Modules'; "
            "$f=Get-Item -LiteralPath $env:BUILD_LICENSE_INPUT; "
            "$s=Get-AuthenticodeSignature -LiteralPath $f.FullName; "
            "$cert=$s.SignerCertificate; "
            # Catalog selection varies by host. Require trust on the host and
            # independently validate the embedded signature pinned by policy.
            "if ($f.Name -in 'vcruntime140.dll','vcruntime140_1.dll') { "
            "if ($s.Status -ne 'Valid' -or $cert.Subject -notmatch 'Microsoft') { throw 'Untrusted runtime' }; "
            "$kits=Join-Path ${env:ProgramFiles(x86)} 'Windows Kits\\10\\bin'; "
            "$tool=Get-Item -Path (Join-Path $kits '10.*\\x64\\signtool.exe') | "
            "Sort-Object FullName | Select-Object -Last 1; "
            "& $tool.FullName verify /pa /q $f.FullName | Out-Null; "
            "if ($LASTEXITCODE -ne 0) { throw 'Embedded verification failed' }; "
            "$cert=[System.Security.Cryptography.X509Certificates.X509Certificate2]::new("
            "[System.Security.Cryptography.X509Certificates.X509Certificate]::CreateFromSignedFile($f.FullName)); "
            "}; "
            "@{file_version=$f.VersionInfo.FileVersion; product_version=$f.VersionInfo.ProductVersion; "
            "signature_status=[string]$s.Status; signer_subject=$cert.Subject; "
            "signer_thumbprint=$cert.Thumbprint}|ConvertTo-Json -Compress"
        )
        env = dict(os.environ, BUILD_LICENSE_INPUT=str(source))
        vendor = json.loads(_output(["powershell.exe", "-NoProfile", "-NonInteractive", "-Command", script], env=env))
        if vendor.get("signature_status") not in {"Valid", "NotSigned"}:
            raise ValueError("Windows dependency has an invalid vendor signature")
        if source.name.lower().startswith(("vcruntime", "ucrtbase", "api-ms-")) and (vendor.get("signature_status") != "Valid" or "Microsoft" not in (vendor.get("signer_subject") or "")):
            raise ValueError("Microsoft runtime requires its valid vendor signature")
        refs = {name: digest for name, digest in self.source_members.items() if name.startswith("PCbuild/") and name.endswith((".props", ".bat", ".vcxproj"))}
        return {"kind": "windows-external", "input_sha256": raw, "external_paths": external_paths,
                "pcbuild_refs_sha256": hashlib.sha256(json.dumps(refs, sort_keys=True).encode()).hexdigest(),
                **self._source_identity(), **vendor}

    def _windows_sqlite(self, stage: Path, destination: Path, raw: str) -> None:
        """Bind PCbuild's locally compiled DLL to the reviewed amalgamation."""
        src = self.source_dir
        project = "PCbuild/sqlite3.vcxproj"
        if (not self.source_members.get(project) or _digest(src / project) != self.source_members[project]
                or _digest(src / "PCbuild/amd64/sqlite3.dll") != raw):
            raise ValueError("SQLite output does not match the CPython build")
        candidates = list((src / "externals").glob("sqlite-*/sqlite3.c"))
        if len(candidates) != 1:
            raise ValueError("Expected one Windows SQLite source tree")
        directory = candidates[0].parent
        if directory.is_symlink() or not directory.resolve().is_relative_to(src.resolve()):
            raise ValueError("Unexpected Windows SQLite source location")
        component = next(c for c in self.policy["components"] if c["id"] == "sqlite")
        identity = {"kind": "source-build", "component": "sqlite", "version": component["version"],
                    "source_sha256": component["origin"]["sha256"], "directory": directory.name,
                    "members": {name: _digest(_file(directory, name))
                                for name in ("sqlite3.c", "sqlite3.h", "sqlite3ext.h")},
                    "cpython": self._source_identity()}
        self._record(stage, destination, identity, {"input_sha256": raw})

    def capture_cpython(self, stage: Path, target_os: str) -> None:
        """Record only outputs traceable to canonical verified-source owners."""
        if self.source_dir is None:
            raise ValueError("Missing verified CPython build source")
        src = self.source_dir
        for relative in _runtime_natives(stage):
            if relative in self.observed:
                continue
            destination = stage / relative
            raw = _digest(destination)
            member = relative.partition("/site-packages/")[2]
            wheel = self.wheel_members.get((member, raw))
            if wheel and (
                (wheel["name"] == "pip" and member.startswith("pip/_vendor/distlib/"))
                or (target_os == "linux" and wheel["name"] == "setuptools"
                    and re.fullmatch(r"setuptools/(cli|gui)(-32|-64|-arm64)?\.exe", member))
            ):
                self._record(stage, destination, wheel, {"input_sha256": raw})
                continue
            candidates: list[Path] = []
            lib_marker = "/Lib/" if target_os == "windows" else "/lib/python" + ".".join(self.policy["distribution"]["python_version"].split(".")[:2]) + "/"
            if lib_marker in relative:
                source_member = "Lib/" + relative.split(lib_marker, 1)[1]
                if self.source_members.get(source_member) == raw:
                    candidates.append(src / source_member)
            if target_os == "windows":
                if relative == "python/sqlite3.dll" and any(
                    c["id"] == "sqlite" and c["provenance"]["kind"] == "source-build"
                    for c in self.policy["components"]
                ):
                    self._windows_sqlite(stage, destination, raw)
                    continue
                stem = destination.stem
                if "/Lib/venv/scripts/nt/" in relative:
                    stem = {"python": "venvlauncher", "pythonw": "venvwlauncher"}.get(stem, stem)
                core = {"python", "pythonw", "python3", "python" + "".join(self.policy["distribution"]["python_version"].split(".")[:2]), "venvlauncher", "venvwlauncher", "pyshellext"}
                project = "PCbuild/" + stem + ".vcxproj"
                if stem == "python3":
                    project = "PCbuild/python3dll.vcxproj"
                elif stem == "python" + "".join(self.policy["distribution"]["python_version"].split(".")[:2]):
                    project = "PCbuild/pythoncore.vcxproj"
                if (stem in core or destination.suffix == ".pyd") and project in self.source_members:
                    filename = stem + destination.suffix if "/Lib/venv/scripts/nt/" in relative else destination.name
                    candidates.append(src / "PCbuild" / "amd64" / filename)
                if not candidates:
                    self.copied_dependency(stage, destination, destination, target_os)
                    continue
            else:
                if relative.startswith("python/bin/python"):
                    executable = "python"
                    if target_os == "macos":
                        # configure uses .exe on case-insensitive build volumes.
                        makefile = (src / "Makefile").read_text(encoding="utf-8")
                        suffixes = re.findall(r"^BUILDEXE[ \t]*=([^\n]*)$", makefile, re.M)
                        if len(suffixes) != 1 or suffixes[0].strip() not in ("", ".exe"):
                            raise ValueError("Unexpected CPython build executable suffix")
                        executable += suffixes[0].strip()
                    candidates.append(src / executable)
                elif relative.startswith("python/lib/libpython"):
                    candidates.extend(src.glob(destination.name + "*"))
                elif "/lib-dynload/" in relative:
                    module = destination.name.split(".", 1)[0]
                    owners = {module + ".c", module + "module.c", module.lstrip("_") + ".c", module.lstrip("_") + "module.c"}
                    if module in self.module_owners or any(name.startswith("Modules/") and (PurePosixPath(name).name in owners or name.startswith("Modules/" + module + "/")) for name in self.source_members):
                        candidates.extend((src / "Modules").glob(destination.name))
                        candidates.extend((src / "build").glob("lib*/" + destination.name))
                elif destination.name == "python.o" and "/config-" in relative:
                    candidates.append(src / "Programs" / "python.o")
            if not any(path.is_file() and _digest(path) == raw for path in candidates):
                raise ValueError("Missing canonical CPython output ownership for " + relative)
            self._record(stage, destination, {"kind": "cpython-source", **self._source_identity()}, {"input_sha256": raw})

    def linux_relocated(self, stage: Path, renamed: dict[str, str]) -> None:
        """Follow the runtime owner's content-addressed SONAME rename contract."""
        moved = {}
        for relative, value in self.observed.items():
            path = stage / relative
            if path.exists():
                moved[relative] = value
                continue
            prefix = "libpyportable-" + value[1]["input_sha256"][:16] + "-"
            private = renamed.get(path.name, "")
            if (path.parent != stage / "python" / "lib" or not private.startswith(prefix)
                    or Path(private).name != private or not (path.parent / private).is_file()):
                raise ValueError("Cannot bind relocated dependency: " + relative)
            name = (path.parent / private).relative_to(stage).as_posix()
            if name in moved and moved[name] != value:
                raise ValueError("Conflicting relocated dependency inputs")
            moved[name] = value
        self.observed = moved

    def install(self, stage: Path) -> None:
        metadata = json.loads((stage / "METADATA.json").read_text(encoding="utf-8"))
        if any(metadata.get(k) != self.policy["distribution"][k] for k in _CONTEXT):
            raise ValueError("Completed build differs from reviewed source policy")
        if _runtime_natives(stage) != set(self.observed):
            raise ValueError("Unrecorded or missing final native build outputs")
        for name, (identity, _) in self.observed.items():
            matches = [c for c in self.policy["components"] if c["provenance"] == identity
                       and any(fnmatch.fnmatchcase(name, p) for p in c["output_patterns"])]
            if len(matches) != 1:
                raise ValueError("Final native output requires exactly one reviewed component: " + name)
        components = []
        for reviewed in self.policy["components"]:
            component = copy.deepcopy(reviewed)
            patterns = component.pop("output_patterns")
            provenance = component.pop("provenance")
            files = sorted(name for name, (identity, _) in self.observed.items() if identity == provenance and any(fnmatch.fnmatchcase(name, p) for p in patterns))
            if not files:
                raise ValueError("Reviewed component produced no authenticated outputs: " + component["id"])
            component.update(files=files, file_sha256={name: _digest(_file(stage, name, runtime_link=True)) for name in files},
                             build_provenance={"identity": provenance, "inputs": {name: self.observed[name][1] for name in files}})
            components.append(component)
        manifest = {"schema_version": 1, "distribution": self.policy["distribution"], "components": components}
        with tempfile.TemporaryDirectory(prefix="build-license-materials-") as temporary:
            materials = Path(temporary)
            for component in components:
                records = list(component["license_files"])
                for group in component.get("obligations", {}).values():
                    records.extend(group)
                for record in records:
                    source = self.materials / _material(self.materials, record)
                    destination = materials / _relative(record["path"])
                    destination.parent.mkdir(parents=True, exist_ok=True)
                    if not destination.exists():
                        shutil.copyfile(source, destination)
            (materials / MANIFEST).write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
            install_materials(stage, materials)
