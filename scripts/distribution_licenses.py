"""Validate reviewed, version-specific licensing materials before distribution.

This checks completeness and integrity of a supplied obligation inventory. It
does not decide whether an upstream license permits a particular combination.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import shutil
import tarfile
import zipfile
from pathlib import Path, PurePosixPath
from urllib.parse import urlsplit

from source_rpm import validate_source_rpm


MANIFEST = "DISTRIBUTION-LICENSES.json"
_SHA = re.compile(r"[0-9a-f]{64}\Z")
_LICENSES = {
    "PSF-2.0", "Apache-2.0", "MIT", "ISC", "dtoa", "Zlib", "Libpng", "0BSD", "TCL", "FTL",
    "Unlicense", "bzip2-1.0.6", "BSD-2-Clause", "BSD-3-Clause", "BSD-4-Clause",
    "BSL-1.0", "CC0-1.0", "ZPL-2.1", "Unicode-DFS-2016", "Unicode-3.0", "OpenSSL", "SSLeay-standalone",
    "LicenseRef-Microsoft-Distributable-Code", "LicenseRef-MinGW-w64-Runtime",
    "LicenseRef-Public-Domain", "GPL-2.0-only", "GPL-2.0-or-later", "GPL-3.0-only",
    "GPL-3.0-or-later", "LGPL-2.0-only", "LGPL-2.0-or-later", "LGPL-2.1-only",
    "LGPL-2.1-or-later", "LGPL-3.0-only", "LGPL-3.0-or-later",
}
_CONTEXT = ("python_version", "target_os", "target_arch", "source_sha256", "cpython_tag_commit_sha")
_RUNTIME_EXCEPTIONS = {
    "GPL-3.0-only WITH GCC-exception-3.1",
    "GPL-3.0-or-later WITH GCC-exception-3.1",
}


def _digest(path: Path) -> str:
    value = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            value.update(chunk)
    return value.hexdigest()


def _licenses(expression: str) -> set[str]:
    """Accept a deliberately bounded canonical SPDX expression grammar."""
    if not isinstance(expression, str):
        raise ValueError("A supported canonical SPDX expression is required")
    tokens = re.findall(r"[A-Za-z0-9][A-Za-z0-9.+-]*|[()]|\S", expression)
    index = 0

    def operand():
        nonlocal index
        if index >= len(tokens):
            raise ValueError("Incomplete canonical SPDX license expression")
        term = tokens[index]
        index += 1
        if term == "(":
            result = expression_terms()
            if index >= len(tokens) or tokens[index] != ")":
                raise ValueError("Incomplete canonical SPDX license expression")
            index += 1
            return result
        if term not in _LICENSES:
            raise ValueError("Unknown or noncanonical SPDX license identifier")
        if index < len(tokens) and tokens[index] == "WITH":
            index += 1
            if index >= len(tokens):
                raise ValueError("Incomplete canonical SPDX license exception")
            term += " WITH " + tokens[index]
            index += 1
            if term not in _RUNTIME_EXCEPTIONS:
                raise ValueError("Unsupported SPDX license exception")
        return {term}

    def expression_terms():
        nonlocal index
        result = operand()
        while index < len(tokens) and tokens[index] in {"AND", "OR"}:
            index += 1
            result.update(operand())
        return result

    identifiers = expression_terms()
    if index != len(tokens):
        raise ValueError("Incomplete canonical SPDX license expression")
    return identifiers


def requires_copyleft_source(terms: set[str]) -> bool:
    return any(value.startswith(("GPL-", "LGPL-")) and value not in _RUNTIME_EXCEPTIONS
               for value in terms)


def _file(root: Path, name: str, *, runtime_link: bool = False) -> Path:
    if not isinstance(name, str) or not name or "\\" in name:
        raise ValueError("Licensing inventory contains an invalid relative path")
    relative = PurePosixPath(name)
    if relative.is_absolute() or ".." in relative.parts or ":" in name:
        raise ValueError("Licensing material must remain inside its distribution")
    path = root / relative
    if ((not runtime_link and any(parent.is_symlink() for parent in [path, *path.parents]))
            or not path.resolve().is_relative_to(root.resolve()) or not path.is_file()):
        raise ValueError("Required licensing material is unavailable or unsafe")
    return path


def _material(root: Path, record: dict) -> str:
    if (not isinstance(record, dict) or not isinstance(record.get("sha256"), str)
            or not _SHA.fullmatch(record["sha256"])):
        raise ValueError("Licensing material requires an exact SHA256")
    path = _file(root, record.get("path"))
    if not path.stat().st_size or _digest(path) != record["sha256"]:
        raise ValueError("Licensing material is empty or differs from its inventory")
    return record["path"]


def native_files(root: Path) -> set[str]:
    """Inventory the packaged SDK, never compiler/source work beside it."""
    result = set()
    for path in (root / "python").rglob("*"):
        if not path.is_file():
            continue
        _file(root, path.relative_to(root).as_posix(), runtime_link=True)
        with path.open("rb") as stream:
            magic = stream.read(4)
        if (magic[:2] == b"MZ" or magic == b"\x7fELF" or magic in {
                b"\xfe\xed\xfa\xce", b"\xce\xfa\xed\xfe", b"\xfe\xed\xfa\xcf",
                b"\xcf\xfa\xed\xfe", b"\xca\xfe\xba\xbe", b"\xbe\xba\xfe\xca",
                b"\xca\xfe\xba\xbf", b"\xbf\xba\xfe\xca"}):
            name = path.relative_to(root).as_posix()
            _file(root, name, runtime_link=True)
            result.add(name)
    return result


def _validate(root: Path, manifest: dict, *, materials_root: Path, allow_signed: bool) -> dict:
    if (not isinstance(manifest, dict) or type(manifest.get("schema_version")) is not int
            or manifest["schema_version"] != 1 or not isinstance(manifest.get("components"), list)):
        raise ValueError("Unsupported distribution licensing inventory")
    metadata = json.loads(_file(root, "METADATA.json").read_text(encoding="utf-8"))
    context = manifest.get("distribution")
    if (not isinstance(metadata, dict) or not isinstance(context, dict)
            or set(context) != set(_CONTEXT)
            or any(not isinstance(context.get(k), str) or context[k] != metadata.get(k) for k in _CONTEXT)
            or not _SHA.fullmatch(context["source_sha256"])
            or not re.fullmatch(r"[0-9a-f]{40}", context["cpython_tag_commit_sha"])):
        raise ValueError("Licensing inventory differs from the distribution target or source")
    signed = manifest.get("signed_file_sha256", {})
    if (not isinstance(signed, dict) or (signed and not allow_signed)
            or any(not isinstance(v, str) or not _SHA.fullmatch(v) for v in signed.values())):
        raise ValueError("Invalid signed-file licensing bindings")
    components = manifest["components"]
    if not components:
        raise ValueError("Distribution licensing inventory is empty")
    covered = set()
    ids = set()
    material_count = 0
    for item in components:
        if not isinstance(item, dict):
            raise ValueError("Invalid licensing component")
        identifier = item.get("id")
        if (not isinstance(identifier, str) or not identifier.strip() or identifier in ids
                or not isinstance(item.get("version"), str)
                or not re.fullmatch(r"[0-9][0-9A-Za-z.+_~:-]*", item["version"])
                or not isinstance(item.get("license"), str) or not item["license"].strip()):
            raise ValueError("Component identity, exact version and license are required")
        ids.add(identifier)
        license_ids = _licenses(item["license"])
        origin = item.get("origin", {})
        if not isinstance(origin, dict):
            raise ValueError("Component source provenance is required")
        url = urlsplit(origin.get("url", ""))
        if (url.scheme != "https" or not url.hostname or url.username or url.password
                or not isinstance(origin.get("sha256"), str) or not _SHA.fullmatch(origin["sha256"])):
            raise ValueError("Component source requires an HTTPS origin and exact SHA256")
        if identifier == "cpython" and (item["version"] != context["python_version"]
                                      or origin["sha256"] != context["source_sha256"]):
            raise ValueError("CPython licensing component differs from the authenticated source context")
        files = item.get("files")
        hashes = item.get("file_sha256")
        if (not isinstance(files, list) or not files or not isinstance(hashes, dict)
                or any(not isinstance(name, str) for name in files)
                or len(set(files)) != len(files) or set(hashes) != set(files)):
            raise ValueError("Component must identify its distributed files")
        for name in files:
            expected = signed.get(name, hashes[name])
            if (not isinstance(expected, str) or not _SHA.fullmatch(expected)
                    or not isinstance(hashes[name], str) or not _SHA.fullmatch(hashes[name])
                    or _digest(_file(root, name, runtime_link=True)) != expected):
                raise ValueError("Distributed component bytes differ from the reviewed inventory")
            covered.add(name)
        licenses = item.get("license_files")
        if not isinstance(licenses, list) or not licenses:
            raise ValueError("Component license text must be included")
        obligations = item.get("obligations")
        if not isinstance(obligations, dict):
            raise ValueError("Component must record its reviewed distribution obligations")
        # Never silently treat GPL/LGPL libraries as notice-only dependencies.
        copyleft = requires_copyleft_source(license_ids)
        if license_ids & _RUNTIME_EXCEPTIONS and not obligations.get("notice"):
            raise ValueError("Runtime exception requires its reviewed notice and eligibility evidence")
        if copyleft and not obligations.get("corresponding-source"):
            raise ValueError("GPL/LGPL component requires corresponding source materials")
        if any(value.startswith("LGPL-") for value in license_ids) and not obligations.get("relinking-information"):
            raise ValueError("LGPL component requires recorded relinking information")
        records = list(licenses)
        for name, materials in obligations.items():
            if (name not in {"corresponding-source", "build-instructions", "relinking-information",
                             "installation-information", "change-notice", "attribution", "notice"}
                    or not isinstance(materials, list) or not materials):
                raise ValueError("Invalid or empty distribution obligation")
            records.extend(materials)
        if copyleft and not obligations.get("build-instructions"):
            raise ValueError("GPL/LGPL component requires matching build instructions")
        for record in records:
            _material(materials_root, record)
            material_count += 1
        if copyleft:
            sources = obligations["corresponding-source"]
            if not any(record["sha256"] == origin["sha256"] for record in sources):
                raise ValueError("Corresponding source must include the authenticated component origin")
            for record in sources:
                path = _file(materials_root, record["path"])
                if path.name.endswith(".src.rpm"):
                    validate_source_rpm(path)
                    nonempty = True
                elif zipfile.is_zipfile(path):
                    with zipfile.ZipFile(path) as archive:
                        nonempty = any(not member.is_dir() and member.file_size for member in archive.infolist())
                elif tarfile.is_tarfile(path):
                    with tarfile.open(path) as archive:
                        nonempty = any(member.isfile() and member.size for member in archive)
                else:
                    raise ValueError("Corresponding source must be a source archive, not a placeholder")
                if not nonempty:
                    raise ValueError("Corresponding source archive is empty")
    natives = native_files(root)
    missing = natives - covered
    if not natives or missing or set(signed) - natives:
        raise ValueError("Native distribution files lack reviewed licensing coverage: "
                         + ", ".join(sorted(missing)[:12]))
    return {"passed": True, "components": len(components), "native_files": len(natives),
            "material_records": material_count}


def validate_licenses(root: Path, *, allow_signed: bool = False) -> dict:
    root = root.resolve()
    manifest = json.loads(_file(root, MANIFEST).read_text(encoding="utf-8"))
    return _validate(root, manifest, materials_root=root, allow_signed=allow_signed)


def license_snapshot(root: Path) -> dict:
    root = root.resolve()
    validate_licenses(root)
    return {"manifest_sha256": _digest(_file(root, MANIFEST)),
            "native_sha256": {name: _digest(_file(root, name, runtime_link=True))
                              for name in sorted(native_files(root))}}


def seal_signed_licenses(root: Path, snapshot: dict, signed_paths: list[str]) -> None:
    """Called only by the signing owner after verified native signing."""
    root = root.resolve()
    path = _file(root, MANIFEST)
    if _digest(path) != snapshot.get("manifest_sha256"):
        raise ValueError("Licensing inventory changed during signing")
    current = {name: _digest(_file(root, name, runtime_link=True)) for name in native_files(root)}
    before = snapshot.get("native_sha256", {})
    if set(current) != set(before) or not set(signed_paths).issubset(current):
        raise ValueError("Native licensing inventory changed during signing")
    changed = {name: sha for name, sha in current.items() if sha != before[name]}
    signed_targets = {_file(root, name, runtime_link=True).resolve() for name in signed_paths}
    unauthorized = {name for name in changed
                    if _file(root, name, runtime_link=True).resolve() not in signed_targets}
    if unauthorized:
        raise ValueError("An unsigned native component changed during signing")
    manifest = json.loads(path.read_text(encoding="utf-8"))
    if changed:
        manifest["signed_file_sha256"] = dict(sorted(changed.items()))
    _validate(root, manifest, materials_root=root, allow_signed=True)
    if changed:
        temporary = path.with_name(path.name + ".signing.tmp")
        created = None
        try:
            with temporary.open("x", encoding="utf-8") as stream:
                created = os.fstat(stream.fileno())
                stream.write(json.dumps(manifest, indent=2) + "\n")
            check = temporary.lstat()
            if temporary.is_symlink() or (created.st_dev, created.st_ino) != (check.st_dev, check.st_ino):
                raise ValueError("Temporary licensing inventory changed during signing")
            os.replace(temporary, path)
        finally:
            if created is not None and temporary.is_file() and not temporary.is_symlink():
                current = temporary.stat()
                if (created.st_dev, created.st_ino) == (current.st_dev, current.st_ino):
                    temporary.unlink()


def _destination(root: Path, name: str) -> Path:
    if not isinstance(name, str) or not name:
        raise ValueError("Unsafe licensing destination")
    relative = PurePosixPath(name)
    if (relative.is_absolute() or ".." in relative.parts
            or "\\" in name or ":" in name):
        raise ValueError("Unsafe licensing destination")
    path = root / relative
    if (not path.resolve().is_relative_to(root) or path.exists() or path.is_symlink()
            or any(p.is_symlink() or (hasattr(p, "is_junction") and p.is_junction())
                   for p in [path, *path.parents])):
        raise ValueError("Licensing repair would replace or escape existing distribution content")
    return path


def install_materials(root: Path, materials: Path) -> dict:
    """Add only licensing files; never overwrite an existing runtime file."""
    root = root.resolve()
    materials = materials.resolve()
    if root == materials or root.is_relative_to(materials) or materials.is_relative_to(root):
        raise ValueError("Licensing inputs must be separate from the runtime tree")
    manifest_bytes = _file(materials, MANIFEST).read_bytes()
    manifest = json.loads(manifest_bytes)
    _validate(root, manifest, materials_root=materials, allow_signed=False)
    selected = {MANIFEST}
    for component in manifest.get("components", []):
        records = list(component.get("license_files", []))
        for values in component.get("obligations", {}).values():
            records.extend(values)
        for record in records:
            name = _material(materials, record)
            if not name.startswith("licenses/"):
                raise ValueError("Additional materials must be stored under licenses/")
            selected.add(name)
    # Validate every source and destination before writing any material.
    for name in selected:
        _file(materials, name)
        _destination(root, name)
    created = []
    try:
        for name in sorted(selected):
            destination = _destination(root, name)
            destination.parent.mkdir(parents=True, exist_ok=True)
            destination = _destination(root, name)
            with destination.open("xb") as output:
                created.append((destination, os.fstat(output.fileno())))
                if name == MANIFEST:
                    output.write(manifest_bytes)
                else:
                    with _file(materials, name).open("rb") as source:
                        shutil.copyfileobj(source, output, 1024 * 1024)
        return validate_licenses(root)
    except BaseException:
        # Remove only files exclusively created by this invocation, never a
        # replacement installed concurrently or a path redirected outside root.
        for path, identity in reversed(created):
            if path.resolve().is_relative_to(root) and path.is_file() and not path.is_symlink():
                current = path.stat()
                if (current.st_dev, current.st_ino) == (identity.st_dev, identity.st_ino):
                    path.unlink()
        raise


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("root", type=Path, help="Extracted distribution containing python/")
    parser.add_argument("--materials", type=Path, help="Reviewed version-specific licensing inputs")
    parser.add_argument("--signed-output", action="store_true", help="Validate verified post-signing hash bindings")
    args = parser.parse_args()
    if args.materials and args.signed_output:
        parser.error("--signed-output is for validation, not material installation")
    result = (install_materials(args.root, args.materials) if args.materials
              else validate_licenses(args.root, allow_signed=args.signed_output))
    print(json.dumps(result, indent=2))


if __name__ == "__main__":
    main()
