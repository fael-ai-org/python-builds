"""Validate reviewed, version-specific licensing materials before distribution.

This checks completeness and integrity of a supplied obligation inventory. It
does not decide whether an upstream license permits a particular combination.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import re
import shutil
import tarfile
import zipfile
from pathlib import Path, PurePosixPath
from urllib.parse import urlsplit


MANIFEST = "DISTRIBUTION-LICENSES.json"
_SHA = re.compile(r"[0-9a-f]{64}\Z")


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
    if not isinstance(record, dict) or not _SHA.fullmatch(record.get("sha256", "")):
        raise ValueError("Licensing material requires an exact SHA256")
    path = _file(root, record.get("path"))
    value = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            value.update(chunk)
    if not path.stat().st_size or value.hexdigest() != record["sha256"]:
        raise ValueError("Licensing material is empty or differs from its inventory")
    return record["path"]


def native_files(root: Path) -> set[str]:
    result = set()
    for path in root.rglob("*"):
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


def validate_licenses(root: Path) -> dict:
    root = root.resolve()
    manifest_path = _file(root, MANIFEST)
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    if manifest.get("schema_version") != 1 or not isinstance(manifest.get("components"), list):
        raise ValueError("Unsupported distribution licensing inventory")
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
                or not isinstance(item.get("version"), str) or not item["version"].strip()
                or not isinstance(item.get("license"), str) or not item["license"].strip()):
            raise ValueError("Component identity, exact version and license are required")
        ids.add(identifier)
        origin = item.get("origin", {})
        if not isinstance(origin, dict):
            raise ValueError("Component source provenance is required")
        url = urlsplit(origin.get("url", ""))
        if (url.scheme != "https" or not url.hostname or url.username or url.password
                or not _SHA.fullmatch(origin.get("sha256", ""))):
            raise ValueError("Component source requires an HTTPS origin and exact SHA256")
        files = item.get("files")
        if not isinstance(files, list) or not files:
            raise ValueError("Component must identify its distributed files")
        for name in files:
            _file(root, name, runtime_link=True)
            covered.add(name)
        licenses = item.get("license_files")
        if not isinstance(licenses, list) or not licenses:
            raise ValueError("Component license text must be included")
        obligations = item.get("obligations")
        if not isinstance(obligations, dict):
            raise ValueError("Component must record its reviewed distribution obligations")
        # Never silently treat GPL/LGPL libraries as notice-only dependencies.
        copyleft = bool(re.search(r"\bL?GPL-", item["license"]))
        if copyleft and not obligations.get("corresponding-source"):
            raise ValueError("GPL/LGPL component requires corresponding source materials")
        if re.search(r"\bLGPL-", item["license"]) and not obligations.get("relinking-information"):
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
            _material(root, record)
            material_count += 1
        if copyleft:
            sources = obligations["corresponding-source"]
            if not any(record["sha256"] == origin["sha256"] for record in sources):
                raise ValueError("Corresponding source must include the authenticated component origin")
            for record in sources:
                path = _file(root, record["path"])
                with path.open("rb") as stream:
                    header = stream.read(112)
                # Source RPMs carry the upstream source, downstream patches and
                # the matching spec. Their signature/provenance is checked when
                # preparing the reviewed material inventory, before packaging.
                if path.name.endswith(".src.rpm"):
                    nonempty = (len(header) == 112 and header[:6] == b"\xed\xab\xee\xdb\x03\x00"
                                and header[6:8] == b"\x00\x01"
                                and header[96:100] == b"\x8e\xad\xe8\x01"
                                and path.stat().st_size > 112)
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
    if not natives or missing:
        raise ValueError("Native distribution files lack reviewed licensing coverage: "
                         + ", ".join(sorted(missing)[:12]))
    return {"passed": True, "components": len(components), "native_files": len(natives),
            "material_records": material_count}


def install_materials(root: Path, materials: Path) -> dict:
    """Add only licensing files; never overwrite an existing runtime file."""
    root = root.resolve()
    materials = materials.resolve()
    if root == materials or root.is_relative_to(materials) or materials.is_relative_to(root):
        raise ValueError("Licensing inputs must be separate from the runtime tree")
    manifest = json.loads(_file(materials, MANIFEST).read_text(encoding="utf-8"))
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
        destination = root / name
        if (destination.exists() or destination.is_symlink()
                or any(p.is_symlink() for p in destination.parents)):
            raise ValueError("Licensing repair would replace existing distribution content")
    for name in sorted(selected):
        destination = root / name
        destination.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(materials / name, destination)
    return validate_licenses(root)


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("root", type=Path, help="Extracted distribution containing python/")
    parser.add_argument("--materials", type=Path, help="Reviewed version-specific licensing inputs")
    args = parser.parse_args()
    result = (install_materials(args.root, args.materials) if args.materials
              else validate_licenses(args.root))
    print(json.dumps(result, indent=2))


if __name__ == "__main__":
    main()
