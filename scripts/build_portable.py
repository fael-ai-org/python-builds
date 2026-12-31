#!/usr/bin/env python3
from __future__ import annotations

import argparse
import glob
import hashlib
import json
import os
import stat
import platform
import shlex
import shutil
import subprocess
import sys
import tarfile
import tempfile
import urllib.request
import urllib.error
import zipfile
from datetime import datetime, timezone
from pathlib import Path

from resolve_latest_patch import details_for_version, fetch_tag_refs, latest_detail_for_major
from linux_runtime import configure_linux_runtime
from distribution_licenses import install_materials, validate_licenses
from build_license_policy import BuildLicenseCollector, POLICY


MANYLINUX_OPENSSL_VERSION = "3.0.21"


def run(
    cmd: list[str],
    cwd: Path | None = None,
    env: dict[str, str] | None = None,
) -> None:
    subprocess.run(cmd, cwd=cwd, env=env, check=True)


def remove_tree(path: Path) -> None:
    def onerror(func, target, exc_info):  # type: ignore[no-untyped-def]
        if not os.path.exists(target):
            return
        os.chmod(target, stat.S_IWRITE)
        func(target)

    shutil.rmtree(path, onexc=onerror)


def allocate_work_dir(root: Path, base_name: str) -> Path:
    preferred = root / "build" / base_name
    if not preferred.exists():
        return preferred

    try:
        remove_tree(preferred)
        return preferred
    except OSError:
        timestamp = datetime.now(timezone.utc).strftime("%Y%m%d%H%M%S")
        fallback = root / "build" / f"{base_name}-{timestamp}"
        print(
            f"Warning: could not remove existing build directory {preferred}; "
            f"using {fallback} instead."
        )
        return fallback


def ensure_windows_admin() -> None:
    """
    Best-effort elevation for Windows local builds.

    Note: this cannot override code integrity / Device Guard policies that block
    specific binaries; it only ensures the process is elevated (UAC) where
    allowed.
    """
    if os.name != "nt":
        return
    if os.environ.get("GITHUB_ACTIONS") == "true":
        # Avoid UAC prompts / hangs in CI environments.
        return
    if os.environ.get("PYTHON_BUILDS_ELEVATED") == "1":
        return

    try:
        import ctypes  # local import to keep non-Windows platforms light

        is_admin = bool(ctypes.windll.shell32.IsUserAnAdmin())
    except Exception:
        # If we can't determine, attempt elevation anyway.
        is_admin = False

    if is_admin:
        return

    # Relaunch this script elevated via UAC prompt.
    os.environ["PYTHON_BUILDS_ELEVATED"] = "1"
    # Ensure the elevated process starts in the same working directory,
    # otherwise local imports (e.g. resolve_latest_patch.py) can fail.
    cwd = os.getcwd()
    full_args = subprocess.list2cmdline(sys.argv[:])
    # If sys.argv[0] is relative, ShellExecuteW uses lpDirectory for resolution.
    rc = ctypes.windll.shell32.ShellExecuteW(None, "runas", sys.executable, full_args, cwd, 1)
    # ShellExecuteW returns >32 on success; <=32 indicates failure/cancel.
    if int(rc) <= 32:
        print("Elevation request cancelled/failed; continuing without admin.")
        return

    print(f"Elevation requested (ShellExecuteW rc={rc}); please wait for the elevated process.")
    raise SystemExit(0)


def download(url: str, destination: Path) -> None:
    destination.parent.mkdir(parents=True, exist_ok=True)
    with urllib.request.urlopen(url, timeout=120) as response:
        destination.write_bytes(response.read())


def sha256sum(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def fetch_expected_source_sha256(version: str, filename: str) -> str | None:
    checksums_url = f"https://www.python.org/ftp/python/{version}/SHA256SUMS"
    try:
        with urllib.request.urlopen(checksums_url, timeout=120) as response:
            content = response.read().decode("utf-8")
    except urllib.error.HTTPError as exc:
        if exc.code == 404:
            return None
        raise

    for line in content.splitlines():
        parts = line.strip().split()
        if len(parts) >= 2 and parts[-1] == filename:
            return parts[0].lower()
    return None


def download_verified_source(version: str, stage_dir: Path) -> tuple[Path, str, bool]:
    filename = f"Python-{version}.tgz"
    archive = stage_dir / filename
    url = f"https://www.python.org/ftp/python/{version}/{filename}"
    download(url, archive)

    expected_sha256 = fetch_expected_source_sha256(version, filename)
    actual_sha256 = sha256sum(archive)
    if expected_sha256 and actual_sha256 != expected_sha256:
        raise RuntimeError(
            f"Checksum mismatch for {filename}: expected {expected_sha256}, got {actual_sha256}"
        )
    return archive, actual_sha256, expected_sha256 is not None


def windows_tcl_layout_complete(python_dir: Path) -> bool:
    tcl_root = python_dir / "tcl"
    if not tcl_root.is_dir():
        return False
    names = [path.name.lower() for path in tcl_root.iterdir() if path.is_dir()]
    has_tcl = any(name.startswith("tcl") for name in names)
    has_tk = any(name.startswith("tk") for name in names)
    return has_tcl and has_tk


def map_tcl_zip_member(inner: str) -> str | None:
    normalized = inner.replace("\\", "/").lstrip("/")
    if not normalized or normalized.endswith("/"):
        return None
    if normalized.startswith("tcl_library/"):
        return "tcl9.0/" + normalized[len("tcl_library/") :]
    if normalized.startswith("tk_library/"):
        return "tk9.0/" + normalized[len("tk_library/") :]
    first = normalized.split("/", 1)[0].lower()
    if first.startswith("tcl") or first.startswith("tk"):
        return normalized
    return None


def extract_tcl_zip_overlay(archive_path: Path, dest_root: Path) -> bool:
    try:
        zf = zipfile.ZipFile(archive_path)
    except zipfile.BadZipFile:
        return False
    extracted = False
    with zf:
        for info in zf.infolist():
            if info.is_dir():
                continue
            dest_rel = map_tcl_zip_member(info.filename)
            if dest_rel is None:
                continue
            out = dest_root / dest_rel
            out.parent.mkdir(parents=True, exist_ok=True)
            with zf.open(info) as src, open(out, "wb") as dst:
                shutil.copyfileobj(src, dst)
            extracted = True
    return extracted


def verify_windows_tcl_architecture(root: Path) -> None:
    """The Windows portable target is AMD64, including optional Tcl plugins."""
    for path in root.rglob("*"):
        if path.suffix.lower() not in {".dll", ".exe"} or not path.is_file():
            continue
        with path.open("rb") as stream:
            header = stream.read(64)
            if len(header) == 64 and header[:2] == b"MZ":
                stream.seek(int.from_bytes(header[60:64], "little"))
                if stream.read(6) == b"PE\x00\x00\x64\x86":
                    continue
        raise RuntimeError(f"Expected an AMD64 Tcl/Tk binary: {path.name}")


def copy_windows_tcltk(src_dir: Path, build_out_dir: Path, python_dir: Path) -> None:
    dest_root = python_dir / "tcl"

    def copy_lib_tree(lib_dir: Path) -> None:
        if not lib_dir.is_dir():
            return
        shutil.copytree(lib_dir, dest_root, dirs_exist_ok=True)

    def copy_from_env(env_name: str) -> None:
        env_path = build_out_dir / env_name
        if not env_path.is_file():
            return
        lib_path_raw = env_path.read_text(encoding="utf-8-sig").strip()
        if not lib_path_raw:
            return
        lib_path = Path(lib_path_raw)
        if not lib_path.exists():
            print(f"Warning: {env_name} points to missing path: {lib_path}")
            return
        parent = lib_path.parent
        if parent.name.lower() == "lib":
            copy_lib_tree(parent)
            return
        if lib_path.is_dir() and lib_path.name.lower().startswith(("tcl", "tk")):
            dest_root.mkdir(parents=True, exist_ok=True)
            shutil.copytree(lib_path, dest_root / lib_path.name, dirs_exist_ok=True)
            return
        if parent.is_dir():
            shutil.copytree(parent, dest_root, dirs_exist_ok=True)

    copy_from_env("TCL_LIBRARY.env")
    copy_from_env("TK_LIBRARY.env")

    if not windows_tcl_layout_complete(python_dir):
        externals = src_dir / "externals"
        for lib_dir in [
            *externals.glob("tcltk*/lib"),
            *externals.glob("tcltk*/amd64/lib"),
        ]:
            copy_lib_tree(lib_dir)
            if windows_tcl_layout_complete(python_dir):
                break

    if not windows_tcl_layout_complete(python_dir):
        dest_root.mkdir(parents=True, exist_ok=True)
        search_roots = [build_out_dir]
        externals = src_dir / "externals"
        if externals.is_dir():
            search_roots.append(externals)
        candidates: list[Path] = []
        for root in search_roots:
            candidates.extend(path for path in root.glob("*.dll") if "tcl" in path.name.lower() or "tk" in path.name.lower())
            for pattern in ("libtcl*.zip", "libtk*.zip"):
                candidates.extend(p for p in root.rglob(pattern)
                                  if not {"win32", "arm64"}.intersection(p.relative_to(root).parts))
        for archive in candidates:
            if "tcl" not in archive.name.lower() and "tk" not in archive.name.lower():
                continue
            extract_tcl_zip_overlay(archive, dest_root)
            if windows_tcl_layout_complete(python_dir):
                break

    verify_windows_tcl_architecture(dest_root)
    if not windows_tcl_layout_complete(python_dir):
        raise RuntimeError(
            "Windows Tcl/Tk library tree was not packaged under python/tcl. "
            "CPython 3.14+ uses Tcl/Tk 9, which may embed scripts in DLLs "
            "instead of writing TCL_LIBRARY.env to a lib/tcl8.6 path."
        )


def copy_windows_development_files(src_dir: Path, build_out_dir: Path, python_dir: Path, *, version: str) -> None:
    """Preserve the matching build's venv redirectors and extension SDK."""
    launchers = python_dir / "Lib" / "venv" / "scripts" / "nt"
    # Installed CPython <=3.12 looks for python[w].exe redirectors here;
    # CPython >=3.13 uses the build output's venv[w]launcher.exe names.
    modern_launchers = tuple(int(part) for part in version.split(".")[:2]) >= (3, 13)
    # Newer CPython builds generate this header; older releases keep it in PC.
    configuration = build_out_dir / "pyconfig.h"
    if not configuration.is_file():
        configuration = src_dir / "PC" / "pyconfig.h"
    required = [
        (build_out_dir / "venvlauncher.exe", launchers / ("venvlauncher.exe" if modern_launchers else "python.exe")),
        (build_out_dir / "venvwlauncher.exe", launchers / ("venvwlauncher.exe" if modern_launchers else "pythonw.exe")),
        (configuration, python_dir / "Include" / "pyconfig.h"),
    ]
    libraries = sorted(build_out_dir.glob("python*.lib"))
    if not libraries:
        raise RuntimeError("Windows Python build is missing its import libraries")
    required.extend((path, python_dir / "libs" / path.name) for path in libraries)
    for source, _ in required:
        if not source.is_file() or not source.stat().st_size:
            raise RuntimeError(f"Required Windows development file is missing: {source.name}")
    for source, destination in required:
        destination.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(source, destination)


def build_windows(version: str, target_arch: str, stage_dir: Path, *, collector=None) -> None:
    if target_arch != "x86_64":
        raise RuntimeError(f"Unsupported Windows architecture: {target_arch}")

    archive, _, verified = download_verified_source(version, stage_dir)
    if not verified:
        print(
            f"Warning: checksum index unavailable for Python {version}; "
            "recording local SHA256 only."
        )

    src_dir = stage_dir / f"Python-{version}"
    if collector is not None:
        collector.register_source(archive, src_dir)
    with tarfile.open(archive, "r:gz") as tf:
        tf.extractall(stage_dir)

    run(
        ["cmd", "/c", "PCbuild\\build.bat", "-c", "Release", "-p", "x64"],
        cwd=src_dir,
    )

    build_out_dir = src_dir / "PCbuild" / "amd64"
    if not build_out_dir.exists():
        raise RuntimeError(f"Build output not found: {build_out_dir}")

    python_dir = stage_dir / "python"
    python_dir.mkdir(parents=True, exist_ok=True)
    dlls_dir = python_dir / "DLLs"
    dlls_dir.mkdir(parents=True, exist_ok=True)

    # Core executables and runtime DLLs
    for pattern in [
        "python.exe",
        "pythonw.exe",
        "python*.dll",
        "vcruntime*.dll",
        "ucrtbase.dll",
    ]:
        for match in glob.glob(str(build_out_dir / pattern)):
            src = Path(match)
            dst = python_dir / src.name
            if src.is_file():
                shutil.copy2(src, dst)

    # Native extension modules live in python/DLLs.
    for match in glob.glob(str(build_out_dir / "*.pyd")):
        src = Path(match)
        dst = dlls_dir / src.name
        if src.is_file():
            shutil.copy2(src, dst)

    # Dependent runtime DLLs must be on the loader search path.
    # Putting these next to python.exe matches the standard CPython layout
    # and avoids ImportError: DLL load failed for extension modules.
    for match in glob.glob(str(build_out_dir / "*.dll")):
        src = Path(match)
        dst = python_dir / src.name
        if src.is_file():
            shutil.copy2(src, dst)

    lib_src = src_dir / "Lib"
    if not lib_src.exists():
        raise RuntimeError(f"Stdlib directory not found: {lib_src}")
    shutil.copytree(lib_src, python_dir / "Lib", dirs_exist_ok=True)

    include_src = src_dir / "Include"
    if include_src.exists():
        shutil.copytree(include_src, python_dir / "Include", dirs_exist_ok=True)

    copy_windows_development_files(src_dir, build_out_dir, python_dir, version=version)

    copy_windows_tcltk(src_dir, build_out_dir, python_dir)

    if collector is not None:
        collector.capture_cpython(stage_dir, "windows")

    license_txt = build_out_dir / "LICENSE.txt"
    if license_txt.is_file():
        shutil.copy2(license_txt, python_dir / "LICENSE.txt")

def prepend_env_paths(env: dict[str, str], key: str, paths: list[Path]) -> None:
    existing = env.get(key, "")
    additions = [str(path) for path in paths if path.exists()]
    if not additions:
        return
    env[key] = os.pathsep.join(additions + ([existing] if existing else []))


def prepend_env_flags(env: dict[str, str], key: str, flags: list[str]) -> None:
    existing = env.get(key, "")
    additions = [flag for flag in flags if flag]
    if not additions:
        return
    env[key] = " ".join(additions + ([existing] if existing else []))


def brew_prefix(formula: str) -> Path | None:
    if shutil.which("brew") is None:
        return None
    try:
        result = subprocess.run(
            ["brew", "--prefix", formula],
            capture_output=True,
            text=True,
            check=True,
        )
    except subprocess.CalledProcessError:
        return None

    prefix = result.stdout.strip()
    return Path(prefix) if prefix else None


def macos_dependency_prefixes() -> tuple[str, ...]:
    return (
        "/usr/local/opt/",
        "/opt/homebrew/opt/",
        "/usr/local/Cellar/",
        "/opt/homebrew/Cellar/",
    )


def preferred_macos_tcl_formula(python_version: str) -> str:
    # CPython 3.11 builds on macOS are more reliable with Tcl/Tk 8.6.
    if python_version.startswith("3.11."):
        return "tcl-tk@8"
    return "tcl-tk"


def manylinux_internal_prefix(name: str) -> Path | None:
    internal_root = Path("/opt/_internal")
    if not internal_root.exists():
        return None

    matches = sorted(
        path for path in internal_root.glob(f"{name}*") if path.is_dir()
    )
    if not matches:
        return None
    return matches[-1]


def build_manylinux_openssl(stage_dir: Path, *, collector=None) -> Path:
    install_prefix = stage_dir / f"openssl-{MANYLINUX_OPENSSL_VERSION}-install"
    if collector is None and (install_prefix / "lib" / "libssl.so").exists():
        return install_prefix
    if collector is not None and install_prefix.exists():
        raise RuntimeError("Source-policy builds require a fresh OpenSSL build prefix")

    archive_name = f"openssl-{MANYLINUX_OPENSSL_VERSION}.tar.gz"
    archive_path = stage_dir / archive_name
    source_dir = stage_dir / f"openssl-{MANYLINUX_OPENSSL_VERSION}"
    if not archive_path.exists():
        download(f"https://www.openssl.org/source/{archive_name}", archive_path)
    if collector is not None:
        collector.authenticate_source_build("openssl", MANYLINUX_OPENSSL_VERSION, archive_path, install_prefix)
        if source_dir.exists():
            raise RuntimeError("Source-policy builds require a fresh OpenSSL source directory")
    if not source_dir.exists():
        with tarfile.open(archive_path, "r:gz") as tf:
            tf.extractall(stage_dir)
    ensure_openssl_perl_helpers(source_dir)

    run(
        [
            "./Configure",
            f"--prefix={install_prefix}",
            f"--openssldir={install_prefix}",
            "--libdir=lib",
            "shared",
        ],
        cwd=source_dir,
    )
    cpu_count = os.cpu_count() or 2
    run(["make", f"-j{cpu_count}"], cwd=source_dir)
    run(["make", "install_sw"], cwd=source_dir)
    return install_prefix


def ensure_openssl_perl_helpers(source_dir: Path) -> None:
    ipc_cmd_module = source_dir / "util" / "perl" / "IPC" / "Cmd.pm"
    ipc_cmd_module.parent.mkdir(parents=True, exist_ok=True)
    ipc_cmd_module.write_text(
        "package IPC::Cmd;\n"
        "use strict;\n"
        "use warnings;\n"
        "use File::Spec;\n"
        "\n"
        "sub import { }\n"
        "\n"
        "sub can_run {\n"
        "    my ($command) = @_;\n"
        "    return undef unless defined $command && length $command;\n"
        "\n"
        "    my ($volume, $directories, $file) = File::Spec->splitpath($command);\n"
        "    if (defined $directories && length $directories) {\n"
        "        return (-f $command && -x $command) ? $command : undef;\n"
        "    }\n"
        "\n"
        "    foreach my $dir (File::Spec->path()) {\n"
        "        next unless defined $dir && length $dir;\n"
        "        my $fullpath = File::Spec->catfile($dir, $command);\n"
        "        return $fullpath if -f $fullpath && -x $fullpath;\n"
        "    }\n"
        "\n"
        "    return undef;\n"
        "}\n"
        "\n"
        "1;\n",
        encoding="utf-8",
    )

    time_piece_module = source_dir / "util" / "perl" / "Time" / "Piece.pm"
    time_piece_module.parent.mkdir(parents=True, exist_ok=True)
    time_piece_module.write_text(
        "package Time::Piece;\n"
        "use strict;\n"
        "use warnings;\n"
        "use POSIX ();\n"
        "\n"
        "sub import {\n"
        "    my $caller = caller;\n"
        "    no strict 'refs';\n"
        "    *{\"${caller}::localtime\"} = \\&localtime;\n"
        "}\n"
        "\n"
        "sub localtime {\n"
        "    return bless { epoch => time() }, __PACKAGE__;\n"
        "}\n"
        "\n"
        "sub strptime {\n"
        "    my ($class, $value, $format) = @_;\n"
        "    my %months = (\n"
        "        Jan => 0, Feb => 1, Mar => 2, Apr => 3, May => 4, Jun => 5,\n"
        "        Jul => 6, Aug => 7, Sep => 8, Oct => 9, Nov => 10, Dec => 11,\n"
        "    );\n"
        "    die \"Unsupported strptime format: $format\" unless $format eq '%d %b %Y';\n"
        "    my ($day, $month, $year) = $value =~ /^(\\d{1,2})\\s+([A-Za-z]{3})\\s+(\\d{4})$/\n"
        "        or die \"Unsupported strptime input: $value\";\n"
        "    die \"Unsupported month: $month\" unless exists $months{$month};\n"
        "    my $epoch = POSIX::mktime(0, 0, 0, $day, $months{$month}, $year - 1900);\n"
        "    return bless { epoch => $epoch }, $class;\n"
        "}\n"
        "\n"
        "sub strftime {\n"
        "    my ($self, $format) = @_;\n"
        "    return POSIX::strftime($format, CORE::localtime($self->{epoch}));\n"
        "}\n"
        "\n"
        "1;\n",
        encoding="utf-8",
    )


def unix_build_env(target_os: str, python_version: str, target_arch: str = "x86_64") -> dict[str, str]:
    env = os.environ.copy()
    if target_os == "linux":
        env.setdefault("CC", "gcc")
        env.setdefault("CXX", "g++")
        # Build the static interpreter library for PIE embedders without
        # changing flags inherited by extensions installed by downstream users.
        env["CFLAGS_NODIST"] = f"{env.get('CFLAGS_NODIST', '')} -fPIC".strip()
        sqlite_prefix = manylinux_internal_prefix("sqlite3")
        if sqlite_prefix is not None:
            include_dir = sqlite_prefix / "include"
            lib_dir = sqlite_prefix / "lib"
            if include_dir.exists() and lib_dir.exists():
                env["CPPFLAGS"] = f"-I{include_dir} {env.get('CPPFLAGS', '')}".strip()
                env["LDFLAGS"] = f"-L{lib_dir} {env.get('LDFLAGS', '')}".strip()
                env["PKG_CONFIG_PATH"] = (
                    f"{lib_dir / 'pkgconfig'}{os.pathsep}{env.get('PKG_CONFIG_PATH', '')}"
                ).rstrip(os.pathsep)
                env["LD_LIBRARY_PATH"] = (
                    f"{lib_dir}{os.pathsep}{env.get('LD_LIBRARY_PATH', '')}"
                ).rstrip(os.pathsep)
                print(f"Using manylinux internal SQLite from {sqlite_prefix}")
        return env

    if target_os != "macos":
        return env

    deployment_target = "11.0" if target_arch == "arm64" else "10.15"
    env["MACOSX_DEPLOYMENT_TARGET"] = deployment_target
    min_flag = f"-mmacosx-version-min={deployment_target}"

    tcl_formula = preferred_macos_tcl_formula(python_version)
    tcl_prefix = brew_prefix(tcl_formula)
    if tcl_prefix is None and tcl_formula != "tcl-tk":
        # Fallback keeps local builds working if only the unversioned formula exists.
        tcl_prefix = brew_prefix("tcl-tk")
        if tcl_prefix is not None:
            print(
                f"Warning: {tcl_formula} not found; falling back to tcl-tk for {python_version}."
            )

    prefixes = [
        brew_prefix(formula)
        for formula in ["openssl@3", "sqlite", "xz", "zlib"]
    ]
    prefixes.append(tcl_prefix)
    prefixes = [prefix for prefix in prefixes if prefix is not None]

    include_dirs = [prefix / "include" for prefix in prefixes]
    lib_dirs = [prefix / "lib" for prefix in prefixes]
    pkgconfig_dirs = []
    for prefix in prefixes:
        pkgconfig_dirs.extend(
            [
                prefix / "lib" / "pkgconfig",
                prefix / "share" / "pkgconfig",
            ]
        )

    prepend_env_paths(env, "PKG_CONFIG_PATH", pkgconfig_dirs)
    prepend_env_flags(env, "CPPFLAGS", [f"-I{path}" for path in include_dirs if path.exists()])
    prepend_env_flags(env, "CFLAGS", [min_flag])
    prepend_env_flags(env, "LDFLAGS", [f"-L{path}" for path in lib_dirs if path.exists()] + [min_flag])
    return env


def otool_dependencies(binary: Path) -> list[str]:
    try:
        result = subprocess.run(
            ["otool", "-L", str(binary)],
            capture_output=True,
            text=True,
            check=True,
        )
    except (FileNotFoundError, subprocess.CalledProcessError):
        return []

    dependencies: list[str] = []
    for line in result.stdout.splitlines()[1:]:
        stripped = line.strip()
        if not stripped:
            continue
        dependencies.append(stripped.split(" (", 1)[0])
    return dependencies


def is_macos_external_dependency(path: str) -> bool:
    return path.startswith(macos_dependency_prefixes())


def ensure_writable(path: Path) -> None:
    mode = path.stat().st_mode
    os.chmod(path, mode | stat.S_IWRITE)


def relative_loader_reference(consumer: Path, dependency: Path) -> str:
    relative = os.path.relpath(dependency, start=consumer.parent).replace("\\", "/")
    return f"@loader_path/{relative}"


def macos_load_targets(python_dir: Path) -> list[Path]:
    seen: set[Path] = set()
    targets: list[Path] = []

    for file in python_dir.rglob("*"):
        if not file.is_file() or file.is_symlink():
            continue
        if file.suffix in {".so", ".dylib"} or file.parent.name == "bin":
            resolved = file.resolve()
            if resolved in seen:
                continue
            seen.add(resolved)
            targets.append(file)
    return targets


def bundle_macos_runtime_dependencies(python_dir: Path, *, collector=None) -> None:
    bundled_lib_dir = python_dir / "lib" / "bundled-dylibs"
    bundled_lib_dir.mkdir(parents=True, exist_ok=True)

    # Key by *resolved* (canonical) source path so that the opt/ symlink and the
    # Cellar/ real path for the same dylib are treated as identical.
    copied_by_resolved: dict[str, Path] = {}
    pending = macos_load_targets(python_dir)
    processed: set[Path] = set()

    while pending:
        binary = pending.pop()
        resolved_binary = binary.resolve()
        if resolved_binary in processed:
            continue
        processed.add(resolved_binary)

        for dependency in otool_dependencies(binary):
            if not is_macos_external_dependency(dependency):
                continue

            source_path = Path(dependency)
            if not source_path.exists():
                raise RuntimeError(
                    f"Missing macOS runtime dependency {dependency} referenced by {binary}"
                )

            # Resolve symlinks: /opt/homebrew/opt/foo/lib/libfoo.dylib and
            # /opt/homebrew/Cellar/foo/x.y.z/lib/libfoo.dylib both resolve to
            # the same canonical path and must share one bundled copy.
            resolved_source = str(source_path.resolve())
            bundled_path = copied_by_resolved.get(resolved_source)
            if bundled_path is None:
                bundled_path = bundled_lib_dir / source_path.name
                if bundled_path.exists():
                    # Same filename but a different physical file — genuine collision.
                    raise RuntimeError(
                        f"Conflicting bundled library name: {source_path.name} is required by "
                        f"{resolved_source} but a file with that name was already bundled "
                        f"from a different source."
                    )
                shutil.copy2(resolved_source, bundled_path)
                if collector is not None:
                    collector.copied_dependency(python_dir.parent, Path(resolved_source), bundled_path, "macos")
                ensure_writable(bundled_path)
                run(
                    [
                        "install_name_tool",
                        "-id",
                        f"@loader_path/{bundled_path.name}",
                        str(bundled_path),
                    ]
                )
                copied_by_resolved[resolved_source] = bundled_path
                pending.append(bundled_path)

            new_reference = relative_loader_reference(binary, bundled_path)
            run(
                [
                    "install_name_tool",
                    "-change",
                    dependency,
                    new_reference,
                    str(binary),
                ]
            )


def linux_runtime_dependencies(binary: Path, *, env: dict[str, str]) -> list[Path]:
    result = subprocess.run(
        ["ldd", str(binary)],
        env=env,
        capture_output=True,
        text=True,
        check=True,
    )
    dependencies: list[Path] = []
    for line in result.stdout.splitlines():
        stripped = line.strip()
        if not stripped or "not found" in stripped:
            continue
        if "=>" in stripped:
            _, right = stripped.split("=>", 1)
            candidate = right.strip().split(" ", 1)[0]
        else:
            candidate = stripped.split(" ", 1)[0]
        if candidate.startswith("/"):
            dependencies.append(Path(candidate))
    return dependencies


def should_bundle_linux_dependency(path: Path) -> bool:
    # These glibc/system libraries must never be bundled regardless of where
    # they live on the build machine (e.g. /lib64/ on manylinux/RHEL,
    # /lib/x86_64-linux-gnu/ on Debian/Ubuntu).  Bundling them while leaving
    # the host ld-linux in place causes GLIBC_PRIVATE symbol-lookup failures
    # at runtime because private symbols in libpthread/libc are only present
    # when the exact matching ld-linux interpreter is used.
    excluded_name_prefixes = (
        "ld-linux",       # ld-linux-x86-64.so.2, ld-linux-aarch64.so.1, …
        "libc.so",
        "libdl.so",
        "libm.so",
        "libpthread.so",
        "librt.so",
        "libutil.so",
        "libresolv.so",
        "libnsl.so",
    )
    name = path.name
    return not any(name.startswith(prefix) for prefix in excluded_name_prefixes)


def bundle_linux_runtime_dependencies(python_dir: Path, *, env: dict[str, str], collector=None) -> None:
    destination_dir = python_dir / "lib"
    destination_dir.mkdir(parents=True, exist_ok=True)

    pending: list[Path] = []
    python_bin = python_dir / "bin" / "python3"
    if python_bin.exists():
        pending.append(python_bin)
    pending.extend(
        so for so in sorted(python_dir.rglob("*.so")) if so.is_file() and not so.is_symlink()
    )

    scanned: set[Path] = set()
    copied_names: set[str] = {path.name for path in destination_dir.iterdir() if path.is_file()}
    while pending:
        binary = pending.pop()
        resolved_binary = binary.resolve()
        if resolved_binary in scanned:
            continue
        scanned.add(resolved_binary)

        # Match the loader search path used by make install. In particular,
        # CPython 3.10 can reference SQLite by its unversioned library name.
        for dependency in linux_runtime_dependencies(binary, env=env):
            resolved_dependency = dependency.resolve()
            # Check against the ldd-reported soname (e.g. libpthread.so.0), not
            # the resolved real file (e.g. libpthread-2.17.so on CentOS 7).  On
            # manylinux2014 the glibc stubs are versioned symlinks, so resolving
            # them produces a name that no longer matches the exclusion prefixes.
            if not should_bundle_linux_dependency(dependency):
                continue
            if python_dir in resolved_dependency.parents:
                continue

            destination = destination_dir / dependency.name
            if collector is not None:
                collector.copied_dependency(python_dir.parent, resolved_dependency, destination, "linux")
            if dependency.name not in copied_names:
                shutil.copy2(resolved_dependency, destination)
                ensure_writable(destination)
                copied_names.add(dependency.name)
            pending.append(resolved_dependency)


def bundle_manylinux_openssl_runtime_libs(python_dir: Path, openssl_prefix: Path, *, collector=None) -> None:
    runtime_lib_dir = openssl_prefix / "lib"
    if not runtime_lib_dir.exists():
        runtime_lib_dir = openssl_prefix / "lib64"
    if not runtime_lib_dir.exists():
        raise RuntimeError(f"Manylinux OpenSSL libraries not found under {openssl_prefix}")

    destination_dir = python_dir / "lib"
    destination_dir.mkdir(parents=True, exist_ok=True)

    for pattern in ("libssl.so*", "libcrypto.so*"):
        for source in sorted(runtime_lib_dir.glob(pattern)):
            if source.is_dir():
                continue
            if collector is not None:
                collector.copied_dependency(python_dir.parent, source, destination_dir / source.name, "linux")
            shutil.copy2(source, destination_dir / source.name, follow_symlinks=True)
            ensure_writable(destination_dir / source.name)


def bundle_manylinux_sqlite_runtime_libs(python_dir: Path, sqlite_prefix: Path, *, collector=None) -> None:
    runtime_lib_dir = sqlite_prefix / "lib"
    if not runtime_lib_dir.exists():
        raise RuntimeError(f"Manylinux SQLite libraries not found under {sqlite_prefix}")

    destination_dir = python_dir / "lib"
    destination_dir.mkdir(parents=True, exist_ok=True)

    for source in sorted(runtime_lib_dir.glob("libsqlite3.so*")):
        if source.is_dir():
            continue
        if collector is not None:
            collector.copied_dependency(python_dir.parent, source, destination_dir / source.name, "linux")
        shutil.copy2(source, destination_dir / source.name, follow_symlinks=True)
        ensure_writable(destination_dir / source.name)


def strip_binaries(python_dir: Path, target_os: str, *, target_arch: str) -> None:
    python_bin = python_dir / "bin" / "python3"
    if python_bin.exists() and not python_bin.is_symlink():
        run(["strip", str(python_bin)])
    for so in sorted(python_dir.rglob("*.so")):
        if so.is_file() and not so.is_symlink():
            run(["strip", "-S", str(so)])
    if target_os == "macos":
        for dylib in sorted(python_dir.rglob("*.dylib")):
            if dylib.is_file() and not dylib.is_symlink():
                run(["strip", "-S", str(dylib)])
                # Relocation and stripping invalidate the original code directory.
                # ARM64 must load the staged copy before Developer ID signing.
                if target_arch == "arm64" and dylib.parent == python_dir / "lib" / "bundled-dylibs":
                    run(["codesign", "--force", "--sign", "-", str(dylib)])
                    run(["codesign", "--verify", "--strict", str(dylib)])


def linux_dynload_module_exists(python_dir: Path, module_name: str) -> bool:
    return any((python_dir / "lib").glob(f"python*/lib-dynload/{module_name}*.so"))


def print_file_matches(path: Path, patterns: tuple[str, ...], limit: int = 40) -> None:
    print(f"--- {path} ---")
    if not path.exists():
        print("missing")
        return

    matches = []
    for line in path.read_text(encoding="utf-8", errors="replace").splitlines():
        lower = line.lower()
        if any(pattern in lower for pattern in patterns):
            matches.append(line)

    if not matches:
        print("no matching lines found")
        return

    for line in matches[-limit:]:
        print(line)


def emit_linux_ssl_diagnostics(src_dir: Path, python_dir: Path) -> None:
    print("Linux build did not produce _ssl; diagnostic excerpts follow.")
    print_file_matches(
        src_dir / "Modules" / "Setup.stdlib",
        ("_ssl", "_hashlib"),
        limit=20,
    )
    print_file_matches(
        src_dir / "config.log",
        (
            "openssl",
            "ac_cv_working_openssl_ssl",
            "ac_cv_working_openssl_hashlib",
            "ssl module",
            "hashlib module",
        ),
        limit=80,
    )

    openssl_prefix = manylinux_internal_prefix("openssl")
    if openssl_prefix is not None:
        print(f"--- OpenSSL files under {openssl_prefix} ---")
        for pattern in ("lib/libssl*", "lib/libcrypto*", "include/openssl/ssl.h"):
            matches = sorted(openssl_prefix.glob(pattern))
            if not matches:
                print(f"{pattern}: missing")
                continue
            for match in matches:
                print(match)

    print("--- lib-dynload _ssl/_hashlib ---")
    dynload_dirs = sorted((python_dir / "lib").glob("python*/lib-dynload"))
    if not dynload_dirs:
        print("lib-dynload directory missing")
        return
    for dynload_dir in dynload_dirs:
        ssl_matches = sorted(dynload_dir.glob("_ssl*.so"))
        hashlib_matches = sorted(dynload_dir.glob("_hashlib*.so"))
        print(dynload_dir)
        if not ssl_matches and not hashlib_matches:
            print("no _ssl or _hashlib artifacts found")
            continue
        for match in ssl_matches + hashlib_matches:
            print(match)


def ensure_linux_ssl_module(src_dir: Path, python_dir: Path) -> None:
    if linux_dynload_module_exists(python_dir, "_ssl"):
        return
    emit_linux_ssl_diagnostics(src_dir, python_dir)
    raise RuntimeError("Linux build completed without producing the _ssl extension module.")


def verify_linux_pie_embedding(src_dir: Path, python_dir: Path, env: dict[str, str]) -> None:
    """Link the installed archive into a PIE with CPython's own entry object."""
    interpreter = python_dir / "bin" / "python3"
    config = json.loads(subprocess.check_output([
        str(interpreter), "-I", "-S", "-B", "-c",
        "import json, sysconfig; print(json.dumps(sysconfig.get_config_vars("
        "'LIBRARY', 'LIBS', 'MODLIBS', 'SYSLIBS')))",
    ], env=env, text=True, timeout=30))
    library, *dependencies = config
    if not library or Path(library).name != library or not library.endswith(".a"):
        raise RuntimeError("Expected a static Python embedding library")
    archive = python_dir / "lib" / library
    if not archive.is_file() or not archive.resolve().is_relative_to(python_dir.resolve()):
        raise RuntimeError("Installed Python embedding library is missing or external")
    # Embedders may search either lib/ or the installed config directory.
    # Proving one copy is insufficient if the other still contains non-PIC objects.
    for directory in (python_dir / "lib").glob("python*/config*"):
        alternate = directory / library
        if not alternate.exists() and not alternate.is_symlink():
            continue
        if (not alternate.is_file() or not alternate.resolve().is_relative_to(python_dir.resolve())
                or (not alternate.samefile(archive) and sha256sum(alternate) != sha256sum(archive))):
            raise RuntimeError("Inconsistent installed Python embedding libraries")
    with tempfile.TemporaryDirectory(dir=src_dir) as work:
        target = Path(work) / "embedding-check"
        subprocess.run([
            *shlex.split(env["CC"]), "-fPIE", "-pie", "-Wl,-z,text,-z,relro,-z,now",
            "-Wl,--export-dynamic", str(src_dir / "Programs" / "python.o"), str(archive),
            *shlex.split(" ".join(value or "" for value in dependencies)), "-o", str(target),
        ], env=env, check=True, timeout=120)
        headers = subprocess.check_output(
            ["readelf", "-Whld", str(target)], text=True, env={**env, "LC_ALL": "C"}, timeout=30)
        require_pie_embedding_headers(headers)


def require_pie_embedding_headers(headers: str) -> None:
    """Check the resulting executable, including which library it embedded."""
    rows = [line.split() for line in headers.splitlines() if line.strip()]
    dynamic_executable = any(row[:2] == ["Type:", "DYN"] for row in rows)
    loader = any(row[0] == "INTERP" for row in rows)
    relro = any(row[0] == "GNU_RELRO" for row in rows)
    # readelf -W separates R and E but may print RW as a single field.
    stacks = ["".join(row[6:-1]) for row in rows if row[0] == "GNU_STACK"]
    loads = ["".join(row[6:-1]) for row in rows if row[0] == "LOAD"]
    permissions = (stacks == ["RW"] and "RE" in loads
                   and all(flags in {"R", "RE", "RW"} for flags in loads))
    immediate = any("(BIND_NOW)" in row or ("(FLAGS)" in row and "BIND_NOW" in row)
                    or ("(FLAGS_1)" in row and "NOW" in row) for row in rows)
    shared_python = any("(NEEDED)" in row and "[libpython" in row[-1] for row in rows)
    if (not all((dynamic_executable, loader, relro, immediate, permissions))
            or "TEXTREL" in headers or shared_python):
        raise RuntimeError("Static Python library failed PIE embedding verification")


def build_unix(version: str, stage_dir: Path, target_os: str, target_arch: str = "x86_64", *, collector=None) -> None:
    if target_os == "macos" and version == "3.14.11" and collector is not None:
        # Reuse the reviewed upstream tarball. register_source authenticates
        # it against the selected Mac policy before extraction.
        reviewed = (Path(__file__).resolve().parents[1] / "config/distribution-licenses"
                    / "python-3.14.11-linux-x86_64/licenses/source/Python-3.14.11.tgz")
        # The metadata writer measures the staged tarball after compilation.
        archive = stage_dir / reviewed.name
        shutil.copyfile(reviewed, archive)
    else:
        archive, _, verified = download_verified_source(version, stage_dir)
        if not verified:
            print(
                f"Warning: checksum index unavailable for Python {version}; "
                "recording local SHA256 only."
            )

    src_dir = stage_dir / f"Python-{version}"
    if collector is not None:
        collector.register_source(archive, src_dir)
    with tarfile.open(archive, "r:gz") as tf:
        tf.extractall(stage_dir)

    python_dir = stage_dir / "python"
    env = unix_build_env(target_os, version, target_arch)
    configure_args = [
        "./configure",
        f"--prefix={python_dir}",
        "--with-ensurepip=install",
    ]
    if not skip_unix_optimizations(version, target_os):
        configure_args.append("--enable-optimizations")
    if target_os == "linux":
        openssl_prefix = build_manylinux_openssl(stage_dir, collector=collector)
        print(f"Using built OpenSSL {MANYLINUX_OPENSSL_VERSION} from {openssl_prefix}")
        configure_args.append(f"--with-openssl={openssl_prefix}")
        configure_args.append("--with-openssl-rpath=auto")

    run(
        configure_args,
        cwd=src_dir,
        env=env,
    )
    cpu_count = os.cpu_count() or 2
    run(["make", f"-j{cpu_count}"], cwd=src_dir, env=env)
    run(["make", "install"], cwd=src_dir, env=env)
    if target_os == "linux":
        ensure_linux_ssl_module(src_dir, python_dir)
    if collector is not None:
        collector.capture_cpython(stage_dir, target_os)
    if target_os == "linux":
        bundle_manylinux_openssl_runtime_libs(python_dir, openssl_prefix, collector=collector)
        sqlite_prefix = manylinux_internal_prefix("sqlite3")
        if sqlite_prefix is not None:
            bundle_manylinux_sqlite_runtime_libs(python_dir, sqlite_prefix, collector=collector)
        bundle_linux_runtime_dependencies(python_dir, env=env, collector=collector)
        renamed = configure_linux_runtime(python_dir)
        verify_linux_pie_embedding(src_dir, python_dir, env)
        if collector is not None:
            collector.linux_relocated(stage_dir, renamed)
    if target_os == "macos":
        bundle_macos_runtime_dependencies(python_dir, collector=collector)
    strip_binaries(python_dir, target_os, target_arch=target_arch)


def skip_unix_optimizations(version: str, target_os: str) -> bool:
    return target_os == "linux"


def write_metadata(
    stage_dir: Path,
    version: str,
    target_os: str,
    target_arch: str,
    archive_name: str,
    source_url: str,
    source_sha256: str,
    cpython_tag: str,
    cpython_tag_commit_sha: str,
) -> None:
    metadata = {
        "python_version": version,
        "cpython_tag": cpython_tag,
        "cpython_tag_commit_sha": cpython_tag_commit_sha,
        "target_os": target_os,
        "target_arch": target_arch,
        "archive_name": archive_name,
        "source_url": source_url,
        "source_sha256": source_sha256,
        "built_at_utc": datetime.now(timezone.utc).isoformat(),
        "builder_system": platform.platform(),
    }
    (stage_dir / "METADATA.json").write_text(
        json.dumps(metadata, indent=2), encoding="utf-8"
    )


def package(stage_dir: Path, output_dir: Path, base_name: str, target_os: str) -> Path:
    validate_licenses(stage_dir)
    output_dir.mkdir(parents=True, exist_ok=True)
    if target_os == "windows":
        archive_path = output_dir / f"{base_name}.zip"
        with zipfile.ZipFile(archive_path, "w", compression=zipfile.ZIP_DEFLATED) as zf:
            for root in (stage_dir / "python", stage_dir / "METADATA.json",
                         stage_dir / "DISTRIBUTION-LICENSES.json", stage_dir / "licenses"):
                if root.is_file():
                    zf.write(root, arcname=root.relative_to(stage_dir))
                    continue
                if not root.exists():
                    continue
                for file in root.rglob("*"):
                    if file.is_file():
                        zf.write(file, arcname=file.relative_to(stage_dir))
        return archive_path

    archive_path = output_dir / f"{base_name}.tar.gz"
    with tarfile.open(archive_path, "w:gz") as tf:
        for root in (stage_dir / "python", stage_dir / "METADATA.json",
                     stage_dir / "DISTRIBUTION-LICENSES.json", stage_dir / "licenses"):
            if root.is_file():
                tf.add(root, arcname=root.relative_to(stage_dir))
                continue
            if not root.exists():
                continue
            for file in root.rglob("*"):
                if file.is_file():
                    tf.add(file, arcname=file.relative_to(stage_dir))
    return archive_path


def smoke_test(stage_dir: Path, target_os: str) -> None:
    python_dir = stage_dir / "python"
    smoke_modules = ("ctypes", "ensurepip", "ssl", "sqlite3", "venv", "zoneinfo")
    if target_os == "windows":
        python_exe = python_dir / "python.exe"
        run([str(python_exe), "-c", "import sys; print(sys.version)"])
        for module_name in smoke_modules:
            run([str(python_exe), "-c", f"import {module_name}"])
        run(
            [
                str(python_exe),
                "-c",
                "import ctypes,ensurepip,ssl,sqlite3,sys,venv,zoneinfo; print(sys.version)",
            ]
        )
        return

    python_exe = python_dir / "bin" / "python3"
    run([str(python_exe), "-c", "import sys; print(sys.version)"])
    for module_name in smoke_modules:
        run([str(python_exe), "-c", f"import {module_name}"])
    run(
        [
            str(python_exe),
            "-c",
            "import ctypes,ensurepip,ssl,sqlite3,sys,venv,zoneinfo; print(sys.version)",
        ]
    )


def detect_target_os() -> str:
    system = platform.system().lower()
    if system.startswith("win"):
        return "windows"
    if system == "darwin":
        return "macos"
    if system == "linux":
        return "linux"
    raise RuntimeError(f"Unsupported host OS for local auto-detection: {platform.system()}")


def detect_target_arch() -> str:
    machine = platform.machine().lower()
    if machine in {"x86_64", "amd64"}:
        return "x86_64"
    if machine in {"arm64", "aarch64"}:
        return "arm64"
    raise RuntimeError(f"Unsupported host architecture for local auto-detection: {platform.machine()}")


def main() -> None:
    parser = argparse.ArgumentParser(description="Build portable Python archives.")
    parser.add_argument(
        "major",
        help="Python major version line (example: 3.12). Latest patch is resolved automatically.",
    )
    parser.add_argument(
        "--python-version",
        help="Explicit full Python version (example: 3.12.13). Skips API tag resolution.",
    )
    parser.add_argument("--target-os", choices=["windows", "linux", "macos"])
    parser.add_argument("--target-arch", choices=["x86_64", "arm64"])
    parser.add_argument("--output-dir", default="dist")
    parser.add_argument(
        "--license-materials", type=Path,
        help="Reviewed version-specific directory containing DISTRIBUTION-LICENSES.json and licenses/.",
    )
    parser.add_argument(
        "--cpython-tag",
        help="CPython Git tag name (example: v3.13.13). When provided together with "
             "--cpython-tag-commit-sha, skips the GitHub API call to resolve tag metadata.",
    )
    parser.add_argument(
        "--cpython-tag-commit-sha",
        help="Commit SHA that the CPython Git tag points to. Required when --cpython-tag is used.",
    )
    args = parser.parse_args()

    ensure_windows_admin()

    if args.cpython_tag and args.cpython_tag_commit_sha:
        if not args.python_version:
            raise RuntimeError("--cpython-tag requires --python-version")
        version = args.python_version
        cpython_release: dict[str, str] = {
            "version": version,
            "tag": args.cpython_tag,
            "tag_commit_sha": args.cpython_tag_commit_sha,
        }
    else:
        tag_refs = fetch_tag_refs()
        if args.python_version:
            version = args.python_version
            cpython_release = details_for_version(tag_refs, version)
        else:
            cpython_release = latest_detail_for_major(tag_refs, args.major)
            version = cpython_release["version"]
    target_os = args.target_os or detect_target_os()
    target_arch = args.target_arch or detect_target_arch()
    base_name = f"python-{version}-{target_os}-{target_arch}"
    materials = args.license_materials or Path("config/distribution-licenses") / base_name
    policy_exists = (materials / POLICY).is_file()
    exact_exists = (materials / "DISTRIBUTION-LICENSES.json").is_file()
    if policy_exists and exact_exists:
        raise RuntimeError("Choose one exact manifest or build source policy, not both")
    if not (policy_exists or exact_exists):
        raise RuntimeError(
            "Reviewed dependency licensing materials are required before building. "
            "Provide --license-materials or populate config/distribution-licenses for this exact target."
        )

    collector = BuildLicenseCollector(materials, {"python_version": version, "target_os": target_os, "target_arch": target_arch, "cpython_tag_commit_sha": cpython_release["tag_commit_sha"]}) if policy_exists else None

    root = Path.cwd()
    work_dir = allocate_work_dir(root, base_name)
    work_dir.mkdir(parents=True, exist_ok=True)

    stage_dir = work_dir / base_name
    stage_dir.mkdir(parents=True, exist_ok=True)

    source_url = f"https://www.python.org/ftp/python/{version}/Python-{version}.tgz"
    source_sha256 = ""
    build_options = {"collector": collector} if collector is not None else {}
    if target_os == "windows":
        build_windows(version, target_arch, stage_dir, **build_options)
        source_archive = stage_dir / f"Python-{version}.tgz"
        if source_archive.exists():
            source_sha256 = sha256sum(source_archive)
    else:
        build_unix(version, stage_dir, target_os, target_arch, **build_options)
        source_archive = stage_dir / f"Python-{version}.tgz"
        if source_archive.exists():
            source_sha256 = sha256sum(source_archive)

    write_metadata(
        stage_dir,
        version,
        target_os,
        target_arch,
        f"{base_name}",
        source_url,
        source_sha256,
        cpython_release["tag"],
        cpython_release["tag_commit_sha"],
    )
    if collector is not None:
        collector.install(stage_dir)
    else:
        install_materials(stage_dir, materials)
    smoke_test(stage_dir, target_os)
    archive_path = package(stage_dir, root / args.output_dir, base_name, target_os)
    checksum = sha256sum(archive_path)
    sha256_path = Path(str(archive_path) + ".sha256")
    sha256_path.write_text(f"{checksum}  {archive_path.name}\n", encoding="utf-8")
    print(str(archive_path))


if __name__ == "__main__":
    main()
