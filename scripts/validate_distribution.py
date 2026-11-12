from __future__ import annotations

import argparse
import json
import subprocess
import sys
import tarfile
import tempfile
import zipfile
from pathlib import Path

from linux_runtime import validate_linux_runtime
from distribution_licenses import validate_licenses


def extract_archive(archive_path: Path, destination: Path) -> Path:
    if archive_path.suffix == ".zip":
        with zipfile.ZipFile(archive_path) as zf:
            zf.extractall(destination)
        return destination

    if archive_path.name.endswith(".tar.gz"):
        with tarfile.open(archive_path, "r:gz") as tf:
            tf.extractall(destination)
        return destination

    raise RuntimeError(f"Unsupported archive format: {archive_path}")


def distribution_python(dist_root: Path) -> Path:
    windows_python = dist_root / "python" / "python.exe"
    if windows_python.is_file():
        return windows_python

    posix_python = dist_root / "python" / "bin" / "python3"
    if posix_python.is_file():
        return posix_python

    raise RuntimeError(f"Could not locate packaged Python in {dist_root}")


def run_python_json(python_exe: Path | str, code: str, *args: str) -> dict:
    proc = subprocess.run(
        [str(python_exe), "-c", code, *args],
        capture_output=True,
        text=True,
        check=True,
    )
    return json.loads(proc.stdout)


def run_check(checker: Path, python_exe: Path, mode: str, timeout_seconds: int) -> tuple[int, dict]:
    args = [str(python_exe), str(checker), "--mode", mode]
    if mode == "full":
        args.extend(["--timeout-seconds", str(timeout_seconds)])

    proc = subprocess.run(args, capture_output=True, text=True, check=False)
    try:
        payload = json.loads(proc.stdout)
    except json.JSONDecodeError as exc:
        # Packaged Python failed to produce valid JSON (e.g. crashed at startup
        # due to a missing shared library).  Return a structured payload so the
        # summary is still printed and the details are visible in the CI log.
        payload = {
            "mode": mode,
            "error": f"Failed to parse output: {exc}",
            "returncode": proc.returncode,
            "stdout": proc.stdout[:2000],
            "stderr": proc.stderr[:2000],
        }
        return 1, payload
    return proc.returncode, payload


def compare_stdlib_sets(baseline_python: str, packaged_python: Path) -> dict:
    code = (
        "import json, sys\n"
        "print(json.dumps({"
        "'version': list(sys.version_info[:3]), "
        "'stdlib': sorted(sys.stdlib_module_names)"
        "}))\n"
    )
    baseline = run_python_json(baseline_python, code)
    packaged = run_python_json(packaged_python, code)

    baseline_set = set(baseline["stdlib"])
    packaged_set = set(packaged["stdlib"])
    return {
        "baseline_version": baseline["version"],
        "packaged_version": packaged["version"],
        "missing_from_packaged": sorted(baseline_set - packaged_set),
        "extra_in_packaged": sorted(packaged_set - baseline_set),
    }


def check_virtual_environment(packaged_python: Path, destination: Path) -> dict:
    """Exercise creation and pip, rather than only importing the venv module."""
    created = subprocess.run(
        [str(packaged_python), "-I", "-m", "venv", str(destination)],
        capture_output=True, text=True, timeout=180, check=False,
    )
    if created.returncode:
        return {"passed": False, "stage": "creation", "returncode": created.returncode,
                "stderr": created.stderr[-2000:]}
    executable = destination / ("Scripts/python.exe" if (destination / "Scripts").is_dir() else "bin/python")
    checked = subprocess.run(
        [str(executable), "-I", "-m", "pip", "--version"],
        capture_output=True, text=True, timeout=60, check=False,
    )
    return {"passed": checked.returncode == 0, "stage": "pip", "returncode": checked.returncode}


def check_linux_host_interop(packaged_python: Path) -> dict:
    """Exercise host-library loading in both orders and an inherited child."""
    common = (
        "import ctypes, ctypes.util, os, subprocess\n"
        "name = ctypes.util.find_library('archive')\n"
        "assert name, 'Host libarchive is required for Linux compatibility validation'\n"
    )
    cases = {
        "extension_before_host": "import ssl, lzma\nctypes.CDLL(name)\n",
        "host_before_extension": "ctypes.CDLL(name)\nimport ssl, lzma\n",
        "child_environment": (
            "import ssl, lzma\n"
            "assert os.environ.get('LD_LIBRARY_PATH') == __import__('json').loads(__import__('sys').argv[1])\n"
            "subprocess.run([__import__('sys').argv[2], '-I', '-c', "
            "\"import ctypes; ctypes.CDLL('libarchive.so.13')\"], check=True)\n"
        ),
    }
    import os
    results = {}
    for name, code in cases.items():
        run = subprocess.run(
            [str(packaged_python), "-I", "-c", common + code,
             json.dumps(os.environ.get("LD_LIBRARY_PATH")), sys.executable],
            capture_output=True, text=True, timeout=60, check=False,
        )
        results[name] = {"passed": run.returncode == 0, "returncode": run.returncode,
                         "stderr": run.stderr[-2000:] if run.returncode else ""}
    return {"passed": all(item["passed"] for item in results.values()), "cases": results}


def main() -> int:
    parser = argparse.ArgumentParser(description="Validate a packaged portable Python archive.")
    parser.add_argument("archive", help="Path to a built archive (.zip or .tar.gz).")
    parser.add_argument(
        "--baseline-python",
        help="Optional Python interpreter to compare sys.stdlib_module_names against.",
    )
    parser.add_argument(
        "--full-timeout-seconds",
        type=int,
        default=5,
        help="Per-module timeout for the full stdlib import sweep.",
    )
    args = parser.parse_args()

    archive_path = Path(args.archive).resolve()
    checker = Path(__file__).with_name("check_stdlib.py")

    with tempfile.TemporaryDirectory(prefix="python-builds-validate-") as tmpdir:
        dist_root = extract_archive(archive_path, Path(tmpdir))
        licensing = validate_licenses(dist_root, allow_signed=True)
        packaged_python = distribution_python(dist_root)

        fast_exit, fast_payload = run_check(checker, packaged_python, "fast", args.full_timeout_seconds)
        full_exit, full_payload = run_check(checker, packaged_python, "full", args.full_timeout_seconds)
        full_unexpected_failures = int(full_payload.get("unexpected_failure_count", 0)) > 0
        virtual_environment = check_virtual_environment(packaged_python, Path(tmpdir) / "venv-validation")
        linux_runtime = None
        linux_interop = None
        if sys.platform.startswith("linux"):
            linux_runtime = validate_linux_runtime(packaged_python.parent.parent)
            linux_interop = check_linux_host_interop(packaged_python)

        stdlib_compare = None
        compare_failed = False
        if args.baseline_python:
            stdlib_compare = compare_stdlib_sets(args.baseline_python, packaged_python)
            compare_failed = bool(
                stdlib_compare["missing_from_packaged"] or stdlib_compare["extra_in_packaged"]
            )

        summary = {
            "archive": str(archive_path),
            "licensing": licensing,
            "fast_exit": fast_exit,
            "fast": fast_payload,
            "full_exit": full_exit,
            "full": full_payload,
            "stdlib_compare": stdlib_compare,
            "virtual_environment": virtual_environment,
            "linux_runtime": linux_runtime,
            "linux_host_interop": linux_interop,
        }
        print(json.dumps(summary, indent=2))

        # Fast checks and full-mode unexpected failures are release gates.
        # Platform-specific/optional modules are handled in check_stdlib.py.
        if (fast_exit != 0 or full_unexpected_failures or compare_failed or not virtual_environment["passed"]
                or (linux_runtime is not None and not linux_runtime["passed"])
                or (linux_interop is not None and not linux_interop["passed"])):
            return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
