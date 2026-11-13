<!-- FAEL-DOCUMENT-METADATA
{
  "schema_version": 1,
  "repository": "python_builds",
  "path": "README.md",
  "owner": "portable-python",
  "lifecycle": "active",
  "canonical": true,
  "canonical_path": null,
  "review_status": "pending",
  "last_reviewed": "2026-11-12",
  "review_due": "2026-12-12",
  "notes": "Version-specific dependency licensing materials and fail-closed packaging validation.",
  "fingerprint": "fael-doc-v1:sha256:e2f8f619310264565f7203b3bebdb845ac7d5241b822fe20b7a056ee1089b1b0"
}
FAEL-DOCUMENT-METADATA -->

# python-builds

Build source-based, portable CPython archives for multiple OS/architecture targets, validate the packaged standard library, and publish reproducible release artifacts through GitHub Actions.

## Overview

This repository automates a full release loop for portable Python distributions:

- Resolve latest CPython patch versions for configured major lines.
- Build per-target archives from source.
- Validate packaged interpreters with both fast and full stdlib checks.
- Publish artifacts and checksums to GitHub Releases.
- Commit release snapshots under `release-state/` for traceability.

Supported build targets:

- Windows x86_64
- Linux x86_64
- macOS x86_64
- macOS arm64

Configured major lines live in `config/majors.json`.

## Key Features

- Source builds from python.org release tarballs.
- Checksummed source download metadata recorded in each artifact `METADATA.json`.
- CPython tag and tag commit SHA tracking in packaged metadata.
- Stdlib validation gates that fail release runs on unexpected import regressions.
- Automatic release-state history snapshots for each published tag.
- Manual targeted rebuild support in GitHub Actions (major, OS, arch filters).

## Quick Start

### Build Locally

Build latest patch for a major line:

```bash
python scripts/build_portable.py 3.13
```

Build explicit version and target:

```bash
python scripts/build_portable.py \
	3.11 \
	--python-version 3.11.15 \
	--target-os macos \
	--target-arch x86_64 \
	--output-dir dist
```

### Validate a Built Archive

Run full archive validation:

```bash
python scripts/validate_distribution.py \
	dist/python-3.11.15-macos-x86_64.tar.gz \
	--baseline-python python3 \
	--full-timeout-seconds 5
```

Run checker directly inside any Python runtime:

```bash
python scripts/check_stdlib.py --mode fast
python scripts/check_stdlib.py --mode full --timeout-seconds 5
```

## GitHub Actions

Main release workflow:

- `.github/workflows/build-python.yml`

Automatic version checks:

- `.github/workflows/check.yml` runs every Monday at 04:00 UTC and can also be
  started manually.
- The checker resolves the latest CPython patch for every configured major,
  compares it with `release-state/latest.json`, and dispatches a build only
  for majors whose patch version changed. Unchanged majors are not rebuilt.
  Their existing archives are copied forward onto the new GitHub release so
  `/releases/latest` still contains a complete catalog.
- After each new archive is built, GitHub records a keyless artifact
  attestation for that file digest. FAEL verifies SHA-256 and then checks
  GitHub for an attestation from `FarisZahrani/python-builds` /
  `build-python.yml`. New Monday patches are attested automatically; the app
  does not need a version-specific update.

### What the Workflow Does

1. Resolves latest patch versions for configured majors.
2. Compares with `release-state/latest.json`.
3. Builds only majors whose patch version changed, unless a force/filter rebuild was requested.
4. Validates each built archive with fast/full checks.
5. Publishes artifacts and checksums.
6. Commits updated release-state snapshot files.
7. Creates or updates release tag/release assets.

### Manual Dispatch Inputs

- `force_rebuild`: rebuild even when no upstream patch changed.
- `release_tag`: optional release tag override.
- `major_filter`: optional single major filter (example: `3.11`).
- `target_os_filter`: `any`, `linux`, `windows`, or `macos`.
- `target_arch_filter`: `any`, `x86_64`, or `arm64`.

If any target filter is set, the workflow automatically enables force planning so you can rebuild a selected slice even when upstream versions are unchanged.

### Targeted Rebuild Example

To rebuild only CPython 3.11 for macOS Intel:

- `major_filter=3.11`
- `target_os_filter=macos`
- `target_arch_filter=x86_64`

This is the recommended path for patching one broken artifact without rebuilding every version/target.

## How It Works

### Version Resolution

- `scripts/resolve_latest_patch.py` queries `python/cpython` tags and resolves latest patch versions for each configured major.

### Release Planning

- `scripts/plan_release.py` compares resolved versions against `release-state/latest.json` and decides whether to build.

### Building

- `scripts/build_portable.py` downloads source, verifies checksum when available, builds CPython, packages archive, and writes `METADATA.json`.
- On macOS, runtime dylib dependencies are bundled to improve portability.
- CPython 3.11 on macOS prefers Homebrew `tcl-tk@8` for reliable `_tkinter` builds.

### Validation

- `scripts/check_stdlib.py` performs fast and full import checks.
- `scripts/validate_distribution.py` extracts an archive and enforces validation gates used by CI.

### State Tracking

- `scripts/update_release_state.py` writes `release-state/latest.json` plus `release-state/history/*.json` snapshots.

## Scripts Reference

- `scripts/build_portable.py`: Build and package portable Python archives.
- `scripts/check_stdlib.py`: Import-check stdlib modules in fast/full modes.
- `scripts/validate_distribution.py`: Validate packaged archive and optional stdlib set comparison.
- `scripts/resolve_latest_patch.py`: Resolve latest CPython patch tags per major.
- `scripts/plan_release.py`: Compute build/release plan from resolved versions and current state.
- `scripts/update_release_state.py`: Persist latest/history release-state snapshots.

## Project Structure

```text
python-builds/
|-- .github/workflows/          # Build, validation, and release automation
|-- config/majors.json          # Major version lines to track
|-- scripts/                    # Build/validation/planning tooling
|-- release-state/              # Committed release snapshots
|   |-- latest.json
|   `-- history/*.json
`-- README.md
```

## Notes

### Dependency licensing release gate

Portable builds require reviewed, version-specific licensing materials before
compilation. Supply `--license-materials <directory>` or populate
`config/distribution-licenses/python-<version>-<os>-<architecture>/`.
For new compilation, the directory contains `BUILD-LICENSE-POLICY.json` and
material files under `licenses/`. This source policy has `schema_version: 1`,
`kind: "build-source-policy"`, the exact distribution context below, and reviewed
components with `provenance` and relative `output_patterns`. It pins CPython
source, RPM package identities, Homebrew recipes, authenticated source builds,
or explicitly reviewed native input hashes. The collector authenticates copied
inputs and measures final output hashes after stripping and relocation; do not
predict compiler output hashes in the policy.

For an already built runtime, supply an exact `DISTRIBUTION-LICENSES.json`
instead. These inputs are mutually exclusive. Packaging and distribution validation reject missing inventories,
uncovered native files, missing license texts and changed material hashes.

The inventory has `schema_version: 1`, a `distribution` context matching the
archive's `METADATA.json`, and a nonempty `components` array. Context fields are
`python_version`, `target_os`, `target_arch`, `source_sha256`, and
`cpython_tag_commit_sha`. Each
component records `id`, exact `version`, SPDX `license`, source `origin` with
HTTPS `url` and `sha256`, distributed relative `files`, `license_files`, and
reviewed `obligations`. `file_sha256` binds each component file to the reviewed
bytes. Unsupported or noncanonical license expressions are rejected. Material
records contain relative `path` and `sha256`.
The bounded SPDX grammar also recognizes GCC Runtime Library Exception 3.1
attached directly to GPL-3.0-only or GPL-3.0-or-later. Such components require
reviewed exception notices and eligibility evidence. A separate unexcepted GPL
or LGPL term still requires its corresponding source/build materials. Reviewed
Microsoft Distributable Code and MinGW-w64 runtime notice collections use
explicit `LicenseRef-` identifiers; they are not classified as PSF code.
Obligations map names to material-record arrays: `corresponding-source`,
`build-instructions`, `relinking-information`, `installation-information`,
`change-notice`, `attribution`, or `notice`. GPL/LGPL components require actual
corresponding source materials and build instructions; LGPL also requires
relinking information. Distribution-specific obligations still need review.

This integrity gate validates recorded materials; it does not establish legal
compliance by itself. Do not substitute guessed versions, generic source links,
or unrelated text for the applicable source and notices. Existing binary
signatures can be preserved when only surrounding licensing files are added.
The licensing installer validates the complete inventory before writing,
refuses existing runtime paths and escaping links/junctions, and rolls back
only its own new files on failure. Source RPMs must have structurally complete
headers and bounded source payloads; a source-looking header is insufficient.
Verified signing retains the original component hashes and records final native
hashes in `signed_file_sha256`. Build inputs cannot supply that signing override.

Validate an extracted distribution with:

```sh
python scripts/distribution_licenses.py <distribution-root>
```

Use `--signed-output` when validating a completed signed archive. Only the
native signing owner may seal verified native changes into the final inventory;
build material inputs cannot supply this override. The signer pins the public
licensing verifier revision and helper hashes for every selected native worker.

Until exact materials are populated, new builds fail closed before compilation.
This deliberately prevents publishing an unreviewed dependency closure.

- Artifacts include `python/` plus `METADATA.json`.
- Linux and macOS archives are `.tar.gz`; Windows archives are `.zip`.
- Workflow releases use release-state snapshots as the source of truth for what changed.
