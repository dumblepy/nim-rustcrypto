#!/usr/bin/env bash
# Validate a per-algorithm rustcrypto FFI distribution bundle.
#
# Usage:
#   bash ci/validate_rustcrypto_ffi_bundle.sh <bundle-dir> <target-id> [expected-version] [expected-profile]
#
# The bundle directory must contain manifest.json plus every archive named by
# the manifest.  The checks are intentionally independent of the Rust build:
# they only trust the bytes on disk and the manifest's declared invariants.
set -euo pipefail

if [[ $# -lt 2 || $# -gt 4 ]]; then
  echo "usage: $0 <bundle-dir> <target-id> [expected-version] [expected-profile]" >&2
  exit 2
fi

bundle_dir="$1"
target_id="$2"
expected_version="${3:-}"
expected_profile="${4:-}"

python3 - "$bundle_dir" "$target_id" "$expected_version" "$expected_profile" <<'PY'
import hashlib
import json
import pathlib
import re
import sys

bundle = pathlib.Path(sys.argv[1]).resolve()
target = sys.argv[2]
expected_version = sys.argv[3]
expected_profile = sys.argv[4]

errors = []


def fail(message):
    errors.append(message)


def sha256_file(path):
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


manifest_path = bundle / "manifest.json"
if not manifest_path.is_file():
    print(f"manifest missing: {manifest_path}", file=sys.stderr)
    sys.exit(1)

try:
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
except Exception as error:  # noqa: BLE001 - report the actual parse failure
    print(f"failed to parse {manifest_path}: {error}", file=sys.stderr)
    sys.exit(1)

if manifest.get("schemaVersion") != 1:
    fail(f"schemaVersion must be 1, found {manifest.get('schemaVersion')!r}")
if manifest.get("package") != "rustcrypto-ffi":
    fail(f"package must be 'rustcrypto-ffi', found {manifest.get('package')!r}")
if manifest.get("target") != target:
    fail(f"target must be {target!r}, found {manifest.get('target')!r}")
if expected_profile and manifest.get("profile") != expected_profile:
    fail(f"profile must be {expected_profile!r}, found {manifest.get('profile')!r}")
if expected_version:
    normalized = expected_version[1:] if expected_version.startswith("v") else expected_version
    if str(manifest.get("packageVersion")) != normalized:
        fail(
            "packageVersion must match the release/tag version "
            f"{normalized!r}, found {manifest.get('packageVersion')!r}"
        )

archives = manifest.get("archives")
if not isinstance(archives, dict) or not archives:
    fail("archives must be a non-empty object")
    archives = {}

algorithms = manifest.get("algorithms")
if not isinstance(algorithms, list) or not algorithms:
    fail("algorithms must be a non-empty array")
    algorithms = []

common_archive = manifest.get("commonArchive", "common")
if common_archive not in archives:
    fail(f"common archive {common_archive!r} is missing")

if isinstance(algorithms, list) and isinstance(archives, dict):
    expected_archive_ids = set(algorithms) | {common_archive}
    if expected_archive_ids != set(archives):
        fail(
            "archive ids must equal algorithms + common; "
            f"missing={sorted(expected_archive_ids - set(archives))} "
            f"extra={sorted(set(archives) - expected_archive_ids)}"
        )

symbol_owners = manifest.get("symbolOwners")
if not isinstance(symbol_owners, dict) or not symbol_owners:
    fail("symbolOwners must be a non-empty object")
    symbol_owners = {}

expected_archive_files = set()
listed_files = set()
archive_symbols = {}
symbol_seen = {}

for archive_id, entry in sorted(archives.items()):
    if not isinstance(entry, dict):
        fail(f"archives[{archive_id!r}] must be an object")
        continue
    file_name = entry.get("file")
    if not isinstance(file_name, str) or not file_name:
        fail(f"archives[{archive_id!r}].file must be a non-empty string")
        continue
    if "/" in file_name or "\\" in file_name or file_name in {".", ".."}:
        fail(f"archives[{archive_id!r}].file must be a basename, found {file_name!r}")
        continue
    if not file_name.endswith(".a"):
        fail(f"archives[{archive_id!r}].file must end with .a, found {file_name!r}")
    expected_name = f"librust_crypto_ffi_{archive_id}.a"
    if file_name != expected_name:
        fail(
            f"archives[{archive_id!r}].file must be {expected_name!r}, "
            f"found {file_name!r}"
        )
    if file_name == "librust_crypto_ffi.a" or re.match(r"^librust_crypto_ffi-.+\.a$", file_name):
        fail(f"old aggregate archive must not be distributed: {file_name}")

    expected_archive_files.add(file_name)
    listed_files.add(file_name)
    path = bundle / file_name
    if not path.is_file():
        fail(f"archive file is missing: {path}")
        continue

    size = path.stat().st_size
    if size <= 0:
        fail(f"archive is empty: {path}")
    declared_size = entry.get("size")
    if declared_size != size:
        fail(f"{file_name}: size {declared_size!r} != on-disk {size}")
    object_count = entry.get("objectCount")
    if not isinstance(object_count, int) or object_count <= 0:
        fail(f"{file_name}: objectCount must be a positive integer, found {object_count!r}")
    digest = entry.get("sha256")
    actual_digest = sha256_file(path)
    if digest != actual_digest:
        fail(f"{file_name}: sha256 {digest!r} != on-disk {actual_digest!r}")

    symbols = entry.get("symbols")
    if not isinstance(symbols, list):
        fail(f"archives[{archive_id!r}].symbols must be an array")
        symbols = []
    if len(symbols) != len(set(symbols)):
        fail(f"archives[{archive_id!r}].symbols contains duplicate entries")
    archive_symbols[archive_id] = set()
    for symbol in symbols:
        if not isinstance(symbol, str) or not symbol.startswith("rustcrypto_"):
            fail(f"archives[{archive_id!r}] lists non-rustcrypto root {symbol!r}")
            continue
        if symbol in symbol_seen:
            fail(
                f"C ABI root {symbol} appears in both "
                f"{symbol_seen[symbol]!r} and {archive_id!r}"
            )
            continue
        symbol_seen[symbol] = archive_id
        archive_symbols[archive_id].add(symbol)
        owner = symbol_owners.get(symbol)
        if owner != archive_id:
            fail(
                f"symbolOwners[{symbol!r}] must be {archive_id!r} "
                f"(archive lists the root), found {owner!r}"
            )

disk_archives = {path.name for path in bundle.glob("*.a")}
missing_on_disk = expected_archive_files - disk_archives
extra_on_disk = disk_archives - expected_archive_files
if missing_on_disk:
    fail(f"manifest archives missing on disk: {sorted(missing_on_disk)}")
if extra_on_disk:
    fail(f"unlisted archive files present on disk: {sorted(extra_on_disk)}")

if (bundle / "librust_crypto_ffi.a").exists():
    fail("old aggregate archive librust_crypto_ffi.a must not be present")
legacy_named = sorted(path.name for path in bundle.glob("librust_crypto_ffi-*.a"))
if legacy_named:
    fail(f"old target-named aggregate archives must not be present: {legacy_named}")

for symbol, owner in sorted(symbol_owners.items()):
    if not isinstance(symbol, str) or not symbol.startswith("rustcrypto_"):
        fail(f"symbolOwners key must be a rustcrypto_* C ABI root, found {symbol!r}")
        continue
    if owner not in archives:
        fail(f"symbolOwners[{symbol!r}] points to unknown archive {owner!r}")
        continue
    if symbol not in archive_symbols.get(owner, set()):
        fail(f"symbolOwners[{symbol!r}] -> {owner!r} is not listed by that archive")

if set(symbol_owners) != set(symbol_seen):
    fail(
        "symbolOwners must exactly cover the C ABI roots listed by archives; "
        f"missing={sorted(set(symbol_owners) - set(symbol_seen))[:8]} "
        f"unowned={sorted(set(symbol_seen) - set(symbol_owners))[:8]}"
    )

if errors:
    print(f"rustcrypto FFI bundle validation FAILED: {bundle}", file=sys.stderr)
    for error in errors:
        print(f"  - {error}", file=sys.stderr)
    sys.exit(1)

print(
    f"rustcrypto FFI bundle OK: target={target} profile={manifest.get('profile')} "
    f"version={manifest.get('packageVersion')} archives={len(archives)} "
    f"roots={len(symbol_owners)}"
)
PY
