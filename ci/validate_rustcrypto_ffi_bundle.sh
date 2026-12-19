#!/usr/bin/env bash
# Validate a per-algorithm rustcrypto FFI distribution bundle.
#
# Usage:
#   bash ci/validate_rustcrypto_ffi_bundle.sh <bundle-dir> <target-id> \
#     [expected-version] [expected-profile] [policy]
#
# policy (optional, default "any"):
#   any         schema / checksum / ownership checks plus global retired-backend
#               rejection (retired 0.4.0 BN254 archive IDs/files/roots and
#               retired profile labels are never accepted)
#   standard    standard bundle: no BN254 (bn254/bn254_field) or retired 0.4.0
#               BN254 archives/files/roots
#   bn254       standalone BN254 opt-in: exactly {bn254, bn254_field,
#               field_profile, common} with algorithms {bn254, bn254_field,
#               field_profile}, required BN254/field_profile ABI roots, and no
#               other algorithm archive or retired root
#
# Retired 0.4.0 archive IDs: poseidon, poseidon2, groth16, groth16_prover,
# plonk_bn254, halo2_kzg, halo2_ipa.  They are rejected under every policy.
#
# The bundle directory must contain manifest.json plus every archive named by
# the manifest.  The checks are intentionally independent of the Rust build:
# they only trust the bytes on disk and the manifest's declared invariants.
set -euo pipefail

if [[ $# -lt 2 || $# -gt 5 ]]; then
  echo "usage: $0 <bundle-dir> <target-id> [expected-version] [expected-profile] [policy]" >&2
  exit 2
fi

bundle_dir="$1"
target_id="$2"
expected_version="${3:-}"
expected_profile="${4:-}"
policy="${5:-any}"
repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"

case "$policy" in
  any|standard|lean|zakura|bn254) ;;
  *)
    echo "invalid policy: $policy (expected any, standard, lean, zakura, or bn254)" >&2
    exit 2
    ;;
esac

python3 - "$bundle_dir" "$target_id" "$expected_version" "$expected_profile" "$policy" "$repo_root" <<'PY'
import hashlib
import json
import pathlib
import re
import sys

bundle = pathlib.Path(sys.argv[1]).resolve()
target = sys.argv[2]
expected_version = sys.argv[3]
expected_profile = sys.argv[4]
policy = sys.argv[5]
repo_root = pathlib.Path(sys.argv[6])

BN254_ARCHIVES = {"bn254", "bn254_field"}
RETIRED_ARCHIVE_IDS = {
    "poseidon",
    "poseidon2",
    "groth16",
    "groth16_prover",
    "plonk_bn254",
    "halo2_kzg",
    "halo2_ipa",
}
RETIRED_PROFILES = {"legacy", "field-only"}
RETIRED_SYMBOL_PREFIXES = (
    "rustcrypto_poseidon_",
    "rustcrypto_poseidon2_",
    "rustcrypto_groth16_bn254_",
    "rustcrypto_plonk_bn254_",
    "rustcrypto_halo2_kzg_",
    "rustcrypto_halo2_ipa_",
    "rustcrypto_halo2_",
)
STANDARD_FORBIDDEN_ARCHIVES = BN254_ARCHIVES | RETIRED_ARCHIVE_IDS
STANDARD_FORBIDDEN_SYMBOL_PREFIXES = ("rustcrypto_bn254_",) + RETIRED_SYMBOL_PREFIXES
BN254_ALLOWED_ARCHIVES = {"bn254", "bn254_field", "field_profile", "common"}
BN254_ALLOWED_ALGORITHMS = {"bn254", "bn254_field", "field_profile"}
BN254_REQUIRED_ROOTS = {
    "bn254": {
        "rustcrypto_bn254_fr_validate",
        "rustcrypto_bn254_g1_validate",
        "rustcrypto_bn254_g2_validate",
    },
    "bn254_field": {
        "rustcrypto_bn254_field_fr_validate",
        "rustcrypto_bn254_field_profile_id",
        "rustcrypto_bn254_field_codec_version",
    },
    "field_profile": {
        "rustcrypto_field_profile_canonical_len",
        "rustcrypto_field_profile_validate",
    },
}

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
manifest_profile = manifest.get("profile")
if manifest_profile in RETIRED_PROFILES:
    fail(f"retired BN254 profile label is forbidden: {manifest_profile!r}")
if expected_profile and manifest_profile != expected_profile:
    fail(f"profile must be {expected_profile!r}, found {manifest_profile!r}")
if expected_version:
    normalized = expected_version[1:] if expected_version.startswith("v") else expected_version
    if str(manifest.get("packageVersion")) != normalized:
        fail(
            "packageVersion must match the release/tag version "
            f"{normalized!r}, found {manifest.get('packageVersion')!r}"
        )
if policy == "bn254" and manifest_profile != "bn254":
    fail(f"bn254 policy requires profile 'bn254', found {manifest_profile!r}")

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

retired_files = sorted(
    path.name
    for path in bundle.glob("*.a")
    if path.name
    in {f"librust_crypto_ffi_{archive_id}.a" for archive_id in RETIRED_ARCHIVE_IDS}
)
if retired_files:
    fail(f"retired 0.4.0 BN254 archive files are forbidden: {retired_files}")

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

# ---------------------------------------------------------------------------
# Distribution policy (0.4.0 standalone BN254 boundary).
# ---------------------------------------------------------------------------
all_archive_ids = set(archives)
all_symbols = set(symbol_seen) | {s for s in symbol_owners if isinstance(s, str)}


def forbidden_symbol(symbol, prefixes):
    return any(symbol.startswith(prefix) for prefix in prefixes)


# Retired 0.4.0 archive IDs and ABI roots are rejected under every policy.
bad_retired_ids = sorted(RETIRED_ARCHIVE_IDS & (all_archive_ids | set(algorithms)))
if bad_retired_ids:
    fail(f"retired 0.4.0 BN254 archive ids are forbidden: {bad_retired_ids}")
bad_retired_symbols = sorted(
    symbol
    for symbol in all_symbols
    if forbidden_symbol(symbol, RETIRED_SYMBOL_PREFIXES)
)
if bad_retired_symbols:
    fail(f"retired 0.4.0 BN254 C ABI roots are forbidden: {bad_retired_symbols[:12]}")

if policy == "standard":
    bad_ids = sorted(STANDARD_FORBIDDEN_ARCHIVES & (all_archive_ids | set(algorithms)))
    if bad_ids:
        fail(f"standard policy forbids BN254/retired archives in manifest: {bad_ids}")
    bad_files = sorted(
        path.name
        for path in bundle.glob("*.a")
        if path.name
        in {
            f"librust_crypto_ffi_{archive_id}.a"
            for archive_id in STANDARD_FORBIDDEN_ARCHIVES
        }
    )
    if bad_files:
        fail(f"standard policy forbids BN254/retired archive files: {bad_files}")
    bad_symbols = sorted(
        symbol
        for symbol in all_symbols
        if forbidden_symbol(symbol, STANDARD_FORBIDDEN_SYMBOL_PREFIXES)
    )
    if bad_symbols:
        fail(f"standard policy forbids BN254/retired C ABI roots: {bad_symbols[:12]}")
elif policy == "bn254":
    if common_archive != "common":
        fail(f"bn254 policy requires common archive 'common', found {common_archive!r}")
    missing_ids = sorted(BN254_ALLOWED_ARCHIVES - all_archive_ids)
    if missing_ids:
        fail(f"bn254 policy requires exact archives; missing: {missing_ids}")
    extra_ids = sorted(all_archive_ids - BN254_ALLOWED_ARCHIVES)
    if extra_ids:
        fail(f"bn254 policy forbids non-standalone/other algorithm archives: {extra_ids}")
    if set(algorithms) != BN254_ALLOWED_ALGORITHMS:
        fail(
            "bn254 policy requires algorithms "
            f"{sorted(BN254_ALLOWED_ALGORITHMS)}, found {sorted(set(algorithms))}"
        )
    expected_files = {
        f"librust_crypto_ffi_{archive_id}.a" for archive_id in BN254_ALLOWED_ARCHIVES
    }
    disk_archive_files = {path.name for path in bundle.glob("*.a")}
    unexpected_files = sorted(disk_archive_files - expected_files)
    if unexpected_files:
        fail(f"bn254 policy forbids non-standalone archive files: {unexpected_files}")
    missing_files = sorted(expected_files - disk_archive_files)
    if missing_files:
        fail(f"bn254 policy requires exact archive files; missing: {missing_files}")
    for archive_id, required_roots in sorted(BN254_REQUIRED_ROOTS.items()):
        present = archive_symbols.get(archive_id, set())
        missing_roots = sorted(required_roots - present)
        if missing_roots:
            fail(f"bn254 policy requires {archive_id} ABI roots; missing: {missing_roots}")
    unexpected_roots = sorted(
        symbol
        for symbol in all_symbols
        if not (
            symbol.startswith("rustcrypto_bn254_")
            or symbol.startswith("rustcrypto_field_profile_")
            or symbol_owners.get(symbol) == common_archive
        )
    )
    if unexpected_roots:
        fail(
            "bn254 policy forbids non-BN254/non-field_profile C ABI roots: "
            f"{unexpected_roots[:12]}"
        )
elif policy in {"lean", "zakura"}:
    archive_config = json.loads(
        (repo_root / "rustcrypto-ffi/tools/archives.json").read_text(encoding="utf-8")
    )
    expected_ids = {
        item["id"]
        for item in archive_config["algorithms"]
        if not item.get("optional", False)
    }
    expected_ids.add(archive_config.get("commonArchive", "common"))
    if policy == "lean":
        expected_ids.update({"lean_sphincs", "lean_xmss", "lean_vm"})
    else:
        expected_ids.add("zakura")
    if all_archive_ids != expected_ids:
        fail(
            f"{policy} policy requires exact archive inventory; "
            f"missing={sorted(expected_ids - all_archive_ids)}, "
            f"extra={sorted(all_archive_ids - expected_ids)}"
        )
    expected_algorithms = expected_ids - {archive_config.get("commonArchive", "common")}
    if set(algorithms) != expected_algorithms:
        fail(
            f"{policy} policy requires exact algorithms {sorted(expected_algorithms)}, "
            f"found {sorted(set(algorithms))}"
        )

if errors:
    print(f"rustcrypto FFI bundle validation FAILED: {bundle}", file=sys.stderr)
    for error in errors:
        print(f"  - {error}", file=sys.stderr)
    sys.exit(1)

print(
    f"rustcrypto FFI bundle OK: target={target} profile={manifest.get('profile')} "
    f"version={manifest.get('packageVersion')} policy={policy} "
    f"archives={len(archives)} roots={len(symbol_owners)}"
)
PY
