#!/usr/bin/env bash
# Safely inspect the listing of a rustcrypto FFI release tarball.
#
# Usage:
#   bash ci/check_release_archive_listing.sh <tarball> <target> <bundle-dir> \
#     [expected-version] [expected-profile] [policy]
#
# policy (optional, default "any"): any | standard | lean | zakura | bn254.
# In addition to the manifest/checksum validation, the listing itself is
# checked against the policy:
#   * standard forbids the independent BN254 archives and the retired 7
#     backend archives (9 forbidden archive IDs total),
#   * bn254 requires exactly {bn254, bn254_field, field_profile, common}.
# The retired legacy/field-only policies and profile labels are rejected.
#
# The listing is produced exactly once and written to a file.  Checks then run
# against that file instead of piping tar into grep -q, which avoids the
# pipefail/SIGPIPE race and lets us distinguish "not found" (grep 1) from
# "inspection failed" (grep >= 2).  All inspection failures are fail-closed.
#
# After path/type checks the tarball is extracted into a private temporary
# directory and ci/validate_rustcrypto_ffi_bundle.sh is run on the extracted
# bundle, so checksum mismatches, missing archives and extra archives are also
# rejected.
set -euo pipefail

usage() {
  echo "usage: $0 <tarball> <target> <bundle-dir> [expected-version] [expected-profile] [policy]" >&2
  exit 2
}

if [ "$#" -lt 3 ] || [ "$#" -gt 6 ]; then
  usage
fi

tarball="$1"
target="$2"
bundle_dir="$3"
expected_version="${4:-}"
expected_profile="${5:-release}"
policy="${6:-any}"

case "$policy" in
  any|standard|lean|zakura|bn254) ;;
  legacy|field-only)
    echo "retired policy is no longer supported: $policy (use bn254)" >&2
    usage
    ;;
  *)
    echo "invalid policy: $policy (expected any, standard, lean, zakura, or bn254)" >&2
    usage
    ;;
esac

case "$expected_profile" in
  legacy|field-only|bn254-legacy|bn254-field-only)
    echo "retired profile label is no longer supported: $expected_profile" >&2
    usage
    ;;
esac
if ! [[ "$expected_profile" =~ ^[A-Za-z0-9][A-Za-z0-9._-]*$ ]]; then
  echo "invalid expected profile: $expected_profile" >&2
  usage
fi
if [ "$policy" = "bn254" ] && [ "$expected_profile" != "bn254" ]; then
  echo "bn254 policy requires expected profile bn254 (got: $expected_profile)" >&2
  exit 2
fi
if [ "$policy" = "standard" ] && [ "$expected_profile" != "release" ]; then
  echo "standard policy requires expected profile release (got: $expected_profile)" >&2
  exit 2
fi
if { [ "$policy" = "lean" ] || [ "$policy" = "zakura" ]; } && [ "$expected_profile" != "release" ]; then
  echo "$policy policy requires expected profile release (got: $expected_profile)" >&2
  exit 2
fi
if [ "$policy" = "lean" ] && [ "$target" != "linux-x86_64" ]; then
  echo "lean policy is supported only for linux-x86_64" >&2
  exit 2
fi

case "$target" in
  linux-x86_64|wasm32-unknown-unknown|wasm32-wasip1|macos-arm64)
    ;;
  *)
    echo "unsupported target: $target" >&2
    usage
    ;;
esac

if [ ! -f "$tarball" ]; then
  echo "tarball not found: $tarball" >&2
  exit 1
fi

if [ ! -f "$bundle_dir/manifest.json" ]; then
  echo "bundle manifest not found: $bundle_dir/manifest.json" >&2
  exit 1
fi

repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"

temp_base="${TMPDIR:-/tmp}"
mkdir -p "$temp_base"
work_dir="$(mktemp -d "$temp_base/release-archive-listing.XXXXXX")"
cleanup() {
  local status=$?
  rm -rf "$work_dir"
  exit "$status"
}
trap cleanup EXIT

listing="$work_dir/listing.txt"
profile_prefix="$target/$expected_profile"
manifest_entry="$profile_prefix/manifest.json"

# Generate the listing once.  Never suppress tar's stderr: a truncated or
# corrupt archive must be visible and must fail the check.
if ! tar -tzf "$tarball" > "$listing"; then
  echo "tarball listing failed: $target" >&2
  exit 1
fi

# The manifest must be present.  grep 0 = present, 1 = missing, >= 2 = the
# listing could not be inspected and must not be treated as "missing" alone.
if grep -Fqx -- "$manifest_entry" "$listing"; then
  :
else
  rc=$?
  if [ "$rc" -eq 1 ]; then
    echo "staged tarball is missing $manifest_entry" >&2
  else
    echo "manifest listing check failed: $rc" >&2
  fi
  exit 1
fi

# The old aggregate archive must be absent.  grep 1 is the only acceptable
# result; a grep failure must never be treated as "absent" (fail-open).
if grep -Fqx -- "$profile_prefix/librust_crypto_ffi.a" "$listing"; then
  echo "staged tarball contains the old aggregate archive" >&2
  exit 1
else
  rc=$?
  if [ "$rc" -ne 1 ]; then
    echo "legacy archive listing check failed: $rc" >&2
    exit 1
  fi
fi

# Reject old target-named archives.  Use a shell case glob rather than a
# regular expression so the "." in ".a" is never a wildcard.  The loop reads
# the file directly (no pipe), so exit propagates from the current shell.
release_prefix="$profile_prefix/"
while IFS= read -r entry; do
  case "$entry" in
    "$release_prefix"librust_crypto_ffi-*.a)
      echo "staged tarball contains a legacy target-named archive: $entry" >&2
      exit 1
      ;;
  esac
done < "$listing"

# Check the complete listing against the manifest.  Only newline characters are
# stripped from each line; surrounding whitespace is significant and will be
# reported as an unexpected entry.
python3 - "$listing" "$target" "$bundle_dir" "$tarball" "$policy" "$expected_profile" <<'PY'
import json
import pathlib
import sys
import tarfile

listing_path = pathlib.Path(sys.argv[1])
target = sys.argv[2]
bundle_dir = pathlib.Path(sys.argv[3])
tarball_path = pathlib.Path(sys.argv[4])
policy = sys.argv[5]
profile = sys.argv[6]

# Retired 7 backend archive IDs plus the independent BN254 pair.  The standard
# bundle must contain none of them.
STANDARD_FORBIDDEN_ARCHIVES = {
    "bn254",
    "bn254_field",
    "poseidon",
    "poseidon2",
    "groth16",
    "groth16_prover",
    "plonk_bn254",
    "halo2_kzg",
    "halo2_ipa",
}
BN254_ARCHIVES = {"bn254", "bn254_field", "field_profile", "common"}


def fail(message):
    print(f"staged tarball listing error: {message}", file=sys.stderr)
    sys.exit(1)


manifest_path = bundle_dir / "manifest.json"
try:
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
except Exception as error:  # noqa: BLE001 - report the actual failure
    fail(f"failed to read {manifest_path}: {error}")

archives = manifest.get("archives")
if not isinstance(archives, dict) or not archives:
    fail(f"{manifest_path}: archives must be a non-empty object")

prefix = f"{target}/{profile}"
expected_files = {f"{prefix}/manifest.json"}
for archive_id in sorted(archives):
    entry = archives[archive_id]
    if not isinstance(entry, dict):
        fail(f"{manifest_path}: archives[{archive_id!r}] must be an object")
    file_name = entry.get("file")
    if not isinstance(file_name, str) or not file_name:
        fail(f"{manifest_path}: archives[{archive_id!r}].file must be a non-empty string")
    if "/" in file_name or "\\" in file_name or file_name in {".", ".."}:
        fail(
            f"{manifest_path}: archives[{archive_id!r}].file must be a basename, "
            f"found {file_name!r}"
        )
    expected_files.add(f"{prefix}/{file_name}")

# GNU tar and BSD tar normally emit directory entries with a trailing slash.
# Accept the no-slash spelling too so a tar implementation cannot turn a valid
# bundle into a false failure; extraction still proves the entry is a real
# directory (a file there makes the expected child paths impossible).
allowed_dirs = {
    f"{target}",
    f"{target}/",
    f"{prefix}",
    f"{prefix}/",
}
release_prefix = f"{prefix}/"

try:
    raw = listing_path.read_bytes()
except Exception as error:  # noqa: BLE001 - report the actual failure
    fail(f"failed to read the listing: {error}")

# Remove only the newline separators.  Do not trim spaces or tabs.
parts = raw.split(b"\n")
if parts and parts[-1] == b"":
    parts.pop()
entries = [part.decode("utf-8", "surrogateescape") for part in parts]

errors = []
seen = set()
for entry in entries:
    if entry == "":
        errors.append("empty entry in tarball listing")
        continue
    if entry in seen:
        errors.append(f"duplicate entry: {entry}")
        continue
    seen.add(entry)
    if entry.startswith("/"):
        errors.append(f"absolute path entry: {entry}")
        continue
    if ".." in entry.split("/"):
        errors.append(f"parent directory traversal entry: {entry}")
        continue
    if entry in allowed_dirs:
        continue
    if entry in expected_files:
        continue
    if entry.startswith(release_prefix):
        name = entry[len(release_prefix):]
        if "/" in name:
            errors.append(f"entry is nested below {release_prefix}: {entry}")
            continue
    errors.append(f"unexpected entry: {entry}")

for entry in sorted(expected_files - seen):
    errors.append(f"missing expected entry: {entry}")

# Policy checks on the listing itself (fail closed, independent of manifest).
listed_archive_files = {
    entry[len(release_prefix):]
    for entry in seen
    if entry.startswith(release_prefix)
    and entry[len(release_prefix):].endswith(".a")
    and "/" not in entry[len(release_prefix):]
}
listed_archive_ids = {
    name[len("librust_crypto_ffi_") : -len(".a")]
    for name in listed_archive_files
    if name.startswith("librust_crypto_ffi_") and name.endswith(".a")
}
if policy == "standard":
    bad = sorted(STANDARD_FORBIDDEN_ARCHIVES & listed_archive_ids)
    if bad:
        errors.append(
            f"standard policy forbids BN254 and retired BN254 backend archives in tarball: {bad}"
        )
elif policy == "bn254":
    missing = sorted(BN254_ARCHIVES - listed_archive_ids)
    if missing:
        errors.append(
            f"bn254 policy requires exactly bn254, bn254_field, field_profile, common; missing: {missing}"
        )
    bad = sorted(listed_archive_ids - BN254_ARCHIVES)
    if bad:
        errors.append(f"bn254 policy forbids extra archives in tarball: {bad}")
elif policy == "lean":
    missing = {"lean_sphincs", "lean_xmss", "lean_vm"} - listed_archive_ids
    if missing:
        errors.append(f"lean policy is missing product archives: {sorted(missing)}")
    if "zakura" in listed_archive_ids:
        errors.append("lean policy forbids the Zakura archive")
elif policy == "zakura":
    if "zakura" not in listed_archive_ids:
        errors.append("zakura policy requires the zakura archive")
    if {"lean_sphincs", "lean_xmss", "lean_vm"} & listed_archive_ids:
        errors.append("zakura policy forbids lean PQ archives")

# Validate member types before extraction.  A name-only listing cannot tell a
# regular file from a symlink directory; extracting a symlinked
# <target>/<profile> would let later members escape the private directory.
# tarfile gives us the type bits portably (GNU tar / BSD tar, Bash 3.2 host).
try:
    with tarfile.open(tarball_path, mode="r:*") as archive:
        members = archive.getmembers()
except Exception as error:  # noqa: BLE001 - report the actual failure
    errors.append(f"failed to read tar members: {error}")
    members = []

allowed_dir_names = {target, prefix}
for member in members:
    name = member.name
    if member.isdir():
        if name.rstrip("/") not in allowed_dir_names:
            errors.append(f"unexpected directory member: {name}")
        continue
    if member.isfile():
        if name not in expected_files:
            errors.append(f"unexpected file member: {name}")
        continue
    errors.append(f"non-regular tar member: {name}")

if errors:
    for message in errors:
        print(f"staged tarball listing error: {message}", file=sys.stderr)
    sys.exit(1)
PY

# Paths and types are known only after the listing matches the manifest, so a
# malicious entry cannot escape the extraction directory.
extract="$work_dir/extract"
mkdir -p "$extract"
if ! tar -xzf "$tarball" -C "$extract"; then
  echo "tarball extraction failed: $target" >&2
  exit 1
fi

# BSD find has no -mindepth; scanning the whole extraction root is fine.
non_regular_list="$work_dir/non-regular.txt"
find "$extract" ! -type f ! -type d -print > "$non_regular_list"
if [ -s "$non_regular_list" ]; then
  first_non_regular="$(sed -n '1p' "$non_regular_list")"
  echo "staged tarball contains a non-regular entry: $first_non_regular" >&2
  exit 1
fi

bash "$repo_root/ci/validate_rustcrypto_ffi_bundle.sh" \
  "$extract/$target/$expected_profile" \
  "$target" \
  "$expected_version" \
  "$expected_profile" \
  "$policy"

echo "release tarball listing OK: $tarball (policy=$policy profile=$expected_profile)"
