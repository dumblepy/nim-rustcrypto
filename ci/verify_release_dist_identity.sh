#!/usr/bin/env bash
# Verify that staged release tarballs are byte-identical to the validated
# pre-staging dist bundles and that the prepared-bundle identity contract holds.
#
# Usage:
#   bash ci/verify_release_dist_identity.sh \
#     --dist <rustcrypto-ffi/dist> --version <version> \
#     --targets "linux-x86_64 wasm32-unknown-unknown wasm32-wasip1" \
#     [--policy standard]
#
# For each target this script:
#   * verifies the pre-staging bundle's prepared-bundle identity sidecar
#     (dist/.build-identity/<target>/release.json) against the current source
#     revision, Cargo.lock, ci/toolchain.env, package version, features, and
#     manifest/archive/file hashes,
#   * validates the pre-staging bundle with the normal bundle validator,
#   * verifies <dist>/rustcrypto-ffi-v<version>-<target>.tar.gz.sha256 matches
#     the tarball, and
#   * verifies the tarball contains exactly the same manifest/archive regular
#     files with identical SHA-256 as <dist>/<target>/release, rejecting
#     missing, extra, duplicate, non-regular, or tampered entries.
set -euo pipefail

repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"

usage() {
  cat >&2 <<'USAGE'
usage: bash ci/verify_release_dist_identity.sh --dist <rustcrypto-ffi/dist>
       --version <version> --targets "linux-x86_64 wasm32-unknown-unknown wasm32-wasip1"
       [--policy standard]
USAGE
}

die_usage() {
  echo "verify_release_dist_identity: $*" >&2
  usage
  exit 2
}

die() {
  echo "verify_release_dist_identity: ERROR: $*" >&2
  exit 1
}

dist_dir=""
version=""
targets_raw=""
policy="standard"
while [[ $# -gt 0 ]]; do
  case "$1" in
    --dist)
      [[ $# -ge 2 ]] || die_usage "--dist requires a value"
      dist_dir="$2"; shift 2 ;;
    --version)
      [[ $# -ge 2 ]] || die_usage "--version requires a value"
      version="$2"; shift 2 ;;
    --targets)
      [[ $# -ge 2 ]] || die_usage "--targets requires a value"
      targets_raw="$2"; shift 2 ;;
    --policy)
      [[ $# -ge 2 ]] || die_usage "--policy requires a value"
      policy="$2"; shift 2 ;;
    -h|--help)
      usage; exit 0 ;;
    *)
      die_usage "unknown argument: $1" ;;
  esac
done
[[ -n "$dist_dir" ]] || die_usage "--dist is required"
[[ -n "$version" ]] || die_usage "--version is required"
[[ -n "$targets_raw" ]] || die_usage "--targets is required"
case "$policy" in
  any|standard|bn254|lean|zakura) ;;
  legacy|field-only)
    die_usage "retired policy is not supported: $policy (use bn254)" ;;
  *) die_usage "invalid policy: $policy" ;;
esac
profile_label="release"
asset_kind=""
features=""
no_default_features=0
if [[ "$policy" == "bn254" ]]; then
  profile_label="bn254"
  asset_kind="bn254"
  features="minimal,bn254"
  no_default_features=1
elif [[ "$policy" == "lean" ]]; then
  asset_kind="lean"
  features="full,lean-sphincs,lean-xmss,lean-vm"
elif [[ "$policy" == "zakura" ]]; then
  asset_kind="zakura"
  features="full,zakura"
fi
case "$version" in
  ''|-*|*/*|*\\*|*' '*|*$'\t'*|*..*)
    die_usage "invalid version: $version" ;;
esac
if ! [[ "$version" =~ ^[0-9A-Za-z][0-9A-Za-z._+-]*$ ]]; then
  die_usage "invalid version: $version"
fi
if [[ ! -d "$dist_dir" ]]; then
  die_usage "dist directory is not a directory: $dist_dir"
fi

prepared_helper="$repo_root/ci/lib/prepared_bundle.py"
validator="$repo_root/ci/validate_rustcrypto_ffi_bundle.sh"
[[ -f "$prepared_helper" ]] || die "missing prepared bundle helper: $prepared_helper"
[[ -f "$validator" ]] || die "missing bundle validator: $validator"

dist_abs="$(cd "$dist_dir" && pwd -P)"
targets=()
for target in $targets_raw; do
  case "$target" in
    linux-x86_64|wasm32-unknown-unknown|wasm32-wasip1|macos-arm64) ;;
    *) die_usage "unsupported target: $target" ;;
  esac
  if [[ "$policy" == "lean" && "$target" != "linux-x86_64" ]]; then
    die_usage "lean release is supported only for linux-x86_64"
  fi
  targets+=("$target")
done
[[ ${#targets[@]} -gt 0 ]] || die_usage "--targets must list at least one target"

for target in "${targets[@]}"; do
  echo "==> Verify release dist identity for $target (version=$version policy=$policy)"
  if [[ "$policy" == "lean" || "$policy" == "zakura" ]]; then
    bundle="$dist_abs/products/$policy/$target/$profile_label"
    identity="$dist_abs/.build-identity/products/$policy/$target/$profile_label.json"
  else
    bundle="$dist_abs/$target/$profile_label"
    identity="$dist_abs/.build-identity/$target/$profile_label.json"
  fi
  if [[ -n "$asset_kind" ]]; then
    tarball_name="rustcrypto-ffi-${asset_kind}-v${version}-${target}.tar.gz"
  else
    tarball_name="rustcrypto-ffi-v${version}-${target}.tar.gz"
  fi
  tarball="$dist_abs/$tarball_name"
  checksum="$tarball.sha256"

  [[ -d "$bundle" ]] || die "validated bundle directory is missing: $bundle"
  [[ -f "$identity" ]] || die "prepared bundle identity is missing: $identity"
  [[ -f "$tarball" ]] || die "staged tarball is missing: $tarball"
  [[ -f "$checksum" ]] || die "staged tarball checksum is missing: $checksum"

  prepared_verify_args=(
    "$prepared_helper" verify
    --repo-root "$repo_root"
    --bundle "$bundle"
    --identity "$identity"
    --target "$target"
    --profile release
    --profile-label "$profile_label"
    --features "$features"
    --policy "$policy"
    --package-version "$version"
  )
  if [[ "$no_default_features" -eq 1 ]]; then
    prepared_verify_args+=(--no-default-features)
  fi
  if ! python3 "${prepared_verify_args[@]}"; then
    die "prepared bundle identity validation failed for $target/$profile_label"
  fi

  if ! bash "$validator" "$bundle" "$target" "$version" "$profile_label" "$policy"; then
    die "pre-staging bundle validation failed for $target/$profile_label"
  fi

  if ! python3 - "$bundle" "$tarball" "$checksum" "$target" "$version" "$profile_label" <<'PY'
import hashlib
import json
import os
import pathlib
import re
import sys
import tarfile

bundle = pathlib.Path(sys.argv[1])
tarball = pathlib.Path(sys.argv[2])
checksum = pathlib.Path(sys.argv[3])
target = sys.argv[4]
version = sys.argv[5]
profile_label = sys.argv[6]
tarball_name = tarball.name


def fail(message):
    print(f"verify_release_dist_identity: ERROR: {message}", file=sys.stderr)
    sys.exit(1)


def sha256_file(path):
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def sha256_stream(handle):
    digest = hashlib.sha256()
    for chunk in iter(lambda: handle.read(1024 * 1024), b""):
        digest.update(chunk)
    return digest.hexdigest()


# 1. Verify the checksum sidecar matches the tarball exactly.
try:
    raw_checksum = checksum.read_text(encoding="utf-8")
except Exception as error:  # noqa: BLE001
    fail(f"failed to read checksum file {checksum}: {error}")
lines = [line for line in raw_checksum.splitlines() if line.strip()]
if len(lines) != 1:
    fail(f"checksum file must contain exactly one entry: {checksum}")
match = re.fullmatch(r"([0-9A-Fa-f]{64})[ \t]+\*?(.+)", lines[0].strip())
if not match:
    fail(f"checksum file has invalid format: {checksum}")
declared_digest = match.group(1).lower()
declared_name = match.group(2).strip()
if declared_name != tarball_name:
    fail(
        f"checksum file names {declared_name!r}, expected {tarball_name!r}: {checksum}"
    )
actual_tarball_digest = sha256_file(tarball)
if declared_digest != actual_tarball_digest:
    fail(
        f"tarball checksum mismatch for {tarball}: "
        f"declared {declared_digest}, actual {actual_tarball_digest}"
    )

# 2. Determine the exact expected manifest/archive file set from the bundle.
manifest_path = bundle / "manifest.json"
if not manifest_path.is_file():
    fail(f"bundle manifest is missing: {manifest_path}")
try:
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
except Exception as error:  # noqa: BLE001
    fail(f"failed to parse bundle manifest {manifest_path}: {error}")
if manifest.get("target") != target:
    fail(f"bundle manifest target mismatch: {manifest.get('target')!r} != {target!r}")
if manifest.get("profile") != profile_label:
    fail(
        f"bundle manifest profile mismatch: {manifest.get('profile')!r} != {profile_label!r}"
    )
if str(manifest.get("packageVersion")) != version:
    fail(
        f"bundle manifest packageVersion mismatch: "
        f"{manifest.get('packageVersion')!r} != {version!r}"
    )
archives = manifest.get("archives")
if not isinstance(archives, dict) or not archives:
    fail(f"bundle manifest has no archives map: {manifest_path}")
expected_files = {"manifest.json"}
for archive_id, entry in archives.items():
    if not isinstance(entry, dict):
        fail(f"manifest archives[{archive_id!r}] must be an object")
    file_name = entry.get("file")
    if not isinstance(file_name, str) or not file_name:
        fail(f"manifest archives[{archive_id!r}].file must be a non-empty string")
    if "/" in file_name or "\\" in file_name or file_name in {".", ".."}:
        fail(f"manifest archive file must be a basename: {file_name!r}")
    expected_files.add(file_name)

bundle_entries = {}
for name in sorted(os.listdir(bundle)):
    path = bundle / name
    if path.is_symlink() or not path.is_file():
        fail(f"bundle contains a non-regular entry: {path}")
    bundle_entries[name] = path
if set(bundle_entries) != expected_files:
    missing = sorted(expected_files - set(bundle_entries))
    extra = sorted(set(bundle_entries) - expected_files)
    fail(
        "pre-staging bundle file set does not match manifest "
        f"(missing={missing}, extra={extra})"
    )
expected_hashes = {name: sha256_file(path) for name, path in bundle_entries.items()}

# 3. Verify tarball members are exactly the same regular files with same hashes.
seen_entries = set()
seen_files = set()
prefix = f"{target}/{profile_label}/"
allowed_dirs = {target, f"{target}/{profile_label}"}
try:
    with tarfile.open(tarball, mode="r:gz") as archive:
        for member in archive:
            raw_name = member.name
            if raw_name == "" or raw_name.startswith("/") or ".." in raw_name.split("/"):
                fail(f"tarball contains an unsafe entry name: {raw_name!r}")
            if member.isdir():
                normalized = raw_name.rstrip("/")
                if normalized not in allowed_dirs:
                    fail(f"tarball contains an unexpected directory: {raw_name!r}")
                if ("dir", normalized) in seen_entries:
                    fail(f"tarball contains a duplicate directory entry: {raw_name!r}")
                seen_entries.add(("dir", normalized))
                continue
            if not member.isfile():
                fail(f"tarball contains a non-regular member: {raw_name!r}")
            if not raw_name.startswith(prefix):
                fail(f"tarball contains an unexpected file path: {raw_name!r}")
            relative = raw_name[len(prefix) :]
            if not relative or "/" in relative or "\\" in relative:
                fail(f"tarball contains an unexpected nested file: {raw_name!r}")
            if ("file", raw_name) in seen_entries:
                fail(f"tarball contains a duplicate file entry: {raw_name!r}")
            seen_entries.add(("file", raw_name))
            if relative not in expected_files:
                fail(f"tarball contains an unexpected file: {raw_name!r}")
            handle = archive.extractfile(member)
            if handle is None:
                fail(f"failed to read tarball member: {raw_name!r}")
            actual_hash = sha256_stream(handle)
            if actual_hash != expected_hashes[relative]:
                fail(
                    f"tarball file checksum mismatch for {raw_name}: "
                    f"tarball {actual_hash}, dist bundle {expected_hashes[relative]}"
                )
            seen_files.add(relative)
except tarfile.TarError as error:
    fail(f"failed to inspect tarball {tarball}: {error}")
if seen_files != expected_files:
    missing = sorted(expected_files - seen_files)
    fail(f"tarball is missing expected files: {missing}")
PY
  then
    die "release tarball identity verification failed for $target"
  fi
  echo "identity OK: target=$target version=$version tarball=$tarball"
done

echo "PASS release dist identity verified: version=$version policy=$policy targets=${targets[*]}"
