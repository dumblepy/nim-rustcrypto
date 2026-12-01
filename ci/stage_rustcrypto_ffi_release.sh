#!/usr/bin/env bash
# Stage a per-algorithm rustcrypto FFI release archive for one target.
#
# Usage:
#   bash ci/stage_rustcrypto_ffi_release.sh <dist-dir> <target> <version>
#
# <dist-dir> must contain <target>/release/{manifest.json,*.a}.  The script
# validates that bundle, stages <target>/release into
# rustcrypto-ffi-v<version>-<target>.tar.gz, delegates the archive listing
# contract to ci/check_release_archive_listing.sh, and only publishes the
# tarball together with its SHA-256 file once every check has succeeded.
#
# Design notes:
# - Fail closed: a missing / broken tarball, checksum, or listing check must
#   never leave a final asset behind that a later upload step could pick up.
# - Portable across GNU tar / BSD tar and Bash 3.2 (macOS): no Bash 4
#   features, no `grep -q` pipelines, no tar stderr suppression, no
#   `|| true` failure swallowing.
set -euo pipefail

repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"

usage() {
  cat >&2 <<'USAGE'
usage: bash ci/stage_rustcrypto_ffi_release.sh <dist-dir> <target> <version>
  <target> must be one of:
    linux-x86_64
    wasm32-unknown-unknown
    wasm32-wasip1
    macos-arm64
  <version> must match ^[0-9A-Za-z][0-9A-Za-z._+-]*$ (max 128 chars)
USAGE
}

if [ "$#" -ne 3 ]; then
  echo "stage_rustcrypto_ffi_release: expected 3 arguments, got $#" >&2
  usage
  exit 2
fi

dist_dir="$1"
target="$2"
version="$3"

case "$target" in
  linux-x86_64|wasm32-unknown-unknown|wasm32-wasip1|macos-arm64)
    ;;
  *)
    echo "stage_rustcrypto_ffi_release: unsupported target: $target" >&2
    usage
    exit 2
    ;;
esac

# Validate the version before it is used in any path.  The character class
# already rejects path separators, whitespace, and a leading '-'; the extra
# checks below make the rejection reasons explicit and also block '..'.
if [ -z "$version" ]; then
  echo "stage_rustcrypto_ffi_release: version must not be empty" >&2
  usage
  exit 2
fi
version_pattern='^[0-9A-Za-z][0-9A-Za-z._+-]*$'
if ! [[ "$version" =~ $version_pattern ]]; then
  echo "stage_rustcrypto_ffi_release: invalid version: $version" >&2
  usage
  exit 2
fi
case "$version" in
  -*)
    echo "stage_rustcrypto_ffi_release: version must not start with '-': $version" >&2
    usage
    exit 2
    ;;
  */*|*\\*)
    echo "stage_rustcrypto_ffi_release: version must not contain path separators: $version" >&2
    usage
    exit 2
    ;;
  *' '*|*$'\t'*)
    echo "stage_rustcrypto_ffi_release: version must not contain whitespace: $version" >&2
    usage
    exit 2
    ;;
  *..*)
    echo "stage_rustcrypto_ffi_release: version must not contain '..': $version" >&2
    usage
    exit 2
    ;;
esac
if [ "${#version}" -gt 128 ]; then
  echo "stage_rustcrypto_ffi_release: version must be 128 characters or fewer: $version" >&2
  usage
  exit 2
fi

if [ ! -d "$dist_dir" ]; then
  echo "stage_rustcrypto_ffi_release: dist-dir is not a directory: $dist_dir" >&2
  usage
  exit 2
fi
dist_abs="$(cd "$dist_dir" && pwd -P)"

bundle="$dist_abs/$target/release"
asset_basename="rustcrypto-ffi-v${version}-${target}.tar.gz"
final_tarball="$dist_abs/$asset_basename"
final_checksum="$dist_abs/$asset_basename.sha256"

workdir=""
staged=0
cleanup() {
  status=$?
  if [ "$staged" -ne 1 ]; then
    # Incomplete or unverified output must not survive a failed run.
    rm -f "$final_tarball" "$final_checksum"
  fi
  if [ -n "$workdir" ]; then
    rm -rf "$workdir"
  fi
  exit "$status"
}
trap cleanup EXIT

# Never let a previous run's output masquerade as a successful staging result.
rm -f "$final_tarball" "$final_checksum"

# Working directory lives under the dist root so the final rename stays on the
# same filesystem and remains atomic.
workdir="$(mktemp -d "$dist_abs/.stage-${target}.XXXXXX")"

# Re-validate the input bundle with the existing validator (no weakening of
# the manifest / archive / checksum contract).  Any failure propagates.
bash "$repo_root/ci/validate_rustcrypto_ffi_bundle.sh" \
  "$bundle" "$target" "$version" release

tmp_tarball="$workdir/$asset_basename"
if ! tar -C "$dist_abs" -czf "$tmp_tarball" "$target/release"; then
  echo "tarball creation failed: $target" >&2
  exit 1
fi

# All archive listing checks (single listing pass, tar read errors, grep
# 0/1/2+, legacy archive rejection, exact entry set, extracted validator) are
# owned by the shared helper so Linux and macOS share one implementation.
bash "$repo_root/ci/check_release_archive_listing.sh" \
  "$tmp_tarball" "$target" "$bundle" "$version" release

# Choose the platform's SHA-256 implementation (GNU coreutils vs. macOS).
if command -v sha256sum >/dev/null 2>&1; then
  sha256_cmd="sha256sum"
elif command -v shasum >/dev/null 2>&1; then
  sha256_cmd="shasum -a 256"
else
  echo "no SHA-256 command available" >&2
  exit 1
fi

tmp_checksum="$tmp_tarball.sha256"
# Record only the basename: the checksum must verify next to the published file.
if ! (
  cd "$workdir"
  # shellcheck disable=SC2086  # sha256_cmd is a deliberate command + flags pair.
  $sha256_cmd "$asset_basename" > "$asset_basename.sha256"
); then
  echo "sha256 checksum generation failed: $target" >&2
  exit 1
fi

if ! (
  cd "$workdir"
  # shellcheck disable=SC2086  # sha256_cmd is a deliberate command + flags pair.
  $sha256_cmd -c "$asset_basename.sha256"
); then
  echo "sha256 checksum verification failed: $target" >&2
  exit 1
fi

mv "$tmp_tarball" "$final_tarball"
mv "$tmp_checksum" "$final_checksum"

# From here on cleanup must keep the verified outputs.
staged=1

echo "staged release archive: $final_tarball"
echo "staged release checksum: $final_checksum"
