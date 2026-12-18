#!/usr/bin/env bash
# Compile, link and run the standard pure field-profile C ABI smoke against the
# documented header (docs/field-profiles.h) and the standard field_profile
# archive.  The standard bundle has no BN254 backend archive; the standalone
# bn254 bundle is checked by ci/test_bn254_standalone.sh.
#
# Usage:
#   bash ci/test_field_profiles_c_header.sh
#
# Environment:
#   CARGO_TARGET_DIR                     shared Cargo target directory
#   RUSTCRYPTO_FIELD_PROFILE_REBUILD=1   rebuild standard bundle when missing/invalid
#   CC / CXX                             explicit host C / C++ compilers
set -euo pipefail

repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
host_os="$(uname -s)"
host_arch="$(uname -m)"

if [[ "$host_os" != "Linux" || "$host_arch" != "x86_64" ]]; then
  echo "field profiles C header gate: requires Linux x86_64 (found ${host_os}/${host_arch})" >&2
  exit 1
fi

fail() {
  echo "field profiles C header gate: $*" >&2
  exit 1
}

for tool in cargo rustc python3; do
  command -v "$tool" >/dev/null 2>&1 || fail "required tool not found on PATH: $tool"
done

find_cc() {
  if [[ -n "${CC:-}" ]] && command -v "$CC" >/dev/null 2>&1; then
    command -v "$CC"
    return
  fi
  for candidate in cc clang gcc; do
    if command -v "$candidate" >/dev/null 2>&1; then
      command -v "$candidate"
      return
    fi
  done
  return 1
}

find_cxx() {
  if [[ -n "${CXX:-}" ]] && command -v "$CXX" >/dev/null 2>&1; then
    command -v "$CXX"
    return
  fi
  for candidate in c++ clang++ g++; do
    if command -v "$candidate" >/dev/null 2>&1; then
      command -v "$candidate"
      return
    fi
  done
  return 1
}

if ! cc_bin="$(find_cc)"; then
  fail "no C compiler found (tried cc, clang, gcc)"
fi
if ! cxx_bin="$(find_cxx)"; then
  fail "no C++ compiler found (tried c++, clang++, g++)"
fi

crate_dir="$repo_root/rustcrypto-ffi"
cargo_target_dir="${CARGO_TARGET_DIR:-$crate_dir/target}"
mkdir -p "$cargo_target_dir"
cargo_target_dir="$(cd "$cargo_target_dir" && pwd)"
export CARGO_TARGET_DIR="$cargo_target_dir"

version="$(sed -n 's/^version[[:space:]]*=[[:space:]]*"\([^"]*\)".*/\1/p' "$crate_dir/Cargo.toml" | head -n 1)"
[[ -n "$version" ]] || fail "failed to read rustcrypto-ffi version from Cargo.toml"

bundle="$crate_dir/dist/linux-x86_64/release"

standard_bundle_valid() {
  [[ -f "$bundle/manifest.json" ]] || return 1
  bash "$repo_root/ci/validate_rustcrypto_ffi_bundle.sh" \
    "$bundle" linux-x86_64 "$version" release standard >/dev/null 2>&1 || return 1
  [[ -s "$bundle/librust_crypto_ffi_field_profile.a" ]] || return 1
  return 0
}

if [[ "${RUSTCRYPTO_FIELD_PROFILE_REBUILD:-0}" == "1" ]] || ! standard_bundle_valid; then
  echo "==> Building standard bundle with field_profile pure codec"
  bash "$repo_root/ci/build_test_archives.sh" \
    --target linux-x86_64 --profile release --profile-label release \
    --policy standard
fi

bash "$repo_root/ci/validate_rustcrypto_ffi_bundle.sh" \
  "$bundle" linux-x86_64 "$version" release standard

field_profile_archive="$bundle/librust_crypto_ffi_field_profile.a"
common_archive="$bundle/librust_crypto_ffi_common.a"
for archive in "$field_profile_archive" "$common_archive"; do
  [[ -f "$archive" ]] || fail "archive missing: $archive"
done

echo "==> C++ header syntax check ($cxx_bin)"
"$cxx_bin" -std=c++17 -Wall -Wextra -Werror -I"$repo_root/docs" \
  -x c++ -fsyntax-only "$repo_root/docs/field-profiles.h"

temp_base="${TMPDIR:-/tmp/opencode}"
mkdir -p "$temp_base"
work_root="$(mktemp -d "$temp_base/rustcrypto-field-profiles-c.XXXXXX")"
cleanup() {
  local status=$?
  rm -rf "$work_root"
  exit "$status"
}
trap cleanup EXIT

binary="$work_root/field_profiles_smoke"

echo "==> Compile and link ($cc_bin)"
"$cc_bin" -std=c11 -Wall -Wextra -Werror -I"$repo_root/docs" \
  "$repo_root/ci/field_profiles_smoke.c" -o "$binary" \
  -Wl,--gc-sections \
  -Wl,--start-group \
  "$field_profile_archive" "$common_archive" \
  -Wl,--end-group \
  -lm -lpthread -ldl

echo "==> Run"
"$binary"

find_nm() {
  if command -v nm >/dev/null 2>&1; then
    command -v nm
    return
  fi
  for candidate in llvm-nm llvm-nm-21 llvm-nm-20 llvm-nm-19 llvm-nm-18 llvm-nm-17; do
    if command -v "$candidate" >/dev/null 2>&1; then
      command -v "$candidate"
      return
    fi
  done
  return 1
}

if ! nm_tool="$(find_nm)"; then
  fail "nm or llvm-nm is required"
fi

defined_symbols() {
  "$nm_tool" -g --defined-only "$1" | awk 'NF > 0 {print $NF}'
}

assert_has_symbol() {
  local binary_path="$1"
  local symbol="$2"
  local symbols
  symbols="$(defined_symbols "$binary_path")"
  if ! grep -qx "$symbol" <<<"$symbols"; then
    fail "$binary_path is missing defined symbol $symbol"
  fi
}

assert_no_prefix() {
  local binary_path="$1"
  local prefix="$2"
  local offenders
  offenders="$(defined_symbols "$binary_path" | awk -v prefix="$prefix" 'index($0, prefix) == 1')"
  if [[ -n "$offenders" ]]; then
    fail "$binary_path contains forbidden ${prefix}* symbols: $(echo "$offenders" | tr '\n' ' ')"
  fi
}

echo "==> Checking standard field_profile symbol closure"
for prefix in \
  rustcrypto_bn254_ \
  rustcrypto_poseidon_ \
  rustcrypto_poseidon2_ \
  rustcrypto_groth16_bn254_ \
  rustcrypto_plonk_bn254_ \
  rustcrypto_halo2_; do
  assert_no_prefix "$binary" "$prefix"
done
assert_has_symbol "$binary" rustcrypto_field_profile_validate
assert_has_symbol "$binary" rustcrypto_field_profile_canonical_len

echo "field profiles C header gate passed"
