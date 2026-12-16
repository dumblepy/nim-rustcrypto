#!/usr/bin/env bash
# Compile, link and run the field-only / field-profile C ABI smoke against the
# documented header (docs/field-profiles.h) and the real per-algorithm archives
# from the opt-in field-only bundle (full,bn254-field-only).  The standard
# bundle no longer contains BN254 field/hash archives.
#
# Usage:
#   bash ci/test_field_profiles_c_header.sh
#
# Environment:
#   CARGO_TARGET_DIR                  shared Cargo target directory
#   RUSTCRYPTO_FIELD_ONLY_REBUILD=1   rebuild even when an existing bundle
#                                     validates strictly
#   CC / CXX                          explicit host C / C++ compilers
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

bundle="$crate_dir/dist/linux-x86_64/field-only"

field_bundle_valid() {
  [[ -f "$bundle/manifest.json" ]] || return 1
  bash "$repo_root/ci/validate_rustcrypto_ffi_bundle.sh" \
    "$bundle" linux-x86_64 "" field-only field-only >/dev/null 2>&1 || return 1
  local archive_id
  for archive_id in field_profile bn254_field poseidon poseidon2 common; do
    [[ -s "$bundle/librust_crypto_ffi_${archive_id}.a" ]] || return 1
  done
  return 0
}

if [[ "${RUSTCRYPTO_FIELD_ONLY_REBUILD:-0}" == "1" ]] || ! field_bundle_valid; then
  echo "==> Building opt-in field-only bundle (full,bn254-field-only)"
  (
    cd "$crate_dir"
    cargo build --locked --release --lib --features full,bn254-field-only
    staging="$cargo_target_dir/release/librust_crypto_ffi.a"
    [[ -s "$staging" ]] || {
      echo "missing field-only staging staticlib: $staging" >&2
      exit 1
    }
    rm -rf "$bundle"
    python3 tools/build_archives.py \
      --target linux-x86_64 \
      --profile release \
      --staging "$staging" \
      --output "$bundle" \
      --profile-label field-only
  )
fi

bash "$repo_root/ci/validate_rustcrypto_ffi_bundle.sh" \
  "$bundle" linux-x86_64 "" field-only field-only

field_profile_archive="$bundle/librust_crypto_ffi_field_profile.a"
bn254_field_archive="$bundle/librust_crypto_ffi_bn254_field.a"
common_archive="$bundle/librust_crypto_ffi_common.a"
for archive in "$field_profile_archive" "$bn254_field_archive" "$common_archive"; do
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
  "$field_profile_archive" "$bn254_field_archive" "$common_archive" \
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

assert_no_symbol() {
  local binary_path="$1"
  local symbol="$2"
  local symbols
  symbols="$(defined_symbols "$binary_path")"
  if grep -qx "$symbol" <<<"$symbols"; then
    fail "$binary_path must not define symbol $symbol"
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

echo "==> Checking field-only symbol closure"
assert_no_symbol "$binary" rustcrypto_bn254_g1_validate
assert_no_symbol "$binary" rustcrypto_bn254_g2_validate
assert_no_symbol "$binary" rustcrypto_bn254_fr_validate
assert_no_prefix "$binary" rustcrypto_groth16_
assert_no_prefix "$binary" rustcrypto_halo2_
assert_no_prefix "$binary" rustcrypto_plonk_
assert_has_symbol "$binary" rustcrypto_field_profile_validate
assert_has_symbol "$binary" rustcrypto_bn254_field_fr_validate

echo "field profiles C header gate passed"
