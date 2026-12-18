#!/usr/bin/env bash
# Standard field-profile pure-codec separation gate (0.4.0).
#
# Verifies that the standard bundle's `field_profile` archive is a pure
# canonical codec with ID=1 (BN254 Fr legacy profile) codec validation only:
#   * the standard bundle validates under policy `standard` and contains
#     field_profile with no bn254/bn254_field or retired BN254 archives;
#   * field_profile symbols are present and no BN254 backend root appears in
#     any standard archive;
#   * the shared Nim field-profile tests pass against the standard bundle;
#   * a fresh consumer using only field_profile validates profile IDs 1..4 and
#     links without any BN254 curve/field backend symbols.
#
# The standalone BN254 bundle is checked separately by ci/test_bn254_standalone.sh.
#
# Usage:
#   bash ci/test_field_profiles.sh
#
# Environment:
#   CARGO_TARGET_DIR                     shared Cargo target directory
#   RUSTCRYPTO_FIELD_PROFILE_REBUILD=1   rebuild standard bundle when missing/invalid
set -euo pipefail

repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
host_os="$(uname -s)"
host_arch="$(uname -m)"

if [[ "$host_os" != "Linux" || "$host_arch" != "x86_64" ]]; then
  echo "field profile gate: requires Linux x86_64 native linking (found ${host_os}/${host_arch})" >&2
  exit 1
fi

fail() {
  echo "field profile gate: $*" >&2
  exit 1
}

for tool in cargo rustc python3 nim; do
  command -v "$tool" >/dev/null 2>&1 || fail "required tool not found on PATH: $tool"
done

crate_dir="$repo_root/rustcrypto-ffi"
cargo_target_dir="${CARGO_TARGET_DIR:-$crate_dir/target}"
mkdir -p "$cargo_target_dir"
cargo_target_dir="$(cd "$cargo_target_dir" && pwd)"
export CARGO_TARGET_DIR="$cargo_target_dir"

version="$(sed -n 's/^version[[:space:]]*=[[:space:]]*"\([^"]*\)".*/\1/p' "$crate_dir/Cargo.toml" | head -n 1)"
[[ -n "$version" ]] || fail "failed to read rustcrypto-ffi version from Cargo.toml"

standard_dir="$crate_dir/dist/linux-x86_64/release"
manifest="$standard_dir/manifest.json"

standard_bundle_valid() {
  [[ -f "$manifest" ]] || return 1
  bash "$repo_root/ci/validate_rustcrypto_ffi_bundle.sh" \
    "$standard_dir" linux-x86_64 "$version" release standard >/dev/null 2>&1 || return 1
  [[ -s "$standard_dir/librust_crypto_ffi_field_profile.a" ]] || return 1
  return 0
}

if [[ "${RUSTCRYPTO_FIELD_PROFILE_REBUILD:-0}" == "1" ]] || ! standard_bundle_valid; then
  echo "==> Building standard bundle with field_profile pure codec"
  bash "$repo_root/ci/build_test_archives.sh" \
    --target linux-x86_64 --profile release --profile-label release \
    --policy standard
fi

[[ -f "$manifest" ]] || fail "standard manifest missing: $manifest"

echo "==> Validating standard bundle policy"
bash "$repo_root/ci/validate_rustcrypto_ffi_bundle.sh" \
  "$standard_dir" linux-x86_64 "$version" release standard

echo "==> Validating field_profile manifest boundary"
python3 - "$manifest" <<'PY'
import json
import pathlib
import sys

manifest_path = pathlib.Path(sys.argv[1])
manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
archives = manifest.get("archives")
if not isinstance(archives, dict):
    raise SystemExit("manifest has no archives object")
if "field_profile" not in archives:
    raise SystemExit("standard manifest is missing field_profile")
if "bn254" in archives or "bn254_field" in archives:
    raise SystemExit("standard manifest must not contain bn254/bn254_field")
retired = {
    "poseidon", "poseidon2", "groth16", "groth16_prover",
    "plonk_bn254", "halo2_kzg", "halo2_ipa",
}
for archive_id in sorted(retired & set(archives)):
    raise SystemExit(f"standard manifest contains retired archive {archive_id}")
for archive_id in ("field_profile", "bn254", "bn254_field"):
    if (manifest_path.parent / f"librust_crypto_ffi_{archive_id}.a").exists() and archive_id != "field_profile":
        raise SystemExit(f"standard bundle contains forbidden archive file {archive_id}")
deps = set(archives["field_profile"].get("dependencies", []))
if deps and deps != {"common"}:
    raise SystemExit(f"field_profile must depend only on common, found {sorted(deps)}")
print("standard field_profile manifest boundary OK")
PY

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
  local binary="$1"
  local symbol="$2"
  local symbols
  symbols="$(defined_symbols "$binary")"
  if ! grep -qx "$symbol" <<<"$symbols"; then
    fail "$binary is missing defined symbol $symbol"
  fi
}

assert_no_prefix() {
  local binary="$1"
  local prefix="$2"
  local offenders
  offenders="$(defined_symbols "$binary" | awk -v prefix="$prefix" 'index($0, prefix) == 1')"
  if [[ -n "$offenders" ]]; then
    fail "$binary contains forbidden ${prefix}* symbols: $(echo "$offenders" | tr '\n' ' ')"
  fi
}

echo "==> Checking field_profile and standard archive symbol boundary"
field_archive="$standard_dir/librust_crypto_ffi_field_profile.a"
[[ -s "$field_archive" ]] || fail "field_profile archive missing: $field_archive"
assert_has_symbol "$field_archive" rustcrypto_field_profile_validate
assert_has_symbol "$field_archive" rustcrypto_field_profile_canonical_len
for archive in "$standard_dir"/*.a; do
  for prefix in \
    rustcrypto_bn254_ \
    rustcrypto_poseidon_ \
    rustcrypto_poseidon2_ \
    rustcrypto_groth16_bn254_ \
    rustcrypto_plonk_bn254_ \
    rustcrypto_halo2_; do
    assert_no_prefix "$archive" "$prefix"
  done
done

echo "==> Running shared Nim field-profile tests (standard release profile)"
(
  cd "$repo_root"
  nim c -r --hints:off --warnings:off \
    -d:rustCryptoProfile=release \
    --path:"$repo_root/src" \
    "$repo_root/tests/algorithm/test_field_profile.nim"
)

temp_base="${TMPDIR:-/tmp/opencode}"
mkdir -p "$temp_base"
work_root="$(mktemp -d "$temp_base/rustcrypto-field-profiles.XXXXXX")"
cleanup() {
  local status=$?
  rm -rf "$work_root"
  exit "$status"
}
trap cleanup EXIT

consumer_source="$work_root/field_profile_consumer.nim"
consumer_exe="$work_root/field_profile_consumer"
cat > "$consumer_source" <<'NIM'
import rustcrypto/algorithm/field_profile

let zero: array[32, byte] = default(array[32, byte])
var one = zero
one[31] = 1
doAssert FieldProfile.validate(fpBn254FrLegacy, zero)
doAssert FieldProfile.validate(fpBn254FrLegacy, one)
doAssert FieldProfile.canonicalLength(fpBn254FrLegacy) == 32
doAssert FieldProfile.canonicalLength(fpPastaFp) == 32
doAssert FieldProfile.canonicalLength(fpBls12381Scalar) == 32
let goldilocks = [1'u8, 0, 0, 0, 0, 0, 0, 0]
doAssert FieldProfile.validate(fpGoldilocks, goldilocks)
doAssert FieldProfile.statusRaw(99'u32, zero) == fpsUnsupportedProfile
echo "field-profile-ok"
NIM

echo "==> Compiling fresh standard field_profile consumer"
(
  cd "$repo_root"
  nim c --hints:off --warnings:off \
    -d:rustCryptoProfile=release \
    --path:"$repo_root/src" \
    -o:"$consumer_exe" "$consumer_source"
)
output="$("$consumer_exe")"
[[ "$output" == "field-profile-ok" ]] || fail "unexpected consumer output: $output"

echo "==> Checking fresh field_profile consumer symbol closure"
for prefix in \
  rustcrypto_bn254_ \
  rustcrypto_poseidon_ \
  rustcrypto_poseidon2_ \
  rustcrypto_groth16_bn254_ \
  rustcrypto_plonk_bn254_ \
  rustcrypto_halo2_; do
  assert_no_prefix "$consumer_exe" "$prefix"
done
assert_has_symbol "$consumer_exe" rustcrypto_field_profile_validate
assert_has_symbol "$consumer_exe" rustcrypto_field_profile_canonical_len

echo "field profile gate passed"
