#!/usr/bin/env bash
# Field-only BN254 / field-profile separation gate.
#
# Verifies that the field-only archives are usable without the BN254 curve or
# any proof backend:
#   * the vendored manifest keeps poseidon/poseidon2 on bn254_field (not bn254);
#   * the physical poseidon/poseidon2 archives contain no curve/proof roots;
#   * the Nim field-only and legacy BN254 tests pass;
#   * a fresh consumer importing only bn254_field, field_profile and poseidon2
#     links without G1/G2, Groth16, Halo2 or PLONK roots.
#
# Usage:
#   bash ci/test_field_profiles.sh
set -euo pipefail

repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
host_os="$(uname -s)"
host_arch="$(uname -m)"

if [[ "$host_os" != "Linux" || "$host_arch" != "x86_64" ]]; then
  echo "field profile gate: skipping (requires Linux x86_64 native linking; found ${host_os}/${host_arch})" >&2
  exit 0
fi

vendor_dir="$repo_root/src/rustcrypto/vendor/rustcrypto-ffi/linux-x86_64/release"
dist_dir="$repo_root/rustcrypto-ffi/dist/linux-x86_64/release"
if [[ ! -f "$vendor_dir/manifest.json" && -f "$dist_dir/manifest.json" ]]; then
  # CI builds the native bundle in-tree and may not sync the gitignored vendor
  # tree. Both layouts are the same manifest contract.
  vendor_dir="$dist_dir"
fi
manifest="$vendor_dir/manifest.json"

fail() {
  echo "field profile gate: $*" >&2
  exit 1
}

[[ -f "$manifest" ]] || fail "vendor manifest missing: $manifest"

echo "==> Validating manifest dependencies"
python3 - "$manifest" <<'PY'
import json
import os
import sys

manifest_path = sys.argv[1]
with open(manifest_path, encoding="utf-8") as handle:
    manifest = json.load(handle)

archives = manifest.get("archives")
if not isinstance(archives, dict):
    raise SystemExit("manifest has no archives object")

required = ("bn254", "bn254_field", "field_profile", "poseidon", "poseidon2")
for archive_id in required:
    if archive_id not in archives:
        raise SystemExit(f"manifest is missing archive {archive_id}")
    entry = archives[archive_id]
    archive_file = os.path.join(os.path.dirname(manifest_path), entry["file"])
    if not os.path.isfile(archive_file):
        raise SystemExit(f"{archive_id} archive file is missing: {archive_file}")

def deps(archive_id):
    return set(archives[archive_id].get("dependencies", []))

for archive_id in ("poseidon", "poseidon2"):
    current = deps(archive_id)
    if "bn254_field" not in current:
        raise SystemExit(f"{archive_id} does not depend on bn254_field: {sorted(current)}")
    if "bn254" in current:
        raise SystemExit(f"{archive_id} must not depend on the BN254 curve archive: {sorted(current)}")

if "bn254_field" not in deps("bn254"):
    raise SystemExit(f"bn254 does not depend on bn254_field: {sorted(deps('bn254'))}")
if "common" not in deps("bn254_field"):
    raise SystemExit("bn254_field does not depend on common")
if "common" not in deps("field_profile"):
    raise SystemExit("field_profile does not depend on common")

print("manifest dependencies OK")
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

nm_tool="$(find_nm || true)"
[[ -n "$nm_tool" ]] || fail "nm or llvm-nm is required"

defined_symbols() {
  "$nm_tool" -g --defined-only "$1" 2>/dev/null | awk 'NF > 0 {print $NF}'
}

assert_has_symbol() {
  local binary="$1"
  local symbol="$2"
  if ! defined_symbols "$binary" | grep -qx "$symbol"; then
    fail "$binary is missing defined symbol $symbol"
  fi
}

assert_no_symbol() {
  local binary="$1"
  local symbol="$2"
  if defined_symbols "$binary" | grep -qx "$symbol"; then
    fail "$binary must not define symbol $symbol"
  fi
}

assert_no_prefix() {
  local binary="$1"
  local prefix="$2"
  local offenders
  offenders="$(defined_symbols "$binary" | grep -E "^${prefix}" || true)"
  if [[ -n "$offenders" ]]; then
    fail "$binary contains forbidden ${prefix}* symbols: $(echo "$offenders" | tr '\n' ' ')"
  fi
}

echo "==> Checking poseidon/poseidon2 archive symbol boundaries"
for archive_id in poseidon poseidon2; do
  archive="$vendor_dir/librust_crypto_ffi_${archive_id}.a"
  [[ -f "$archive" ]] || fail "archive missing: $archive"
  assert_no_symbol "$archive" rustcrypto_bn254_g1_validate
  assert_no_symbol "$archive" rustcrypto_bn254_g2_validate
  assert_no_prefix "$archive" rustcrypto_groth16_
  assert_no_prefix "$archive" rustcrypto_halo2_
done
assert_has_symbol "$vendor_dir/librust_crypto_ffi_bn254_field.a" \
  rustcrypto_bn254_field_fr_validate
assert_has_symbol "$vendor_dir/librust_crypto_ffi_field_profile.a" \
  rustcrypto_field_profile_validate

echo "==> Running Nim field/profile tests"
for test_name in \
  test_field_profile \
  test_bn254_field \
  test_bn254 \
  test_poseidon \
  test_poseidon2; do
  (
    cd "$repo_root"
    nim c -r --hints:off --warnings:off \
      --path:"$repo_root/src" \
      "$repo_root/tests/algorithm/${test_name}.nim"
  )
done

temp_base="${TMPDIR:-/tmp/opencode}"
mkdir -p "$temp_base"
work_root="$(mktemp -d "$temp_base/rustcrypto-field-profiles.XXXXXX")"
cleanup() {
  local status=$?
  rm -rf "$work_root"
  exit "$status"
}
trap cleanup EXIT

consumer_source="$work_root/field_only_consumer.nim"
consumer_exe="$work_root/field_only_consumer"
cat > "$consumer_source" <<'NIM'
import rustcrypto/algorithm/bn254_field
import rustcrypto/algorithm/field_profile
import rustcrypto/algorithm/poseidon2

let one = fromHexFr("0000000000000000000000000000000000000000000000000000000000000001")
let two = fromHexFr("0000000000000000000000000000000000000000000000000000000000000002")
let three = fromHexFr("0000000000000000000000000000000000000000000000000000000000000003")
doAssert Bn254Field.isCanonicalFr(one)
let digest = Poseidon2Bn254.hash([one, two, three])
doAssert digest.frToHex ==
  "23864adb160dddf590f1d3303683ebcb914f828e2635f6e85a32f0a1aecd3dd8"

let zero: array[32, byte] = default(array[32, byte])
doAssert FieldProfile.validate(fpBn254FrLegacy, zero)
let goldilocks = [1'u8, 0, 0, 0, 0, 0, 0, 0]
doAssert FieldProfile.validate(fpGoldilocks, goldilocks)
doAssert FieldProfile.statusRaw(99'u32, zero) == fpsUnsupportedProfile
NIM

echo "==> Compiling fresh field-only consumer"
(
  cd "$repo_root"
  nim c --hints:off --warnings:off \
    --path:"$repo_root/src" \
    -o:"$consumer_exe" "$consumer_source"
)
"$consumer_exe"

echo "==> Checking fresh field-only consumer symbol closure"
assert_no_symbol "$consumer_exe" rustcrypto_bn254_g1_validate
assert_no_symbol "$consumer_exe" rustcrypto_bn254_g2_validate
assert_no_prefix "$consumer_exe" rustcrypto_groth16_
assert_no_prefix "$consumer_exe" rustcrypto_halo2_
assert_no_prefix "$consumer_exe" rustcrypto_plonk_
assert_has_symbol "$consumer_exe" rustcrypto_poseidon2_bn254_hash
assert_has_symbol "$consumer_exe" rustcrypto_bn254_field_fr_validate

echo "field profile gate passed"
