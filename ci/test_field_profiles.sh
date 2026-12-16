#!/usr/bin/env bash
# Field-only BN254 / field-profile separation gate (ADR-0114 Stage C).
#
# Verifies that the field-only archives are usable without the BN254 curve or
# any proof backend:
#   * the opt-in field-only bundle is built with `full,bn254-field-only` into
#     dist/linux-x86_64/field-only (never overwriting standard dist/release);
#   * the manifest contains field_profile/bn254_field/poseidon/poseidon2 and
#     contains none of bn254/groth16/groth16_prover/plonk_bn254/halo2_kzg/
#     halo2_ipa;
#   * the physical poseidon/poseidon2 archives contain no curve/proof roots;
#   * the Nim field-only tests pass with -d:rustcryptoBn254FieldOnly and the
#     field-only manifest profile;
#   * a fresh consumer importing only bn254_field, field_profile and poseidon2
#     links without G1/G2, Groth16, Halo2 or PLONK roots.
#
# The legacy curve test (`test_bn254.nim`) is owned by the opt-in legacy gate
# ci/test_bn254_legacy_optin.sh and is intentionally not run here.
#
# Usage:
#   bash ci/test_field_profiles.sh
#
# Environment:
#   CARGO_TARGET_DIR                  shared Cargo target directory
#   RUSTCRYPTO_FIELD_ONLY_REBUILD=1   rebuild even when an existing bundle
#                                     validates strictly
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

field_dir="$crate_dir/dist/linux-x86_64/field-only"
manifest="$field_dir/manifest.json"

field_bundle_valid() {
  [[ -f "$manifest" ]] || return 1
  bash "$repo_root/ci/validate_rustcrypto_ffi_bundle.sh" \
    "$field_dir" linux-x86_64 "" field-only field-only >/dev/null 2>&1 || return 1
  local archive_id
  for archive_id in field_profile bn254_field poseidon poseidon2 common; do
    [[ -s "$field_dir/librust_crypto_ffi_${archive_id}.a" ]] || return 1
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
    rm -rf "$field_dir"
    python3 tools/build_archives.py \
      --target linux-x86_64 \
      --profile release \
      --staging "$staging" \
      --output "$field_dir" \
      --profile-label field-only
  )
fi

[[ -f "$manifest" ]] || fail "field-only manifest missing: $manifest"

echo "==> Validating field-only bundle policy"
bash "$repo_root/ci/validate_rustcrypto_ffi_bundle.sh" \
  "$field_dir" linux-x86_64 "" field-only field-only

echo "==> Validating manifest dependencies and forbidden archives"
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

required = ("field_profile", "bn254_field", "poseidon", "poseidon2", "common")
for archive_id in required:
    if archive_id not in archives:
        raise SystemExit(f"manifest is missing archive {archive_id}")
    entry = archives[archive_id]
    archive_file = os.path.join(os.path.dirname(manifest_path), entry["file"])
    if not os.path.isfile(archive_file):
        raise SystemExit(f"{archive_id} archive file is missing: {archive_file}")

forbidden = (
    "bn254",
    "groth16",
    "groth16_prover",
    "plonk_bn254",
    "halo2_kzg",
    "halo2_ipa",
)
for archive_id in forbidden:
    if archive_id in archives:
        raise SystemExit(f"field-only manifest must not contain archive {archive_id}")
    if archive_id in manifest.get("algorithms", []):
        raise SystemExit(f"field-only algorithms must not contain {archive_id}")
    if os.path.exists(
        os.path.join(os.path.dirname(manifest_path), f"librust_crypto_ffi_{archive_id}.a")
    ):
        raise SystemExit(f"field-only bundle contains forbidden archive file {archive_id}")

def deps(archive_id):
    return set(archives[archive_id].get("dependencies", []))

for archive_id in ("poseidon", "poseidon2"):
    current = deps(archive_id)
    if "bn254_field" not in current:
        raise SystemExit(f"{archive_id} does not depend on bn254_field: {sorted(current)}")
    if "bn254" in current:
        raise SystemExit(f"{archive_id} must not depend on the BN254 curve archive: {sorted(current)}")

if "common" not in deps("bn254_field"):
    raise SystemExit("bn254_field does not depend on common")
if "common" not in deps("field_profile"):
    raise SystemExit("field_profile does not depend on common")
for archive_id in ("bn254_field", "field_profile"):
    bad = deps(archive_id) & set(forbidden)
    if bad:
        raise SystemExit(f"{archive_id} depends on forbidden proof/curve archive: {sorted(bad)}")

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

assert_no_symbol() {
  local binary="$1"
  local symbol="$2"
  local symbols
  symbols="$(defined_symbols "$binary")"
  if grep -qx "$symbol" <<<"$symbols"; then
    fail "$binary must not define symbol $symbol"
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

echo "==> Checking poseidon/poseidon2 archive symbol boundaries"
for archive_id in poseidon poseidon2; do
  archive="$field_dir/librust_crypto_ffi_${archive_id}.a"
  [[ -f "$archive" ]] || fail "archive missing: $archive"
  assert_no_symbol "$archive" rustcrypto_bn254_g1_validate
  assert_no_symbol "$archive" rustcrypto_bn254_g2_validate
  assert_no_symbol "$archive" rustcrypto_bn254_fr_validate
  assert_no_prefix "$archive" rustcrypto_groth16_
  assert_no_prefix "$archive" rustcrypto_halo2_
  assert_no_prefix "$archive" rustcrypto_plonk_
done
assert_has_symbol "$field_dir/librust_crypto_ffi_bn254_field.a" \
  rustcrypto_bn254_field_fr_validate
assert_has_symbol "$field_dir/librust_crypto_ffi_field_profile.a" \
  rustcrypto_field_profile_validate

echo "==> Running Nim field/profile tests (field-only profile)"
for test_name in \
  test_field_profile \
  test_bn254_field \
  test_poseidon \
  test_poseidon2; do
  (
    cd "$repo_root"
    nim c -r --hints:off --warnings:off \
      -d:rustcryptoBn254FieldOnly \
      -d:rustCryptoProfile=field-only \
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
    -d:rustcryptoBn254FieldOnly \
    -d:rustCryptoProfile=field-only \
    --path:"$repo_root/src" \
    -o:"$consumer_exe" "$consumer_source"
)
"$consumer_exe"

echo "==> Checking fresh field-only consumer symbol closure"
assert_no_symbol "$consumer_exe" rustcrypto_bn254_g1_validate
assert_no_symbol "$consumer_exe" rustcrypto_bn254_g2_validate
assert_no_symbol "$consumer_exe" rustcrypto_bn254_fr_validate
assert_no_prefix "$consumer_exe" rustcrypto_groth16_
assert_no_prefix "$consumer_exe" rustcrypto_halo2_
assert_no_prefix "$consumer_exe" rustcrypto_plonk_
assert_has_symbol "$consumer_exe" rustcrypto_poseidon2_bn254_hash
assert_has_symbol "$consumer_exe" rustcrypto_bn254_field_fr_validate

echo "field profile gate passed"
