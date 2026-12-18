#!/usr/bin/env bash
# Standalone BN254 positive gate (S1 native, S2 WASI, S3 Bare Wasm build-only,
# local release staging/consumer).
#
# Contract under test (0.4.0):
#   * Cargo build: --no-default-features --features minimal,bn254
#   * profile label / policy: bn254
#   * archives exactly {bn254, bn254_field, field_profile, common}
#   * asset: rustcrypto-ffi-bn254-v<version>-<target>.tar.gz (+ .sha256)
#   * Nim define: rustcryptoBn254 (direct module import and umbrella `import rustcrypto`)
#
# Usage:
#   bash ci/test_bn254_standalone.sh
#
# Environment:
#   CARGO_TARGET_DIR                 shared Cargo target directory
#   WASI_SDK_PATH                    default /tmp/opencode/wasi-sdk
#   WASMER                           default /tmp/opencode/wasmer-extract/bin/wasmer
#   RUSTCRYPTO_BN254_SKIP_WASI=1     explicit local native/S3-only skip (default
#                                    fail-closed: WASI tools and suite are required)
set -euo pipefail

repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
host_os="$(uname -s)"
host_arch="$(uname -m)"

if [[ "$host_os" != "Linux" || "$host_arch" != "x86_64" ]]; then
  echo "BN254 standalone gate: requires Linux x86_64 native linking (found ${host_os}/${host_arch})" >&2
  exit 1
fi

fail() {
  echo "BN254 standalone gate: ERROR: $*" >&2
  exit 1
}

pass() {
  echo "PASS: BN254 standalone: $*"
}

for tool in cargo rustc python3 nim nm; do
  command -v "$tool" >/dev/null 2>&1 || fail "$tool is required"
done
command -v sha256sum >/dev/null 2>&1 || command -v shasum >/dev/null 2>&1 || \
  fail "sha256sum or shasum is required"

skip_wasi="${RUSTCRYPTO_BN254_SKIP_WASI:-0}"
case "$skip_wasi" in
  0|1) ;;
  *) fail "RUSTCRYPTO_BN254_SKIP_WASI must be 0 or 1 (got: $skip_wasi)" ;;
esac

crate_dir="$repo_root/rustcrypto-ffi"
cargo_target_dir="${CARGO_TARGET_DIR:-$crate_dir/target}"
mkdir -p "$cargo_target_dir"
cargo_target_dir="$(cd "$cargo_target_dir" && pwd)"
export CARGO_TARGET_DIR="$cargo_target_dir"

version="$(sed -n 's/^version[[:space:]]*=[[:space:]]*"\([^"]*\)".*/\1/p' "$crate_dir/Cargo.toml" | head -n 1)"
[[ -n "$version" ]] || fail "failed to read rustcrypto-ffi version from Cargo.toml"

tmp_base="${TMPDIR:-/tmp/opencode}"
mkdir -p "$tmp_base"
work_root="$(mktemp -d "$tmp_base/rustcrypto-bn254-standalone.XXXXXX")"

native_bundle="$crate_dir/dist/linux-x86_64/bn254"
bare_bundle="$crate_dir/dist/wasm32-unknown-unknown/bn254"
wasi_bundle="$crate_dir/dist/wasm32-wasip1/bn254"
cleanup() {
  local status=$?
  rm -rf -- "$work_root"
  rm -rf -- "$native_bundle" "$bare_bundle" "$wasi_bundle"
  rm -f -- "$crate_dir/dist/.build-identity/linux-x86_64/bn254.json" \
    "$crate_dir/dist/.build-identity/wasm32-unknown-unknown/bn254.json" \
    "$crate_dir/dist/.build-identity/wasm32-wasip1/bn254.json"
  exit "$status"
}
trap cleanup EXIT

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
nm_tool="$(find_nm)" || fail "nm or llvm-nm is required"

defined_symbols() {
  "$nm_tool" -g --defined-only "$1" | awk 'NF > 0 {print $NF}'
}

assert_has_symbol() {
  local binary="$1" symbol="$2"
  if ! defined_symbols "$binary" | grep -qx "$symbol"; then
    fail "$binary is missing defined symbol $symbol"
  fi
}

assert_no_prefix() {
  local binary="$1" prefix="$2"
  local offenders
  offenders="$(defined_symbols "$binary" | awk -v prefix="$prefix" 'index($0, prefix) == 1')"
  if [[ -n "$offenders" ]]; then
    fail "$binary contains forbidden ${prefix}* symbols: $(echo "$offenders" | tr '\n' ' ')"
  fi
}

validate_bn254_manifest() {
  local manifest="$1"
  python3 - "$manifest" <<'PY'
import json
import pathlib
import sys

path = pathlib.Path(sys.argv[1])
manifest = json.loads(path.read_text(encoding="utf-8"))
archives = manifest.get("archives", {})
algorithms = manifest.get("algorithms", [])
if set(archives) != {"bn254", "bn254_field", "field_profile", "common"}:
    raise SystemExit(f"bn254 manifest archive set mismatch: {sorted(archives)}")
if set(algorithms) != {"bn254", "bn254_field", "field_profile"}:
    raise SystemExit(f"bn254 manifest algorithms mismatch: {sorted(algorithms)}")
if manifest.get("profile") != "bn254":
    raise SystemExit(f"bn254 manifest profile mismatch: {manifest.get('profile')!r}")
retired = {
    "poseidon", "poseidon2", "groth16", "groth16_prover",
    "plonk_bn254", "halo2_kzg", "halo2_ipa",
}
bad = sorted(retired & set(archives))
if bad:
    raise SystemExit(f"bn254 manifest contains retired archives: {bad}")
if algorithms != ["bn254", "bn254_field", "field_profile"] and set(algorithms) != {"bn254", "bn254_field", "field_profile"}:
    raise SystemExit(f"unexpected algorithms order/content: {algorithms}")
print(f"bn254 manifest OK: target={manifest.get('target')} archives=4 roots={len(manifest.get('symbolOwners', {}))}")
PY
}

echo "==> 1. Build and validate native standalone bn254 bundle"
bash "$repo_root/ci/build_test_archives.sh" \
  --target linux-x86_64 \
  --no-default-features --features minimal,bn254 \
  --profile-label bn254 --policy bn254 --no-sync
[[ -f "$native_bundle/manifest.json" ]] || fail "native bn254 manifest missing: $native_bundle"
validate_bn254_manifest "$native_bundle/manifest.json"
bash "$repo_root/ci/validate_rustcrypto_ffi_bundle.sh" \
  "$native_bundle" linux-x86_64 "$version" bn254 bn254

for symbol in \
  rustcrypto_bn254_fr_validate \
  rustcrypto_bn254_g1_validate \
  rustcrypto_bn254_g2_validate; do
  assert_has_symbol "$native_bundle/librust_crypto_ffi_bn254.a" "$symbol"
done
for symbol in \
  rustcrypto_bn254_field_fr_validate \
  rustcrypto_bn254_field_profile_id \
  rustcrypto_bn254_field_codec_version; do
  assert_has_symbol "$native_bundle/librust_crypto_ffi_bn254_field.a" "$symbol"
done
for symbol in \
  rustcrypto_field_profile_canonical_len \
  rustcrypto_field_profile_validate; do
  assert_has_symbol "$native_bundle/librust_crypto_ffi_field_profile.a" "$symbol"
done
for archive in "$native_bundle"/*.a; do
  for prefix in \
    rustcrypto_poseidon_ rustcrypto_poseidon2_ rustcrypto_groth16_bn254_ \
    rustcrypto_plonk_bn254_ rustcrypto_halo2_kzg_ rustcrypto_halo2_ipa_; do
    assert_no_prefix "$archive" "$prefix"
  done
done
pass "native bundle contains exact 4 archives and required BN254/field_profile roots"

echo "==> 2. Stage/validate release tarball and checksum"
stage_dist="$work_root/stage/dist"
mkdir -p "$stage_dist/linux-x86_64"
cp -a "$native_bundle" "$stage_dist/linux-x86_64/bn254"
bash "$repo_root/ci/stage_rustcrypto_ffi_release.sh" \
  "$stage_dist" linux-x86_64 "$version" bn254
asset="rustcrypto-ffi-bn254-v${version}-linux-x86_64.tar.gz"
tarball="$stage_dist/$asset"
[[ -s "$tarball" ]] || fail "missing bn254 tarball: $tarball"
[[ -s "$tarball.sha256" ]] || fail "missing bn254 checksum: $tarball.sha256"
if command -v sha256sum >/dev/null 2>&1; then
  (cd "$stage_dist" && sha256sum -c "$asset.sha256" >/dev/null)
else
  (cd "$stage_dist" && shasum -a 256 -c "$asset.sha256" >/dev/null)
fi
tar -tzf "$tarball" > "$work_root/tar-listing.txt"
grep -Fqx "linux-x86_64/bn254/manifest.json" "$work_root/tar-listing.txt" \
  || fail "bn254 tarball missing manifest"
for archive_id in bn254 bn254_field field_profile common; do
  grep -Fqx "linux-x86_64/bn254/librust_crypto_ffi_${archive_id}.a" \
    "$work_root/tar-listing.txt" \
    || fail "bn254 tarball missing archive $archive_id"
done
for archive_id in poseidon poseidon2 groth16 groth16_prover plonk_bn254 halo2_kzg halo2_ipa; do
  if grep -Fqx "linux-x86_64/bn254/librust_crypto_ffi_${archive_id}.a" \
      "$work_root/tar-listing.txt"; then
    fail "bn254 tarball contains retired archive $archive_id"
  fi
done
mkdir -p "$work_root/extracted"
tar -xzf "$tarball" -C "$work_root/extracted"
bash "$repo_root/ci/validate_rustcrypto_ffi_bundle.sh" \
  "$work_root/extracted/linux-x86_64/bn254" linux-x86_64 "$version" bn254 bn254 >/dev/null
pass "release tarball $asset and checksum validated"

echo "==> 3. Run shared standalone BN254 Native suite (test_bn254 + test_bn254_field + field_profile)"
suite_source="$repo_root/tests/wasi/bn254_suite.nim"
[[ -f "$suite_source" ]] || fail "standalone BN254 suite is missing: $suite_source"
native_log="$work_root/bn254-suite-native.log"
if ! (cd "$repo_root" && nim c -r --hints:off --warnings:off \
    --path:"$repo_root/src" \
    -d:rustcryptoBn254 \
    -d:rustCryptoProfile=bn254 \
    -d:rustcryptoTestProfile=bn254 \
    -d:rustcryptoTestEntrypoint=bn254_suite \
    "$suite_source") >"$native_log" 2>&1; then
  cat "$native_log" >&2
  fail "Native bn254_suite failed"
fi
python3 "$repo_root/ci/validate_test_cases.py" \
  --target native --profile bn254 --entry bn254_suite --log "$native_log"
pass "Native bn254_suite passed with case inventory validation"

echo "==> 4. Direct-module and umbrella Nim consumers (-d:rustcryptoBn254)"
cat > "$work_root/direct_consumer.nim" <<'NIM'
import std/strutils
import rustcrypto/algorithm/bn254
import rustcrypto/algorithm/bn254_field
import rustcrypto/algorithm/field_profile
import rustcrypto/algorithm/ffi/bn254 as bn254_ffi

var g1: Bn254G1
var g2: Bn254G2
let zero = fromHexFr("00".repeat(32))
let one = fromHexFr("00".repeat(31) & "01")
let modulus = fromHexFr("30644e72e131a029b85045b68181585d2833e84879b9709143e1f593f0000001")
doAssert Bn254.isValidG1(g1)
doAssert Bn254.isValidG2(g2)
doAssert bn254_ffi.bn254FrValidateRaw(
  cast[ptr uint8](unsafeAddr zero[0]), csize_t(zero.len)
) == 0
doAssert Bn254.isCanonicalFr(zero)
doAssert Bn254.isCanonicalFr(one)
doAssert not Bn254.isCanonicalFr(modulus)
doAssert Bn254Field.isCanonicalFr(one)
doAssert not Bn254Field.isCanonicalFr(modulus)
doAssert fieldProfileId() == 1'u32
doAssert codecVersion() == 1'u32
doAssert FieldProfile.validate(fpBn254FrLegacy, zero)
doAssert FieldProfile.canonicalLength(fpBn254FrLegacy) == 32
echo "bn254-direct-ok"
NIM
(
  cd "$repo_root"
  nim c --hints:off --warnings:off \
    -d:rustcryptoBn254 -d:rustCryptoProfile=bn254 \
    --path:"$repo_root/src" \
    -o:"$work_root/direct_consumer" "$work_root/direct_consumer.nim"
)
[[ "$("$work_root/direct_consumer")" == "bn254-direct-ok" ]] || fail "direct BN254 consumer output mismatch"
for symbol in \
  rustcrypto_bn254_g1_validate rustcrypto_bn254_g2_validate \
  rustcrypto_bn254_fr_validate rustcrypto_bn254_field_fr_validate \
  rustcrypto_bn254_field_profile_id rustcrypto_bn254_field_codec_version \
  rustcrypto_field_profile_validate; do
  assert_has_symbol "$work_root/direct_consumer" "$symbol"
done
for prefix in \
  rustcrypto_poseidon_ rustcrypto_poseidon2_ rustcrypto_groth16_bn254_ \
  rustcrypto_plonk_bn254_ rustcrypto_halo2_; do
  assert_no_prefix "$work_root/direct_consumer" "$prefix"
done

cat > "$work_root/umbrella_consumer.nim" <<'NIM'
import std/strutils
import rustcrypto

var g1: Bn254G1
var g2: Bn254G2
let zero = fromHexFr("00".repeat(32))
let one = fromHexFr("00".repeat(31) & "01")
doAssert Bn254.isValidG1(g1)
doAssert Bn254.isValidG2(g2)
doAssert Bn254Field.isCanonicalFr(zero)
doAssert Bn254Field.isCanonicalFr(one)
doAssert fieldProfileId() == 1'u32
doAssert codecVersion() == 1'u32
doAssert FieldProfile.validate(fpBn254FrLegacy, zero)
echo "bn254-umbrella-ok"
NIM
(
  cd "$repo_root"
  nim c --hints:off --warnings:off \
    -d:rustcryptoBn254 -d:rustCryptoProfile=bn254 \
    --path:"$repo_root/src" \
    -o:"$work_root/umbrella_consumer" "$work_root/umbrella_consumer.nim"
)
[[ "$("$work_root/umbrella_consumer")" == "bn254-umbrella-ok" ]] || fail "umbrella BN254 consumer output mismatch"
for symbol in rustcrypto_bn254_g1_validate rustcrypto_bn254_field_fr_validate rustcrypto_field_profile_validate; do
  assert_has_symbol "$work_root/umbrella_consumer" "$symbol"
done
pass "direct-module and umbrella consumers compile/run with expected runtime symbols"

echo "==> 5. Bare Wasm wasm32-unknown-unknown build-only final link/static validation"
bash "$repo_root/ci/build_test_archives.sh" \
  --target wasm32-unknown-unknown \
  --no-default-features --features minimal,bn254 \
  --profile-label bn254 --policy bn254 --no-sync
validate_bn254_manifest "$bare_bundle/manifest.json"
bash "$repo_root/ci/build_wasm.sh" --profile bn254 --policy bn254 \
  --out-dir "$work_root/bare-out" \
  --probe "$repo_root/ci/wasm/bn254_probe.nim" \
  --nim-define rustcryptoBn254 \
  --export nim_probe_bn254 \
  --require-archive-id bn254 \
  --require-archive-id bn254_field \
  --require-archive-id field_profile \
  --require-archive-id common \
  --require-symbol rustcrypto_bn254_g1_validate \
  --require-symbol rustcrypto_bn254_g2_validate \
  --require-symbol rustcrypto_bn254_fr_validate \
  --require-symbol rustcrypto_bn254_field_fr_validate \
  --require-symbol rustcrypto_bn254_field_codec_version \
  --require-symbol rustcrypto_field_profile_validate
python3 "$repo_root/ci/wasm/verify_report.py" \
  "$work_root/bare-out/report.json" \
  --target wasm32-unknown-unknown --profile bn254 \
  --export nim_probe_bn254 \
  --require-symbol rustcrypto_bn254_g1_validate \
  --require-symbol rustcrypto_bn254_g2_validate \
  --require-symbol rustcrypto_bn254_fr_validate \
  --require-symbol rustcrypto_bn254_field_fr_validate \
  --require-symbol rustcrypto_bn254_field_codec_version \
  --require-symbol rustcrypto_field_profile_validate
pass "Bare Wasm bn254 final link/static validation OK (build-only, never executed)"

echo "==> 6. WASI wasm32-wasip1 functional suite"
if [[ "$skip_wasi" == "1" ]]; then
  echo "NOTE: RUSTCRYPTO_BN254_SKIP_WASI=1: WASI bn254_suite intentionally skipped (local native/S3-only evidence)"
else
  if [[ -z "${WASI_SDK_PATH:-}" ]]; then
    export WASI_SDK_PATH=/tmp/opencode/wasi-sdk
  fi
  if [[ -z "${WASMER:-}" ]]; then
    export WASMER=/tmp/opencode/wasmer-extract/bin/wasmer
  fi
  bash "$repo_root/ci/build_test_archives.sh" \
    --target wasm32-wasip1 \
    --no-default-features --features minimal,bn254 \
    --profile-label bn254 --policy bn254 --no-sync
  validate_bn254_manifest "$wasi_bundle/manifest.json"
  bash "$repo_root/ci/test_wasi.sh" \
    --source tests/wasi/bn254_suite.nim \
    --no-default-features --features minimal,bn254 \
    --profile-label bn254 --policy bn254 \
    --nim-define rustcryptoBn254 \
    --require-symbol rustcrypto_bn254_g1_validate \
    --require-symbol rustcrypto_bn254_g2_validate \
    --require-symbol rustcrypto_bn254_fr_validate \
    --require-symbol rustcrypto_bn254_field_fr_validate \
    --require-symbol rustcrypto_bn254_field_codec_version \
    --require-symbol rustcrypto_field_profile_validate \
    --no-prepare-archives
  pass "WASI bn254_suite passed under Wasmer with case inventory validation"
fi

echo "PASS: BN254 standalone gate passed"
