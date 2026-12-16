#!/usr/bin/env bash
# Explicit BN254 opt-in bundle gate (ADR-0114 Stage C, version 0.4.0).
#
# Stage C removes BN254 legacy/field-only archives from the standard bundle.
# This script proves the opt-in paths still work end to end with real builds:
#   1. cargo build full,bn254-legacy -> split into dist/linux-x86_64/legacy,
#      validate policy legacy, check all 9 archives and legacy symbols, stage
#      rustcrypto-ffi-bn254-legacy-v<version>-linux-x86_64.tar.gz (policy
#      legacy), and compile/run a Nim consumer with -d:rustcryptoBn254Legacy.
#   2. cargo build full,bn254-field-only -> split into
#      dist/linux-x86_64/field-only, validate policy field-only, check the
#      field/hash archives, stage rustcrypto-ffi-bn254-field-only-v<version>-
#      linux-x86_64.tar.gz (policy field-only), and compile/run a Nim consumer
#      with -d:rustcryptoBn254FieldOnly and no curve/proof roots.
#   3. run the Nim legacy curve test test_bn254 under the legacy define/profile.
#
# Generated profile directories exist only under rustcrypto-ffi/dist and are
# removed on exit; dist/linux-x86_64/release (the standard bundle) is never
# touched.
#
# Usage:
#   bash ci/test_bn254_legacy_optin.sh
#
# Environment:
#   CARGO_TARGET_DIR                              Cargo target dir to reuse
#   RUSTCRYPTO_BN254_OPTIN_FORCE_REBUILD=1        force both opt-in builds
#   RUSTCRYPTO_BN254_OPTIN_REUSE_FIELD_ONLY=1     reuse an existing strictly
#                                                 validated field-only bundle
#                                                 produced earlier in the same
#                                                 job; missing/invalid fails,
#                                                 never falls back to a build.
#                                                 Default still builds both
#                                                 profiles from source.
set -euo pipefail

repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
host_os="$(uname -s)"
host_arch="$(uname -m)"

if [[ "$host_os" != "Linux" || "$host_arch" != "x86_64" ]]; then
  echo "BN254 opt-in gate: requires Linux x86_64 native linking (found ${host_os}/${host_arch})" >&2
  exit 1
fi

fail() {
  echo "BN254 opt-in gate: $*" >&2
  exit 1
}

pass() {
  echo "PASS: BN254 opt-in: $*"
}

for tool in cargo rustc python3 nim nm; do
  command -v "$tool" >/dev/null 2>&1 || fail "$tool is required"
done

reuse_field_only="${RUSTCRYPTO_BN254_OPTIN_REUSE_FIELD_ONLY:-0}"
case "$reuse_field_only" in
  0|1) ;;
  *) fail "invalid RUSTCRYPTO_BN254_OPTIN_REUSE_FIELD_ONLY: $reuse_field_only (expected 0 or 1)" ;;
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
tmp="$(mktemp -d "$tmp_base/rustcrypto-bn254-optin.XXXXXX")"

legacy_dir="$crate_dir/dist/linux-x86_64/legacy"
field_dir="$crate_dir/dist/linux-x86_64/field-only"
field_dir_created=0
cleanup() {
  local status=$?
  rm -rf "$tmp"
  rm -rf "$legacy_dir"
  if [[ "$field_dir_created" == "1" ]]; then
    rm -rf "$field_dir"
  fi
  exit "$status"
}
trap cleanup EXIT

defined_symbols() {
  nm -g --defined-only "$1" | awk 'NF > 0 {print $NF}'
}

assert_has_symbol() {
  local archive="$1"
  local symbol="$2"
  local symbols
  symbols="$(defined_symbols "$archive")"
  if ! grep -qx "$symbol" <<<"$symbols"; then
    fail "$archive is missing defined symbol $symbol"
  fi
}

assert_has_symbol_prefix() {
  local archive="$1"
  local prefix="$2"
  local symbols
  symbols="$(defined_symbols "$archive")"
  if ! grep -q "^${prefix}" <<<"$symbols"; then
    fail "$archive is missing defined symbol prefix $prefix"
  fi
}

assert_no_symbol_prefix() {
  local binary="$1"
  local prefix="$2"
  local offenders
  offenders="$(defined_symbols "$binary" | awk -v prefix="$prefix" 'index($0, prefix) == 1')"
  if [[ -n "$offenders" ]]; then
    fail "$binary contains forbidden ${prefix}* symbols: $(echo "$offenders" | tr '\n' ' ')"
  fi
}

legacy_ids=(bn254 bn254_field poseidon poseidon2 groth16 groth16_prover plonk_bn254 halo2_kzg halo2_ipa)
field_ids=(bn254_field poseidon poseidon2)

manifest_has_ids() {
  local manifest="$1"
  shift
  python3 - "$manifest" "$@" <<'PY'
import json
import pathlib
import sys

manifest = json.loads(pathlib.Path(sys.argv[1]).read_text(encoding="utf-8"))
archives = set(manifest.get("archives", {}))
missing = [item for item in sys.argv[2:] if item not in archives]
if missing:
    raise SystemExit(f"manifest missing required archive ids: {missing}")
PY
}

stage_bundle() {
  # <kind> <policy> <bundle-dir> <tarball-basename>
  local kind="$1"
  local policy="$2"
  local bundle_dir="$3"
  local expected_basename="$4"
  local profile="$kind"
  if [[ "$kind" == "bn254-legacy" ]]; then
    profile="legacy"
  elif [[ "$kind" == "bn254-field-only" ]]; then
    profile="field-only"
  fi
  local dist_root="$tmp/stage-$kind/dist"
  mkdir -p "$dist_root/linux-x86_64"
  cp -a "$bundle_dir" "$dist_root/linux-x86_64/release"
  RUSTCRYPTO_RELEASE_ASSET_KIND="$kind" \
    RUSTCRYPTO_RELEASE_PROFILE="$profile" \
    bash "$repo_root/ci/stage_rustcrypto_ffi_release.sh" \
      "$dist_root" linux-x86_64 "$version" "$policy" >/dev/null
  local tarball="$dist_root/$expected_basename"
  [[ -s "$tarball" ]] || fail "missing staged tarball: $tarball"
  [[ -s "$tarball.sha256" ]] || fail "missing staged checksum: $tarball.sha256"
  printf '%s\n' "$tarball"
}

echo "==> Building legacy opt-in bundle (full,bn254-legacy)"
(
  cd "$crate_dir"
  cargo build --locked --release --lib --no-default-features --features full,bn254-legacy
  staging="$cargo_target_dir/release/librust_crypto_ffi.a"
  [[ -s "$staging" ]] || {
    echo "missing legacy staging staticlib: $staging" >&2
    exit 1
  }
  rm -rf "$legacy_dir"
  python3 tools/build_archives.py \
    --target linux-x86_64 \
    --profile release \
    --staging "$staging" \
    --output "$legacy_dir" \
    --profile-label legacy
)
bash "$repo_root/ci/validate_rustcrypto_ffi_bundle.sh" \
  "$legacy_dir" linux-x86_64 "$version" legacy legacy
manifest_has_ids "$legacy_dir/manifest.json" "${legacy_ids[@]}"

legacy_expectations=(
  "bn254:rustcrypto_bn254_g1_"
  "bn254_field:rustcrypto_bn254_field_"
  "poseidon:rustcrypto_poseidon_bn254_"
  "poseidon2:rustcrypto_poseidon2_bn254_"
  "groth16:rustcrypto_groth16_bn254_verify"
  "groth16_prover:rustcrypto_groth16_bn254_prove"
  "plonk_bn254:rustcrypto_plonk_bn254_"
  "halo2_kzg:rustcrypto_halo2_kzg_bn254_"
  "halo2_ipa:rustcrypto_halo2_ipa_bn254_"
)
for entry in "${legacy_expectations[@]}"; do
  archive_id="${entry%%:*}"
  prefix="${entry#*:}"
  archive="$legacy_dir/librust_crypto_ffi_${archive_id}.a"
  [[ -s "$archive" ]] || fail "legacy archive missing: $archive"
  assert_has_symbol_prefix "$archive" "$prefix"
done
pass "legacy bundle contains all 9 BN254 archives and legacy symbols"

legacy_tar="$(stage_bundle bn254-legacy legacy "$legacy_dir" \
  "rustcrypto-ffi-bn254-legacy-v${version}-linux-x86_64.tar.gz")"
tar -tzf "$legacy_tar" > "$tmp/legacy-listing.txt"
for archive_id in "${legacy_ids[@]}"; do
  grep -Fqx "linux-x86_64/release/librust_crypto_ffi_${archive_id}.a" \
    "$tmp/legacy-listing.txt" || fail "legacy tarball missing archive $archive_id"
done
grep -Fqx "linux-x86_64/release/manifest.json" "$tmp/legacy-listing.txt" \
  || fail "legacy tarball missing manifest.json"
pass "legacy tarball staged with all 9 archives"

cat > "$tmp/legacy_consumer.nim" <<'NIM'
import std/strutils
import rustcrypto/algorithm/bn254

doAssert Bn254.isCanonicalFr(fromHexFr("00".repeat(32)))
doAssert Bn254.isCanonicalFr(fromHexFr("00".repeat(31) & "01"))
var g1: Bn254G1
var g2: Bn254G2
doAssert Bn254.isValidG1(g1)
doAssert Bn254.isValidG2(g2)
for index in 0 ..< g1.len:
  g1[index] = 0xff
doAssert not Bn254.isValidG1(g1)
echo "legacy-ok"
NIM

echo "==> Compiling/running Nim legacy opt-in consumer"
(
  cd "$repo_root"
  nim c --hints:off --warnings:off \
    -d:rustcryptoBn254Legacy \
    -d:rustCryptoProfile=legacy \
    --path:"$repo_root/src" \
    -o:"$tmp/legacy_consumer" "$tmp/legacy_consumer.nim"
)
legacy_output="$("$tmp/legacy_consumer")"
[[ "$legacy_output" == "legacy-ok" ]] \
  || fail "unexpected legacy consumer output: $legacy_output"
assert_has_symbol "$tmp/legacy_consumer" rustcrypto_bn254_g1_validate
assert_has_symbol "$tmp/legacy_consumer" rustcrypto_bn254_g2_validate
assert_has_symbol "$tmp/legacy_consumer" rustcrypto_bn254_field_fr_validate
pass "Nim consumer with -d:rustcryptoBn254Legacy links and validates BN254"

echo "==> Running Nim legacy curve KAT (test_bn254) under legacy profile"
(
  cd "$repo_root"
  nim c -r --hints:off --warnings:off \
    -d:rustcryptoBn254Legacy \
    -d:rustCryptoProfile=legacy \
    --path:"$repo_root/src" \
    "$repo_root/tests/algorithm/test_bn254.nim"
)
pass "legacy curve KAT passed under -d:rustcryptoBn254Legacy"

field_bundle_strictly_valid() {
  [[ -f "$field_dir/manifest.json" ]] || return 1
  bash "$repo_root/ci/validate_rustcrypto_ffi_bundle.sh" \
    "$field_dir" linux-x86_64 "$version" field-only field-only >/dev/null 2>&1 || return 1
  manifest_has_ids "$field_dir/manifest.json" "${field_ids[@]}" field_profile common \
    >/dev/null 2>&1 || return 1
  local required_id
  for required_id in bn254_field poseidon poseidon2 field_profile common; do
    [[ -s "$field_dir/librust_crypto_ffi_${required_id}.a" ]] || return 1
  done
  local forbidden_id
  for forbidden_id in bn254 groth16 groth16_prover plonk_bn254 halo2_kzg halo2_ipa; do
    [[ ! -e "$field_dir/librust_crypto_ffi_${forbidden_id}.a" ]] || return 1
  done
  return 0
}

if [[ "$reuse_field_only" == "1" ]]; then
  echo "==> Reusing strictly validated field-only opt-in bundle"
  if ! field_bundle_strictly_valid; then
    fail "RUSTCRYPTO_BN254_OPTIN_REUSE_FIELD_ONLY=1 but valid field-only bundle is missing or invalid: $field_dir"
  fi
else
  echo "==> Building field-only opt-in bundle (full,bn254-field-only)"
  field_dir_created=1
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
bash "$repo_root/ci/validate_rustcrypto_ffi_bundle.sh" \
  "$field_dir" linux-x86_64 "$version" field-only field-only
manifest_has_ids "$field_dir/manifest.json" "${field_ids[@]}" field_profile common

for archive_id in "${field_ids[@]}"; do
  [[ -s "$field_dir/librust_crypto_ffi_${archive_id}.a" ]] \
    || fail "field-only archive missing: $archive_id"
done
for archive_id in bn254 groth16 groth16_prover plonk_bn254 halo2_kzg halo2_ipa; do
  [[ ! -e "$field_dir/librust_crypto_ffi_${archive_id}.a" ]] \
    || fail "field-only bundle contains forbidden archive: $archive_id"
done
assert_has_symbol_prefix "$field_dir/librust_crypto_ffi_bn254_field.a" \
  "rustcrypto_bn254_field_"
assert_has_symbol "$field_dir/librust_crypto_ffi_field_profile.a" \
  rustcrypto_field_profile_validate
pass "field-only bundle contains only field/hash archives"

field_tar="$(stage_bundle bn254-field-only field-only "$field_dir" \
  "rustcrypto-ffi-bn254-field-only-v${version}-linux-x86_64.tar.gz")"
tar -tzf "$field_tar" > "$tmp/field-listing.txt"
for archive_id in bn254_field poseidon poseidon2 field_profile common; do
  grep -Fqx "linux-x86_64/release/librust_crypto_ffi_${archive_id}.a" \
    "$tmp/field-listing.txt" || fail "field-only tarball missing archive $archive_id"
done
for archive_id in bn254 groth16 groth16_prover plonk_bn254 halo2_kzg halo2_ipa; do
  if grep -Fqx "linux-x86_64/release/librust_crypto_ffi_${archive_id}.a" \
    "$tmp/field-listing.txt"; then
    fail "field-only tarball unexpectedly contains archive $archive_id"
  fi
done
pass "field-only tarball staged without curve/proof archives"

cat > "$tmp/field_consumer.nim" <<'NIM'
import std/strutils
import rustcrypto/algorithm/bn254_field
import rustcrypto/algorithm/field_profile
import rustcrypto/algorithm/poseidon2

let one = fromHexFr("00".repeat(31) & "01")
let two = fromHexFr("00".repeat(31) & "02")
let three = fromHexFr("00".repeat(31) & "03")
doAssert Bn254Field.isCanonicalFr(one)
let digest = Poseidon2Bn254.hash([one, two, three])
doAssert digest.frToHex ==
  "23864adb160dddf590f1d3303683ebcb914f828e2635f6e85a32f0a1aecd3dd8"
let zero: array[32, byte] = default(array[32, byte])
doAssert FieldProfile.validate(fpBn254FrLegacy, zero)
echo "field-ok"
NIM

echo "==> Compiling/running Nim field-only opt-in consumer"
(
  cd "$repo_root"
  nim c --hints:off --warnings:off \
    -d:rustcryptoBn254FieldOnly \
    -d:rustCryptoProfile=field-only \
    --path:"$repo_root/src" \
    -o:"$tmp/field_consumer" "$tmp/field_consumer.nim"
)
field_output="$("$tmp/field_consumer")"
[[ "$field_output" == "field-ok" ]] \
  || fail "unexpected field-only consumer output: $field_output"
assert_has_symbol "$tmp/field_consumer" rustcrypto_bn254_field_fr_validate
assert_has_symbol "$tmp/field_consumer" rustcrypto_poseidon2_bn254_hash
assert_has_symbol "$tmp/field_consumer" rustcrypto_field_profile_validate
assert_no_symbol_prefix "$tmp/field_consumer" "rustcrypto_bn254_g1_"
assert_no_symbol_prefix "$tmp/field_consumer" "rustcrypto_bn254_g2_"
assert_no_symbol_prefix "$tmp/field_consumer" "rustcrypto_groth16_"
assert_no_symbol_prefix "$tmp/field_consumer" "rustcrypto_halo2_"
assert_no_symbol_prefix "$tmp/field_consumer" "rustcrypto_plonk_"
pass "Nim consumer with -d:rustcryptoBn254FieldOnly links without curve/proof roots"

echo "BN254 opt-in gate passed"
