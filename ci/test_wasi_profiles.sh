#!/usr/bin/env bash
# S2 full functional suites and proof interop (all required profiles).
# Shared by pull-request and release CI; no alternative or optional runtime.
#
# Each wasm32-wasip1 bundle is built/split/validated ONCE, recording a
# prepared-bundle identity sidecar outside the bundle.  Every suite, interop
# driver, and fixture consumer then reuses those prepared bundles with strict
# identity validation (no duplicate build/split for the same target/profile).
set -euo pipefail
repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$repo_root"

# shellcheck source=ci/lib/shared_archive_lock.sh
source "$repo_root/ci/lib/shared_archive_lock.sh"
prepared_helper="$repo_root/ci/lib/prepared_bundle.py"
[[ -f "$prepared_helper" ]] || {
  echo "test_wasi_profiles: ERROR: missing prepared bundle helper: $prepared_helper" >&2
  exit 1
}

temp_base="${TMPDIR:-/tmp/opencode}"
mkdir -p "$temp_base"
work_root="$(mktemp -d "$temp_base/rustcrypto-wasi-profiles.XXXXXX")"
cleanup() {
  local status=$?
  if ! rm -rf -- "$work_root"; then
    echo "test_wasi_profiles: ERROR: failed to remove workspace: $work_root" >&2
    if [[ "$status" -eq 0 ]]; then status=1; fi
  fi
  if ! shared_archive_lock_release; then
    if [[ "$status" -eq 0 ]]; then status=1; fi
  fi
  exit "$status"
}
trap cleanup EXIT

# Hold the shared archive workspace lock from the first bundle preparation
# through all reuse/prepared-identity/interop/WASI consumer phases.
if ! shared_archive_lock_acquire "$repo_root"; then
  echo "test_wasi_profiles: ERROR: failed to acquire shared archive lock" >&2
  exit 1
fi

build_wasm_bundle() {
  local label="$1" features="$2" policy="$3"
  local args=(
    --target wasm32-wasip1
    --profile release
    --profile-label "$label"
    --policy "$policy"
  )
  if [[ -n "$features" ]]; then
    args+=(--features "$features")
  fi
  echo "==> preparing wasm32-wasip1 bundle (profile=$label policy=$policy)"
  bash ci/build_test_archives.sh "${args[@]}"
}

record_plonky3_bundle_identity() {
  local label="$1" features="$2"
  python3 "$prepared_helper" record \
    --repo-root "$repo_root" \
    --bundle "$repo_root/rustcrypto-ffi/dist/wasm32-wasip1/$label" \
    --target wasm32-wasip1 \
    --profile release \
    --profile-label "$label" \
    --features "$features" \
    --policy any
}

echo '==> Prepare standard release wasm32-wasip1 bundle (algorithm + roots)'
build_wasm_bundle release "" standard

echo '==> Prepare opt-in BN254 field-only wasm32-wasip1 bundle'
build_wasm_bundle field-only "full,bn254-field-only" field-only

echo '==> Prepare opt-in Groth16/BLS12-381 verifier wasm32-wasip1 bundle'
build_wasm_bundle bls-verifier "full,groth16-bls12381" any

echo '==> Prepare opt-in BN254 legacy wasm32-wasip1 bundle'
build_wasm_bundle legacy "full,bn254-legacy" legacy

echo '==> Prepare opt-in Zakura wasm32-wasip1 bundle'
build_wasm_bundle zakura "full,zakura" any

echo '==> Prepare opt-in Zakura verify-only wasm32-wasip1 bundle'
build_wasm_bundle zakura-verify-only "full,zakura-verify-only" any

echo '==> Prepare opt-in Groth16/BLS12-381 prover wasm32-wasip1 bundle'
build_wasm_bundle bls-prover "full,groth16-bls12381-prover" any

echo '==> Prepare opt-in Bulletproofs R1CS wasm32-wasip1 bundle'
build_wasm_bundle bulletproofs_r1cs "full,bulletproofs-r1cs-poc" any

echo '==> Prepare wasm32-wasip1 Plonky3 application prover/verify-only bundles'
for plonky3_label in plonky3-app plonky3-app-verify-only; do
  identity_path="$(
    python3 "$prepared_helper" identity-path --repo-root "$repo_root" \
      --target wasm32-wasip1 --profile-label "$plonky3_label"
  )"
  rm -f "$identity_path"
done
bash ci/build_plonky3_application_bundle.sh wasm32-wasip1 prover
record_plonky3_bundle_identity plonky3-app ""
bash ci/build_plonky3_application_bundle.sh wasm32-wasip1 verify-only
record_plonky3_bundle_identity plonky3-app-verify-only "verify-only"

# Generate shared fixtures ONCE for the interop exchange and the standalone
# Plonky3/Bulletproofs WASI gates.  Consumers only read/copy these fixtures;
# proof exchange directories remain fresh per run.
plonky3_fixtures="$work_root/plonky3/fixtures"
plonky3_witnesses="$work_root/plonky3/witnesses"
mkdir -p "$plonky3_fixtures" "$plonky3_witnesses"
echo '==> Generate shared Plonky3 application fixtures (once)'
(
  cd "$repo_root/rustcrypto-ffi"
  cargo run --locked --release \
    --manifest-path "$repo_root/examples/plonky3-external-air/Cargo.toml" \
    --example fixtures -- "$plonky3_fixtures" "$plonky3_witnesses"
)
for required in deposit.proof deposit.public spend.proof spend.public \
  deposit_v2.proof deposit_v2.public spend_v2.proof spend_v2.public \
  spend_u128.public spend_u128_prf.public prf_unit.public \
  spend_u128.witness spend_u128_prf.witness prf_unit.witness; do
  if [[ ! -s "$plonky3_fixtures/$required" && ! -s "$plonky3_witnesses/$required" ]]; then
    echo "test_wasi_profiles: missing shared Plonky3 fixture $required" >&2
    exit 1
  fi
done

bulletproofs_fixtures="$work_root/bulletproofs/fixtures"
mkdir -p "$bulletproofs_fixtures"
crate_dir="$repo_root/rustcrypto-ffi"
cargo_target_dir="${CARGO_TARGET_DIR:-$crate_dir/target}"
mkdir -p "$cargo_target_dir"
cargo_target_dir="$(cd "$cargo_target_dir" && pwd)"
echo '==> Generate shared Bulletproofs R1CS fixtures (once)'
(
  cd "$crate_dir"
  CARGO_TARGET_DIR="$cargo_target_dir" cargo build --locked --release \
    --features bulletproofs-r1cs-poc --lib --example bulletproofs_r1cs_interop
)
bulletproofs_interop="$cargo_target_dir/release/examples/bulletproofs_r1cs_interop"
[[ -x "$bulletproofs_interop" ]] || {
  echo "test_wasi_profiles: missing $bulletproofs_interop" >&2
  exit 1
}
"$bulletproofs_interop" fixture "$bulletproofs_fixtures"
for required in circuit.bin public.bin witness.bin context.bin native.bin \
  range128.bin inspect.bin; do
  [[ -s "$bulletproofs_fixtures/$required" ]] || {
    echo "test_wasi_profiles: missing shared Bulletproofs fixture $required" >&2
    exit 1
  }
done

export RUSTCRYPTO_REQUIRE_PREPARED_IDENTITY=1
export RUSTCRYPTO_REUSE_PREPARED_BUNDLES=1
export PROOF_INTEROP_REUSE_PREPARED=1
export RUSTCRYPTO_PLONKY3_SHARED_FIXTURES="$plonky3_fixtures"
export RUSTCRYPTO_PLONKY3_SHARED_WITNESSES="$plonky3_witnesses"
export RUSTCRYPTO_BULLETPROOFS_SHARED_FIXTURES="$bulletproofs_fixtures"

echo '==> Validate and run shared Nim suite on Wasmer (algorithm)'
bash ci/test_wasi.sh --suite algorithm --no-prepare-archives

echo '==> Validate and run root module suite on Wasmer (roots)'
bash ci/test_wasi.sh --suite roots --no-prepare-archives

echo '==> Run opt-in BN254 field-only WASI suite'
bash ci/test_wasi.sh --source tests/wasi/bn254_field_suite.nim \
  --features full,bn254-field-only --profile-label field-only \
  --policy field-only --nim-define rustcryptoBn254FieldOnly \
  --no-prepare-archives

echo '==> Run opt-in Groth16/BLS12-381 verifier WASI suite'
bash ci/test_wasi.sh --source tests/wasi/groth16_bls12381_suite.nim \
  --features full,groth16-bls12381 --profile-label bls-verifier \
  --policy any --no-prepare-archives

echo '==> Run opt-in BN254 legacy WASI suite'
bash ci/test_wasi.sh --source tests/wasi/bn254_legacy_suite.nim \
  --features full,bn254-legacy --profile-label legacy \
  --policy legacy --nim-define rustcryptoBn254Legacy \
  --no-prepare-archives

echo '==> Run opt-in Zakura WASI suite'
bash ci/test_wasi.sh --source tests/wasi/zakura_suite.nim \
  --features full,zakura --profile-label zakura \
  --policy any --nim-define rustcryptoZakura \
  --no-prepare-archives

echo '==> Run opt-in Zakura verify-only WASI suite'
bash ci/test_wasi.sh --source tests/wasi/zakura_verifyonly_suite.nim \
  --features full,zakura-verify-only --profile-label zakura-verify-only \
  --policy any --nim-define rustcryptoZakura --timeout 600 \
  --require-symbol rustcrypto_zakura_verify \
  --require-symbol rustcrypto_zakura_verify_pinned \
  --require-symbol rustcrypto_zakura_prepare \
  --require-symbol rustcrypto_zakura_encode_instances \
  --no-prepare-archives

echo '==> Run opt-in Groth16/BLS12-381 prover WASI suite'
bash ci/test_wasi.sh --source tests/wasi/groth16_bls12381_prover_suite.nim \
  --features full,groth16-bls12381-prover --profile-label bls-prover \
  --policy any --timeout 600 --no-prepare-archives

echo '==> Run Native/WASI proof interop exchange (all implemented profiles)'
bash ci/test_proof_interop.sh --profile all

echo '==> Run opt-in Plonky3 application WASI gate'
bash ci/test_plonky3_app_wasi.sh

echo '==> Run opt-in Bulletproofs R1CS WASI gate'
bash ci/test_bulletproofs_wasi.sh

echo '==> Run consumer-owned Zakura external circuits Native/WASI gate'
bash ci/test_zakura_external_nim.sh --reuse-prepared

# The external verify-only resolver also checks the prover archive identity,
# so run it after the external prover consumer has built both staticlibs.
echo '==> Run external Zakura verify-only Native/WASI consumer and Bare link closure (T16)'
bash ci/test_zakura_external_verifyonly.sh

# T15 includes exact Native and WASI fault-test inventories and all six
# product archive scans. It requires the pinned SDK and Wasmer supplied by S2.
# Run after other prepared-bundle consumers; it uses private split outputs.
echo '==> Run Zakura Native/WASI entropy failure and product isolation (T15)'
bash ci/test_zakura_entropy_fault.sh
