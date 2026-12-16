#!/usr/bin/env bash
# Plonky3 application profile WASI functional gate.
#
# Generates the shared application fixtures, builds the wasm32-wasip1 prover
# and verify-only application bundles, and runs the same Nim suites (plus the
# real AIR 6/8/9 prove/verify smoke) under Wasmer with a minimal preopen.
set -euo pipefail

repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$repo_root"

temp_base="${TMPDIR:-/tmp/opencode}"
mkdir -p "$temp_base"
work_root="$(mktemp -d "$temp_base/rustcrypto-plonky3-app-wasi.XXXXXX")"
cleanup() {
  local status=$?
  rm -rf "$work_root"
  exit "$status"
}
trap cleanup EXIT

fixtures="$work_root/fixtures"
witnesses="$work_root/witnesses"
combined="$work_root/combined"
mkdir -p "$fixtures" "$witnesses" "$combined"

echo "==> generating Plonky3 application fixtures"
(
  cd "$repo_root/rustcrypto-ffi"
  cargo run --locked --release \
    --manifest-path "$repo_root/examples/plonky3-external-air/Cargo.toml" \
    --example fixtures -- "$fixtures" "$witnesses"
)
cp "$fixtures"/* "$combined"/
cp "$witnesses"/* "$combined"/
for required in deposit.proof deposit.public spend.proof spend.public \
  deposit_v2.proof deposit_v2.public spend_v2.proof spend_v2.public \
  spend_u128.public spend_u128_prf.public prf_unit.public \
  spend_u128.witness spend_u128_prf.witness prf_unit.witness; do
  [[ -s "$combined/$required" ]] || {
    echo "test_plonky3_app_wasi: missing fixture $required" >&2
    exit 1
  }
done

echo "==> building wasm32-wasip1 Plonky3 application bundles"
bash "$repo_root/ci/build_plonky3_application_bundle.sh" wasm32-wasip1 prover
bash "$repo_root/ci/build_plonky3_application_bundle.sh" wasm32-wasip1 verify-only

export WASI_PREOPEN="$combined:/wasi/plonky3"
common_args=(
  --no-prepare-archives
  --env PLONKY3_APP_FIXTURES=/wasi/plonky3
)
prover_args=(
  --profile-label plonky3-app
  --policy any
  "${common_args[@]}"
)
verify_only_args=(
  --profile-label plonky3-app-verify-only
  --policy any
  "${common_args[@]}"
)

for suite in \
  tests/wasi/plonky3_app_suite.nim \
  tests/wasi/plonky3_app_typed_suite.nim \
  tests/wasi/plonky3_app_provider_suite.nim \
  tests/wasi/plonky3_app_coexistence_suite.nim; do
  bash "$repo_root/ci/test_wasi.sh" --source "$suite" "${prover_args[@]}"
done
bash "$repo_root/ci/test_wasi.sh" \
  --source tests/wasi/plonky3_app_verify_only_suite.nim "${verify_only_args[@]}"
bash "$repo_root/ci/test_wasi.sh" \
  --source examples/plonky3-external-air/nim/air_prf_smoke.nim \
  --env PLONKY3_APP_WITNESSES=/wasi/plonky3 \
  --require-symbol rustcrypto_plonky3_app_prove \
  --require-symbol rustcrypto_plonky3_app_verify \
  "${prover_args[@]}" --timeout 300

echo "PASS Plonky3 application WASI gate"
