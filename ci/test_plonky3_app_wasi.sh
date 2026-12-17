#!/usr/bin/env bash
# Plonky3 application profile WASI functional gate.
#
# Standalone default: generates the shared application fixtures, builds the
# wasm32-wasip1 prover and verify-only application bundles, records their
# prepared-bundle identities, and runs the same Nim suites (plus the real AIR
# 6/8/9 prove/verify smoke) under Wasmer with a minimal preopen.
#
# Reuse mode (RUSTCRYPTO_REUSE_PREPARED_BUNDLES=1): skips bundle builds and
# fixture generation; requires the orchestrator-prepared wasm32-wasip1
# prover/verify-only bundles with strict identity validation and shared
# fixtures/witnesses via RUSTCRYPTO_PLONKY3_SHARED_FIXTURES and
# RUSTCRYPTO_PLONKY3_SHARED_WITNESSES.  Shared fixtures are copied into a
# private writable preopen directory, never mutated in place.
set -euo pipefail

repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$repo_root"

# shellcheck source=ci/lib/shared_archive_lock.sh
source "$repo_root/ci/lib/shared_archive_lock.sh"
reuse_prepared="${RUSTCRYPTO_REUSE_PREPARED_BUNDLES:-0}"
case "$reuse_prepared" in
  0|1) ;;
  *)
    echo "test_plonky3_app_wasi: RUSTCRYPTO_REUSE_PREPARED_BUNDLES must be 0 or 1" >&2
    exit 1
    ;;
esac
prepared_helper="$repo_root/ci/lib/prepared_bundle.py"
[[ -f "$prepared_helper" ]] || {
  echo "test_plonky3_app_wasi: missing prepared bundle helper: $prepared_helper" >&2
  exit 1
}

temp_base="${TMPDIR:-/tmp/opencode}"
mkdir -p "$temp_base"
work_root="$(mktemp -d "$temp_base/rustcrypto-plonky3-app-wasi.XXXXXX")"
cleanup() {
  local status=$?
  if ! rm -rf -- "$work_root"; then
    echo "test_plonky3_app_wasi: ERROR: failed to remove workspace: $work_root" >&2
    if [[ "$status" -eq 0 ]]; then status=1; fi
  fi
  if ! shared_archive_lock_release; then
    if [[ "$status" -eq 0 ]]; then status=1; fi
  fi
  exit "$status"
}
trap cleanup EXIT

# Hold/reuse the shared archive workspace lock across bundle preparation,
# identity verification and all WASI consumer suites.
if ! shared_archive_lock_acquire "$repo_root"; then
  echo "test_plonky3_app_wasi: ERROR: failed to acquire shared archive lock" >&2
  exit 1
fi

fixtures="$work_root/fixtures"
witnesses="$work_root/witnesses"
combined="$work_root/combined"
mkdir -p "$fixtures" "$witnesses" "$combined"

if [[ "$reuse_prepared" == "1" ]]; then
  shared_fixtures="${RUSTCRYPTO_PLONKY3_SHARED_FIXTURES:-}"
  shared_witnesses="${RUSTCRYPTO_PLONKY3_SHARED_WITNESSES:-}"
  [[ -n "$shared_fixtures" && -d "$shared_fixtures" ]] || {
    echo "test_plonky3_app_wasi: RUSTCRYPTO_PLONKY3_SHARED_FIXTURES is required for reuse mode" >&2
    exit 1
  }
  [[ -n "$shared_witnesses" && -d "$shared_witnesses" ]] || {
    echo "test_plonky3_app_wasi: RUSTCRYPTO_PLONKY3_SHARED_WITNESSES is required for reuse mode" >&2
    exit 1
  }
  echo "==> reusing shared Plonky3 application fixtures"
  cp -R "$shared_fixtures"/. "$fixtures"/
  cp -R "$shared_witnesses"/. "$witnesses"/
else
  echo "==> generating Plonky3 application fixtures"
  (
    cd "$repo_root/rustcrypto-ffi"
    cargo run --locked --release \
      --manifest-path "$repo_root/examples/plonky3-external-air/Cargo.toml" \
      --example fixtures -- "$fixtures" "$witnesses"
  )
fi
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

verify_plonky3_identity() {
  local label="$1" features="$2"
  python3 "$prepared_helper" verify \
    --repo-root "$repo_root" --resolve-bundle \
    --target wasm32-wasip1 --profile release --profile-label "$label" \
    --features "$features" --policy any
}

if [[ "$reuse_prepared" == "1" ]]; then
  echo "==> reusing prepared wasm32-wasip1 Plonky3 application bundles"
  verify_plonky3_identity plonky3-app ""
  verify_plonky3_identity plonky3-app-verify-only "verify-only"
  export RUSTCRYPTO_REQUIRE_PREPARED_IDENTITY=1
else
  echo "==> building wasm32-wasip1 Plonky3 application bundles"
  for label in plonky3-app plonky3-app-verify-only; do
    identity_path="$(
      python3 "$prepared_helper" identity-path --repo-root "$repo_root" \
        --target wasm32-wasip1 --profile-label "$label"
    )"
    rm -f "$identity_path"
  done
  bash "$repo_root/ci/build_plonky3_application_bundle.sh" wasm32-wasip1 prover
  bash "$repo_root/ci/build_plonky3_application_bundle.sh" wasm32-wasip1 verify-only
  python3 "$prepared_helper" record \
    --repo-root "$repo_root" \
    --bundle "$repo_root/rustcrypto-ffi/dist/wasm32-wasip1/plonky3-app" \
    --target wasm32-wasip1 --profile release --profile-label plonky3-app \
    --features "" --policy any
  python3 "$prepared_helper" record \
    --repo-root "$repo_root" \
    --bundle "$repo_root/rustcrypto-ffi/dist/wasm32-wasip1/plonky3-app-verify-only" \
    --target wasm32-wasip1 --profile release --profile-label plonky3-app-verify-only \
    --features verify-only --policy any
  export RUSTCRYPTO_REQUIRE_PREPARED_IDENTITY=1
fi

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
  --features verify-only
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
