#!/usr/bin/env bash
# Experimental Groth16/BLS12-381 web + WASI + ICP smoke for the canonical v2
# profile (`RCCIRB2` circuit, `RCG16B2K` proving key, `RCG16B2P` proof,
# `RCG16B2V` verifying key).
#
# This is the canonical-profile companion to ci/test_groth16_web.sh. It does
# not replace or modify the legacy Groth16/BN254 script or adapter. Deleted
# revision-1 data (`RCCIRB1`, `RCG16B1*`, codec version 1) is rejected
# fail-closed; this script assumes and checks the v2 profile only.
#
# Requirements:
#   - wasm-bindgen-cli 0.2.129
#   - Node >= 22
#   - wasm32-unknown-unknown and wasm32-wasip1 targets
#   - optional: Playwright/Chromium for the Browser Worker smoke
#   - optional: @dfinity/pic for the local PocketIC smoke
#
# Missing build artifacts are fatal (fail closed). Missing optional browser or
# ICP dependencies are reported as NOT MEASURED with a reason; no browser or ICP
# result is claimed unless it actually ran.
set -euo pipefail

repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
artifacts="$(mktemp -d)"
echo "Experimental Groth16/BLS12-381 artifacts: $artifacts"
echo "NOT PRODUCTION: development fixed-seed fixture and local PocketIC only."

cd "$repo_root/rustcrypto-ffi"
cargo_target_dir="${CARGO_TARGET_DIR:-$repo_root/rustcrypto-ffi/target}"
mkdir -p "$cargo_target_dir"
export CARGO_TARGET_DIR="$(cd "$cargo_target_dir" && pwd)"

if [[ "${ZKP_RUST_WASM_TARGETS_INSTALLED:-0}" != "1" ]]; then
  rustup target add wasm32-unknown-unknown wasm32-wasip1
fi

require_file() {
  if [[ ! -s "$1" ]]; then
    echo "missing artifact: $1" >&2
    exit 1
  fi
}

# 1. Committed-fixture generator (verify/keygen example owned by the core crate).
cargo run --locked --release --no-default-features \
  --features groth16-bls12381-prover --example groth16_bls12381_fixture -- \
  "$artifacts/fixture.hex"
require_file "$artifacts/fixture.hex"

# The fixture must carry the canonical v2 profile line. Anything else is a
# stale v1 artifact and is rejected instead of being silently re-labelled.
grep -Fxq 'PROFILE=groth16-bls12381-rccirb2-rcg16b2' "$artifacts/fixture.hex" || {
  echo "fixture does not carry PROFILE=groth16-bls12381-rccirb2-rcg16b2 (v1 data is rejected)" >&2
  exit 1
}

# 2. Materialize fixture bytes and regenerate the test-only proving key. The
#    helper asserts that the regenerated VK matches the committed fixture VK.
cargo run --locked --release \
  --manifest-path ../web/groth16-bls12381-prover/Cargo.toml \
  --example fixture_keygen -- "$artifacts/fixture.hex" "$artifacts"
for name in circuit.bin proving-key.bin verifying-key.bin proof.bin public-inputs.bin; do
  require_file "$artifacts/$name"
done

# 3. WASI verify-only binary, with the fixture VK pinned at build time.
GROTH16_BLS12381_APPROVED_VK="$artifacts/verifying-key.bin" \
  cargo build --locked --release \
  --manifest-path ../examples/groth16-bls12381-ic-verifier/Cargo.toml \
  --target wasm32-wasip1 --bin groth16_bls12381_verify_stdin
wasi_verifier="$CARGO_TARGET_DIR/wasm32-wasip1/release/groth16_bls12381_verify_stdin.wasm"
require_file "$wasi_verifier"

# 4. ICP canister (verify-only). Same pinned VK, no prover/setup root.
GROTH16_BLS12381_APPROVED_VK="$artifacts/verifying-key.bin" \
  cargo build --locked --release \
  --manifest-path ../examples/groth16-bls12381-ic-verifier/Cargo.toml \
  --target wasm32-unknown-unknown --lib
ic_verifier="$CARGO_TARGET_DIR/wasm32-unknown-unknown/release/groth16_bls12381_ic_verifier.wasm"
require_file "$ic_verifier"

# 5. Browser/Node wasm prover + wasm-bindgen output.
cargo build --locked --release \
  --manifest-path ../web/groth16-bls12381-prover/Cargo.toml \
  --target wasm32-unknown-unknown
wasm-bindgen "$CARGO_TARGET_DIR/wasm32-unknown-unknown/release/groth16_bls12381_browser.wasm" \
  --target web --out-dir ../web/groth16-bls12381-prover/pkg
for name in groth16_bls12381_browser.js groth16_bls12381_browser_bg.wasm; do
  require_file "$repo_root/web/groth16-bls12381-prover/pkg/$name"
done

cd "$repo_root/web/groth16-bls12381-prover"

# 6. Node WASM smoke (no Playwright needed).
node node-smoke.cjs "$artifacts" "$wasi_verifier" "$artifacts/fixture.hex"

# 7. Optional browser Worker smoke. Install deps only when the caller has not
#    already provisioned them.
deps_ready=0
if [[ "${BLS12381_BROWSER_DEPS_INSTALLED:-0}" == "1" ]]; then
  deps_ready=1
elif [[ -d node_modules/playwright && -d node_modules/@dfinity/pic ]]; then
  deps_ready=1
else
  if [[ -f package-lock.json ]]; then
    npm_install=(npm ci --no-audit --no-fund)
  else
    npm_install=(npm install --no-audit --no-fund)
  fi
  if "${npm_install[@]}"; then
    deps_ready=1
  else
    echo "NOT MEASURED: browser/ICP smoke because npm install failed (no network or npm cache)." >&2
  fi
fi

browser_ready=0
if [[ "$deps_ready" == "1" ]] && node -e "require('playwright')" >/dev/null 2>&1; then
  if [[ "${BLS12381_BROWSER_DEPS_INSTALLED:-0}" != "1" ]]; then
    if ! npx playwright install chromium; then
      echo "NOT MEASURED: browser Worker smoke because Playwright Chromium install failed." >&2
    else
      browser_ready=1
    fi
  else
    browser_ready=1
  fi
fi

if [[ "$browser_ready" == "1" ]]; then
  node smoke.mjs "$artifacts" "$wasi_verifier" "$artifacts/browser-measurements.json"
else
  echo "NOT MEASURED: browser Worker smoke. Reason: Playwright/Chromium unavailable or BLS12381_BROWSER_DEPS_INSTALLED was not provisioned. Node WASM smoke above is not a browser run." >&2
fi

# 8. Optional local PocketIC smoke.
if [[ "$deps_ready" == "1" ]] && node -e "require('@dfinity/pic')" >/dev/null 2>&1; then
  node ic-smoke.cjs "$artifacts" "$ic_verifier"
else
  echo "NOT MEASURED: ICP canister smoke. Reason: @dfinity/pic is unavailable. The canister was built but not executed." >&2
fi

echo "Development artifacts and measurements: $artifacts"
