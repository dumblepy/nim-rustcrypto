#!/usr/bin/env bash
# Compile the external AIR registry into a real module Worker and cross-check
# generated proofs with the native verifier. Artifacts contain public data only.
set -euo pipefail

repo="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
artifact_dir="${1:-$(mktemp -d)}"
mkdir -p "$artifact_dir"
artifact_dir="$(cd "$artifact_dir" && pwd)"

cargo_target="${CARGO_TARGET_DIR:-$repo/rustcrypto-ffi/target}"
mkdir -p "$cargo_target"
export CARGO_TARGET_DIR="$(cd "$cargo_target" && pwd)"
manifest="$repo/examples/plonky3-external-air-wasm/Cargo.toml"
web="$repo/web/plonky3-external-air"
package=plonky3_external_air_wasm

if [[ "$(wasm-bindgen --version)" != "wasm-bindgen 0.2.129" ]]; then
  echo "wasm-bindgen-cli 0.2.129 is required" >&2
  exit 1
fi
# 0.2.129 supports dropping the non-functional `name`/`producers` custom
# sections.  Detect support instead of assuming it so an older CLI (which the
# version check above already rejects) cannot turn this into a hard failure.
bindgen_section_flags=()
if wasm-bindgen --help 2>&1 | grep -q -- '--remove-name-section'; then
  bindgen_section_flags=(--remove-name-section --remove-producers-section)
fi
if [[ ! -f "$repo/web/groth16-prover/node_modules/playwright/index.mjs" ]]; then
  echo "Install the existing Playwright dependency in web/groth16-prover using npm ci" >&2
  exit 1
fi

cd "$repo/rustcrypto-ffi"
wasm="$CARGO_TARGET_DIR/wasm32-unknown-unknown/release/$package.wasm"
cargo build --locked --release --manifest-path "$manifest" --target wasm32-unknown-unknown --features test-fixtures
wasm-bindgen --target web --out-dir "$artifact_dir/test-pkg" \
  "${bindgen_section_flags[@]}" "$wasm"
node "$web/smoke.mjs" "$artifact_dir"
cargo run --locked --release --manifest-path "$manifest" --example verify -- "$artifact_dir/fixtures"

# WASI runtime cross-verify with the same fixed air/revision whitelist. The
# Node WASI runner passes the `<case>-proof.bin` artifact from the Browser
# smoke; the verifier derives `<case>-expected.bin` / `-wrong.bin` /
# `-manifest.bin` from that file name (the `.proof` / `.public` naming used by
# `cargo run --example fixtures` is also accepted).
echo "==> wasm32-wasip1 verifier (AIR 6/8/9)"
cargo build --locked --release --manifest-path "$manifest" --target wasm32-wasip1 --example verify
wasi_wasm="$CARGO_TARGET_DIR/wasm32-wasip1/release/examples/verify.wasm"
test -s "$wasi_wasm"
wasi_log="$artifact_dir/wasi-verify.txt"
: > "$wasi_log"
for case in spend_u128 spend_u128_prf prf_unit; do
  test -s "$artifact_dir/fixtures/$case-proof.bin"
  test -s "$artifact_dir/fixtures/$case-expected.bin"
  node "$repo/ci/plonky3_wasi_smoke.mjs" \
    "$wasi_wasm" "$artifact_dir/fixtures/$case-proof.bin" | tee -a "$wasi_log"
  grep -q "^wasi $case: PASS " "$wasi_log"
done

cargo build --locked --release --manifest-path "$manifest" --target wasm32-unknown-unknown
runtime="$artifact_dir/runtime"
mkdir -p "$runtime/pkg"
# Measure the current wasm-bindgen output first so the report shows exactly
# what removing the `name`/`producers` sections saved.  The baseline package is
# only a size reference and is deleted afterwards.
baseline="$artifact_dir/runtime-baseline"
wasm-bindgen --target web --out-dir "$baseline/pkg" "$wasm"
baseline_wasm="$baseline/pkg/${package}_bg.wasm"
baseline_size="$(wc -c < "$baseline_wasm" | tr -d '[:space:]')"
wasm-bindgen --target web --out-dir "$runtime/pkg" \
  "${bindgen_section_flags[@]}" "$wasm"
runtime_wasm="$runtime/pkg/${package}_bg.wasm"
runtime_size="$(wc -c < "$runtime_wasm" | tr -d '[:space:]')"
wasm_delta=$((runtime_size - baseline_size))
rm -rf "$baseline"
cp "$web/client.mjs" "$web/worker.mjs" "$runtime/"
if grep -qE 'export function (fixture|.*seed)' "$runtime/pkg/$package.d.ts"; then
  echo "Unexpected fixture or seed API in the runtime package" >&2
  exit 1
fi
(
  cd "$runtime"
  sha256sum client.mjs worker.mjs pkg/*
) | tee "$artifact_dir/runtime-sha256.txt"
{
  rustc --version
  node --version
  wasm-bindgen --version
  uname -sm
  echo "wasm_section_removal_flags=${bindgen_section_flags[*]:-none}"
  echo "runtime_wasm_size_bytes=$runtime_size"
  echo "runtime_wasm_size_before_section_removal_bytes=$baseline_size"
  echo "runtime_wasm_size_delta_bytes=$wasm_delta"
  wc -c "$runtime/pkg/${package}_bg.wasm"
} > "$artifact_dir/environment.txt"
echo "Plonky3 external AIR Worker artifacts: $artifact_dir"
echo "runtime wasm: $runtime_size bytes (before section removal: $baseline_size, delta: $wasm_delta)"
