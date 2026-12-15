#!/usr/bin/env bash
# Poseidon1/BN254 wasm runtime KAT (wasm32-wasip1 and wasm32-unknown-unknown).
#
# Reuses the same staticlib/example pattern as ci/test_poseidon2_wasm.sh:
# native smoke, Node WASI, and a plain WebAssembly instance. This covers the
# legacy Circom/light-poseidon profile on both wasm targets without changing
# the existing Poseidon2 gate.
#
# Usage: bash ci/test_poseidon1_wasm.sh [artifact-dir]
set -euo pipefail

repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
artifacts="${1:-$(mktemp -d)}"
mkdir -p "$artifacts"
artifacts="$(cd "$artifacts" && pwd)"
echo "Poseidon1 wasm artifacts: $artifacts"

cd "$repo_root/rustcrypto-ffi"
export CARGO_TARGET_DIR="${CARGO_TARGET_DIR:-$repo_root/rustcrypto-ffi/target}"
mkdir -p "$CARGO_TARGET_DIR"
export CARGO_TARGET_DIR="$(cd "$CARGO_TARGET_DIR" && pwd)"

if [[ "${POSEIDON1_RUST_WASM_TARGETS_INSTALLED:-0}" != "1" ]]; then
  rustup target add wasm32-unknown-unknown wasm32-wasip1
fi

echo "==> Native smoke"
# `poseidon1_smoke` declares `required-features = ["bn254-field-only"]` because
# the native hash needs only the field/hash capability, not the proof stack.
# Keep the default (`full`) feature set and add that capability explicitly.
cargo run --locked --release --features bn254-field-only --example poseidon1_smoke

echo "==> wasm smoke (wasm32-wasip1 via Node WASI)"
cargo build --locked --release --features bn254-field-only \
  --example poseidon1_smoke --target wasm32-wasip1
node "$repo_root/ci/poseidon2_wasm_smoke.mjs" \
  "$CARGO_TARGET_DIR/wasm32-wasip1/release/examples/poseidon1_smoke.wasm" \
  poseidon1_smoke

echo "==> wasm smoke (field-only, wasm32-wasip1 via Node WASI)"
cargo build --locked --release --no-default-features --features bn254-field-only \
  --example poseidon1_smoke --target wasm32-wasip1
node "$repo_root/ci/poseidon2_wasm_smoke.mjs" \
  "$CARGO_TARGET_DIR/wasm32-wasip1/release/examples/poseidon1_smoke.wasm" \
  poseidon1_smoke

echo "==> wasm smoke (wasm32-unknown-unknown cdylib via WebAssembly)"
cargo build --locked --release --lib --features bn254-field-only --target wasm32-unknown-unknown
web_wasm="$artifacts/poseidon1_web.wasm"
rustc --edition 2024 --crate-type cdylib \
  --target wasm32-unknown-unknown \
  -C opt-level=3 -C strip=symbols \
  -L "$CARGO_TARGET_DIR/wasm32-unknown-unknown/release" \
  -l static=rust_crypto_ffi \
  examples/poseidon1_web.rs \
  -o "$web_wasm"
node "$repo_root/ci/poseidon2_wasm_smoke.mjs" "$web_wasm" poseidon1_smoke

echo "Poseidon1 wasm checks passed"
