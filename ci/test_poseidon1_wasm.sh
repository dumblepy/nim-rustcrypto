#!/usr/bin/env bash
# Poseidon1/BN254 native smoke and wasm build checks.
#
# Reuses the same staticlib/example pattern as ci/test_poseidon2_wasm.sh.
# Builds the wasm32-wasip1 example and wasm32-unknown-unknown library as build
# verification; runtime execution belongs to the shared Nim WASI suite.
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

echo "==> wasm32-wasip1 build (full features)"
cargo build --locked --release --features bn254-field-only \
  --example poseidon1_smoke --target wasm32-wasip1

echo "==> wasm32-wasip1 build (field-only)"
cargo build --locked --release --no-default-features --features bn254-field-only \
  --example poseidon1_smoke --target wasm32-wasip1

echo "==> wasm32-unknown-unknown library build"
cargo build --locked --release --lib --features bn254-field-only --target wasm32-unknown-unknown

{
  uname -sm
  rustc --version
  cargo --version
} | tee "$artifacts/environment.txt"

echo "Poseidon1 native/wasm build checks passed"
