#!/usr/bin/env bash
# Halo2 IPA final-MSM / BN254 arithmetic profile for native and wasm32-wasip1.
#
# Builds the example for both targets and runs the native build (full plan).
# The wasm32-wasip1 build is build verification only; runtime execution belongs
# to the shared Nim WASI suite.  The example itself exits non-zero if its MSM
# and full-fixture verification checks fail.
#
# Usage: bash ci/test_halo2_ipa_msm_wasm.sh [artifact-dir]
set -euo pipefail

repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
artifacts="${1:-$(mktemp -d)}"
mkdir -p "$artifacts"
artifacts="$(cd "$artifacts" && pwd)"
echo "Halo2 IPA MSM wasm artifacts: $artifacts"

run_timeout_seconds="${HALO2_IPA_MSM_WASM_TIMEOUT_SECONDS:-900}"

cd "$repo_root/rustcrypto-ffi"
export CARGO_TARGET_DIR="${CARGO_TARGET_DIR:-$repo_root/rustcrypto-ffi/target}"
mkdir -p "$CARGO_TARGET_DIR"
export CARGO_TARGET_DIR="$(cd "$CARGO_TARGET_DIR" && pwd)"

if [[ "${HALO2_IPA_MSM_RUST_WASM_TARGETS_INSTALLED:-0}" != "1" ]]; then
  if ! rustup target list --installed | grep -qx "wasm32-wasip1"; then
    rustup target add wasm32-wasip1
  fi
fi

example="halo2_ipa_msm_wasm"
wasm="$CARGO_TARGET_DIR/wasm32-wasip1/release/examples/${example}.wasm"
native_json="$artifacts/native.json"

echo "==> Build wasm32-wasip1 example"
cargo build --locked --release --features full,bn254-legacy \
  --example "$example" --target wasm32-wasip1

echo "==> Native MSM/arithmetic profile (full plan)"
native_start="$(date +%s%N)"
timeout "$run_timeout_seconds" cargo run --locked --release --features full,bn254-legacy \
  --example "$example" \
  | tee "$native_json"
native_end="$(date +%s%N)"
native_wall_ms=$(( (native_end - native_start) / 1000000 ))

[[ -s "$wasm" ]] || { echo "missing wasm example: $wasm" >&2; exit 1; }
wasm_size="$(stat -c%s "$wasm")"

{
  uname -sm
  rustc --version
  cargo --version
  printf '%s %s bytes\n' "$wasm" "$wasm_size"
  printf 'native_wall_ms %s\n' "$native_wall_ms"
  printf 'wasm_sha256 %s\n' "$(sha256sum "$wasm" | awk '{print $1}')"
} > "$artifacts/environment.txt"

echo "Halo2 IPA MSM native/wasm build checks passed"
