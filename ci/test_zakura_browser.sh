#!/usr/bin/env bash
# Single-thread Browser Web Worker smoke for the opt-in Zakura namespace.
#
# Builds `rustcrypto-ffi/examples/zakura_web.rs` for wasm32-unknown-unknown,
# converts it with `wasm-bindgen --target web`, and drives headless Chromium
# against a plain HTTP origin **without** COOP/COEP. The page creates a module
# Worker, which owns the wasm instance and runs prepare/prove/verify plus the
# negative checks.
#
# This is a single-thread Worker test. It does NOT test threads,
# SharedArrayBuffer, COOP/COEP, a multi-threaded prover, ICP, mobile Safari /
# Android, or key artifacts. Do not read a pass here as an MT claim.
#
# Usage: bash ci/test_zakura_browser.sh [artifact-dir]
# Environment:
#   ZAKURA_BROWSER_CARGO_TARGET_DIR  Cargo target dir
#                                    (default: rustcrypto-ffi/target)
#   ZKP_RUST_WASM_TARGETS_INSTALLED=1 skips `rustup target add`
set -euo pipefail

repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
crate_dir="$repo_root/rustcrypto-ffi"
web_dir="$repo_root/web/zakura-prover"

artifacts="${1:-$(mktemp -d)}"
mkdir -p "$artifacts"
artifacts="$(cd "$artifacts" && pwd)"

cargo_target_dir="${ZAKURA_BROWSER_CARGO_TARGET_DIR:-$crate_dir/target}"
mkdir -p "$cargo_target_dir"
export CARGO_TARGET_DIR="$(cd "$cargo_target_dir" && pwd)"

host="$(uname -sm)"
echo "host: $host"
echo "Zakura browser artifacts: $artifacts"
echo "CARGO_TARGET_DIR: $CARGO_TARGET_DIR"
echo "single-thread Worker smoke only: MT/SharedArrayBuffer is NOT tested"

if [[ "${ZKP_RUST_WASM_TARGETS_INSTALLED:-0}" != "1" ]]; then
  # Best effort; the target is normally present in CI images.
  rustup target add wasm32-unknown-unknown >/dev/null 2>&1 || true
fi

if [[ ! -d "$web_dir" ]]; then
  echo "missing web directory: $web_dir" >&2
  exit 1
fi

if [[ ! -d "$repo_root/web/groth16-prover/node_modules/playwright" ]]; then
  echo "Playwright is required. Run: (cd web/groth16-prover && npm ci && npx playwright install chromium)" >&2
  exit 1
fi

if ! command -v wasm-bindgen >/dev/null 2>&1; then
  echo "wasm-bindgen CLI 0.2.129 is required (cargo install wasm-bindgen-cli --version 0.2.129)" >&2
  exit 1
fi
wasm_bindgen_version="$(wasm-bindgen --version | awk '{print $2}')"
if [[ "$wasm_bindgen_version" != "0.2.129" ]]; then
  echo "warning: wasm-bindgen CLI is $wasm_bindgen_version; this repository pins =0.2.129" >&2
fi

if ! command -v node >/dev/null 2>&1; then
  echo "Node.js is required for the Browser Worker smoke" >&2
  exit 1
fi

echo "==> Build wasm32-unknown-unknown Zakura adapter"
cd "$crate_dir"
cargo build --locked --release --no-default-features --features zakura-web \
  --target wasm32-unknown-unknown --example zakura_web

wasm="$CARGO_TARGET_DIR/wasm32-unknown-unknown/release/examples/zakura_web.wasm"
if [[ ! -s "$wasm" ]]; then
  echo "missing wasm artifact: $wasm" >&2
  exit 1
fi

echo "==> wasm-bindgen --target web (pkg is generated, never committed)"
rm -rf "$web_dir/pkg"
if ! wasm-bindgen "$wasm" \
  --target web \
  --out-dir "$web_dir/pkg" \
  --out-name zakura_web; then
  echo "wasm-bindgen failed." >&2
  echo "A wasm-bindgen schema/version mismatch means the CLI must be 0.2.129" >&2
  echo "(the crate pins wasm-bindgen =0.2.129); CLI reported: $wasm_bindgen_version" >&2
  exit 1
fi

echo "==> Browser Worker smoke (plain HTTP origin, no COOP/COEP)"
node "$web_dir/smoke.mjs" "$artifacts"

{
  echo "host: $host"
  rustc --version
  cargo --version
  node --version
  wasm-bindgen --version
  printf '%s %s bytes\n' "$wasm" "$(stat -c%s "$wasm")"
  printf '%s %s bytes\n' "$web_dir/pkg/zakura_web_bg.wasm" \
    "$(stat -c%s "$web_dir/pkg/zakura_web_bg.wasm")"
} | tee "$artifacts/environment.txt"

echo "Zakura browser Web Worker checks passed (single-thread ST only)"
echo "note: threads, SharedArrayBuffer, COOP/COEP, and the MT prover were NOT tested."
