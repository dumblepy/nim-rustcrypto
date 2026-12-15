#!/usr/bin/env bash
# Non-mutating warning gate for the opt-in vendored halo2-axiom.
# Use its own manifest: it is not a workspace member of rustcrypto-ffi.
set -euo pipefail

repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$repo_root/rustcrypto-ffi/third_party/halo2-axiom-0.5.3"

echo "==> halo2-axiom native (dev, multicore)"
cargo rustc --locked --lib --features multicore -- -D warnings

echo "==> halo2-axiom wasm32-unknown-unknown (release)"
cargo rustc --locked --release --lib --target wasm32-unknown-unknown -- -D warnings

echo "==> halo2-axiom wasm32-wasip1 (release)"
cargo rustc --locked --release --lib --target wasm32-wasip1 -- -D warnings

echo "halo2-axiom builds without warnings"
