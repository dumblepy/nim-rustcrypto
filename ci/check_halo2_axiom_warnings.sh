#!/usr/bin/env bash
# Verifies that the vendored halo2-axiom builds without warnings.
#
# This is a non-mutating CI/local check. If it fails, run
# `ci/fix_halo2_axiom_warnings.sh` to apply rustfix suggestions, then review and
# commit the vendored changes.
#
# Stage C note: `halo2-axiom` is only an optional bn254-legacy dependency of
# rustcrypto-ffi, so the default/full build no longer contains the package.
# Build the vendored copy directly from its own manifest instead of relying on
# the default full dependency graph.
set -euo pipefail

repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$repo_root/rustcrypto-ffi/third_party/halo2-axiom-0.5.3"

echo "==> halo2-axiom native (dev)"
cargo rustc --locked --lib -- -D warnings

echo "==> halo2-axiom wasm32-unknown-unknown (release)"
cargo rustc --locked --release --lib --target wasm32-unknown-unknown -- -D warnings

echo "==> halo2-axiom wasm32-wasip1 (release)"
cargo rustc --locked --release --lib --target wasm32-wasip1 -- -D warnings

echo "halo2-axiom builds without warnings"
