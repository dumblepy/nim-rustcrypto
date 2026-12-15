#!/usr/bin/env bash
# Verifies that the vendored halo2-axiom builds without warnings.
#
# This is a non-mutating CI/local check. If it fails, run
# `ci/fix_halo2_axiom_warnings.sh` to apply rustfix suggestions, then review and
# commit the vendored changes.
#
# Stage C note: `halo2-axiom` is only an optional bn254-legacy dependency of
# rustcrypto-ffi, so the default/full build no longer contains the package.
# Select the legacy profile explicitly through the facade manifest. This
# preserves the target-specific getrandom/js feature for bare wasm and the
# native multicore configuration without changing default/full.
set -euo pipefail

repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$repo_root/rustcrypto-ffi"

echo "==> halo2-axiom native (dev)"
cargo rustc --locked --no-default-features --features rustcrypto-ffi/bn254-legacy -p halo2-axiom --lib -- -D warnings

echo "==> halo2-axiom wasm32-unknown-unknown (release)"
cargo rustc --locked --no-default-features --features rustcrypto-ffi/bn254-legacy -p halo2-axiom --release --lib --target wasm32-unknown-unknown -- -D warnings

echo "==> halo2-axiom wasm32-wasip1 (release)"
cargo rustc --locked --no-default-features --features rustcrypto-ffi/bn254-legacy -p halo2-axiom --release --lib --target wasm32-wasip1 -- -D warnings

echo "halo2-axiom builds without warnings"
