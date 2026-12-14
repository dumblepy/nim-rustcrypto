#!/usr/bin/env bash
# Deterministic fuzz/robustness corpus for the experimental Groth16/BLS12-381
# `RCCIRB2` profile (parser, canonical field codec, C ABI, PRF structure,
# randomized PRF witnesses, resource caps).
#
# This is a fixed-seed deterministic corpus, not coverage-guided libFuzzer.
# `cargo fuzz` is deliberately not required and no fuzz crate is added, so the
# gate is reproducible in the normal CI image. See
# `docs/engineering/h3-fuzz-robustness.md` for corpus sizes, seed and limits.
#
# Usage: bash ci/test_groth16_bls12381_fuzz.sh [extra cargo test args]
set -euo pipefail

repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$repo_root/rustcrypto-ffi"

echo "==> Groth16/BLS12-381 deterministic fuzz corpus (debug build)"
cargo test --locked --no-default-features --features groth16-bls12381-prover \
  --test groth16_bls12381_fuzz "$@"
