#!/usr/bin/env bash
# Development benchmark for the experimental Groth16/BLS12-381 profile.
#
# This records single-machine Rust setup/prove/verify latency and artifact
# sizes. Browser/ICP/mobile gates are NOT measured here and must not be
# inferred from this output. The fixture uses a fixed seed and is not a
# production setup.
#
# Usage: bash ci/bench_groth16_bls12381.sh [output.json] [runs]
set -euo pipefail
repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
output="${1:-$repo_root/tmp-out/groth16-bls12381-bench.json}"
runs="${2:-20}"
mkdir -p "$(dirname "$output")"
cargo_target_dir="${CARGO_TARGET_DIR:-$repo_root/rustcrypto-ffi/target}"
mkdir -p "$cargo_target_dir"
export CARGO_TARGET_DIR="$(cd "$cargo_target_dir" && pwd)"
cd "$repo_root/rustcrypto-ffi"
cargo run --locked --release --no-default-features \
  --features groth16-bls12381-prover \
  --example groth16_bls12381_bench -- "$runs" >"$output"
echo "wrote $output"
cat "$output"
