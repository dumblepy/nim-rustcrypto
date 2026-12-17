#!/usr/bin/env bash
# Native/WASI container performance measurement for the #120 PLONK/BN254
# migration example statements (runs >= 20, warmup >= 2; every proof verified).
set -euo pipefail

repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd -P)"
cd "$repo_root"

runs="${PLONK_BN254_BENCH_RUNS:-20}"
warmup="${PLONK_BN254_BENCH_WARMUP:-2}"
if ! [[ "$runs" =~ ^[0-9]+$ && "$runs" -ge 20 ]]; then
  echo "PLONK_BN254_BENCH_RUNS must be >= 20: $runs" >&2
  exit 1
fi
if ! [[ "$warmup" =~ ^[0-9]+$ && "$warmup" -ge 2 ]]; then
  echo "PLONK_BN254_BENCH_WARMUP must be >= 2: $warmup" >&2
  exit 1
fi
wasmer="${WASMER:-${WASMER_BIN:-/tmp/opencode/wasmer-extract/bin/wasmer}}"
[[ -x "$wasmer" ]] || { echo "Wasmer missing: $wasmer" >&2; exit 1; }

example="$repo_root/examples/plonk-bn254-migration"
cd "$example"
cargo run --locked --release --example bench -- \
  --label native --runs "$runs" --warmup "$warmup"
cargo build --locked --release --target wasm32-wasip1 --example bench >/dev/null
"$wasmer" run --disable-cache --deny-multiple-wasi-versions \
  --stack-size=1048576 target/wasm32-wasip1/release/examples/bench.wasm -- \
  --label wasi --runs "$runs" --warmup "$warmup"
