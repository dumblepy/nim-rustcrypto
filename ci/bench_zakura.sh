#!/usr/bin/env bash
# Native measurement probe for the opt-in Zakura namespace.
#
# This is not an acceptance gate. It records cold prepare, warm prove/verify,
# and proof sizes for the built-in circuits under the current host. Save the
# output when comparing branches or host configurations.
set -euo pipefail

repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$repo_root/rustcrypto-ffi"

runs="${ZAKURA_BENCH_RUNS:-5}"
out="${ZAKURA_BENCH_OUT:-$repo_root/docs/engineering/zakura-benchmark-latest.jsonl}"

echo "==> Zakura benchmark: runs=$runs host=$(uname -s)-$(uname -m)" >&2
{
  echo "# generated $(date -u +%Y-%m-%dT%H:%M:%SZ) host=$(uname -s)-$(uname -m) rustc=$(rustc --version)"
  ZAKURA_BENCH_RUNS="$runs" cargo run --locked --release --no-default-features --features zakura --example zakura_bench
} | tee "$out"

echo "==> saved raw output to $out" >&2
