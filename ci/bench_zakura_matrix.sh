#!/usr/bin/env bash
# Cold/warm/k and params-cache interaction matrix for the opt-in Zakura
# namespace.
#
# This is not an acceptance gate. It records single-process prepare (keygen),
# warm prove/verify, k sweeps, params interleave, multiple live handles, and a
# tampered-proof verify budget for the built-in circuits on this host.
set -euo pipefail

repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$repo_root/rustcrypto-ffi"

runs="${ZAKURA_MATRIX_RUNS:-3}"
out="${ZAKURA_MATRIX_OUT:-$repo_root/docs/engineering/zakura-benchmark-matrix-latest.jsonl}"
mkdir -p "$(dirname "$out")"

echo "==> Zakura matrix benchmark: runs=$runs host=$(uname -s)-$(uname -m)" >&2
echo "==> JSONL output: $out" >&2

ZAKURA_MATRIX_RUNS="$runs" \
ZAKURA_MATRIX_JSONL="$out" \
  cargo run --locked --release --no-default-features --features zakura --example zakura_matrix_bench

measurements="$(grep -c '"record":"measurement"' "$out" || true)"
failed_measurements="$(grep '"record":"measurement"' "$out" | grep -c '"ok":false' || true)"
summary="$(grep '"record":"summary"' "$out" | tail -n 1 || true)"

echo "==> measurements=$measurements failed_measurements=$failed_measurements" >&2
if [ -n "$summary" ]; then
  echo "$summary" >&2
fi
echo "==> saved JSONL to $out" >&2
