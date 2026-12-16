#!/usr/bin/env bash
# Native measurement probe for the opt-in Zakura namespace.
#
# This is not an acceptance gate. It records cold prepare, warm prove/verify
# p50/p95 (nearest-rank), proof/public sizes, and digests for the built-in
# circuits under the current host. The output file is strict JSONL (one JSON
# object per circuit, no comment lines); the human table is printed separately.
#
# Environment:
#   ZAKURA_BENCH_RUNS    measured iterations (default 20; must be >= 20)
#   ZAKURA_BENCH_WARMUP  warmup iterations (default 2; must be >= 2)
#   ZAKURA_BENCH_OUT     JSONL output path
#                        (default docs/engineering/zakura-benchmark-latest.jsonl)
set -euo pipefail

repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$repo_root/rustcrypto-ffi"

for tool in cargo rustc python3; do
  if ! command -v "$tool" >/dev/null 2>&1; then
    echo "bench_zakura: ERROR: required tool not found on PATH: $tool" >&2
    exit 1
  fi
done

runs="${ZAKURA_BENCH_RUNS:-20}"
warmup="${ZAKURA_BENCH_WARMUP:-2}"
if ! [[ "$runs" =~ ^[0-9]+$ ]] || [[ "$runs" -lt 20 ]]; then
  echo "bench_zakura: ERROR: ZAKURA_BENCH_RUNS must be an integer >= 20 (got '$runs')" >&2
  exit 1
fi
if ! [[ "$warmup" =~ ^[0-9]+$ ]] || [[ "$warmup" -lt 2 ]]; then
  echo "bench_zakura: ERROR: ZAKURA_BENCH_WARMUP must be an integer >= 2 (got '$warmup')" >&2
  exit 1
fi

out="${ZAKURA_BENCH_OUT:-$repo_root/docs/engineering/zakura-benchmark-latest.jsonl}"
mkdir -p "$(dirname "$out")"

raw="$(mktemp "${TMPDIR:-/tmp/opencode}/zakura-bench-raw.XXXXXX")"
cleanup() {
  rm -f "$raw"
}
trap cleanup EXIT

echo "==> Zakura benchmark: runs=$runs warmup=$warmup host=$(uname -s)-$(uname -m)" >&2
echo "==> generated $(date -u +%Y-%m-%dT%H:%M:%SZ) rustc=$(rustc --version)" >&2

ZAKURA_BENCH_RUNS="$runs" ZAKURA_BENCH_WARMUP="$warmup" \
  cargo run --locked --release --no-default-features --features zakura --example zakura_bench \
  >"$raw"

python3 - "$raw" "$out" <<'PY'
import json
import sys

raw_path, out_path = sys.argv[1], sys.argv[2]
records = []
table_lines = []
with open(raw_path, "r", encoding="utf-8") as handle:
    for line in handle:
        stripped = line.strip()
        if not stripped:
            continue
        if stripped.startswith("{"):
            record = json.loads(stripped)
            required = {
                "schema", "record", "target", "circuit", "circuit_id", "k",
                "warmup", "runs", "prepare_ms", "prove_p50_ms", "prove_p95_ms",
                "verify_p50_ms", "verify_p95_ms", "proof_bytes",
                "public_instances_bytes", "params_digest", "vk_digest",
            }
            missing = sorted(required - set(record))
            if missing:
                raise SystemExit(f"missing benchmark fields: {missing}")
            if record.get("runs", 0) < 20 or record.get("warmup", 0) < 2:
                raise SystemExit("benchmark run/warmup count below evidence minimum")
            records.append(record)
        else:
            table_lines.append(line.rstrip("\n"))

if len(records) != 11:
    raise SystemExit(f"expected 11 circuit records, got {len(records)}")

for line in table_lines:
    print(line)

tmp_path = out_path + ".tmp"
with open(tmp_path, "w", encoding="utf-8") as output:
    for record in records:
        output.write(json.dumps(record, separators=(",", ":"), ensure_ascii=True) + "\n")
import os
os.replace(tmp_path, out_path)
print(f"# validated {len(records)} JSONL records")
PY

echo "==> saved raw JSONL to $out" >&2
