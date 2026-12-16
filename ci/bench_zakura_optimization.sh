#!/usr/bin/env bash
# T11 optimization evaluation benchmark for the opt-in Zakura/Pasta namespace.
#
# This script is a measurement and capability-probe harness, not an
# acceptance gate and not a production SLO benchmark. It records:
#   * Native rayon thread-count ablations (1/2/4/default) for cubic k=8 and
#     range-u64 k=8, runs>=20 and untimed warmup>=2;
#   * `zakura-orbits-experimental` on/off comparison and the upstream
#     `prepare_zero_checks` capability across k=8..=15;
#   * resource-limit probes (witness byte cap and MAX_HANDLES);
#   * Udon/Bento Native and wasm32-wasip1 (Wasmer) PoC smoke execution. These
#     PoC microbenchmarks (warmup 2, runs 7) are labeled separately and are not
#     end-to-end proof benchmarks;
#   * wasm32-wasip1 / wasm32-unknown-unknown serial build checks and the
#     expected rejection of forced multicore builds on wasm32 without atomics.
#
# Environment:
#   ZAKURA_OPT_RUNS   measured warm prove/verify runs (default 20; must be >=20)
#   ZAKURA_OPT_WARMUP untimed warmup iterations (default 2; must be >=2)
#   ZAKURA_OPT_OUT    JSONL output path
#                     (default docs/engineering/zakura-optimization-evaluation.jsonl)
#   WASMER_BIN        fixed Wasmer 7.6.0 binary (auto-detected in container if unset)
#   CARGO_TARGET_DIR  optional shared Cargo target directory
#
# The script fails closed on missing tools, build failures, run failures,
# missing evidence, or an unexpected successful forced-multicore wasm build.
set -euo pipefail

repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$repo_root"

fail() {
  echo "bench_zakura_optimization: ERROR: $*" >&2
  exit 1
}

for tool in cargo rustc python3; do
  if ! command -v "$tool" >/dev/null 2>&1; then
    fail "required tool not found on PATH: $tool"
  fi
done

wasmer_bin="${WASMER_BIN:-}"
if [[ -z "$wasmer_bin" ]]; then
  if command -v wasmer >/dev/null 2>&1; then
    wasmer_bin="$(command -v wasmer)"
  elif [[ -x /tmp/opencode/wasmer-extract/bin/wasmer ]]; then
    wasmer_bin=/tmp/opencode/wasmer-extract/bin/wasmer
  else
    fail "Wasmer binary not found (set WASMER_BIN)"
  fi
fi
[[ -x "$wasmer_bin" ]] || fail "Wasmer binary is not executable: $wasmer_bin"

runs="${ZAKURA_OPT_RUNS:-20}"
warmup="${ZAKURA_OPT_WARMUP:-2}"
if ! [[ "$runs" =~ ^[0-9]+$ ]] || [[ "$runs" -lt 20 ]]; then
  fail "ZAKURA_OPT_RUNS must be an integer >= 20 (got '$runs')"
fi
if ! [[ "$warmup" =~ ^[0-9]+$ ]] || [[ "$warmup" -lt 2 ]]; then
  fail "ZAKURA_OPT_WARMUP must be an integer >= 2 (got '$warmup')"
fi

out="${ZAKURA_OPT_OUT:-$repo_root/docs/engineering/zakura-optimization-evaluation.jsonl}"
mkdir -p "$(dirname "$out")"

crate_dir="$repo_root/rustcrypto-ffi"
target_dir="${CARGO_TARGET_DIR:-$crate_dir/target}"
mkdir -p "$target_dir"
target_dir="$(cd "$target_dir" && pwd)"
export CARGO_TARGET_DIR="$target_dir"

tmp_base="${TMPDIR:-/tmp/opencode}"
mkdir -p "$tmp_base"
tmp="$(mktemp -d "$tmp_base/zakura-opt.XXXXXX")"
cleanup() {
  rm -rf -- "$tmp"
}
trap cleanup EXIT

raw_dir="$tmp/raw"
log_dir="$tmp/log"
mkdir -p "$raw_dir" "$log_dir"
manifest="$tmp/matrix-manifest.tsv"
: > "$manifest"

echo "==> Zakura optimization evaluation: runs=$runs warmup=$warmup" >&2
echo "==> repo=$repo_root tmp=$tmp" >&2

# ---------------------------------------------------------------------------
# Feature graph capture and assertions.
# ---------------------------------------------------------------------------
cd "$crate_dir"
echo "==> Capturing Cargo feature graphs" >&2

cargo tree --locked --no-default-features --features zakura \
  -e features -f "{p} [{f}]" --prefix none \
  > "$tmp/tree_native_zakura.txt"
cargo tree --locked --no-default-features --features zakura-orbits-experimental \
  -e features -f "{p} [{f}]" --prefix none \
  > "$tmp/tree_native_orbits.txt"
cargo tree --locked --no-default-features --features zakura \
  --target wasm32-wasip1 -e features -f "{p} [{f}]" --prefix none \
  > "$tmp/tree_wasi_zakura.txt"
cargo tree --locked --no-default-features --features zakura-orbits-experimental \
  --target wasm32-wasip1 -e features -f "{p} [{f}]" --prefix none \
  > "$tmp/tree_wasi_orbits.txt"
cargo tree --locked --no-default-features --features zakura \
  --target wasm32-unknown-unknown -e features -f "{p} [{f}]" --prefix none \
  > "$tmp/tree_wasm_zakura.txt"

grep -Fq 'zakura-halo2-proofs v4.0.0 [batch,multicore]' "$tmp/tree_native_zakura.txt" \
  || fail "native zakura tree does not enable zakura-halo2-proofs/multicore"
grep -Fq 'maybe-rayon v0.1.1 [rayon,threads]' "$tmp/tree_native_zakura.txt" \
  || fail "native zakura tree does not enable maybe-rayon/threads"
grep -Fq 'zakura-halo2-proofs v4.0.0 [batch]' "$tmp/tree_wasi_zakura.txt" \
  || fail "wasm32-wasip1 zakura tree missing expected serial batch feature"
if grep -Fq 'zakura-halo2-proofs v4.0.0 [batch,multicore]' "$tmp/tree_wasi_zakura.txt"; then
  fail "wasm32-wasip1 zakura tree unexpectedly enables multicore"
fi
if grep -Fq 'maybe-rayon v0.1.1 [rayon,threads]' "$tmp/tree_wasi_zakura.txt"; then
  fail "wasm32-wasip1 zakura tree unexpectedly enables maybe-rayon threads"
fi
grep -Fq 'zakura-halo2-proofs v4.0.0 [batch,multicore,orbits]' "$tmp/tree_native_orbits.txt" \
  || fail "native orbits tree missing multicore+orbits combination"
grep -Fq 'zakura-halo2-proofs v4.0.0 [batch,orbits]' "$tmp/tree_wasi_orbits.txt" \
  || fail "wasm32-wasip1 orbits tree missing serial batch+orbits features"
if grep -Fq 'zakura-halo2-proofs v4.0.0 [batch,multicore,orbits]' "$tmp/tree_wasi_orbits.txt"; then
  fail "wasm32-wasip1 orbits tree unexpectedly enables multicore"
fi
grep -Fq 'zakura-halo2-proofs v4.0.0 [batch]' "$tmp/tree_wasm_zakura.txt" \
  || fail "wasm32-unknown-unknown zakura tree missing expected serial batch feature"

# ---------------------------------------------------------------------------
# Matrix helpers.
# ---------------------------------------------------------------------------
run_tracked() {
  local pidfile="$1"
  local log="$2"
  local out_jsonl="$3"
  shift 3
  "$@" >"$log" 2>&1 &
  local pid=$!
  local max_threads=1
  while kill -0 "$pid" 2>/dev/null; do
    local count=0
    if [[ -r "/proc/$pid/task" ]]; then
      count="$(ls "/proc/$pid/task" 2>/dev/null | wc -l | tr -d ' ')" || count=0
    fi
    if [[ "$count" =~ ^[0-9]+$ ]] && (( count > max_threads )); then
      max_threads="$count"
    fi
    sleep 0.01
  done
  local rc=0
  wait "$pid" || rc=$?
  echo "$max_threads" > "$pidfile"
  if (( rc != 0 )); then
    cat "$log" >&2
    fail "command failed (rc=$rc): $*"
  fi
  [[ -s "$out_jsonl" ]] || fail "expected non-empty JSONL output missing: $out_jsonl"
}

record_mode() {
  local mode="$1"
  local features="$2"
  local threads_label="$3"
  local threads_file="$4"
  local raw_file="$5"
  local log_file="$6"
  local kind="$7"
  printf '%s\t%s\t%s\t%s\t%s\t%s\t%s\n' \
    "$mode" "$features" "$threads_label" "$threads_file" "$raw_file" "$log_file" "$kind" \
    >> "$manifest"
}

build_matrix() {
  local features="$1"
  local log="$2"
  if ! cargo build --locked --release --no-default-features --features "$features" \
      --example zakura_matrix_bench >"$log" 2>&1; then
    cat "$log" >&2
    fail "failed to build zakura_matrix_bench with features=$features"
  fi
}

matrix_bin="$target_dir/release/examples/zakura_matrix_bench"
common_matrix_env=(
  ZAKURA_MATRIX_RUNS="$runs"
  ZAKURA_MATRIX_WARMUP="$warmup"
  ZAKURA_MATRIX_WARM_RUNS=1
  ZAKURA_MATRIX_KS=8
  ZAKURA_MATRIX_MERKLE_KS=
  ZAKURA_MATRIX_ARB_MERKLE_KS=
  ZAKURA_MATRIX_INTERLEAVE_KS=8
  ZAKURA_MATRIX_MAX_PREPARES=128
  ZAKURA_MATRIX_SKIP_AUX=1
)
probe_common_env=(
  ZAKURA_MATRIX_RUNS=1
  ZAKURA_MATRIX_WARMUP=1
  ZAKURA_MATRIX_WARM_RUNS=1
  ZAKURA_MATRIX_KS=8
  ZAKURA_MATRIX_MERKLE_KS=
  ZAKURA_MATRIX_ARB_MERKLE_KS=
  ZAKURA_MATRIX_INTERLEAVE_KS=8
  ZAKURA_MATRIX_MAX_PREPARES=128
  ZAKURA_MATRIX_SKIP_AUX=1
  ZAKURA_MATRIX_RESOURCE_PROBE=1
)

# ---------------------------------------------------------------------------
# Native baseline (multicore enabled on native) thread-count ablations.
# ---------------------------------------------------------------------------
echo "==> Building native baseline matrix example" >&2
build_matrix zakura "$log_dir/build_base.log"

for threads in 1 2 4 default; do
  if [[ "$threads" == "default" ]]; then
    mode="base_default"
  else
    mode="base_${threads}t"
  fi
  raw="$raw_dir/${mode}.jsonl"
  log="$log_dir/${mode}.log"
  threads_file="$tmp/threads_${mode}.txt"
  echo "==> Running native baseline mode=$mode" >&2
  if [[ "$threads" == "default" ]]; then
    run_tracked "$threads_file" "$log" "$raw" \
      env -u RAYON_NUM_THREADS "${common_matrix_env[@]}" \
      ZAKURA_MATRIX_JSONL="$raw" "$matrix_bin"
  else
    run_tracked "$threads_file" "$log" "$raw" \
      env RAYON_NUM_THREADS="$threads" "${common_matrix_env[@]}" \
      ZAKURA_MATRIX_JSONL="$raw" "$matrix_bin"
  fi
  record_mode "$mode" zakura "$threads" "$threads_file" "$raw" "$log" formal
done

base_probe_raw="$raw_dir/base_probe.jsonl"
base_probe_log="$log_dir/base_probe.log"
base_probe_threads="$tmp/threads_base_probe.txt"
echo "==> Running native baseline capability/resource probe" >&2
run_tracked "$base_probe_threads" "$base_probe_log" "$base_probe_raw" \
  env -u RAYON_NUM_THREADS "${probe_common_env[@]}" \
  ZAKURA_MATRIX_ZERO_CHECK_KS=8,13 \
  ZAKURA_MATRIX_JSONL="$base_probe_raw" "$matrix_bin"
record_mode base_probe zakura default "$base_probe_threads" "$base_probe_raw" "$base_probe_log" probe

# ---------------------------------------------------------------------------
# Native orbits experiment (multicore + orbits; prepared zero-check armed).
# ---------------------------------------------------------------------------
echo "==> Building native orbits matrix example" >&2
build_matrix zakura-orbits-experimental "$log_dir/build_orbits.log"

for threads in default 1; do
  if [[ "$threads" == "default" ]]; then
    mode="orbits_default"
  else
    mode="orbits_${threads}t"
  fi
  raw="$raw_dir/${mode}.jsonl"
  log="$log_dir/${mode}.log"
  threads_file="$tmp/threads_${mode}.txt"
  echo "==> Running native orbits mode=$mode" >&2
  if [[ "$threads" == "default" ]]; then
    run_tracked "$threads_file" "$log" "$raw" \
      env -u RAYON_NUM_THREADS "${common_matrix_env[@]}" \
      ZAKURA_MATRIX_JSONL="$raw" "$matrix_bin"
  else
    run_tracked "$threads_file" "$log" "$raw" \
      env RAYON_NUM_THREADS="$threads" "${common_matrix_env[@]}" \
      ZAKURA_MATRIX_JSONL="$raw" "$matrix_bin"
  fi
  record_mode "$mode" zakura-orbits-experimental "$threads" "$threads_file" "$raw" "$log" formal
done

orbits_probe_raw="$raw_dir/orbits_probe.jsonl"
orbits_probe_log="$log_dir/orbits_probe.log"
orbits_probe_threads="$tmp/threads_orbits_probe.txt"
echo "==> Running native orbits capability/resource probe (k=8..15)" >&2
run_tracked "$orbits_probe_threads" "$orbits_probe_log" "$orbits_probe_raw" \
  env -u RAYON_NUM_THREADS "${probe_common_env[@]}" \
  ZAKURA_MATRIX_ZERO_CHECK_KS=8,9,10,11,12,13,14,15 \
  ZAKURA_MATRIX_JSONL="$orbits_probe_raw" "$matrix_bin"
record_mode orbits_probe zakura-orbits-experimental default "$orbits_probe_threads" \
  "$orbits_probe_raw" "$orbits_probe_log" probe

# ---------------------------------------------------------------------------
# Udon/Bento PoCs: Native and wasm32-wasip1 + Wasmer 7.6.0.
# These are smoke/PoC microbenchmarks, not end-to-end proof measurements.
# ---------------------------------------------------------------------------
could_not_run() {
  local log="$1"
  local message="$2"
  cat "$log" >&2
  fail "$message"
}

echo "==> Running Udon PoC Native" >&2
udon_native_log="$log_dir/poc_native_udon.log"
if ! cargo run --locked --release --no-default-features \
    --features zakura-udon-experimental --example zakura_udon_poc \
    >"$udon_native_log" 2>&1; then
  could_not_run "$udon_native_log" "Udon Native PoC failed"
fi
grep -Fq 'Equality checks: 539 checks, 0 failures' "$udon_native_log" \
  || could_not_run "$udon_native_log" "Udon Native PoC equality checks failed or missing"

echo "==> Running Bento PoC Native" >&2
bento_native_log="$log_dir/poc_native_bento.log"
if ! cargo run --locked --release --no-default-features \
    --features zakura-bento-poc --example zakura_bento_poc \
    >"$bento_native_log" 2>&1; then
  could_not_run "$bento_native_log" "Bento Native PoC failed"
fi
grep -Fq 'Bento Pod PoC: 32-byte stored Fp, aligned static embed, slice view OK' \
  "$bento_native_log" \
  || could_not_run "$bento_native_log" "Bento Native PoC expected output missing"

echo "==> Building Udon PoC wasm32-wasip1" >&2
udon_wasi_build_log="$log_dir/build_wasi_udon.log"
if ! cargo build --locked --release --target wasm32-wasip1 --no-default-features \
    --features zakura-udon-experimental --example zakura_udon_poc \
    >"$udon_wasi_build_log" 2>&1; then
  could_not_run "$udon_wasi_build_log" "Udon wasm32-wasip1 build failed"
fi
udon_wasm="$target_dir/wasm32-wasip1/release/examples/zakura_udon_poc.wasm"
[[ -s "$udon_wasm" ]] || fail "Udon wasm32-wasip1 artifact missing: $udon_wasm"

echo "==> Running Udon PoC wasm32-wasip1 under Wasmer" >&2
udon_wasi_log="$log_dir/poc_wasi_udon.log"
if ! "$wasmer_bin" run "$udon_wasm" >"$udon_wasi_log" 2>&1; then
  could_not_run "$udon_wasi_log" "Udon wasm32-wasip1 execution under Wasmer failed"
fi
grep -Fq 'Equality checks: 539 checks, 0 failures' "$udon_wasi_log" \
  || could_not_run "$udon_wasi_log" "Udon WASI PoC equality checks failed or missing"

echo "==> Building Bento PoC wasm32-wasip1" >&2
bento_wasi_build_log="$log_dir/build_wasi_bento.log"
if ! cargo build --locked --release --target wasm32-wasip1 --no-default-features \
    --features zakura-bento-poc --example zakura_bento_poc \
    >"$bento_wasi_build_log" 2>&1; then
  could_not_run "$bento_wasi_build_log" "Bento wasm32-wasip1 build failed"
fi
bento_wasm="$target_dir/wasm32-wasip1/release/examples/zakura_bento_poc.wasm"
[[ -s "$bento_wasm" ]] || fail "Bento wasm32-wasip1 artifact missing: $bento_wasm"

echo "==> Running Bento PoC wasm32-wasip1 under Wasmer" >&2
bento_wasi_log="$log_dir/poc_wasi_bento.log"
if ! "$wasmer_bin" run "$bento_wasm" >"$bento_wasi_log" 2>&1; then
  could_not_run "$bento_wasi_log" "Bento wasm32-wasip1 execution under Wasmer failed"
fi
grep -Fq 'Bento Pod PoC: 32-byte stored Fp, aligned static embed, slice view OK' \
  "$bento_wasi_log" \
  || could_not_run "$bento_wasi_log" "Bento WASI PoC expected output missing"

# ---------------------------------------------------------------------------
# WASI / Bare Wasm feature/target checks. No threads or JS are introduced.
# ---------------------------------------------------------------------------
echo "==> Checking orbits feature serial wasm32-wasip1 build" >&2
orbits_wasi_check_log="$log_dir/check_orbits_wasip1.log"
if ! cargo check --locked --release --no-default-features \
    --features zakura-orbits-experimental --target wasm32-wasip1 --lib \
    >"$orbits_wasi_check_log" 2>&1; then
  could_not_run "$orbits_wasi_check_log" "orbits feature wasm32-wasip1 serial check failed"
fi

echo "==> Checking orbits feature serial wasm32-unknown-unknown build" >&2
orbits_wasm_check_log="$log_dir/check_orbits_unknown.log"
if ! cargo check --locked --release --no-default-features \
    --features zakura-orbits-experimental --target wasm32-unknown-unknown --lib \
    >"$orbits_wasm_check_log" 2>&1; then
  could_not_run "$orbits_wasm_check_log" "orbits feature wasm32-unknown-unknown serial check failed"
fi

echo "==> Checking forced multicore wasm32-wasip1 build is rejected" >&2
forced_multicore_log="$log_dir/check_forced_multicore_wasip1.log"
forced_rc=0
cargo check --locked --release --no-default-features \
  --features zakura,zakura-halo2-proofs/multicore \
  --target wasm32-wasip1 --lib >"$forced_multicore_log" 2>&1 || forced_rc=$?
if (( forced_rc == 0 )); then
  fail "forced multicore wasm32-wasip1 build unexpectedly succeeded"
fi
if ! grep -Eq 'current_num_threads|par_iter|par_chunks|multicore feature flag|not supported on wasm32' \
    "$forced_multicore_log"; then
  cat "$forced_multicore_log" >&2
  fail "forced multicore wasm32-wasip1 failed without the expected thread/multicore error"
fi

# ---------------------------------------------------------------------------
# Validate merged records and write the reproducible JSONL evidence file.
# ---------------------------------------------------------------------------
echo "==> Merging and validating JSONL evidence" >&2
python3 - "$tmp" "$out" "$repo_root" "$crate_dir" "$runs" "$warmup" "$wasmer_bin" \
  "$udon_native_log" "$bento_native_log" "$udon_wasi_log" "$bento_wasi_log" \
  "$udon_wasm" "$bento_wasm" "$orbits_wasi_check_log" "$orbits_wasm_check_log" \
  "$forced_multicore_log" <<'PY'
import datetime
import hashlib
import json
import os
import platform
import re
import subprocess
import sys

(
    tmp,
    out_path,
    repo_root,
    crate_dir,
    runs_s,
    warmup_s,
    wasmer_bin,
    udon_native_log,
    bento_native_log,
    udon_wasi_log,
    bento_wasi_log,
    udon_wasm,
    bento_wasm,
    orbits_wasi_check_log,
    orbits_wasm_check_log,
    forced_multicore_log,
) = sys.argv[1:]
runs = int(runs_s)
warmup = int(warmup_s)
SCHEMA = "zakura-optimization-evaluation/v1"


def run_cmd(args, cwd=None):
    proc = subprocess.run(args, cwd=cwd, text=True, capture_output=True)
    if proc.returncode != 0:
        raise SystemExit(f"metadata command failed {args}: {proc.stderr.strip()}")
    return proc.stdout.strip()


def read_text(path):
    with open(path, "r", encoding="utf-8") as handle:
        return handle.read()


def sha256_file(path):
    digest = hashlib.sha256()
    with open(path, "rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def tree_summary(path):
    lines = [line.strip() for line in read_text(path).splitlines() if line.strip()]
    relevant = []
    for line in lines:
        if (
            line.startswith("rustcrypto-ffi ")
            or line.startswith("zakura-halo2-proofs v")
            or line.startswith("zakura-pasta-curves v")
            or line.startswith("maybe-rayon v")
            or line.startswith("rayon v")
        ):
            if line not in relevant:
                relevant.append(line)
    return {
        "relevant_lines": relevant,
        "has_multicore": any("zakura-halo2-proofs v4.0.0 [batch,multicore" in line for line in relevant),
        "has_orbits": any("zakura-halo2-proofs v4.0.0 [batch" in line and "orbits]" in line for line in relevant),
        "maybe_rayon_threads": any("maybe-rayon v0.1.1 [rayon,threads]" in line for line in relevant),
        "rayon": any("rayon v1." in line for line in relevant),
    }


def read_percent(path):
    match = re.search(r"(\d+)\s+checks,\s+(\d+)\s+failures", read_text(path))
    if not match:
        raise SystemExit(f"could not parse PoC equality summary from {path}")
    return int(match.group(1)), int(match.group(2))


meta = {
    "schema": SCHEMA,
    "record": "meta",
    "generated_at_utc": datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
    "repo_commit": run_cmd(["git", "rev-parse", "HEAD"], cwd=repo_root),
    "cargo_lock_sha256": sha256_file(os.path.join(crate_dir, "Cargo.lock")),
    "rustc": run_cmd(["rustc", "--version"]),
    "cargo": run_cmd(["cargo", "--version"]),
    "host": {
        "uname": platform.platform(),
        "architecture": platform.machine(),
        "nproc": int(run_cmd(["nproc"])),
        "lscpu": run_cmd(["lscpu"]),
    },
    "wasmer": {
        "path": wasmer_bin,
        "version": run_cmd([wasmer_bin, "--version"]),
    },
    "matrix": {
        "runs": runs,
        "warmup": warmup,
        "formal": "runs>=20, warmup>=2, cubic k=8 and range-u64 k=8",
        "probe": "runs=1, warmup=1 capability/resource probe (not a timing sample)",
        "poc": "existing Udon/Bento smoke microbenchmarks; warmup 2, runs 7; not E2E proving",
    },
    "feature_graph": {
        "native_zakura": tree_summary(os.path.join(tmp, "tree_native_zakura.txt")),
        "native_orbits": tree_summary(os.path.join(tmp, "tree_native_orbits.txt")),
        "wasm32_wasip1_zakura": tree_summary(os.path.join(tmp, "tree_wasi_zakura.txt")),
        "wasm32_wasip1_orbits": tree_summary(os.path.join(tmp, "tree_wasi_orbits.txt")),
        "wasm32_unknown_zakura": tree_summary(os.path.join(tmp, "tree_wasm_zakura.txt")),
    },
}
records = [meta]

# ---------------------------------------------------------------------------
# Matrix records and assertions.
# ---------------------------------------------------------------------------
formal_modes = {}
probe_modes = {}
all_zero_checks = {}
all_resource_probe_notes = {}
expected_digests = None

manifest_path = os.path.join(tmp, "matrix-manifest.tsv")
with open(manifest_path, "r", encoding="utf-8") as handle:
    for line in handle:
        line = line.rstrip("\n")
        if not line:
            continue
        mode, features, threads_label, threads_file, raw_file, log_file, kind = line.split("\t")
        observed = int(read_text(threads_file).strip() or "1")
        mode_records = []
        with open(raw_file, "r", encoding="utf-8") as raw:
            for raw_line in raw:
                raw_line = raw_line.strip()
                if not raw_line:
                    continue
                rec = json.loads(raw_line)
                rec["evaluation_mode"] = mode
                rec["evaluation_features"] = features
                rec["rayon_num_threads"] = None if threads_label == "default" else int(threads_label)
                rec["observed_max_process_threads"] = observed
                rec["thread_observation"] = "linux /proc/<pid>/task sampled every 10ms"
                records.append(rec)
                mode_records.append(rec)

        run_recs = [r for r in mode_records if r.get("record") == "run"]
        summary_recs = [r for r in mode_records if r.get("record") == "summary"]
        measurement_recs = [r for r in mode_records if r.get("record") == "measurement"]
        if len(run_recs) != 1 or len(summary_recs) != 1:
            raise SystemExit(f"{mode}: expected one run and one summary record")
        summary = summary_recs[0]
        if not summary.get("ok") or summary.get("failures") != 0 \
                or summary.get("unexpected_accepts") != 0 or summary.get("skipped") != 0:
            raise SystemExit(f"{mode}: matrix summary failed: {summary}")

        if kind == "formal":
            run_rec = run_recs[0]
            if run_rec.get("runs") != runs or run_rec.get("warmup") != warmup:
                raise SystemExit(f"{mode}: formal run record has wrong runs/warmup: {run_rec}")
            for circuit in ("cubic", "range-u64"):
                rows = [
                    r for r in measurement_recs
                    if r.get("scenario") == "k_sweep"
                    and r.get("circuit") == circuit
                    and r.get("k") == 8
                ]
                if len(rows) != 1:
                    raise SystemExit(f"{mode}: expected one k_sweep {circuit} k=8 row, got {len(rows)}")
                row = rows[0]
                if (
                    not row.get("ok")
                    or row.get("prove_runs") != runs
                    or row.get("verify_runs") != runs
                    or row.get("verify_expected") != "accept"
                    or row.get("verify_observed_accepts") != runs
                    or not isinstance(row.get("prove_p50_ms"), (int, float))
                    or not isinstance(row.get("prove_p95_ms"), (int, float))
                    or not isinstance(row.get("verify_p50_ms"), (int, float))
                    or not isinstance(row.get("verify_p95_ms"), (int, float))
                    or not row.get("proof_bytes")
                    or not row.get("params_digest")
                    or not row.get("vk_digest")
                ):
                    raise SystemExit(f"{mode}: invalid formal row for {circuit}: {row}")
            invalid_rows = [
                r for r in measurement_recs
                if r.get("scenario") == "invalid_proof"
                and r.get("circuit") == "cubic"
                and r.get("k") == 8
            ]
            if len(invalid_rows) != 1:
                raise SystemExit(f"{mode}: missing invalid_proof row")
            invalid = invalid_rows[0]
            if (
                not invalid.get("ok")
                or invalid.get("verify_expected") != "reject"
                or invalid.get("verify_observed_accepts") != 0
                or invalid.get("verify_runs") != runs
            ):
                raise SystemExit(f"{mode}: invalid proof row failed: {invalid}")
            mode_digests = {}
            for circuit in ("cubic", "range-u64"):
                row = next(
                    r for r in measurement_recs
                    if r.get("scenario") == "k_sweep"
                    and r.get("circuit") == circuit
                    and r.get("k") == 8
                )
                mode_digests[circuit] = (row["params_digest"], row["vk_digest"], row["proof_bytes"])
            if expected_digests is None:
                expected_digests = mode_digests
            elif mode_digests != expected_digests:
                raise SystemExit(
                    f"{mode}: digest/proof-size identity mismatch: {mode_digests} != {expected_digests}"
                )
            formal_modes[mode] = {
                "features": features,
                "threads": threads_label,
                "observed_max_threads": observed,
                "rows": {
                    r["circuit"]: r
                    for r in measurement_recs
                    if r.get("scenario") == "k_sweep" and r.get("k") == 8
                },
                "invalid_proof": invalid,
            }
        else:
            zero_rows = [r for r in measurement_recs if r.get("scenario") == "zero_check_capability"]
            if not zero_rows:
                raise SystemExit(f"{mode}: missing zero_check_capability rows")
            zero_map = {}
            for row in zero_rows:
                if not row.get("ok") or row.get("zero_check_armed") is None:
                    raise SystemExit(f"{mode}: zero_check row failed: {row}")
                k = int(row["k"])
                armed = bool(row["zero_check_armed"])
                zero_map[k] = armed
                if "orbits" in features:
                    if k <= 12 and not armed:
                        raise SystemExit(f"{mode}: expected prepared zero-check armed at k={k}")
                    if k >= 13 and armed:
                        raise SystemExit(f"{mode}: expected prepared zero-check declined at k={k}")
                elif armed:
                    raise SystemExit(f"{mode}: baseline unexpectedly armed prepared zero-check at k={k}")
            expected_ks = {8, 9, 10, 11, 12, 13, 14, 15} if "orbits" in features else {8, 13}
            if set(zero_map) != expected_ks:
                raise SystemExit(f"{mode}: unexpected zero-check k set {sorted(zero_map)}")
            resource_rows = [
                r for r in measurement_recs if r.get("scenario") == "resource_limit_probe"
            ]
            if len(resource_rows) != 1 or not resource_rows[0].get("ok"):
                raise SystemExit(f"{mode}: resource_limit_probe missing or failed: {resource_rows}")
            note = resource_rows[0].get("note", "")
            for needle in (
                "witness_cap=1048576",
                "oversized_rejected=ResourceLimit",
                "handle_cap=64",
                "extra_rejected=ResourceLimit",
                "released_all=64",
            ):
                if needle not in note:
                    raise SystemExit(f"{mode}: resource probe note missing {needle!r}: {note}")
            all_zero_checks[mode] = zero_map
            all_resource_probe_notes[mode] = note
            probe_modes[mode] = {
                "features": features,
                "observed_max_threads": observed,
                "zero_checks": zero_map,
                "resource_note": note,
            }

if set(formal_modes) != {"base_1t", "base_2t", "base_4t", "base_default", "orbits_default", "orbits_1t"}:
    raise SystemExit(f"unexpected formal modes: {sorted(formal_modes)}")
if set(probe_modes) != {"base_probe", "orbits_probe"}:
    raise SystemExit(f"unexpected probe modes: {sorted(probe_modes)}")

# ---------------------------------------------------------------------------
# PoC records and build checks.
# ---------------------------------------------------------------------------
def add_udon_records(log_path, mode, target, extra):
    parsed = 0
    for line in read_text(log_path).splitlines():
        stripped = line.strip()
        if not stripped.startswith("{"):
            continue
        rec = json.loads(stripped)
        rec["evaluation_mode"] = mode
        rec["evaluation_target"] = target
        rec["evaluation_label"] = "smoke_poc_microbench_not_e2e"
        rec.update(extra)
        records.append(rec)
        parsed += 1
    if parsed == 0:
        raise SystemExit(f"{mode}: no Udon timing JSON records parsed")


udon_native_checks, udon_native_failures = read_percent(udon_native_log)
if (udon_native_checks, udon_native_failures) != (539, 0):
    raise SystemExit(f"Udon Native check summary unexpected: {udon_native_checks}/{udon_native_failures}")
add_udon_records(udon_native_log, "poc_native_udon", "native", {"wasm_bytes": None})
records.append({
    "schema": SCHEMA,
    "record": "poc_summary",
    "name": "udon_native",
    "target": "native",
    "features": "zakura-udon-experimental",
    "checks": udon_native_checks,
    "failures": udon_native_failures,
    "status": "pass",
    "scope": "PoC microbench smoke: warmup 2, runs 7, single-thread SerialExecutor; not E2E proof benchmark",
})

udon_wasi_checks, udon_wasi_failures = read_percent(udon_wasi_log)
if (udon_wasi_checks, udon_wasi_failures) != (539, 0):
    raise SystemExit(f"Udon WASI check summary unexpected: {udon_wasi_checks}/{udon_wasi_failures}")
add_udon_records(
    udon_wasi_log,
    "poc_wasi_udon",
    "wasm32-wasip1+wasmer-7.6.0",
    {"wasm_bytes": os.path.getsize(udon_wasm)},
)
records.append({
    "schema": SCHEMA,
    "record": "poc_summary",
    "name": "udon_wasi",
    "target": "wasm32-wasip1",
    "runtime": "wasmer 7.6.0",
    "features": "zakura-udon-experimental",
    "wasm_bytes": os.path.getsize(udon_wasm),
    "checks": udon_wasi_checks,
    "failures": udon_wasi_failures,
    "status": "pass",
    "scope": "PoC microbench smoke: warmup 2, runs 7, single-thread SerialExecutor; not E2E proof benchmark and no WASI threads/JS",
})

bento_native_text = read_text(bento_native_log)
if "Bento Pod PoC: 32-byte stored Fp, aligned static embed, slice view OK" not in bento_native_text:
    raise SystemExit("Bento Native PoC expected output missing")
records.append({
    "schema": SCHEMA,
    "record": "poc_summary",
    "name": "bento_native",
    "target": "native",
    "features": "zakura-bento-poc",
    "status": "pass",
    "scope": "Pod layout/embedding smoke; not a proof-key artifact format or E2E proof benchmark",
})

bento_wasi_text = read_text(bento_wasi_log)
if "Bento Pod PoC: 32-byte stored Fp, aligned static embed, slice view OK" not in bento_wasi_text:
    raise SystemExit("Bento WASI PoC expected output missing")
records.append({
    "schema": SCHEMA,
    "record": "poc_summary",
    "name": "bento_wasi",
    "target": "wasm32-wasip1",
    "runtime": "wasmer 7.6.0",
    "features": "zakura-bento-poc",
    "wasm_bytes": os.path.getsize(bento_wasm),
    "status": "pass",
    "scope": "Pod layout/embedding smoke; not a proof-key artifact format or E2E proof benchmark and no WASI threads/JS",
})

forced_text = read_text(forced_multicore_log)
error_lines = [line.strip() for line in forced_text.splitlines() if "error" in line]
records.append({
    "schema": SCHEMA,
    "record": "build_check",
    "name": "wasm32_wasip1_orbits_serial",
    "command": "cargo check --locked --release --no-default-features --features zakura-orbits-experimental --target wasm32-wasip1 --lib",
    "status": "pass",
    "scope": "serial build only; no WASI threads/JS",
})
records.append({
    "schema": SCHEMA,
    "record": "build_check",
    "name": "wasm32_unknown_orbits_serial",
    "command": "cargo check --locked --release --no-default-features --features zakura-orbits-experimental --target wasm32-unknown-unknown --lib",
    "status": "pass",
    "scope": "build-only; no execution claim",
})
records.append({
    "schema": SCHEMA,
    "record": "build_check",
    "name": "wasm32_wasip1_forced_multicore_rejected",
    "command": "cargo check --locked --release --no-default-features --features zakura,zakura-halo2-proofs/multicore --target wasm32-wasip1 --lib",
    "status": "expected_failure",
    "error_sample": error_lines[:8],
    "scope": "multicore/threads intentionally unsupported on wasm32 without atomics",
})

# ---------------------------------------------------------------------------
# Write atomically and print a concise summary table.
# ---------------------------------------------------------------------------
out_tmp = out_path + ".tmp"
with open(out_tmp, "w", encoding="utf-8") as handle:
    for rec in records:
        handle.write(json.dumps(rec, separators=(",", ":"), ensure_ascii=True) + "\n")
os.replace(out_tmp, out_path)

print(f"# wrote {len(records)} JSONL records to {out_path}")
for mode in ("base_1t", "base_2t", "base_4t", "base_default", "orbits_default", "orbits_1t"):
    info = formal_modes[mode]
    parts = []
    for circuit in ("cubic", "range-u64"):
        row = info["rows"][circuit]
        parts.append(
            f"{circuit} prove p50/p95={row['prove_p50_ms']:.2f}/{row['prove_p95_ms']:.2f}ms "
            f"verify p50/p95={row['verify_p50_ms']:.2f}/{row['verify_p95_ms']:.2f}ms"
        )
    print(
        f"# mode={mode} features={info['features']} threads={info['threads']} "
        f"observed_max_threads={info['observed_max_threads']} :: " + " | ".join(parts)
    )
for mode in ("base_probe", "orbits_probe"):
    print(
        f"# probe mode={mode} zero_check={all_zero_checks[mode]} "
        f"resource='{all_resource_probe_notes[mode]}'"
    )
print(
    f"# PoC checks: udon_native={udon_native_checks}/{udon_native_failures}, "
    f"udon_wasi={udon_wasi_checks}/{udon_wasi_failures}; wasm bytes "
    f"udon={os.path.getsize(udon_wasm)} bento={os.path.getsize(bento_wasm)}"
)
PY

echo "==> Zakura optimization evaluation PASS" >&2
echo "==> saved JSONL to $out" >&2
