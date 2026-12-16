#!/usr/bin/env bash
# Reproducible Native worker-control evidence for #122 T17 (Native multicore /
# serial baseline design).  This is measurement/probe evidence, not an
# acceptance gate or a production SLO benchmark.
#
# It records:
#   * cargo tree --locked -e features for Native zakura / verify-only /
#     minimal,zakura and wasm32-wasip1 / wasm32-unknown-unknown (feature graph
#     only; no targets are executed here);
#   * Native `--no-default-features --features zakura` cubic k=8 and range-u64
#     k=8 warm prove/verify with `RAYON_NUM_THREADS=1/2/4/unset` in separate
#     processes (runs>=20, warmup>=2), including observed max OS threads,
#     proof bytes, params/VK digests, and tampered-proof rejections;
#   * cross-mode proof interop through the existing public identity probe
#     (emit under 1 worker -> verify under default, and the reverse);
#   * resource-limit probe (witness byte cap and MAX_HANDLES) via the existing
#     matrix example.
#
# The Native archive still compiles the upstream multicore feature on all
# modes; RAYON_NUM_THREADS=1 is a single-worker reproduction control, not a
# strict-serial build.  WASI/Bare trees are serial (no rayon/threads feature).
#
# Environment:
#   ZAKURA_EXEC_MODES_OUT   output JSONL path
#                           (default docs/engineering/zakura-native-execution-modes.jsonl)
#   ZAKURA_EXEC_MODES_RUNS  measured runs per circuit (default 20; must be >=20)
#   ZAKURA_EXEC_MODES_WARMUP warmup iterations (default 2; must be >=2)
#   CARGO_TARGET_DIR        optional shared Cargo target directory
#
# Fails closed on missing tools, build/run failure, unexpected feature graph,
# invalid/empty JSONL, digest/proof-size mismatch, or nonzero probe exit.
set -euo pipefail

repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
crate_dir="$repo_root/rustcrypto-ffi"
cd "$repo_root"

fail() {
  printf 'bench_zakura_execution_modes: ERROR: %s\n' "$*" >&2
  exit 1
}

for tool in cargo rustc python3; do
  command -v "$tool" >/dev/null 2>&1 || fail "required tool not found on PATH: $tool"
done

runs="${ZAKURA_EXEC_MODES_RUNS:-20}"
warmup="${ZAKURA_EXEC_MODES_WARMUP:-2}"
if ! [[ "$runs" =~ ^[0-9]+$ ]] || [[ "$runs" -lt 20 ]]; then
  fail "ZAKURA_EXEC_MODES_RUNS must be an integer >= 20 (got '$runs')"
fi
if ! [[ "$warmup" =~ ^[0-9]+$ ]] || [[ "$warmup" -lt 2 ]]; then
  fail "ZAKURA_EXEC_MODES_WARMUP must be an integer >= 2 (got '$warmup')"
fi

out="${ZAKURA_EXEC_MODES_OUT:-$repo_root/docs/engineering/zakura-native-execution-modes.jsonl}"
case "$out" in
  /*) ;;
  *) out="$repo_root/$out" ;;
esac
mkdir -p "$(dirname "$out")"

target_dir="${CARGO_TARGET_DIR:-$crate_dir/target}"
mkdir -p "$target_dir"
target_dir="$(cd "$target_dir" && pwd)"
export CARGO_TARGET_DIR="$target_dir"

tmp_base="${TMPDIR:-/tmp/opencode}"
mkdir -p "$tmp_base"
tmp="$(mktemp -d "$tmp_base/zakura-exec-modes.XXXXXX")"
cleanup() {
  rm -rf -- "$tmp"
}
trap cleanup EXIT

raw_dir="$tmp/raw"
log_dir="$tmp/log"
mkdir -p "$raw_dir" "$log_dir"
feature_dir="$tmp/features"
mkdir -p "$feature_dir"
manifest="$tmp/modes.tsv"
: > "$manifest"

echo "==> Zakura execution modes: runs=$runs warmup=$warmup out=$out" >&2

# ---------------------------------------------------------------------------
# Feature graph capture (Native and wasm targets).
# ---------------------------------------------------------------------------
cd "$crate_dir"
capture_tree() {
  local name="$1"
  shift
  local log="$feature_dir/$name.txt"
  if ! cargo tree --locked -e features -f "{p} [{f}]" --prefix none "$@" >"$log" 2>&1; then
    cat "$log" >&2
    fail "cargo tree failed for $name"
  fi
}

capture_tree native_zakura --no-default-features --features zakura
capture_tree native_verify_only --no-default-features --features zakura-verify-only
capture_tree native_minimal_zakura --no-default-features --features minimal,zakura
capture_tree wasm32_wasip1_zakura --no-default-features --features zakura --target wasm32-wasip1
capture_tree wasm32_wasip1_verify_only --no-default-features --features zakura-verify-only --target wasm32-wasip1
capture_tree wasm32_unknown_unknown_zakura --no-default-features --features zakura --target wasm32-unknown-unknown

for native_tree in native_zakura native_verify_only native_minimal_zakura; do
  tree="$feature_dir/$native_tree.txt"
  grep -Fq 'zakura-halo2-proofs v4.0.0 [batch,multicore]' "$tree" \
    || fail "$native_tree tree missing zakura-halo2-proofs [batch,multicore]"
  grep -Fq 'maybe-rayon v0.1.1 [rayon,threads]' "$tree" \
    || fail "$native_tree tree missing maybe-rayon [rayon,threads]"
  grep -Fq 'rayon v1.' "$tree" \
    || fail "$native_tree tree missing rayon"
done

for wasm_tree in wasm32_wasip1_zakura wasm32_wasip1_verify_only wasm32_unknown_unknown_zakura; do
  tree="$feature_dir/$wasm_tree.txt"
  grep -Fq 'zakura-halo2-proofs v4.0.0 [batch]' "$tree" \
    || fail "$wasm_tree tree missing serial zakura-halo2-proofs [batch]"
  if grep -Fq 'zakura-halo2-proofs v4.0.0 [batch,multicore' "$tree"; then
    fail "$wasm_tree tree unexpectedly enables multicore"
  fi
  if grep -Fq 'maybe-rayon v0.1.1 [rayon,threads]' "$tree"; then
    fail "$wasm_tree tree unexpectedly enables maybe-rayon threads"
  fi
  if grep -Fq 'rayon v1.' "$tree"; then
    fail "$wasm_tree tree unexpectedly includes rayon"
  fi
done

# Verify-only compilation regression (native + wasm targets; build-only for wasm).
for spec in \
  "native-verify-only:--no-default-features --features zakura-verify-only" \
  "wasm32-wasip1-verify-only:--no-default-features --features zakura-verify-only --target wasm32-wasip1" \
  "wasm32-unknown-unknown-verify-only:--no-default-features --features zakura-verify-only --target wasm32-unknown-unknown"; do
  name="${spec%%:*}"
  args="${spec#*:}"
  log="$log_dir/check_${name}.log"
  if ! cargo check --locked --release $args --lib >"$log" 2>&1; then
    cat "$log" >&2
    fail "verify-only cargo check failed: $name"
  fi
done

# ---------------------------------------------------------------------------
# Build Native measurement example and identity probe.
# ---------------------------------------------------------------------------
echo "==> Building Native zakura matrix/identity examples" >&2
if ! cargo build --locked --release --no-default-features --features zakura \
    --example zakura_matrix_bench --example zakura_identity_probe \
    >"$log_dir/build.log" 2>&1; then
  cat "$log_dir/build.log" >&2
  fail "failed to build zakura_matrix_bench / zakura_identity_probe"
fi
matrix_bin="$target_dir/release/examples/zakura_matrix_bench"
identity_bin="$target_dir/release/examples/zakura_identity_probe"
[[ -x "$matrix_bin" ]] || fail "matrix example missing: $matrix_bin"
[[ -x "$identity_bin" ]] || fail "identity probe missing: $identity_bin"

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

for threads in 1 2 4 default; do
  if [[ "$threads" == "default" ]]; then
    mode="native_default"
  else
    mode="native_${threads}worker"
  fi
  raw="$raw_dir/${mode}.jsonl"
  log="$log_dir/${mode}.log"
  threads_file="$tmp/threads_${mode}.txt"
  echo "==> Running mode=$mode (runs=$runs warmup=$warmup)" >&2
  if [[ "$threads" == "default" ]]; then
    run_tracked "$threads_file" "$log" "$raw" \
      env -u RAYON_NUM_THREADS "${common_matrix_env[@]}" \
      ZAKURA_MATRIX_JSONL="$raw" "$matrix_bin"
  else
    run_tracked "$threads_file" "$log" "$raw" \
      env RAYON_NUM_THREADS="$threads" "${common_matrix_env[@]}" \
      ZAKURA_MATRIX_JSONL="$raw" "$matrix_bin"
  fi
  printf '%s\t%s\t%s\t%s\t%s\t%s\n' \
    "$mode" "formal" "$threads" "$threads_file" "$raw" "$log" >> "$manifest"
done

probe_raw="$raw_dir/resource_probe.jsonl"
probe_log="$log_dir/resource_probe.log"
probe_threads="$tmp/threads_resource_probe.txt"
echo "==> Running resource-limit probe (witness cap + MAX_HANDLES)" >&2
run_tracked "$probe_threads" "$probe_log" "$probe_raw" \
  env -u RAYON_NUM_THREADS \
    ZAKURA_MATRIX_RUNS=1 ZAKURA_MATRIX_WARMUP=1 ZAKURA_MATRIX_WARM_RUNS=1 \
    ZAKURA_MATRIX_KS=8 ZAKURA_MATRIX_MERKLE_KS= ZAKURA_MATRIX_ARB_MERKLE_KS= \
    ZAKURA_MATRIX_INTERLEAVE_KS=8 ZAKURA_MATRIX_MAX_PREPARES=128 \
    ZAKURA_MATRIX_SKIP_AUX=1 ZAKURA_MATRIX_RESOURCE_PROBE=1 \
    ZAKURA_MATRIX_JSONL="$probe_raw" "$matrix_bin"
printf '%s\t%s\t%s\t%s\t%s\t%s\n' \
  "native_default_resource_probe" "probe" "default" "$probe_threads" "$probe_raw" "$probe_log" >> "$manifest"

# ---------------------------------------------------------------------------
# Cross-mode proof interop: 1 worker emit -> default verify and reverse.
# The identity probe also enforces pinned VK/params digests, tampered proof
# rejection, tampered params artifact rejection, and wrong expected digest
# rejection in the fresh verify process.
# ---------------------------------------------------------------------------
run_identity_mode() {
  local threads="$1"
  local log="$2"
  shift 2
  if [[ "$threads" == "default" ]]; then
    if ! env -u RAYON_NUM_THREADS "$@" >"$log" 2>&1; then
      cat "$log" >&2
      fail "identity probe failed (mode=default): $*"
    fi
  else
    if ! env RAYON_NUM_THREADS="$threads" "$@" >"$log" 2>&1; then
      cat "$log" >&2
      fail "identity probe failed (mode=$threads): $*"
    fi
  fi
}

run_interop_pair() {
  local emit_mode="$1"
  local verify_mode="$2"
  local label="emit_${emit_mode}_verify_${verify_mode}"
  local dir="$tmp/$label"
  local emit_log="$log_dir/${label}_emit.log"
  local verify_log="$log_dir/${label}_verify.log"
  echo "==> Cross-mode identity interop: $label" >&2
  run_identity_mode "$emit_mode" "$emit_log" "$identity_bin" emit "$dir"
  run_identity_mode "$verify_mode" "$verify_log" "$identity_bin" verify "$dir"
  for expected in 'emit cubic: ok' 'emit range-u64: ok'; do
    grep -Fq "$expected" "$emit_log" || fail "$label emit log missing: $expected"
  done
  for expected in 'verify cubic: ok' 'verify range-u64: ok'; do
    grep -Fq "$expected" "$verify_log" || fail "$label verify log missing: $expected"
  done
  python3 - "$dir" "$tmp/${label}.meta.json" "$emit_mode" "$verify_mode" <<'PY'
import hashlib
import json
import pathlib
import sys

artifact_dir = pathlib.Path(sys.argv[1])
out_path = pathlib.Path(sys.argv[2])
emit_mode, verify_mode = sys.argv[3], sys.argv[4]
cases = {}
for case in ("cubic", "range-u64"):
    proof = (artifact_dir / f"{case}.proof").read_bytes()
    instances = (artifact_dir / f"{case}.instances").read_bytes()
    artifact = (artifact_dir / f"{case}.params.artifact").read_bytes()
    cases[case] = {
        "proof_bytes": len(proof),
        "proof_sha256": hashlib.sha256(proof).hexdigest(),
        "instances_bytes": len(instances),
        "params_artifact_bytes": len(artifact),
        "vk_digest": (artifact_dir / f"{case}.vkdigest").read_text().strip(),
        "params_digest": (artifact_dir / f"{case}.paramsdigest").read_text().strip(),
    }
record = {
    "schema": "zakura-native-execution-modes/v1",
    "record": "cross_mode_interop",
    "emit_mode": emit_mode,
    "verify_mode": verify_mode,
    "verify_exit": 0,
    "cases": cases,
    "negative_checks": [
        "tampered_proof_rejected",
        "tampered_params_artifact_rejected",
        "wrong_expected_params_digest_rejected",
    ],
    "scope": "existing public zakura_identity_probe emit/verify in separate processes; public artifacts only, no witness written",
}
out_path.write_text(json.dumps(record, separators=(",", ":"), ensure_ascii=True) + "\n")
PY
}

run_interop_pair 1 default
run_interop_pair default 1

# ---------------------------------------------------------------------------
# Merge, validate, and record metadata + raw matrix rows.
# ---------------------------------------------------------------------------
echo "==> Merging and validating JSONL records" >&2
python3 - "$tmp" "$out" "$repo_root" "$crate_dir" "$runs" "$warmup" <<'PY'
import datetime
import hashlib
import json
import os
import platform
import subprocess
import sys

tmp, out_path, repo_root, crate_dir, runs_s, warmup_s = sys.argv[1:]
runs = int(runs_s)
warmup = int(warmup_s)
SCHEMA = "zakura-native-execution-modes/v1"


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
        "zakura_halo2_proofs_multicore": any(
            "zakura-halo2-proofs v4.0.0 [batch,multicore" in line for line in relevant
        ),
        "maybe_rayon_threads": any(
            "maybe-rayon v0.1.1 [rayon,threads]" in line for line in relevant
        ),
        "rayon": any("rayon v1." in line for line in relevant),
    }


def pin(key):
    for line in read_text(os.path.join(repo_root, "ci", "toolchain.env")).splitlines():
        if line.startswith(key + "="):
            return line.split("=", 1)[1].strip()
    return None


def cgroup_text(path):
    try:
        return read_text(path).rstrip("\n")
    except OSError:
        return None


meta = {
    "schema": SCHEMA,
    "record": "meta",
    "generated_at_utc": datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
    "repo_commit": run_cmd(["git", "rev-parse", "HEAD"], cwd=repo_root),
    "cargo_lock_sha256": sha256_file(os.path.join(crate_dir, "Cargo.lock")),
    "rustc": run_cmd(["rustc", "--version"]),
    "cargo": run_cmd(["cargo", "--version"]),
    "toolchain_pins": {
        "ci_toolchain_env_rust": pin("RUST_TEST_VERSION"),
        "ci_toolchain_env_nim": pin("NIM_TEST_VERSION"),
        "ci_toolchain_env_wasi_sdk": pin("WASI_SDK_TEST_VERSION"),
        "ci_toolchain_env_wasmer": pin("WASMER_TEST_VERSION"),
        "rust_toolchain_toml_channel": "1.99.1",
    },
    "host": {
        "uname": platform.platform(),
        "architecture": platform.machine(),
        "nproc": int(run_cmd(["nproc"])),
        "cpu_affinity": sorted(os.sched_getaffinity(0)),
        "cpu_count_os": os.cpu_count(),
        "cpu_max_cgroup": cgroup_text("/sys/fs/cgroup/cpu.max"),
        "cpuset_cpus_effective_cgroup": cgroup_text("/sys/fs/cgroup/cpuset.cpus.effective"),
        "memory_max_cgroup": cgroup_text("/sys/fs/cgroup/memory.max"),
    },
    "matrix": {
        "runs": runs,
        "warmup": warmup,
        "formal": "runs>=20, warmup>=2, cubic k=8 and range-u64 k=8",
        "probe": "runs=1, warmup=1 witness cap + MAX_HANDLES probe (not a timing sample)",
        "target": "native",
        "features": "zakura",
        "build_command": "cargo build --locked --release --no-default-features --features zakura --example zakura_matrix_bench --example zakura_identity_probe",
        "modes": {
            "native_1worker": {"RAYON_NUM_THREADS": "1", "execution_mode": "single-worker control on upstream multicore Native archive"},
            "native_2worker": {"RAYON_NUM_THREADS": "2", "execution_mode": "two-worker control on upstream multicore Native archive"},
            "native_4worker": {"RAYON_NUM_THREADS": "4", "execution_mode": "four-worker control on upstream multicore Native archive"},
            "native_default": {"RAYON_NUM_THREADS": None, "execution_mode": "upstream multicore default (rayon global pool; worker count follows available CPUs)"},
        },
        "wasi_execution_mode": "wasm32-wasip1 serial build (no rayon/threads feature; executed via Wasmer per existing gate)",
        "bare_wasm_execution_mode": "wasm32-unknown-unknown serial build/link only; not executed",
    },
    "feature_graph": {
        "native_zakura": tree_summary(os.path.join(tmp, "features", "native_zakura.txt")),
        "native_verify_only": tree_summary(os.path.join(tmp, "features", "native_verify_only.txt")),
        "native_minimal_zakura": tree_summary(os.path.join(tmp, "features", "native_minimal_zakura.txt")),
        "wasm32_wasip1_zakura": tree_summary(os.path.join(tmp, "features", "wasm32_wasip1_zakura.txt")),
        "wasm32_wasip1_verify_only": tree_summary(os.path.join(tmp, "features", "wasm32_wasip1_verify_only.txt")),
        "wasm32_unknown_unknown_zakura": tree_summary(os.path.join(tmp, "features", "wasm32_unknown_unknown_zakura.txt")),
    },
    "verify_only_checks": {
        "native": "cargo check --locked --release --no-default-features --features zakura-verify-only --lib",
        "wasm32_wasip1": "cargo check --locked --release --no-default-features --features zakura-verify-only --target wasm32-wasip1 --lib",
        "wasm32_unknown_unknown": "cargo check --locked --release --no-default-features --features zakura-verify-only --target wasm32-unknown-unknown --lib",
        "status": "all exit 0 (build-only for wasm targets; no execution claim)",
    },
}

records = [meta]
expected_digests = None
observed_threads = {}
interop_by_emit = {}

with open(os.path.join(tmp, "modes.tsv"), "r", encoding="utf-8") as handle:
    for line in handle:
        line = line.rstrip("\n")
        if not line:
            continue
        mode, kind, threads_label, threads_file, raw_file, log_file = line.split("\t")
        observed = int(read_text(threads_file).strip() or "1")
        observed_threads[mode] = observed
        mode_records = []
        with open(raw_file, "r", encoding="utf-8") as raw:
            for raw_line in raw:
                raw_line = raw_line.strip()
                if not raw_line:
                    continue
                rec = json.loads(raw_line)
                rec["execution_mode_label"] = mode
                rec["execution_features"] = "zakura"
                rec["target"] = "native"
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
        elif kind == "probe":
            resource_rows = [
                r for r in measurement_recs if r.get("scenario") == "resource_limit_probe"
            ]
            if len(resource_rows) != 1:
                raise SystemExit(f"{mode}: missing resource_limit_probe row")
            row = resource_rows[0]
            note = row.get("note", "")
            if (
                not row.get("ok")
                or f"handle_cap={64} extra_rejected=ResourceLimit" not in note
                or "oversized_rejected=ResourceLimit" not in note
                or "released_all=64" not in note
            ):
                raise SystemExit(f"{mode}: resource probe row failed: {row}")

for label in ("emit_1_verify_default", "emit_default_verify_1"):
    meta_path = os.path.join(tmp, f"{label}.meta.json")
    interop = json.loads(read_text(meta_path))
    records.append(interop)
    interop_by_emit.setdefault(interop["emit_mode"], []).append(interop)

# Both emit modes must produce identical pinned digests and proof sizes.
for emit_mode, entries in interop_by_emit.items():
    for entry in entries:
        for circuit in ("cubic", "range-u64"):
            case = entry["cases"][circuit]
            if expected_digests is not None:
                params_digest, vk_digest, proof_bytes = expected_digests[circuit]
                if case["params_digest"] != params_digest or case["vk_digest"] != vk_digest \
                        or case["proof_bytes"] != proof_bytes:
                    raise SystemExit(
                        f"cross-mode identity mismatch for emit_mode={emit_mode} {circuit}: "
                        f"{case} vs {(params_digest, vk_digest, proof_bytes)}"
                    )

# Thread expectations: worker control 1/2/4 -> main + N observed max; default
# should be > 4 when the host provides more than 4 CPUs.
for mode, expected in (
    ("native_1worker", 2),
    ("native_2worker", 3),
    ("native_4worker", 5),
):
    if observed_threads.get(mode) != expected:
        raise SystemExit(
            f"{mode}: expected observed max process threads {expected}, got {observed_threads.get(mode)}"
        )
if observed_threads.get("native_default", 0) < 5:
    raise SystemExit(
        f"native_default: expected >4 observed process threads, got {observed_threads.get('native_default')}"
    )

out_meta = {
    "observed_max_process_threads_by_mode": observed_threads,
}
records[0].update(out_meta)

tmp_path = out_path + ".tmp"
with open(tmp_path, "w", encoding="utf-8") as handle:
    for rec in records:
        handle.write(json.dumps(rec, separators=(",", ":"), ensure_ascii=True) + "\n")
os.replace(tmp_path, out_path)

print(f"observed_threads={observed_threads}")
print(f"records={len(records)} out={out_path}")
PY

echo "==> Zakura execution modes evidence complete: $out" >&2
