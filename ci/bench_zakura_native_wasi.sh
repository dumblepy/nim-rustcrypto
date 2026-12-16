#!/usr/bin/env bash
# Reproducible Native + Wasmer/WASI benchmark evidence for #122 P2/T08/T09.
#
# This runs the SAME Nim benchmark source (tests/wasi/zakura_bench.nim) against
# all 12 reviewed Zakura/Pasta built-in statements and security target on:
#   * Native Linux x86_64 (Nim release binary, RAYON_NUM_THREADS=1 baseline)
#   * wasm32-wasip1 under pinned Wasmer (via ci/test_wasi.sh)
#
# It is measurement evidence, not an acceptance gate or production SLO.
# It records all 12 built-in circuits (runs>=20, warmup>=2, prove/verify/
# verifyPinned p50/p95, tampered-proof rejection, digests/sizes), plus the
# optional lifecycle probe enabled via ZAKURA_BENCH_LIFECYCLE=1:
#   * Native peak RSS for the single Native benchmark process;
#   * Wasmer process peak RSS measured with wait4(2) rusage.ru_maxrss in an
#     isolated Python child that execs ONLY the pinned Wasmer binary;
#   * WASI guest linear-memory capacity sampled in the benchmark source with
#     the benchmark-only __builtin_wasm_memory_size(0) hook (not product ABI);
#   * multi-handle/release/cache-eviction lifecycle records with explicit
#     scopes for Native /proc/self/status RSS and WASI linear memory.
#
# Environment:
#   WASI_SDK_PATH                WASI SDK 35 path (validated; default /opt/wasi-sdk)
#   WASMER                       Wasmer 7.6.0 executable (validated)
#   NIM                          Nim 2.2.12 executable (validated)
#   ZAKURA_BENCH_122_OUT         output JSONL path
#                                (default docs/engineering/zakura-benchmark-122-expanded.jsonl)
#   ZAKURA_BENCH_122_RUNS        measured runs per circuit (default 20; must be >= 20)
#   ZAKURA_BENCH_122_WARMUP      warmup iterations (default 2; must be >= 2)
#   ZAKURA_BENCH_122_TIMEOUT     Wasmer run timeout seconds (default 3600; >= 1)
#
# The script fails closed on missing/mismatched toolchains, missing native/WASI
# runners, failed builds, missing or invalid suite/lifecycle output, zero cases,
# runs < 20, warmup < 2, failed verification, missing Wasmer/Native RSS,
# Native/WASI statement/digest/size mismatch, or malformed JSONL types. There is
# no Node/JS fallback and no skip switch.
set -euo pipefail

repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$repo_root"

# shellcheck source=ci/lib/wasi_toolchain.sh
source "$repo_root/ci/lib/wasi_toolchain.sh"

fail() {
  printf 'bench_zakura_native_wasi: ERROR: %s\n' "$*" >&2
  exit 1
}

for tool in nim cargo rustc python3; do
  wasi_require_command "$tool"
done

# Fail closed on pinned Rust/Nim/WASI SDK/Wasmer toolchain and host tools.
wasi_validate_toolchain

case "$(uname -s)-$(uname -m)" in
  Linux-x86_64) native_target="linux-x86_64" ;;
  *)
    fail "unsupported Native benchmark host: $(uname -s)-$(uname -m) (expected container Ubuntu Linux x86_64)"
    ;;
esac

runs="${ZAKURA_BENCH_122_RUNS:-20}"
warmup="${ZAKURA_BENCH_122_WARMUP:-2}"
wasi_timeout="${ZAKURA_BENCH_122_TIMEOUT:-3600}"
if ! [[ "$runs" =~ ^[0-9]+$ ]] || [[ "$runs" -lt 20 ]]; then
  fail "ZAKURA_BENCH_122_RUNS must be an integer >= 20 (got '$runs')"
fi
if ! [[ "$warmup" =~ ^[0-9]+$ ]] || [[ "$warmup" -lt 2 ]]; then
  fail "ZAKURA_BENCH_122_WARMUP must be an integer >= 2 (got '$warmup')"
fi
if ! [[ "$wasi_timeout" =~ ^[1-9][0-9]*$ ]]; then
  fail "ZAKURA_BENCH_122_TIMEOUT must be a positive integer (got '$wasi_timeout')"
fi

out="${ZAKURA_BENCH_122_OUT:-$repo_root/docs/engineering/zakura-benchmark-122-expanded.jsonl}"
case "$out" in
  /*) ;;
  *) out="$repo_root/$out" ;;
esac
mkdir -p "$(dirname "$out")"

temp_base="${TMPDIR:-/tmp/opencode}"
mkdir -p "$temp_base" || fail "failed to create temporary base directory: $temp_base"
work_root="$(mktemp -d "$temp_base/zakura-bench-122.XXXXXX")" || \
  fail "failed to create temporary workspace under: $temp_base"
cleanup() {
  rm -rf -- "$work_root"
}
trap cleanup EXIT

echo "==> Building wasm32-wasip1 zakura bundle (features=full,zakura profile=zakura policy=any)" >&2
if ! bash "$repo_root/ci/build_test_archives.sh" \
    --target wasm32-wasip1 \
    --profile release \
    --features full,zakura \
    --profile-label zakura \
    --policy any; then
  fail "wasm32-wasip1 archive build failed"
fi

echo "==> Building $native_target zakura bundle (features=full,zakura profile=zakura policy=any)" >&2
if ! bash "$repo_root/ci/build_test_archives.sh" \
    --target "$native_target" \
    --profile release \
    --features full,zakura \
    --profile-label zakura \
    --policy any; then
  fail "$native_target archive build failed"
fi

# ---------------------------------------------------------------------------
# Native Nim compile + run with peak RSS measurement.
# ---------------------------------------------------------------------------
native_bin="$work_root/zakura_bench_native"
native_build_log="$work_root/native-build.log"
nim_args=(
  c
  --hints:off
  --warnings:off
  --path:src
  -d:rustcryptoZakura
  "-d:rustCryptoProfile=zakura"
  -d:rustcryptoTestProfile=zakura
  -d:rustcryptoTestEntrypoint=zakura_bench
  -d:release
  "-d:zakuraBenchRuns=$runs"
  "-d:zakuraBenchWarmup=$warmup"
  "--nimcache:$work_root/nimcache-native"
  "-o:$native_bin"
  tests/wasi/zakura_bench.nim
)
echo "==> Compiling Native benchmark source (runs=$runs warmup=$warmup)" >&2
if ! "$NIM_BIN" "${nim_args[@]}" >"$native_build_log" 2>&1; then
  cat "$native_build_log" >&2
  fail "Native Nim compile failed"
fi
if [[ ! -x "$native_bin" ]]; then
  fail "Native benchmark binary is missing: $native_bin"
fi

native_stdout="$work_root/native.stdout"
native_stderr="$work_root/native.stderr"
time_log="$work_root/native-time.log"
rss_kib=""
rss_source=""
native_run_env=(env "RAYON_NUM_THREADS=1" "ZAKURA_BENCH_LIFECYCLE=1" \
  "ZAKURA_BENCH_RUNS=$runs" "ZAKURA_BENCH_WARMUP=$warmup")
echo "==> Running Native benchmark (RAYON_NUM_THREADS=1, lifecycle=1)" >&2
if [[ -x /usr/bin/time ]] && /usr/bin/time -v true >/dev/null 2>&1; then
  if ! /usr/bin/time -v -o "$time_log" "${native_run_env[@]}" "$native_bin" \
      >"$native_stdout" 2>"$native_stderr"; then
    cat "$native_stdout" >&2 || true
    cat "$native_stderr" >&2 || true
    cat "$time_log" >&2 || true
    fail "Native benchmark failed"
  fi
  rss_kib="$(sed -n 's/^[[:space:]]*Maximum resident set size (kbytes):[[:space:]]*//p' \
    "$time_log" | tail -n 1 | tr -d '[:space:]')"
  rss_source="/usr/bin/time -v Maximum resident set size (kbytes)"
else
  rss_json="$work_root/native-rss.json"
  if ! python3 - "$native_bin" "$native_stdout" "$native_stderr" "$rss_json" \
      "$runs" "$warmup" <<'PY'
import json
import os
import resource
import subprocess
import sys

binary, stdout_path, stderr_path, rss_path, runs, warmup = sys.argv[1:7]
env = dict(os.environ)
env["RAYON_NUM_THREADS"] = "1"
env["ZAKURA_BENCH_LIFECYCLE"] = "1"
env["ZAKURA_BENCH_RUNS"] = runs
env["ZAKURA_BENCH_WARMUP"] = warmup
with open(stdout_path, "w", encoding="utf-8") as out, open(
    stderr_path, "w", encoding="utf-8"
) as err:
    proc = subprocess.run([binary], stdout=out, stderr=err, env=env)
if proc.returncode != 0:
    raise SystemExit(proc.returncode)
usage = resource.getrusage(resource.RUSAGE_CHILDREN)
with open(rss_path, "w", encoding="utf-8") as handle:
    json.dump(
        {
            "rss_kib": int(usage.ru_maxrss),
            "source": "python resource.getrusage(RUSAGE_CHILDREN).ru_maxrss in a fresh helper process (Linux KiB)",
        },
        handle,
    )
PY
  then
    cat "$native_stdout" >&2 || true
    cat "$native_stderr" >&2 || true
    fail "Native benchmark or RSS fallback measurement failed"
  fi
  rss_kib="$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["rss_kib"])' "$rss_json")"
  rss_source="python resource.getrusage(RUSAGE_CHILDREN).ru_maxrss in a fresh helper process (Linux KiB)"
fi
if [[ ! "$rss_kib" =~ ^[0-9]+$ ]] || [[ "$rss_kib" -le 0 ]]; then
  fail "Native peak RSS measurement is missing or invalid (got '$rss_kib')"
fi

# ---------------------------------------------------------------------------
# WASI compile/link/validate/run via ci/test_wasi.sh (pinned Wasmer).
# Measure ONLY the actual Wasmer run subprocess rusage using wait4(2) in an
# isolated fresh Python helper, avoiding RUSAGE_CHILDREN contamination from
# build/compiler tools.
# ---------------------------------------------------------------------------
if [[ ! -f "$repo_root/ci/test_wasi.sh" ]]; then
  fail "WASI runner is missing: ci/test_wasi.sh"
fi
wasmer_wrapper="$work_root/wasmer-rss-wrapper"
wasmer_rss_helper="$work_root/wasmer_rss_helper.py"
wasmer_rss_json="$work_root/wasi-wasmer-rss.json"
cat > "$wasmer_wrapper" <<'SH'
#!/usr/bin/env bash
set -euo pipefail
if [[ "${1:-}" == "run" ]]; then
  exec python3 "$ZB_WASMER_RSS_HELPER" "$ZB_REAL_WASMER" "$ZB_WASMER_RSS_JSON" "$@"
fi
exec "$ZB_REAL_WASMER" "$@"
SH
chmod +x "$wasmer_wrapper"
cat > "$wasmer_rss_helper" <<'PY'
#!/usr/bin/env python3
"""Run exactly one Wasmer process as a direct child and record wait4 rusage."""
import json
import os
import sys

real_wasmer, out_path = sys.argv[1], sys.argv[2]
args = sys.argv[3:]
pid = os.fork()
if pid == 0:
    try:
        os.execv(real_wasmer, [real_wasmer] + args)
    except BaseException as error:  # pragma: no cover - failure path
        print(f"wasmer_rss_helper: exec failed: {error}", file=sys.stderr)
        os._exit(127)

_, status, rusage = os.wait4(pid, 0)
if os.WIFEXITED(status):
    exit_code = os.WEXITSTATUS(status)
elif os.WIFSIGNALED(status):
    exit_code = 128 + os.WTERMSIG(status)
else:
    exit_code = 1
try:
    with open(out_path, "w", encoding="utf-8") as handle:
        json.dump(
            {
                "peak_rss_kib": int(rusage.ru_maxrss),
                "source": "wait4(2) rusage.ru_maxrss for the single Wasmer run subprocess (Linux KiB)",
                "scope": "single Wasmer process running the whole zakura_bench WASI module (12 built-in circuits + lifecycle probe); excludes build/compiler processes",
            },
            handle,
        )
except OSError as error:
    print(f"wasmer_rss_helper: failed to write rss json: {error}", file=sys.stderr)
    if exit_code == 0:
        exit_code = 1
raise SystemExit(exit_code)
PY
export ZB_REAL_WASMER="$WASMER_BIN"
export ZB_WASMER_RSS_HELPER="$wasmer_rss_helper"
export ZB_WASMER_RSS_JSON="$wasmer_rss_json"

wasi_artifacts="$work_root/wasi-artifacts"
wasi_runner_log="$work_root/wasi-runner.log"
echo "==> Running WASI benchmark via ci/test_wasi.sh (Wasmer, timeout=${wasi_timeout}s, lifecycle=1)" >&2
if ! WASMER="$wasmer_wrapper" WASI_ARTIFACT_DIR="$wasi_artifacts" \
    bash "$repo_root/ci/test_wasi.sh" \
    --contract-only \
    --source tests/wasi/zakura_bench.nim \
    --features full,zakura \
    --profile-label zakura \
    --policy any \
    --nim-define rustcryptoZakura \
    --env "ZAKURA_BENCH_RUNS=$runs" \
    --env "ZAKURA_BENCH_WARMUP=$warmup" \
    --env "ZAKURA_BENCH_LIFECYCLE=1" \
    --no-prepare-archives \
    --timeout "$wasi_timeout" \
    >"$wasi_runner_log" 2>&1; then
  cat "$wasi_runner_log" >&2
  fail "WASI benchmark test_wasi.sh failed"
fi
cat "$wasi_runner_log" >&2

saved_stdout="$(find "$wasi_artifacts" -type f -name stdout.log -print | sort)"
if [[ -z "$saved_stdout" || "$saved_stdout" == *$'\n'* ]]; then
  fail "expected exactly one saved WASI stdout.log artifact"
fi
if [[ ! -s "$saved_stdout" ]]; then
  fail "saved WASI stdout.log is empty: $saved_stdout"
fi
wasi_stdout="$work_root/wasi.stdout"
cp "$saved_stdout" "$wasi_stdout"

saved_wasm="$(find "$wasi_artifacts" -type f -name '*.wasm' -print | sort)"
if [[ -z "$saved_wasm" || "$saved_wasm" == *$'\n'* ]]; then
  fail "expected exactly one saved WASI wasm artifact"
fi
wasm_bytes="$(wc -c < "$saved_wasm" | tr -d '[:space:]')"
native_bin_bytes="$(wc -c < "$native_bin" | tr -d '[:space:]')"
if [[ ! -s "$wasmer_rss_json" ]]; then
  fail "Wasmer wait4 RSS measurement file is missing: $wasmer_rss_json"
fi

# Toolchain/environment metadata recorded with every JSONL record.
commit="$(git -C "$repo_root" rev-parse HEAD 2>/dev/null || printf 'unknown')"
host_triple="$(rustc -vV | sed -n 's/^host: //p' | head -n 1)"
nim_version="$("$NIM_BIN" --version 2>&1 | head -n 1 | tr -d '\r')"
rust_version="$(rustc --version)"
cargo_version="$(cargo --version)"
wasmer_version="$("$WASMER_BIN" --version 2>&1 | head -n 1 | tr -d '\r')"
wasi_sdk_version="$(head -n 1 "$WASI_SDK_PATH/VERSION" | tr -d '[:space:]')"

export ZB_NATIVE_STDOUT="$native_stdout"
export ZB_WASI_STDOUT="$wasi_stdout"
export ZB_OUT="$out"
export ZB_REPO_ROOT="$repo_root"
export ZB_NATIVE_TARGET="$native_target"
export ZB_RUNS="$runs"
export ZB_WARMUP="$warmup"
export ZB_TIMEOUT="$wasi_timeout"
export ZB_RSS_KIB="$rss_kib"
export ZB_RSS_SOURCE="$rss_source"
export ZB_WASI_RSS_JSON="$wasmer_rss_json"
export ZB_WASM_BYTES="$wasm_bytes"
export ZB_NATIVE_BIN_BYTES="$native_bin_bytes"
export ZB_COMMIT="$commit"
export ZB_HOST_TRIPLE="$host_triple"
export ZB_NIM_VERSION="$nim_version"
export ZB_RUST_VERSION="$rust_version"
export ZB_CARGO_VERSION="$cargo_version"
export ZB_WASMER_VERSION="$wasmer_version"
export ZB_WASI_SDK_VERSION="$wasi_sdk_version"

echo "==> Validating Native/WASI records and writing JSONL" >&2
python3 - <<'PY'
import datetime
import hashlib
import json
import os
import platform
import re
import sys

SCHEMA = "zakura-bench-122-v2"
EXPECTED_CIRCUITS = {
    "cubic": (1, 8),
    "poseidon-preimage": (2, 8),
    "range-u64": (3, 8),
    "value-conservation": (4, 9),
    "merkle-membership-32": (5, 11),
    "range-u128": (6, 9),
    "conditional-select": (7, 8),
    "equality-nonzero": (8, 8),
    "note-commitment": (9, 8),
    "nullifier": (10, 8),
    "arbitrary-depth-merkle": (11, 11),
    "u128-conservation": (12, 11),
}
MATCH_FIELDS = (
    "schema", "scheme", "curve_field", "profile_id", "security_target_bits",
    "security_model", "full_zk", "circuit", "circuit_id", "circuit_version",
    "k", "domain_rows", "statement", "witness_bytes", "instance_columns",
    "instance_values", "warmup", "runs", "prepare_scope",
    "prepare_params_cache_state", "prepare_process_cold",
    "prepare_params_cache_basis", "verify_pinned_valid",
    "invalid_proof_runs", "invalid_proof_rejected", "proof_bytes",
    "public_instances_bytes", "params_artifact_bytes", "params_digest",
    "vk_digest", "pk_digest", "vk_artifact_bytes", "pk_artifact_bytes",
    "constraints", "used_rows", "constraint_count", "gate_count",
    "circuit_metadata_note",
)
LIFECYCLE_MATCH_FIELDS = (
    "schema", "step", "operation", "circuit", "circuit_id", "k",
    "handle_slot", "live_handles", "configured_max_handles",
    "params_artifact_bytes", "verify_ok", "params_cache_configured_max_entries",
    "params_cache_configured_max_bytes", "cache_state_note",
)
EXPECTED_LIFECYCLE_COUNT = 22


def fail(message):
    print(f"bench_zakura_native_wasi: ERROR: {message}", file=sys.stderr)
    raise SystemExit(1)


def require_int(record, field, path, minimum=0):
    value = record.get(field)
    if not isinstance(value, int) or isinstance(value, bool) or value < minimum:
        fail(f"invalid integer field {field} for {record.get('circuit', record.get('step'))} in {path}: {value!r}")
    return value


def require_number(record, field, path):
    value = record.get(field)
    if not isinstance(value, (int, float)) or isinstance(value, bool) or value < 0:
        fail(f"invalid timing field {field} for {record.get('circuit', record.get('step'))} in {path}: {value!r}")
    return value


def require_str(record, field, path, allow_empty=False):
    value = record.get(field)
    if not isinstance(value, str) or (not allow_empty and not value):
        fail(f"invalid string field {field} for {record.get('circuit', record.get('step'))} in {path}")
    return value


def validate_circuit_record(record, expected_target, expected_runs, expected_warmup, path):
    if record.get("schema") != SCHEMA:
        fail(f"unexpected schema in {path}: {record.get('schema')}")
    if record.get("target") != expected_target:
        fail(f"target mismatch in {path}: expected {expected_target}, got {record.get('target')}")
    circuit = record.get("circuit")
    if circuit not in EXPECTED_CIRCUITS:
        fail(f"unexpected circuit in {path}: {circuit}")
    circuit_id, k = EXPECTED_CIRCUITS[circuit]
    if record.get("circuit_id") != circuit_id or record.get("k") != k:
        fail(f"circuit id/k mismatch for {circuit} in {path}")
    if record.get("domain_rows") != (1 << k):
        fail(f"domain_rows mismatch for {circuit} in {path}")
    if record.get("runs") != expected_runs or record.get("warmup") != expected_warmup:
        fail(f"runs/warmup mismatch for {circuit} in {path}")
    if record.get("runs", 0) < 20 or record.get("warmup", 0) < 2:
        fail(f"runs/warmup below evidence minimum for {circuit} in {path}")
    if record.get("invalid_proof_rejected") is not True:
        fail(f"invalid proof rejection not confirmed for {circuit} in {path}")
    if record.get("invalid_proof_runs") != expected_runs:
        fail(f"invalid proof sample count mismatch for {circuit} in {path}")
    if record.get("verify_pinned_valid") is not True:
        fail(f"verifyPinned valid marker missing for {circuit} in {path}")
    for field in ("prepare_scope", "prepare_params_cache_basis", "circuit_metadata_note"):
        require_str(record, field, path)
    if record.get("prepare_params_cache_state") not in ("hit", "miss"):
        fail(f"prepare_params_cache_state invalid for {circuit} in {path}")
    if not isinstance(record.get("prepare_process_cold"), bool):
        fail(f"prepare_process_cold invalid for {circuit} in {path}")
    params_artifact_bytes = require_int(record, "params_artifact_bytes", path, 65)
    require_int(record, "proof_bytes", path, 1)
    require_int(record, "public_instances_bytes", path, 1)
    require_int(record, "witness_bytes", path, 1)
    require_int(record, "instance_columns", path, 1)
    require_int(record, "instance_values", path, 1)
    if not isinstance(record.get("statement"), str) or not record["statement"]:
        fail(f"statement missing for {circuit} in {path}")
    for field in (
        "prepare_ms", "prove_p50_ms", "prove_p95_ms", "prove_min_ms",
        "prove_max_ms", "verify_p50_ms", "verify_p95_ms", "verify_min_ms",
        "verify_max_ms", "verify_pinned_p50_ms", "verify_pinned_p95_ms",
        "invalid_proof_verify_p50_ms", "invalid_proof_verify_p95_ms",
    ):
        require_number(record, field, path)
    for field in ("params_digest", "vk_digest", "pk_digest"):
        value = record.get(field)
        if not isinstance(value, str) or not re.fullmatch(r"[0-9a-f]{64}", value):
            fail(f"invalid digest field {field} for {circuit} in {path}")
    if record.get("vk_artifact_bytes") is not None or record.get("pk_artifact_bytes") is not None:
        fail(f"canonical VK/PK artifact bytes must be null for {circuit} in {path}")
    require_str(record, "key_artifact_note", path)
    if record.get("constraints") is not None or record.get("used_rows") is not None:
        fail(f"Nim constraint/used_rows must be null for {circuit} in {path}")
    if record.get("constraint_count") is not None or record.get("gate_count") is not None:
        fail(f"Nim constraint_count/gate_count must be null for {circuit} in {path}")
    pages = record.get("linear_memory_pages_max_sampled")
    mem_bytes = record.get("linear_memory_bytes_capacity_max_sampled")
    require_int(record, "linear_memory_page_size_bytes", path, 65536)
    if record.get("linear_memory_page_size_bytes") != 65536:
        fail(f"linear memory page size mismatch for {circuit} in {path}")
    require_str(record, "linear_memory_sampling_scope", path)
    if expected_target == "wasi":
        require_int(record, "linear_memory_pages_max_sampled", path, 1)
        if mem_bytes != pages * 65536:
            fail(f"linear memory capacity mismatch for {circuit} in {path}: {mem_bytes} != {pages}*65536")
        if "sampled" not in record["linear_memory_sampling_scope"]:
            fail(f"WASI linear memory scope not labelled sampled for {circuit} in {path}")
    else:
        if pages is not None or mem_bytes is not None:
            fail(f"Native linear memory fields must be null for {circuit} in {path}")
        if "not-applicable" not in record["linear_memory_sampling_scope"]:
            fail(f"Native linear memory scope not labelled not-applicable for {circuit} in {path}")


def validate_lifecycle_record(record, expected_target, path):
    if record.get("schema") != SCHEMA:
        fail(f"unexpected lifecycle schema in {path}: {record.get('schema')}")
    if record.get("target") != expected_target:
        fail(f"lifecycle target mismatch in {path}: {record.get('target')}")
    require_str(record, "step", path)
    operation = require_str(record, "operation", path)
    if operation not in ("snapshot", "prepare", "prove_verify", "release", "cache_prepare", "cache_revisit"):
        fail(f"unexpected lifecycle operation in {path}: {operation}")
    require_str(record, "circuit", path)
    circuit_id = require_int(record, "circuit_id", path)
    require_int(record, "k", path)
    slot = record.get("handle_slot")
    if slot is not None and (not isinstance(slot, int) or isinstance(slot, bool) or slot < 1 or slot > 4):
        fail(f"invalid handle_slot in {path}: {slot!r}")
    require_int(record, "live_handles", path)
    if record.get("live_handles") > 4:
        fail(f"lifecycle live_handles unexpectedly above safe probe bound in {path}")
    if record.get("configured_max_handles") != 64:
        fail(f"configured_max_handles mismatch in {path}")
    artifact_bytes = record.get("params_artifact_bytes")
    if artifact_bytes is not None:
        if not isinstance(artifact_bytes, int) or isinstance(artifact_bytes, bool) or artifact_bytes <= 64:
            fail(f"invalid lifecycle params_artifact_bytes in {path}")
    for field in ("prepare_ms", "prove_ms", "verify_ms"):
        value = record.get(field)
        if value is not None and (not isinstance(value, (int, float)) or isinstance(value, bool) or value < 0):
            fail(f"invalid lifecycle timing {field} in {path}")
    verify_ok = record.get("verify_ok")
    if verify_ok is not None and not isinstance(verify_ok, bool):
        fail(f"invalid verify_ok in {path}")
    if record.get("params_cache_configured_max_entries") != 4:
        fail(f"params cache entry cap mismatch in {path}")
    if record.get("params_cache_configured_max_bytes") != 16 * 1024 * 1024:
        fail(f"params cache byte cap mismatch in {path}")
    for field in ("params_cache_note", "cache_state_note", "native_rss_source",
                  "linear_memory_sampling_scope", "allocator_note", "scope_note"):
        require_str(record, field, path)
    require_int(record, "linear_memory_page_size_bytes", path, 65536)
    rss = record.get("native_vm_rss_kib")
    hwm = record.get("native_vm_hwm_kib")
    pages = record.get("linear_memory_pages_sampled")
    mem_bytes = record.get("linear_memory_bytes_capacity_sampled")
    if expected_target == "wasi":
        if rss is not None or hwm is not None:
            fail(f"WASI lifecycle host RSS must be null in guest record {path}")
        if "not-applicable" not in record["native_rss_source"]:
            fail(f"WASI lifecycle native_rss_source not explicit in {path}")
        require_int(record, "linear_memory_pages_sampled", path, 1)
        if mem_bytes != pages * 65536:
            fail(f"WASI lifecycle linear memory capacity mismatch in {path}")
    else:
        require_int(record, "native_vm_rss_kib", path, 1)
        require_int(record, "native_vm_hwm_kib", path, 1)
        if pages is not None or mem_bytes is not None:
            fail(f"Native lifecycle linear memory must be null in {path}")
        if "not-applicable" not in record["linear_memory_sampling_scope"]:
            fail(f"Native lifecycle linear memory scope not explicit in {path}")


def parse_suite(path, expected_target, expected_runs, expected_warmup):
    all_records = []
    circuits = {}
    lifecycle = []
    executed_count = 0
    failed_count = 0
    with open(path, "r", encoding="utf-8") as handle:
        for raw_line in handle:
            line = raw_line.rstrip("\r\n")
            stripped = line.strip()
            if not stripped:
                continue
            if stripped.startswith("ZAKURA_BENCH_JSON "):
                payload = stripped[len("ZAKURA_BENCH_JSON "):]
                try:
                    record = json.loads(payload)
                except json.JSONDecodeError as exc:
                    fail(f"invalid JSON in {path}: {exc}")
                if not isinstance(record, dict):
                    fail(f"JSON record is not an object in {path}")
                record_type = record.get("record")
                if record_type == "circuit":
                    validate_circuit_record(record, expected_target, expected_runs, expected_warmup, path)
                    if record["circuit"] in circuits:
                        fail(f"duplicate circuit record {record['circuit']} in {path}")
                    circuits[record["circuit"]] = record
                elif record_type == "lifecycle":
                    validate_lifecycle_record(record, expected_target, path)
                    lifecycle.append(record)
                else:
                    fail(f"unexpected record type in {path}: {record_type}")
                all_records.append(record)
            elif stripped == "WASI_TESTS_EXECUTED 1":
                executed_count += 1
            elif stripped == "WASI_TESTS_FAILED 0":
                failed_count += 1
            elif stripped.startswith("WASI_TESTS_EXECUTED ") or stripped.startswith("WASI_TESTS_FAILED "):
                fail(f"unexpected summary line in {path}: {stripped}")
            elif stripped.startswith("ZAKURA_BENCH_ERROR "):
                fail(f"benchmark reported error in {path}: {stripped}")
    if set(circuits) != set(EXPECTED_CIRCUITS):
        fail(f"circuit set mismatch in {path}: got {sorted(circuits)}")
    if len(lifecycle) != EXPECTED_LIFECYCLE_COUNT:
        fail(f"expected {EXPECTED_LIFECYCLE_COUNT} lifecycle records in {path}, got {len(lifecycle)}")
    lifecycle_steps = [item["step"] for item in lifecycle]
    for required_step in (
        "open_handle_1", "prove_verify_handle_1", "release_handle_4",
        "cache_prepare_k8", "cache_prepare_k9", "cache_prepare_k10",
        "cache_prepare_k11", "cache_prepare_k12", "cache_revisit_k8",
        "cache_revisit_k9", "final_snapshot",
    ):
        if required_step not in lifecycle_steps:
            fail(f"missing lifecycle step {required_step} in {path}")
    if executed_count != 1 or failed_count != 1:
        fail(
            f"expected exactly one WASI_TESTS_EXECUTED 1 and WASI_TESTS_FAILED 0 "
            f"in {path}, got {executed_count}/{failed_count}"
        )
    return all_records, circuits, lifecycle


env = os.environ
expected_runs = int(env["ZB_RUNS"])
expected_warmup = int(env["ZB_WARMUP"])
native_all, native_circuits, native_lifecycle = parse_suite(
    env["ZB_NATIVE_STDOUT"], "native", expected_runs, expected_warmup
)
wasi_all, wasi_circuits, wasi_lifecycle = parse_suite(
    env["ZB_WASI_STDOUT"], "wasi", expected_runs, expected_warmup
)

for circuit in EXPECTED_CIRCUITS:
    left = native_circuits[circuit]
    right = wasi_circuits[circuit]
    for field in MATCH_FIELDS:
        if left.get(field) != right.get(field):
            fail(
                f"Native/WASI same-statement/security mismatch for {circuit} field {field}: "
                f"{left.get(field)!r} != {right.get(field)!r}"
            )

if len(native_lifecycle) != len(wasi_lifecycle):
    fail("Native/WASI lifecycle record count mismatch")
for index, (left, right) in enumerate(zip(native_lifecycle, wasi_lifecycle)):
    for field in LIFECYCLE_MATCH_FIELDS:
        if left.get(field) != right.get(field):
            fail(
                f"Native/WASI lifecycle mismatch at record {index} field {field}: "
                f"{left.get(field)!r} != {right.get(field)!r}"
            )

with open(env["ZB_WASI_RSS_JSON"], "r", encoding="utf-8") as handle:
    try:
        wasmer_rss = json.load(handle)
    except json.JSONDecodeError as exc:
        fail(f"invalid Wasmer RSS JSON: {exc}")
if not isinstance(wasmer_rss, dict):
    fail("Wasmer RSS JSON is not an object")
wasmer_peak_rss = wasmer_rss.get("peak_rss_kib")
if not isinstance(wasmer_peak_rss, int) or isinstance(wasmer_peak_rss, bool) or wasmer_peak_rss <= 0:
    fail(f"invalid Wasmer peak_rss_kib: {wasmer_peak_rss!r}")
wasmer_rss_source = wasmer_rss.get("source")
wasmer_rss_scope = wasmer_rss.get("scope")
if not isinstance(wasmer_rss_source, str) or "wait4" not in wasmer_rss_source:
    fail(f"Wasmer RSS source missing/not wait4: {wasmer_rss_source!r}")
if not isinstance(wasmer_rss_scope, str) or not wasmer_rss_scope:
    fail("Wasmer RSS scope missing")

repo_root = env["ZB_REPO_ROOT"]
cargo_lock_path = os.path.join(repo_root, "rustcrypto-ffi", "Cargo.lock")
with open(cargo_lock_path, "rb") as handle:
    cargo_lock_sha256 = hashlib.sha256(handle.read()).hexdigest()

cpu_model = "unknown"
try:
    with open("/proc/cpuinfo", "r", encoding="utf-8") as handle:
        for line in handle:
            if line.lower().startswith("model name"):
                cpu_model = line.split(":", 1)[1].strip()
                break
except OSError:
    pass


def read_text(path):
    try:
        with open(path, "r", encoding="utf-8") as handle:
            return handle.read().strip()
    except OSError:
        return "unavailable"


cgroup_cpu_max = read_text("/sys/fs/cgroup/cpu.max")
cgroup_memory_max = read_text("/sys/fs/cgroup/memory.max")
timestamp = datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
native_peak_rss = int(env["ZB_RSS_KIB"])
wasm_bytes = int(env["ZB_WASM_BYTES"])
native_binary_bytes = int(env["ZB_NATIVE_BIN_BYTES"])

metadata = {
    "measurement_date_utc": timestamp,
    "commit": env["ZB_COMMIT"],
    "cargo_lock_sha256": cargo_lock_sha256,
    "features": "full,zakura",
    "profile": "vesta-ipa",
    "profile_label": "zakura",
    "policy": "any",
    "host_os": platform.system(),
    "host_kernel": platform.release(),
    "host_arch": platform.machine(),
    "host_cpu_model": cpu_model,
    "cpu_count": os.cpu_count(),
    "cpu_limit_cgroup": cgroup_cpu_max,
    "memory_limit_cgroup": cgroup_memory_max,
    "native_target": env["ZB_NATIVE_TARGET"],
    "host_triple": env["ZB_HOST_TRIPLE"],
    "nim_version": env["ZB_NIM_VERSION"],
    "rust_version": env["ZB_RUST_VERSION"],
    "cargo_version": env["ZB_CARGO_VERSION"],
    "wasmer_version": env["ZB_WASMER_VERSION"],
    "wasi_sdk_version": env["ZB_WASI_SDK_VERSION"],
    "runs_requirement": "runs>=20, warmup>=2",
    "benchmark_timeout_seconds": int(env["ZB_TIMEOUT"]),
    "native_rayon_num_threads": 1,
    "native_execution_mode": (
        "single-thread baseline via RAYON_NUM_THREADS=1; the Native archive still "
        "compiles the upstream multicore feature but the global pool is limited to 1"
    ),
    "fixture_revision": "zakura-bench-builtin-synthetic-v2",
    "fixture_note": (
        "deterministic synthetic witnesses and statements are constructed in source; "
        "no witness bytes or secret material are logged, stored, or included"
    ),
    "params_artifact_note": (
        "params_artifact_bytes is the strict wrapper RCZKURPS public params artifact "
        "length for the same k; params are also identified by params_digest. "
        "Canonical VK/PK wire artifacts remain unavailable in upstream 4.0.0"
    ),
    "jsonl_schema_note": (
        "schema v2 keeps all v1 circuit fields and adds T08 prepare scopes, "
        "verifyPinned timing, explicit metadata/linear-memory fields, and lifecycle records"
    ),
}

merged_records = []
for target, records in (("native", native_all), ("wasi", wasi_all)):
    for record in records:
        item = dict(record)
        item.update(metadata)
        item["target"] = target
        if target == "native":
            item["runner"] = "nim-native-release"
            item["target_triple"] = env["ZB_HOST_TRIPLE"]
            item["peak_rss_kib"] = native_peak_rss
            item["peak_rss_source"] = env["ZB_RSS_SOURCE"]
            item["peak_rss_scope"] = (
                "process-wide peak RSS for the single Native benchmark process covering "
                "12 built-in circuits and the lifecycle probe; Linux KiB, not per-circuit"
            )
            item["memory_scope"] = (
                "Native process RSS only (per-step VmRSS/VmHWM in lifecycle records); "
                "Native has no Wasm linear memory; allocator usage is not separately measured"
            )
            item["wasm_bytes"] = None
            item["native_binary_bytes"] = native_binary_bytes
        else:
            item["runner"] = "wasmer-wasi-wasm32-wasip1"
            item["target_triple"] = "wasm32-wasip1"
            item["peak_rss_kib"] = wasmer_peak_rss
            item["peak_rss_source"] = wasmer_rss_source
            item["peak_rss_scope"] = wasmer_rss_scope
            item["memory_scope"] = (
                "Wasmer host process peak RSS (wait4 rusage, Linux KiB) plus sampled "
                "WASI guest linear-memory capacity from memory.size; linear memory is "
                "grow-only capacity, not allocator usage"
            )
            item["wasm_bytes"] = wasm_bytes
            item["native_binary_bytes"] = None
        merged_records.append(item)

for item in merged_records:
    if item["target"] == "wasi" and item["peak_rss_kib"] != wasmer_peak_rss:
        fail("WASI peak RSS propagation mismatch")
    if item["target"] == "native" and item["peak_rss_kib"] != native_peak_rss:
        fail("Native peak RSS propagation mismatch")

out_path = env["ZB_OUT"]
tmp_path = out_path + ".tmp"
with open(tmp_path, "w", encoding="utf-8") as handle:
    for item in merged_records:
        handle.write(json.dumps(item, separators=(",", ":"), ensure_ascii=True) + "\n")
os.replace(tmp_path, out_path)

circuit_records = [item for item in merged_records if item["record"] == "circuit"]
lifecycle_records = [item for item in merged_records if item["record"] == "lifecycle"]
header = (
    f"{'target':<7} {'circuit':<24} {'k':>2} {'prepare_ms':>11} "
    f"{'prove_p50':>10} {'prove_p95':>10} {'verify_p50':>10} {'verify_p95':>10} "
    f"{'pin_p50':>9} {'invalid_p50':>11} {'proof_B':>8} {'public_B':>8} {'params_B':>9}"
)
print(header)
for item in circuit_records:
    print(
        f"{item['target']:<7} {item['circuit']:<24} {item['k']:>2} "
        f"{item['prepare_ms']:>11.3f} {item['prove_p50_ms']:>10.3f} "
        f"{item['prove_p95_ms']:>10.3f} {item['verify_p50_ms']:>10.3f} "
        f"{item['verify_p95_ms']:>10.3f} {item['verify_pinned_p50_ms']:>9.3f} "
        f"{item['invalid_proof_verify_p50_ms']:>11.3f} {item['proof_bytes']:>8} "
        f"{item['public_instances_bytes']:>8} {item['params_artifact_bytes']:>9}"
    )
print(
    f"native_peak_rss_kib={native_peak_rss} source={env['ZB_RSS_SOURCE']} "
    f"scope=whole-native-process-12-circuits+lifecycle"
)
print(
    f"wasi_peak_rss_kib={wasmer_peak_rss} source={wasmer_rss_source} "
    f"scope={wasmer_rss_scope}"
)
wasi_pages = [
    item["linear_memory_pages_max_sampled"]
    for item in circuit_records
    if item["target"] == "wasi"
]
wasi_lifecycle_pages = [
    item["linear_memory_pages_sampled"]
    for item in lifecycle_records
    if item["target"] == "wasi"
]
print(
    f"wasi_linear_memory_pages_max_sampled={max(wasi_pages + wasi_lifecycle_pages)} "
    f"capacity_bytes={max(wasi_pages + wasi_lifecycle_pages) * 65536} "
    f"(sampled capacity, not allocator usage)"
)
over_5s = [
    (item["target"], item["circuit"], item["prove_p95_ms"], item["verify_p95_ms"])
    for item in circuit_records
    if item["prove_p95_ms"] > 5000.0 or item["verify_p95_ms"] > 5000.0
]
print(f"warm_p95_over_5s_count={len(over_5s)}")
for target, circuit, prove_p95, verify_p95 in over_5s:
    print(
        f"warm_p95_over_5s target={target} circuit={circuit} "
        f"prove_p95_ms={prove_p95:.3f} verify_p95_ms={verify_p95:.3f}"
    )
print(f"wasi_wasm_bytes={wasm_bytes} native_binary_bytes={native_binary_bytes}")
print(f"wrote {len(merged_records)} JSONL records to {out_path}")
print(
    f"records: circuit={len(circuit_records)} lifecycle={len(lifecycle_records)} "
    f"per_target_circuits={len(EXPECTED_CIRCUITS)}"
)
PY

echo "==> Zakura Native/WASI benchmark evidence complete: $out" >&2
