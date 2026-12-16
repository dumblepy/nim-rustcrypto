#!/usr/bin/env bash
# Reproducible Native + Wasmer/WASI benchmark for the consumer-owned external
# Zakura circuits (#122 T08a/T08c/T09), using the same Nim source on both
# targets (`examples/zakura-external-circuit/nim/external_bench.nim`).
#
# Profiles (compiled as separate profiles, not built-in ids):
#   * 0x2_0002 two-path-u128       (k=14)
#   * 0x2_0003 two-path-u128-prf   (k=14)
#   * 0x2_0004 prf                 (k=8)
#
# The script builds the Native and wasm32-wasip1 method-specific consumer
# staticlibs, validates manifest target selection and WASM imports, compiles
# the same Nim source for both targets, runs Native and Wasmer in separate
# fresh Python wait4(2)-measured helper processes with generous timeouts, and
# fails closed on any tool/build/run/timeout/zero-case/output/schema/digest/
# Native-WASI mismatch.
#
# Environment:
#   WASI_SDK_PATH                WASI SDK 35 path (validated)
#   WASMER                       Wasmer 7.6.0 executable (validated)
#   NIM                          Nim 2.2.12 executable (validated)
#   ZAKURA_EXTERNAL_BENCH_RUNS   measured runs per profile (default 20; >=20)
#   ZAKURA_EXTERNAL_BENCH_WARMUP warmup iterations (default 2; >=2)
#   ZAKURA_EXTERNAL_BENCH_TIMEOUT per-target run timeout seconds (default 7200)
#   ZAKURA_EXTERNAL_BENCH_OUT    optional JSONL output path; when unset the
#                                validated JSONL records are printed to stdout
set -euo pipefail

repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$repo_root"
example="$repo_root/examples/zakura-external-circuit"
fixture_dir="$repo_root/tests/fixtures/zakura/external"

# shellcheck source=ci/lib/wasi_toolchain.sh
source "$repo_root/ci/lib/wasi_toolchain.sh"

fail() {
  printf 'bench_zakura_external_native_wasi: ERROR: %s\n' "$*" >&2
  exit 1
}

for tool in cargo rustc python3 nm timeout; do
  wasi_require_command "$tool"
done
unset CARGO_TARGET_DIR
wasi_validate_toolchain

case "$(uname -s)-$(uname -m)" in
  Linux-x86_64) native_target="linux-x86_64" ;;
  *)
    fail "unsupported Native benchmark host: $(uname -s)-$(uname -m) (expected container Ubuntu Linux x86_64)"
    ;;
esac

runs="${ZAKURA_EXTERNAL_BENCH_RUNS:-20}"
warmup="${ZAKURA_EXTERNAL_BENCH_WARMUP:-2}"
bench_timeout="${ZAKURA_EXTERNAL_BENCH_TIMEOUT:-7200}"
if ! [[ "$runs" =~ ^[0-9]+$ ]] || [[ "$runs" -lt 20 ]]; then
  fail "ZAKURA_EXTERNAL_BENCH_RUNS must be an integer >= 20 (got '$runs')"
fi
if ! [[ "$warmup" =~ ^[0-9]+$ ]] || [[ "$warmup" -lt 2 ]]; then
  fail "ZAKURA_EXTERNAL_BENCH_WARMUP must be an integer >= 2 (got '$warmup')"
fi
if ! [[ "$bench_timeout" =~ ^[1-9][0-9]*$ ]]; then
  fail "ZAKURA_EXTERNAL_BENCH_TIMEOUT must be a positive integer (got '$bench_timeout')"
fi
out="${ZAKURA_EXTERNAL_BENCH_OUT:-}"
if [[ -n "$out" ]]; then
  case "$out" in
    /*) ;;
    *) out="$repo_root/$out" ;;
  esac
  mkdir -p "$(dirname "$out")"
fi

temp_base="${TMPDIR:-/tmp/opencode}"
mkdir -p "$temp_base" || fail "failed to create temporary base directory: $temp_base"
work_root="$(mktemp -d "$temp_base/zakura-ext-bench.XXXXXX")" || \
  fail "failed to create temporary workspace under: $temp_base"
cleanup() {
  rm -rf -- "$work_root"
}
trap cleanup EXIT

[[ -d "$fixture_dir" ]] || fail "fixture directory missing: $fixture_dir"
[[ -f "$fixture_dir/manifest.json" ]] || fail "fixture manifest missing: $fixture_dir/manifest.json"

echo "==> Building external consumer staticlibs (Native + wasm32-wasip1)" >&2
(
  cd "$example"
  cargo build --locked --release --lib
  cargo build --locked --release --target wasm32-wasip1 --lib
)
native_archive="$example/target/release/libzakura_external_circuit.a"
wasm_archive="$example/target/wasm32-wasip1/release/libzakura_external_circuit.a"
[[ -s "$native_archive" ]] || fail "Native consumer staticlib missing: $native_archive"
[[ -s "$wasm_archive" ]] || fail "WASI consumer staticlib missing: $wasm_archive"

echo "==> Checking consumer manifest target selection" >&2
for target in linux-x86_64 wasm32-wasip1; do
  resolved="$(python3 "$example/nim/resolve_external_manifest.py" \
    "$example/nim/zakura_external_prf_manifest.json" --target "$target")"
  case "$target" in
    linux-x86_64)
      [[ "$resolved" == "$native_archive "* ]] ||
        fail "manifest did not select Native consumer archive: $resolved"
      ;;
    wasm32-wasip1)
      [[ "$resolved" == "$wasm_archive" ]] ||
        fail "manifest did not select wasm32-wasip1 consumer archive: $resolved"
      ;;
  esac
done

native_bin="$work_root/external_bench_native"
echo "==> Compiling Native external benchmark (runs=$runs warmup=$warmup)" >&2
if ! (
  cd "$repo_root"
  "$NIM_BIN" c --hints:off --warnings:off --path:"$repo_root/src" -d:release \
    -o:"$native_bin" "$example/nim/external_bench.nim"
) >"$work_root/native-build.log" 2>&1; then
  cat "$work_root/native-build.log" >&2
  fail "Native external benchmark compile failed"
fi
[[ -x "$native_bin" ]] || fail "Native external benchmark binary missing"

wasi_wasm="$work_root/external_bench.wasm"
wrapper_c="$work_root/wasi_main.c"
wrapper_o="$work_root/wasi_main.o"
wasi_build_entry_wrapper "$wrapper_c" "$wrapper_o"
echo "==> Compiling WASI external benchmark (wasm32-wasip1, runs=$runs warmup=$warmup)" >&2
if ! (
  cd "$repo_root"
  "$NIM_BIN" c \
    --os:linux --cpu:wasm32 --cc:clang \
    "--clang.exe:$WASI_CLANG" \
    "--clang.linkerexe:$WASI_CLANG" \
    "--passC:--target=wasm32-wasip1" \
    "--passC:--sysroot=$WASI_SYSROOT" \
    "--passL:--target=wasm32-wasip1" \
    "--passL:--sysroot=$WASI_SYSROOT" \
    --mm:arc --threads:off --exceptions:goto \
    -d:useMalloc -d:noSignalHandler -d:rustcryptoWasi -d:release \
    --noMain "--passL:$wrapper_o" \
    "--path:$repo_root/src" \
    "--nimcache:$work_root/nimcache-wasi" \
    "-o:$wasi_wasm" \
    "$example/nim/external_bench.nim"
) >"$work_root/wasi-build.log" 2>&1; then
  cat "$work_root/wasi-build.log" >&2
  fail "WASI external benchmark compile/link failed"
fi
[[ -s "$wasi_wasm" ]] || fail "WASI external benchmark wasm missing"
wasi_validate_wasm_imports "$wasi_wasm"
llvm_nm="$WASI_SDK_PATH/bin/llvm-nm"
"$llvm_nm" "$wasi_wasm" >"$work_root/wasi.nm"
if grep -Fq 'undefined_weak:' "$work_root/wasi.nm"; then
  fail "WASI external benchmark contains unresolved weak symbol stubs"
fi

# Isolated per-command wait4(2) helper with a hard timeout and direct rusage.
measure_helper="$work_root/measure_command.py"
cat > "$measure_helper" <<'PY'
#!/usr/bin/env python3
"""Run one direct child command with a hard timeout and wait4 rusage."""
import json
import os
import signal
import sys
import time

rss_path, stdout_path, stderr_path, timeout_text = sys.argv[1:5]
timeout_seconds = float(timeout_text)
command = sys.argv[5:]
if not command:
    raise SystemExit("measure_command: empty command")

pid = os.fork()
if pid == 0:
    try:
        in_fd = os.open(os.devnull, os.O_RDONLY)
        out_fd = os.open(stdout_path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        err_fd = os.open(stderr_path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        os.dup2(in_fd, 0)
        os.dup2(out_fd, 1)
        os.dup2(err_fd, 2)
        os.execvpe(command[0], command, os.environ)
    except BaseException as error:  # pragma: no cover - failure path
        print(f"measure_command: exec failed: {error}", file=sys.stderr)
        os._exit(127)

deadline = time.monotonic() + timeout_seconds
status = None
rusage = None
timed_out = False
while True:
    try:
        waited, child_status, child_usage = os.wait4(pid, os.WNOHANG)
    except InterruptedError:
        continue
    if waited == pid:
        status = child_status
        rusage = child_usage
        break
    if time.monotonic() >= deadline:
        timed_out = True
        try:
            os.kill(pid, signal.SIGTERM)
        except ProcessLookupError:
            pass
        time.sleep(0.2)
        try:
            os.kill(pid, signal.SIGKILL)
        except ProcessLookupError:
            pass
        _, status, rusage = os.wait4(pid, 0)
        break
    time.sleep(0.02)

if os.WIFEXITED(status):
    exit_code = os.WEXITSTATUS(status)
elif os.WIFSIGNALED(status):
    exit_code = 128 + os.WTERMSIG(status)
else:
    exit_code = 1
if timed_out:
    exit_code = 124
try:
    with open(rss_path, "w", encoding="utf-8") as handle:
        json.dump(
            {
                "peak_rss_kib": int(rusage.ru_maxrss),
                "source": "wait4(2) rusage.ru_maxrss for the isolated direct child process (Linux KiB)",
                "timed_out": timed_out,
                "timeout_seconds": timeout_seconds,
                "exit_code": exit_code,
            },
            handle,
        )
except OSError as error:
    print(f"measure_command: failed to write rss json: {error}", file=sys.stderr)
    if exit_code == 0:
        exit_code = 1
raise SystemExit(exit_code)
PY

native_stdout="$work_root/native.stdout"
native_stderr="$work_root/native.stderr"
native_rss_json="$work_root/native-rss.json"
echo "==> Running Native external benchmark (RAYON_NUM_THREADS=1, timeout=${bench_timeout}s)" >&2
if ! python3 "$measure_helper" "$native_rss_json" "$native_stdout" "$native_stderr" \
    "$bench_timeout" env "RAYON_NUM_THREADS=1" "ZAKURA_BENCH_RUNS=$runs" \
    "ZAKURA_BENCH_WARMUP=$warmup" "$native_bin"; then
  cat "$native_stdout" >&2 || true
  cat "$native_stderr" >&2 || true
  fail "Native external benchmark failed or timed out"
fi
[[ -s "$native_rss_json" ]] || fail "Native external benchmark RSS json missing"
[[ -s "$native_stdout" ]] || fail "Native external benchmark stdout empty"

wasi_stdout="$work_root/wasi.stdout"
wasi_stderr="$work_root/wasi.stderr"
wasi_rss_json="$work_root/wasi-rss.json"
echo "==> Running WASI external benchmark under Wasmer (timeout=${bench_timeout}s)" >&2
if ! python3 "$measure_helper" "$wasi_rss_json" "$wasi_stdout" "$wasi_stderr" \
    "$bench_timeout" "$WASMER_BIN" run --disable-cache --deny-multiple-wasi-versions \
    --stack-size=1048576 --env "ZAKURA_BENCH_RUNS=$runs" \
    --env "ZAKURA_BENCH_WARMUP=$warmup" "$wasi_wasm"; then
  cat "$wasi_stdout" >&2 || true
  cat "$wasi_stderr" >&2 || true
  fail "WASI external benchmark failed or timed out under Wasmer"
fi
[[ -s "$wasi_rss_json" ]] || fail "WASI external benchmark RSS json missing"
[[ -s "$wasi_stdout" ]] || fail "WASI external benchmark stdout empty"

wasm_bytes="$(wc -c < "$wasi_wasm" | tr -d '[:space:]')"
native_bin_bytes="$(wc -c < "$native_bin" | tr -d '[:space:]')"
native_archive_bytes="$(wc -c < "$native_archive" | tr -d '[:space:]')"
wasi_archive_bytes="$(wc -c < "$wasm_archive" | tr -d '[:space:]')"

commit="$(git -C "$repo_root" rev-parse HEAD 2>/dev/null || printf 'unknown')"
host_triple="$(rustc -vV | sed -n 's/^host: //p' | head -n 1)"
nim_version="$("$NIM_BIN" --version 2>&1 | head -n 1 | tr -d '\r')"
rust_version="$(rustc --version)"
cargo_version="$(cargo --version)"
wasmer_version="$("$WASMER_BIN" --version 2>&1 | head -n 1 | tr -d '\r')"
wasi_sdk_version="$(head -n 1 "$WASI_SDK_PATH/VERSION" | tr -d '[:space:]')"

export ZB_EXT_NATIVE_STDOUT="$native_stdout"
export ZB_EXT_WASI_STDOUT="$wasi_stdout"
export ZB_EXT_NATIVE_RSS_JSON="$native_rss_json"
export ZB_EXT_WASI_RSS_JSON="$wasi_rss_json"
export ZB_EXT_OUT="$out"
export ZB_EXT_REPO_ROOT="$repo_root"
export ZB_EXT_FIXTURE_DIR="$fixture_dir"
export ZB_EXT_NATIVE_TARGET="$native_target"
export ZB_EXT_RUNS="$runs"
export ZB_EXT_WARMUP="$warmup"
export ZB_EXT_TIMEOUT="$bench_timeout"
export ZB_EXT_WASM_BYTES="$wasm_bytes"
export ZB_EXT_NATIVE_BIN_BYTES="$native_bin_bytes"
export ZB_EXT_NATIVE_ARCHIVE_BYTES="$native_archive_bytes"
export ZB_EXT_WASI_ARCHIVE_BYTES="$wasi_archive_bytes"
export ZB_EXT_COMMIT="$commit"
export ZB_EXT_HOST_TRIPLE="$host_triple"
export ZB_EXT_NIM_VERSION="$nim_version"
export ZB_EXT_RUST_VERSION="$rust_version"
export ZB_EXT_CARGO_VERSION="$cargo_version"
export ZB_EXT_WASMER_VERSION="$wasmer_version"
export ZB_EXT_WASI_SDK_VERSION="$wasi_sdk_version"

echo "==> Validating Native/WASI external records" >&2
python3 - <<'PY'
import datetime
import hashlib
import json
import os
import platform
import re
import sys

SCHEMA = "zakura-bench-122-v2"
EXPECTED = {
    "two-path-u128": {
        "id": 0x2_0002, "version": 1, "k": 14, "witness_bytes": 2256,
        "public_values": 4, "instances_bytes": 164, "proof_bytes": 7232,
        "circuit_digest": "7c" * 32,
        "vk_digest": "3596320486bdb9082f905a76c882497823de3a11f6d04666de2b80b8de3cce69",
        "params_digest": "252d5beb2333297f0c504c7e695a4f1f65d838515d4a08a5902c7581653952f5",
        "prepare_cache_state": "miss", "prepare_process_cold": True,
    },
    "two-path-u128-prf": {
        "id": 0x2_0003, "version": 1, "k": 14, "witness_bytes": 2320,
        "public_values": 6, "instances_bytes": 228, "proof_bytes": 7744,
        "circuit_digest": "9e" * 32,
        "vk_digest": "d121f1e7825509903a0ec18ee030795e956c7e9d74c80e73fa44290d79dafcb8",
        "params_digest": "252d5beb2333297f0c504c7e695a4f1f65d838515d4a08a5902c7581653952f5",
        "prepare_cache_state": "hit", "prepare_process_cold": False,
    },
    "prf": {
        "id": 0x2_0004, "version": 1, "k": 8, "witness_bytes": 96,
        "public_values": 1, "instances_bytes": 68, "proof_bytes": 2848,
        "circuit_digest": "9f" * 32,
        "vk_digest": "af136621eddf0aa319b612165c5c86454da3246072c4f97a4fedc49faf69585b",
        "params_digest": "d8f7f29d5d81a0195cbbb72ac40cad4bdd4e2a501d946635d2e986603c676f64",
        "prepare_cache_state": "miss", "prepare_process_cold": False,
    },
}
MATCH_FIELDS = (
    "schema", "scheme", "curve_field", "profile_id", "security_target_bits",
    "security_model", "full_zk", "circuit_origin", "circuit", "circuit_id",
    "circuit_version", "circuit_digest", "fixture_revision", "k", "domain_rows",
    "statement", "witness_bytes", "instance_columns", "instance_values",
    "warmup", "runs", "prepare_scope", "prepare_params_cache_state",
    "prepare_process_cold", "prepare_params_cache_basis", "verify_pinned_valid",
    "invalid_proof_runs", "invalid_proof_rejected", "double_release_rejected",
    "proof_bytes", "public_instances_bytes", "params_artifact_bytes",
    "params_digest", "vk_digest", "pk_digest", "vk_artifact_bytes",
    "pk_artifact_bytes", "constraints", "used_rows", "constraint_count",
    "gate_count", "circuit_metadata_note",
)


def fail(message):
    print(f"bench_zakura_external_native_wasi: ERROR: {message}", file=sys.stderr)
    raise SystemExit(1)


def require_int(record, field, path, minimum=0):
    value = record.get(field)
    if not isinstance(value, int) or isinstance(value, bool) or value < minimum:
        fail(f"invalid integer {field} for {record.get('circuit')} in {path}: {value!r}")
    return value


def require_number(record, field, path):
    value = record.get(field)
    if not isinstance(value, (int, float)) or isinstance(value, bool) or value < 0:
        fail(f"invalid timing {field} for {record.get('circuit')} in {path}: {value!r}")


def require_str(record, field, path):
    value = record.get(field)
    if not isinstance(value, str) or not value:
        fail(f"invalid string {field} for {record.get('circuit')} in {path}")


def expected_params_artifact_bytes(k):
    return 64 + 4 + (((1 << k) * 2) + 2) * 32


def parse_suite(path, expected_target, expected_runs, expected_warmup):
    records = {}
    order = []
    executed_count = 0
    failed_count = 0
    with open(path, "r", encoding="utf-8") as handle:
        for raw_line in handle:
            stripped = raw_line.strip()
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
                if record.get("schema") != SCHEMA:
                    fail(f"unexpected schema in {path}: {record.get('schema')}")
                if record.get("record") != "external-circuit":
                    fail(f"unexpected record type in {path}: {record.get('record')}")
                if record.get("target") != expected_target:
                    fail(f"target mismatch in {path}: {record.get('target')}")
                circuit = record.get("circuit")
                if circuit not in EXPECTED:
                    fail(f"unexpected external circuit in {path}: {circuit}")
                if circuit in records:
                    fail(f"duplicate external circuit record in {path}: {circuit}")
                want = EXPECTED[circuit]
                if record.get("circuit_id") != want["id"]:
                    fail(f"circuit id mismatch for {circuit} in {path}")
                if record.get("circuit_version") != want["version"]:
                    fail(f"circuit version mismatch for {circuit} in {path}")
                if record.get("circuit_origin") != "external":
                    fail(f"circuit_origin must be external for {circuit} in {path}")
                if record.get("circuit_digest") != want["circuit_digest"]:
                    fail(f"circuit digest mismatch for {circuit} in {path}")
                if record.get("fixture_revision") != "zakura-external-consumer-fixtures-v1":
                    fail(f"fixture revision mismatch for {circuit} in {path}")
                if record.get("k") != want["k"]:
                    fail(f"k mismatch for {circuit} in {path}")
                if record.get("domain_rows") != (1 << want["k"]):
                    fail(f"domain_rows mismatch for {circuit} in {path}")
                if record.get("witness_bytes") != want["witness_bytes"]:
                    fail(f"witness_bytes mismatch for {circuit} in {path}")
                if record.get("instance_columns") != 1:
                    fail(f"instance_columns mismatch for {circuit} in {path}")
                if record.get("instance_values") != want["public_values"]:
                    fail(f"instance_values mismatch for {circuit} in {path}")
                if record.get("runs") != expected_runs or record.get("warmup") != expected_warmup:
                    fail(f"runs/warmup mismatch for {circuit} in {path}")
                if record.get("runs", 0) < 20 or record.get("warmup", 0) < 2:
                    fail(f"runs/warmup below minimum for {circuit} in {path}")
                if record.get("prepare_params_cache_state") != want["prepare_cache_state"]:
                    fail(f"prepare cache state mismatch for {circuit} in {path}")
                if record.get("prepare_process_cold") is not want["prepare_process_cold"]:
                    fail(f"prepare_process_cold mismatch for {circuit} in {path}")
                for field in ("prepare_scope", "prepare_params_cache_basis",
                              "statement", "key_artifact_note", "circuit_metadata_note",
                              "linear_memory_sampling_scope"):
                    require_str(record, field, path)
                if record.get("verify_pinned_valid") is not True:
                    fail(f"verify_pinned_valid missing for {circuit} in {path}")
                if record.get("invalid_proof_rejected") is not True:
                    fail(f"invalid_proof_rejected missing for {circuit} in {path}")
                if record.get("double_release_rejected") is not True:
                    fail(f"double_release_rejected missing for {circuit} in {path}")
                if record.get("invalid_proof_runs") != expected_runs:
                    fail(f"invalid_proof_runs mismatch for {circuit} in {path}")
                for field in (
                    "prepare_ms", "prove_p50_ms", "prove_p95_ms", "prove_min_ms",
                    "prove_max_ms", "verify_p50_ms", "verify_p95_ms",
                    "verify_min_ms", "verify_max_ms", "verify_pinned_p50_ms",
                    "verify_pinned_p95_ms", "verify_pinned_min_ms",
                    "verify_pinned_max_ms", "invalid_proof_verify_p50_ms",
                    "invalid_proof_verify_p95_ms",
                ):
                    require_number(record, field, path)
                require_int(record, "proof_bytes", path, 1)
                if record.get("proof_bytes") != want["proof_bytes"]:
                    fail(f"proof_bytes mismatch for {circuit} in {path}")
                require_int(record, "public_instances_bytes", path, 1)
                if record.get("public_instances_bytes") != want["instances_bytes"]:
                    fail(f"instances bytes mismatch for {circuit} in {path}")
                require_int(record, "params_artifact_bytes", path, 65)
                if record.get("params_artifact_bytes") != expected_params_artifact_bytes(want["k"]):
                    fail(f"params_artifact_bytes mismatch for {circuit} in {path}")
                if record.get("params_digest") != want["params_digest"]:
                    fail(f"params_digest mismatch for {circuit} in {path}")
                if record.get("vk_digest") != want["vk_digest"]:
                    fail(f"vk_digest mismatch for {circuit} in {path}")
                pk = record.get("pk_digest")
                if not isinstance(pk, str) or not re.fullmatch(r"[0-9a-f]{64}", pk):
                    fail(f"invalid pk_digest for {circuit} in {path}")
                if record.get("vk_artifact_bytes") is not None or record.get("pk_artifact_bytes") is not None:
                    fail(f"VK/PK artifact bytes must be null for {circuit} in {path}")
                if record.get("constraints") is not None or record.get("used_rows") is not None:
                    fail(f"Nim constraints/used_rows must be null for {circuit} in {path}")
                if record.get("constraint_count") is not None or record.get("gate_count") is not None:
                    fail(f"Nim constraint_count/gate_count must be null for {circuit} in {path}")
                if record.get("linear_memory_page_size_bytes") != 65536:
                    fail(f"linear memory page size mismatch for {circuit} in {path}")
                pages = record.get("linear_memory_pages_max_sampled")
                mem_bytes = record.get("linear_memory_bytes_capacity_max_sampled")
                if expected_target == "wasi":
                    require_int(record, "linear_memory_pages_max_sampled", path, 1)
                    if mem_bytes != pages * 65536:
                        fail(f"WASI linear memory capacity mismatch for {circuit} in {path}")
                    if "sampled" not in record["linear_memory_sampling_scope"]:
                        fail(f"WASI linear memory scope not sampled for {circuit} in {path}")
                else:
                    if pages is not None or mem_bytes is not None:
                        fail(f"Native linear memory must be null for {circuit} in {path}")
                    if "not-applicable" not in record["linear_memory_sampling_scope"]:
                        fail(f"Native linear memory scope not explicit for {circuit} in {path}")
                records[circuit] = record
                order.append(record)
            elif stripped == "EXTERNAL_BENCH_EXECUTED 1":
                executed_count += 1
            elif stripped == "EXTERNAL_BENCH_FAILED 0":
                failed_count += 1
            elif stripped.startswith("EXTERNAL_BENCH_EXECUTED ") or stripped.startswith("EXTERNAL_BENCH_FAILED "):
                fail(f"unexpected summary line in {path}: {stripped}")
            elif stripped.startswith("ZAKURA_EXTERNAL_BENCH_ERROR "):
                fail(f"external benchmark reported error in {path}: {stripped}")
    if set(records) != set(EXPECTED):
        fail(f"external circuit set mismatch in {path}: got {sorted(records)}")
    if executed_count != 1 or failed_count != 1:
        fail(f"expected one EXTERNAL_BENCH_EXECUTED 1 and FAILED 0 in {path}")
    return order, records


env = os.environ
expected_runs = int(env["ZB_EXT_RUNS"])
expected_warmup = int(env["ZB_EXT_WARMUP"])
native_order, native_by = parse_suite(
    env["ZB_EXT_NATIVE_STDOUT"], "native", expected_runs, expected_warmup
)
wasi_order, wasi_by = parse_suite(
    env["ZB_EXT_WASI_STDOUT"], "wasi", expected_runs, expected_warmup
)
if [item["circuit"] for item in native_order] != [item["circuit"] for item in wasi_order]:
    fail("Native/WASI external circuit ordering mismatch")
for circuit in EXPECTED:
    left = native_by[circuit]
    right = wasi_by[circuit]
    for field in MATCH_FIELDS:
        if left.get(field) != right.get(field):
            fail(
                f"Native/WASI external mismatch for {circuit} field {field}: "
                f"{left.get(field)!r} != {right.get(field)!r}"
            )


def load_rss(path, label, required_scope_words):
    try:
        with open(path, "r", encoding="utf-8") as handle:
            data = json.load(handle)
    except (OSError, json.JSONDecodeError) as exc:
        fail(f"missing/invalid {label} RSS JSON: {exc}")
    if not isinstance(data, dict):
        fail(f"{label} RSS JSON is not an object")
    peak = data.get("peak_rss_kib")
    if not isinstance(peak, int) or isinstance(peak, bool) or peak <= 0:
        fail(f"invalid {label} peak_rss_kib: {peak!r}")
    source = data.get("source")
    if not isinstance(source, str) or "wait4" not in source:
        fail(f"invalid {label} RSS source: {source!r}")
    if data.get("timed_out") is not False:
        fail(f"{label} measurement reported timeout or missing timed_out marker")
    if not any(word in source for word in required_scope_words):
        fail(f"unexpected {label} RSS source: {source!r}")
    return peak, source


native_peak_rss, native_rss_source = load_rss(
    env["ZB_EXT_NATIVE_RSS_JSON"], "Native", ("direct child", "wait4")
)
wasi_peak_rss, wasi_rss_source = load_rss(
    env["ZB_EXT_WASI_RSS_JSON"], "Wasmer", ("direct child", "wait4")
)

repo_root = env["ZB_EXT_REPO_ROOT"]
fixture_dir = env["ZB_EXT_FIXTURE_DIR"]
manifest_path = os.path.join(fixture_dir, "manifest.json")
with open(manifest_path, "rb") as handle:
    manifest_bytes = handle.read()
manifest_sha256 = hashlib.sha256(manifest_bytes).hexdigest()
try:
    manifest = json.loads(manifest_bytes.decode("utf-8"))
except json.JSONDecodeError as exc:
    fail(f"fixture manifest invalid JSON: {exc}")
if manifest.get("revision") != "zakura-external-consumer-fixtures-v1":
    fail("fixture manifest revision mismatch")
if manifest.get("schemaVersion") != 1:
    fail("fixture manifest schemaVersion mismatch")
if "witness" not in manifest.get("witness_policy", "").lower():
    fail("fixture manifest witness policy missing")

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


timestamp = datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
metadata = {
    "measurement_date_utc": timestamp,
    "commit": env["ZB_EXT_COMMIT"],
    "cargo_lock_sha256": cargo_lock_sha256,
    "features": "external-consumer example (compile-time ApprovedCircuit profiles)",
    "profile": "vesta-ipa",
    "profile_label": "external-consumer",
    "policy": "example-local method-specific staticlib",
    "host_os": platform.system(),
    "host_kernel": platform.release(),
    "host_arch": platform.machine(),
    "host_cpu_model": cpu_model,
    "cpu_count": os.cpu_count(),
    "cpu_limit_cgroup": read_text("/sys/fs/cgroup/cpu.max"),
    "memory_limit_cgroup": read_text("/sys/fs/cgroup/memory.max"),
    "native_target": env["ZB_EXT_NATIVE_TARGET"],
    "host_triple": env["ZB_EXT_HOST_TRIPLE"],
    "nim_version": env["ZB_EXT_NIM_VERSION"],
    "rust_version": env["ZB_EXT_RUST_VERSION"],
    "cargo_version": env["ZB_EXT_CARGO_VERSION"],
    "wasmer_version": env["ZB_EXT_WASMER_VERSION"],
    "wasi_sdk_version": env["ZB_EXT_WASI_SDK_VERSION"],
    "runs_requirement": "runs>=20, warmup>=2",
    "benchmark_timeout_seconds": int(env["ZB_EXT_TIMEOUT"]),
    "native_rayon_num_threads": 1,
    "native_execution_mode": (
        "single-thread baseline via RAYON_NUM_THREADS=1; Native consumer staticlib "
        "still compiles the upstream multicore feature but the global pool is limited to 1"
    ),
    "fixture_revision": "zakura-external-consumer-fixtures-v1",
    "fixture_manifest_sha256": manifest_sha256,
    "fixture_note": (
        "embedded public instances/digest pins are staticRead from the checked-in "
        "external fixture directory; deterministic synthetic witnesses are built in "
        "memory only and never written to disk, logs, or JSONL"
    ),
    "params_artifact_note": (
        "params_artifact_bytes is measured through the existing core "
        "rustcrypto_zakura_params_artifact C ABI root present in the self-contained "
        "consumer staticlib; canonical VK/PK wire artifacts remain unavailable in upstream 4.0.0"
    ),
}

merged_records = []
for target, order in (("native", native_order), ("wasi", wasi_order)):
    for record in order:
        item = dict(record)
        item.update(metadata)
        item["target"] = target
        if target == "native":
            item["runner"] = "nim-native-release-consuming-external-staticlib"
            item["target_triple"] = env["ZB_EXT_HOST_TRIPLE"]
            item["peak_rss_kib"] = native_peak_rss
            item["peak_rss_source"] = native_rss_source
            item["peak_rss_scope"] = (
                "process-wide peak RSS for the single Native external benchmark process "
                "covering all three external profiles; Linux KiB from wait4, not per-profile"
            )
            item["memory_scope"] = (
                "Native process RSS only; Native has no Wasm linear memory; allocator "
                "usage is not separately measured"
            )
            item["wasm_bytes"] = None
            item["native_binary_bytes"] = int(env["ZB_EXT_NATIVE_BIN_BYTES"])
            item["native_consumer_archive_bytes"] = int(env["ZB_EXT_NATIVE_ARCHIVE_BYTES"])
            item["wasi_consumer_archive_bytes"] = None
        else:
            item["runner"] = "wasmer-wasi-wasm32-wasip1-external-staticlib"
            item["target_triple"] = "wasm32-wasip1"
            item["peak_rss_kib"] = wasi_peak_rss
            item["peak_rss_source"] = wasi_rss_source
            item["peak_rss_scope"] = (
                "process-wide peak RSS for the single Wasmer run subprocess covering "
                "all three external profiles; Linux KiB from wait4, not per-profile"
            )
            item["memory_scope"] = (
                "Wasmer host process peak RSS (wait4 rusage, Linux KiB) plus sampled WASI "
                "guest linear-memory capacity from memory.size; capacity, not allocator usage"
            )
            item["wasm_bytes"] = int(env["ZB_EXT_WASM_BYTES"])
            item["native_binary_bytes"] = None
            item["native_consumer_archive_bytes"] = None
            item["wasi_consumer_archive_bytes"] = int(env["ZB_EXT_WASI_ARCHIVE_BYTES"])
        merged_records.append(item)

out_path = env.get("ZB_EXT_OUT", "").strip()
if out_path:
    tmp_path = out_path + ".tmp"
    with open(tmp_path, "w", encoding="utf-8") as handle:
        for item in merged_records:
            handle.write(json.dumps(item, separators=(",", ":"), ensure_ascii=True) + "\n")
    os.replace(tmp_path, out_path)

header = (
    f"{'target':<7} {'circuit':<20} {'k':>2} {'prepare_ms':>11} "
    f"{'prove_p50':>10} {'prove_p95':>10} {'verify_p50':>10} {'verify_p95':>10} "
    f"{'pin_p50':>9} {'invalid_p50':>11} {'proof_B':>8} {'public_B':>8}"
)
print(header)
for item in merged_records:
    print(
        f"{item['target']:<7} {item['circuit']:<20} {item['k']:>2} "
        f"{item['prepare_ms']:>11.3f} {item['prove_p50_ms']:>10.3f} "
        f"{item['prove_p95_ms']:>10.3f} {item['verify_p50_ms']:>10.3f} "
        f"{item['verify_p95_ms']:>10.3f} {item['verify_pinned_p50_ms']:>9.3f} "
        f"{item['invalid_proof_verify_p50_ms']:>11.3f} {item['proof_bytes']:>8} "
        f"{item['public_instances_bytes']:>8}"
    )
print(
    f"native_peak_rss_kib={native_peak_rss} source={native_rss_source} "
    f"scope=whole-native-external-process-3-profiles"
)
print(
    f"wasi_peak_rss_kib={wasi_peak_rss} source={wasi_rss_source} "
    f"scope=whole-wasmer-external-process-3-profiles"
)
wasi_pages = [
    item["linear_memory_pages_max_sampled"]
    for item in merged_records
    if item["target"] == "wasi"
]
print(
    f"wasi_linear_memory_pages_max_sampled={max(wasi_pages)} "
    f"capacity_bytes={max(wasi_pages) * 65536} (sampled capacity, not allocator usage)"
)
over_5s = [
    (item["target"], item["circuit"], item["prove_p95_ms"], item["verify_p95_ms"])
    for item in merged_records
    if item["prove_p95_ms"] > 5000.0 or item["verify_p95_ms"] > 5000.0
]
print(f"warm_p95_over_5s_count={len(over_5s)}")
for target, circuit, prove_p95, verify_p95 in over_5s:
    print(
        f"warm_p95_over_5s target={target} circuit={circuit} "
        f"prove_p95_ms={prove_p95:.3f} verify_p95_ms={verify_p95:.3f}"
    )
print(
    f"wasm_bytes={env['ZB_EXT_WASM_BYTES']} "
    f"native_binary_bytes={env['ZB_EXT_NATIVE_BIN_BYTES']} "
    f"native_consumer_archive_bytes={env['ZB_EXT_NATIVE_ARCHIVE_BYTES']} "
    f"wasi_consumer_archive_bytes={env['ZB_EXT_WASI_ARCHIVE_BYTES']}"
)
if out_path:
    print(f"wrote {len(merged_records)} JSONL records to {out_path}")
else:
    for item in merged_records:
        print(json.dumps(item, separators=(",", ":"), ensure_ascii=True))
print(
    f"records: external={len(merged_records)} per_target={len(EXPECTED)} "
    f"fixture_manifest_sha256={manifest_sha256}"
)
PY

if [[ -n "$out" ]]; then
  echo "==> Zakura external Native/WASI benchmark evidence complete: $out" >&2
else
  echo "==> Zakura external Native/WASI benchmark evidence complete (stdout JSONL)" >&2
fi
