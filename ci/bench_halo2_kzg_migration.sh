#!/usr/bin/env bash
# Reproducible Native + Wasmer/WASI benchmark for the experimental Halo2
# KZG/BN254 -> Pasta IPA migration profiles (#121), using the same Nim source
# on both targets (`examples/halo2-kzg-migration/nim/bench.nim`).
#
# Profiles (consumer-owned compile-time ApprovedCircuit profiles):
#   * 0x2_1001 single (k=8,  1 constrained row, [1] public,   proof 1280 B)
#   * 0x2_1002 multi  (k=10, 256 constrained rows, [2,2] public, proof 1920 B)
#
# The script validates the pinned toolchain and fixture manifest, builds the
# Native and wasm32-wasip1 consumer staticlibs, validates manifest target
# selection and WASM imports/no unresolved weak symbols, compiles the same Nim
# benchmark source for both targets, runs Native (RAYON_NUM_THREADS=1) and
# Wasmer/WASI in separate fresh Python wait4(2)-measured helper processes with
# a hard timeout, and fails closed on any tool/build/run/timeout/zero-case/
# schema/digest/size/Native-WASI mismatch.
#
# Environment:
#   WASI_SDK_PATH              WASI SDK 35 path (default /tmp/opencode/wasi-sdk)
#   WASMER                     Wasmer 7.6.0 executable
#                              (default /tmp/opencode/wasmer-extract/bin/wasmer)
#   NIM                        Nim 2.2.12 executable (default nim on PATH)
#   HALO2_KZG_BENCH_RUNS       measured runs per profile (default 20; >=20)
#   HALO2_KZG_BENCH_WARMUP     warmup iterations (default 2; >=2)
#   HALO2_KZG_BENCH_TIMEOUT    per-target run timeout seconds (default 7200)
#   HALO2_KZG_BENCH_BUILD_TIMEOUT cargo/Nim build timeout seconds (default 1800)
#   HALO2_KZG_BENCH_OUT        optional JSONL output path; default is
#                              docs/engineering/halo2-kzg-migration-benchmark.jsonl
set -euo pipefail

repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$repo_root"
example="$repo_root/examples/halo2-kzg-migration"
fixture_dir="$repo_root/tests/fixtures/halo2_kzg_migration"

# shellcheck source=ci/lib/wasi_toolchain.sh
source "$repo_root/ci/lib/wasi_toolchain.sh"

fail() {
  printf 'bench_halo2_kzg_migration: ERROR: %s\n' "$*" >&2
  exit 1
}

for tool in cargo rustc python3 nim timeout nm; do
  wasi_require_command "$tool"
done

if [[ -z "${WASI_SDK_PATH:-}" ]]; then
  export WASI_SDK_PATH=/tmp/opencode/wasi-sdk
fi
if [[ -z "${WASMER:-}" ]]; then
  export WASMER=/tmp/opencode/wasmer-extract/bin/wasmer
fi

unset CARGO_TARGET_DIR
wasi_validate_toolchain
llvm_nm="$WASI_SDK_PATH/bin/llvm-nm"
[[ -x "$llvm_nm" ]] || fail "WASI SDK llvm-nm missing: $llvm_nm"

case "$(uname -s)-$(uname -m)" in
  Linux-x86_64) native_target="linux-x86_64" ;;
  *)
    fail "unsupported Native benchmark host: $(uname -s)-$(uname -m) (expected container Ubuntu Linux x86_64)"
    ;;
esac

runs="${HALO2_KZG_BENCH_RUNS:-20}"
warmup="${HALO2_KZG_BENCH_WARMUP:-2}"
bench_timeout="${HALO2_KZG_BENCH_TIMEOUT:-7200}"
build_timeout="${HALO2_KZG_BENCH_BUILD_TIMEOUT:-1800}"
if ! [[ "$runs" =~ ^[0-9]+$ ]] || [[ "$runs" -lt 20 ]]; then
  fail "HALO2_KZG_BENCH_RUNS must be an integer >= 20 (got '$runs')"
fi
if ! [[ "$warmup" =~ ^[0-9]+$ ]] || [[ "$warmup" -lt 2 ]]; then
  fail "HALO2_KZG_BENCH_WARMUP must be an integer >= 2 (got '$warmup')"
fi
if ! [[ "$bench_timeout" =~ ^[1-9][0-9]*$ ]]; then
  fail "HALO2_KZG_BENCH_TIMEOUT must be a positive integer (got '$bench_timeout')"
fi
if ! [[ "$build_timeout" =~ ^[1-9][0-9]*$ ]]; then
  fail "HALO2_KZG_BENCH_BUILD_TIMEOUT must be a positive integer (got '$build_timeout')"
fi

out="${HALO2_KZG_BENCH_OUT:-docs/engineering/halo2-kzg-migration-benchmark.jsonl}"
case "$out" in
  /*) ;;
  *) out="$repo_root/$out" ;;
esac
mkdir -p "$(dirname "$out")"

temp_base="${TMPDIR:-/tmp/opencode}"
mkdir -p "$temp_base" || fail "failed to create temporary base directory: $temp_base"
work_root="$(mktemp -d "$temp_base/halo2-kzg-migration-bench.XXXXXX")" || \
  fail "failed to create temporary workspace under: $temp_base"
cleanup() {
  rm -rf -- "$work_root"
}
trap cleanup EXIT

[[ -d "$fixture_dir" ]] || fail "fixture directory missing: $fixture_dir"
[[ -f "$fixture_dir/manifest.json" ]] || fail "fixture manifest missing: $fixture_dir/manifest.json"

echo "==> Validating checked-in migration fixtures" >&2
python3 - "$fixture_dir" <<'PY'
import hashlib
import json
import os
import sys

root = sys.argv[1]
manifest_path = os.path.join(root, "manifest.json")
try:
    manifest_bytes = open(manifest_path, "rb").read()
    manifest = json.loads(manifest_bytes.decode("utf-8"))
except (OSError, UnicodeDecodeError, json.JSONDecodeError) as error:
    raise SystemExit(f"fixture manifest invalid/missing: {error}")

if manifest.get("schemaVersion") != 1:
    raise SystemExit("fixture manifest schemaVersion mismatch")
if manifest.get("revision") != "halo2-kzg-migration-pasta-ipa-fixtures-v1":
    raise SystemExit("fixture manifest revision mismatch")
if "witness" not in str(manifest.get("witness_policy", "")).lower():
    raise SystemExit("fixture manifest witness policy missing")
if set(manifest.get("statement_descriptions", {})) != {"single", "multi"}:
    raise SystemExit("fixture manifest statement_descriptions mismatch")
circuits = manifest.get("circuits")
if not isinstance(circuits, dict) or set(circuits) != {"single", "multi"}:
    raise SystemExit("fixture manifest circuit set mismatch")

expected = {
    "single": {
        "name": "halo2-kzg-single-ipa-migration",
        "circuit_id": 0x2_1001, "circuit_version": 1, "fixture_k": 8,
        "k_min": 8, "k_max": 10, "witness_len": 32,
        "instance_columns": [1], "public_values": 1,
        "circuit_digest": "a1" * 32,
        "proof_bytes": 1280, "instances_bytes": 68,
        "vk_digest_hex": "aed476d7fd21ed9053d6851f55f1e37d26bfe190fae29b29c624ea1c2b1bdf7d",
        "params_digest_hex": "d8f7f29d5d81a0195cbbb72ac40cad4bdd4e2a501d946635d2e986603c676f64",
    },
    "multi": {
        "name": "halo2-kzg-multi-ipa-migration",
        "circuit_id": 0x2_1002, "circuit_version": 1, "fixture_k": 10,
        "k_min": 10, "k_max": 12, "witness_len": 32,
        "instance_columns": [2, 2], "public_values": 4,
        "circuit_digest": "b2" * 32,
        "proof_bytes": 1920, "instances_bytes": 168,
        "vk_digest_hex": "73324097f2e73c3b139cdeb22e7aef77800b4bf4cb3f891e30c78c4663dbfb34",
        "params_digest_hex": "a7615f171200a78c26b00f33b7a0a1e44ae9261d83dcaeb50c7d24749daaf64d",
    },
}
for name, want in expected.items():
    entry = circuits[name]
    for key in ("name", "circuit_id", "circuit_version", "fixture_k",
                "k_min", "k_max", "witness_len", "instance_columns",
                "public_values", "circuit_digest"):
        if entry.get(key) != want[key]:
            raise SystemExit(f"{name}: manifest {key} mismatch")
    for key, expected_bytes, expected_hex, kind in (
        ("proof", want["proof_bytes"], None, "proof"),
        ("instances", want["instances_bytes"], None, "instances"),
        ("vk_digest", 65, want["vk_digest_hex"], "digest"),
        ("params_digest", 65, want["params_digest_hex"], "digest"),
    ):
        meta = entry.get(key)
        if not isinstance(meta, dict):
            raise SystemExit(f"{name}: missing {key} metadata")
        filename = meta.get("file")
        path = os.path.join(root, filename)
        try:
            data = open(path, "rb").read()
        except OSError as error:
            raise SystemExit(f"{name}: missing fixture file {filename}: {error}")
        if len(data) != expected_bytes or meta.get("bytes") != expected_bytes:
            raise SystemExit(f"{name}: {key} byte length mismatch")
        if hashlib.sha256(data).hexdigest() != meta.get("sha256"):
            raise SystemExit(f"{name}: {key} sha256 mismatch")
        if kind == "proof" and data[:8] != b"RCZKURPF":
            raise SystemExit(f"{name}: proof magic mismatch")
        if kind == "instances":
            if data[:8] != b"RCZKURIN":
                raise SystemExit(f"{name}: instances magic mismatch")
            if int.from_bytes(data[24:28], "big") != want["fixture_k"]:
                raise SystemExit(f"{name}: instances k mismatch")
        if kind == "digest":
            text = data.decode("ascii")
            if text != expected_hex + "\n" or meta.get("hex") != expected_hex:
                raise SystemExit(f"{name}: {key} digest text/hex mismatch")
print("fixture manifest ok: revision, bytes, sha256, digests, magics verified")
PY

echo "==> Building migration consumer staticlibs (Native + wasm32-wasip1)" >&2
if ! (
  cd "$example"
  timeout --signal=TERM --kill-after=15 "$build_timeout" \
    cargo build --locked --release --lib
) >"$work_root/build-native.log" 2>&1; then
  cat "$work_root/build-native.log" >&2
  fail "Native consumer staticlib build failed or timed out"
fi
if ! (
  cd "$example"
  timeout --signal=TERM --kill-after=15 "$build_timeout" \
    cargo build --locked --release --target wasm32-wasip1 --lib
) >"$work_root/build-wasi.log" 2>&1; then
  cat "$work_root/build-wasi.log" >&2
  fail "WASI consumer staticlib build failed or timed out"
fi
native_archive="$example/target/release/libhalo2_kzg_migration.a"
wasm_archive="$example/target/wasm32-wasip1/release/libhalo2_kzg_migration.a"
[[ -s "$native_archive" ]] || fail "Native consumer staticlib missing: $native_archive"
[[ -s "$wasm_archive" ]] || fail "WASI consumer staticlib missing: $wasm_archive"

echo "==> Checking migration consumer manifest target selection" >&2
resolver="$example/nim/resolve_halo2_kzg_migration_manifest.py"
prover_manifest="$example/nim/halo2_kzg_migration_manifest.json"
[[ -f "$resolver" ]] || fail "manifest resolver missing: $resolver"
[[ -f "$prover_manifest" ]] || fail "prover manifest missing: $prover_manifest"
for target in linux-x86_64 wasm32-wasip1; do
  resolved="$(python3 "$resolver" "$prover_manifest" --target "$target")" ||
    fail "manifest resolver failed for $target"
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
  [[ "$resolved" != *"--whole-archive"* ]] ||
    fail "manifest resolver emitted --whole-archive for $target"
done
if python3 "$resolver" "$prover_manifest" --target wasm32-unknown-unknown >/dev/null 2>&1; then
  fail "prover manifest unexpectedly accepts wasm32-unknown-unknown"
fi
if python3 "$resolver" "$prover_manifest" --target not-a-target >/dev/null 2>&1; then
  fail "manifest resolver accepted an unknown target"
fi

native_bin="$work_root/bench_native"
echo "==> Compiling Native migration benchmark (runs=$runs warmup=$warmup)" >&2
if ! (
  cd "$repo_root"
  timeout --signal=TERM --kill-after=15 "$build_timeout" \
    "$NIM_BIN" c --hints:off --warnings:off \
    "--path:$repo_root/src" "--path:$example/nim" -d:release \
    "-o:$native_bin" "$example/nim/bench.nim"
) >"$work_root/native-build.log" 2>&1; then
  cat "$work_root/native-build.log" >&2
  fail "Native migration benchmark compile failed"
fi
[[ -x "$native_bin" ]] || fail "Native migration benchmark binary missing"

wasi_wasm="$work_root/bench.wasm"
wrapper_c="$work_root/wasi_main.c"
wrapper_o="$work_root/wasi_main.o"
wasi_build_entry_wrapper "$wrapper_c" "$wrapper_o"
echo "==> Compiling WASI migration benchmark (wasm32-wasip1, runs=$runs warmup=$warmup)" >&2
if ! (
  cd "$repo_root"
  timeout --signal=TERM --kill-after=15 "$build_timeout" \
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
    "--path:$repo_root/src" "--path:$example/nim" \
    "--nimcache:$work_root/nimcache-wasi" \
    "-o:$wasi_wasm" \
    "$example/nim/bench.nim"
) >"$work_root/wasi-build.log" 2>&1; then
  cat "$work_root/wasi-build.log" >&2
  fail "WASI migration benchmark compile/link failed"
fi
[[ -s "$wasi_wasm" ]] || fail "WASI migration benchmark wasm missing"
wasi_validate_wasm_imports "$wasi_wasm"
"$llvm_nm" "$wasi_wasm" >"$work_root/wasi.nm"
if grep -Fq 'undefined_weak:' "$work_root/wasi.nm"; then
  fail "WASI migration benchmark contains unresolved weak symbol stubs"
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
echo "==> Running Native migration benchmark (RAYON_NUM_THREADS=1, timeout=${bench_timeout}s)" >&2
if ! python3 "$measure_helper" "$native_rss_json" "$native_stdout" "$native_stderr" \
    "$bench_timeout" env "RAYON_NUM_THREADS=1" "HALO2_KZG_BENCH_RUNS=$runs" \
    "HALO2_KZG_BENCH_WARMUP=$warmup" "$native_bin"; then
  cat "$native_stdout" >&2 || true
  cat "$native_stderr" >&2 || true
  fail "Native migration benchmark failed or timed out"
fi
[[ -s "$native_rss_json" ]] || fail "Native migration benchmark RSS json missing"
[[ -s "$native_stdout" ]] || fail "Native migration benchmark stdout empty"

wasi_stdout="$work_root/wasi.stdout"
wasi_stderr="$work_root/wasi.stderr"
wasi_rss_json="$work_root/wasi-rss.json"
echo "==> Running WASI migration benchmark under Wasmer (timeout=${bench_timeout}s)" >&2
if ! python3 "$measure_helper" "$wasi_rss_json" "$wasi_stdout" "$wasi_stderr" \
    "$bench_timeout" "$WASMER_BIN" run --disable-cache --deny-multiple-wasi-versions \
    --stack-size=1048576 --env "HALO2_KZG_BENCH_RUNS=$runs" \
    --env "HALO2_KZG_BENCH_WARMUP=$warmup" "$wasi_wasm"; then
  cat "$wasi_stdout" >&2 || true
  cat "$wasi_stderr" >&2 || true
  fail "WASI migration benchmark failed or timed out under Wasmer"
fi
[[ -s "$wasi_rss_json" ]] || fail "WASI migration benchmark RSS json missing"
[[ -s "$wasi_stdout" ]] || fail "WASI migration benchmark stdout empty"

wasm_bytes="$(wc -c < "$wasi_wasm" | tr -d '[:space:]')"
native_bin_bytes="$(wc -c < "$native_bin" | tr -d '[:space:]')"
native_archive_bytes="$(wc -c < "$native_archive" | tr -d '[:space:]')"
wasi_archive_bytes="$(wc -c < "$wasm_archive" | tr -d '[:space:]')"
for value in "$wasm_bytes" "$native_bin_bytes" "$native_archive_bytes" "$wasi_archive_bytes"; do
  [[ "$value" =~ ^[1-9][0-9]*$ ]] || fail "invalid artifact byte size: $value"
done

commit="$(git -C "$repo_root" rev-parse HEAD)" || fail "git rev-parse HEAD failed"
[[ "$commit" =~ ^[0-9a-f]{40}$ ]] || fail "invalid git commit: $commit"
host_triple="$(rustc -vV | sed -n 's/^host: //p' | head -n 1)"
[[ -n "$host_triple" ]] || fail "failed to determine rustc host triple"
nim_version="$("$NIM_BIN" --version 2>&1 | head -n 1 | tr -d '\r')"
rust_version="$(rustc --version)"
cargo_version="$(cargo --version)"
wasmer_version="$("$WASMER_BIN" --version 2>&1 | head -n 1 | tr -d '\r')"
wasi_sdk_version="$(head -n 1 "$WASI_SDK_PATH/VERSION" | tr -d '[:space:]')"

export H2K_NATIVE_STDOUT="$native_stdout"
export H2K_WASI_STDOUT="$wasi_stdout"
export H2K_NATIVE_RSS_JSON="$native_rss_json"
export H2K_WASI_RSS_JSON="$wasi_rss_json"
export H2K_OUT="$out"
export H2K_REPO_ROOT="$repo_root"
export H2K_EXAMPLE_DIR="$example"
export H2K_FIXTURE_DIR="$fixture_dir"
export H2K_NATIVE_TARGET="$native_target"
export H2K_RUNS="$runs"
export H2K_WARMUP="$warmup"
export H2K_TIMEOUT="$bench_timeout"
export H2K_WASM_BYTES="$wasm_bytes"
export H2K_NATIVE_BIN_BYTES="$native_bin_bytes"
export H2K_NATIVE_ARCHIVE_BYTES="$native_archive_bytes"
export H2K_WASI_ARCHIVE_BYTES="$wasi_archive_bytes"
export H2K_COMMIT="$commit"
export H2K_HOST_TRIPLE="$host_triple"
export H2K_NIM_VERSION="$nim_version"
export H2K_RUST_VERSION="$rust_version"
export H2K_CARGO_VERSION="$cargo_version"
export H2K_WASMER_VERSION="$wasmer_version"
export H2K_WASI_SDK_VERSION="$wasi_sdk_version"

echo "==> Validating Native/WASI migration records" >&2
python3 - <<'PY'
import datetime
import hashlib
import json
import math
import os
import platform
import re

SCHEMA = "halo2-kzg-migration-bench-v1"
EXPECTED = {
    "single": {
        "id": 0x2_1001, "version": 1, "k": 8, "rows": 1,
        "witness_bytes": 32, "instance_columns": 1, "instance_shape": "[1]",
        "public_values": 1, "instances_bytes": 68, "proof_bytes": 1280,
        "circuit_digest": "a1" * 32,
        "vk_digest": "aed476d7fd21ed9053d6851f55f1e37d26bfe190fae29b29c624ea1c2b1bdf7d",
        "params_digest": "d8f7f29d5d81a0195cbbb72ac40cad4bdd4e2a501d946635d2e986603c676f64",
        "prepare_scope": "process_cold_params_miss_keygen",
        "prepare_process_cold": True,
        "statement_fragments": ("x=42", "[42]"),
    },
    "multi": {
        "id": 0x2_1002, "version": 1, "k": 10, "rows": 256,
        "witness_bytes": 32, "instance_columns": 2, "instance_shape": "[2,2]",
        "public_values": 4, "instances_bytes": 168, "proof_bytes": 1920,
        "circuit_digest": "b2" * 32,
        "vk_digest": "73324097f2e73c3b139cdeb22e7aef77800b4bf4cb3f891e30c78c4663dbfb34",
        "params_digest": "a7615f171200a78c26b00f33b7a0a1e44ae9261d83dcaeb50c7d24749daaf64d",
        "prepare_scope": "params_miss_in_process_keygen",
        "prepare_process_cold": False,
        "statement_fragments": ("start=1", "256 rows", "[1,2]", "[2,4]"),
    },
}
MATCH_FIELDS = (
    "schema", "scheme", "curve_field", "profile_id", "security_target_bits",
    "security_model", "full_zk", "circuit_origin", "circuit", "circuit_id",
    "circuit_version", "circuit_digest", "fixture_revision", "k",
    "domain_rows", "rows", "statement", "witness_bytes", "instance_columns",
    "instance_shape", "instance_values", "warmup", "runs", "prepare_scope",
    "prepare_params_cache_state", "prepare_process_cold",
    "prepare_params_cache_basis", "prepare_warm_scope",
    "prepare_warm_params_cache_state", "prepare_warm_runs",
    "verify_pinned_valid", "invalid_proof_runs", "invalid_proof_rejected",
    "invalid_proof_pinned_rejected", "double_release_rejected", "proof_bytes",
    "public_instances_bytes", "params_artifact_bytes", "params_digest",
    "vk_digest", "pk_digest", "vk_artifact_bytes", "pk_artifact_bytes",
    "key_artifact_note", "circuit_metadata_note",
)


def fail(message):
    print(f"bench_halo2_kzg_migration: ERROR: {message}", file=sys.stderr)
    raise SystemExit(1)


def require_int(record, field, path, minimum=0):
    value = record.get(field)
    if not isinstance(value, int) or isinstance(value, bool) or value < minimum:
        fail(f"invalid integer {field} for {record.get('circuit')} in {path}: {value!r}")
    return value


def require_number(record, field, path):
    value = record.get(field)
    if (not isinstance(value, (int, float)) or isinstance(value, bool)
            or not math.isfinite(value) or value < 0):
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
            if stripped.startswith("HALO2_KZG_BENCH_JSON "):
                payload = stripped[len("HALO2_KZG_BENCH_JSON "):]
                try:
                    record = json.loads(payload)
                except json.JSONDecodeError as exc:
                    fail(f"invalid JSON in {path}: {exc}")
                if not isinstance(record, dict):
                    fail(f"JSON record is not an object in {path}")
                if record.get("schema") != SCHEMA:
                    fail(f"unexpected schema in {path}: {record.get('schema')}")
                if record.get("record") != "halo2-kzg-migration-profile":
                    fail(f"unexpected record type in {path}: {record.get('record')}")
                if record.get("target") != expected_target:
                    fail(f"target mismatch in {path}: {record.get('target')}")
                circuit = record.get("circuit")
                if circuit not in EXPECTED:
                    fail(f"unexpected migration circuit in {path}: {circuit}")
                if circuit in records:
                    fail(f"duplicate migration circuit record in {path}: {circuit}")
                want = EXPECTED[circuit]
                if record.get("circuit_id") != want["id"]:
                    fail(f"circuit id mismatch for {circuit} in {path}")
                if record.get("circuit_version") != want["version"]:
                    fail(f"circuit version mismatch for {circuit} in {path}")
                if record.get("circuit_origin") != "external":
                    fail(f"circuit_origin mismatch for {circuit} in {path}")
                if record.get("circuit_digest") != want["circuit_digest"]:
                    fail(f"circuit digest mismatch for {circuit} in {path}")
                if record.get("fixture_revision") != "halo2-kzg-migration-pasta-ipa-fixtures-v1":
                    fail(f"fixture revision mismatch for {circuit} in {path}")
                if record.get("scheme") != "zakura-vesta-ipa" or record.get("curve_field") != "vesta-fp/pasta-fp":
                    fail(f"scheme/curve mismatch for {circuit} in {path}")
                if record.get("profile_id") != 1 or record.get("security_target_bits") != 128:
                    fail(f"profile/security target mismatch for {circuit} in {path}")
                security_model = record.get("security_model")
                if (not isinstance(security_model, str)
                        or "classical-128-bit" not in security_model
                        or "Pasta IPA" not in security_model
                        or "not post-quantum" not in security_model
                        or "experimental" not in security_model):
                    fail(f"security model note mismatch for {circuit} in {path}")
                if record.get("k") != want["k"]:
                    fail(f"k mismatch for {circuit} in {path}")
                if record.get("domain_rows") != (1 << want["k"]):
                    fail(f"domain_rows mismatch for {circuit} in {path}")
                if record.get("rows") != want["rows"]:
                    fail(f"rows mismatch for {circuit} in {path}")
                statement = record.get("statement")
                if not isinstance(statement, str) or not all(
                        token in statement for token in want["statement_fragments"]):
                    fail(f"statement mismatch for {circuit} in {path}")
                if record.get("witness_bytes") != want["witness_bytes"]:
                    fail(f"witness_bytes mismatch for {circuit} in {path}")
                if record.get("instance_columns") != want["instance_columns"]:
                    fail(f"instance_columns mismatch for {circuit} in {path}")
                if record.get("instance_shape") != want["instance_shape"]:
                    fail(f"instance_shape mismatch for {circuit} in {path}")
                if record.get("instance_values") != want["public_values"]:
                    fail(f"instance_values mismatch for {circuit} in {path}")
                if record.get("runs") != expected_runs or record.get("warmup") != expected_warmup:
                    fail(f"runs/warmup mismatch for {circuit} in {path}")
                if record.get("runs", 0) < 20 or record.get("warmup", 0) < 2:
                    fail(f"runs/warmup below minimum for {circuit} in {path}")
                if record.get("prepare_scope") != want["prepare_scope"]:
                    fail(f"prepare scope mismatch for {circuit} in {path}")
                if record.get("prepare_process_cold") is not want["prepare_process_cold"]:
                    fail(f"prepare_process_cold mismatch for {circuit} in {path}")
                if record.get("prepare_params_cache_state") != "miss":
                    fail(f"prepare cold cache state mismatch for {circuit} in {path}")
                if record.get("prepare_warm_scope") != "params_hit_keygen":
                    fail(f"prepare warm scope mismatch for {circuit} in {path}")
                if record.get("prepare_warm_params_cache_state") != "hit":
                    fail(f"prepare warm cache state mismatch for {circuit} in {path}")
                if record.get("prepare_warm_runs") != 2:
                    fail(f"prepare_warm_runs mismatch for {circuit} in {path}")
                for field in ("prepare_params_cache_basis", "key_artifact_note",
                              "circuit_metadata_note", "linear_memory_sampling_scope"):
                    require_str(record, field, path)
                if record.get("verify_pinned_valid") is not True:
                    fail(f"verify_pinned_valid missing for {circuit} in {path}")
                if record.get("invalid_proof_rejected") is not True:
                    fail(f"invalid_proof_rejected missing for {circuit} in {path}")
                if record.get("invalid_proof_pinned_rejected") is not True:
                    fail(f"invalid_proof_pinned_rejected missing for {circuit} in {path}")
                if record.get("double_release_rejected") is not True:
                    fail(f"double_release_rejected missing for {circuit} in {path}")
                if record.get("invalid_proof_runs") != expected_runs:
                    fail(f"invalid_proof_runs mismatch for {circuit} in {path}")
                for field in (
                    "prepare_ms", "prepare_warm_mean_ms", "prepare_warm_min_ms",
                    "prepare_warm_max_ms", "prove_p50_ms", "prove_p95_ms",
                    "prove_min_ms", "prove_max_ms", "verify_p50_ms",
                    "verify_p95_ms", "verify_min_ms", "verify_max_ms",
                    "verify_pinned_p50_ms", "verify_pinned_p95_ms",
                    "verify_pinned_min_ms", "verify_pinned_max_ms",
                    "invalid_proof_verify_p50_ms", "invalid_proof_verify_p95_ms",
                ):
                    require_number(record, field, path)
                if not (record["prepare_warm_min_ms"] <= record["prepare_warm_mean_ms"] + 1e-9
                        and record["prepare_warm_mean_ms"] <= record["prepare_warm_max_ms"] + 1e-9):
                    fail(f"prepare warm min/mean/max ordering invalid for {circuit} in {path}")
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
            elif stripped == "HALO2_KZG_BENCH_EXECUTED 1":
                executed_count += 1
            elif stripped == "HALO2_KZG_BENCH_FAILED 0":
                failed_count += 1
            elif stripped.startswith("HALO2_KZG_BENCH_EXECUTED ") or stripped.startswith("HALO2_KZG_BENCH_FAILED "):
                fail(f"unexpected summary line in {path}: {stripped}")
            elif stripped.startswith("HALO2_KZG_BENCH_ERROR "):
                fail(f"migration benchmark reported error in {path}: {stripped}")
    if set(records) != set(EXPECTED):
        fail(f"migration circuit set mismatch in {path}: got {sorted(records)}")
    if executed_count != 1 or failed_count != 1:
        fail(f"expected one HALO2_KZG_BENCH_EXECUTED 1 and FAILED 0 in {path}")
    return order, records


env = os.environ
expected_runs = int(env["H2K_RUNS"])
expected_warmup = int(env["H2K_WARMUP"])
native_order, native_by = parse_suite(
    env["H2K_NATIVE_STDOUT"], "native", expected_runs, expected_warmup
)
wasi_order, wasi_by = parse_suite(
    env["H2K_WASI_STDOUT"], "wasi", expected_runs, expected_warmup
)
if [item["circuit"] for item in native_order] != [item["circuit"] for item in wasi_order]:
    fail("Native/WASI migration circuit ordering mismatch")
for circuit in EXPECTED:
    left = native_by[circuit]
    right = wasi_by[circuit]
    for field in MATCH_FIELDS:
        if left.get(field) != right.get(field):
            fail(
                f"Native/WASI migration mismatch for {circuit} field {field}: "
                f"{left.get(field)!r} != {right.get(field)!r}"
            )


def load_rss(path, label):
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
    if not isinstance(source, str) or "wait4" not in source or "direct child" not in source:
        fail(f"invalid {label} RSS source: {source!r}")
    if data.get("timed_out") is not False:
        fail(f"{label} measurement reported timeout or missing timed_out marker")
    if data.get("exit_code") != 0:
        fail(f"{label} measurement exit_code nonzero: {data.get('exit_code')!r}")
    return peak, source


native_peak_rss, native_rss_source = load_rss(env["H2K_NATIVE_RSS_JSON"], "Native")
wasi_peak_rss, wasi_rss_source = load_rss(env["H2K_WASI_RSS_JSON"], "Wasmer")

repo_root = env["H2K_REPO_ROOT"]
example_dir = env["H2K_EXAMPLE_DIR"]
fixture_dir = env["H2K_FIXTURE_DIR"]
manifest_path = os.path.join(fixture_dir, "manifest.json")
with open(manifest_path, "rb") as handle:
    manifest_bytes = handle.read()
manifest_sha256 = hashlib.sha256(manifest_bytes).hexdigest()
try:
    manifest = json.loads(manifest_bytes.decode("utf-8"))
except json.JSONDecodeError as exc:
    fail(f"fixture manifest invalid JSON: {exc}")
if manifest.get("revision") != "halo2-kzg-migration-pasta-ipa-fixtures-v1":
    fail("fixture manifest revision mismatch")
if manifest.get("schemaVersion") != 1:
    fail("fixture manifest schemaVersion mismatch")
if "witness" not in str(manifest.get("witness_policy", "")).lower():
    fail("fixture manifest witness policy missing")

lock_paths = {
    "cargo_lock_sha256": os.path.join(repo_root, "rustcrypto-ffi", "Cargo.lock"),
    "example_cargo_lock_sha256": os.path.join(example_dir, "Cargo.lock"),
}
lock_hashes = {}
for field, path in lock_paths.items():
    try:
        with open(path, "rb") as handle:
            lock_hashes[field] = hashlib.sha256(handle.read()).hexdigest()
    except OSError as error:
        fail(f"missing lockfile {path}: {error}")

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


host_mem_total_kib = None
host_mem_available_kib = None
try:
    with open("/proc/meminfo", "r", encoding="utf-8") as handle:
        for line in handle:
            if line.startswith("MemTotal:"):
                host_mem_total_kib = int(line.split()[1])
            elif line.startswith("MemAvailable:"):
                host_mem_available_kib = int(line.split()[1])
except (OSError, ValueError, IndexError):
    pass

timestamp = datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
metadata = {
    "measurement_date_utc": timestamp,
    "commit": env["H2K_COMMIT"],
    "cargo_lock_sha256": lock_hashes["cargo_lock_sha256"],
    "example_cargo_lock_sha256": lock_hashes["example_cargo_lock_sha256"],
    "features": (
        "halo2-kzg-migration example default prover (rustcrypto-ffi feature zakura); "
        "native zakura-halo2-proofs batch+multicore with RAYON_NUM_THREADS=1; "
        "wasm32-wasip1 zakura-halo2-proofs batch serial"
    ),
    "profile": "vesta-ipa",
    "profile_label": "halo2-kzg-migration",
    "policy": "example-local method-specific staticlib",
    "host_os": platform.system(),
    "host_kernel": platform.release(),
    "host_arch": platform.machine(),
    "host_cpu_model": cpu_model,
    "cpu_count": os.cpu_count(),
    "cpu_limit_cgroup": read_text("/sys/fs/cgroup/cpu.max"),
    "memory_limit_cgroup": read_text("/sys/fs/cgroup/memory.max"),
    "host_ram_total_kib": host_mem_total_kib,
    "host_ram_available_kib": host_mem_available_kib,
    "host_ram_source": "/proc/meminfo MemTotal/MemAvailable (plus cgroup memory.max above)",
    "native_target": env["H2K_NATIVE_TARGET"],
    "host_triple": env["H2K_HOST_TRIPLE"],
    "nim_version": env["H2K_NIM_VERSION"],
    "rust_version": env["H2K_RUST_VERSION"],
    "cargo_version": env["H2K_CARGO_VERSION"],
    "wasmer_version": env["H2K_WASMER_VERSION"],
    "wasi_sdk_version": env["H2K_WASI_SDK_VERSION"],
    "runs_requirement": "runs>=20, warmup>=2",
    "benchmark_timeout_seconds": int(env["H2K_TIMEOUT"]),
    "native_rayon_num_threads": 1,
    "native_execution_mode": (
        "single-worker control via RAYON_NUM_THREADS=1; Native consumer staticlib "
        "still compiles upstream multicore feature but the global Rayon pool is limited to 1"
    ),
    "fixture_revision": "halo2-kzg-migration-pasta-ipa-fixtures-v1",
    "fixture_manifest_sha256": manifest_sha256,
    "fixture_note": (
        "embedded public instances and vk/params digest pins are staticRead from the "
        "checked-in migration fixture directory; deterministic synthetic witnesses "
        "(x=42, start=1) are built in memory only and never written to disk, logs, or JSONL"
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
            item["runner"] = "nim-native-release-consuming-migration-staticlib"
            item["target_triple"] = env["H2K_HOST_TRIPLE"]
            item["peak_rss_kib"] = native_peak_rss
            item["peak_rss_source"] = native_rss_source
            item["peak_rss_scope"] = (
                "process-wide peak RSS for the single Native migration benchmark process "
                "covering both profiles; Linux KiB from wait4, not per-profile"
            )
            item["memory_scope"] = (
                "Native process RSS only; Native has no Wasm linear memory; allocator "
                "usage is not separately measured"
            )
            item["wasm_bytes"] = None
            item["native_binary_bytes"] = int(env["H2K_NATIVE_BIN_BYTES"])
            item["native_consumer_archive_bytes"] = int(env["H2K_NATIVE_ARCHIVE_BYTES"])
            item["wasi_consumer_archive_bytes"] = None
        else:
            item["runner"] = "wasmer-wasi-wasm32-wasip1-migration-staticlib"
            item["target_triple"] = "wasm32-wasip1"
            item["peak_rss_kib"] = wasi_peak_rss
            item["peak_rss_source"] = wasi_rss_source
            item["peak_rss_scope"] = (
                "process-wide peak RSS for the single Wasmer run subprocess covering "
                "both profiles; Linux KiB from wait4, not per-profile"
            )
            item["memory_scope"] = (
                "Wasmer host process peak RSS (wait4 rusage, Linux KiB) plus sampled WASI "
                "guest linear-memory capacity from memory.size; capacity, not allocator usage"
            )
            item["wasm_bytes"] = int(env["H2K_WASM_BYTES"])
            item["native_binary_bytes"] = None
            item["native_consumer_archive_bytes"] = None
            item["wasi_consumer_archive_bytes"] = int(env["H2K_WASI_ARCHIVE_BYTES"])
        merged_records.append(item)

out_path = env.get("H2K_OUT", "").strip()
if not out_path:
    fail("H2K_OUT is empty")
tmp_path = out_path + ".tmp"
try:
    with open(tmp_path, "w", encoding="utf-8") as handle:
        for item in merged_records:
            handle.write(json.dumps(item, separators=(",", ":"), ensure_ascii=True) + "\n")
    os.replace(tmp_path, out_path)
except OSError as error:
    try:
        os.unlink(tmp_path)
    except OSError:
        pass
    fail(f"failed to write JSONL output {out_path}: {error}")

header = (
    f"{'target':<7} {'circuit':<7} {'k':>2} {'rows':>4} "
    f"{'prep_cold':>10} {'prep_warm':>10} {'prove_p50':>10} {'prove_p95':>10} "
    f"{'verify_p50':>10} {'verify_p95':>10} {'pin_p50':>9} {'invalid_p50':>11} "
    f"{'proof_B':>8} {'public_B':>8} {'params_B':>9}"
)
print(header)
for item in merged_records:
    print(
        f"{item['target']:<7} {item['circuit']:<7} {item['k']:>2} {item['rows']:>4} "
        f"{item['prepare_ms']:>10.3f} {item['prepare_warm_mean_ms']:>10.3f} "
        f"{item['prove_p50_ms']:>10.3f} {item['prove_p95_ms']:>10.3f} "
        f"{item['verify_p50_ms']:>10.3f} {item['verify_p95_ms']:>10.3f} "
        f"{item['verify_pinned_p50_ms']:>9.3f} "
        f"{item['invalid_proof_verify_p50_ms']:>11.3f} "
        f"{item['proof_bytes']:>8} {item['public_instances_bytes']:>8} "
        f"{item['params_artifact_bytes']:>9}"
    )
print(
    f"native_peak_rss_kib={native_peak_rss} source={native_rss_source} "
    f"scope=whole-native-migration-process-2-profiles"
)
print(
    f"wasi_peak_rss_kib={wasi_peak_rss} source={wasi_rss_source} "
    f"scope=whole-wasmer-migration-process-2-profiles"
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
    f"wasm_bytes={env['H2K_WASM_BYTES']} "
    f"native_binary_bytes={env['H2K_NATIVE_BIN_BYTES']} "
    f"native_consumer_archive_bytes={env['H2K_NATIVE_ARCHIVE_BYTES']} "
    f"wasi_consumer_archive_bytes={env['H2K_WASI_ARCHIVE_BYTES']}"
)
print(f"wrote {len(merged_records)} JSONL records to {out_path}")
print(
    f"records: profiles=2 per_target=2 total={len(merged_records)} "
    f"fixture_manifest_sha256={manifest_sha256}"
)
PY

echo "==> Halo2 KZG migration Native/WASI benchmark evidence complete: $out" >&2
