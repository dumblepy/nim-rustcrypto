#!/usr/bin/env bash
# Reproducible Native + Wasmer/WASI benchmark evidence for #122 P2.
#
# This runs the SAME Nim benchmark source (tests/wasi/zakura_bench.nim)
# against the same Zakura/Pasta built-in statements and security target on:
#   * Native Linux x86_64 (Nim release binary, same process fixture)
#   * wasm32-wasip1 under pinned Wasmer (via ci/test_wasi.sh)
#
# It is measurement evidence, not an acceptance gate or production SLO.
#
# Environment:
#   WASI_SDK_PATH                WASI SDK 35 path (validated; default /opt/wasi-sdk)
#   WASMER                       Wasmer 7.6.0 executable (validated)
#   NIM                          Nim 2.2.12 executable (validated)
#   ZAKURA_BENCH_122_OUT         output JSONL path
#                                (default docs/engineering/zakura-benchmark-122.jsonl)
#   ZAKURA_BENCH_122_RUNS        measured runs per circuit (default 20; must be >= 20)
#   ZAKURA_BENCH_122_WARMUP      warmup iterations (default 2; must be >= 2)
#
# The script fails closed on missing/mismatched toolchains, missing native/WASI
# runners, failed builds, missing or invalid suite output, zero cases, runs < 20,
# warmup < 2, failed verification, or Native/WASI statement/digest mismatch.
# There is no Node/JS fallback and no skip switch.
#
# Note: ci/test_wasi.sh --nim-define currently accepts define names without
# values, so WASI compiles with the suite's compile-time defaults (20/2) and
# receives the requested counts through Wasmer `--env ZAKURA_BENCH_RUNS=...` /
# `ZAKURA_BENCH_WARMUP=...`; the Native build receives both `-d:` defines and
# the same runtime env.  Both targets still enforce runs >= 20 and warmup >= 2.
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
if ! [[ "$runs" =~ ^[0-9]+$ ]] || [[ "$runs" -lt 20 ]]; then
  fail "ZAKURA_BENCH_122_RUNS must be an integer >= 20 (got '$runs')"
fi
if ! [[ "$warmup" =~ ^[0-9]+$ ]] || [[ "$warmup" -lt 2 ]]; then
  fail "ZAKURA_BENCH_122_WARMUP must be an integer >= 2 (got '$warmup')"
fi

out="${ZAKURA_BENCH_122_OUT:-$repo_root/docs/engineering/zakura-benchmark-122.jsonl}"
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
echo "==> Running Native benchmark" >&2
if [[ -x /usr/bin/time ]] && /usr/bin/time -v true >/dev/null 2>&1; then
  if ! /usr/bin/time -v -o "$time_log" "$native_bin" \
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
  if ! python3 - "$native_bin" "$native_stdout" "$native_stderr" "$rss_json" <<'PY'
import json
import resource
import subprocess
import sys

binary, stdout_path, stderr_path, rss_path = sys.argv[1:5]
with open(stdout_path, "w", encoding="utf-8") as out, open(
    stderr_path, "w", encoding="utf-8"
) as err:
    proc = subprocess.run([binary], stdout=out, stderr=err)
if proc.returncode != 0:
    raise SystemExit(proc.returncode)
usage = resource.getrusage(resource.RUSAGE_CHILDREN)
with open(rss_path, "w", encoding="utf-8") as handle:
    json.dump(
        {
            "rss_kib": int(usage.ru_maxrss),
            "source": "python resource.getrusage(RUSAGE_CHILDREN).ru_maxrss (Linux KiB)",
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
  rss_source="python resource.getrusage(RUSAGE_CHILDREN).ru_maxrss (Linux KiB)"
fi
if [[ ! "$rss_kib" =~ ^[0-9]+$ ]]; then
  rss_kib=""
  rss_source="unavailable: /usr/bin/time -v and Python RSS fallback unavailable"
fi

# ---------------------------------------------------------------------------
# WASI compile/link/validate/run via ci/test_wasi.sh (pinned Wasmer).
# ---------------------------------------------------------------------------
if [[ ! -f "$repo_root/ci/test_wasi.sh" ]]; then
  fail "WASI runner is missing: ci/test_wasi.sh"
fi
wasi_artifacts="$work_root/wasi-artifacts"
wasi_runner_log="$work_root/wasi-runner.log"
echo "==> Running WASI benchmark via ci/test_wasi.sh (Wasmer)" >&2
if ! WASI_ARTIFACT_DIR="$wasi_artifacts" bash "$repo_root/ci/test_wasi.sh" \
    --contract-only \
    --source tests/wasi/zakura_bench.nim \
    --features full,zakura \
    --profile-label zakura \
    --policy any \
    --nim-define rustcryptoZakura \
    --env "ZAKURA_BENCH_RUNS=$runs" \
    --env "ZAKURA_BENCH_WARMUP=$warmup" \
    --no-prepare-archives \
    --timeout 300 \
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
export ZB_RSS_KIB="$rss_kib"
export ZB_RSS_SOURCE="$rss_source"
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

SCHEMA = "zakura-bench-122-v1"
EXPECTED_CIRCUITS = {
    "cubic": (1, 8),
    "poseidon-preimage": (2, 8),
    "range-u64": (3, 8),
    "value-conservation": (4, 9),
}
MATCH_FIELDS = (
    "schema",
    "scheme",
    "curve_field",
    "profile_id",
    "security_target_bits",
    "security_model",
    "full_zk",
    "circuit",
    "circuit_id",
    "circuit_version",
    "k",
    "domain_rows",
    "statement",
    "witness_bytes",
    "instance_columns",
    "instance_values",
    "warmup",
    "runs",
    "proof_bytes",
    "public_instances_bytes",
    "params_artifact_bytes",
    "params_digest",
    "vk_digest",
    "pk_digest",
    "invalid_proof_rejected",
)


def fail(message):
    print(f"bench_zakura_native_wasi: ERROR: {message}", file=sys.stderr)
    raise SystemExit(1)


def parse_suite(path, expected_target, expected_runs, expected_warmup):
    records = []
    executed_count = 0
    failed_count = 0
    with open(path, "r", encoding="utf-8") as handle:
        for raw_line in handle:
            line = raw_line.rstrip("\r\n")
            stripped = line.strip()
            if not stripped:
                continue
            if stripped.startswith("ZAKURA_BENCH_JSON "):
                payload = stripped[len("ZAKURA_BENCH_JSON ") :]
                try:
                    record = json.loads(payload)
                except json.JSONDecodeError as exc:
                    fail(f"invalid JSON in {path}: {exc}")
                if not isinstance(record, dict):
                    fail(f"JSON record is not an object in {path}")
                if record.get("schema") != SCHEMA:
                    fail(f"unexpected schema in {path}: {record.get('schema')}")
                if record.get("record") != "circuit":
                    fail(f"unexpected record type in {path}: {record.get('record')}")
                if record.get("target") != expected_target:
                    fail(
                        f"target mismatch in {path}: expected {expected_target}, "
                        f"got {record.get('target')}"
                    )
                circuit = record.get("circuit")
                if circuit not in EXPECTED_CIRCUITS:
                    fail(f"unexpected circuit in {path}: {circuit}")
                circuit_id, k = EXPECTED_CIRCUITS[circuit]
                if record.get("circuit_id") != circuit_id or record.get("k") != k:
                    fail(f"circuit id/k mismatch for {circuit} in {path}")
                if record.get("runs") != expected_runs or record.get("warmup") != expected_warmup:
                    fail(
                        f"runs/warmup mismatch for {circuit} in {path}: "
                        f"{record.get('runs')}/{record.get('warmup')}"
                    )
                if record.get("runs", 0) < 20 or record.get("warmup", 0) < 2:
                    fail(f"runs/warmup below evidence minimum for {circuit} in {path}")
                if record.get("invalid_proof_rejected") is not True:
                    fail(f"invalid proof rejection not confirmed for {circuit} in {path}")
                if record.get("invalid_proof_runs") != expected_runs:
                    fail(f"invalid proof sample count mismatch for {circuit} in {path}")
                params_artifact_bytes = record.get("params_artifact_bytes")
                if (
                    not isinstance(params_artifact_bytes, int)
                    or isinstance(params_artifact_bytes, bool)
                    or params_artifact_bytes <= 64
                ):
                    fail(f"invalid params_artifact_bytes for {circuit} in {path}")
                if not isinstance(record.get("statement"), str) or not record["statement"]:
                    fail(f"statement missing for {circuit} in {path}")
                for field in (
                    "prepare_ms",
                    "prove_p50_ms",
                    "prove_p95_ms",
                    "prove_min_ms",
                    "prove_max_ms",
                    "verify_p50_ms",
                    "verify_p95_ms",
                    "verify_min_ms",
                    "verify_max_ms",
                    "invalid_proof_verify_p50_ms",
                    "invalid_proof_verify_p95_ms",
                ):
                    value = record.get(field)
                    if not isinstance(value, (int, float)) or isinstance(value, bool) or value < 0:
                        fail(f"invalid timing field {field} for {circuit} in {path}")
                for field in ("proof_bytes", "public_instances_bytes", "witness_bytes"):
                    value = record.get(field)
                    if not isinstance(value, int) or isinstance(value, bool) or value <= 0:
                        fail(f"invalid size field {field} for {circuit} in {path}")
                for field in ("params_digest", "vk_digest", "pk_digest"):
                    value = record.get(field)
                    if not isinstance(value, str) or not re.fullmatch(r"[0-9a-f]{64}", value):
                        fail(f"invalid digest field {field} for {circuit} in {path}")
                records.append(record)
            elif stripped == "WASI_TESTS_EXECUTED 1":
                executed_count += 1
            elif stripped == "WASI_TESTS_FAILED 0":
                failed_count += 1
            elif stripped.startswith("WASI_TESTS_EXECUTED ") or stripped.startswith(
                "WASI_TESTS_FAILED "
            ):
                fail(f"unexpected summary line in {path}: {stripped}")
            elif stripped.startswith("ZAKURA_BENCH_ERROR "):
                fail(f"benchmark reported error in {path}: {stripped}")
    if len(records) != len(EXPECTED_CIRCUITS):
        fail(f"expected {len(EXPECTED_CIRCUITS)} circuit records in {path}, got {len(records)}")
    if {r["circuit"] for r in records} != set(EXPECTED_CIRCUITS):
        fail(f"circuit set mismatch in {path}")
    if executed_count != 1 or failed_count != 1:
        fail(
            f"expected exactly one WASI_TESTS_EXECUTED 1 and WASI_TESTS_FAILED 0 "
            f"in {path}, got {executed_count}/{failed_count}"
        )
    return records


env = os.environ
expected_runs = int(env["ZB_RUNS"])
expected_warmup = int(env["ZB_WARMUP"])
native = parse_suite(env["ZB_NATIVE_STDOUT"], "native", expected_runs, expected_warmup)
wasi = parse_suite(env["ZB_WASI_STDOUT"], "wasi", expected_runs, expected_warmup)

native_by = {record["circuit"]: record for record in native}
wasi_by = {record["circuit"]: record for record in wasi}
for circuit in EXPECTED_CIRCUITS:
    left = native_by[circuit]
    right = wasi_by[circuit]
    for field in MATCH_FIELDS:
        if left.get(field) != right.get(field):
            fail(
                f"Native/WASI same-statement/security mismatch for {circuit} field {field}: "
                f"{left.get(field)!r} != {right.get(field)!r}"
            )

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

timestamp = datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
rss_kib = env.get("ZB_RSS_KIB", "").strip()
peak_rss = int(rss_kib) if re.fullmatch(r"[0-9]+", rss_kib) else None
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
    "native_target": env["ZB_NATIVE_TARGET"],
    "host_triple": env["ZB_HOST_TRIPLE"],
    "nim_version": env["ZB_NIM_VERSION"],
    "rust_version": env["ZB_RUST_VERSION"],
    "cargo_version": env["ZB_CARGO_VERSION"],
    "wasmer_version": env["ZB_WASMER_VERSION"],
    "wasi_sdk_version": env["ZB_WASI_SDK_VERSION"],
    "runs_requirement": "runs>=20, warmup>=2",
    "params_artifact_note": (
        "params_artifact_bytes is the strict wrapper RCZKURPS public params artifact "
        "length for the same k; params are also identified by params_digest. "
        "Canonical VK/PK wire artifacts remain unavailable in upstream 4.0.0"
    ),
}

merged_records = []
for target, records in (("native", native), ("wasi", wasi)):
    for record in records:
        item = dict(record)
        item.update(metadata)
        item["target"] = target
        if target == "native":
            item["runner"] = "nim-native-release"
            item["target_triple"] = env["ZB_HOST_TRIPLE"]
            item["peak_rss_kib"] = peak_rss
            item["peak_rss_source"] = env["ZB_RSS_SOURCE"]
            item["memory_scope"] = (
                "process-wide peak RSS for the single Native benchmark process covering "
                "all four circuits; not per-circuit"
            )
            item["wasm_bytes"] = None
            item["native_binary_bytes"] = native_binary_bytes
        else:
            item["runner"] = "wasmer-wasi-wasm32-wasip1"
            item["target_triple"] = "wasm32-wasip1"
            item["peak_rss_kib"] = None
            item["peak_rss_source"] = "not-measured: ci/test_wasi.sh does not expose Wasmer process RSS"
            item["memory_scope"] = (
                "WASI linear memory not separately measured by test_wasi.sh; "
                "Wasm module bytes are recorded in wasm_bytes"
            )
            item["wasm_bytes"] = wasm_bytes
            item["native_binary_bytes"] = None
        merged_records.append(item)

out_path = env["ZB_OUT"]
tmp_path = out_path + ".tmp"
with open(tmp_path, "w", encoding="utf-8") as handle:
    for item in merged_records:
        handle.write(json.dumps(item, separators=(",", ":"), ensure_ascii=True) + "\n")
os.replace(tmp_path, out_path)

header = (
    f"{'target':<7} {'circuit':<20} {'k':>2} {'prepare_ms':>11} "
    f"{'prove_p50':>10} {'prove_p95':>10} {'verify_p50':>10} {'verify_p95':>10} "
    f"{'invalid_p50':>11} {'proof_B':>8} {'public_B':>8}"
)
print(header)
for item in merged_records:
    print(
        f"{item['target']:<7} {item['circuit']:<20} {item['k']:>2} "
        f"{item['prepare_ms']:>11.3f} {item['prove_p50_ms']:>10.3f} "
        f"{item['prove_p95_ms']:>10.3f} {item['verify_p50_ms']:>10.3f} "
        f"{item['verify_p95_ms']:>10.3f} {item['invalid_proof_verify_p50_ms']:>11.3f} "
        f"{item['proof_bytes']:>8} {item['public_instances_bytes']:>8}"
    )
if peak_rss is not None:
    print(f"native_peak_rss_kib={peak_rss} source={env['ZB_RSS_SOURCE']}")
else:
    print(f"native_peak_rss_kib=null source={env['ZB_RSS_SOURCE']}")
print(f"wasi_wasm_bytes={wasm_bytes} native_binary_bytes={native_binary_bytes}")
print(f"wrote {len(merged_records)} JSONL records to {out_path}")
PY

echo "==> Zakura Native/WASI benchmark evidence complete: $out" >&2
