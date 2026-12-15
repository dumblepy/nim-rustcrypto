#!/usr/bin/env bash
# Branch 88 §9 R3 benchmark runner: Halo2 IPA / BN254 range-count sweep plus a
# large composite circuit, comparing the existing bit-decomposition range check
# with the opt-in 4-bit and 8-bit RangeLookupChip.
#
# Usage:
#   bash ci/benchmarks_halo2_range_lookup_sweep.sh [ARTIFACT_DIR]
#
# The artifact directory defaults to a fresh mktemp directory. It receives:
#   environment.txt                          date / rustc / cargo / uname / nproc
#   range-lookup-sweep.json                  native benchmark stdout (one JSON object)
#   range-lookup-sweep.stderr.txt            native human table / progress
#   range-lookup-sweep.time.txt              raw GNU time (or fallback) log
#   rss.txt                                  wall time and peak RSS summary
#   range-lookup-sweep-wasm.json             wasm32-wasip1 smoke stdout (optional)
#   range-lookup-sweep-wasm.stderr.txt       wasm human table / progress (optional)
#   wasm-imports.json                        wasm import / memory / entropy audit
#   wasm-environment.txt                     wasm build size / SHA-256 / Node version
#   run-wasi.mjs                             the Node WASI wrapper used for the smoke
#
# Native Linux release builds run the full sweep: u64/u128 x counts 1/3/8/16 and
# the large two-path composite. The wasm32-wasip1 build is a reduced smoke
# subset (u64 count=3, all three variants) executed through Node's WASI
# preview1 when Node is available. Set
# HALO2_RANGE_LOOKUP_SWEEP_SKIP_WASM=1 to skip it.
#
# This script does NOT run Browser or PocketIC and does NOT emit ICP
# instructions/cycles. Native milliseconds and wasm milliseconds are not
# converted into ICP numbers.
#
# Peak RSS comes from /usr/bin/time -v when GNU time is installed. Otherwise
# this script samples /proc/<pid>/status VmHWM from the outside and records that
# source explicitly. The native run is wrapped in `timeout` when available; a
# timeout or OOM is recorded as a failure, never as a fabricated result.

set -euo pipefail

script_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
repo_root="$(cd "$script_dir/.." && pwd)"
crate_dir="$repo_root/rustcrypto-ffi"
example="halo2_range_lookup_sweep"
artifact_dir="${1:-$(mktemp -d "${TMPDIR:-/tmp}/bench-range-sweep.XXXXXX")}"
target_dir="${CARGO_TARGET_DIR:-$crate_dir/target}"
mkdir -p "$artifact_dir"
artifact_dir="$(cd "$artifact_dir" && pwd)"

echo "artifact dir: $artifact_dir"
echo "building native release example ($example) ..."
cargo build --locked --release --features full,bn254-legacy \
  --manifest-path "$crate_dir/Cargo.toml" --example "$example"

native_bin="$target_dir/release/examples/$example"
[[ -x "$native_bin" ]] || { echo "missing native example: $native_bin" >&2; exit 1; }

native_timeout="${HALO2_RANGE_LOOKUP_SWEEP_TIMEOUT_SECONDS:-1800}"
timeout_bin=""
if command -v timeout >/dev/null 2>&1; then
    timeout_bin="timeout"
fi

{
    echo "date_utc: $(date -u +%Y-%m-%dT%H:%M:%SZ)"
    echo "rustc: $(rustc --version)"
    echo "cargo: $(cargo --version)"
    echo "uname: $(uname -a)"
    echo "nproc: $(nproc 2>/dev/null || echo unavailable)"
    echo "crate_dir: $crate_dir"
    echo "target_dir: $target_dir"
    echo "artifact_dir: $artifact_dir"
    echo "example: $example"
    echo "native_timeout_seconds: $native_timeout"
    echo "scope: native full sweep; optional wasm32-wasip1 u64 count=3 smoke; no ICP/Browser"
} > "$artifact_dir/environment.txt"
cat "$artifact_dir/environment.txt"

time_bin=""
if command -v /usr/bin/time >/dev/null 2>&1; then
    time_bin="/usr/bin/time"
fi
time_flag=""
if [ -n "$time_bin" ] && "$time_bin" -v true >/dev/null 2>&1; then
    time_flag="-v"
fi

# Fallback used when GNU time is unavailable. VmHWM is the kernel's high-water
# mark for the child's resident set size, sampled by this script (never by the
# benchmark process itself).
run_with_proc_rss() {
    local json="$1"
    local err="$2"
    local log="$3"
    shift 3

    local start end pid peak hwm status
    peak=0
    start=$(date +%s%N)
    "$@" > "$json" 2> "$err" &
    pid=$!
    while kill -0 "$pid" 2>/dev/null; do
        # The timeout wrapper may fork the actual example, so sample the wrapper
        # and its direct children. VmHWM is a per-process high-water mark; taking
        # the maximum over the small process tree avoids reporting only the
        # timeout wrapper's RSS.
        tree_pids="$pid $(cat "/proc/$pid/task/$pid/children" 2>/dev/null || true)"
        for sample_pid in $tree_pids; do
            hwm=$(awk '/^VmHWM:/ { print $2 }' "/proc/$sample_pid/status" 2>/dev/null || true)
            if [ -n "$hwm" ] && [ "$hwm" -gt "$peak" ]; then
                peak="$hwm"
            fi
        done
        sleep 0.02
    done
    set +e
    wait "$pid"
    status=$?
    set -e
    end=$(date +%s%N)
    {
        echo "Elapsed (wall clock) time: $(awk -v s="$start" -v e="$end" \
            'BEGIN { printf "%.3f", (e - s) / 1000000000 }') s"
        echo "Maximum resident set size (kbytes): $peak"
        echo "rss_source: /proc/<pid>/status VmHWM sampled by ci/benchmarks_halo2_range_lookup_sweep.sh"
    } > "$log"
    return "$status"
}

json="$artifact_dir/range-lookup-sweep.json"
err="$artifact_dir/range-lookup-sweep.stderr.txt"
log="$artifact_dir/range-lookup-sweep.time.txt"

native_command=()
if [ -n "$timeout_bin" ]; then
    native_command=("$timeout_bin" "$native_timeout")
fi
native_command+=("$native_bin")

echo "running native sweep ..."
start_ns=$(date +%s%N)
set +e
if [ -n "$time_bin" ] && [ "$time_flag" = "-v" ]; then
    "$time_bin" -v -o "$log" "${native_command[@]}" > "$json" 2> "$err"
    native_status=$?
elif [ -n "$time_bin" ]; then
    "$time_bin" -o "$log" "${native_command[@]}" > "$json" 2> "$err"
    native_status=$?
else
    run_with_proc_rss "$json" "$err" "$log" "${native_command[@]}"
    native_status=$?
fi
set -e
end_ns=$(date +%s%N)
native_wall_ms=$(( (end_ns - start_ns) / 1000000 ))
echo "  stdout JSON: $json ($(wc -c < "$json") bytes)"
echo "  stderr:      $err ($(wc -l < "$err") lines)"
if [ "$native_status" -ne 0 ]; then
    echo "native sweep exited with status $native_status (timeout=$native_timeout s)" >&2
    tail -n 40 "$err" >&2 || true
    exit "$native_status"
fi

if ! command -v python3 >/dev/null 2>&1; then
    echo "python3 is required for JSON validation" >&2
    exit 1
fi
python3 -m json.tool "$json" >/dev/null

validate_report() {
    local path="$1"
    local expected_target="$2"
    local full="$3"
    python3 - "$path" "$expected_target" "$full" <<'PY'
import json
import math
import sys

path, expected_target, full = sys.argv[1], sys.argv[2], sys.argv[3] == "1"
report = json.load(open(path))
errors = []

if report.get("schema") != "branch88/halo2-range-lookup-sweep-v1":
    errors.append(f"schema is {report.get('schema')!r}")
if report.get("target") != expected_target:
    errors.append(f"target is {report.get('target')!r}, expected {expected_target!r}")
if report.get("failures"):
    errors.append(f"benchmark reported failures: {report['failures']}")

results = report.get("results")
if not isinstance(results, list) or not results:
    errors.append("results must be a non-empty list")
    results = []

required = [
    "category", "case", "variant", "width", "bits", "range_count", "k",
    "comparison", "rows", "table_rows", "n", "usable_rows",
    "minimum_k_derived", "blinding_factors", "advice_columns", "fixed_columns",
    "equality_columns", "instance_columns", "selectors", "lookup_arguments",
    "gate_degree", "vk_bytes", "vk_envelope_bytes", "pk_bytes",
    "pk_envelope_bytes", "proof_bytes", "proof_envelope_bytes", "params_ms",
    "keygen_ms", "prove_ms", "verify_ms", "verified",
    "wrong_instance_rejected", "tampered_proof_rejected",
    "mock_prover_checked", "mock_prover_verified",
]
numeric = {
    "width", "bits", "range_count", "k", "rows", "table_rows", "n",
    "usable_rows", "minimum_k_derived", "blinding_factors", "advice_columns",
    "fixed_columns", "equality_columns", "instance_columns", "selectors",
    "lookup_arguments", "gate_degree", "vk_bytes", "vk_envelope_bytes",
    "pk_bytes", "pk_envelope_bytes", "proof_bytes", "proof_envelope_bytes",
    "params_ms", "keygen_ms", "prove_ms", "verify_ms",
}

cases = {}
for index, entry in enumerate(results):
    label = f"results[{index}]"
    missing = [key for key in required if key not in entry]
    if missing:
        errors.append(f"{label} missing keys: {missing}")
        continue
    for key in numeric:
        value = entry[key]
        if isinstance(value, bool) or not isinstance(value, (int, float)):
            errors.append(f"{label}.{key} is not numeric: {value!r}")
        elif isinstance(value, float) and not math.isfinite(value):
            errors.append(f"{label}.{key} is not finite: {value!r}")
    variant = entry["variant"]
    if variant not in ("bit", "lookup4", "lookup8"):
        errors.append(f"{label} unknown variant {variant!r}")
    expected_width = {"bit": 0, "lookup4": 4, "lookup8": 8}[variant]
    expected_table = {"bit": 0, "lookup4": 16, "lookup8": 256}[variant]
    if entry["width"] != expected_width:
        errors.append(f"{label}.width is {entry['width']}, expected {expected_width}")
    if entry["table_rows"] != expected_table:
        errors.append(f"{label}.table_rows is {entry['table_rows']}, expected {expected_table}")
    expected_lookups = 0 if variant == "bit" else 1
    if entry["lookup_arguments"] != expected_lookups:
        errors.append(
            f"{label}.lookup_arguments is {entry['lookup_arguments']}, expected {expected_lookups}"
        )
    if entry.get("is_min_k") not in (True, False):
        errors.append(f"{label}.is_min_k is not boolean")
    if entry.get("is_same_k") not in (True, False):
        errors.append(f"{label}.is_same_k is not boolean")
    if entry["comparison"] not in ("min_k", "same_k", "min_k=same_k"):
        errors.append(f"{label}.comparison is {entry['comparison']!r}")
    if entry["n"] != 2 ** entry["k"]:
        errors.append(f"{label}: n {entry['n']} != 2^{entry['k']}")
    if not (1 <= entry["k"] <= 15):
        errors.append(f"{label}: k {entry['k']} outside 1..=15")
    if entry["minimum_k_derived"] > entry["k"]:
        errors.append(f"{label}: minimum_k_derived {entry['minimum_k_derived']} > k {entry['k']}")
    if entry["rows"] > entry["usable_rows"]:
        errors.append(f"{label}: rows {entry['rows']} > usable_rows {entry['usable_rows']}")
    if entry["table_rows"] > entry["usable_rows"]:
        errors.append(
            f"{label}: table_rows {entry['table_rows']} > usable_rows {entry['usable_rows']}"
        )
    if entry["range_count"] < 1:
        errors.append(f"{label}: range_count {entry['range_count']} < 1")
    if entry["case"].startswith(("u64_range_count_", "u128_range_count_")):
        expected_bits = 64 if entry["case"].startswith("u64_") else 128
        if entry["bits"] != expected_bits:
            errors.append(f"{label}.bits is {entry['bits']}, expected {expected_bits}")
        expected_count = int(entry["case"].rsplit("_", 1)[1])
        if entry["range_count"] != expected_count:
            errors.append(
                f"{label}.range_count is {entry['range_count']}, expected {expected_count}"
            )
    elif entry["case"] == "large_composite_2path":
        if entry["bits"] != 0:
            errors.append(f"{label}.bits is {entry['bits']}, expected 0 (mixed)")
        if entry["range_count"] != 7:
            errors.append(f"{label}.range_count is {entry['range_count']}, expected 7")
    else:
        errors.append(f"{label}: unexpected case {entry['case']!r}")
    if entry["vk_envelope_bytes"] <= entry["vk_bytes"]:
        errors.append(f"{label}: vk envelope is not larger than raw VK")
    if entry["pk_envelope_bytes"] <= entry["pk_bytes"]:
        errors.append(f"{label}: pk envelope is not larger than raw PK")
    if entry["proof_envelope_bytes"] <= entry["proof_bytes"]:
        errors.append(f"{label}: proof envelope is not larger than raw proof")
    for key in ("verified", "wrong_instance_rejected", "tampered_proof_rejected"):
        if entry[key] is not True:
            errors.append(f"{label}.{key} is not true")
    if entry["mock_prover_checked"] is True and entry["mock_prover_verified"] is not True:
        errors.append(f"{label}: MockProver checked but not verified")
    out = entry.get("out_of_range")
    if out is not None:
        if not isinstance(out, dict) or not out.get("label"):
            errors.append(f"{label}.out_of_range is malformed")
        elif out.get("rejected") is not True:
            errors.append(f"{label}.out_of_range was not rejected: {out}")
    cases.setdefault(entry["case"], {}).setdefault(variant, []).append(entry)

if not cases:
    errors.append("no cases found")

if full:
    expected_cases = {
        "u64_range_count_1", "u64_range_count_3",
        "u64_range_count_8", "u64_range_count_16",
        "u128_range_count_1", "u128_range_count_3",
        "u128_range_count_8", "u128_range_count_16",
        "large_composite_2path",
    }
    missing_cases = expected_cases - set(cases)
    extra_cases = set(cases) - expected_cases
    if missing_cases:
        errors.append(f"missing cases: {sorted(missing_cases)}")
    if extra_cases:
        errors.append(f"unexpected cases: {sorted(extra_cases)}")
    for case, by_variant in cases.items():
        for variant in ("bit", "lookup4", "lookup8"):
            if variant not in by_variant:
                errors.append(f"{case}: missing min-k entry for {variant}")
    # The example deliberately re-measures only the representative cases at a
    # common k; the intermediate counts are min-k only. Cases that explicitly
    # include the common-k re-measurement (including cases whose min-k already
    # equals the common k, `min_k=same_k`) are checked below.
    # Cases that explicitly include the common-k re-measurement, including
    # cases whose min-k already equals the common k (`min_k=same_k`).
    for case in (
        "u64_range_count_1", "u64_range_count_16",
        "u128_range_count_1", "u128_range_count_16",
        "large_composite_2path",
    ):
        if case not in cases:
            continue
        has_same = any(
            entry.get("is_same_k") is True
            for entries in cases[case].values()
            for entry in entries
        )
        if not has_same:
            errors.append(f"{case}: no same-k measurement")
    lookup_negatives = [
        entry
        for entries in cases.values()
        for entries_for_variant in entries.values()
        for entry in entries_for_variant
        if entry["variant"] in ("lookup4", "lookup8")
        and isinstance(entry.get("out_of_range"), dict)
        and entry["out_of_range"].get("rejected") is True
    ]
    if not lookup_negatives:
        errors.append("no out-of-range rejection on a lookup variant")
else:
    if set(cases) != {"u64_range_count_3"}:
        errors.append(f"wasm smoke must contain only u64_range_count_3, got {sorted(cases)}")
    if cases.get("u64_range_count_3"):
        for variant, entries in cases["u64_range_count_3"].items():
            if variant not in ("bit", "lookup4", "lookup8"):
                errors.append(f"wasm smoke unexpected variant {variant!r}")
            if not entries:
                errors.append(f"wasm smoke missing entries for {variant}")
            for entry in entries:
                if entry["range_count"] != 3 or entry["bits"] != 64:
                    errors.append(
                        f"wasm smoke {variant}: range_count/bits is "
                        f"{entry['range_count']}/{entry['bits']}, expected 3/64"
                    )

if errors:
    print(f"{path}: validation failed", file=sys.stderr)
    for error in errors:
        print(f"  - {error}", file=sys.stderr)
    sys.exit(1)
print(f"{path}: validation passed ({len(results)} result rows)")
PY
}

validate_report "$json" "native" "1"

# ---------------------------------------------------------------------------
# Optional wasm32-wasip1 smoke
# ---------------------------------------------------------------------------
wasm_json="$artifact_dir/range-lookup-sweep-wasm.json"
wasm_err="$artifact_dir/range-lookup-sweep-wasm.stderr.txt"
skip_wasm="${HALO2_RANGE_LOOKUP_SWEEP_SKIP_WASM:-0}"
wasm_status="skipped"

if [ "$skip_wasm" = "1" ]; then
    echo "wasm smoke skipped (HALO2_RANGE_LOOKUP_SWEEP_SKIP_WASM=1)"
elif ! command -v node >/dev/null 2>&1; then
    echo "wasm smoke skipped (node not found)"
elif ! command -v rustup >/dev/null 2>&1; then
    echo "wasm smoke skipped (rustup not found)"
else
    if ! rustup target list --installed | grep -qx "wasm32-wasip1"; then
        echo "installing wasm32-wasip1 target ..."
        if ! rustup target add wasm32-wasip1; then
            echo "wasm smoke skipped (could not install wasm32-wasip1)" >&2
            wasm_status="skipped-target"
        fi
    fi
fi

if [ "$wasm_status" = "skipped" ] && [ "$skip_wasm" != "1" ] \
    && command -v node >/dev/null 2>&1 && command -v rustup >/dev/null 2>&1 \
    && rustup target list --installed | grep -qx "wasm32-wasip1"; then
    echo "building wasm32-wasip1 release example ..."
    wasm_build_log="$artifact_dir/wasm-build.txt"
    if CARGO_TARGET_DIR="$target_dir" cargo build --locked --release \
        --features full,bn254-legacy \
        --manifest-path "$crate_dir/Cargo.toml" --example "$example" \
        --target wasm32-wasip1 > "$wasm_build_log" 2>&1; then
        wasm="$target_dir/wasm32-wasip1/release/examples/${example}.wasm"
        if [ ! -s "$wasm" ]; then
            echo "wasm build succeeded but $wasm is missing" >&2
            exit 1
        fi
        wasm_size="$(stat -c%s "$wasm")"
        wasm_sha256="$(sha256sum "$wasm" | awk '{print $1}')"

        cat > "$artifact_dir/run-wasi.mjs" <<'NODE'
import { closeSync, openSync, readFileSync, writeFileSync } from "node:fs";
import { WASI } from "node:wasi";

const [wasmPath, outPath, errPath, importsPath, wasmSizeArg, wasmSha256Arg] =
  process.argv.slice(2);

const bytes = readFileSync(wasmPath);
const module = await WebAssembly.compile(bytes);
const imports = WebAssembly.Module.imports(module);
const failures = [];

const allowedWasiFunctions = new Set([
  "environ_get", "environ_sizes_get", "clock_res_get", "clock_time_get",
  "fd_advise", "fd_allocate", "fd_close", "fd_datasync", "fd_fdstat_get",
  "fd_fdstat_set_flags", "fd_fdstat_set_rights", "fd_filestat_get",
  "fd_filestat_set_size", "fd_filestat_set_times", "fd_pread",
  "fd_prestat_dir_name", "fd_prestat_get", "fd_pwrite", "fd_read",
  "fd_readdir", "fd_renumber", "fd_seek", "fd_sync", "fd_tell", "fd_write",
  "path_create_directory", "path_filestat_get", "path_filestat_set_times",
  "path_link", "path_open", "path_readlink", "path_remove_directory",
  "path_rename", "path_symlink", "path_unlink_file", "poll_oneoff",
  "proc_exit", "proc_raise", "sched_yield", "random_get", "sock_accept",
  "sock_recv", "sock_send", "sock_shutdown",
]);

for (const entry of imports) {
  if (entry.kind !== "function") {
    failures.push(`non-function wasm import: ${entry.kind} (${entry.module}.${entry.name})`);
  } else if (entry.module !== "wasi_snapshot_preview1") {
    failures.push(`disallowed wasm import module: ${entry.module}.${entry.name}`);
  } else if (!allowedWasiFunctions.has(entry.name)) {
    failures.push(`unknown WASI preview1 import: ${entry.module}.${entry.name}`);
  }
}

function readUleb(buf, cursor) {
  let value = 0;
  let shift = 0;
  for (;;) {
    const byte = buf[cursor.offset++];
    value |= (byte & 0x7f) << shift;
    if ((byte & 0x80) === 0) return value;
    shift += 7;
  }
}

function scanSharedMemory(buf) {
  const cursor = { offset: 8 };
  let shared = false;
  while (cursor.offset < buf.length) {
    const id = buf[cursor.offset++];
    const size = readUleb(buf, cursor);
    const end = cursor.offset + size;
    if (id === 5) {
      const count = readUleb(buf, cursor);
      for (let index = 0; index < count; index += 1) {
        const flags = buf[cursor.offset++];
        if ((flags & 0x02) !== 0) shared = true;
        for (let flag = 0; flag < 2; flag += 1) {
          if ((flags & (1 << flag)) !== 0) readUleb(buf, cursor);
        }
      }
    }
    cursor.offset = end;
  }
  return shared;
}

const sharedMemory = scanSharedMemory(bytes);
if (sharedMemory) {
  failures.push("wasm declares shared memory (atomics/threads are not allowed)");
}
if (!WebAssembly.Module.exports(module).some((entry) => entry.name === "_start")) {
  failures.push("wasm module does not export _start (WASI command expected)");
}

const stdoutFd = openSync(outPath, "w");
const stderrFd = openSync(errPath, "w");
const wasi = new WASI({
  version: "preview1",
  args: ["halo2_range_lookup_sweep"],
  env: {},
  returnOnExit: true,
  stdout: stdoutFd,
  stderr: stderrFd,
});
const importObject = wasi.getImportObject();
let randomGetCalls = 0;
const wasiImports = importObject.wasi_snapshot_preview1;
if (wasiImports && typeof wasiImports.random_get === "function") {
  const originalRandomGet = wasiImports.random_get;
  wasiImports.random_get = (...args) => {
    randomGetCalls += 1;
    return originalRandomGet(...args);
  };
}

let status = 1;
const start = Date.now();
try {
  const instance = await WebAssembly.instantiate(module, importObject);
  try {
    status = wasi.start(instance);
  } finally {
    closeSync(stdoutFd);
    closeSync(stderrFd);
  }
} catch (error) {
  closeSync(stdoutFd);
  closeSync(stderrFd);
  failures.push(`wasm execution failed: ${error}`);
}
const wallMs = Date.now() - start;
if (status !== 0) failures.push(`wasm module exited with status ${status}`);

writeFileSync(
  importsPath,
  `${JSON.stringify(
    {
      wasm_bytes: Number(wasmSizeArg),
      wasm_sha256: wasmSha256Arg,
      import_count: imports.length,
      imports,
      shared_memory: sharedMemory,
      random_get_calls: randomGetCalls,
      has_js_or_bindgen_import: imports.some(
        (entry) => entry.module === "env" || entry.module === "js",
      ),
      wall_ms: wallMs,
      status,
    },
    null,
    2,
  )}\n`,
);

if (failures.length !== 0) {
  console.error(failures.join("\n"));
  process.exit(1);
}
NODE

        echo "running wasm32-wasip1 smoke (Node WASI) ..."
        wasm_timeout="${HALO2_RANGE_LOOKUP_SWEEP_TIMEOUT_SECONDS:-900}"
        timeout "$wasm_timeout" \
            node "$artifact_dir/run-wasi.mjs" "$wasm" "$wasm_json" "$wasm_err" \
            "$artifact_dir/wasm-imports.json" "$wasm_size" "$wasm_sha256"
        wasm_status="measured"
        python3 -m json.tool "$wasm_json" >/dev/null
        validate_report "$wasm_json" "wasm32-wasip1" "0"
        {
            echo "date_utc: $(date -u +%Y-%m-%dT%H:%M:%SZ)"
            echo "node: $(node --version)"
            echo "wasm_path: $wasm"
            echo "wasm_bytes: $wasm_size"
            echo "wasm_sha256: $wasm_sha256"
        } > "$artifact_dir/wasm-environment.txt"
    else
        echo "wasm smoke skipped (build failed; see $wasm_build_log)" >&2
        wasm_status="failed-build"
    fi
fi

# ---------------------------------------------------------------------------
# RSS / wall-time summary (never fabricated; wasm rows only when measured)
# ---------------------------------------------------------------------------
{
    echo "# branch 88 range-lookup sweep wall time and peak RSS"
    echo "# generated by ci/benchmarks_halo2_range_lookup_sweep.sh"
    echo "# no ICP instructions or cycles are measured here"
    if [ -n "$time_bin" ] && [ "$time_flag" = "-v" ]; then
        echo "# rss_source: /usr/bin/time -v"
    elif [ -n "$time_bin" ]; then
        echo "# rss_source: /usr/bin/time (GNU -v unavailable; RSS may be absent)"
    else
        echo "# rss_source: /proc/<pid>/status VmHWM sampled by this script (GNU time absent)"
    fi
    echo
    echo "[native]"
    echo "wall_time_ms: $native_wall_ms"
    echo "timeout_seconds: $native_timeout"
    if [ "$time_flag" = "-v" ]; then
        awk -F': ' '
            /Elapsed \(wall clock\) time/ { printf "time_tool_wall_time: %s\n", $2 }
            /Maximum resident set size/ { printf "peak_rss_kib: %s\n", $2 }
        ' "$log"
    else
        grep -E "Elapsed|Maximum resident|rss_source" "$log" || true
    fi
    if [ "$wasm_status" = "measured" ] && [ -f "$artifact_dir/wasm-imports.json" ]; then
        echo
        echo "[wasm32-wasip1]"
        echo "wall_time_ms: $(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["wall_ms"])' "$artifact_dir/wasm-imports.json")"
        echo "imports: $(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["import_count"])' "$artifact_dir/wasm-imports.json")"
        echo "random_get_calls: $(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["random_get_calls"])' "$artifact_dir/wasm-imports.json")"
    else
        echo
        echo "[wasm32-wasip1]"
        echo "status: $wasm_status"
    fi
} > "$artifact_dir/rss.txt"

cat "$artifact_dir/rss.txt"
echo "wasm status: $wasm_status"
echo "artifacts:"
ls -l "$artifact_dir"
