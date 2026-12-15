#!/usr/bin/env bash
# Vendored Halo2 lookup-argument probe for native and wasm32-wasip1.
#
# Builds `examples/halo2_lookup_probe.rs` for both targets, runs the native
# binary, then executes the wasm32-wasip1 command module through Node's WASI
# (preview1). There is no wasm-bindgen, no network access and no JS import.
#
# The probe proves `value in {0,1,2,3}` with the vendored
# `halo2-axiom 0.5.3` lookup argument (complex selector + lookup_table_column +
# assign_table) over the transparent IPA / BN254 / Blake2b profile. The script
# validates every positive and negative result from the JSON report:
#
#   * values 0, 1, 2, 3 pass MockProver and IPA prove/verify,
#   * value 4 fails MockProver and an actually generated proof is rejected,
#   * a wrong instance and a tampered proof are rejected,
#   * a test-only variant with the lookup selector disabled (MockProver and a
#     real IPA proof) *accepts* value 4, which shows the lookup argument is
#     what enforces table membership.
#
# The wasm imports are inspected with `WebAssembly.Module.imports`, the memory
# section is parsed for shared-memory flags (atomics/threads), and any
# `env`/`js` import is rejected. `random_get` is the only WASI entropy import
# the std library pulls in; the wrapper counts calls and fails above a small
# bound. The prover itself uses a fixed-seed `StdRng` fixture RNG, so OS
# entropy is not used as proof randomness (see docs/engineering/
# halo2-lookup-probe.md).
#
# Usage: bash ci/test_halo2_lookup_probe.sh [artifact-dir]
set -euo pipefail

repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
artifacts="${1:-$(mktemp -d)}"
mkdir -p "$artifacts"
artifacts="$(cd "$artifacts" && pwd)"
echo "Halo2 lookup probe artifacts: $artifacts"

run_timeout_seconds="${HALO2_LOOKUP_PROBE_TIMEOUT_SECONDS:-600}"
max_random_get_calls="${HALO2_LOOKUP_PROBE_MAX_RANDOM_GET_CALLS:-4}"

cd "$repo_root/rustcrypto-ffi"
export CARGO_TARGET_DIR="${CARGO_TARGET_DIR:-$repo_root/rustcrypto-ffi/target}"
mkdir -p "$CARGO_TARGET_DIR"
CARGO_TARGET_DIR="$(cd "$CARGO_TARGET_DIR" && pwd)"
export CARGO_TARGET_DIR

if [[ "${HALO2_LOOKUP_PROBE_RUST_WASM_TARGETS_INSTALLED:-0}" != "1" ]]; then
  if ! rustup target list --installed | grep -qx "wasm32-wasip1"; then
    rustup target add wasm32-wasip1
  fi
fi

example="halo2_lookup_probe"
native_bin="$CARGO_TARGET_DIR/release/examples/$example"
wasm="$CARGO_TARGET_DIR/wasm32-wasip1/release/examples/${example}.wasm"
native_json="$artifacts/native.json"
wasm_json="$artifacts/wasm.json"

echo "==> Build native release example"
cargo build --locked --release --features full,bn254-legacy --example "$example"

echo "==> Build wasm32-wasip1 release example"
cargo build --locked --release --features full,bn254-legacy \
  --example "$example" --target wasm32-wasip1

[[ -x "$native_bin" ]] || { echo "missing native example: $native_bin" >&2; exit 1; }
[[ -s "$wasm" ]] || { echo "missing wasm example: $wasm" >&2; exit 1; }
wasm_size="$(stat -c%s "$wasm")"
wasm_sha256="$(sha256sum "$wasm" | awk '{print $1}')"

echo "==> Native lookup probe"
native_start="$(date +%s%N)"
timeout "$run_timeout_seconds" "$native_bin" > "$native_json"
native_end="$(date +%s%N)"
native_wall_ms=$(( (native_end - native_start) / 1000000 ))

echo "==> wasm32-wasip1 lookup probe (Node WASI)"
node_script="$(cat <<'NODE'
import { closeSync, mkdtempSync, openSync, readFileSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { WASI } from "node:wasi";

const [
  wasmPath,
  nativeReportPath,
  wasmReportPath,
  importsReportPath,
  measurementsPath,
  wasmSizeArg,
  nativeWallMsArg,
  wasmSha256Arg,
  maxRandomGetCallsArg,
] = process.argv.slice(1);

const wasmSize = Number(wasmSizeArg);
const nativeWallMs = Number(nativeWallMsArg);
const maxRandomGetCalls = Number(maxRandomGetCallsArg);
const bytes = readFileSync(wasmPath);
const module = await WebAssembly.compile(bytes);
const failures = [];

// ---- import / memory audit ------------------------------------------------
const imports = WebAssembly.Module.imports(module);
const allowedWasiFunctions = new Set([
  "environ_get",
  "environ_sizes_get",
  "clock_res_get",
  "clock_time_get",
  "fd_advise",
  "fd_allocate",
  "fd_close",
  "fd_datasync",
  "fd_fdstat_get",
  "fd_fdstat_set_flags",
  "fd_fdstat_set_rights",
  "fd_filestat_get",
  "fd_filestat_set_size",
  "fd_filestat_set_times",
  "fd_pread",
  "fd_prestat_dir_name",
  "fd_prestat_get",
  "fd_pwrite",
  "fd_read",
  "fd_readdir",
  "fd_renumber",
  "fd_seek",
  "fd_sync",
  "fd_tell",
  "fd_write",
  "path_create_directory",
  "path_filestat_get",
  "path_filestat_set_times",
  "path_link",
  "path_open",
  "path_readlink",
  "path_remove_directory",
  "path_rename",
  "path_symlink",
  "path_unlink_file",
  "poll_oneoff",
  "proc_exit",
  "proc_raise",
  "sched_yield",
  "random_get",
  "sock_accept",
  "sock_recv",
  "sock_send",
  "sock_shutdown",
]);
let randomGetImported = false;
for (const entry of imports) {
  if (entry.kind !== "function") {
    failures.push(`non-function wasm import: ${entry.kind} (${entry.module}.${entry.name})`);
    continue;
  }
  if (entry.module !== "wasi_snapshot_preview1") {
    failures.push(`disallowed wasm import module: ${entry.module}.${entry.name}`);
  } else if (!allowedWasiFunctions.has(entry.name)) {
    failures.push(`unknown WASI preview1 import: ${entry.module}.${entry.name}`);
  }
  if (entry.name === "random_get") {
    randomGetImported = true;
  }
}

function readUleb(buf, cursor) {
  let value = 0;
  let shift = 0;
  for (;;) {
    const byte = buf[cursor.offset++];
    value |= (byte & 0x7f) << shift;
    if ((byte & 0x80) === 0) {
      return value;
    }
    shift += 7;
  }
}

function scanMemorySections(buf) {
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
        if ((flags & 0x02) !== 0) {
          shared = true;
        }
        for (let flag = 0; flag < 2; flag += 1) {
          if ((flags & (1 << flag)) !== 0) {
            readUleb(buf, cursor);
          }
        }
      }
    }
    cursor.offset = end;
  }
  return shared;
}

const sharedMemory = scanMemorySections(bytes);
if (sharedMemory) {
  failures.push("wasm declares shared memory (atomics/threads are not allowed)");
}
if (!WebAssembly.Module.exports(module).some((entry) => entry.name === "_start")) {
  failures.push("wasm module does not export _start (WASI command expected)");
}

// ---- run the wasm command module -----------------------------------------
const dir = mkdtempSync(join(tmpdir(), "halo2-lookup-probe-"));
const stdoutPath = join(dir, "stdout.json");
const stdoutFd = openSync(stdoutPath, "w");
const wasi = new WASI({
  version: "preview1",
  args: ["halo2_lookup_probe"],
  env: {},
  returnOnExit: true,
  stdout: stdoutFd,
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
const wasmStart = Date.now();
const instance = await WebAssembly.instantiate(module, importObject);
let status;
try {
  status = wasi.start(instance);
} finally {
  closeSync(stdoutFd);
}
const wasmWallMs = Date.now() - wasmStart;
const stdout = readFileSync(stdoutPath, "utf8");
writeFileSync(wasmReportPath, stdout);
process.stdout.write(stdout);

if (status !== 0) {
  failures.push(`wasm module exited with status ${status}`);
}
if (randomGetCalls > maxRandomGetCalls) {
  failures.push(
    `wasm called OS entropy (random_get) ${randomGetCalls} times; limit is ${maxRandomGetCalls}`,
  );
}

writeFileSync(
  importsReportPath,
  `${JSON.stringify(
    {
      wasm_bytes: wasmSize,
      wasm_sha256: wasmSha256Arg,
      import_count: imports.length,
      imports,
      shared_memory: sharedMemory,
      random_get_imported: randomGetImported,
      random_get_calls: randomGetCalls,
      has_js_or_bindgen_import: imports.some(
        (entry) => entry.module === "env" || entry.module === "js",
      ),
    },
    null,
    2,
  )}\n`,
);

// ---- JSON validation ------------------------------------------------------
function lastJson(path) {
  const text = readFileSync(path, "utf8");
  const start = text.indexOf("{");
  const end = text.lastIndexOf("}");
  if (start < 0 || end <= start) {
    throw new Error(`no JSON report in ${path}`);
  }
  return JSON.parse(text.slice(start, end + 1));
}

function positive(value, label) {
  if (typeof value !== "number" || !Number.isFinite(value) || value <= 0) {
    failures.push(`${label} is not a positive number: ${value}`);
  }
}

function nonNegative(value, label) {
  if (typeof value !== "number" || !Number.isFinite(value) || value < 0) {
    failures.push(`${label} is not a non-negative number: ${value}`);
  }
}

function checkReport(report, expectedTarget, label) {
  if (report.schema !== "branch88/halo2-lookup-probe-v1") {
    failures.push(`${label} schema is ${report.schema}`);
  }
  if (report.target !== expectedTarget) {
    failures.push(`${label} target is ${report.target}, expected ${expectedTarget}`);
  }
  for (const [key, expected] of [
    ["pcs", "ipa"],
    ["curve", "bn254"],
    ["transcript", "blake2b"],
  ]) {
    if (report[key] !== expected) {
      failures.push(`${label} ${key} is ${report[key]}, expected ${expected}`);
    }
  }
  if (JSON.stringify(report.table) !== JSON.stringify([0, 1, 2, 3])) {
    failures.push(`${label} table is ${JSON.stringify(report.table)}`);
  }
  if (report.table_size !== 4) {
    failures.push(`${label} table_size is ${report.table_size}`);
  }
  if (!Number.isInteger(report.k) || report.k < 4) {
    failures.push(`${label} k is invalid: ${report.k}`);
  }
  if (report.n !== 2 ** report.k) {
    failures.push(`${label} n ${report.n} is not 2^${report.k}`);
  }
  if (!Number.isInteger(report.minimum_k) || report.minimum_k > report.k) {
    failures.push(`${label} minimum_k ${report.minimum_k} exceeds k ${report.k}`);
  }
  if (report.minimum_k_mock_satisfied !== true) {
    failures.push(`${label} minimum_k_mock_satisfied is not true`);
  }
  if (report.usable_rows !== report.n - (report.blinding_factors + 1)) {
    failures.push(`${label} usable_rows ${report.usable_rows} does not match n - blinding - 1`);
  }
  if (!(report.usable_rows >= report.table_size)) {
    failures.push(`${label} usable_rows ${report.usable_rows} < table_size`);
  }
  for (const key of ["advice_columns", "instance_columns", "selectors", "lookup_arguments"]) {
    if (report[key] !== 1) {
      failures.push(`${label} ${key} is ${report[key]}, expected 1`);
    }
  }
  if (report.without_witnesses_keygen !== true) {
    failures.push(`${label} without_witnesses_keygen is not true`);
  }
  if (report.vk_independent_of_witness !== true) {
    failures.push(`${label} vk_independent_of_witness is not true`);
  }
  if (!Number.isInteger(report.vk_fixed_commitments) || report.vk_fixed_commitments < 2) {
    failures.push(
      `${label} vk_fixed_commitments is ${report.vk_fixed_commitments}, expected table + selector`,
    );
  }
  positive(report.vk_bytes, `${label} vk_bytes`);
  positive(report.pk_bytes, `${label} pk_bytes`);
  for (const key of ["keygen_ms", "prove_ms", "verify_ms"]) {
    nonNegative(report[key], `${label} ${key}`);
  }

  if (!Array.isArray(report.accepted) || report.accepted.length !== 4) {
    failures.push(`${label} accepted must contain values 0..3`);
  } else {
    for (const [index, entry] of report.accepted.entries()) {
      if (entry.value !== index) {
        failures.push(`${label} accepted[${index}].value is ${entry.value}`);
      }
      if (entry.mock_satisfied !== true) {
        failures.push(`${label} accepted value ${entry.value} failed MockProver`);
      }
      if (entry.proof_verified !== true) {
        failures.push(`${label} accepted value ${entry.value} failed IPA verification`);
      }
      positive(entry.proof_bytes, `${label} accepted value ${entry.value} proof_bytes`);
    }
  }

  const invalid = report.invalid;
  if (!invalid || invalid.value !== 4) {
    failures.push(`${label} invalid case is missing or not value 4`);
  } else {
    if (invalid.mock_rejected !== true) {
      failures.push(`${label} invalid value 4 was not rejected by MockProver`);
    }
    if (invalid.proof_rejected !== true) {
      failures.push(`${label} invalid value 4 proof was not rejected`);
    }
  }
  if (report.wrong_instance_rejected !== true) {
    failures.push(`${label} wrong instance was not rejected`);
  }
  if (report.tampered_proof_rejected !== true) {
    failures.push(`${label} tampered proof was not rejected`);
  }

  const control = report.disabled_selector_control;
  if (!control || control.value !== 4 || control.test_only !== true) {
    failures.push(`${label} disabled-selector control is missing or malformed`);
  } else {
    if (control.mock_accepted !== true) {
      failures.push(`${label} disabled-selector control did not pass MockProver`);
    }
    if (control.proof_verified !== true) {
      failures.push(`${label} disabled-selector control proof did not verify`);
    }
  }
  return report;
}

const nativeReport = checkReport(lastJson(nativeReportPath), "native", "native");
const wasmReport = checkReport(lastJson(wasmReportPath), "wasm32-wasip1", "wasm");

for (const key of ["k", "minimum_k", "table_size", "usable_rows", "vk_bytes", "pk_bytes"]) {
  if (nativeReport[key] !== wasmReport[key]) {
    failures.push(
      `native/wasm ${key} mismatch: ${nativeReport[key]} != ${wasmReport[key]}`,
    );
  }
}
const nativeAccepted = JSON.stringify(
  nativeReport.accepted.map((entry) => [entry.value, entry.proof_bytes]),
);
const wasmAccepted = JSON.stringify(
  wasmReport.accepted.map((entry) => [entry.value, entry.proof_bytes]),
);
if (nativeAccepted !== wasmAccepted) {
  failures.push(`native/wasm accepted-case mismatch: ${nativeAccepted} != ${wasmAccepted}`);
}

const wasmImports = JSON.parse(readFileSync(importsReportPath, "utf8"));
if (wasmImports.has_js_or_bindgen_import) {
  failures.push("wasm has an env/js import");
}

const measurements = {
  schema: "branch88/halo2-lookup-probe-measurements-v1",
  wasm_bytes: wasmSize,
  wasm_sha256: wasmSha256Arg,
  wasm_import_count: wasmImports.import_count,
  wasm_shared_memory: wasmImports.shared_memory,
  wasm_random_get_imported: wasmImports.random_get_imported,
  wasm_random_get_calls: wasmImports.random_get_calls,
  native_wall_ms: nativeWallMs,
  wasm_wall_ms: wasmWallMs,
  native: nativeReport,
  wasm: wasmReport,
  wasm_imports: wasmImports.imports,
};
writeFileSync(measurementsPath, `${JSON.stringify(measurements, null, 2)}\n`);

if (failures.length !== 0) {
  console.error(failures.join("\n"));
  process.exit(1);
}

function summary(report) {
  return `k=${report.k} table=${report.table_size} proof=${report.accepted[2].proof_bytes}B ` +
    `invalid_rejected=${report.invalid.proof_rejected} ` +
    `disabled_selector_accepts_invalid=${report.disabled_selector_control.proof_verified}`;
}
console.log(
  `native: ${summary(nativeReport)} prove=${nativeReport.prove_ms}ms verify=${nativeReport.verify_ms}ms`,
);
console.log(
  `wasm:   ${summary(wasmReport)} prove=${wasmReport.prove_ms}ms verify=${wasmReport.verify_ms}ms ` +
    `size=${wasmSize}B imports=${wasmImports.import_count} random_get_calls=${wasmImports.random_get_calls}`,
);
NODE
)"

wasm_start="$(date +%s%N)"
timeout "$run_timeout_seconds" node --input-type=module -e "$node_script" \
  "$wasm" "$native_json" "$wasm_json" "$artifacts/wasm-imports.json" \
  "$artifacts/measurements.json" \
  "$wasm_size" "$native_wall_ms" "$wasm_sha256" "$max_random_get_calls"
wasm_end="$(date +%s%N)"
wasm_wall_ms=$(( (wasm_end - wasm_start) / 1000000 ))

{
  printf '{\n'
  printf '  "schema": "branch88/halo2-lookup-probe-environment-v1",\n'
  printf '  "uname": "%s",\n' "$(uname -sm)"
  printf '  "rustc": "%s",\n' "$(rustc --version)"
  printf '  "cargo": "%s",\n' "$(cargo --version)"
  printf '  "node": "%s",\n' "$(node --version)"
  printf '  "wasm_path": "%s",\n' "$wasm"
  printf '  "wasm_bytes": %s,\n' "$wasm_size"
  printf '  "wasm_sha256": "%s",\n' "$wasm_sha256"
  printf '  "native_wall_ms": %s,\n' "$native_wall_ms"
  printf '  "wasm_wall_ms": %s\n' "$wasm_wall_ms"
  printf '}\n'
} > "$artifacts/environment.json"

echo "Halo2 lookup probe checks passed"
