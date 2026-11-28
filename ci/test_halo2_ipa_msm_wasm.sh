#!/usr/bin/env bash
# Halo2 IPA final-MSM / BN254 arithmetic profile for native and wasm32-wasip1.
#
# Builds the example for both targets, runs the native build, then executes the
# wasm32-wasip1 command module through Node's WASI (preview1). There is no
# wasm-bindgen and no network access. The wasm imports are inspected with
# `WebAssembly.Module.imports`, the memory section is parsed for shared-memory
# flags, and the JSON report from both targets is validated before the run is
# accepted.
#
# Usage: bash ci/test_halo2_ipa_msm_wasm.sh [artifact-dir]
#
# The profile is small on purpose (MSM up to 4,096 points, bounded arithmetic
# loops) so the wasm run finishes in a few minutes.
set -euo pipefail

repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
artifacts="${1:-$(mktemp -d)}"
mkdir -p "$artifacts"
artifacts="$(cd "$artifacts" && pwd)"
echo "Halo2 IPA MSM wasm artifacts: $artifacts"

run_timeout_seconds="${HALO2_IPA_MSM_WASM_TIMEOUT_SECONDS:-900}"

cd "$repo_root/rustcrypto-ffi"
export CARGO_TARGET_DIR="${CARGO_TARGET_DIR:-$repo_root/rustcrypto-ffi/target}"
mkdir -p "$CARGO_TARGET_DIR"
export CARGO_TARGET_DIR="$(cd "$CARGO_TARGET_DIR" && pwd)"

if [[ "${HALO2_IPA_MSM_RUST_WASM_TARGETS_INSTALLED:-0}" != "1" ]]; then
  if ! rustup target list --installed | grep -qx "wasm32-wasip1"; then
    rustup target add wasm32-wasip1
  fi
fi

example="halo2_ipa_msm_wasm"
wasm="$CARGO_TARGET_DIR/wasm32-wasip1/release/examples/${example}.wasm"
native_json="$artifacts/native.json"
wasm_json="$artifacts/wasm.json"

echo "==> Build wasm32-wasip1 example"
cargo build --locked --release --example "$example" --target wasm32-wasip1

echo "==> Native MSM/arithmetic profile"
native_start="$(date +%s%N)"
timeout "$run_timeout_seconds" cargo run --locked --release --example "$example" \
  | tee "$native_json"
native_end="$(date +%s%N)"
native_wall_ms=$(( (native_end - native_start) / 1000000 ))

[[ -s "$wasm" ]] || { echo "missing wasm example: $wasm" >&2; exit 1; }
wasm_size="$(stat -c%s "$wasm")"

echo "==> wasm32-wasip1 MSM/arithmetic profile (Node WASI)"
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
  environmentPath,
  wasmSizeArg,
  nativeWallMsArg,
] = process.argv.slice(1);

const wasmSize = Number(wasmSizeArg);
const nativeWallMs = Number(nativeWallMsArg);
const bytes = readFileSync(wasmPath);
const module = await WebAssembly.compile(bytes);

// ---- import / memory audit ------------------------------------------------
const imports = WebAssembly.Module.imports(module);
const failures = [];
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
    failures.push("wasm imports OS entropy (random_get); the profile must be deterministic");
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

writeFileSync(
  importsReportPath,
  `${JSON.stringify(
    {
      wasm_bytes: wasmSize,
      import_count: imports.length,
      imports,
      shared_memory: sharedMemory,
      has_js_or_bindgen_import: imports.some(
        (entry) => entry.module === "env" || entry.module === "js",
      ),
    },
    null,
    2,
  )}\n`,
);

// ---- run the wasm command module -----------------------------------------
const dir = mkdtempSync(join(tmpdir(), "halo2-ipa-msm-wasm-"));
const stdoutPath = join(dir, "stdout.txt");
const stdoutFd = openSync(stdoutPath, "w");
const wasi = new WASI({
  version: "preview1",
  args: ["halo2_ipa_msm_wasm"],
  env: {},
  returnOnExit: true,
  stdout: stdoutFd,
});
const instance = await WebAssembly.instantiate(module, wasi.getImportObject());
let status;
try {
  status = wasi.start(instance);
} finally {
  closeSync(stdoutFd);
}
const stdout = readFileSync(stdoutPath, "utf8");
writeFileSync(wasmReportPath, stdout);
process.stdout.write(stdout);
if (status !== 0) {
  failures.push(`wasm module exited with status ${status}`);
}

// ---- JSON validation ------------------------------------------------------
function lastJson(path) {
  const line = readFileSync(path, "utf8")
    .split(/\r?\n/)
    .map((value) => value.trim())
    .filter((value) => value.startsWith("{") && value.endsWith("}"))
    .at(-1);
  if (!line) {
    throw new Error(`no JSON report in ${path}`);
  }
  return JSON.parse(line);
}

function positive(value, label) {
  if (typeof value !== "number" || !Number.isFinite(value) || value <= 0) {
    failures.push(`${label} is not a positive number: ${value}`);
    return false;
  }
  return true;
}

function checkReport(report, expectedTarget, label) {
  if (report.target !== expectedTarget) {
    failures.push(`${label} target is ${report.target}, expected ${expectedTarget}`);
  }
  if (!Array.isArray(report.sizes) || report.sizes.length === 0) {
    failures.push(`${label} sizes is missing or empty`);
  } else {
    for (const size of report.sizes) {
      if (!Number.isInteger(size) || size <= 0) {
        failures.push(`${label} size is not a positive integer: ${size}`);
      }
    }
  }
  if (!Array.isArray(report.msm) || report.msm.length !== report.sizes.length) {
    failures.push(`${label} msm entries do not match sizes`);
  } else {
    for (const entry of report.msm) {
      if (!Number.isInteger(entry.size) || entry.size <= 0) {
        failures.push(`${label} msm size is not a positive integer: ${entry.size}`);
      }
      if (!Number.isInteger(entry.reps) || entry.reps <= 0) {
        failures.push(`${label} msm reps is not a positive integer: ${entry.reps}`);
      }
      positive(entry.min_ms, `${label} msm min_ms`);
      positive(entry.median_ms, `${label} msm median_ms`);
    }
  }
  for (const key of ["field_mul", "field_add", "point_add", "scalar_mul"]) {
    const loop = report[key];
    if (!loop) {
      failures.push(`${label} is missing ${key}`);
      continue;
    }
    if (!Number.isInteger(loop.iterations) || loop.iterations <= 0) {
      failures.push(`${label} ${key} iterations is not a positive integer: ${loop.iterations}`);
    }
    positive(loop.min_ms, `${label} ${key} min_ms`);
    positive(loop.median_ms, `${label} ${key} median_ms`);
  }
  const clone = report.clone;
  if (!clone) {
    failures.push(`${label} is missing clone`);
  } else {
    for (const key of [
      "affine_size",
      "fr_size",
      "affine_min_ms",
      "affine_median_ms",
      "fr_min_ms",
      "fr_median_ms",
    ]) {
      positive(clone[key], `${label} clone ${key}`);
    }
  }
  for (const key of ["msm_verified", "identity_verified"]) {
    if (report[key] !== true) {
      failures.push(`${label} ${key} is ${report[key]}, expected true`);
    }
  }
  return report;
}

const nativeReport = checkReport(lastJson(nativeReportPath), "native", "native");
const wasmReport = checkReport(lastJson(wasmReportPath), "wasm32-wasip1", "wasm");

if (JSON.stringify(nativeReport.sizes) !== JSON.stringify(wasmReport.sizes)) {
  failures.push("native and wasm size lists differ");
}
if (nativeReport.msm.length !== wasmReport.msm.length) {
  failures.push("native and wasm MSM counts differ");
} else {
  for (let index = 0; index < nativeReport.msm.length; index += 1) {
    if (nativeReport.msm[index].size !== wasmReport.msm[index].size) {
      failures.push(`native/wasm MSM size mismatch at index ${index}`);
    }
  }
}

const wasmImports = JSON.parse(readFileSync(importsReportPath, "utf8"));
if (wasmImports.import_count > 0 && wasmImports.imports.some((entry) => entry.module !== "wasi_snapshot_preview1")) {
  failures.push("wasm has a non-WASI import");
}

const measurements = {
  schema: "branch88/halo2-ipa-msm-wasm-v1",
  wasm_bytes: wasmSize,
  wasm_import_count: wasmImports.import_count,
  wasm_shared_memory: wasmImports.shared_memory,
  native_wall_ms: nativeWallMs,
  native: nativeReport,
  wasm: wasmReport,
};
writeFileSync(measurementsPath, `${JSON.stringify(measurements, null, 2)}\n`);

const environment = [
  `node: ${process.version}`,
  `wasm: ${wasmPath} ${wasmSize} bytes`,
  `wasm_import_count: ${wasmImports.import_count}`,
  `wasm_imports: ${wasmImports.imports.map((entry) => `${entry.module}.${entry.name}`).join(", ") || "(none)"}`,
  `wasm_shared_memory: ${wasmImports.shared_memory}`,
  `native_wall_ms: ${nativeWallMs}`,
].join("\n") + "\n";
writeFileSync(environmentPath, environment);

if (failures.length !== 0) {
  console.error(failures.join("\n"));
  process.exit(1);
}

function summary(report) {
  return report.msm
    .map((entry) => `${entry.size}=${entry.median_ms}ms`)
    .join(" ");
}
console.log(
  `native: msm ${summary(nativeReport)} field_mul=${nativeReport.field_mul.median_ms}ms ` +
    `point_add=${nativeReport.point_add.median_ms}ms scalar_mul=${nativeReport.scalar_mul.median_ms}ms`,
);
console.log(
  `wasm:   msm ${summary(wasmReport)} field_mul=${wasmReport.field_mul.median_ms}ms ` +
    `point_add=${wasmReport.point_add.median_ms}ms scalar_mul=${wasmReport.scalar_mul.median_ms}ms ` +
    `size=${wasmSize}B imports=${wasmImports.import_count}`,
);
NODE
)"

wasm_start="$(date +%s%N)"
timeout "$run_timeout_seconds" node --input-type=module -e "$node_script" \
  "$wasm" "$native_json" "$wasm_json" "$artifacts/wasm-imports.json" \
  "$artifacts/measurements.json" "$artifacts/environment.txt" \
  "$wasm_size" "$native_wall_ms"
wasm_end="$(date +%s%N)"
wasm_wall_ms=$(( (wasm_end - wasm_start) / 1000000 ))
printf 'wasm_wall_ms: %s\n' "$wasm_wall_ms" >> "$artifacts/environment.txt"

{
  uname -sm
  rustc --version
  cargo --version
  node --version
  printf '%s %s bytes\n' "$wasm" "$wasm_size"
  printf 'native_wall_ms %s\n' "$native_wall_ms"
  printf 'wasm_wall_ms %s\n' "$wasm_wall_ms"
  printf 'wasm_sha256 %s\n' "$(sha256sum "$wasm" | awk '{print $1}')"
} >> "$artifacts/environment.txt"

echo "Halo2 IPA MSM wasm checks passed"
