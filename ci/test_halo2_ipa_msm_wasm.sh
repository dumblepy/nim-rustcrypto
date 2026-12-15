#!/usr/bin/env bash
# Halo2 IPA final-MSM / BN254 arithmetic profile for native and wasm32-wasip1.
#
# Builds the example for both targets, runs the native build, then executes the
# wasm32-wasip1 command module through Node's WASI (preview1). There is no
# wasm-bindgen and no network access. The wasm imports are inspected with
# `WebAssembly.Module.imports`, the memory section is parsed for shared-memory
# flags, and the OS-entropy import (`random_get`) is wrapped so that the run
# fails if the measured MSM/verify path actually calls it. The JSON report from
# both targets is validated before the run is accepted.
#
# The example links `rust_crypto_ffi` for the full-fixture C ABI verify. That
# pulls unrelated C ABI exports (BLS/RSA/HPKE/prover) into the wasm binary, so
# `random_get` may appear as an *import*; wrapping it (instead of providing it)
# proves the executed path never consumes OS entropy. The old no-lib profile had
# no such import, and the docs call this out explicitly.
#
# Usage: bash ci/test_halo2_ipa_msm_wasm.sh [artifact-dir]
#
# `HALO2_IPA_MSM_WASM_MAX_K` caps the wasm plan (default 13). `k = 14/15`
# ParamsIPA generation is too slow under Node WASI for the CI budget and is
# measured native-only. Native always measures the full `k = 8/10/12/13/14/15`
# plan.
set -euo pipefail

repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
artifacts="${1:-$(mktemp -d)}"
mkdir -p "$artifacts"
artifacts="$(cd "$artifacts" && pwd)"
echo "Halo2 IPA MSM wasm artifacts: $artifacts"

run_timeout_seconds="${HALO2_IPA_MSM_WASM_TIMEOUT_SECONDS:-900}"
wasm_max_k="${HALO2_IPA_MSM_WASM_MAX_K:-13}"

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
cargo build --locked --release --features full,bn254-legacy \
  --example "$example" --target wasm32-wasip1

echo "==> Native MSM/arithmetic profile (full plan)"
native_start="$(date +%s%N)"
timeout "$run_timeout_seconds" cargo run --locked --release --features full,bn254-legacy \
  --example "$example" \
  | tee "$native_json"
native_end="$(date +%s%N)"
native_wall_ms=$(( (native_end - native_start) / 1000000 ))

[[ -s "$wasm" ]] || { echo "missing wasm example: $wasm" >&2; exit 1; }
wasm_size="$(stat -c%s "$wasm")"

echo "==> wasm32-wasip1 MSM/arithmetic profile (Node WASI, max k=$wasm_max_k)"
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
  wasmMaxKArg,
] = process.argv.slice(1);

const wasmSize = Number(wasmSizeArg);
const nativeWallMs = Number(nativeWallMsArg);
const wasmMaxK = Number(wasmMaxKArg);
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

writeFileSync(
  importsReportPath,
  `${JSON.stringify(
    {
      wasm_bytes: wasmSize,
      import_count: imports.length,
      imports,
      shared_memory: sharedMemory,
      random_get_imported: randomGetImported,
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

// Counts calls to OS entropy from the instantiated module. The `random_get`
// import itself can be present because unrelated `#[no_mangle]` C ABI exports
// are linked into the same rlib; what matters is whether the measured path
// actually calls it.
async function runInstance({ env, stdoutPath, label }) {
  const stdoutFd = openSync(stdoutPath, "w");
  const wasi = new WASI({
    version: "preview1",
    args: ["halo2_ipa_msm_wasm"],
    env,
    returnOnExit: true,
    stdout: stdoutFd,
  });
  const importObject = wasi.getImportObject();
  let calls = 0;
  const wasiImports = importObject.wasi_snapshot_preview1;
  if (wasiImports && typeof wasiImports.random_get === "function") {
    const originalRandomGet = wasiImports.random_get;
    wasiImports.random_get = (...args) => {
      calls += 1;
      return originalRandomGet(...args);
    };
  }
  const instance = await WebAssembly.instantiate(module, importObject);
  let status;
  try {
    status = wasi.start(instance);
  } finally {
    closeSync(stdoutFd);
  }
  if (status !== 0) {
    failures.push(`${label} wasm module exited with status ${status}`);
  }
  return { status, calls, stdout: readFileSync(stdoutPath, "utf8") };
}

// 1. Entropy audit: MSM/boundary path only (no fixture verify, max k=8). This
//    must make zero `random_get` calls. The C ABI fixture verify needs one
//    non-cryptographic `random_get` because Rust `HashMap` seeds its SipHash
//    keys inside `VerifyingKey::read`; we measure that path separately.
const probe = await runInstance({
  env: { HALO2_IPA_MSM_MAX_K: "8", HALO2_IPA_MSM_SKIP_FULL_VERIFY: "1" },
  stdoutPath: join(dir, "probe.json"),
  label: "entropy-probe",
});
writeFileSync(join(dir, "probe-output.json"), probe.stdout);
if (probe.calls !== 0) {
  failures.push(
    `MSM/boundary path called OS entropy (random_get) ${probe.calls} times`,
  );
}

// 2. Main wasm profile (full fixture verify) used for the reported numbers.
const mainRun = await runInstance({
  env: { HALO2_IPA_MSM_MAX_K: String(wasmMaxK) },
  stdoutPath: join(dir, "main.json"),
  label: "main",
});
const stdout = mainRun.stdout;
const randomGetCalls = mainRun.calls;
writeFileSync(wasmReportPath, stdout);
process.stdout.write(stdout);
if (randomGetCalls > 1) {
  failures.push(
    `fixture verify called OS entropy (random_get) ${randomGetCalls} times; ` +
      "only the known one-time HashMap seed in VK decoding is allowed",
  );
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

function nonNegativeInteger(value, label) {
  if (!Number.isInteger(value) || value < 0) {
    failures.push(`${label} is not a non-negative integer: ${value}`);
    return false;
  }
  return true;
}

const distributions = ["small", "full-width"];

function checkReport(report, expectedTarget, label) {
  if (report.target !== expectedTarget) {
    failures.push(`${label} target is ${report.target}, expected ${expectedTarget}`);
  }
  if (report.schema !== "branch88/halo2-ipa-msm-wasm-v2") {
    failures.push(`${label} schema is ${report.schema}, expected v2`);
  }
  if (typeof report.full_width_seed !== "string" || report.full_width_seed.length === 0) {
    failures.push(`${label} full_width_seed is missing`);
  }
  if (report.final_msm_extracted !== false) {
    failures.push(`${label} final_msm_extracted must be false (do not fabricate vectors)`);
  }
  if (!Number.isInteger(report.plan_max_k) || report.plan_max_k <= 0) {
    failures.push(`${label} plan_max_k is invalid: ${report.plan_max_k}`);
  }
  if (!Number.isInteger(report.boundary_k) || report.boundary_k <= 0) {
    failures.push(`${label} boundary_k is invalid: ${report.boundary_k}`);
  }

  if (!Array.isArray(report.sizes) || report.sizes.length === 0) {
    failures.push(`${label} sizes is missing or empty`);
  } else {
    for (const [index, size] of report.sizes.entries()) {
      if (!Number.isInteger(size) || size <= 0) {
        failures.push(`${label} size is not a positive integer: ${size}`);
      }
      if (index > 0 && size <= report.sizes[index - 1]) {
        failures.push(`${label} sizes are not increasing at ${index}: ${size}`);
      }
    }
  }

  if (!Array.isArray(report.msm) || report.msm.length === 0) {
    failures.push(`${label} msm is missing or empty`);
    return report;
  }
  const seen = new Set();
  const perK = new Map();
  for (const entry of report.msm) {
    if (!Number.isInteger(entry.k) || entry.k <= 0) {
      failures.push(`${label} msm k is invalid: ${entry.k}`);
    }
    if (!Number.isInteger(entry.size) || entry.size <= 0) {
      failures.push(`${label} msm size is not a positive integer: ${entry.size}`);
    } else if (entry.size !== 2 ** entry.k) {
      failures.push(`${label} msm size ${entry.size} is not 2^${entry.k}`);
    }
    if (!distributions.includes(entry.distribution)) {
      failures.push(`${label} msm distribution is invalid: ${entry.distribution}`);
    }
    const key = `${entry.k}:${entry.size}:${entry.distribution}`;
    if (seen.has(key)) {
      failures.push(`${label} duplicate msm entry ${key}`);
    }
    seen.add(key);
    perK.set(entry.k, (perK.get(entry.k) ?? new Set()).add(entry.distribution));
    if (!Number.isInteger(entry.reps) || entry.reps <= 0) {
      failures.push(`${label} msm reps is not a positive integer: ${entry.reps}`);
    }
    positive(entry.min_ms, `${label} msm min_ms`);
    positive(entry.median_ms, `${label} msm median_ms`);
    if (!Number.isInteger(entry.scalars) || entry.scalars !== entry.size) {
      failures.push(`${label} msm scalars ${entry.scalars} != size ${entry.size}`);
    }
    nonNegativeInteger(entry.min_bits, `${label} msm min_bits`);
    nonNegativeInteger(entry.max_bits, `${label} msm max_bits`);
    nonNegativeInteger(entry.zero_scalars, `${label} msm zero_scalars`);
    nonNegativeInteger(entry.one_scalars, `${label} msm one_scalars`);
    nonNegativeInteger(entry.high_bit_scalars, `${label} msm high_bit_scalars`);
    if (entry.identity_points !== 0) {
      failures.push(`${label} msm has ${entry.identity_points} identity bases (expected 0)`);
    }
    if (entry.max_bits > 254) {
      failures.push(`${label} msm max_bits ${entry.max_bits} exceeds the Fr width`);
    }
    if (entry.distribution === "small" && entry.max_bits >= 64) {
      failures.push(`${label} small-scalar max_bits ${entry.max_bits} is not small`);
    }
    if (entry.distribution === "full-width") {
      if (entry.max_bits < 254) {
        failures.push(`${label} full-width max_bits ${entry.max_bits} is not full width`);
      }
      if (entry.zero_scalars !== 0) {
        failures.push(`${label} full-width unexpectedly contains zero scalars`);
      }
      if (entry.high_bit_scalars === 0) {
        failures.push(`${label} full-width contains no high-bit scalars`);
      }
    }
  }
  for (const [k, set] of perK) {
    for (const distribution of distributions) {
      if (!set.has(distribution)) {
        failures.push(`${label} k=${k} is missing the ${distribution} distribution`);
      }
    }
  }

  if (!Array.isArray(report.boundary) || report.boundary.length !== 7) {
    failures.push(`${label} boundary must contain exactly 7 cases`);
  } else {
    const cases = new Set();
    for (const entry of report.boundary) {
      if (cases.has(entry.case)) {
        failures.push(`${label} duplicate boundary case ${entry.case}`);
      }
      cases.add(entry.case);
      if (entry.small_verified !== true) {
        failures.push(`${label} boundary ${entry.case} small_verified is not true`);
      }
      if (entry.case === "zero" && entry.result_is_identity !== true) {
        failures.push(`${label} boundary zero result is not the identity`);
      }
      if (entry.case !== "zero" && entry.result_is_identity === true) {
        failures.push(`${label} boundary ${entry.case} unexpectedly produced the identity`);
      }
      if (entry.reps !== undefined) {
        positive(entry.min_ms, `${label} boundary ${entry.case} min_ms`);
        positive(entry.median_ms, `${label} boundary ${entry.case} median_ms`);
      }
    }
    for (const name of [
      "zero",
      "one",
      "p-1",
      "high-bit-253",
      "sparse-single-bit",
      "dense-full-width",
      "duplicate-pairs",
    ]) {
      if (!cases.has(name)) {
        failures.push(`${label} boundary is missing ${name}`);
      }
    }
  }

  const fullVerify = report.full_verify;
  if (!fullVerify) {
    failures.push(`${label} is missing full_verify`);
  } else {
    if (fullVerify.skipped !== false) {
      failures.push(`${label} full_verify was skipped; expected a measured verify`);
    }
    if (fullVerify.verified !== true) {
      failures.push(`${label} full_verify.verified is not true`);
    }
    if (fullVerify.wrong_instance_rejected !== true) {
      failures.push(`${label} full_verify.wrong_instance_rejected is not true`);
    }
    positive(fullVerify.cold_ms, `${label} full_verify cold_ms`);
    positive(fullVerify.median_ms, `${label} full_verify median_ms`);
    if (!Number.isInteger(fullVerify.reps) || fullVerify.reps <= 0) {
      failures.push(`${label} full_verify reps is not positive: ${fullVerify.reps}`);
    }
    positive(fullVerify.proof_bytes, `${label} full_verify proof_bytes`);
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
  for (const key of [
    "small_msm_verified",
    "boundary_verified",
    "identity_verified",
    "full_verify_verified",
  ]) {
    if (report[key] !== true) {
      failures.push(`${label} ${key} is ${report[key]}, expected true`);
    }
  }
  return report;
}

const nativeReport = checkReport(lastJson(nativeReportPath), "native", "native");
const wasmReport = checkReport(lastJson(wasmReportPath), "wasm32-wasip1", "wasm");

// The wasm plan is capped; it must be a prefix of the native plan.
if (wasmReport.sizes.length > nativeReport.sizes.length) {
  failures.push("wasm measures more sizes than native");
} else {
  for (let index = 0; index < wasmReport.sizes.length; index += 1) {
    if (wasmReport.sizes[index] !== nativeReport.sizes[index]) {
      failures.push(`native/wasm size mismatch at index ${index}`);
    }
  }
}
if (wasmReport.plan_max_k > wasmMaxK) {
  failures.push(`wasm plan_max_k ${wasmReport.plan_max_k} exceeds the cap ${wasmMaxK}`);
}
const nativeKeys = new Set(
  nativeReport.msm.map((entry) => `${entry.k}:${entry.size}:${entry.distribution}`),
);
for (const entry of wasmReport.msm) {
  const key = `${entry.k}:${entry.size}:${entry.distribution}`;
  if (!nativeKeys.has(key)) {
    failures.push(`wasm msm entry ${key} has no native counterpart`);
  }
}

const wasmImports = JSON.parse(readFileSync(importsReportPath, "utf8"));
if (
  wasmImports.import_count > 0 &&
  wasmImports.imports.some((entry) => entry.module !== "wasi_snapshot_preview1")
) {
  failures.push("wasm has a non-WASI import");
}
if (wasmImports.has_js_or_bindgen_import) {
  failures.push("wasm has an env/js import");
}

const measurements = {
  schema: "branch88/halo2-ipa-msm-wasm-v2",
  wasm_max_k: wasmMaxK,
  wasm_bytes: wasmSize,
  wasm_import_count: wasmImports.import_count,
  wasm_shared_memory: wasmImports.shared_memory,
  wasm_random_get_imported: wasmImports.random_get_imported,
  wasm_random_get_calls_main: randomGetCalls,
  wasm_random_get_calls_msm_probe: probe.calls,
  native_wall_ms: nativeWallMs,
  native: nativeReport,
  wasm: wasmReport,
};
writeFileSync(measurementsPath, `${JSON.stringify(measurements, null, 2)}\n`);

const environment = [
  `node: ${process.version}`,
  `wasm: ${wasmPath} ${wasmSize} bytes`,
  `wasm_max_k: ${wasmMaxK}`,
  `wasm_import_count: ${wasmImports.import_count}`,
  `wasm_imports: ${wasmImports.imports.map((entry) => `${entry.module}.${entry.name}`).join(", ") || "(none)"}`,
  `wasm_shared_memory: ${wasmImports.shared_memory}`,
  `wasm_random_get_imported: ${wasmImports.random_get_imported}`,
  `wasm_random_get_calls_main: ${randomGetCalls}`,
  `wasm_random_get_calls_msm_probe: ${probe.calls}`,
  `native_wall_ms: ${nativeWallMs}`,
].join("\n") + "\n";
writeFileSync(environmentPath, environment);

if (failures.length !== 0) {
  console.error(failures.join("\n"));
  process.exit(1);
}

function summary(report) {
  return report.msm
    .map((entry) => `${entry.k}/${entry.distribution}=${entry.median_ms}ms`)
    .join(" ");
}
console.log(
  `native: msm ${summary(nativeReport)} full_verify=${
    nativeReport.full_verify.median_ms
  }ms (cold=${nativeReport.full_verify.cold_ms}ms)`,
);
console.log(
  `wasm:   msm ${summary(wasmReport)} full_verify=${
    wasmReport.full_verify.median_ms
  }ms (cold=${wasmReport.full_verify.cold_ms}ms) ` +
    `size=${wasmSize}B imports=${wasmImports.import_count} ` +
    `random_get_calls(main/probe)=${randomGetCalls}/${probe.calls}`,
);
NODE
)"

wasm_start="$(date +%s%N)"
timeout "$run_timeout_seconds" node --input-type=module -e "$node_script" \
  "$wasm" "$native_json" "$wasm_json" "$artifacts/wasm-imports.json" \
  "$artifacts/measurements.json" "$artifacts/environment.txt" \
  "$wasm_size" "$native_wall_ms" "$wasm_max_k"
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
