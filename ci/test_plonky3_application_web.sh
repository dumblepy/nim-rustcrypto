#!/usr/bin/env bash
# Compile the external AIR registry into a real module Worker and cross-check
# generated proofs with the native verifier. Artifacts contain public data only.
#
# Fail-closed policy (S10c T-A01): every AIR in the external registry
# (3/4 revision 1 and 2, 6, 8, 9) must prove and verify in the real Chromium
# module Worker AND in Node/WASM, the wasm32-wasip1 verifier must pass all three
# composite cases, and the recorded reports must contain the required fields.
# A failed child, a missing report, a skipped browser or a missing/false field
# exits non-zero. There is no optional runtime in this gate, so no
# allow-optional switch is provided; PocketIC lives in
# ci/test_plonky3_application_ic.sh and the parent ci/test_plonky3_application.sh.
#
# Environment:
#   PLONKY3_BROWSER_REPETITIONS       Worker repetitions per AIR (default 1)
#   PLONKY3_BROWSER_TIMEOUT_MS        per-evaluation budget used by smoke.mjs
#   PLONKY3_APPLICATION_CHILD_TIMEOUT_SEC
#                                    optional per-child wall-clock limit
#                                    (0/empty = no shell-level limit)
#   CI_STRICT_GATE_CONTRACT_ONLY     TEST ONLY: validate an existing artifact
#                                    directory instead of running the gate.
#                                    Never set this in CI or local gates.
set -euo pipefail

repo="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
artifact_dir="${1:-$(mktemp -d)}"
mkdir -p "$artifact_dir"
artifact_dir="$(cd "$artifact_dir" && pwd)"

child_timeout="${PLONKY3_APPLICATION_CHILD_TIMEOUT_SEC:-0}"
[[ "$child_timeout" =~ ^[0-9]+$ ]] || {
  echo "invalid PLONKY3_APPLICATION_CHILD_TIMEOUT_SEC=$child_timeout" >&2
  exit 2
}

run_with_timeout() {
  local seconds="$1"
  shift
  if [[ "$seconds" == "0" ]]; then
    "$@"
    return $?
  fi
  if command -v timeout >/dev/null 2>&1; then
    timeout --signal=TERM --kill-after=15 "$seconds" "$@"
    return $?
  fi
  echo "timeout(1) is unavailable; running without a shell-level limit: $*" >&2
  "$@"
}

fail_required() {
  local target="$1"
  shift
  echo "FAIL [$target] $*" >&2
  exit 1
}

on_err() {
  local status=$?
  echo "FAIL: required Plonky3 web stage aborted (exit $status): $BASH_COMMAND" >&2
  exit "$status"
}
trap on_err ERR

required_cases="deposit spend deposit_v2 spend_v2 spend_u128 spend_u128_prf prf_unit"

validate_web_outputs() {
  local dir="$1"
  node - "$dir" <<'NODE'
const fs = require("node:fs");
const path = require("node:path");

const dir = process.argv[2];
const requiredCases = ["deposit", "spend", "deposit_v2", "spend_v2", "spend_u128", "spend_u128_prf", "prf_unit"];
const wasiCases = ["spend_u128", "spend_u128_prf", "prf_unit"];
const errors = [];
const readJson = (name, label) => {
  const file = path.join(dir, name);
  try {
    if (!fs.existsSync(file)) throw new Error("missing");
    return JSON.parse(fs.readFileSync(file, "utf8"));
  } catch (error) {
    errors.push(`${label}: ${file} (${error.message})`);
    return null;
  }
};
const requireTrue = (value, label) => {
  if (value !== true) errors.push(`${label} is not true (${JSON.stringify(value)})`);
};
const requirePositive = (value, label) => {
  if (!(typeof value === "number" && Number.isFinite(value) && value > 0)) {
    errors.push(`${label} is not a positive number (${JSON.stringify(value)})`);
  }
};
const requireHex64 = (value, label) => {
  if (typeof value !== "string" || !/^[0-9a-f]{64}$/.test(value)) {
    errors.push(`${label} is not 32-byte lowercase hex (${JSON.stringify(value)})`);
  }
};

const metrics = readJson("worker-metrics.json", "required report");
if (metrics) {
  if (typeof metrics.browserVersion !== "string" || metrics.browserVersion.length === 0) {
    errors.push("worker-metrics.json.browserVersion is missing");
  }
  if (!(Number.isInteger(metrics.repetitions) && metrics.repetitions >= 1)) {
    errors.push(`worker-metrics.json.repetitions is invalid (${metrics.repetitions})`);
  }
  requirePositive(metrics.node?.wasmMemoryBytes, "worker-metrics.json.node.wasmMemoryBytes");
  for (const name of requiredCases) {
    const fixture = metrics.fixtures?.[name];
    if (!fixture) {
      errors.push(`worker-metrics.json.fixtures.${name} is missing`);
      continue;
    }
    requirePositive(fixture.proofBytes, `worker-metrics.json.fixtures.${name}.proofBytes`);
    requirePositive(fixture.publicBytes, `worker-metrics.json.fixtures.${name}.publicBytes`);
    requireHex64(fixture.manifestSha256, `worker-metrics.json.fixtures.${name}.manifestSha256`);
    if (!Array.isArray(fixture.samples) || fixture.samples.length !== metrics.repetitions) {
      errors.push(`worker-metrics.json.fixtures.${name}.samples length != repetitions`);
    }
    requireTrue(fixture.prove?.medianMs >= 0, `worker-metrics.json.fixtures.${name}.prove.medianMs`);
    requireTrue(fixture.verify?.medianMs >= 0, `worker-metrics.json.fixtures.${name}.verify.medianMs`);
    const nodeFixture = metrics.node?.fixtures?.[name];
    if (!nodeFixture) {
      errors.push(`worker-metrics.json.node.fixtures.${name} is missing`);
      continue;
    }
    requirePositive(nodeFixture.proofBytes, `worker-metrics.json.node.fixtures.${name}.proofBytes`);
    requirePositive(nodeFixture.workerProofBytes, `worker-metrics.json.node.fixtures.${name}.workerProofBytes`);
    requireTrue(nodeFixture.workerCrossVerified, `worker-metrics.json.node.fixtures.${name}.workerCrossVerified`);
  }
}

const wasiLog = path.join(dir, "wasi-verify.txt");
let wasiText = "";
try {
  wasiText = fs.readFileSync(wasiLog, "utf8");
} catch (error) {
  errors.push(`required report: ${wasiLog} (${error.message})`);
}
for (const name of wasiCases) {
  if (!wasiText.split("\n").some(line => line.startsWith(`wasi ${name}: PASS `))) {
    errors.push(`wasi-verify.txt is missing "wasi ${name}: PASS"`);
  }
}
if (/\bFAIL\b/.test(wasiText)) {
  errors.push("wasi-verify.txt contains a FAIL line");
}

const fixtures = path.join(dir, "fixtures");
for (const name of wasiCases) {
  for (const suffix of ["proof", "expected", "wrong"]) {
    const file = path.join(fixtures, `${name}-${suffix}.bin`);
    let size = -1;
    try {
      size = fs.statSync(file).size;
    } catch {
      /* reported below */
    }
    if (!(size > 0)) errors.push(`required fixture is missing or empty: ${file}`);
  }
}

if (errors.length > 0) {
  console.error("strict gate: FAIL (plonky3 application web)");
  for (const error of errors) console.error(`  - ${error}`);
  process.exit(1);
}
console.log("strict gate: PASS (plonky3 application web; Chromium Worker + Node + WASI reports validated)");
NODE
}

contract_dir="${CI_STRICT_GATE_CONTRACT_ONLY:-}"
if [[ -n "$contract_dir" ]]; then
  contract_dir="$(cd "$contract_dir" && pwd)"
  validate_web_outputs "$contract_dir"
  exit $?
fi

cargo_target="${CARGO_TARGET_DIR:-$repo/rustcrypto-ffi/target}"
mkdir -p "$cargo_target"
export CARGO_TARGET_DIR="$(cd "$cargo_target" && pwd)"
manifest="$repo/examples/plonky3-external-air-wasm/Cargo.toml"
web="$repo/web/plonky3-external-air"
package=plonky3_external_air_wasm

if [[ "$(wasm-bindgen --version)" != "wasm-bindgen 0.2.129" ]]; then
  echo "wasm-bindgen-cli 0.2.129 is required" >&2
  exit 1
fi
# 0.2.129 supports dropping the non-functional `name`/`producers` custom
# sections.  Detect support instead of assuming it so an older CLI (which the
# version check above already rejects) cannot turn this into a hard failure.
bindgen_section_flags=()
if wasm-bindgen --help 2>&1 | grep -q -- '--remove-name-section'; then
  bindgen_section_flags=(--remove-name-section --remove-producers-section)
fi
if [[ ! -f "$repo/web/groth16-prover/node_modules/playwright/index.mjs" ]]; then
  echo "Install the existing Playwright dependency in web/groth16-prover using npm ci" >&2
  exit 1
fi

cd "$repo/rustcrypto-ffi"
wasm="$CARGO_TARGET_DIR/wasm32-unknown-unknown/release/$package.wasm"
run_with_timeout "$child_timeout" cargo build --locked --release --manifest-path "$manifest" \
  --target wasm32-unknown-unknown --features test-fixtures
run_with_timeout "$child_timeout" wasm-bindgen --target web --out-dir "$artifact_dir/test-pkg" \
  "${bindgen_section_flags[@]}" "$wasm"
run_with_timeout "$child_timeout" node "$web/smoke.mjs" "$artifact_dir"
test -s "$artifact_dir/worker-metrics.json" || fail_required "reports" "worker-metrics.json was not written"
run_with_timeout "$child_timeout" cargo run --locked --release --manifest-path "$manifest" \
  --example verify -- "$artifact_dir/fixtures"

# WASI runtime cross-verify with the same fixed air/revision whitelist. The
# Node WASI runner passes the `<case>-proof.bin` artifact from the Browser
# smoke; the verifier derives `<case>-expected.bin` / `-wrong.bin` /
# `-manifest.bin` from that file name (the `.proof` / `.public` naming used by
# `cargo run --example fixtures` is also accepted).
echo "==> wasm32-wasip1 verifier (AIR 6/8/9)"
run_with_timeout "$child_timeout" cargo build --locked --release --manifest-path "$manifest" \
  --target wasm32-wasip1 --example verify
wasi_wasm="$CARGO_TARGET_DIR/wasm32-wasip1/release/examples/verify.wasm"
test -s "$wasi_wasm"
wasi_log="$artifact_dir/wasi-verify.txt"
: > "$wasi_log"
for case in spend_u128 spend_u128_prf prf_unit; do
  test -s "$artifact_dir/fixtures/$case-proof.bin"
  test -s "$artifact_dir/fixtures/$case-expected.bin"
  run_with_timeout "$child_timeout" node "$repo/ci/plonky3_wasi_smoke.mjs" \
    "$wasi_wasm" "$artifact_dir/fixtures/$case-proof.bin" | tee -a "$wasi_log"
  grep -q "^wasi $case: PASS " "$wasi_log" || fail_required "wasi" "$case did not report PASS"
done

run_with_timeout "$child_timeout" cargo build --locked --release --manifest-path "$manifest" \
  --target wasm32-unknown-unknown
runtime="$artifact_dir/runtime"
mkdir -p "$runtime/pkg"
# Measure the current wasm-bindgen output first so the report shows exactly
# what removing the `name`/`producers` sections saved.  The baseline package is
# only a size reference and is deleted afterwards.
baseline="$artifact_dir/runtime-baseline"
run_with_timeout "$child_timeout" wasm-bindgen --target web --out-dir "$baseline/pkg" "$wasm"
baseline_wasm="$baseline/pkg/${package}_bg.wasm"
baseline_size="$(wc -c < "$baseline_wasm" | tr -d '[:space:]')"
run_with_timeout "$child_timeout" wasm-bindgen --target web --out-dir "$runtime/pkg" \
  "${bindgen_section_flags[@]}" "$wasm"
runtime_wasm="$runtime/pkg/${package}_bg.wasm"
runtime_size="$(wc -c < "$runtime_wasm" | tr -d '[:space:]')"
wasm_delta=$((runtime_size - baseline_size))
rm -rf "$baseline"
cp "$web/client.mjs" "$web/worker.mjs" "$runtime/"
if grep -qE 'export function (fixture|.*seed)' "$runtime/pkg/$package.d.ts"; then
  echo "Unexpected fixture or seed API in the runtime package" >&2
  exit 1
fi
(
  cd "$runtime"
  sha256sum client.mjs worker.mjs pkg/*
) | tee "$artifact_dir/runtime-sha256.txt"
{
  rustc --version
  node --version
  wasm-bindgen --version
  uname -sm
  echo "wasm_section_removal_flags=${bindgen_section_flags[*]:-none}"
  echo "runtime_wasm_size_bytes=$runtime_size"
  echo "runtime_wasm_size_before_section_removal_bytes=$baseline_size"
  echo "runtime_wasm_size_delta_bytes=$wasm_delta"
  wc -c "$runtime/pkg/${package}_bg.wasm"
} > "$artifact_dir/environment.txt"

validate_web_outputs "$artifact_dir"
echo "Plonky3 external AIR Worker artifacts: $artifact_dir"
echo "runtime wasm: $runtime_size bytes (before section removal: $baseline_size, delta: $wasm_delta)"
