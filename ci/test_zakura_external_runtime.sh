#!/usr/bin/env bash
# P2 external-circuit runtime matrix (S05a/S05b).
#
# Builds the consumer C ABI staticlib, the Node/Worker WASM adapter, the WASI
# verify-only binary, the Nim C ABI smoke and the ICP verify-only canisters.
#
# Fail-closed policy (S10c T-A01):
#   * strict is the default. Every required target (native C ABI, Nim, Node,
#     real Chromium module Worker, WASI verify-only, ICP `0x2_0004`, and the
#     verify-only/manifest checks below) must actually run and pass.
#   * `ZAKURA_EXTERNAL_ALLOW_OPTIONAL=1` is the explicit local-development
#     mode. Only in that mode may the Chromium Worker, `0x2_0003` ICP and
#     `0x2_0004` ICP be reported as `SKIPPED_NON_STRICT` with a reason. A
#     failed required child, a missing/false/unknown report or a timeout still
#     fails the script.
#   * ADR-0125 keeps only the `0x2_0003` ICP runtime as an approved exception:
#     the canister build must PASS and the runtime may report the known
#     `canister_init` keygen timeout (`BLOCKED_KNOWN_INIT_TIMEOUT`). Any other
#     failure, and a missing build, is FATAL. `0x2_0003` is never printed as
#     PASS; an unexpected real success is labelled `UNEXPECTED_PASS` and is not
#     the ADR-0125 representative.
#   * The opt-in benchmark (`ZAKURA_EXTERNAL_RUN_BENCH=1`) is not a required
#     target; it never upgrades a failure and is not required for PASS.
#
# Usage: bash ci/test_zakura_external_runtime.sh [artifact-dir]
#
# Environment:
#   ZAKURA_EXTERNAL_ALLOW_OPTIONAL  1 = local development, optional targets may
#                                   be skipped (default 0 = strict)
#   ZAKURA_EXTERNAL_RUN_BENCH       1 = also run the opt-in n=20 benchmark
#   ZAKURA_EXTERNAL_CHILD_TIMEOUT_SEC
#                                   optional per-child wall-clock limit
#                                   (0/empty = no shell-level limit)
#   ZAKURA_IC_TIMEOUT_MS            PocketIC processing timeout (default 120000)
#   CI_STRICT_GATE_CONTRACT_ONLY    TEST ONLY: validate an existing artifact
#                                   directory instead of running the matrix.
#                                   Never set this in CI or local gates.
set -euo pipefail

repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
example="$repo_root/examples/zakura-external-circuit"
wasm_crate="$repo_root/examples/zakura-external-circuit-wasm"
wasi_crate="$repo_root/examples/zakura-external-circuit-wasi"
ic_crate="$repo_root/examples/zakura-external-circuit-ic-verifier"
ic_prf_crate="$repo_root/examples/zakura-external-circuit-ic-verifier-prf"
web="$repo_root/web/zakura-external-circuit"

# The artifact paths below are crate-local (`<crate>/target/...`). A caller's
# shared CARGO_TARGET_DIR (for example ci/test_zakura.sh in CI) would move the
# outputs away from those paths, so keep this script's paths authoritative.
unset CARGO_TARGET_DIR

allow_optional="${ZAKURA_EXTERNAL_ALLOW_OPTIONAL:-0}"
case "$allow_optional" in
  0) strict=1 ;;
  1) strict=0 ;;
  *)
    echo "invalid ZAKURA_EXTERNAL_ALLOW_OPTIONAL=$allow_optional (expected 0 or 1)" >&2
    exit 2
    ;;
esac
mode_label="strict"
[[ "$strict" == "1" ]] || mode_label="non-strict"

child_timeout="${ZAKURA_EXTERNAL_CHILD_TIMEOUT_SEC:-0}"
[[ "$child_timeout" =~ ^[0-9]+$ ]] || {
  echo "invalid ZAKURA_EXTERNAL_CHILD_TIMEOUT_SEC=$child_timeout" >&2
  exit 2
}
browser_timeout="${ZAKURA_EXTERNAL_BROWSER_TIMEOUT_SEC:-1800}"
[[ "$browser_timeout" =~ ^[0-9]+$ ]] || {
  echo "invalid ZAKURA_EXTERNAL_BROWSER_TIMEOUT_SEC=$browser_timeout" >&2
  exit 2
}
ic_wall_timeout="${ZAKURA_EXTERNAL_IC_WALL_TIMEOUT_SEC:-900}"
[[ "$ic_wall_timeout" =~ ^[0-9]+$ ]] || {
  echo "invalid ZAKURA_EXTERNAL_IC_WALL_TIMEOUT_SEC=$ic_wall_timeout" >&2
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
  echo "FAIL: required runtime stage aborted (exit $status): $BASH_COMMAND" >&2
  exit "$status"
}
trap on_err ERR

# ---------------------------------------------------------------------------
# Strict report validation. This is the single place that decides whether the
# recorded results are PASS. It is also reachable through the test-only
# CI_STRICT_GATE_CONTRACT_ONLY hook so ci/test_strict_gate_contract.sh can
# prove that missing/false/unknown/timeout reports are rejected without
# rebuilding the whole matrix.
# ---------------------------------------------------------------------------
validate_runtime_outputs() {
  local dir="$1"
  local mode="$2"
  node - "$dir" "$mode" <<'NODE'
const fs = require("node:fs");
const path = require("node:path");

const [dir, mode] = process.argv.slice(2);
const strict = mode === "strict";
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
const requireString = (object, key, label) => {
  const value = object?.[key];
  if (typeof value !== "string" || value.length === 0) {
    errors.push(`${label}.${key} is missing or not a string`);
    return null;
  }
  return value;
};
const requireTrue = (value, label) => {
  if (value !== true) errors.push(`${label} is not true (${JSON.stringify(value)})`);
};
const requirePositive = (value, label) => {
  if (!(typeof value === "number" && Number.isFinite(value) && value > 0)) {
    errors.push(`${label} is not a positive number (${JSON.stringify(value)})`);
  }
};

const summary = readJson("runtime-summary.json", "required report");
if (summary) {
  if (summary.schemaVersion !== 1) errors.push(`runtime-summary.json.schemaVersion != 1 (${summary.schemaVersion})`);
  if (summary.strict !== strict) errors.push(`runtime-summary.json.strict != ${strict} (${summary.strict})`);
  const required = ["chrome", "icp", "icpPrfUnit", "node", "wasi", "nim", "cAbi"];
  for (const key of required) requireString(summary, key, "runtime-summary.json");
  if (summary.status !== "PASS" && !(summary.status || "").startsWith("PASS (non-strict:")) {
    errors.push(`runtime-summary.json.status is not PASS (${JSON.stringify(summary.status)})`);
  }
  for (const key of ["node", "wasi", "nim", "cAbi"]) {
    if (summary[key] !== "PASS") errors.push(`${key} must be PASS (got ${JSON.stringify(summary[key])})`);
  }
  if (strict) {
    if (summary.chrome !== "PASS") errors.push(`chrome must be PASS in strict mode (got ${JSON.stringify(summary.chrome)})`);
    if (summary.icpPrfUnit !== "PASS") errors.push(`icpPrfUnit must be PASS in strict mode (got ${JSON.stringify(summary.icpPrfUnit)})`);
  } else {
    const chromeAllowed = ["PASS", "SKIPPED_NON_STRICT"];
    const prfIcAllowed = ["PASS", "SKIPPED_NON_STRICT"];
    if (!chromeAllowed.includes(summary.chrome)) errors.push(`chrome status not allowed in non-strict mode (${JSON.stringify(summary.chrome)})`);
    if (!prfIcAllowed.includes(summary.icpPrfUnit)) errors.push(`icpPrfUnit status not allowed in non-strict mode (${JSON.stringify(summary.icpPrfUnit)})`);
  }
  const icpAllowed = ["PASS", "BLOCKED_KNOWN_INIT_TIMEOUT", "UNEXPECTED_PASS"];
  if (!strict) icpAllowed.push("SKIPPED_NON_STRICT");
  if (!icpAllowed.includes(summary.icp)) {
    errors.push(`icp status is not an approved result (${JSON.stringify(summary.icp)}); 0x2_0003 may only be PASS or BLOCKED_KNOWN_INIT_TIMEOUT`);
  }
  if (summary.p2Bench !== undefined) {
    const benchAllowed = ["PASS", "SKIPPED", "NOT_RUN_OPTIONAL"];
    if (!benchAllowed.includes(summary.p2Bench)) {
      errors.push(`p2Bench status must be optional-only (${JSON.stringify(summary.p2Bench)})`);
    }
  }
  if (!strict && Array.isArray(summary.failures) && summary.failures.length > 0) {
    errors.push(`runtime-summary.json.failures is not empty: ${JSON.stringify(summary.failures)}`);
  }
}

const runtime = readJson("runtime-report.json", "required report");
if (runtime) {
  requireTrue(runtime.ok, "runtime-report.json.ok");
  requirePositive(runtime.node?.proofBytes, "runtime-report.json.node.proofBytes");
  requirePositive(runtime.node?.prf?.proofBytes, "runtime-report.json.node.prf.proofBytes");
  if (runtime.node?.prf?.circuitId !== 0x2_0004) {
    errors.push(`runtime-report.json.node.prf.circuitId != 0x2_0004 (${runtime.node?.prf?.circuitId})`);
  }
  if (strict) {
    if (runtime.browser?.skipped === true) {
      errors.push("runtime-report.json.browser.skipped is true; the real Chromium module Worker is required");
    }
    requireTrue(runtime.browser?.inWorker, "runtime-report.json.browser.inWorker");
    requireTrue(runtime.recheck?.ok, "runtime-report.json.recheck.ok");
    requireTrue(runtime.crossRuntime?.nodeToWorker, "runtime-report.json.crossRuntime.nodeToWorker");
    requireTrue(runtime.crossRuntime?.workerToNode, "runtime-report.json.crossRuntime.workerToNode");
    requireTrue(runtime.browser?.negative?.nodeProofAccepted, "runtime-report.json.browser.negative.nodeProofAccepted");
    requireTrue(runtime.browser?.negative?.wrongPublicRejected, "runtime-report.json.browser.negative.wrongPublicRejected");
    requireTrue(runtime.browser?.prf?.nodeProofAccepted, "runtime-report.json.browser.prf.nodeProofAccepted");
    requireTrue(runtime.browser?.prf?.wrongPublicRejected, "runtime-report.json.browser.prf.wrongPublicRejected");
    requireTrue(runtime.browser?.prf?.witnessZeroized, "runtime-report.json.browser.prf.witnessZeroized");
  } else if (runtime.browser?.skipped === true) {
    if (runtime.crossRuntime?.nodeToWorker !== "SKIPPED") {
      errors.push("runtime-report.json.crossRuntime.nodeToWorker must be SKIPPED when the browser is skipped in non-strict mode");
    }
  }
}

if (summary?.icpPrfUnit === "PASS") {
  const report = readJson("ic-prf-unit-report.json", "required report");
  if (report) {
    const circuitId = typeof report.circuitId === "string"
      ? Number.parseInt(report.circuitId.replace(/^0x/i, ""), 16)
      : report.circuitId;
    if (circuitId !== 0x2_0004) {
      errors.push(`ic-prf-unit-report.json.circuitId != 0x2_0004 (${report.circuitId})`);
    }
    if (report.honest?.status !== 0) {
      errors.push(`ic-prf-unit-report.json.honest.status != 0 (${JSON.stringify(report.honest?.status)})`);
    }
    requirePositive(report.honest?.verifierInstructions, "ic-prf-unit-report.json.honest.verifierInstructions");
    for (const key of ["wrongPublic", "tamperedProof", "wrongCircuit", "wrongVersion", "verifyAfterRelease"]) {
      if (!(report.negative?.[key]?.status < 0 || report.negative?.[key]?.status > 0)) {
        errors.push(`ic-prf-unit-report.json.negative.${key}.status must be a rejection (${JSON.stringify(report.negative?.[key]?.status)})`);
      }
    }
    if (report.negative?.release?.status !== 0) {
      errors.push(`ic-prf-unit-report.json.negative.release.status != 0 (${JSON.stringify(report.negative?.release?.status)})`);
    }
    requirePositive(report.proofBytes, "ic-prf-unit-report.json.proofBytes");
    requirePositive(report.publicBytes, "ic-prf-unit-report.json.publicBytes");
  }
}

if (summary?.icp === "PASS") {
  const report = readJson("ic-report.json", "required report");
  if (report) {
    if (report.honest?.status !== 0) {
      errors.push(`ic-report.json.honest.status != 0 (${JSON.stringify(report.honest?.status)})`);
    }
    requirePositive(report.honest?.verifierInstructions, "ic-report.json.honest.verifierInstructions");
    for (const key of ["wrongPublic", "tamperedProof", "wrongCircuit", "verifyAfterRelease"]) {
      if (!(report.negative?.[key]?.status < 0 || report.negative?.[key]?.status > 0)) {
        errors.push(`ic-report.json.negative.${key}.status must be a rejection (${JSON.stringify(report.negative?.[key]?.status)})`);
      }
    }
  }
}

if (errors.length > 0) {
  console.error(`strict gate: FAIL (${mode})`);
  for (const error of errors) console.error(`  - ${error}`);
  process.exit(1);
}
console.log(`strict gate: PASS (${mode}; required runtime reports validated)`);
NODE
}

contract_dir="${CI_STRICT_GATE_CONTRACT_ONLY:-}"
if [[ -n "$contract_dir" ]]; then
  contract_dir="$(cd "$contract_dir" && pwd)"
  validate_runtime_outputs "$contract_dir" "$mode_label"
  exit $?
fi

artifacts="${1:-$(mktemp -d "${TMPDIR:-/tmp}/zakura-external-runtime.XXXXXX")}"
mkdir -p "$artifacts"
artifacts="$(cd "$artifacts" && pwd)"
echo "artifacts: $artifacts"
echo "mode: $mode_label (ZAKURA_EXTERNAL_ALLOW_OPTIONAL=$allow_optional)"

case "$(uname -s)-$(uname -m)" in
  Linux-x86_64) native_target=linux-x86_64 ;;
  Darwin-arm64) native_target=macos-arm64 ;;
  *) echo "unsupported host: $(uname -s) $(uname -m)" >&2; exit 2 ;;
esac

echo "==> native C ABI staticlib + symbol ownership"
(
  cd "$example"
  run_with_timeout "$child_timeout" cargo build --locked --release --lib
)
archive="$example/target/release/libzakura_external_circuit.a"
test -s "$archive"
roots="$(nm -g --defined-only "$archive" | awk '$3 ~ /^zakura_external_prf_/ {print $3}' | sort -u)"
expected="$(printf '%s\n' \
  zakura_external_prf_instances \
  zakura_external_prf_prepare \
  zakura_external_prf_prove \
  zakura_external_prf_verify \
  zakura_external_prf_verify_pinned \
  zakura_external_prf_unit_instances \
  zakura_external_prf_unit_prepare \
  zakura_external_prf_unit_prove \
  zakura_external_prf_unit_verify \
  zakura_external_prf_unit_verify_pinned | sort -u)"
[[ "$roots" == "$expected" ]] || {
  echo "unexpected consumer C ABI roots:" >&2
  echo "$roots" >&2
  exit 1
}
echo "consumer roots: $roots"

vendor="$repo_root/src/rustcrypto/vendor/rustcrypto-ffi/$native_target/release"
if compgen -G "$vendor/librust_crypto_ffi_*.a" >/dev/null; then
  leaked="$(nm -g --defined-only "$vendor"/librust_crypto_ffi_*.a 2>/dev/null \
    | grep -c 'zakura_external_prf_' || true)"
  [[ "$leaked" == "0" ]] || {
    echo "core archive contains consumer external-circuit symbols" >&2
    exit 1
  }
  echo "core archive isolation: PASS"
else
  fail_required "core-archive" "vendor bundle absent: $vendor (required for the isolation check)"
fi

for tool in cargo rustc wasm-bindgen node nim; do
  command -v "$tool" >/dev/null 2>&1 || fail_required "prerequisite" "required tool missing: $tool"
done

echo "==> wasm32-unknown-unknown adapter"
(
  cd "$wasm_crate"
  run_with_timeout "$child_timeout" cargo build --locked --release --target wasm32-unknown-unknown --lib
)
wasm="$wasm_crate/target/wasm32-unknown-unknown/release/zakura_external_circuit_wasm.wasm"
test -s "$wasm"
rm -rf "$web/pkg"
run_with_timeout "$child_timeout" wasm-bindgen "$wasm" --target web --out-dir "$web/pkg" \
  --out-name zakura_external_circuit_wasm

echo "==> Node + Chromium Worker runtime"
playwright_ready=0
if [[ -f "$repo_root/web/groth16-prover/node_modules/playwright/index.mjs" \
  && -d "$HOME/.cache/ms-playwright" ]]; then
  playwright_ready=1
fi
if [[ "$playwright_ready" == "1" ]]; then
  run_with_timeout "$browser_timeout" node "$web/smoke.mjs" "$web/pkg" "$artifacts"
  chromium_status="PASS"
elif [[ "$strict" == "1" ]]; then
  fail_required "chrome" "Playwright/Chromium is unavailable; the real module Worker is a required target (use ZAKURA_EXTERNAL_ALLOW_OPTIONAL=1 only for local development)"
else
  echo "Chromium/Playwright unavailable; running Node-only runtime (non-strict mode)" >&2
  ZAKURA_EXTERNAL_SKIP_BROWSER=1 run_with_timeout "$browser_timeout" \
    node "$web/smoke.mjs" "$web/pkg" "$artifacts"
  chromium_status="SKIPPED_NON_STRICT"
fi
test -s "$artifacts/proof.bin" && test -s "$artifacts/instances.bin"
test -s "$artifacts/prf-unit-proof.bin" && test -s "$artifacts/prf-unit-instances.bin" \
  && test -s "$artifacts/prf-unit-witness.bin"

echo "==> 0x2_0004 native honest fixture (prepare/prove/verify)"
(
  cd "$example"
  run_with_timeout "$child_timeout" cargo run --locked --release --example gen_prf_unit_fixture -- \
    "$artifacts/prf-unit-native"
)
test -s "$artifacts/prf-unit-native/proof.bin"
test -s "$artifacts/prf-unit-native/instances.bin"

echo "==> WASI verify-only runtime (0x2_0003 + 0x2_0004)"
(
  cd "$wasi_crate"
  run_with_timeout "$child_timeout" cargo build --locked --release --target wasm32-wasip1
)
wasi_wasm="$wasi_crate/target/wasm32-wasip1/release/zakura-external-prf-wasi.wasm"
run_with_timeout "$child_timeout" node "$wasi_crate/run.mjs" \
  "$wasi_wasm" "$artifacts/proof.bin" "$artifacts/instances.bin" 0x2_0003
run_with_timeout "$child_timeout" node "$wasi_crate/run.mjs" \
  "$wasi_wasm" \
  "$artifacts/prf-unit-native/proof.bin" \
  "$artifacts/prf-unit-native/instances.bin" 0x2_0004

echo "==> Nim C ABI runtime"
(
  cd "$repo_root"
  run_with_timeout "$child_timeout" nim c -d:release --hints:off --warnings:off --path:"src" -d:rustcryptoZakura \
    -o:"$artifacts/zakura-external-nim-smoke" \
    "$example/nim/smoke.nim"
)
run_with_timeout "$child_timeout" "$artifacts/zakura-external-nim-smoke" "$artifacts"

echo "==> Nim C ABI runtime (0x2_0004)"
(
  cd "$repo_root"
  run_with_timeout "$child_timeout" nim c -d:release --hints:off --warnings:off --path:"src" -d:rustcryptoZakura \
    -o:"$artifacts/zakura-external-prf-unit-nim-smoke" \
    "$example/nim/smoke_prf_unit.nim"
)
run_with_timeout "$child_timeout" "$artifacts/zakura-external-prf-unit-nim-smoke" "$artifacts"

if [[ "${ZAKURA_EXTERNAL_RUN_BENCH:-0}" == "1" ]]; then
  echo "==> P2 n=20 prove/verify benchmark (opt-in; not part of the required gate)"
  (
    cd "$example"
    RUNS=20 WARMUP=2 run_with_timeout "$child_timeout" cargo run --locked --release \
      --example bench_two_path_u128_prf \
      >"$artifacts/p2-bench-n20.json" \
      2>"$artifacts/p2-bench-n20.stderr.log"
  )
  bench_status="PASS"
else
  echo "P2 n=20 benchmark: NOT_RUN_OPTIONAL (set ZAKURA_EXTERNAL_RUN_BENCH=1)"
  bench_status="NOT_RUN_OPTIONAL"
fi

echo "==> ICP verify-only canister build (required)"
(
  cd "$example"
  run_with_timeout "$child_timeout" cargo build --locked --release --target wasm32-unknown-unknown --lib --features verify-only
)
tools="$(rustc --print sysroot)/lib/rustlib/$(rustc -vV | sed -n 's/^host: //p')/bin"
run_with_timeout "$child_timeout" rustc --edition=2024 --target wasm32-unknown-unknown --crate-type=lib --emit=obj \
  -C opt-level=3 -C panic=abort \
  -o "$artifacts/canister.o" "$ic_crate/canister.rs"
run_with_timeout "$child_timeout" "$tools/rust-lld" -flavor wasm --no-entry --gc-sections --export-memory \
  --stack-first -z stack-size=1048576 --strip-debug -O3 \
  --export=canister_init --export="canister_update verify" \
  --export="canister_update release" \
  -o "$artifacts/zakura-external-prf-ic.wasm" \
  "$artifacts/canister.o" \
  "$example/target/wasm32-unknown-unknown/release/libzakura_external_circuit.a" \
  "$example/target/wasm32-unknown-unknown/release/libzakura_external_circuit.a"
if "$tools/llvm-nm" "$artifacts/zakura-external-prf-ic.wasm" \
  | grep -E 'zakura_external_prf_prove|create_proof|keygen_pk'; then
  echo "verify-only canister contains a prover symbol" >&2
  exit 1
fi
echo "ICP canister build: PASS ($(stat -c%s "$artifacts/zakura-external-prf-ic.wasm" 2>/dev/null || stat -f%z "$artifacts/zakura-external-prf-ic.wasm") bytes)"

echo "==> ICP 0x2_0004 verify-only canister build (k=8, required)"
run_with_timeout "$child_timeout" rustc --edition=2024 --target wasm32-unknown-unknown --crate-type=lib --emit=obj \
  -C opt-level=3 -C panic=abort \
  -o "$artifacts/canister-prf-unit.o" "$ic_prf_crate/canister.rs"
run_with_timeout "$child_timeout" "$tools/rust-lld" -flavor wasm --no-entry --gc-sections --export-memory \
  --stack-first -z stack-size=1048576 --strip-debug -O3 \
  --export=canister_init --export="canister_update verify" \
  --export="canister_update release" \
  -o "$artifacts/zakura-external-prf-unit-ic.wasm" \
  "$artifacts/canister-prf-unit.o" \
  "$example/target/wasm32-unknown-unknown/release/libzakura_external_circuit.a" \
  "$example/target/wasm32-unknown-unknown/release/libzakura_external_circuit.a"
if "$tools/llvm-nm" "$artifacts/zakura-external-prf-unit-ic.wasm" \
  | grep -E 'zakura_external_prf_unit_prove|create_proof|keygen_pk'; then
  echo "0x2_0004 verify-only canister contains a prover symbol" >&2
  exit 1
fi
echo "ICP 0x2_0004 canister build: PASS ($(stat -c%s "$artifacts/zakura-external-prf-unit-ic.wasm" 2>/dev/null || stat -f%z "$artifacts/zakura-external-prf-unit-ic.wasm") bytes)"

pocket_ic="$repo_root/web/groth16-prover/node_modules/@dfinity/pic/pocket-ic"
if [[ -x "$pocket_ic" ]]; then
  echo "==> ICP 0x2_0003 runtime (approved exception: build PASS + known init timeout only)"
  icp_log="$artifacts/ic-report.log"
  icp_status=0
  if run_with_timeout "$ic_wall_timeout" env \
    ZAKURA_IC_TIMEOUT_MS="${ZAKURA_IC_TIMEOUT_MS:-120000}" \
    node "$web/ic-smoke.cjs" "$artifacts/proof.bin" "$artifacts/instances.bin" \
      "$artifacts/zakura-external-prf-ic.wasm" "$artifacts/ic-report.json" \
      >"$icp_log" 2>&1; then
    icp_status=0
  else
    icp_status=$?
  fi
  cat "$icp_log" >&2
  if [[ "$icp_status" == "0" ]]; then
    icp_status="UNEXPECTED_PASS"
    echo "ICP 0x2_0003 runtime: UNEXPECTED_PASS (the ADR-0125 blocker no longer reproduces; this is not the ADR-0125 representative PASS)" >&2
  elif [[ "$icp_status" == "124" || "$icp_status" == "137" ]]; then
    fail_required "icp" "0x2_0003 ICP exceeded the ${ic_wall_timeout}s wall-clock limit; a hang is not the approved init-timeout exception"
  elif grep -Eq 'Polling has not succeeded yet|processingTimeout|timed out|Timeout' "$icp_log"; then
    icp_status="BLOCKED_KNOWN_INIT_TIMEOUT"
    echo "ICP 0x2_0003 runtime: BLOCKED_KNOWN_INIT_TIMEOUT (canister build PASS; known k=14 init keygen timeout)" >&2
  else
    fail_required "icp" "0x2_0003 ICP failed for an unexpected reason (exit $icp_status); only the known init timeout is approved"
  fi

  echo "==> ICP 0x2_0004 runtime (required)"
  ic_prf_log="$artifacts/ic-prf-unit-report.log"
  if run_with_timeout "$ic_wall_timeout" env \
    ZAKURA_IC_TIMEOUT_MS="${ZAKURA_IC_TIMEOUT_MS:-120000}" \
    node "$ic_prf_crate/smoke.cjs" "$artifacts/prf-unit-proof.bin" \
      "$artifacts/prf-unit-instances.bin" \
      "$artifacts/zakura-external-prf-unit-ic.wasm" "$artifacts/ic-prf-unit-report.json" \
      >"$ic_prf_log" 2>&1; then
    ic_prf_status="PASS"
    cat "$ic_prf_log"
  else
    status=$?
    cat "$ic_prf_log" >&2
    if [[ "$strict" == "1" ]]; then
      fail_required "icpPrfUnit" "0x2_0004 ICP runtime failed (exit $status); see $ic_prf_log"
    fi
    ic_prf_status="SKIPPED_NON_STRICT"
    echo "ICP 0x2_0004 runtime: SKIPPED_NON_STRICT (local mode; exit $status)" >&2
  fi
else
  if [[ "$strict" == "1" ]]; then
    fail_required "icp" "PocketIC binary missing: $pocket_ic (required in strict mode)"
  fi
  icp_status="SKIPPED_NON_STRICT"
  ic_prf_status="SKIPPED_NON_STRICT"
  echo "ICP runtime: SKIPPED_NON_STRICT (PocketIC binary missing; local mode)" >&2
fi

json_status="PASS"
if [[ "$strict" == "0" ]]; then
  json_status="PASS (non-strict: optional targets may be skipped)"
fi

cat >"$artifacts/runtime-summary.json" <<JSON
{
  "schemaVersion": 1,
  "strict": $([[ "$strict" == "1" ]] && echo true || echo false),
  "status": "$json_status",
  "chrome": "$chromium_status",
  "icp": "$icp_status",
  "icpPrfUnit": "$ic_prf_status",
  "node": "PASS",
  "wasi": "PASS",
  "nim": "PASS",
  "cAbi": "PASS",
  "p2Bench": "$bench_status",
  "failures": []
}
JSON
echo "runtime summary: $(cat "$artifacts/runtime-summary.json")"

validate_runtime_outputs "$artifacts" "$mode_label"
if [[ "$icp_status" == "UNEXPECTED_PASS" ]]; then
  echo "NOTE: 0x2_0003 ICP unexpectedly passed; ADR-0125 must be revisited before it is used as a representative target." >&2
fi
