#!/usr/bin/env bash
# Real Rust and Nim verify-only canisters on PocketIC.
#
# Fail-closed policy (S10c T-A01): PocketIC is mandatory for this gate (the
# caller is expected to install `web/groth16-prover` dependencies), all seven
# external AIRs (3/4 revision 1+2, 6, 8, 9) must verify on both the Rust and Nim
# canisters, every negative case must be rejected, and the recorded
# `measurements.json` must contain those results. Missing/false/unknown fields,
# a failed child or a timeout exit non-zero. This script has no optional
# runtime, so it has no allow-optional switch.
#
# Environment:
#   PLONKY3_IC_FIXTURES               reuse an existing fixture directory
#   PLONKY3_IC_CHILD_TIMEOUT_SEC      optional per-child wall-clock limit
#                                     (0/empty = no shell-level limit)
#   CI_STRICT_GATE_CONTRACT_ONLY      TEST ONLY: validate an existing output
#                                     directory instead of running PocketIC.
#                                     Never set this in CI or local gates.
set -euo pipefail

repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
output="${1:-$(mktemp -d)}"
mkdir -p "$output"
output="$(cd "$output" && pwd)"
target="wasm32-unknown-unknown"
profile="plonky3-app-verify-only"

child_timeout="${PLONKY3_IC_CHILD_TIMEOUT_SEC:-0}"
[[ "$child_timeout" =~ ^[0-9]+$ ]] || {
  echo "invalid PLONKY3_IC_CHILD_TIMEOUT_SEC=$child_timeout" >&2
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
  local target_name="$1"
  shift
  echo "FAIL [$target_name] $*" >&2
  exit 1
}

on_err() {
  local status=$?
  echo "FAIL: required Plonky3 PocketIC stage aborted (exit $status): $BASH_COMMAND" >&2
  exit "$status"
}
trap on_err ERR

validate_ic_outputs() {
  local dir="$1"
  node - "$dir" <<'NODE'
const fs = require("node:fs");
const path = require("node:path");

const dir = process.argv[2];
const cases = ["deposit", "spend", "deposit_v2", "spend_v2", "spend_u128", "spend_u128_prf", "prf_unit"];
const requiredNegatives = [
  "unknownAir", "unknownRevision", "crossAir", "wrongExpected", "wrongDescriptor",
  "tamperedProof", "lateMalformed", "truncatedCandid",
];
const errors = [];
const file = path.join(dir, "measurements.json");
let report = null;
try {
  if (!fs.existsSync(file)) throw new Error("missing");
  report = JSON.parse(fs.readFileSync(file, "utf8"));
} catch (error) {
  errors.push(`required report: ${file} (${error.message})`);
}
const requirePositive = (value, label) => {
  if (!(typeof value === "number" && Number.isFinite(value) && value > 0)) {
    errors.push(`${label} is not a positive number (${JSON.stringify(value)})`);
  }
};
if (report) {
  if (typeof report.pocketIcClient !== "string" || report.pocketIcClient.length === 0) {
    errors.push("measurements.json.pocketIcClient is missing");
  }
  for (const runtime of ["rust", "nim"]) {
    const measurement = report[runtime];
    if (!measurement || typeof measurement !== "object") {
      errors.push(`measurements.json.${runtime} is missing`);
      continue;
    }
    if (!measurement.audit || typeof measurement.audit !== "object") {
      errors.push(`measurements.json.${runtime}.audit is missing`);
    }
    for (const key of ["installCycles", "upgradeCycles"]) {
      if (measurement[key] === undefined || measurement[key] === null || measurement[key] === "") {
        errors.push(`measurements.json.${runtime}.${key} is missing`);
      }
    }
    if (measurement.cold?.status !== 0) {
      errors.push(`measurements.json.${runtime}.cold.status != 0 (${JSON.stringify(measurement.cold?.status)})`);
    }
    if (measurement.upgraded?.status !== 0) {
      errors.push(`measurements.json.${runtime}.upgraded.status != 0 (${JSON.stringify(measurement.upgraded?.status)})`);
    }
    for (const hash of ["abc", "empty"]) {
      if (!measurement.hashes?.[hash]) errors.push(`measurements.json.${runtime}.hashes.${hash} is missing`);
    }
    for (const name of cases) {
      const entry = measurement.measurements?.[name];
      if (!entry) {
        errors.push(`measurements.json.${runtime}.measurements.${name} is missing`);
        continue;
      }
      requirePositive(entry.proofBytes, `measurements.json.${runtime}.measurements.${name}.proofBytes`);
      requirePositive(entry.statementBytes, `measurements.json.${runtime}.measurements.${name}.statementBytes`);
      requirePositive(
        entry.medianVerifierInstructions,
        `measurements.json.${runtime}.measurements.${name}.medianVerifierInstructions`,
      );
      requirePositive(
        entry.p95VerifierInstructions,
        `measurements.json.${runtime}.measurements.${name}.p95VerifierInstructions`,
      );
      if (!Array.isArray(entry.warmSamples) || entry.warmSamples.length !== 10) {
        errors.push(`measurements.json.${runtime}.measurements.${name}.warmSamples length != 10`);
      }
      if (typeof entry.explorationTargetsMet?.verifierInstructions !== "boolean") {
        errors.push(`measurements.json.${runtime}.measurements.${name}.explorationTargetsMet is missing`);
      }
      for (const kind of requiredNegatives) {
        const status = entry.negatives?.[kind]?.status;
        if (!(typeof status === "number" && status !== 0)) {
          errors.push(`measurements.json.${runtime}.measurements.${name}.negatives.${kind} was not rejected (${JSON.stringify(status)})`);
        }
      }
      for (const kind of ["unknownAir", "unknownRevision", "truncatedCandid"]) {
        if (entry.negatives?.[kind]?.status !== -100) {
          errors.push(`measurements.json.${runtime}.measurements.${name}.negatives.${kind}.status != -100`);
        }
        if (entry.negatives?.[kind]?.verifierInstructions !== 0) {
          errors.push(`measurements.json.${runtime}.measurements.${name}.negatives.${kind}.verifierInstructions != 0`);
        }
      }
    }
  }
}
if (errors.length > 0) {
  console.error("strict gate: FAIL (plonky3 application PocketIC)");
  for (const error of errors) console.error(`  - ${error}`);
  process.exit(1);
}
console.log("strict gate: PASS (plonky3 application PocketIC; Rust + Nim reports validated)");
NODE
}

contract_dir="${CI_STRICT_GATE_CONTRACT_ONLY:-}"
if [[ -n "$contract_dir" ]]; then
  contract_dir="$(cd "$contract_dir" && pwd)"
  validate_ic_outputs "$contract_dir"
  exit $?
fi

cd "$repo_root"
test -x "web/groth16-prover/node_modules/@dfinity/pic/pocket-ic" || {
  echo "Install locked PocketIC dependencies with npm ci in web/groth16-prover." >&2
  exit 1
}
if [[ -n "${PLONKY3_IC_FIXTURES:-}" ]]; then
  fixtures="$(cd "$PLONKY3_IC_FIXTURES" && pwd)"
else
  fixtures="$output/fixtures"
  mkdir -p "$fixtures"
  (
    cd rustcrypto-ffi
    run_with_timeout "$child_timeout" cargo run --locked --release --manifest-path ../examples/plonky3-external-air/Cargo.toml --example fixtures -- "$fixtures"
  )
fi
run_with_timeout "$child_timeout" bash ci/build_plonky3_application_bundle.sh "$target" verify-only

tools="$(rustc --print sysroot)/lib/rustlib/$(rustc -vV | sed -n 's/^host: //p')/bin"
run_with_timeout "$child_timeout" rustc --edition=2024 --target "$target" --crate-type=lib --emit=obj \
  -C opt-level=3 -C panic=abort \
  -o "$output/canister-rust.o" examples/plonky3-external-air-ic-verifier/canister.rs

# Use Nim's POSIX configuration for the compile-time manifest resolver. Only
# the freestanding canister C unit is compiled; no Nim startup or host library
# is linked into the Wasm module.
run_with_timeout "$child_timeout" nim c --compileOnly --os:linux --cpu:wasm32 --cc:clang --mm:none --threads:off \
  --noMain:on --panics:on -d:danger -d:rustCryptoProfile="$profile" \
  --path:"$repo_root/src" --nimcache:"$output/nimcache" \
  --passC:--target="$target" --passC:-ffreestanding \
  examples/plonky3-nim-ic-verifier/canister.nim
run_with_timeout "$child_timeout" python3 examples/plonky3-nim-ic-verifier/link.py \
  "$output/nimcache/canister.json" "$tools/rust-lld" "$output/canister-rust.o" "$output"
"$tools/llvm-nm" -g --defined-only "$output/rust.wasm" "$output/nim.wasm" >"$output/symbols.txt"
if grep -E '(rustcrypto_plonky3[^ ]*_prove|wasm_bindgen|__wbindgen)' "$output/symbols.txt"; then
  echo "Prover or JavaScript symbol found in verify-only canister" >&2
  exit 1
fi

{
  rustc --version
  nim --version
  clang --version
  node --version
  web/groth16-prover/node_modules/@dfinity/pic/pocket-ic --version
} >"$output/environment.txt"

timeout_seconds="${PLONKY3_IC_SMOKE_TIMEOUT_SEC:-900}"
[[ "$timeout_seconds" =~ ^[0-9]+$ ]] || {
  echo "invalid PLONKY3_IC_SMOKE_TIMEOUT_SEC=$timeout_seconds" >&2
  exit 2
}
run_with_timeout "$timeout_seconds" node web/plonky3-ic/smoke.cjs \
  "$fixtures" "$output/rust.wasm" "$output/nim.wasm" "$output/measurements.json"
test -s "$output/measurements.json" || fail_required "reports" "measurements.json was not written"
validate_ic_outputs "$output"
