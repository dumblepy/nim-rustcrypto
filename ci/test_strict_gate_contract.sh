#!/usr/bin/env bash
# Fail-closed contract test for the strict CI gates (S10c T-A01).
#
# This test does not rebuild the heavy runtimes. It exercises the exact
# validation blocks that decide PASS in:
#   * ci/test_zakura_external_runtime.sh
#   * ci/test_plonky3_application_web.sh
#   * ci/test_plonky3_application_ic.sh
#   * ci/test_groth16_bls12381_web.sh
#   * ci/test_groth16_bls12381_prf_web.sh
# through the documented, test-only CI_STRICT_GATE_CONTRACT_ONLY hook, and it
# also checks real child-process failure/timeout propagation with a stub
# `cargo` on PATH (no compilation happens).
#
# The hook is never set by CI or by the normal gates; the production path keeps
# running the real children and then calls the same validator.
#
# Usage: bash ci/test_strict_gate_contract.sh
set -euo pipefail

repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
work="$(mktemp -d "${TMPDIR:-/tmp}/strict-gate-contract.XXXXXX")"
trap 'rm -rf "$work"' EXIT

checks=0
failures=0

record_failure() {
  failures=$((failures + 1))
  echo "CONTRACT FAIL: $*" >&2
}

# run_expect <ok|fail> <label> <command...>
run_expect() {
  local expected="$1"
  local label="$2"
  shift 2
  checks=$((checks + 1))
  local log="$work/check-${checks}.log"
  local status
  set +e
  "$@" >"$log" 2>&1
  status=$?
  set -e
  case "$expected" in
    ok)
      if [[ "$status" != "0" ]]; then
        record_failure "$label: expected exit 0, got $status"
        sed -n '1,60p' "$log" >&2
      else
        echo "ok   $label"
      fi
      ;;
    fail)
      if [[ "$status" == "0" ]]; then
        record_failure "$label: expected non-zero exit, got 0"
        sed -n '1,60p' "$log" >&2
      else
        echo "ok   $label (exit $status)"
      fi
      ;;
    timeout)
      if [[ "$status" != "124" ]]; then
        record_failure "$label: expected timeout exit 124, got $status"
        sed -n '1,60p' "$log" >&2
      else
        echo "ok   $label (timeout exit 124)"
      fi
      ;;
    *)
      record_failure "$label: unknown expectation $expected"
      ;;
  esac
}

set_json() {
  local file="$1"
  local path="$2"
  local value="$3"
  node - "$file" "$path" "$value" <<'NODE'
const fs = require("node:fs");
const [file, dotted, literal] = process.argv.slice(2);
const data = JSON.parse(fs.readFileSync(file, "utf8"));
const parts = dotted.split(".");
let node = data;
for (const part of parts.slice(0, -1)) {
  if (!(part in node)) throw new Error(`missing path ${dotted}`);
  node = node[part];
}
node[parts[parts.length - 1]] = JSON.parse(literal);
fs.writeFileSync(file, `${JSON.stringify(data, null, 2)}\n`);
NODE
}

del_json() {
  local file="$1"
  local path="$2"
  node - "$file" "$path" <<'NODE'
const fs = require("node:fs");
const [file, dotted] = process.argv.slice(2);
const data = JSON.parse(fs.readFileSync(file, "utf8"));
const parts = dotted.split(".");
let node = data;
for (const part of parts.slice(0, -1)) node = node[part];
delete node[parts[parts.length - 1]];
fs.writeFileSync(file, `${JSON.stringify(data, null, 2)}\n`);
NODE
}

# ---------------------------------------------------------------------------
# Fixture writers (valid strict reports).
# ---------------------------------------------------------------------------
make_zakura_fixture() {
  local dir="$1"
  mkdir -p "$dir"
  node - "$dir" <<'NODE'
const fs = require("node:fs");
const path = require("node:path");
const dir = process.argv[2];
const write = (name, value) =>
  fs.writeFileSync(path.join(dir, name), `${JSON.stringify(value, null, 2)}\n`);
write("runtime-summary.json", {
  schemaVersion: 1,
  strict: true,
  status: "PASS",
  chrome: "PASS",
  icp: "BLOCKED_KNOWN_INIT_TIMEOUT",
  icpPrfUnit: "PASS",
  node: "PASS",
  wasi: "PASS",
  nim: "PASS",
  cAbi: "PASS",
  p2Bench: "NOT_RUN_OPTIONAL",
  failures: [],
});
write("runtime-report.json", {
  ok: true,
  node: { proofBytes: 7440, prf: { proofBytes: 2848, circuitId: 0x2_0004 } },
  browser: {
    skipped: false,
    inWorker: true,
    negative: { nodeProofAccepted: true, wrongPublicRejected: true },
    prf: { nodeProofAccepted: true, wrongPublicRejected: true, witnessZeroized: true },
  },
  recheck: { ok: true },
  crossRuntime: { nodeToWorker: true, workerToNode: true },
});
write("ic-prf-unit-report.json", {
  circuitId: "0x20004",
  proofBytes: 2848,
  publicBytes: 68,
  honest: { status: 0, verifierInstructions: 269483869 },
  negative: {
    wrongPublic: { status: 8 },
    tamperedProof: { status: 8 },
    wrongCircuit: { status: -100 },
    wrongVersion: { status: -100 },
    verifyAfterRelease: { status: -100 },
    release: { status: 0 },
  },
});
write("ic-report.json", {
  honest: { status: 0, verifierInstructions: 1000 },
  negative: {
    wrongPublic: { status: 8 },
    tamperedProof: { status: 8 },
    wrongCircuit: { status: -100 },
    verifyAfterRelease: { status: -100 },
  },
});
NODE
}

make_plonky3_web_fixture() {
  local dir="$1"
  mkdir -p "$dir/fixtures"
  node - "$dir" <<'NODE'
const fs = require("node:fs");
const path = require("node:path");
const dir = process.argv[2];
const cases = ["deposit", "spend", "deposit_v2", "spend_v2", "spend_u128", "spend_u128_prf", "prf_unit"];
const fixtures = {};
for (const name of cases) fixtures[name] = 0;
const nodeFixtures = {};
for (const name of cases) {
  nodeFixtures[name] = { proofBytes: 100, workerProofBytes: 100, workerCrossVerified: true };
  for (const suffix of ["proof", "expected", "wrong"]) {
    fs.writeFileSync(path.join(dir, "fixtures", `${name}-${suffix}.bin`), "fixture");
  }
}
for (const name of ["spend_u128", "spend_u128_prf", "prf_unit"]) {
  fs.writeFileSync(path.join(dir, "fixtures", `${name}-manifest.bin`), "manifest");
}
const metrics = {
  browserVersion: "Chromium/contract",
  repetitions: 1,
  fixtures: Object.fromEntries(cases.map(name => [name, {
    proofBytes: 100,
    publicBytes: 100,
    manifestSha256: "0".repeat(64),
    prove: { medianMs: 1, p95Ms: 1 },
    verify: { medianMs: 1, p95Ms: 1 },
    samples: [{ prove: {}, verify: {} }],
  }])),
  node: { wasmMemoryBytes: 1024, fixtures: nodeFixtures },
};
fs.writeFileSync(path.join(dir, "worker-metrics.json"), `${JSON.stringify(metrics, null, 2)}\n`);
fs.writeFileSync(
  path.join(dir, "wasi-verify.txt"),
  [
    "wasi spend_u128: PASS air=6 revision=1 proof=100 public=100",
    "wasi spend_u128_prf: PASS air=8 revision=1 proof=100 public=100",
    "wasi prf_unit: PASS air=9 revision=1 proof=100 public=100",
    "",
  ].join("\n"),
);
NODE
}

make_plonky3_ic_fixture() {
  local dir="$1"
  mkdir -p "$dir"
  node - "$dir" <<'NODE'
const fs = require("node:fs");
const path = require("node:path");
const dir = process.argv[2];
const cases = ["deposit", "spend", "deposit_v2", "spend_v2", "spend_u128", "spend_u128_prf", "prf_unit"];
const makeRuntime = () => {
  const measurements = {};
  for (const name of cases) {
    const negatives = {};
    for (const kind of ["unknownAir", "unknownRevision", "crossAir", "wrongExpected", "wrongDescriptor", "tamperedProof", "lateMalformed", "truncatedCandid"]) {
      negatives[kind] = { status: kind.startsWith("unknown") || kind === "truncatedCandid" ? -100 : 8, verifierInstructions: 1 };
    }
    for (const kind of ["unknownAir", "unknownRevision", "truncatedCandid"]) negatives[kind].verifierInstructions = 0;
    measurements[name] = {
      proofBytes: 100,
      statementBytes: 100,
      medianVerifierInstructions: 1000,
      p95VerifierInstructions: 1000,
      explorationTargetsMet: { proofBytes: true, verifierInstructions: true },
      warmSamples: Array.from({ length: 10 }, () => ({ verifierInstructions: 1000 })),
      negatives,
    };
  }
  return {
    audit: { exports: ["canister_update verify"] },
    installCycles: "1",
    upgradeCycles: "1",
    cold: { status: 0 },
    upgraded: { status: 0 },
    measurements,
    hashes: { abc: {}, empty: {} },
  };
};
const report = {
  pocketIcClient: "contract",
  fixtureSource: "native files",
  rust: makeRuntime(),
  nim: makeRuntime(),
};
fs.writeFileSync(path.join(dir, "measurements.json"), `${JSON.stringify(report, null, 2)}\n`);
NODE
}

make_bls_web_fixture() {
  local dir="$1"
  mkdir -p "$dir"
  node - "$dir" <<'NODE'
const fs = require("node:fs");
const path = require("node:path");
const dir = process.argv[2];
const t01 = {
  matches: true,
  cases: 7,
  inWorker: true,
  poseidon: { matches: true, cases: 3, inWorker: true },
  merkle: { matches: true, inWorker: true },
  wasm: Array.from({ length: 7 }, () => ({ digest: "0".repeat(64) })),
};
const cache = {
  proofsDiffer: true,
  rejectsThirdPrepare: true,
  rejectsDoubleRelease: true,
  rejectsReleasedHandle: true,
  rejectsZeroHandle: true,
  rejectsUnknownHandle: true,
  rejectsClearedHandle: true,
  rejectsReleaseAfterClear: true,
};
fs.writeFileSync(path.join(dir, "node-measurements.json"), `${JSON.stringify({
  node: { proofBytes: 276, t01Kat: t01, prepareMs: 1, firstProveMs: 1, cachedProveMs: 1 },
  wasmCache: cache,
  wasi: {
    proofVerifies: true,
    tamperedRejected: true,
    wrongInputRejected: true,
    committedFixtureVerifies: true,
  },
}, null, 2)}\n`);
fs.writeFileSync(path.join(dir, "browser-measurements.json"), `${JSON.stringify({
  t01Kat: t01,
  browser: {
    inWorker: true,
    witnessZeroized: true,
    rejectsBadWitness: true,
    rejectsEntropyFailure: true,
    proofsDiffer: true,
    preparedCount: 0,
    preparedBytes: 0,
  },
  wasi: { browserProofVerifies: true, committedFixtureVerifies: true, tamperedRejected: true },
}, null, 2)}\n`);
fs.writeFileSync(path.join(dir, "ic-measurements.json"), `${JSON.stringify({
  validProofVerified: true,
  malformedRejected: true,
  tamperedRejected: true,
  wrongPublicInputRejected: true,
  verifierInstructions: "1000",
}, null, 2)}\n`);
NODE
}

make_prf_fixture() {
  local dir="$1"
  mkdir -p "$dir"
  node - "$dir" <<'NODE'
const fs = require("node:fs");
const path = require("node:path");
const dir = process.argv[2];
const matrix = [];
for (const source of ["fixture", "node", "browser"]) {
  for (const verifier of ["native", "wasi", "ic"]) {
    matrix.push({ source, verifier, status: "PASS", pass: true });
  }
}
fs.writeFileSync(path.join(dir, "cross-runtime-matrix.json"), `${JSON.stringify({
  status: "PASS",
  expectedValidCombinations: 9,
  measuredValidCombinations: 9,
  matrix,
  negative: [
    { verifier: "native", source: "fixture", tamperedRejected: true, wrongPublicInputRejected: true },
    { verifier: "wasi", source: "fixture", tamperedRejected: true, wrongPublicInputRejected: true },
    { verifier: "ic", source: "fixture", tamperedRejected: true, wrongPublicInputRejected: true, malformedRejected: true },
  ],
  negativeFailures: [],
  notMeasured: [],
}, null, 2)}\n`);
const t01 = { matches: true, cases: 7, poseidon: { matches: true, cases: 3 }, merkle: { matches: true } };
fs.writeFileSync(path.join(dir, "h3-prf-web-evidence.json"), `${JSON.stringify({
  status: "PASS",
  node: {
    status: "PASS",
    t01Kat: t01,
    wasiVerify: {
      proofVerified: true,
      tamperedRejected: true,
      wrongPublicInputRejected: true,
      committedFixtureVerified: true,
    },
  },
  chromiumWorker: {
    status: "PASS",
    inWorker: true,
    t01Kat: t01,
    wasiVerify: { browserProofVerified: true, tamperedRejected: true },
  },
  ic: { status: "PASS", malformedRejected: true, tamperedRejected: true, verifierInstructions: "1000" },
  notMeasured: [],
}, null, 2)}\n`);
NODE
}

# Copy the fixture so a mutation cannot leak into later cases.
case_dir() {
  local base="$1"
  local name="$2"
  local target="$work/$name"
  rm -rf "$target"
  cp -a "$base" "$target"
  printf '%s\n' "$target"
}

contract_run() {
  local script="$1"
  local dir="$2"
  shift 2
  CI_STRICT_GATE_CONTRACT_ONLY="$dir" "$@" bash "$repo_root/ci/$script"
}

# ---------------------------------------------------------------------------
# Fixtures + positive controls.
# ---------------------------------------------------------------------------
make_zakura_fixture "$work/zakura-good"
make_plonky3_web_fixture "$work/p3web-good"
make_plonky3_ic_fixture "$work/p3ic-good"
make_bls_web_fixture "$work/blsweb-good"
make_prf_fixture "$work/prf-good"

run_expect ok "zakura: approved 0x2_0003 exception + required reports" \
  contract_run test_zakura_external_runtime.sh "$work/zakura-good"
run_expect ok "plonky3 web: Chromium + Node + WASI reports" \
  contract_run test_plonky3_application_web.sh "$work/p3web-good"
run_expect ok "plonky3 IC: Rust + Nim PocketIC reports" \
  contract_run test_plonky3_application_ic.sh "$work/p3ic-good"
run_expect ok "BLS web: Node + Worker + PocketIC reports" \
  contract_run test_groth16_bls12381_web.sh "$work/blsweb-good"
run_expect ok "BLS PRF: 9/9 matrix + evidence" \
  contract_run test_groth16_bls12381_prf_web.sh "$work/prf-good"

# Zakura: unexpected real success of 0x2_0003 is not displayed as PASS but is
# accepted (it is better than the known blocker, so it must not fail either).
zakura_unexpected_pass="$(case_dir "$work/zakura-good" zakura-unexpected-pass)"
set_json "$zakura_unexpected_pass/runtime-summary.json" "icp" '"UNEXPECTED_PASS"'
run_expect ok "zakura: unexpected 0x2_0003 success is labelled, not failed" \
  contract_run test_zakura_external_runtime.sh "$zakura_unexpected_pass"

# ---------------------------------------------------------------------------
# Zakura negative cases.
# ---------------------------------------------------------------------------
z="$(case_dir "$work/zakura-good" zakura-missing-summary)"
rm -f "$z/runtime-summary.json"
run_expect fail "zakura: missing runtime-summary.json" \
  contract_run test_zakura_external_runtime.sh "$z"

z="$(case_dir "$work/zakura-good" zakura-missing-key)"
del_json "$z/runtime-summary.json" "wasi"
run_expect fail "zakura: missing required summary key" \
  contract_run test_zakura_external_runtime.sh "$z"

z="$(case_dir "$work/zakura-good" zakura-wrong-mode)"
set_json "$z/runtime-summary.json" "strict" "false"
run_expect fail "zakura: strict flag disagrees with invocation" \
  contract_run test_zakura_external_runtime.sh "$z"

z="$(case_dir "$work/zakura-good" zakura-unknown-icp)"
set_json "$z/runtime-summary.json" "icp" '"BLOCKED"'
run_expect fail "zakura: unknown 0x2_0003 status is not the approved exception" \
  contract_run test_zakura_external_runtime.sh "$z"

z="$(case_dir "$work/zakura-good" zakura-prf-ic-fail)"
set_json "$z/runtime-summary.json" "icpPrfUnit" '"FAIL"'
run_expect fail "zakura: 0x2_0004 FAIL is not PASS" \
  contract_run test_zakura_external_runtime.sh "$z"

z="$(case_dir "$work/zakura-good" zakura-missing-runtime-report)"
rm -f "$z/runtime-report.json"
run_expect fail "zakura: missing runtime-report.json" \
  contract_run test_zakura_external_runtime.sh "$z"

z="$(case_dir "$work/zakura-good" zakura-browser-skipped)"
set_json "$z/runtime-report.json" "browser.skipped" "true"
run_expect fail "zakura: skipped Chromium Worker in strict mode" \
  contract_run test_zakura_external_runtime.sh "$z"

z="$(case_dir "$work/zakura-good" zakura-browser-not-worker)"
set_json "$z/runtime-report.json" "browser.inWorker" "false"
run_expect fail "zakura: Worker report says inWorker=false" \
  contract_run test_zakura_external_runtime.sh "$z"

z="$(case_dir "$work/zakura-good" zakura-missing-prf-ic-report)"
rm -f "$z/ic-prf-unit-report.json"
run_expect fail "zakura: missing 0x2_0004 ICP report" \
  contract_run test_zakura_external_runtime.sh "$z"

z="$(case_dir "$work/zakura-good" zakura-prf-ic-honest-fail)"
set_json "$z/ic-prf-unit-report.json" "honest.status" "1"
run_expect fail "zakura: 0x2_0004 ICP honest verify failed" \
  contract_run test_zakura_external_runtime.sh "$z"

z="$(case_dir "$work/zakura-good" zakura-icp-pass-missing-report)"
set_json "$z/runtime-summary.json" "icp" '"PASS"'
rm -f "$z/ic-report.json"
run_expect fail "zakura: 0x2_0003 PASS without its report" \
  contract_run test_zakura_external_runtime.sh "$z"

z="$(case_dir "$work/zakura-good" zakura-non-strict)"
set_json "$z/runtime-summary.json" "strict" "false"
set_json "$z/runtime-summary.json" "status" '"PASS (non-strict: optional targets may be skipped)"'
set_json "$z/runtime-summary.json" "chrome" '"SKIPPED_NON_STRICT"'
set_json "$z/runtime-summary.json" "icp" '"SKIPPED_NON_STRICT"'
set_json "$z/runtime-summary.json" "icpPrfUnit" '"SKIPPED_NON_STRICT"'
set_json "$z/runtime-report.json" "browser" '{"skipped":true}'
set_json "$z/runtime-report.json" "crossRuntime" '{"nodeToWorker":"SKIPPED","workerToNode":"SKIPPED"}'
run_expect ok "zakura: explicit non-strict skips are allowed" \
  contract_run test_zakura_external_runtime.sh "$z" env ZAKURA_EXTERNAL_ALLOW_OPTIONAL=1

# ---------------------------------------------------------------------------
# Plonky3 web negative cases.
# ---------------------------------------------------------------------------
p="$(case_dir "$work/p3web-good" p3web-missing-report)"
rm -f "$p/worker-metrics.json"
run_expect fail "plonky3 web: missing worker-metrics.json" \
  contract_run test_plonky3_application_web.sh "$p"

p="$(case_dir "$work/p3web-good" p3web-missing-case)"
del_json "$p/worker-metrics.json" "fixtures.prf_unit"
run_expect fail "plonky3 web: missing AIR 9 fixture result" \
  contract_run test_plonky3_application_web.sh "$p"

p="$(case_dir "$work/p3web-good" p3web-cross-fail)"
set_json "$p/worker-metrics.json" "node.fixtures.spend_u128.workerCrossVerified" "false"
run_expect fail "plonky3 web: Worker proof not cross-verified" \
  contract_run test_plonky3_application_web.sh "$p"

p="$(case_dir "$work/p3web-good" p3web-wasi-missing)"
printf 'wasi spend_u128: PASS air=6 revision=1\n' >"$p/wasi-verify.txt"
run_expect fail "plonky3 web: WASI AIR 8/9 PASS lines missing" \
  contract_run test_plonky3_application_web.sh "$p"

p="$(case_dir "$work/p3web-good" p3web-wasi-fail)"
printf 'FAIL: wasi spend_u128_prf\n' >>"$p/wasi-verify.txt"
run_expect fail "plonky3 web: WASI log contains FAIL" \
  contract_run test_plonky3_application_web.sh "$p"

p="$(case_dir "$work/p3web-good" p3web-fixture-missing)"
rm -f "$p/fixtures/prf_unit-proof.bin"
run_expect fail "plonky3 web: required fixture missing" \
  contract_run test_plonky3_application_web.sh "$p"

# ---------------------------------------------------------------------------
# Plonky3 IC negative cases.
# ---------------------------------------------------------------------------
p="$(case_dir "$work/p3ic-good" p3ic-missing-report)"
rm -f "$p/measurements.json"
run_expect fail "plonky3 IC: missing measurements.json" \
  contract_run test_plonky3_application_ic.sh "$p"

p="$(case_dir "$work/p3ic-good" p3ic-missing-nim)"
del_json "$p/measurements.json" "nim"
run_expect fail "plonky3 IC: Nim canister result missing" \
  contract_run test_plonky3_application_ic.sh "$p"

p="$(case_dir "$work/p3ic-good" p3ic-negative-accepted)"
set_json "$p/measurements.json" "rust.measurements.prf_unit.negatives.tamperedProof.status" "0"
run_expect fail "plonky3 IC: tampered proof accepted" \
  contract_run test_plonky3_application_ic.sh "$p"

p="$(case_dir "$work/p3ic-good" p3ic-short-warm)"
set_json "$p/measurements.json" "nim.measurements.spend_u128.warmSamples" "$(node -e 'console.log(JSON.stringify(new Array(9).fill({verifierInstructions:1})))')"
run_expect fail "plonky3 IC: warm sample count is not 10" \
  contract_run test_plonky3_application_ic.sh "$p"

# ---------------------------------------------------------------------------
# BLS web negative cases.
# ---------------------------------------------------------------------------
b="$(case_dir "$work/blsweb-good" blsweb-missing-node)"
rm -f "$b/node-measurements.json"
run_expect fail "BLS web: missing node-measurements.json" \
  contract_run test_groth16_bls12381_web.sh "$b"

b="$(case_dir "$work/blsweb-good" blsweb-missing-browser)"
rm -f "$b/browser-measurements.json"
run_expect fail "BLS web: missing Chromium report in strict mode" \
  contract_run test_groth16_bls12381_web.sh "$b"
run_expect ok "BLS web: non-strict mode allows missing optional reports" \
  contract_run test_groth16_bls12381_web.sh "$b" env BLS12381_WEB_ALLOW_OPTIONAL=1

b="$(case_dir "$work/blsweb-good" blsweb-not-worker)"
set_json "$b/browser-measurements.json" "browser.inWorker" "false"
run_expect fail "BLS web: Worker report says inWorker=false" \
  contract_run test_groth16_bls12381_web.sh "$b"

b="$(case_dir "$work/blsweb-good" blsweb-ic-missing)"
rm -f "$b/ic-measurements.json"
run_expect fail "BLS web: missing PocketIC report in strict mode" \
  contract_run test_groth16_bls12381_web.sh "$b"

b="$(case_dir "$work/blsweb-good" blsweb-ic-tamper)"
set_json "$b/ic-measurements.json" "tamperedRejected" "false"
run_expect fail "BLS web: PocketIC accepted a tampered proof" \
  contract_run test_groth16_bls12381_web.sh "$b"

b="$(case_dir "$work/blsweb-good" blsweb-wasi-tamper)"
set_json "$b/node-measurements.json" "wasi.tamperedRejected" "false"
run_expect fail "BLS web: WASI accepted a tampered proof" \
  contract_run test_groth16_bls12381_web.sh "$b"

# ---------------------------------------------------------------------------
# BLS PRF negative cases.
# ---------------------------------------------------------------------------
r="$(case_dir "$work/prf-good" prf-matrix-8)"
set_json "$r/cross-runtime-matrix.json" "measuredValidCombinations" "8"
run_expect fail "BLS PRF: matrix 8/9" \
  contract_run test_groth16_bls12381_prf_web.sh "$r"

r="$(case_dir "$work/prf-good" prf-matrix-fail)"
set_json "$r/cross-runtime-matrix.json" "status" '"FAIL"'
run_expect fail "BLS PRF: matrix status FAIL" \
  contract_run test_groth16_bls12381_prf_web.sh "$r"

r="$(case_dir "$work/prf-good" prf-negative-false)"
set_json "$r/cross-runtime-matrix.json" "negative.0.tamperedRejected" "false"
run_expect fail "BLS PRF: matrix tamper rejection missing" \
  contract_run test_groth16_bls12381_prf_web.sh "$r"

r="$(case_dir "$work/prf-good" prf-not-measured)"
set_json "$r/cross-runtime-matrix.json" "notMeasured" '[{"verifier":"ic","source":"browser"}]'
run_expect fail "BLS PRF: NOT MEASURED matrix row in strict mode" \
  contract_run test_groth16_bls12381_prf_web.sh "$r"

r="$(case_dir "$work/prf-good" prf-evidence-ic)"
set_json "$r/h3-prf-web-evidence.json" "ic.status" '"NOT MEASURED"'
run_expect fail "BLS PRF: evidence IC not measured in strict mode" \
  contract_run test_groth16_bls12381_prf_web.sh "$r"

r="$(case_dir "$work/prf-good" prf-missing-evidence)"
rm -f "$r/h3-prf-web-evidence.json"
run_expect fail "BLS PRF: missing consolidated evidence" \
  contract_run test_groth16_bls12381_prf_web.sh "$r"

# ---------------------------------------------------------------------------
# Real child-process failure / timeout propagation (stub `cargo` only; no build
# is attempted). This exercises the normal production path, not the validator.
# ---------------------------------------------------------------------------
stub_fail="$work/stub-fail"
stub_sleep="$work/stub-sleep"
mkdir -p "$stub_fail" "$stub_sleep"
cat >"$stub_fail/cargo" <<'SH'
#!/usr/bin/env bash
echo "stub cargo failure" >&2
exit 1
SH
cat >"$stub_sleep/cargo" <<'SH'
#!/usr/bin/env bash
sleep 30
exit 0
SH
chmod +x "$stub_fail/cargo" "$stub_sleep/cargo"

run_expect fail "zakura: required child failure propagates" \
  env PATH="$stub_fail:$PATH" bash "$repo_root/ci/test_zakura_external_runtime.sh" "$work/run-zakura-fail"
run_expect timeout "zakura: required child timeout propagates" \
  env PATH="$stub_sleep:$PATH" ZAKURA_EXTERNAL_CHILD_TIMEOUT_SEC=1 \
  bash "$repo_root/ci/test_zakura_external_runtime.sh" "$work/run-zakura-timeout"

run_expect fail "plonky3 web: required child failure propagates" \
  env PATH="$stub_fail:$PATH" bash "$repo_root/ci/test_plonky3_application_web.sh" "$work/run-p3web-fail"
run_expect timeout "plonky3 web: required child timeout propagates" \
  env PATH="$stub_sleep:$PATH" PLONKY3_APPLICATION_CHILD_TIMEOUT_SEC=1 \
  bash "$repo_root/ci/test_plonky3_application_web.sh" "$work/run-p3web-timeout"

mkdir -p "$work/empty-ic-fixtures"
run_expect fail "plonky3 IC: required child failure propagates" \
  env PATH="$stub_fail:$PATH" PLONKY3_IC_FIXTURES="$work/empty-ic-fixtures" \
  bash "$repo_root/ci/test_plonky3_application_ic.sh" "$work/run-p3ic-fail"
run_expect timeout "plonky3 IC: required child timeout propagates" \
  env PATH="$stub_sleep:$PATH" PLONKY3_IC_CHILD_TIMEOUT_SEC=1 PLONKY3_IC_FIXTURES="$work/empty-ic-fixtures" \
  bash "$repo_root/ci/test_plonky3_application_ic.sh" "$work/run-p3ic-timeout"

run_expect fail "BLS web: missing prerequisite fixture propagates" \
  env BLS12381_FIXTURE="$work/does-not-exist.hex" ZKP_RUST_WASM_TARGETS_INSTALLED=1 \
  bash "$repo_root/ci/test_groth16_bls12381_web.sh"
run_expect fail "BLS web: required child failure propagates" \
  env PATH="$stub_fail:$PATH" ZKP_RUST_WASM_TARGETS_INSTALLED=1 \
  bash "$repo_root/ci/test_groth16_bls12381_web.sh"
run_expect timeout "BLS web: required child timeout propagates" \
  env PATH="$stub_sleep:$PATH" ZKP_RUST_WASM_TARGETS_INSTALLED=1 BLS12381_CHILD_TIMEOUT_SEC=1 \
  bash "$repo_root/ci/test_groth16_bls12381_web.sh"

run_expect fail "BLS PRF: required child failure propagates" \
  env PATH="$stub_fail:$PATH" bash "$repo_root/ci/test_groth16_bls12381_prf_web.sh"
run_expect timeout "BLS PRF: required child timeout propagates" \
  env PATH="$stub_sleep:$PATH" BLS12381_PRF_WEB_CHILD_TIMEOUT_SEC=1 \
  bash "$repo_root/ci/test_groth16_bls12381_prf_web.sh"

# ---------------------------------------------------------------------------
# Zakura external-circuit log guard (M01 of #124 / PR #127).
#
# Fixtures are synthetic, non-confidential Cargo/libtest logs with the real
# target names and 61-passed/1-known-ignored counts.  They reproduce the
# coloured status line from the failing GitHub run
# (`\x1b[1m\x1b[92m     Running\x1b[0m tests/external_circuit.rs (...)`) and the
# plain form, plus every fail-closed negative the guard must reject.
# ---------------------------------------------------------------------------
zakura_logs="$work/zakura-logs"
mkdir -p "$zakura_logs"
node - "$zakura_logs" <<'NODE'
const fs = require("node:fs");
const path = require("node:path");

const dir = process.argv[2];
const green = text => `\x1b[1m\x1b[92m${text}\x1b[0m`;

// Required targets of examples/zakura-external-circuit with the counts seen in
// the failing GitHub run (61 passed, 0 failed, 1 known ignore).
const base = [
  { name: "external_circuit", passed: 2 },
  { name: "ffi", passed: 5 },
  { name: "prf", passed: 8, ignoredNames: ["dump_native_kat"] },
  { name: "prf_independent_kat", passed: 6 },
  { name: "prf_real", passed: 6 },
  { name: "two_path_u128", passed: 10 },
  { name: "two_path_u128_prf", passed: 14 },
  { name: "two_path_u128_prf_matrix", passed: 10 },
];

// `running` colours Cargo's own status lines (the M01 regression); `libtest`
// also colours the libtest summary like a colour-capable terminal would.
const runningLine = (targetPath, bin, opts) =>
  `${opts.running ? green("     Running") : "     Running"} ${targetPath} ` +
  `(target/release/deps/${bin}-0123456789abcdef)`;
const docLine = opts =>
  `${opts.running ? green("   Doc-tests") : "   Doc-tests"} zakura_external_circuit`;
const declaredLine = (count, opts) =>
  opts.libtest ? green(`running ${count} tests`) : `running ${count} tests`;
const resultLine = (status, counts, opts) => {
  const head = `test result: ${status}.`;
  const tail =
    ` ${counts.passed} passed; ${counts.failed} failed; ${counts.ignored} ignored; ` +
    `0 measured; ${counts.filtered || 0} filtered out; finished in 0.01s`;
  return `${opts.libtest ? `\x1b[32m${head}\x1b[0m` : head}${tail}`;
};

const integrationBlock = (target, opts) => {
  const targetPath = target.path ?? `tests/${target.name}.rs`;
  const passed = target.passed ?? 0;
  const failed = target.failed ?? 0;
  const ignoredNames = target.ignoredNames ?? [];
  const declared =
    target.declared === undefined
      ? passed + failed + ignoredNames.length
      : target.declared;
  const lines = [runningLine(targetPath, target.name, opts), ""];
  if (declared !== null) lines.push(declaredLine(declared, opts));
  if (target.testLines !== false) {
    for (let i = 1; i <= passed; i += 1) {
      lines.push(`test case_${String(i).padStart(2, "0")} ... ok`);
    }
    for (let i = 1; i <= failed; i += 1) lines.push(`test failure_${i} ... FAILED`);
    for (const name of ignoredNames) lines.push(`test ${name} ... ignored`);
  }
  lines.push("");
  if (target.resultLine !== false) {
    lines.push(
      resultLine(
        target.status ?? (failed > 0 ? "FAILED" : "ok"),
        {
          passed: target.resultPassed ?? passed,
          failed,
          ignored: target.resultIgnored ?? ignoredNames.length,
          filtered: target.filtered ?? 0,
        },
        opts,
      ),
    );
  }
  return `${lines.join("\n")}\n`;
};

const renderLog = (targets, opts) => {
  const parts = [
    `${opts.running ? green("    Finished") : "    Finished"} \`release\` profile ` +
      "[optimized] target(s) in 0.01s",
    "",
    runningLine("unittests src/lib.rs", "zakura_external_circuit", opts),
    "",
    declaredLine(0, opts),
    "",
    resultLine("ok", { passed: 0, failed: 0, ignored: 0 }, opts),
    "",
  ];
  for (const target of targets) parts.push(integrationBlock(target, opts));
  parts.push(docLine(opts), "", declaredLine(0, opts), "");
  parts.push(resultLine("ok", { passed: 0, failed: 0, ignored: 0 }, opts), "");
  return parts.join("\n");
};

const PLAIN = { running: false, libtest: false };
const ANSI_RUNNING = { running: true, libtest: false };
const CI_COLOUR = { running: true, libtest: true };

const variant = overrides =>
  base.map(target => ({ ...target, ...(overrides[target.name] || {}) }));
const write = (file, text, crlf = false) => {
  fs.writeFileSync(path.join(dir, file), crlf ? text.replace(/\n/g, "\r\n") : text);
};

// Positive fixtures: plain, Cargo-only ANSI, CRLF, GitHub Actions colour, new
// integration target (the guard must not reject targets it does not require).
write("zakura-plain.log", renderLog(base, PLAIN));
write("zakura-ansi.log", renderLog(base, ANSI_RUNNING));
write("zakura-crlf.log", renderLog(base, PLAIN), true);
write("zakura-ci.log", renderLog(base, CI_COLOUR));
write(
  "zakura-extra-target.log",
  renderLog([...base, { name: "new_regression", passed: 3 }], CI_COLOUR),
);

// Negative fixtures.
write(
  "zakura-missing-target.log",
  renderLog(base.filter(target => target.name !== "external_circuit"), CI_COLOUR),
);
write("zakura-zero-passed.log", renderLog(variant({ external_circuit: { passed: 0 } }), CI_COLOUR));
write("zakura-failed.log", renderLog(variant({ ffi: { passed: 4, failed: 1 } }), CI_COLOUR));
write(
  "zakura-filtered.log",
  renderLog(variant({ two_path_u128: { passed: 6, filtered: 4 } }), CI_COLOUR),
);
write(
  "zakura-all-ignored.log",
  renderLog(
    variant({
      prf: {
        passed: 0,
        ignoredNames: [
          "dump_native_kat",
          ...Array.from({ length: 8 }, (_, i) => `case_${String(i + 1).padStart(2, "0")}`),
        ],
      },
    }),
    CI_COLOUR,
  ),
);
write(
  "zakura-new-ignore.log",
  renderLog(variant({ prf: { passed: 8, ignoredNames: ["new_manual_helper"] } }), CI_COLOUR),
);
write(
  "zakura-missing-result.log",
  renderLog(variant({ two_path_u128_prf: { resultLine: false } }), CI_COLOUR),
);
write(
  "zakura-reused-result.log",
  renderLog(variant({ ffi: { passed: 5, resultPassed: 2 } }), CI_COLOUR),
);
write(
  "zakura-duplicate-target.log",
  renderLog([...base, { name: "ffi", passed: 5 }], CI_COLOUR),
);
write(
  "zakura-example-collision.log",
  renderLog([...base, { name: "two_path_u128", path: "examples/two_path_u128.rs", passed: 10 }], CI_COLOUR),
);
write(
  "zakura-orphan-result.log",
  renderLog(base, CI_COLOUR) +
    `${resultLine("ok", { passed: 1, failed: 0, ignored: 0 }, CI_COLOUR)}\n`,
);
write(
  "zakura-ignored-count-mismatch.log",
  renderLog(
    variant({ prf: { passed: 8, ignoredNames: ["dump_native_kat"], resultIgnored: 0 } }),
    CI_COLOUR,
  ),
);
NODE

zakura_parser="$repo_root/ci/parse_zakura_external_log.py"
run_expect ok "zakura log: plain Cargo output, 8 targets" \
  python3 "$zakura_parser" "$zakura_logs/zakura-plain.log"
run_expect ok "zakura log: ANSI-coloured Running lines" \
  python3 "$zakura_parser" "$zakura_logs/zakura-ansi.log"
run_expect ok "zakura log: CRLF line endings" \
  python3 "$zakura_parser" "$zakura_logs/zakura-crlf.log"
run_expect ok "zakura log: GitHub Actions colour + known ignore" \
  python3 "$zakura_parser" "$zakura_logs/zakura-ci.log"
run_expect ok "zakura log: new regression target is still accepted" \
  python3 "$zakura_parser" "$zakura_logs/zakura-extra-target.log"

run_expect fail "zakura log: required target missing" \
  python3 "$zakura_parser" "$zakura_logs/zakura-missing-target.log"
run_expect fail "zakura log: required target executed 0 tests" \
  python3 "$zakura_parser" "$zakura_logs/zakura-zero-passed.log"
run_expect fail "zakura log: required target has a failing test" \
  python3 "$zakura_parser" "$zakura_logs/zakura-failed.log"
run_expect fail "zakura log: required target was filtered" \
  python3 "$zakura_parser" "$zakura_logs/zakura-filtered.log"
run_expect fail "zakura log: required target ignored in full" \
  python3 "$zakura_parser" "$zakura_logs/zakura-all-ignored.log"
run_expect fail "zakura log: unknown ignored test" \
  python3 "$zakura_parser" "$zakura_logs/zakura-new-ignore.log"
run_expect fail "zakura log: missing test result line" \
  python3 "$zakura_parser" "$zakura_logs/zakura-missing-result.log"
run_expect fail "zakura log: result line reused from another target" \
  python3 "$zakura_parser" "$zakura_logs/zakura-reused-result.log"
run_expect fail "zakura log: duplicate target result" \
  python3 "$zakura_parser" "$zakura_logs/zakura-duplicate-target.log"
run_expect fail "zakura log: example target collides with a required name" \
  python3 "$zakura_parser" "$zakura_logs/zakura-example-collision.log"
run_expect fail "zakura log: result line without a Cargo header" \
  python3 "$zakura_parser" "$zakura_logs/zakura-orphan-result.log"
run_expect fail "zakura log: ignored count disagrees with ignored test lines" \
  python3 "$zakura_parser" "$zakura_logs/zakura-ignored-count-mismatch.log"

# The production wiring (`cargo test ... | tee log` + parser) must accept a
# coloured log and must propagate cargo/tee failures.  ZAKURA_EXTERNAL_GUARD_
# CONTRACT_ONLY only runs that section; it is never set by CI or local gates.
zakura_stub_logs="$work/zakura-stub-logs"
mkdir -p "$zakura_stub_logs"
printf '#!/usr/bin/env bash\ncat %q\n' "$zakura_logs/zakura-ci.log" >"$zakura_stub_logs/cargo"
chmod +x "$zakura_stub_logs/cargo"
zakura_stub_tee="$work/zakura-stub-tee"
mkdir -p "$zakura_stub_tee"
cat >"$zakura_stub_tee/tee" <<'SH'
#!/usr/bin/env bash
cat >/dev/null
echo "stub tee failure" >&2
exit 1
SH
chmod +x "$zakura_stub_tee/tee"

run_expect ok "zakura external guard: coloured log accepted through cargo|tee" \
  env PATH="$zakura_stub_logs:$PATH" ZAKURA_EXTERNAL_GUARD_CONTRACT_ONLY=1 \
  bash "$repo_root/ci/test_zakura.sh"
run_expect fail "zakura external guard: cargo failure propagates" \
  env PATH="$stub_fail:$PATH" ZAKURA_EXTERNAL_GUARD_CONTRACT_ONLY=1 \
  bash "$repo_root/ci/test_zakura.sh"
run_expect fail "zakura external guard: tee failure propagates" \
  env PATH="$zakura_stub_tee:$zakura_stub_logs:$PATH" ZAKURA_EXTERNAL_GUARD_CONTRACT_ONLY=1 \
  bash "$repo_root/ci/test_zakura.sh"

# ---------------------------------------------------------------------------
# Cargo feature contract (M04a of #124 / PR #127): static part.
#
# This contract job intentionally has no Rust toolchain: the real `cargo check`
# matrix (default/full, bn254-field-only, BLS verify-only, BLS prover, plus the
# two expected-failure invocations) lives in ci/test_feature_contract.sh and is
# run by the archive-split workflow job.  Here we assert the manifest
# declarations and run the checker's own failure fixtures, so a manifest change
# that reintroduces the M02/M03 mismatch fails this contract as well.  The
# static/stub check never replaces the real compile.
# ---------------------------------------------------------------------------
run_expect ok "feature contract: Cargo required-features + feature closure (static)" \
  bash "$repo_root/ci/test_feature_contract.sh" --static-only

echo "strict gate contract: ${checks} checks, ${failures} failure(s)"
if [[ "$failures" != "0" ]]; then
  exit 1
fi
echo "strict gate contract: PASS"
