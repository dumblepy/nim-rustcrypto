#!/usr/bin/env bash
# Cross-runtime evidence for the experimental H3/T10 Poseidon-keyed-sponge PRF
# composite (`PROFILE=rccirb2-h3-poseidon-keyed-sponge-prf`) on the canonical v2
# Groth16/BLS12-381 profile.
#
# The T10 fixture is generated from a fixed development seed in rustcrypto-ffi,
# then the existing web pipeline (Node WASM, WASI verify, Chromium Worker,
# local PocketIC) is executed with BLS12381_FIXTURE pointed at that fixture.
# The script writes a consolidated JSON report with proof/VK/PK bytes and the
# timings, memory and PocketIC instructions that were actually measured.
#
# Optional runtimes are never fabricated: when Playwright/Chromium or
# @dfinity/pic is unavailable the corresponding entry is reported as
# NOT MEASURED with a reason.
#
# Fail-closed policy (S10c T-A01): `BLS12381_PRF_WEB_ALLOW_OPTIONAL=1` is the
# explicit local-development mode. By default the Node WASM + WASI pipeline, the
# real Chromium Worker, PocketIC and the 3x3 cross-runtime matrix are required.
# The consolidated evidence and the matrix report must contain PASS results,
# 9/9 measured combinations, the T01 KATs and tamper/wrong-input rejections; a
# missing/false/unknown field, a failed child or a timeout exits non-zero.
#
# This is experimental evidence. It is not a ceremony, audit, production
# performance approval, or mainnet ICP quote.
#
# Usage:
#   bash ci/test_groth16_bls12381_prf_web.sh
#
# Environment:
#   BLS12381_PRF_WORK_DIR  artifact directory (default: mktemp under /tmp/opencode)
#   BLS12381_PRF_WEB_ALLOW_OPTIONAL  1 = local development, unavailable optional
#                           runtimes may be NOT MEASURED (default 0 = strict)
#   BLS12381_PRF_WEB_CHILD_TIMEOUT_SEC
#                           optional per-child wall-clock limit
#                           (0/empty = no shell-level limit)
#   CARGO_TARGET_DIR       forwarded to cargo/the web script
#   BLS12381_BENCH_*       not used here; the web script owns its smoke settings
#   CI_STRICT_GATE_CONTRACT_ONLY
#                           TEST ONLY: validate existing matrix/evidence reports
#                           instead of running the pipeline. Never set in CI.
set -euo pipefail

repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"

allow_optional="${BLS12381_PRF_WEB_ALLOW_OPTIONAL:-0}"
case "$allow_optional" in
  0) strict=1 ;;
  1) strict=0 ;;
  *)
    echo "invalid BLS12381_PRF_WEB_ALLOW_OPTIONAL=$allow_optional (expected 0 or 1)" >&2
    exit 2
    ;;
esac
mode_label="strict"
[[ "$strict" == "1" ]] || mode_label="non-strict"

child_timeout="${BLS12381_PRF_WEB_CHILD_TIMEOUT_SEC:-0}"
[[ "$child_timeout" =~ ^[0-9]+$ ]] || {
  echo "invalid BLS12381_PRF_WEB_CHILD_TIMEOUT_SEC=$child_timeout" >&2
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

validate_prf_outputs() {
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
const requireTrue = (value, label) => {
  if (value !== true) errors.push(`${label} is not true (${JSON.stringify(value)})`);
};
const requirePositive = (value, label) => {
  if (!(typeof value === "number" && Number.isFinite(value) && value > 0)) {
    errors.push(`${label} is not a positive number (${JSON.stringify(value)})`);
  }
};

const matrix = readJson("cross-runtime-matrix.json", "required report");
if (matrix) {
  if (matrix.status !== "PASS") errors.push(`matrix.status is not PASS (${JSON.stringify(matrix.status)})`);
  if (matrix.expectedValidCombinations !== 9) {
    errors.push(`matrix.expectedValidCombinations != 9 (${matrix.expectedValidCombinations})`);
  }
  if (matrix.measuredValidCombinations !== 9) {
    errors.push(`matrix.measuredValidCombinations != 9 (${matrix.measuredValidCombinations})`);
  }
  if (!Array.isArray(matrix.matrix)) {
    errors.push("matrix.matrix is missing");
  } else {
    const passing = matrix.matrix.filter(row => row.status === "PASS");
    if (passing.length !== 9) errors.push(`matrix.matrix PASS rows != 9 (${passing.length})`);
    const combos = new Set(passing.map(row => `${row.source}/${row.verifier}`));
    for (const source of ["fixture", "node", "browser"]) {
      for (const verifier of ["native", "wasi", "ic"]) {
        if (!combos.has(`${source}/${verifier}`)) {
          errors.push(`matrix is missing a PASS for ${source}/${verifier}`);
        }
      }
    }
  }
  if (!Array.isArray(matrix.negativeFailures) || matrix.negativeFailures.length !== 0) {
    errors.push(`matrix.negativeFailures is not empty: ${JSON.stringify(matrix.negativeFailures)}`);
  }
  if (!Array.isArray(matrix.negative) || matrix.negative.length === 0) {
    errors.push("matrix.negative is missing");
  } else {
    for (const row of matrix.negative) {
      requireTrue(row.tamperedRejected, `matrix.negative[${row.verifier}/${row.source}].tamperedRejected`);
      requireTrue(row.wrongPublicInputRejected, `matrix.negative[${row.verifier}/${row.source}].wrongPublicInputRejected`);
      if (row.malformedRejected !== undefined) {
        requireTrue(row.malformedRejected, `matrix.negative[${row.verifier}/${row.source}].malformedRejected`);
      }
    }
  }
  if (strict && (!Array.isArray(matrix.notMeasured) || matrix.notMeasured.length !== 0)) {
    errors.push(`matrix.notMeasured is not empty in strict mode: ${JSON.stringify(matrix.notMeasured)}`);
  }
}

const evidence = readJson("h3-prf-web-evidence.json", "required report");
if (evidence) {
  if (evidence.status !== "PASS") errors.push(`evidence.status is not PASS (${JSON.stringify(evidence.status)})`);
  if (evidence.node?.status !== "PASS") errors.push(`evidence.node.status is not PASS (${JSON.stringify(evidence.node?.status)})`);
  requireTrue(evidence.node?.wasiVerify?.proofVerified, "evidence.node.wasiVerify.proofVerified");
  requireTrue(evidence.node?.wasiVerify?.tamperedRejected, "evidence.node.wasiVerify.tamperedRejected");
  requireTrue(evidence.node?.wasiVerify?.wrongPublicInputRejected, "evidence.node.wasiVerify.wrongPublicInputRejected");
  requireTrue(evidence.node?.wasiVerify?.committedFixtureVerified, "evidence.node.wasiVerify.committedFixtureVerified");
  requireTrue(evidence.node?.t01Kat?.matches, "evidence.node.t01Kat.matches");
  if (evidence.node?.t01Kat?.cases !== 7) errors.push("evidence.node.t01Kat.cases != 7");
  if (strict) {
    if (evidence.chromiumWorker?.status !== "PASS") {
      errors.push(`evidence.chromiumWorker.status is not PASS (${JSON.stringify(evidence.chromiumWorker?.status)})`);
    }
    requireTrue(evidence.chromiumWorker?.inWorker, "evidence.chromiumWorker.inWorker");
    requireTrue(evidence.chromiumWorker?.t01Kat?.matches, "evidence.chromiumWorker.t01Kat.matches");
    requireTrue(evidence.chromiumWorker?.wasiVerify?.browserProofVerified, "evidence.chromiumWorker.wasiVerify.browserProofVerified");
    requireTrue(evidence.chromiumWorker?.wasiVerify?.tamperedRejected, "evidence.chromiumWorker.wasiVerify.tamperedRejected");
    if (evidence.ic?.status !== "PASS") errors.push(`evidence.ic.status is not PASS (${JSON.stringify(evidence.ic?.status)})`);
    requireTrue(evidence.ic?.malformedRejected, "evidence.ic.malformedRejected");
    requireTrue(evidence.ic?.tamperedRejected, "evidence.ic.tamperedRejected");
    requirePositive(Number(evidence.ic?.verifierInstructions), "evidence.ic.verifierInstructions");
    if (!Array.isArray(evidence.notMeasured) || evidence.notMeasured.length !== 0) {
      errors.push(`evidence.notMeasured is not empty in strict mode: ${JSON.stringify(evidence.notMeasured)}`);
    }
  }
}

if (errors.length > 0) {
  console.error(`strict gate: FAIL (${mode})`);
  for (const error of errors) console.error(`  - ${error}`);
  process.exit(1);
}
console.log(`strict gate: PASS (${mode}; 3x3 matrix + cross-runtime evidence validated)`);
NODE
}

contract_dir="${CI_STRICT_GATE_CONTRACT_ONLY:-}"
if [[ -n "$contract_dir" ]]; then
  contract_dir="$(cd "$contract_dir" && pwd)"
  validate_prf_outputs "$contract_dir" "$mode_label"
  exit $?
fi

tmp_root="${TMPDIR:-/tmp/opencode}"
mkdir -p "$tmp_root"
work_dir="${BLS12381_PRF_WORK_DIR:-$(mktemp -d "$tmp_root/h3-prf-web.XXXXXX")}"
mkdir -p "$work_dir"
work_dir="$(cd "$work_dir" && pwd)"
fixture="$work_dir/h3_prf_fixture.hex"
artifacts="$work_dir/artifacts"
log="$work_dir/web-pipeline.log"
report="$work_dir/h3-prf-web-evidence.json"

echo "T10/H3 PRF fixture workspace: $work_dir"
echo "NOT PRODUCTION: fixed-seed test fixture, local runtimes only."

# 1. Generate the T10 composite fixture (2 real Merkle32 memberships, 2 PRF
#    outputs, u128 range and 2-in/2-out conservation) in a single RCCIRB2
#    proof. This runs the experimental fixed-seed setup, so it is not a
#    ceremony and must not be reused.
echo "Generating H3/T10 PRF fixture..."
(
  cd "$repo_root/rustcrypto-ffi"
  run_with_timeout "$child_timeout" cargo run --locked --release --no-default-features \
    --features groth16-bls12381-prover --example groth16_bls12381_prf_fixture -- \
    "$fixture"
)
if [[ ! -s "$fixture" ]]; then
  echo "FAIL: fixture generator did not write $fixture" >&2
  exit 1
fi
grep -Fxq 'PROFILE=rccirb2-h3-poseidon-keyed-sponge-prf' "$fixture" || {
  echo "FAIL: generated fixture does not carry the T10 PRF profile line" >&2
  exit 1
}

# 2. Run the same web pipeline used for the square fixture, substituting the
#    PRF fixture. Required targets (Node WASM prove/verify + WASI verify) fail
#    the script; optional browser/ICP targets are reported as NOT MEASURED by
#    the web script when their dependencies are absent.
echo "Running web pipeline against the T10/H3 PRF fixture..."
if ! BLS12381_FIXTURE="$fixture" BLS12381_WEB_ARTIFACTS="$artifacts" \
  BLS12381_WEB_ALLOW_OPTIONAL="$allow_optional" \
  BLS12381_CHILD_TIMEOUT_SEC="$child_timeout" \
  bash "$repo_root/ci/test_groth16_bls12381_web.sh" 2>&1 | tee "$log"; then
  echo "FAIL: web pipeline failed for the T10/H3 PRF fixture (see $log)" >&2
  exit 1
fi

# 3. Consolidate the evidence. This reads only files that actually exist and
#    marks absent optional runtimes NOT MEASURED with the reason logged by the
#    web script. No timing, memory or instruction value is invented here.
node - "$repo_root" "$work_dir" "$fixture" "$artifacts" "$log" "$report" <<'NODE'
const fs = require("node:fs");
const path = require("node:path");
const crypto = require("node:crypto");

const [repoRoot, workDir, fixturePath, artifactDir, logPath, reportPath] =
  process.argv.slice(2);

const sha256 = buffer => crypto.createHash("sha256").update(buffer).digest("hex");
const read = name => fs.readFileSync(path.join(artifactDir, name));
const exists = name => fs.existsSync(path.join(artifactDir, name));
const tryJson = name => {
  if (!exists(name)) return null;
  return JSON.parse(fs.readFileSync(path.join(artifactDir, name), "utf8"));
};
const statBytes = name => {
  try {
    return fs.statSync(path.join(artifactDir, name)).size;
  } catch {
    return null;
  }
};
function fixtureField(text, key) {
  const prefix = `${key}=`;
  const line = text.split("\n").find(candidate => candidate.startsWith(prefix));
  if (!line) throw new Error(`fixture is missing ${key}=`);
  return line.slice(prefix.length);
}
const decodeHex = text => Buffer.from(text, "hex");

const fixtureText = fs.readFileSync(fixturePath, "utf8");
const profile = fixtureField(fixtureText, "PROFILE");
const proof = decodeHex(fixtureField(fixtureText, "PROOF"));
const inputs = decodeHex(fixtureField(fixtureText, "INPUTS"));
const circuit = decodeHex(fixtureField(fixtureText, "CIRCUIT"));
const witness = decodeHex(fixtureField(fixtureText, "WITNESS"));
if (proof.length !== 276) throw new Error(`fixture proof must be 276 bytes, got ${proof.length}`);
if (inputs.length === 0 || inputs.length % 32 !== 0) {
  throw new Error("fixture public inputs must be a non-empty multiple of 32 bytes");
}
if (circuit.subarray(0, 7).toString("ascii") !== "RCCIRB2") {
  throw new Error("fixture circuit does not start with the RCCIRB2 magic");
}

const log = fs.readFileSync(logPath, "utf8");
const notMeasuredLine = prefix => {
  const line = log
    .split("\n")
    .find(candidate => candidate.startsWith(`NOT MEASURED: ${prefix}`));
  return line ? line.replace(/^NOT MEASURED:\s*/, "") : null;
};

const nodeMeasurements = tryJson("node-measurements.json");
if (!nodeMeasurements) throw new Error("node-measurements.json is missing (required target)");
// The WASM prepared-key cache negatives are required, not optional.
const nodeCache = nodeMeasurements.node ?? {};
for (const key of [
  "rejectsThirdPrepare",
  "rejectsDoubleRelease",
  "rejectsReleasedHandle",
  "rejectsZeroHandle",
  "rejectsUnknownHandle",
  "rejectsClearedHandle",
  "rejectsReleaseAfterClear",
]) {
  if (nodeCache[key] !== true) throw new Error(`WASM cache negative not rejected: ${key}`);
}
if (nodeCache.preparedCountAfterClear !== 0) {
  throw new Error("clear_prepared left cached handles");
}
if (nodeCache.preparedBytesAfterClear !== 0) {
  throw new Error("clear_prepared left cached bytes");
}
if (nodeCache.preparedBytes !== 2 * statBytes("proving-key.bin")) {
  throw new Error("WASM cache prepared bytes do not match two PK envelopes");
}
if (!(nodeCache.prepareMs > 0 && nodeCache.firstProveMs > 0 && nodeCache.cachedProveMs > 0)) {
  throw new Error("WASM cache prepare/first/cached prove timings are missing");
}
// T01 cross-runtime KAT (WASM diagnostic PRF export vs Rust native vectors).
const nodeT01 = nodeMeasurements.node?.t01Kat ?? null;
if (!nodeT01 || nodeT01.matches !== true) {
  throw new Error("Node WASM T01 KAT did not match the Rust native digests");
}
if (nodeT01.cases !== 7) {
  throw new Error(`Node WASM T01 KAT cases ${nodeT01.cases} != 7`);
}
if (!nodeT01.poseidon || nodeT01.poseidon.matches !== true || nodeT01.poseidon.cases !== 3) {
  throw new Error("Node WASM T01 Poseidon KAT did not match three cases");
}
if (!nodeT01.merkle || nodeT01.merkle.matches !== true) {
  throw new Error("Node WASM T01 Merkle root did not match the Rust native root");
}
const browserMeasurements = tryJson("browser-measurements.json");
const browserT01 = browserMeasurements?.t01Kat ?? null;
if (
  browserMeasurements &&
  (!browserT01 ||
    browserT01.matches !== true ||
    browserT01.cases !== 7 ||
    !browserT01.poseidon ||
    browserT01.poseidon.matches !== true ||
    browserT01.poseidon.cases !== 3 ||
    !browserT01.merkle ||
    browserT01.merkle.matches !== true)
) {
  throw new Error("Chromium Worker T01 KAT did not match the seven PRF, three Poseidon and Merkle vectors");
}
const icMeasurements = tryJson("ic-measurements.json");

// Optional wasm artefacts. Resolve the target dir the same way the web script
// does so reported byte counts match the run when possible.
const cargoTargetDir = process.env.CARGO_TARGET_DIR
  ? path.resolve(process.env.CARGO_TARGET_DIR)
  : path.join(repoRoot, "rustcrypto-ffi", "target");
const wasmPath = (target, name) => path.join(cargoTargetDir, target, "release", name);
const wasmBytes = file => {
  try {
    return fs.statSync(file).size;
  } catch {
    return null;
  }
};

const notMeasured = [];
if (!browserMeasurements) {
  notMeasured.push({
    target: "chromium-worker",
    reason:
      notMeasuredLine("browser Worker smoke") ||
      "browser-measurements.json is missing (Playwright/Chromium unavailable)",
  });
}
if (!icMeasurements) {
  notMeasured.push({
    target: "ic-pocket-ic",
    reason:
      notMeasuredLine("ICP canister smoke") ||
      "ic-measurements.json is missing (@dfinity/pic unavailable)",
  });
}

const node = nodeMeasurements.node ?? {};
const nodeWasi = nodeMeasurements.wasi ?? {};
const browser = browserMeasurements?.browser ?? null;
const browserWasi = browserMeasurements?.wasi ?? null;
const ic = icMeasurements ?? null;

const evidence = {
  status: notMeasured.length === 0 ? "PASS" : "PASS (partial: NOT MEASURED entries listed)",
  generatedAt: new Date().toISOString(),
  profile,
  target: "groth16-bls12381 T10/H3 PRF cross-runtime",
  t01Kat: {
    node: nodeT01,
    chromiumWorker: browserT01,
  },
  fixture: {
    path: fixturePath,
    sha256: sha256(fixtureText),
    circuitBytes: circuit.length,
    circuitSha256: sha256(circuit),
    proofBytes: proof.length,
    proofSha256: sha256(proof),
    publicInputs: inputs.length / 32,
    publicInputBytes: inputs.length,
    witnessBytes: witness.length,
    estimatedConstraints: Number(fixtureField(fixtureText, "ESTIMATED_CONSTRAINTS")),
    profileLine: profile,
    note: "Fixed-seed development fixture. WITNESS is test-only and not a secret.",
  },
  artifacts: {
    provingKeyBytes: statBytes("proving-key.bin"),
    verifyingKeyBytes: statBytes("verifying-key.bin"),
    circuitBytes: statBytes("circuit.bin"),
    proofBytes: statBytes("proof.bin"),
    publicInputBytes: statBytes("public-inputs.bin"),
    witnessBytes: statBytes("witness.bin"),
    proofEnvelope: "RCG16B2P v2 profile 2, 276 bytes",
    verifyingKeyEnvelope: "RCG16B2V v2 profile 2",
    provingKeyEnvelope: "RCG16B2K v2 profile 2",
  },
  wasm: {
    browserProverWasmBytes: wasmBytes(
      wasmPath("wasm32-unknown-unknown", "groth16_bls12381_browser.wasm"),
    ),
    wasiVerifierWasmBytes: wasmBytes(
      wasmPath("wasm32-wasip1", "groth16_bls12381_verify_stdin.wasm"),
    ),
    icCanisterWasmBytes: wasmBytes(
      wasmPath("wasm32-unknown-unknown", "groth16_bls12381_ic_verifier.wasm"),
    ),
  },
  node: {
    status: "PASS",
    proveMs: node.ms,
    processPeakRssKiB: node.processPeakRssKiB,
    wasmLinearMemoryHighWaterBytes: node.wasmLinearMemoryHighWaterBytes,
    profile: node.profile,
    codecVersion: node.codecVersion,
    proofBytes: node.proofBytes,
    t01Kat: nodeT01,
    cache: {
      prepareMs: node.prepareMs,
      secondPrepareMs: node.secondPrepareMs,
      firstProveMs: node.firstProveMs,
      cachedProveMs: node.cachedProveMs,
      keyBytes: node.keyBytes,
      preparedBytes: node.preparedBytes,
      preparedCount: node.preparedCount,
      preparedCountAfterClear: node.preparedCountAfterClear,
      preparedBytesAfterClear: node.preparedBytesAfterClear,
      proofsDiffer: node.proofsDiffer,
      rejectsThirdPrepare: node.rejectsThirdPrepare,
      rejectsDoubleRelease: node.rejectsDoubleRelease,
      rejectsReleasedHandle: node.rejectsReleasedHandle,
      rejectsZeroHandle: node.rejectsZeroHandle,
      rejectsUnknownHandle: node.rejectsUnknownHandle,
      rejectsClearedHandle: node.rejectsClearedHandle,
      rejectsReleaseAfterClear: node.rejectsReleaseAfterClear,
    },
    wasiVerify: {
      proofVerified: nodeWasi.proofVerifies === true,
      tamperedRejected: nodeWasi.tamperedRejected === true,
      wrongPublicInputRejected: nodeWasi.wrongInputRejected === true,
      committedFixtureVerified: nodeWasi.committedFixtureVerifies === true,
      verifyMs: nodeWasi.ms,
      verifierWasmLinearMemoryHighWaterBytes:
        nodeWasi.wasmLinearMemoryHighWaterBytes,
    },
  },
  chromiumWorker: browser
    ? {
        status: "PASS",
        browserVersion: browserMeasurements.browserVersion,
        t01Kat: browserT01,
        proveMs: browser.proveMs,
        secondProveMs: browser.secondProveMs,
        prepareMs: browser.prepareMs,
        firstProveMs: browser.firstProveMs,
        cachedProveMs: browser.cachedProveMs,
        keyBytes: browser.keyBytes,
        preparedCount: browser.preparedCount,
        preparedBytes: browser.preparedBytes,
        preparedCountAfterPrepare: browser.preparedCountAfterPrepare,
        preparedBytesAfterPrepare: browser.preparedBytesAfterPrepare,
        wasmLinearMemoryHighWaterBytes: browser.wasmLinearMemoryHighWaterBytes,
        inWorker: browser.inWorker,
        crossOriginIsolated: browser.crossOriginIsolated,
        sharedArrayBufferAvailable: browser.sharedArrayBufferAvailable,
        proofsDiffer: browser.proofsDiffer,
        rejectsBadWitness: browser.rejectsBadWitness,
        rejectsEntropyFailure: browser.rejectsEntropyFailure,
        rejectsDoubleRelease: browser.rejectsDoubleRelease,
        rejectsReleasedHandle: browser.rejectsReleasedHandle,
        rejectsZeroHandle: browser.rejectsZeroHandle,
        rejectsUnknownHandle: browser.rejectsUnknownHandle,
        witnessZeroized: browser.witnessZeroized,
        wasiVerify: {
          browserProofVerified: browserWasi?.browserProofVerifies === true,
          committedFixtureVerified: browserWasi?.committedFixtureVerifies === true,
          tamperedRejected: browserWasi?.tamperedRejected === true,
          verifyMs: browserWasi?.ms,
          verifierWasmLinearMemoryHighWaterBytes:
            browserWasi?.wasmLinearMemoryHighWaterBytes,
        },
      }
    : { status: "NOT MEASURED", reason: notMeasuredLine("browser Worker smoke") },
  ic: ic
    ? {
        status: "PASS",
        runtime: ic.runtime,
        verifierInstructions: ic.verifierInstructions,
        updateCyclesDebited: ic.updateCyclesDebited,
        wasmLinearMemoryHighWaterBytes: ic.wasmLinearMemoryHighWaterBytes,
        malformedRejected: ic.malformedRejected,
        tamperedRejected: ic.tamperedRejected,
      }
    : { status: "NOT MEASURED", reason: notMeasuredLine("ICP canister smoke") },
  notMeasured,
  caveats: [
    "Experimental Groth16/BLS12-381 profile with a fixed-seed development fixture; not a ceremony, audit, or production approval.",
    "WASM firstProveMs is measured after prepare; prepareMs and cachedProveMs are recorded separately so the decode cost is not hidden.",
    "Node WASM timings are not browser timings; the Chromium Worker entry is separate and never inferred from Node.",
    "WASI verification is not an ICP instruction/cycle measurement; ICP instructions come only from local PocketIC.",
    "Single machine and unrecorded hardware; values are not a portable performance guarantee.",
    "T10 is a synthetic composite; it does not provide ownership, ledger, or nullifier semantics.",
  ],
};

fs.writeFileSync(reportPath, `${JSON.stringify(evidence, null, 2)}\n`);
console.log(
  JSON.stringify({
    status: evidence.status,
    profile,
    proofBytes: evidence.fixture.proofBytes,
    publicInputs: evidence.fixture.publicInputs,
    provingKeyBytes: evidence.artifacts.provingKeyBytes,
    verifyingKeyBytes: evidence.artifacts.verifyingKeyBytes,
    nodeProveMs: evidence.node.proveMs,
    nodePrepareMs: evidence.node.cache.prepareMs,
    nodeFirstProveMs: evidence.node.cache.firstProveMs,
    nodeCachedProveMs: evidence.node.cache.cachedProveMs,
    nodePreparedBytes: evidence.node.cache.preparedBytes,
    nodeWasiVerifyMs: evidence.node.wasiVerify.verifyMs,
    nodeMemoryBytes: evidence.node.wasmLinearMemoryHighWaterBytes,
    chromiumWorker: evidence.chromiumWorker.status,
    chromiumProveMs: evidence.chromiumWorker.proveMs ?? null,
    chromiumPrepareMs: evidence.chromiumWorker.prepareMs ?? null,
    chromiumFirstProveMs: evidence.chromiumWorker.firstProveMs ?? null,
    chromiumCachedProveMs: evidence.chromiumWorker.cachedProveMs ?? null,
    chromiumMemoryBytes:
      evidence.chromiumWorker.wasmLinearMemoryHighWaterBytes ?? null,
    ic: evidence.ic.status,
    icInstructions: evidence.ic.verifierInstructions ?? null,
    icMemoryBytes: evidence.ic.wasmLinearMemoryHighWaterBytes ?? null,
    notMeasured,
    report: reportPath,
  }),
);
NODE

echo "T10/H3 PRF cross-runtime evidence: $report"

# 4. Cross-runtime verification matrix: 3 proof sources (fixture, Node WASM,
#    Chromium Worker) x 3 verifier runtimes (native, WASI, PocketIC). The
#    existing pipeline above is unchanged; this adds the combo evidence and
#    per-runtime tampered-proof / wrong-public-input rejection checks.
cargo_target_dir="${CARGO_TARGET_DIR:-$repo_root/rustcrypto-ffi/target}"
mkdir -p "$cargo_target_dir"
export CARGO_TARGET_DIR="$(cd "$cargo_target_dir" && pwd)"

wasi_verifier="$CARGO_TARGET_DIR/wasm32-wasip1/release/groth16_bls12381_verify_stdin.wasm"
ic_verifier="$CARGO_TARGET_DIR/wasm32-unknown-unknown/release/groth16_bls12381_ic_verifier.wasm"
native_verifier="$CARGO_TARGET_DIR/release/groth16_bls12381_verify_stdin"
matrix_report="$work_dir/cross-runtime-matrix.json"

for required in "$wasi_verifier" "$ic_verifier" "$artifacts/verifying-key.bin"; do
  if [[ ! -s "$required" ]]; then
    echo "FAIL: matrix prerequisite is missing: $required" >&2
    exit 1
  fi
done

echo "Building native verify-only binary for the matrix..."
GROTH16_BLS12381_APPROVED_VK="$artifacts/verifying-key.bin" \
  run_with_timeout "$child_timeout" cargo build --locked --release \
  --manifest-path "$repo_root/examples/groth16-bls12381-ic-verifier/Cargo.toml" \
  --bin groth16_bls12381_verify_stdin
if [[ ! -x "$native_verifier" ]]; then
  echo "FAIL: native verifier was not built: $native_verifier" >&2
  exit 1
fi

matrix_args=(
  --artifacts "$artifacts"
  --fixture "$artifacts/fixture.hex"
  --native "$native_verifier"
  --wasi "$wasi_verifier"
  --report "$matrix_report"
)
if [[ -s "$ic_verifier" ]]; then
  matrix_args+=(--ic "$ic_verifier")
elif [[ "$strict" == "1" ]]; then
  echo "FAIL: matrix prerequisite is missing: $ic_verifier (PocketIC matrix is required)" >&2
  exit 1
fi

echo "Running cross-runtime verification matrix..."
run_with_timeout "$child_timeout" node "$repo_root/web/groth16-bls12381-prover/ic-matrix.cjs" "${matrix_args[@]}"
if [[ ! -s "$matrix_report" ]]; then
  echo "FAIL: matrix report was not written: $matrix_report" >&2
  exit 1
fi
validate_prf_outputs "$work_dir" "$mode_label"

echo "Cross-runtime matrix: $matrix_report"
echo "Web pipeline log: $log"
