#!/usr/bin/env bash
# Experimental Groth16/BLS12-381 web + WASI + ICP smoke for the canonical v2
# profile (`RCCIRB2` circuit, `RCG16B2K` proving key, `RCG16B2P` proof,
# `RCG16B2V` verifying key).
#
# This is the canonical-profile companion to ci/test_groth16_web.sh. It does
# not replace or modify the legacy Groth16/BN254 script or adapter. Deleted
# revision-1 data (`RCCIRB1`, `RCG16B1*`, codec version 1) is rejected
# fail-closed; this script assumes and checks the v2 profile only.
#
# Requirements:
#   - wasm-bindgen-cli 0.2.129
#   - Node >= 22
#   - wasm32-unknown-unknown and wasm32-wasip1 targets
#   - Playwright/Chromium for the Browser Worker smoke (required by default)
#   - @dfinity/pic for the local PocketIC smoke (required by default)
#
# Missing build artifacts are fatal (fail closed). Fail-closed policy (S10c
# T-A01): the Node WASM prove/verify + WASI verification, the real Chromium
# module Worker, the local PocketIC canister, the T01 KATs, the
# tamper/wrong-input rejections and every required report field are mandatory.
# A failed child, a missing/false/unknown report or a timeout exits non-zero.
# `BLS12381_WEB_ALLOW_OPTIONAL=1` is the explicit local-development mode that
# turns an unavailable browser or PocketIC into `NOT MEASURED`; it never turns a
# failed child or a missing/false report into PASS. Required node/wasi results
# stay mandatory in both modes.
#
# Environment:
#   BLS12381_FIXTURE        fixture path (default:
#                           tests/fixtures/groth16_bls12381_v1.hex)
#   BLS12381_WEB_ARTIFACTS  artifact directory (default: mktemp -d)
#   BLS12381_WEB_ALLOW_OPTIONAL  1 = local development, unavailable optional
#                           runtimes may be NOT MEASURED (default 0 = strict)
#   BLS12381_CHILD_TIMEOUT_SEC   optional per-child wall-clock limit
#                           (0/empty = no shell-level limit)
#   CARGO_TARGET_DIR        forwarded cargo target directory
#   CI_STRICT_GATE_CONTRACT_ONLY
#                           TEST ONLY: validate an existing artifact directory
#                           instead of running the pipeline. Never set in CI.
set -euo pipefail

repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"

allow_optional="${BLS12381_WEB_ALLOW_OPTIONAL:-0}"
case "$allow_optional" in
  0) strict=1 ;;
  1) strict=0 ;;
  *)
    echo "invalid BLS12381_WEB_ALLOW_OPTIONAL=$allow_optional (expected 0 or 1)" >&2
    exit 2
    ;;
esac
mode_label="strict"
[[ "$strict" == "1" ]] || mode_label="non-strict"

child_timeout="${BLS12381_CHILD_TIMEOUT_SEC:-0}"
[[ "$child_timeout" =~ ^[0-9]+$ ]] || {
  echo "invalid BLS12381_CHILD_TIMEOUT_SEC=$child_timeout" >&2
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

validate_web_outputs() {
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
const requireKat = (kat, label) => {
  if (!kat) {
    errors.push(`${label} is missing`);
    return;
  }
  requireTrue(kat.matches, `${label}.matches`);
  if (kat.cases !== 7) errors.push(`${label}.cases != 7 (${kat.cases})`);
  if (!kat.poseidon) errors.push(`${label}.poseidon is missing`);
  else {
    requireTrue(kat.poseidon.matches, `${label}.poseidon.matches`);
    if (kat.poseidon.cases !== 3) errors.push(`${label}.poseidon.cases != 3 (${kat.poseidon.cases})`);
  }
  if (!kat.merkle) errors.push(`${label}.merkle is missing`);
  else requireTrue(kat.merkle.matches, `${label}.merkle.matches`);
};

const node = readJson("node-measurements.json", "required report");
if (node) {
  if (!node.node || typeof node.node !== "object") errors.push("node-measurements.json.node is missing");
  requirePositive(node.node?.proofBytes, "node-measurements.json.node.proofBytes");
  requireKat(node.node?.t01Kat, "node-measurements.json.node.t01Kat");
  const wasi = node.wasi ?? {};
  requireTrue(wasi.proofVerifies, "node-measurements.json.wasi.proofVerifies");
  requireTrue(wasi.tamperedRejected, "node-measurements.json.wasi.tamperedRejected");
  requireTrue(wasi.wrongInputRejected, "node-measurements.json.wasi.wrongInputRejected");
  requireTrue(wasi.committedFixtureVerifies, "node-measurements.json.wasi.committedFixtureVerifies");
  const cache = node.wasmCache ?? {};
  for (const key of [
    "proofsDiffer", "rejectsThirdPrepare", "rejectsDoubleRelease", "rejectsReleasedHandle",
    "rejectsZeroHandle", "rejectsUnknownHandle", "rejectsClearedHandle", "rejectsReleaseAfterClear",
  ]) {
    requireTrue(cache[key], `node-measurements.json.wasmCache.${key}`);
  }
}

const browserFile = path.join(dir, "browser-measurements.json");
if (!fs.existsSync(browserFile)) {
  if (strict) errors.push(`required report: ${browserFile} (missing; Chromium Worker is required)`);
} else {
  const browser = readJson("browser-measurements.json", "required report");
  if (browser) {
    const worker = browser.browser ?? {};
    requireTrue(worker.inWorker, "browser-measurements.json.browser.inWorker");
    requireTrue(worker.witnessZeroized, "browser-measurements.json.browser.witnessZeroized");
    requireTrue(worker.rejectsBadWitness, "browser-measurements.json.browser.rejectsBadWitness");
    requireTrue(worker.rejectsEntropyFailure, "browser-measurements.json.browser.rejectsEntropyFailure");
    requireTrue(worker.proofsDiffer, "browser-measurements.json.browser.proofsDiffer");
    if (worker.preparedCount !== 0) {
      errors.push(`browser-measurements.json.browser.preparedCount != 0 (${worker.preparedCount})`);
    }
    if (worker.preparedBytes !== 0) {
      errors.push(`browser-measurements.json.browser.preparedBytes != 0 (${worker.preparedBytes})`);
    }
    requireKat(browser.t01Kat, "browser-measurements.json.t01Kat");
    requireTrue(browser.wasi?.browserProofVerifies, "browser-measurements.json.wasi.browserProofVerifies");
    requireTrue(browser.wasi?.committedFixtureVerifies, "browser-measurements.json.wasi.committedFixtureVerifies");
    requireTrue(browser.wasi?.tamperedRejected, "browser-measurements.json.wasi.tamperedRejected");
  }
}

const icFile = path.join(dir, "ic-measurements.json");
if (!fs.existsSync(icFile)) {
  if (strict) errors.push(`required report: ${icFile} (missing; PocketIC is required)`);
} else {
  const ic = readJson("ic-measurements.json", "required report");
  if (ic) {
    requireTrue(ic.validProofVerified, "ic-measurements.json.validProofVerified");
    requireTrue(ic.malformedRejected, "ic-measurements.json.malformedRejected");
    requireTrue(ic.tamperedRejected, "ic-measurements.json.tamperedRejected");
    requireTrue(ic.wrongPublicInputRejected, "ic-measurements.json.wrongPublicInputRejected");
    const instructions = Number(ic.verifierInstructions);
    if (!(Number.isFinite(instructions) && instructions > 0)) {
      errors.push(`ic-measurements.json.verifierInstructions is not positive (${ic.verifierInstructions})`);
    }
  }
}

if (errors.length > 0) {
  console.error(`strict gate: FAIL (${mode})`);
  for (const error of errors) console.error(`  - ${error}`);
  process.exit(1);
}
console.log(`strict gate: PASS (${mode}; Node/WASI + Worker + PocketIC reports validated)`);
NODE
}

contract_dir="${CI_STRICT_GATE_CONTRACT_ONLY:-}"
if [[ -n "$contract_dir" ]]; then
  contract_dir="$(cd "$contract_dir" && pwd)"
  validate_web_outputs "$contract_dir" "$mode_label"
  exit $?
fi

artifacts="${BLS12381_WEB_ARTIFACTS:-$(mktemp -d)}"
mkdir -p "$artifacts"
artifacts="$(cd "$artifacts" && pwd)"
fixture="${BLS12381_FIXTURE:-$repo_root/tests/fixtures/groth16_bls12381_v1.hex}"
echo "Experimental Groth16/BLS12-381 artifacts: $artifacts"
echo "Experimental Groth16/BLS12-381 fixture: $fixture"
echo "NOT PRODUCTION: development fixed-seed fixture and local PocketIC only."

if [[ ! -s "$fixture" ]]; then
  echo "missing fixture: $fixture" >&2
  exit 1
fi
cp "$fixture" "$artifacts/fixture.hex"

cd "$repo_root/rustcrypto-ffi"
cargo_target_dir="${CARGO_TARGET_DIR:-$repo_root/rustcrypto-ffi/target}"
mkdir -p "$cargo_target_dir"
export CARGO_TARGET_DIR="$(cd "$cargo_target_dir" && pwd)"

if [[ "${ZKP_RUST_WASM_TARGETS_INSTALLED:-0}" != "1" ]]; then
  rustup target add wasm32-unknown-unknown wasm32-wasip1
fi

require_file() {
  if [[ ! -s "$1" ]]; then
    echo "missing artifact: $1" >&2
    exit 1
  fi
}

# 1. Fixture selection. BLS12381_FIXTURE may point at another canonical v2
#    fixture (for example the T10/H3 PRF composite generated by
#    ci/test_groth16_bls12381_prf_web.sh). The default is the committed square
#    fixture. v1 profile labels and non-RCCIRB2 circuits are rejected instead of
#    being silently re-labelled.
require_file "$artifacts/fixture.hex"
profile="$(sed -n 's/^PROFILE=//p' "$artifacts/fixture.hex")"
case "$profile" in
  groth16-bls12381-rccirb2-rcg16b2 | rccirb2-h3-poseidon-keyed-sponge-prf) ;;
  *)
    echo "fixture does not carry a supported v2 PROFILE= line (v1 data is rejected)" >&2
    exit 1
    ;;
esac
grep -q '^CIRCUIT=52434349524232' "$artifacts/fixture.hex" || {
  echo "fixture CIRCUIT does not start with the RCCIRB2 magic (v1 data is rejected)" >&2
  exit 1
}

# 2. Materialize fixture bytes and regenerate the test-only proving key. The
#    helper asserts that the regenerated VK matches the committed fixture VK.
run_with_timeout "$child_timeout" cargo run --locked --release \
  --manifest-path ../web/groth16-bls12381-prover/Cargo.toml \
  --example fixture_keygen -- "$artifacts/fixture.hex" "$artifacts"
for name in circuit.bin proving-key.bin verifying-key.bin proof.bin public-inputs.bin; do
  require_file "$artifacts/$name"
done

# 3. WASI verify-only binary, with the fixture VK pinned at build time.
GROTH16_BLS12381_APPROVED_VK="$artifacts/verifying-key.bin" \
  run_with_timeout "$child_timeout" cargo build --locked --release \
  --manifest-path ../examples/groth16-bls12381-ic-verifier/Cargo.toml \
  --target wasm32-wasip1 --bin groth16_bls12381_verify_stdin
wasi_verifier="$CARGO_TARGET_DIR/wasm32-wasip1/release/groth16_bls12381_verify_stdin.wasm"
require_file "$wasi_verifier"

# 4. ICP canister (verify-only). Same pinned VK, no prover/setup root.
GROTH16_BLS12381_APPROVED_VK="$artifacts/verifying-key.bin" \
  run_with_timeout "$child_timeout" cargo build --locked --release \
  --manifest-path ../examples/groth16-bls12381-ic-verifier/Cargo.toml \
  --target wasm32-unknown-unknown --lib
ic_verifier="$CARGO_TARGET_DIR/wasm32-unknown-unknown/release/groth16_bls12381_ic_verifier.wasm"
require_file "$ic_verifier"

# 5. Browser/Node wasm prover + wasm-bindgen output.
run_with_timeout "$child_timeout" cargo build --locked --release \
  --manifest-path ../web/groth16-bls12381-prover/Cargo.toml \
  --target wasm32-unknown-unknown
run_with_timeout "$child_timeout" wasm-bindgen "$CARGO_TARGET_DIR/wasm32-unknown-unknown/release/groth16_bls12381_browser.wasm" \
  --target web --out-dir ../web/groth16-bls12381-prover/pkg
for name in groth16_bls12381_browser.js groth16_bls12381_browser_bg.wasm; do
  require_file "$repo_root/web/groth16-bls12381-prover/pkg/$name"
done

cd "$repo_root/web/groth16-bls12381-prover"

# 6. Node WASM smoke (no Playwright needed). node-smoke.cjs runs the
#    prepare -> prepared_prove x2 -> release/clear cache flow and verifies the
#    Node proof, the committed fixture proof and proof/input rejection with the
#    pinned WASI verifier.
run_with_timeout "$child_timeout" node node-smoke.cjs "$artifacts" "$wasi_verifier" "$artifacts/fixture.hex"

# 6b. Independent cache-contract check on the recorded Node measurements. This
#     fails the script instead of trusting that node-smoke.cjs asserted it.
node - "$artifacts/node-measurements.json" <<'NODE'
const fs = require("node:fs");
const file = process.argv[2];
const report = JSON.parse(fs.readFileSync(file, "utf8"));
const cache = report.wasmCache;
if (!cache) throw new Error("node-measurements.json has no wasmCache section");
const t01 = report.node && report.node.t01Kat;
if (!t01) throw new Error("node-measurements.json has no T01 KAT section");
const t01PrfExpected = [
  "2d760560a0179f6afb6c050cd4b7dfcf01e56eb7a388835356c2b6a62bf1c2b8",
  "5dc82f0e980a0381665b6c1d5757dc25f2b367f93aca5f4e70229c0d27ff1666",
  "671cc2ad1cc7b58d50cac0f79db4c8312c2e665aa809f15e53757c075060a6ef",
  "5085d7ca2c1e620672c2da442fd6c6b2181d660231c7ac75eebac0dd305a9048",
  "0033af1f4f5c2e69e546dedde5a8c5e46fe2939bbd438df19b206ee13e59a80e",
  "680a007072c8ac7ad00d5d35935be26a4702f60737347fca9da648ddf08cb321",
  "0106f5f58a687d47c68235834c3a46f843d253af0207f417409ad8e7db8d8e9b",
];
const t01PoseidonExpected = [
  "48fe0b1331196f6cdb33a7c6e5af61b76fd388e1ef1d3d418be5147f0e4613d4",
  "6d6f8106657f1f4d7babcbaf436a9d7669c04e726e5896d89317d9833e5fa9be",
  "552f67590dc235deab3edc5f6d3250a36580d241b01735290881d1902f017004",
];
const t01MerkleExpected =
  "7380346e644c7ac0783d8c80ce7bd2aa8697742d434e40db5966eb552faf78d6";
const requireTrue = (value, label) => {
  if (value !== true) throw new Error(`WASM cache check failed: ${label}`);
};
const requireEqual = (value, expected, label) => {
  if (value !== expected) throw new Error(`WASM cache check failed: ${label} (${value} != ${expected})`);
};
requireTrue(cache.proofsDiffer, "first and cached proofs differ");
requireTrue(cache.rejectsThirdPrepare, "third prepare rejected at MAX=2");
requireTrue(cache.rejectsDoubleRelease, "double release rejected");
requireTrue(cache.rejectsReleasedHandle, "released handle rejected");
requireTrue(cache.rejectsZeroHandle, "handle 0 rejected");
requireTrue(cache.rejectsUnknownHandle, "unknown handle rejected");
requireTrue(cache.rejectsClearedHandle, "cleared handle rejected");
requireTrue(cache.rejectsReleaseAfterClear, "release after clear rejected");
requireEqual(cache.preparedCount, 2, "two cached handles at the cap");
requireEqual(cache.preparedBytes, 2 * report.node.keyBytes, "prepared bytes accounting");
requireEqual(cache.preparedCountAfterClear, 0, "clear_prepared count");
requireEqual(cache.preparedBytesAfterClear, 0, "clear_prepared bytes");
requireEqual(cache.maxPreparedKeys, 2, "MAX_BROWSER_PREPARED_KEYS");
requireEqual(cache.maxPreparedBytes, 16 * 1024 * 1024, "MAX_BROWSER_PREPARED_BYTES");
if (!(cache.prepareMs > 0 && cache.firstProveMs > 0 && cache.cachedProveMs > 0)) {
  throw new Error("WASM cache timings were not recorded");
}
// T01 cross-runtime KAT: the WASM diagnostic export must reproduce the Rust
// native `prf_kat_cases` digest exactly (not a proof-verification substitute).
requireTrue(t01.matches, "T01 KAT digests match Rust native");
requireTrue(t01.rejectsShortHex, "T01 KAT rejects a short key");
requireTrue(t01.rejectsNonHex, "T01 KAT rejects a non-hex key");
requireTrue(t01.rejectsNonCanonical, "T01 KAT rejects a non-canonical key");
requireEqual(t01.cases, 7, "T01 KAT case count");
if (!Array.isArray(t01.wasm) || t01.wasm.length !== 7) {
  throw new Error("WASM cache check failed: T01 KAT did not record seven WASM digests");
}
t01.wasm.forEach((entry, index) => {
  if (!/^[0-9a-f]{64}$/.test(entry.digest)) {
    throw new Error(`WASM cache check failed: T01 KAT ${entry.label} is not 32-byte lowercase hex`);
  }
  if (entry.digest !== t01PrfExpected[index]) {
    throw new Error(`WASM cache check failed: T01 KAT ${entry.label} drifted from the Rust vector`);
  }
});
const t01Poseidon = t01.poseidon;
if (!t01Poseidon) throw new Error("WASM cache check failed: missing T01 Poseidon KAT");
requireTrue(t01Poseidon.matches, "T01 Poseidon KAT matches Rust native");
requireTrue(t01Poseidon.rejectsShortHex, "T01 Poseidon KAT rejects a short input");
requireTrue(t01Poseidon.rejectsNonCanonical, "T01 Poseidon KAT rejects a non-canonical input");
requireEqual(t01Poseidon.cases, 3, "T01 Poseidon KAT case count");
if (!Array.isArray(t01Poseidon.wasm) || t01Poseidon.wasm.length !== 3) {
  throw new Error("WASM cache check failed: T01 Poseidon KAT did not record three digests");
}
t01Poseidon.wasm.forEach((entry, index) => {
  if (entry.digest !== t01PoseidonExpected[index]) {
    throw new Error(`WASM cache check failed: T01 Poseidon ${entry.label} drifted from the Rust vector`);
  }
});
const t01Merkle = t01.merkle;
if (!t01Merkle) throw new Error("WASM cache check failed: missing T01 Merkle KAT");
requireTrue(t01Merkle.matches, "T01 Merkle root matches Rust native");
requireTrue(t01Merkle.rejectsShortSiblings, "T01 Merkle rejects a short sibling path");
requireTrue(t01Merkle.rejectsDirection2, "T01 Merkle rejects a direction byte 2");
requireTrue(t01Merkle.rejectsNonCanonicalSibling, "T01 Merkle rejects a non-canonical sibling");
requireEqual(t01Merkle.depth, 32, "T01 Merkle depth");
requireEqual(t01Merkle.siblingsCount, 32, "T01 Merkle sibling count");
requireEqual(t01Merkle.root, t01MerkleExpected, "T01 Merkle reference root");
console.log(JSON.stringify({
  wasmCache: {
    prepareMs: cache.prepareMs,
    firstProveMs: cache.firstProveMs,
    cachedProveMs: cache.cachedProveMs,
    preparedCount: cache.preparedCount,
    preparedBytes: cache.preparedBytes,
    proofsDiffer: cache.proofsDiffer,
    negatives: true,
  },
  t01Kat: t01,
}));
NODE

# 7. Optional browser Worker smoke. Install deps only when the caller has not
#    already provisioned them.
deps_ready=0
if [[ "${BLS12381_BROWSER_DEPS_INSTALLED:-0}" == "1" ]]; then
  deps_ready=1
elif [[ -d node_modules/playwright && -d node_modules/@dfinity/pic ]]; then
  deps_ready=1
else
  if [[ -f package-lock.json ]]; then
    npm_install=(npm ci --no-audit --no-fund)
  else
    npm_install=(npm install --no-audit --no-fund)
  fi
  if run_with_timeout "$child_timeout" "${npm_install[@]}"; then
    deps_ready=1
  elif [[ "$strict" == "1" ]]; then
    fail_required "prerequisite" "npm install failed and the Chromium Worker + PocketIC are required (use BLS12381_WEB_ALLOW_OPTIONAL=1 only for local development)"
  else
    echo "NOT MEASURED: browser/ICP smoke because npm install failed (no network or npm cache)." >&2
  fi
fi

browser_ready=0
if [[ "$deps_ready" == "1" ]] && node -e "require('playwright')" >/dev/null 2>&1; then
  if [[ "${BLS12381_BROWSER_DEPS_INSTALLED:-0}" != "1" ]]; then
    if ! run_with_timeout "$child_timeout" npx playwright install chromium; then
      if [[ "$strict" == "1" ]]; then
        fail_required "chrome" "Playwright Chromium install failed; the real module Worker is required (use BLS12381_WEB_ALLOW_OPTIONAL=1 only for local development)"
      fi
      echo "NOT MEASURED: browser Worker smoke because Playwright Chromium install failed." >&2
    else
      browser_ready=1
    fi
  else
    browser_ready=1
  fi
fi

if [[ "$browser_ready" == "1" ]]; then
  run_with_timeout "$child_timeout" node smoke.mjs "$artifacts" "$wasi_verifier" "$artifacts/browser-measurements.json"

  # 7b. Independent T01 KAT check on the recorded Chromium Worker result. The
  #     smoke asserts it too; this fails the script instead of trusting only
  #     the smoke's exit status.
  node - "$artifacts/browser-measurements.json" <<'NODE'
const fs = require("node:fs");
const report = JSON.parse(fs.readFileSync(process.argv[2], "utf8"));
const expected = [
  "2d760560a0179f6afb6c050cd4b7dfcf01e56eb7a388835356c2b6a62bf1c2b8",
  "5dc82f0e980a0381665b6c1d5757dc25f2b367f93aca5f4e70229c0d27ff1666",
  "671cc2ad1cc7b58d50cac0f79db4c8312c2e665aa809f15e53757c075060a6ef",
  "5085d7ca2c1e620672c2da442fd6c6b2181d660231c7ac75eebac0dd305a9048",
  "0033af1f4f5c2e69e546dedde5a8c5e46fe2939bbd438df19b206ee13e59a80e",
  "680a007072c8ac7ad00d5d35935be26a4702f60737347fca9da648ddf08cb321",
  "0106f5f58a687d47c68235834c3a46f843d253af0207f417409ad8e7db8d8e9b",
];
const poseidonExpected = [
  "48fe0b1331196f6cdb33a7c6e5af61b76fd388e1ef1d3d418be5147f0e4613d4",
  "6d6f8106657f1f4d7babcbaf436a9d7669c04e726e5896d89317d9833e5fa9be",
  "552f67590dc235deab3edc5f6d3250a36580d241b01735290881d1902f017004",
];
const merkleExpected =
  "7380346e644c7ac0783d8c80ce7bd2aa8697742d434e40db5966eb552faf78d6";
const kat = report.t01Kat;
if (!kat) throw new Error("browser-measurements.json has no T01 KAT section");
if (kat.matches !== true) throw new Error("Chromium Worker T01 KAT did not match");
if (kat.cases !== 7) throw new Error(`Chromium Worker T01 KAT cases ${kat.cases} != 7`);
if (kat.inWorker !== true) throw new Error("T01 KAT did not run in the Chromium Worker");
const digests = Array.isArray(kat.wasm) ? kat.wasm.map(entry => entry.digest) : [];
if (digests.length !== 7 || digests.some((digest, index) => digest !== expected[index])) {
  throw new Error(`Chromium Worker T01 KAT digests drifted: ${JSON.stringify(digests)}`);
}
if (!kat.poseidon || kat.poseidon.matches !== true || kat.poseidon.cases !== 3) {
  throw new Error("Chromium Worker T01 Poseidon KAT did not match three cases");
}
const poseidonDigests = Array.isArray(kat.poseidon.wasm)
  ? kat.poseidon.wasm.map(entry => entry.digest)
  : [];
if (
  poseidonDigests.length !== 3 ||
  poseidonDigests.some((digest, index) => digest !== poseidonExpected[index])
) {
  throw new Error(`Chromium Worker T01 Poseidon digests drifted: ${JSON.stringify(poseidonDigests)}`);
}
if (!kat.merkle || kat.merkle.matches !== true || kat.merkle.root !== merkleExpected) {
  throw new Error(`Chromium Worker T01 Merkle root drifted: ${JSON.stringify(kat.merkle)}`);
}
console.log(JSON.stringify({ t01Kat: kat }));
NODE
elif [[ "$strict" == "1" ]]; then
  fail_required "chrome" "Playwright/Chromium is unavailable; the real module Worker is required (use BLS12381_WEB_ALLOW_OPTIONAL=1 only for local development)"
else
  echo "NOT MEASURED: browser Worker smoke. Reason: Playwright/Chromium unavailable or BLS12381_BROWSER_DEPS_INSTALLED was not provisioned. Node WASM smoke above is not a browser run." >&2
fi

# 8. Optional local PocketIC smoke.
if [[ "$deps_ready" == "1" ]] && node -e "require('@dfinity/pic')" >/dev/null 2>&1; then
  run_with_timeout "$child_timeout" node ic-smoke.cjs "$artifacts" "$ic_verifier"
elif [[ "$strict" == "1" ]]; then
  fail_required "icp" "@dfinity/pic is unavailable; the local PocketIC canister smoke is required (use BLS12381_WEB_ALLOW_OPTIONAL=1 only for local development)"
else
  echo "NOT MEASURED: ICP canister smoke. Reason: @dfinity/pic is unavailable. The canister was built but not executed." >&2
fi

validate_web_outputs "$artifacts" "$mode_label"
echo "Development artifacts and measurements: $artifacts"
