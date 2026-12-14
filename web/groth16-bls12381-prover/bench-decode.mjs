// Profiling harness for the experimental Groth16/BLS12-381 browser prepared-key
// cache (R10).
//
// It drives the **existing** wasm-bindgen adapter in `pkg/` exactly as the
// browser Worker / Node smoke scripts do. No exported API, cap, validation or
// wire semantics are changed or relaxed; the harness only observes them.
//
// Per fresh WASM module instance (= one child Node process = one Worker-like
// module lifetime) it records:
//   1. `prepare` once (checked PK decode) -> u32 handle,
//   2. `prepared_prove` twice with that handle (first / cached),
//   3. `prepared_count` / `prepared_bytes` / `prepared_memory_bytes` /
//      `prepared_memory_limit` around every step,
//   4. `process.memoryUsage()` (rss / heapUsed / external / arrayBuffers) and
//      the WASM linear memory size at each step,
//   5. the JS -> WASM input copy volume implied by the existing signatures
//      (`circuit` / `key` / `public_inputs` / `witness` bytes; no copy elision
//      is implemented by the adapter),
//   6. the existing negative contract: third `prepare` rejected at the handle
//      cap, double release rejected, released handle rejected, `handle = 0` and
//      unknown handles rejected, `clear_prepared` then old handle rejected and
//      `prepared_memory_bytes()` back to 0 with no in-flight proof.
//
// A fresh child process per sample gives an independent WASM instance and an
// independent `maxRSS`; the parent only aggregates. Statistics are descriptive:
// `samples`, `min`, `p50` (median of the sample set), `max`. This is not a
// statistical benchmark (no warmup distribution, single machine).
//
// Usage:
//   node bench-decode.mjs                       # square fixture, 3 runs
//   node bench-decode.mjs --runs 3              # explicit sample count
//   node bench-decode.mjs --fixture <sq.hex> --artifacts <dir>
//   BLS12381_T10_FIXTURE=<t10.hex> node bench-decode.mjs \
//     --t10-artifacts <dir>
//
// Missing artifacts (`circuit.bin`, `proving-key.bin`, `witness.bin`,
// `public-inputs.bin`) are generated with the same test-only helper CI uses:
//   cargo run --locked --release --manifest-path web/groth16-bls12381-prover/Cargo.toml \
//     --example fixture_keygen -- <fixture.hex> <artifact-dir>
// The T10/H3 PRF fixture itself is never generated here (it is the slower
// fixed-seed composite); point `BLS12381_T10_FIXTURE` / `--t10-fixture` at one
// produced by `ci/test_groth16_bls12381_prf_web.sh`. If absent, only the square
// fixture is measured and the report says `T10: NOT MEASURED`.
//
// Output: exactly one JSON line on stdout; a human-readable summary on stderr.
// Exit: 0 = PASS, 1 = assertion/measurement failure.
import { spawnSync } from "node:child_process";
import { createHash } from "node:crypto";
import { existsSync, mkdirSync, readFileSync, statSync } from "node:fs";
import { cpus, platform, arch, tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { performance } from "node:perf_hooks";
import { fileURLToPath } from "node:url";

const webDir = fileURLToPath(new URL(".", import.meta.url));
const repoRoot = resolve(webDir, "..", "..");
const pkgDir = join(webDir, "pkg");
const pkgJs = join(pkgDir, "groth16_bls12381_browser.js");
const pkgWasm = join(pkgDir, "groth16_bls12381_browser_bg.wasm");
const PROOF_LEN = 276;
const BODY_LEN = 192;
const SQUARE_FIXTURE = join(repoRoot, "tests", "fixtures", "groth16_bls12381_v1.hex");
const SUPPORTED_PROFILES = new Set([
  "groth16-bls12381-rccirb2-rcg16b2",
  "rccirb2-h3-poseidon-keyed-sponge-prf",
]);
const ARTIFACT_FILES = [
  "circuit.bin",
  "proving-key.bin",
  "verifying-key.bin",
  "witness.bin",
  "public-inputs.bin",
];

function sha256(buffer) {
  return createHash("sha256").update(buffer).digest("hex");
}

function median(values) {
  const sorted = [...values].sort((a, b) => a - b);
  const middle = Math.floor(sorted.length / 2);
  return sorted.length % 2 === 0
    ? (sorted[middle - 1] + sorted[middle]) / 2
    : sorted[middle];
}

function summarize(values) {
  const finite = values.map(Number);
  for (const value of finite) {
    if (!Number.isFinite(value)) throw new Error(`non-finite sample: ${value}`);
  }
  return {
    samples: finite.length,
    min: Math.min(...finite),
    p50: median(finite),
    max: Math.max(...finite),
    values: finite,
  };
}

function fixtureField(text, key) {
  const prefix = `${key}=`;
  const line = text.split("\n").find(candidate => candidate.startsWith(prefix));
  if (!line) throw new Error(`fixture is missing ${key}=`);
  return line.slice(prefix.length);
}

function decodeHex(text) {
  if (text.length % 2 !== 0 || !/^[0-9a-fA-F]*$/.test(text)) throw new Error("invalid fixture hex");
  return Buffer.from(text, "hex");
}

// Minimal custom-section walker for the wasm `target_features` section. This
// records what the existing build actually declares (e.g. no `simd128`, no
// `threads` / `atomics` / `shared-memory`); it does not change the build.
function readTargetFeatures(bytes) {
  const features = [];
  let off = 8; // magic + version
  const readU32 = () => {
    let value = 0;
    let shift = 0;
    for (;;) {
      const byte = bytes[off++];
      value |= (byte & 0x7f) << shift;
      if ((byte & 0x80) === 0) return value >>> 0;
      shift += 7;
      if (shift > 28) throw new Error("malformed LEB128 in wasm section");
    }
  };
  while (off < bytes.length) {
    const id = bytes[off++];
    const size = readU32();
    const end = off + size;
    if (end > bytes.length) throw new Error("truncated wasm section");
    if (id === 0) {
      const nameLen = readU32();
      const name = bytes.subarray(off, off + nameLen).toString("latin1");
      off += nameLen;
      if (name === "target_features") {
        const count = readU32();
        for (let index = 0; index < count; index += 1) {
          const prefix = String.fromCharCode(bytes[off++]);
          const len = readU32();
          const feature = bytes.subarray(off, off + len).toString("latin1");
          off += len;
          features.push({ prefix, feature });
        }
      }
    }
    off = end;
  }
  return features;
}

function targetFeatureReport(features) {
  const names = features.map(entry => entry.feature);
  return {
    declared: names,
    simd128: names.includes("simd128"),
    threads: names.includes("threads"),
    atomics: names.includes("atomics"),
    sharedMemory: names.includes("shared-memory"),
  };
}

function checkProof(proof) {
  if (proof.length !== PROOF_LEN) throw new Error(`proof length ${proof.length} != ${PROOF_LEN}`);
  if (Buffer.from(proof.subarray(0, 8)).toString("ascii") !== "RCG16B2P") {
    throw new Error("bad proof magic");
  }
  const view = new DataView(proof.buffer, proof.byteOffset, proof.byteLength);
  if (view.getUint32(8, false) !== 2) throw new Error("bad proof codec version");
  if (view.getUint32(12, false) !== 2) throw new Error("bad proof profile id");
  if (view.getUint32(80, false) !== BODY_LEN) throw new Error("bad proof body length");
}

function expectError(label, fn) {
  try {
    fn();
  } catch {
    return true;
  }
  throw new Error(`${label} was accepted`);
}

// ---------------------------------------------------------------------------
// Single-sample mode: one fresh WASM module instance per child process.
// ---------------------------------------------------------------------------
async function runSingle({ fixturePath, artifactDir, label, proveRuns }) {
  if (!existsSync(pkgJs) || !existsSync(pkgWasm)) {
    throw new Error(
      `missing wasm-bindgen output under ${pkgDir}; build it with the steps in ci/test_groth16_bls12381_web.sh`,
    );
  }
  const fixture = readFileSync(fixturePath, "utf8");
  const profile = fixtureField(fixture, "PROFILE");
  if (!SUPPORTED_PROFILES.has(profile)) {
    throw new Error(`unsupported fixture profile: ${profile}`);
  }
  const circuit = readFileSync(join(artifactDir, "circuit.bin"));
  const key = readFileSync(join(artifactDir, "proving-key.bin"));
  const vk = readFileSync(join(artifactDir, "verifying-key.bin"));
  const witness = readFileSync(join(artifactDir, "witness.bin"));
  const inputs = readFileSync(join(artifactDir, "public-inputs.bin"));
  const fixtureCircuit = decodeHex(fixtureField(fixture, "CIRCUIT"));
  if (!circuit.equals(fixtureCircuit)) {
    throw new Error("artifact circuit.bin does not match the fixture CIRCUIT");
  }
  const fixtureVk = decodeHex(fixtureField(fixture, "VK"));
  if (!vk.equals(fixtureVk)) {
    throw new Error("artifact verifying-key.bin does not match the fixture VK");
  }
  if (witness.length === 0 || witness.length % 32 !== 0) {
    throw new Error(`witness.bin length ${witness.length} is not a non-empty multiple of 32`);
  }
  if (inputs.length === 0 || inputs.length % 32 !== 0) {
    throw new Error("public-inputs.bin is not a non-empty multiple of 32 bytes");
  }

  const module = await import(pkgJs);
  const wasmBytes = readFileSync(pkgWasm);
  const initStart = performance.now();
  const wasm = await module.default({ module_or_path: wasmBytes });
  const wasmInitMs = performance.now() - initStart;
  if (module.profile_id() !== 2 || module.codec_version() !== 2) {
    throw new Error("unexpected profile/codec id");
  }
  if (typeof module.verify !== "function") {
    throw new Error("pkg wasm is missing the cryptographic verify export");
  }

  const limitBytes = module.prepared_memory_limit();
  if (limitBytes !== 64 * 1024 * 1024) {
    throw new Error(`unexpected prepared memory limit ${limitBytes}`);
  }

  const phases = [];
  function phase(name) {
    const usage = process.memoryUsage();
    phases.push({
      phase: name,
      rss: usage.rss,
      heapTotal: usage.heapTotal,
      heapUsed: usage.heapUsed,
      external: usage.external,
      arrayBuffers: usage.arrayBuffers,
      wasmLinearMemoryBytes: wasm.memory.buffer.byteLength,
      preparedCount: module.prepared_count(),
      preparedBytes: module.prepared_bytes(),
      preparedMemoryBytes: module.prepared_memory_bytes(),
    });
  }
  function lastPhase() {
    return phases[phases.length - 1];
  }

  phase("after-instantiate");
  if (module.prepared_count() !== 0 || module.prepared_bytes() !== 0) {
    throw new Error("fresh WASM module already had cached prepared keys");
  }
  if (module.prepared_memory_bytes() !== 0) {
    throw new Error("fresh WASM module already charged prepared memory");
  }

  const prepareStart = performance.now();
  const handle = module.prepare(circuit, key);
  const prepareMs = performance.now() - prepareStart;
  if (!Number.isInteger(handle) || handle <= 0 || handle > 0xffffffff) {
    throw new Error(`invalid prepared handle: ${handle}`);
  }
  phase("after-prepare");
  const memoryEstimate1 = module.prepared_memory_bytes();
  if (module.prepared_count() !== 1) throw new Error("prepare did not cache one handle");
  if (module.prepared_bytes() !== key.length) {
    throw new Error(`prepared_bytes ${module.prepared_bytes()} != ${key.length}`);
  }
  if (!(memoryEstimate1 > 0 && memoryEstimate1 <= limitBytes)) {
    throw new Error(`prepared_memory_bytes ${memoryEstimate1} outside (0, ${limitBytes}]`);
  }

  const secondStart = performance.now();
  const secondHandle = module.prepare(circuit, key);
  const secondPrepareMs = performance.now() - secondStart;
  phase("after-second-prepare");
  const memoryEstimate2 = module.prepared_memory_bytes();
  if (secondHandle === handle) throw new Error("prepared handles were reused");
  if (module.prepared_count() !== 2) throw new Error("two prepares did not cache two handles");
  if (module.prepared_bytes() !== key.length * 2) {
    throw new Error(`prepared_bytes ${module.prepared_bytes()} != ${key.length * 2}`);
  }
  if (memoryEstimate2 !== memoryEstimate1 * 2) {
    throw new Error(
      `prepared_memory_bytes ${memoryEstimate2} != 2 * ${memoryEstimate1} for the same key`,
    );
  }

  // Existing neg case 1: the third prepare is rejected at the count cap before
  // any decode. It must not change count / bytes / reserved memory.
  const rejectsThirdPrepare = expectError("a third prepare beyond the handle cap", () =>
    module.prepare(circuit, key),
  );
  phase("after-rejected-third-prepare");
  if (
    lastPhase().preparedCount !== 2 ||
    lastPhase().preparedBytes !== key.length * 2 ||
    lastPhase().preparedMemoryBytes !== memoryEstimate2
  ) {
    throw new Error("rejected third prepare mutated cache accounting");
  }

  // One prepared key, `proveRuns` proofs. Each proof is checked structurally
  // *and* cryptographically with the wasm `verify` export (VK/proof/circuit
  // binding + pairing), so an honest sample is never accepted on envelope
  // shape alone. `prepare` stays the first (cold) decode of this fresh process;
  // if more than one proof is requested, the extra proofs share that handle and
  // isolate the prove distribution from the decode.
  const proveSamples = [];
  let referenceProof = null;
  let proofsDiffer = false;
  let allProofsVerified = true;
  for (let index = 0; index < proveRuns; index += 1) {
    const witnessCopy = Buffer.from(witness);
    const proveStart = performance.now();
    let proof;
    try {
      proof = module.prepared_prove(handle, circuit, inputs, witnessCopy);
    } finally {
      witnessCopy.fill(0);
    }
    const proveMs = performance.now() - proveStart;
    checkProof(proof);
    const proofCopy = Buffer.from(proof);
    const verifyStart = performance.now();
    const verifyStatus = module.verify(circuit, vk, proofCopy, inputs);
    const verifyMs = performance.now() - verifyStart;
    if (verifyStatus !== 0) allProofsVerified = false;
    proveSamples.push({ index, proveMs, verifyMs, verifyStatus, proofBytes: proofCopy.length });
    if (referenceProof === null) {
      referenceProof = proofCopy;
    } else if (!proofCopy.equals(referenceProof)) {
      proofsDiffer = true;
    }
    if (index === 0) phase("after-first-prove");
    else if (index === proveRuns - 1) phase("after-cached-prove");
  }
  if (!allProofsVerified) {
    throw new Error("at least one honest prepared proof failed cryptographic verify");
  }
  if (proveRuns >= 2 && !proofsDiffer) {
    throw new Error("two proofs were identical; entropy regression");
  }
  const firstProveMs = proveSamples[0].proveMs;
  const cachedProveMs = proveSamples[proveSamples.length - 1].proveMs;

  // Existing neg cases: double release, released handle, handle 0, unknown.
  module.release_prepared(handle);
  phase("after-release");
  if (module.prepared_count() !== 1) throw new Error("release did not decrement the cache count");
  if (module.prepared_bytes() !== key.length) {
    throw new Error("release did not decrement prepared_bytes");
  }
  if (module.prepared_memory_bytes() !== memoryEstimate1) {
    throw new Error(
      `release of one handle left ${module.prepared_memory_bytes()} B charged, expected ${memoryEstimate1} B`,
    );
  }
  const rejectsDoubleRelease = expectError("a double release", () =>
    module.release_prepared(handle),
  );
  const rejectsReleasedHandle = expectError("a released handle", () =>
    module.prepared_prove(handle, circuit, inputs, Buffer.from(witness)),
  );
  const rejectsZeroHandle = expectError("handle 0", () =>
    module.prepared_prove(0, circuit, inputs, Buffer.from(witness)),
  );
  const rejectsUnknownHandle = expectError("an unknown handle", () =>
    module.prepared_prove(0xffffffff, circuit, inputs, Buffer.from(witness)),
  );
  phase("after-release-negatives");

  // Existing neg cases: clear then old handles; memory must return to 0 because
  // nothing is in flight (single-threaded module).
  module.clear_prepared();
  phase("after-clear");
  if (module.prepared_count() !== 0 || module.prepared_bytes() !== 0) {
    throw new Error("clear_prepared did not empty the cache");
  }
  if (module.prepared_memory_bytes() !== 0) {
    throw new Error(
      `prepared_memory_bytes ${module.prepared_memory_bytes()} != 0 after clear with no in-flight proof`,
    );
  }
  const rejectsClearedHandle = expectError("a cleared handle", () =>
    module.prepared_prove(secondHandle, circuit, inputs, Buffer.from(witness)),
  );
  const rejectsReleaseAfterClear = expectError("release after clear", () =>
    module.release_prepared(secondHandle),
  );
  phase("after-clear-negatives");

  // Rejection cost, measured with the same wasm verifier and a fresh prepared
  // handle still cached. These are single smoke samples, not distributions.
  const tamperedProof = Buffer.from(referenceProof);
  tamperedProof[tamperedProof.length - 1] ^= 1;
  const tamperedStart = performance.now();
  const tamperedStatus = module.verify(circuit, vk, tamperedProof, inputs);
  const tamperedVerifyMs = performance.now() - tamperedStart;
  if (tamperedStatus === 0) throw new Error("tampered proof was accepted by the wasm verifier");
  const wrongPublic = Buffer.from(inputs);
  wrongPublic[wrongPublic.length - 1] ^= 1;
  const wrongPublicStart = performance.now();
  const wrongPublicStatus = module.verify(circuit, vk, referenceProof, wrongPublic);
  const wrongPublicVerifyMs = performance.now() - wrongPublicStart;
  if (wrongPublicStatus === 0) {
    throw new Error("wrong public input was accepted by the wasm verifier");
  }

  const proofBytes = proveSamples[0].proofBytes;
  const copyBytes = {
    prepare: circuit.length + key.length,
    preparedProveIn: circuit.length + inputs.length + witness.length,
    proofOut: proofBytes,
    proveRuns,
    perRun:
      circuit.length + key.length + proveRuns * (circuit.length + inputs.length + witness.length) +
      proveRuns * proofBytes,
  };
  const features = targetFeatureReport(readTargetFeatures(wasmBytes));
  if (features.declared.length === 0) throw new Error("wasm has no target_features section");

  return {
    label,
    fixture: {
      path: fixturePath,
      sha256: sha256(fixture),
      profile,
      circuitSha256: sha256(circuit),
      circuitBytes: circuit.length,
      provingKeyBytes: key.length,
      verifyingKeyBytes: vk.length,
      verifyingKeySha256: sha256(vk),
      publicInputBytes: inputs.length,
      publicInputs: inputs.length / 32,
      witnessBytes: witness.length,
    },
    wasm: {
      path: pkgWasm,
      bytes: wasmBytes.length,
      sha256: sha256(wasmBytes),
      initMs: wasmInitMs,
      targetFeatures: features,
    },
    timing: {
      prepareMs,
      secondPrepareMs,
      firstProveMs,
      cachedProveMs,
      preparedProveSumMs: firstProveMs + cachedProveMs,
    },
    counters: {
      handle,
      secondHandle,
      keyBytes: key.length,
      preparedBytesAtCap: key.length * 2,
      preparedCountAtCap: 2,
      preparedMemoryEstimatePerKey: memoryEstimate1,
      preparedMemoryAtCap: memoryEstimate2,
      preparedMemoryLimit: limitBytes,
      proofBytes,
    },
    copies: copyBytes,
    cryptographicVerify: {
      allProofsVerified,
      proveRuns,
      samples: proveSamples,
      tamperedProof: { rejected: tamperedStatus !== 0, status: tamperedStatus, ms: tamperedVerifyMs },
      wrongPublicInput: {
        rejected: wrongPublicStatus !== 0,
        status: wrongPublicStatus,
        ms: wrongPublicVerifyMs,
      },
    },
    negatives: {
      rejectsThirdPrepare,
      rejectsDoubleRelease,
      rejectsReleasedHandle,
      rejectsZeroHandle,
      rejectsUnknownHandle,
      rejectsClearedHandle,
      rejectsReleaseAfterClear,
      preparedCountAfterClear: module.prepared_count(),
      preparedBytesAfterClear: module.prepared_bytes(),
      preparedMemoryBytesAfterClear: module.prepared_memory_bytes(),
    },
    proofsDiffer,
    phases,
    processPeakRssKiB: process.resourceUsage().maxRSS,
  };
}

// ---------------------------------------------------------------------------
// Orchestrator mode.
// ---------------------------------------------------------------------------
function parseArgs(argv) {
  const options = {
    runs: 3,
    proveRuns: 2,
    fixture: null,
    artifacts: null,
    t10Fixture: process.env.BLS12381_T10_FIXTURE ?? null,
    t10Artifacts: null,
    label: null,
    single: false,
  };
  for (let index = 0; index < argv.length; index += 1) {
    const arg = argv[index];
    switch (arg) {
      case "--single-run":
        options.single = true;
        break;
      case "--runs":
        options.runs = Number.parseInt(argv[++index], 10);
        break;
      case "--prove-runs":
        options.proveRuns = Number.parseInt(argv[++index], 10);
        break;
      case "--fixture":
        options.fixture = argv[++index];
        break;
      case "--artifacts":
        options.artifacts = argv[++index];
        break;
      case "--t10-fixture":
        options.t10Fixture = argv[++index];
        break;
      case "--t10-artifacts":
        options.t10Artifacts = argv[++index];
        break;
      case "--label":
        options.label = argv[++index];
        break;
      default:
        throw new Error(`unknown argument: ${arg}`);
    }
  }
  if (!Number.isSafeInteger(options.runs) || options.runs < 1) {
    throw new Error(`--runs must be an integer >= 1, got ${options.runs}`);
  }
  if (!Number.isSafeInteger(options.proveRuns) || options.proveRuns < 1) {
    throw new Error(`--prove-runs must be an integer >= 1, got ${options.proveRuns}`);
  }
  return options;
}

function defaultArtifactDir(label) {
  return join(tmpdir(), "opencode", "bench-decode", label);
}

function ensureArtifacts(fixturePath, artifactDir) {
  const missing = ARTIFACT_FILES.filter(name => !existsSync(join(artifactDir, name)));
  if (missing.length === 0) return { generated: false };
  if (!existsSync(fixturePath)) throw new Error(`missing fixture: ${fixturePath}`);
  mkdirSync(artifactDir, { recursive: true });
  const args = [
    "run",
    "--locked",
    "--release",
    "--manifest-path",
    join(webDir, "Cargo.toml"),
    "--example",
    "fixture_keygen",
    "--",
    fixturePath,
    artifactDir,
  ];
  const result = spawnSync("cargo", args, {
    cwd: repoRoot,
    encoding: "utf8",
    stdio: ["ignore", "pipe", "pipe"],
  });
  // Progress and the helper's own summary go to stderr so that this script's
  // stdout stays a single JSON line.
  if (result.stdout) process.stderr.write(result.stdout);
  if (result.status !== 0) {
    if (result.stderr) process.stderr.write(result.stderr);
    throw new Error(`fixture_keygen failed for ${fixturePath} (missing: ${missing.join(", ")})`);
  }
  for (const name of ARTIFACT_FILES) {
    if (!statSync(join(artifactDir, name)).size) {
      throw new Error(`fixture_keygen wrote an empty ${name}`);
    }
  }
  return { generated: true, command: `cargo ${args.join(" ")}` };
}

function gitInfo() {
  const rev = spawnSync("git", ["rev-parse", "HEAD"], { cwd: repoRoot, encoding: "utf8" });
  const status = spawnSync("git", ["status", "--porcelain"], { cwd: repoRoot, encoding: "utf8" });
  return {
    head: rev.status === 0 ? rev.stdout.trim() : null,
    workingTreeDirty: status.status === 0 ? status.stdout.trim().length > 0 : null,
  };
}

function environment() {
  return {
    node: process.version,
    platform: platform(),
    arch: arch(),
    nproc: typeof cpus().length === "number" ? cpus().length : null,
    cpu: cpus()[0]?.model?.trim() ?? null,
    git: gitInfo(),
  };
}

function deriveMetrics(run) {
  const phaseByName = Object.fromEntries(run.phases.map(entry => [entry.phase, entry]));
  return {
    prepareMs: run.timing.prepareMs,
    secondPrepareMs: run.timing.secondPrepareMs,
    firstProveMs: run.timing.firstProveMs,
    cachedProveMs: run.timing.cachedProveMs,
    preparedMemoryEstimatePerKey: run.counters.preparedMemoryEstimatePerKey,
    processRssAfterInstantiate: phaseByName["after-instantiate"].rss,
    processRssAfterPrepare: phaseByName["after-prepare"].rss,
    processRssAfterCapTwo: phaseByName["after-second-prepare"].rss,
    processRssAfterFirstProve: phaseByName["after-first-prove"].rss,
    processRssAfterCachedProve: phaseByName["after-cached-prove"].rss,
    processRssAfterClear: phaseByName["after-clear"].rss,
    heapUsedAfterClear: phaseByName["after-clear"].heapUsed,
    externalAfterCachedProve: phaseByName["after-cached-prove"].external,
    arrayBuffersAfterCachedProve: phaseByName["after-cached-prove"].arrayBuffers,
    wasmLinearMemoryAfterInstantiate: phaseByName["after-instantiate"].wasmLinearMemoryBytes,
    wasmLinearMemoryAfterCapTwo: phaseByName["after-second-prepare"].wasmLinearMemoryBytes,
    wasmLinearMemoryAfterCachedProve: phaseByName["after-cached-prove"].wasmLinearMemoryBytes,
    wasmLinearMemoryAfterClear: phaseByName["after-clear"].wasmLinearMemoryBytes,
    processPeakRssKiB: run.processPeakRssKiB,
  };
}

function aggregate(bench, runs, runsRequested) {
  const metricKeys = Object.keys(deriveMetrics(runs[0]));
  const metrics = Object.fromEntries(
    metricKeys.map(key => [key, summarize(runs.map(run => deriveMetrics(run)[key]))]),
  );
  const first = runs[0];
  const proveMsValues = runs.flatMap(run =>
    run.cryptographicVerify.samples.map(sample => sample.proveMs),
  );
  const verifyMsValues = runs.flatMap(run =>
    run.cryptographicVerify.samples.map(sample => sample.verifyMs),
  );
  const allProofsVerified = runs.every(run => run.cryptographicVerify.allProofsVerified === true);
  const allTamperedRejected = runs.every(run => run.cryptographicVerify.tamperedProof.rejected === true);
  const allWrongPublicRejected = runs.every(
    run => run.cryptographicVerify.wrongPublicInput.rejected === true,
  );
  if (!allProofsVerified) throw new Error("a sample proof failed cryptographic verify");
  if (!allTamperedRejected || !allWrongPublicRejected) {
    throw new Error("a negative proof was accepted by the wasm verifier");
  }
  const negatives = Object.fromEntries(
    Object.entries(first.negatives).filter(([, value]) => typeof value === "boolean"),
  );
  for (const run of runs) {
    for (const [key, expected] of Object.entries(negatives)) {
      if (run.negatives[key] !== expected) throw new Error(`negative ${key} differed between runs`);
    }
    if (run.negatives.preparedMemoryBytesAfterClear !== 0) {
      throw new Error("prepared memory did not return to 0 after clear");
    }
    if (run.fixture.sha256 !== first.fixture.sha256) throw new Error("fixture drifted between runs");
    if (run.wasm.sha256 !== first.wasm.sha256) throw new Error("pkg wasm drifted between runs");
  }
  return {
    label: bench.label,
    fixture: first.fixture,
    wasm: first.wasm,
    runs: runs.length,
    runsRequested,
    metrics,
    counters: first.counters,
    copies: first.copies,
    negatives: {
      ...first.negatives,
      accepted: Object.values(negatives).every(value => value === true),
    },
    proofsDiffer: runs.every(run => run.proofsDiffer === true || run.cryptographicVerify.proveRuns === 1),
    proveSeries: {
      proveRunsPerSample: first.cryptographicVerify.proveRuns,
      samples: proveMsValues.length,
      proveMs: summarize(proveMsValues),
      verifyMs: summarize(verifyMsValues),
    },
    allProofsVerified,
    cryptographicVerify: {
      tamperedProof: first.cryptographicVerify.tamperedProof,
      wrongPublicInput: first.cryptographicVerify.wrongPublicInput,
    },
    phasesSample: first.phases,
  };
}

async function main() {
  const options = parseArgs(process.argv.slice(2));
  if (options.single) {
    if (!options.fixture || !options.artifacts) {
      throw new Error("--single-run requires --fixture and --artifacts");
    }
    const result = await runSingle({
      fixturePath: options.fixture,
      artifactDir: options.artifacts,
      label: options.label ?? "sample",
      proveRuns: options.proveRuns,
    });
    process.stdout.write(`${JSON.stringify(result)}\n`);
    return;
  }

  const fixturePath = resolve(options.fixture ?? SQUARE_FIXTURE);
  const artifactDir = resolve(options.artifacts ?? defaultArtifactDir("square"));
  const benches = [{ label: "square", fixturePath, artifactDir }];
  if (options.t10Fixture) {
    const t10Fixture = resolve(options.t10Fixture);
    const t10Artifacts = resolve(options.t10Artifacts ?? defaultArtifactDir("t10"));
    benches.push({ label: "t10", fixturePath: t10Fixture, artifactDir: t10Artifacts });
  } else if (options.t10Artifacts) {
    throw new Error("--t10-artifacts requires --t10-fixture or BLS12381_T10_FIXTURE");
  }

  const ready = benches.map(bench => ({
    ...bench,
    artifacts: ensureArtifacts(bench.fixturePath, bench.artifactDir),
  }));

  const results = [];
  for (const bench of ready) {
    const runs = [];
    for (let run = 0; run < options.runs; run += 1) {
      const childArgs = [
        fileURLToPath(import.meta.url),
        "--single-run",
        "--fixture",
        bench.fixturePath,
        "--artifacts",
        bench.artifactDir,
        "--label",
        bench.label,
        "--prove-runs",
        String(options.proveRuns),
      ];
      const child = spawnSync(process.execPath, childArgs, {
        cwd: webDir,
        encoding: "utf8",
        maxBuffer: 8 * 1024 * 1024,
      });
      if (child.status !== 0) {
        if (child.stdout) process.stderr.write(child.stdout);
        if (child.stderr) process.stderr.write(child.stderr);
        throw new Error(`${bench.label} run ${run + 1}/${options.runs} failed`);
      }
      const line = child.stdout.trim().split("\n").filter(Boolean).at(-1);
      if (!line) throw new Error(`${bench.label} run ${run + 1} produced no measurement`);
      runs.push({ ...JSON.parse(line), label: bench.label });
    }
    results.push({ ...aggregate(bench, runs, options.runs), artifacts: bench.artifacts });
  }

  const report = {
    schema: "groth16-bls12381-browser-decode-profile/v1",
    generatedAt: new Date().toISOString(),
    experimental: true,
    stats:
      "samples = number of fresh module instances (child processes); each module runs prepare twice and `--prove-runs` prepared proofs; every proof is structurally and cryptographically verified by the wasm `verify` export; p50 = median of samples; no warmup distribution",
    environment: environment(),
    benches: results,
    t10: results.some(entry => entry.label === "t10")
      ? "measured"
      : "NOT MEASURED (no --t10-fixture / BLS12381_T10_FIXTURE)",
    caveats: [
      "Experimental fixed-seed development fixture; not a ceremony, audit, or production approval.",
      "Single machine, single run set; p50 over a small number of samples is descriptive, not a performance guarantee.",
      "process.memoryUsage() and WASM linear memory are allocator/high-water observations; they are not the conservative prepared-memory budget.",
      "No API, cap, validation or wire semantics were changed by this harness.",
    ],
  };
  process.stdout.write(`${JSON.stringify(report)}\n`);

  for (const bench of report.benches) {
    const metric = key => bench.metrics[key];
    const line = (label, summary, unit) =>
      `  ${label.padEnd(38)} p50 ${String(Math.round(summary.p50)).padStart(9)} ${unit}` +
      `  min ${Math.round(summary.min)}  max ${Math.round(summary.max)}  n=${summary.samples}`;
    process.stderr.write(
      [
        `[${bench.label}] fixture=${bench.fixture.profile} pk=${bench.fixture.provingKeyBytes} B ` +
          `public=${bench.fixture.publicInputs} witness=${bench.fixture.witnessBytes} B`,
        line("prepare (checked decode)", metric("prepareMs"), "ms"),
        line("second prepare (cap check)", metric("secondPrepareMs"), "ms"),
        line("prepared_prove first", metric("firstProveMs"), "ms"),
        line("prepared_prove cached", metric("cachedProveMs"), "ms"),
        line(`prepared_prove (all, n=${bench.proveSeries.samples})`, bench.proveSeries.proveMs, "ms"),
        line(`wasm verify (all, n=${bench.proveSeries.samples})`, bench.proveSeries.verifyMs, "ms"),
        line("WASM linear memory after cap=2", metric("wasmLinearMemoryAfterCapTwo"), "B"),
        line("WASM linear memory after cached prove", metric("wasmLinearMemoryAfterCachedProve"), "B"),
        line("process RSS after cap=2", metric("processRssAfterCapTwo"), "B"),
        line("process peak RSS", metric("processPeakRssKiB"), "KiB"),
        `  memory estimate per key         ${bench.counters.preparedMemoryEstimatePerKey} B ` +
          `(cap ${bench.counters.preparedMemoryAtCap} / limit ${bench.counters.preparedMemoryLimit})`,
        `  JS->WASM copies per run         ${bench.copies.perRun} B ` +
          `(prepare ${bench.copies.prepare}, per prove in ${bench.copies.preparedProveIn}, proof out ${bench.copies.proofOut})`,
        `  negatives                       ${JSON.stringify(bench.negatives)}`,
        `  cryptographic verify            allProofsVerified=${bench.allProofsVerified} ` +
          `tamperedRejected=${bench.cryptographicVerify.tamperedProof.rejected} ` +
          `wrongPublicRejected=${bench.cryptographicVerify.wrongPublicInput.rejected}`,
        `  wasm target features            ${bench.wasm.targetFeatures.declared.join(",")}`,
        `  prepared memory after clear     0 (asserted)`,
        "",
      ].join("\n"),
    );
  }
  if (!report.benches.some(bench => bench.label === "t10")) {
    process.stderr.write(
      "T10: NOT MEASURED (pass --t10-fixture or set BLS12381_T10_FIXTURE; see ci/test_groth16_bls12381_prf_web.sh)\n",
    );
  }
}

main().catch(error => {
  process.stderr.write(`${error?.stack ?? error}\n`);
  process.exitCode = 1;
});
