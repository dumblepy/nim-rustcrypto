// S07: Browser/WASM prepared-key cache stress harness for the experimental
// Groth16/BLS12-381 prover (`web/groth16-bls12381-prover/pkg`).
//
// The harness only observes and drives the existing wasm-bindgen API:
// `prepare` / `prepared_prove` / `release_prepared` / `clear_prepared` /
// `prepared_count` / `prepared_bytes` / `prepared_memory_bytes`. No cap,
// validation or wire semantics are changed or relaxed.
//
// Native (Rust) stress covers the process-global C ABI registry. This harness
// covers the **per-WASM-module-instance** Browser cache:
//
//   * two independent `worker_threads`, each instantiating its own WASM module
//     (own cache, own linear memory, no SharedArrayBuffer),
//   * 120 prepare -> prepared_prove -> release|clear cycles per Worker with the
//     square fixture, asserting count / envelope bytes / estimated memory
//     return to 0 every cycle,
//   * a cross-Worker independence check (one Worker releasing its handle must
//     not invalidate the other Worker's handle),
//   * the handle cap (3rd prepare rejected), double release, released handle,
//     handle 0 / unknown, clear-then-old-handle and memory-to-0,
//   * WASM linear memory and process RSS snapshots. `WebAssembly.Memory` never
//     shrinks, so a clear only resets the *accounting*, not the high-water,
//   * optional T10/H3 PRF fixture: one prepare + two prepared proofs + release
//     (the T10 decode is the dominant cost, so it is not repeated).
//
// `worker_threads` share one process, so RSS is process-wide and is not a
// per-Worker RSS. Per-Worker memory is the WASM linear memory size. Neither is
// the ADR-0123 accounting budget; `prepared_memory_bytes()` is that budget.
//
// Usage:
//   node stress-cache.mjs
//   node stress-cache.mjs --cycles 150
//   BLS12381_T10_FIXTURE=/path/to/h3_prf_fixture.hex node stress-cache.mjs
//   node stress-cache.mjs --t10-fixture ... --t10-artifacts ...
//   node stress-cache.mjs --no-t10
//
// Missing square artifacts are generated with the same test-only helper CI
// uses (`fixture_keygen`). T10 artifacts are generated from the supplied fixture
// the same way; the T10 fixture itself is never generated here (its fixed-seed
// composite setup is expensive).
//
// Output: one JSON line on stdout, human summary on stderr.
// Exit: 0 = PASS, 1 = assertion/measurement failure.
import { Worker } from "node:worker_threads";
import { createHash } from "node:crypto";
import { existsSync, mkdirSync, readFileSync, statSync } from "node:fs";
import { cpus, platform, arch, tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { performance } from "node:perf_hooks";
import { spawnSync } from "node:child_process";
import { fileURLToPath } from "node:url";

const webDir = fileURLToPath(new URL(".", import.meta.url));
const repoRoot = resolve(webDir, "..", "..");
const pkgJs = join(webDir, "pkg", "groth16_bls12381_browser.js");
const pkgWasm = join(webDir, "pkg", "groth16_bls12381_browser_bg.wasm");
const SQUARE_FIXTURE = join(repoRoot, "tests", "fixtures", "groth16_bls12381_v1.hex");
const ARTIFACT_FILES = ["circuit.bin", "proving-key.bin", "witness.bin", "public-inputs.bin"];
const MAX_CYCLES = 500;

function sha256(buffer) {
  return createHash("sha256").update(buffer).digest("hex");
}

function requireFile(path, label) {
  if (!existsSync(path)) throw new Error(`missing ${label}: ${path}`);
  return path;
}

function readFixtureField(text, key) {
  const prefix = `${key}=`;
  const line = text.split("\n").find(candidate => candidate.startsWith(prefix));
  if (!line) throw new Error(`fixture is missing ${key}=`);
  return line.slice(prefix.length);
}

function decodeHex(text) {
  if (text.length % 2 !== 0 || !/^[0-9a-fA-F]*$/.test(text)) throw new Error("invalid fixture hex");
  return Buffer.from(text, "hex");
}

function defaultArtifactDir(label) {
  return join(tmpdir(), "opencode", "stress-cache", label);
}

function ensureArtifacts(fixturePath, artifactDir) {
  const missing = ARTIFACT_FILES.filter(name => !existsSync(join(artifactDir, name)));
  if (missing.length === 0) return { generated: false };
  requireFile(fixturePath, "fixture");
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

function expectError(label, fn) {
  try {
    fn();
  } catch {
    return true;
  }
  throw new Error(`${label} was accepted`);
}

// ---------------------------------------------------------------------------
// Worker body. `eval: true` keeps the whole harness in this one file.
// ---------------------------------------------------------------------------
const WORKER_SOURCE = String.raw`
const { parentPort, workerData } = require("node:worker_threads");
const { readFileSync } = require("node:fs");

function checkProof(proof) {
  if (proof.length !== 276) throw new Error("proof length " + proof.length);
  if (Buffer.from(proof.subarray(0, 8)).toString("ascii") !== "RCG16B2P") {
    throw new Error("bad proof magic");
  }
  const view = new DataView(proof.buffer, proof.byteOffset, proof.byteLength);
  if (view.getUint32(8, false) !== 2) throw new Error("bad proof codec version");
  if (view.getUint32(12, false) !== 2) throw new Error("bad proof profile id");
  if (view.getUint32(80, false) !== 192) throw new Error("bad proof body length");
}

function expectError(label, fn) {
  try {
    fn();
  } catch {
    return true;
  }
  throw new Error(label + " was accepted");
}

function waitSlot(sync, slot, timeoutMs) {
  const result = Atomics.wait(sync, slot, 0, timeoutMs);
  if (result !== "ok" && result !== "not-equal") {
    throw new Error("barrier slot " + slot + " timed out: " + result);
  }
}

(async () => {
  const { id, pkgJs, pkgWasm, circuit, key, witness, inputs, cycles, shared } = workerData;
  const module = await import(pkgJs);
  const wasm = await module.default({ module_or_path: readFileSync(pkgWasm) });
  if (module.profile_id() !== 2 || module.codec_version() !== 2) {
    throw new Error("unexpected profile/codec id");
  }
  const limit = module.prepared_memory_limit();
  if (limit !== 64 * 1024 * 1024) throw new Error("unexpected prepared memory limit " + limit);
  if (module.prepared_count() !== 0 || module.prepared_bytes() !== 0) {
    throw new Error("fresh module already had cached keys");
  }
  if (module.prepared_memory_bytes() !== 0) throw new Error("fresh module already charged memory");

  const rssStart = process.memoryUsage().rss;
  const wasmStart = wasm.memory.buffer.byteLength;
  const sync = new Int32Array(shared);

  // Cross-Worker independence: both Workers hold a handle at the same time.
  // Worker 0 releases its handle first; Worker 1 must still be able to prove
  // with its own handle afterwards (separate module instance and cache).
  let syncHandle = module.prepare(circuit, key);
  const syncEstimate = module.prepared_memory_bytes();
  if (module.prepared_count() !== 1) throw new Error("sync prepare did not cache one handle");
  if (!(syncEstimate > 0 && syncEstimate <= limit)) throw new Error("sync estimate out of range");
  Atomics.store(sync, id, 1);
  Atomics.notify(sync, id);
  waitSlot(sync, 1 - id, 60000);

  if (id === 0) {
    module.release_prepared(syncHandle);
    if (module.prepared_count() !== 0 || module.prepared_memory_bytes() !== 0) {
      throw new Error("worker 0 sync release did not clear its own cache");
    }
    Atomics.store(sync, 2, 1);
    Atomics.notify(sync, 2);
  } else {
    waitSlot(sync, 2, 60000);
    if (module.prepared_count() !== 1) {
      throw new Error("worker 1 cache was affected by worker 0 release");
    }
    const proof = module.prepared_prove(syncHandle, circuit, inputs, Buffer.from(witness));
    checkProof(proof);
    module.release_prepared(syncHandle);
    if (module.prepared_count() !== 0 || module.prepared_memory_bytes() !== 0) {
      throw new Error("worker 1 sync release did not clear its own cache");
    }
  }

  let proves = 0;
  let provesRejected = 0;
  let releases = 0;
  let wasmPeak = wasm.memory.buffer.byteLength;
  const started = Date.now();
  let firstProof = null;
  let proofsDiffer = false;

  for (let cycle = 0; cycle < cycles; cycle += 1) {
    const handle = module.prepare(circuit, key);
    if (!Number.isInteger(handle) || handle <= 0) throw new Error("invalid handle " + handle);
    const estimate = module.prepared_memory_bytes();
    if (module.prepared_count() !== 1) throw new Error("cycle " + cycle + " count != 1");
    if (module.prepared_bytes() !== key.length) throw new Error("cycle " + cycle + " bytes mismatch");
    if (!(estimate > 0 && estimate <= limit)) throw new Error("cycle " + cycle + " estimate out of range");

    const copy = Buffer.from(witness);
    let proof;
    try {
      proof = module.prepared_prove(handle, circuit, inputs, copy);
    } finally {
      copy.fill(0);
    }
    checkProof(proof);
    if (firstProof === null) firstProof = Buffer.from(proof);
    else if (!proofsDiffer) {
      proofsDiffer = proof.some((byte, index) => byte !== firstProof[index]);
    }
    proves += 1;
    wasmPeak = Math.max(wasmPeak, wasm.memory.buffer.byteLength);

    if (module.prepared_memory_bytes() !== estimate) {
      throw new Error("cycle " + cycle + " in-flight accounting changed");
    }

    if (cycle % 3 === 2) {
      module.clear_prepared();
    } else {
      module.release_prepared(handle);
      releases += 1;
    }
    if (
      module.prepared_count() !== 0 ||
      module.prepared_bytes() !== 0 ||
      module.prepared_memory_bytes() !== 0
    ) {
      throw new Error("cycle " + cycle + " did not return accounting to 0");
    }
    // Released/cleared handles are invalid; this is part of the per-cycle
    // contract so a stale handle can never address a reused cache entry.
    if (cycle % 10 === 0) {
      const rejected = expectError("a released handle", () =>
        module.prepared_prove(handle, circuit, inputs, Buffer.from(witness)),
      );
      provesRejected += rejected ? 1 : 0;
      expectError("a double release", () => module.release_prepared(handle));
    }
  }
  wasmPeak = Math.max(wasmPeak, wasm.memory.buffer.byteLength);

  // Cap / negative matrix once per Worker.
  const capA = module.prepare(circuit, key);
  const capB = module.prepare(circuit, key);
  if (capA === capB) throw new Error("handles were reused");
  if (module.prepared_count() !== 2) throw new Error("cap state count != 2");
  if (module.prepared_bytes() !== key.length * 2) throw new Error("cap state bytes mismatch");
  const estimateAtCap = module.prepared_memory_bytes();
  const rejectsThirdPrepare = expectError("a third prepare", () => module.prepare(circuit, key));
  if (module.prepared_count() !== 2) throw new Error("rejected third prepare mutated count");
  if (module.prepared_bytes() !== key.length * 2) throw new Error("rejected third prepare mutated bytes");
  if (module.prepared_memory_bytes() !== estimateAtCap) {
    throw new Error("rejected third prepare mutated memory");
  }
  module.release_prepared(capA);
  if (module.prepared_memory_bytes() !== estimateAtCap / 2) {
    throw new Error("release did not free exactly one reservation");
  }
  const rejectsDoubleRelease = expectError("a double release", () => module.release_prepared(capA));
  const rejectsReleasedHandle = expectError("a released handle", () =>
    module.prepared_prove(capA, circuit, inputs, Buffer.from(witness)),
  );
  const rejectsZeroHandle = expectError("handle 0", () =>
    module.prepared_prove(0, circuit, inputs, Buffer.from(witness)),
  );
  const rejectsUnknownHandle = expectError("an unknown handle", () =>
    module.prepared_prove(0xffffffff, circuit, inputs, Buffer.from(witness)),
  );
  module.clear_prepared();
  const wasmAfterClear = wasm.memory.buffer.byteLength;
  if (
    module.prepared_count() !== 0 ||
    module.prepared_bytes() !== 0 ||
    module.prepared_memory_bytes() !== 0
  ) {
    throw new Error("clear_prepared did not return accounting to 0");
  }
  const rejectsClearedHandle = expectError("a cleared handle", () =>
    module.prepared_prove(capB, circuit, inputs, Buffer.from(witness)),
  );
  const rejectsReleaseAfterClear = expectError("release after clear", () =>
    module.release_prepared(capB),
  );
  if (wasmAfterClear < wasmPeak) {
    throw new Error("WASM linear memory shrank after clear (" + wasmAfterClear + " < " + wasmPeak + ")");
  }

  parentPort.postMessage({
    id,
    cycles,
    elapsedMs: Date.now() - started,
    counters: {
      proves,
      provesRejected,
      releases,
      estimatePerKey: syncEstimate,
      estimateAtCap,
      limit,
      proofBytes: 276,
      proofsDiffer,
    },
    negatives: {
      rejectsThirdPrepare,
      rejectsDoubleRelease,
      rejectsReleasedHandle,
      rejectsZeroHandle,
      rejectsUnknownHandle,
      rejectsClearedHandle,
      rejectsReleaseAfterClear,
      countAfterClear: module.prepared_count(),
      bytesAfterClear: module.prepared_bytes(),
      memoryAfterClear: module.prepared_memory_bytes(),
    },
    memory: {
      rssStart,
      rssAfterCycles: process.memoryUsage().rss,
      rssAfterClear: process.memoryUsage().rss,
      wasmStart,
      wasmPeak,
      wasmAfterClear,
    },
  });
})().catch(error => {
  parentPort.postMessage({ id: workerData.id, error: error && error.stack ? error.stack : String(error) });
});
`;

// ---------------------------------------------------------------------------
// Optional T10 worker: one prepare + two proofs + release.
// ---------------------------------------------------------------------------
const T10_WORKER_SOURCE = String.raw`
const { parentPort, workerData } = require("node:worker_threads");
const { readFileSync } = require("node:fs");

function checkProof(proof) {
  if (proof.length !== 276) throw new Error("proof length " + proof.length);
  if (Buffer.from(proof.subarray(0, 8)).toString("ascii") !== "RCG16B2P") {
    throw new Error("bad proof magic");
  }
  const view = new DataView(proof.buffer, proof.byteOffset, proof.byteLength);
  if (view.getUint32(8, false) !== 2) throw new Error("bad proof codec version");
  if (view.getUint32(12, false) !== 2) throw new Error("bad proof profile id");
  if (view.getUint32(80, false) !== 192) throw new Error("bad proof body length");
}

(async () => {
  const { pkgJs, pkgWasm, circuit, key, witness, inputs } = workerData;
  const module = await import(pkgJs);
  const wasm = await module.default({ module_or_path: readFileSync(pkgWasm) });
  const limit = module.prepared_memory_limit();
  const rssStart = process.memoryUsage().rss;
  const wasmStart = wasm.memory.buffer.byteLength;

  const prepareStart = Date.now();
  const handle = module.prepare(circuit, key);
  const prepareMs = Date.now() - prepareStart;
  const estimate = module.prepared_memory_bytes();
  if (!(estimate > 0 && estimate <= limit)) throw new Error("T10 estimate out of range");
  if (module.prepared_count() !== 1 || module.prepared_bytes() !== key.length) {
    throw new Error("T10 prepare accounting mismatch");
  }
  const wasmAfterPrepare = wasm.memory.buffer.byteLength;

  const firstStart = Date.now();
  const first = module.prepared_prove(handle, circuit, inputs, Buffer.from(witness));
  const firstMs = Date.now() - firstStart;
  checkProof(first);
  const secondStart = Date.now();
  const second = module.prepared_prove(handle, circuit, inputs, Buffer.from(witness));
  const secondMs = Date.now() - secondStart;
  checkProof(second);
  const proofsDiffer = first.some((byte, index) => byte !== second[index]);
  if (!proofsDiffer) throw new Error("two T10 proofs were identical");
  const wasmAfterProve = wasm.memory.buffer.byteLength;

  module.release_prepared(handle);
  const wasmAfterRelease = wasm.memory.buffer.byteLength;
  if (
    module.prepared_count() !== 0 ||
    module.prepared_bytes() !== 0 ||
    module.prepared_memory_bytes() !== 0
  ) {
    throw new Error("T10 release did not return accounting to 0");
  }
  if (wasmAfterRelease < wasmAfterProve) {
    throw new Error("T10 WASM linear memory shrank after release");
  }

  parentPort.postMessage({
    prepareMs,
    firstProveMs: firstMs,
    secondProveMs: secondMs,
    keyBytes: key.length,
    estimate,
    limit,
    proofsDiffer,
    counters: {
      countAfterRelease: module.prepared_count(),
      bytesAfterRelease: module.prepared_bytes(),
      memoryAfterRelease: module.prepared_memory_bytes(),
    },
    memory: {
      rssStart,
      rssAfterPrepare: process.memoryUsage().rss,
      rssAfterRelease: process.memoryUsage().rss,
      wasmStart,
      wasmAfterPrepare,
      wasmAfterProve,
      wasmAfterRelease,
      wasmPeak: wasmAfterRelease,
    },
  });
})().catch(error => {
  parentPort.postMessage({ error: error && error.stack ? error.stack : String(error) });
});
`;

function runWorker(source, data) {
  return new Promise((resolvePromise, reject) => {
    const worker = new Worker(source, { eval: true, workerData: data });
    let settled = false;
    worker.once("message", message => {
      settled = true;
      if (message.error) reject(new Error(message.error));
      else resolvePromise(message);
    });
    worker.once("error", error => {
      settled = true;
      reject(error);
    });
    worker.once("exit", code => {
      if (!settled) reject(new Error(`worker exited without a result (code ${code})`));
    });
  });
}

function parseArgs(argv) {
  const options = {
    cycles: 120,
    workers: 2,
    t10Fixture: process.env.BLS12381_T10_FIXTURE ?? null,
    t10Artifacts: null,
    noT10: false,
  };
  for (let index = 0; index < argv.length; index += 1) {
    const arg = argv[index];
    switch (arg) {
      case "--cycles":
        options.cycles = Number.parseInt(argv[++index], 10);
        break;
      case "--workers":
        options.workers = Number.parseInt(argv[++index], 10);
        break;
      case "--t10-fixture":
        options.t10Fixture = argv[++index];
        break;
      case "--t10-artifacts":
        options.t10Artifacts = argv[++index];
        break;
      case "--no-t10":
        options.noT10 = true;
        break;
      default:
        throw new Error(`unknown argument: ${arg}`);
    }
  }
  if (!Number.isSafeInteger(options.cycles) || options.cycles < 100 || options.cycles > MAX_CYCLES) {
    throw new Error(`--cycles must be an integer in [100, ${MAX_CYCLES}], got ${options.cycles}`);
  }
  if (!Number.isSafeInteger(options.workers) || options.workers < 2 || options.workers > 4) {
    throw new Error(`--workers must be an integer in [2, 4], got ${options.workers}`);
  }
  return options;
}

function environment() {
  const rev = spawnSync("git", ["rev-parse", "HEAD"], { cwd: repoRoot, encoding: "utf8" });
  const status = spawnSync("git", ["status", "--porcelain"], { cwd: repoRoot, encoding: "utf8" });
  return {
    node: process.version,
    platform: platform(),
    arch: arch(),
    nproc: cpus().length,
    cpu: cpus()[0]?.model?.trim() ?? null,
    head: rev.status === 0 ? rev.stdout.trim() : null,
    workingTreeDirty: status.status === 0 ? status.stdout.trim().length > 0 : null,
  };
}

async function main() {
  requireFile(pkgJs, "wasm-bindgen JS");
  requireFile(pkgWasm, "wasm-bindgen wasm");
  const options = parseArgs(process.argv.slice(2));

  const squareFixture = requireFile(SQUARE_FIXTURE, "square fixture");
  const squareText = readFileSync(squareFixture, "utf8");
  const squareProfile = readFixtureField(squareText, "PROFILE");
  if (squareProfile !== "groth16-bls12381-rccirb2-rcg16b2") {
    throw new Error(`unsupported square fixture profile: ${squareProfile}`);
  }
  const squareArtifacts = resolve(defaultArtifactDir("square"));
  const squareArtifactInfo = ensureArtifacts(squareFixture, squareArtifacts);
  const square = {
    circuit: readFileSync(join(squareArtifacts, "circuit.bin")),
    key: readFileSync(join(squareArtifacts, "proving-key.bin")),
    witness: readFileSync(join(squareArtifacts, "witness.bin")),
    inputs: readFileSync(join(squareArtifacts, "public-inputs.bin")),
  };
  const fixtureCircuit = decodeHex(readFixtureField(squareText, "CIRCUIT"));
  if (!square.circuit.equals(fixtureCircuit)) {
    throw new Error("square artifact circuit.bin does not match the fixture CIRCUIT");
  }
  if (square.key.length === 0) throw new Error("empty square proving key");

  const processRssBefore = process.memoryUsage().rss;
  const shared = new SharedArrayBuffer(4 * Int32Array.BYTES_PER_ELEMENT);
  const workerData = {
    pkgJs,
    pkgWasm,
    circuit: square.circuit,
    key: square.key,
    witness: square.witness,
    inputs: square.inputs,
    cycles: options.cycles,
    shared,
  };
  const started = performance.now();
  const results = await Promise.all(
    Array.from({ length: options.workers }, (_, id) => runWorker(WORKER_SOURCE, { ...workerData, id })),
  );
  const squareElapsedMs = performance.now() - started;
  const processRssAfterWorkers = process.memoryUsage().rss;

  for (const result of results) {
    if (result.negatives.countAfterClear !== 0) throw new Error("worker count not 0 after clear");
    if (result.negatives.bytesAfterClear !== 0) throw new Error("worker bytes not 0 after clear");
    if (result.negatives.memoryAfterClear !== 0) throw new Error("worker memory not 0 after clear");
    if (result.counters.proves !== options.cycles) {
      throw new Error(`worker ${result.id} proved ${result.counters.proves}/${options.cycles}`);
    }
    if (!result.counters.proofsDiffer) throw new Error(`worker ${result.id} produced identical proofs`);
    if (result.memory.wasmAfterClear < result.memory.wasmPeak) {
      throw new Error(`worker ${result.id} linear memory shrank`);
    }
  }
  const totals = {
    workers: results.length,
    cyclesPerWorker: options.cycles,
    totalCycles: results.length * options.cycles,
    totalProves: results.reduce((sum, result) => sum + result.counters.proves, 0),
    totalProvesRejected: results.reduce((sum, result) => sum + result.counters.provesRejected, 0),
    totalReleases: results.reduce((sum, result) => sum + result.counters.releases, 0),
    negativeMatrixPassed: results.every(result =>
      Object.entries(result.negatives)
        .filter(([, value]) => typeof value === "boolean")
        .every(([, value]) => value === true),
    ),
    combinedWasmStartBytes: results.reduce((sum, result) => sum + result.memory.wasmStart, 0),
    combinedWasmPeakBytes: results.reduce((sum, result) => sum + result.memory.wasmPeak, 0),
    combinedWasmAfterClearBytes: results.reduce((sum, result) => sum + result.memory.wasmAfterClear, 0),
    processRssBefore,
    processRssAfterWorkers,
    processRssDeltaBytes: processRssAfterWorkers - processRssBefore,
  };

  let t10 = "NOT MEASURED (use --t10-fixture or BLS12381_T10_FIXTURE)";
  let t10Result = null;
  if (!options.noT10 && options.t10Fixture) {
    const t10Fixture = resolve(options.t10Fixture);
    const text = readFileSync(requireFile(t10Fixture, "T10 fixture"), "utf8");
    const profile = readFixtureField(text, "PROFILE");
    if (profile !== "rccirb2-h3-poseidon-keyed-sponge-prf") {
      throw new Error(`unsupported T10 fixture profile: ${profile}`);
    }
    const declaredPk = Number.parseInt(readFixtureField(text, "PK_BYTES"), 10);
    const t10Artifacts = resolve(options.t10Artifacts ?? defaultArtifactDir("t10"));
    const t10ArtifactInfo = ensureArtifacts(t10Fixture, t10Artifacts);
    const t10Circuit = readFileSync(join(t10Artifacts, "circuit.bin"));
    const t10Key = readFileSync(join(t10Artifacts, "proving-key.bin"));
    if (t10Key.length !== declaredPk) {
      throw new Error(`T10 proving-key.bin ${t10Key.length} != fixture PK_BYTES ${declaredPk}`);
    }
    if (!t10Circuit.equals(decodeHex(readFixtureField(text, "CIRCUIT")))) {
      throw new Error("T10 artifact circuit.bin does not match the fixture CIRCUIT");
    }
    const rssBeforeT10 = process.memoryUsage().rss;
    const result = await runWorker(T10_WORKER_SOURCE, {
      pkgJs,
      pkgWasm,
      circuit: t10Circuit,
      key: t10Key,
      witness: readFileSync(join(t10Artifacts, "witness.bin")),
      inputs: readFileSync(join(t10Artifacts, "public-inputs.bin")),
    });
    t10Result = {
      ...result,
      fixture: {
        path: t10Fixture,
        sha256: sha256(text),
        profile,
        declaredPkBytes: declaredPk,
        circuitBytes: t10Circuit.length,
        artifactDir: t10Artifacts,
        artifacts: t10ArtifactInfo,
      },
      processRssBeforeT10: rssBeforeT10,
      processRssAfterT10: process.memoryUsage().rss,
    };
    if (!result.proofsDiffer) throw new Error("T10 proofs were identical");
    if (result.counters.memoryAfterRelease !== 0) throw new Error("T10 memory not 0 after release");
    t10 = "measured";
  }

  const report = {
    schema: "groth16-bls12381-prepared-cache-stress/v1",
    generatedAt: new Date().toISOString(),
    experimental: true,
    environment: environment(),
    square: {
      fixture: {
        path: squareFixture,
        sha256: sha256(squareText),
        profile: squareProfile,
        circuitBytes: square.circuit.length,
        provingKeyBytes: square.key.length,
        witnessBytes: square.witness.length,
        publicInputBytes: square.inputs.length,
        artifacts: squareArtifactInfo,
      },
      wasm: { path: pkgWasm, bytes: statSync(pkgWasm).size, sha256: sha256(readFileSync(pkgWasm)) },
      elapsedMs: squareElapsedMs,
      totals,
      workers: results,
    },
    t10,
    t10Result,
    caveats: [
      "worker_threads share one process RSS; per-Worker memory here is the WASM linear memory, not a per-Worker RSS.",
      "WASM linear memory does not shrink: clear_prepared resets the accounting, not the high-water.",
      "prepared_memory_bytes() is the ADR-0123 conservative budget, not RSS or linear memory.",
      "No API, cap, validation or wire semantics were changed by this harness.",
      "Experimental fixed-seed development fixtures; not a ceremony, audit or production approval.",
    ],
  };
  process.stdout.write(`${JSON.stringify(report)}\n`);

  const perWorker = results
    .map(result =>
      `  worker ${result.id}: cycles=${result.cycles} proves=${result.counters.proves} ` +
      `elapsed=${result.elapsedMs} ms estimate/key=${result.counters.estimatePerKey} B ` +
      `wasm start/peak/after-clear=${result.memory.wasmStart}/${result.memory.wasmPeak}/${result.memory.wasmAfterClear} B`,
    )
    .join("\n");
  const lines = [
    `[square] fixture=${squareProfile} pk=${square.key.length} B cycles/worker=${options.cycles} workers=${results.length}`,
    perWorker,
    `  negative matrix                ${totals.negativeMatrixPassed ? "PASS" : "FAIL"}`,
    `  combined WASM start/peak/clear ${totals.combinedWasmStartBytes}/${totals.combinedWasmPeakBytes}/${totals.combinedWasmAfterClearBytes} B`,
    `  process RSS before/after       ${totals.processRssBefore}/${totals.processRssAfterWorkers} B (delta ${totals.processRssDeltaBytes} B)`,
    `  elapsed                        ${Math.round(squareElapsedMs)} ms`,
  ];
  if (t10Result) {
    lines.push(
      `[T10] pk=${t10Result.keyBytes} B prepare=${t10Result.prepareMs} ms ` +
        `prove1=${t10Result.firstProveMs} ms prove2=${t10Result.secondProveMs} ms ` +
        `estimate=${t10Result.estimate} B (limit ${t10Result.limit})`,
      `  WASM start/prepare/prove/after-release ` +
        `${t10Result.memory.wasmStart}/${t10Result.memory.wasmAfterPrepare}/${t10Result.memory.wasmAfterProve}/${t10Result.memory.wasmAfterRelease} B`,
      `  process RSS before/after T10   ${t10Result.processRssBeforeT10}/${t10Result.processRssAfterT10} B`,
    );
  } else {
    lines.push(`[T10] ${t10}`);
  }
  process.stderr.write(`${lines.join("\n")}\n`);
}

main().catch(error => {
  process.stderr.write(`${error?.stack ?? error}\n`);
  process.exitCode = 1;
});
