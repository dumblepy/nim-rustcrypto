// Cold/warm statistics for the experimental Groth16/BLS12-381 browser Worker.
//
// This drives the existing wasm-bindgen adapter (pkg/) in a **single-thread**
// module Worker over a plain HTTP origin with no COOP/COEP, so it makes no
// SharedArrayBuffer or multi-threaded-proving claim. It reuses the committed
// square-circuit fixture (`public[0] = private[0]^2`, witness 3, public 9) and
// the synthetic test witness used by smoke.mjs/page.mjs.
//
// Sequence per fresh page:
//   1. cold: the first prove, measured from worker construction through the
//      reply (includes worker startup and wasm fetch/compile/instantiate),
//   2. warmup: 2 proves (recorded but excluded from warm statistics),
//   3. runs: 20 proves by default (env/argv overridable).
//
// Every returned proof is verified in Node with the pinned WASI verifier; each
// verify duration is recorded. Tampered / wrong-public-input inputs must be
// rejected. This is a development fixture on one machine, not a production
// performance approval.
//
// Usage:
//   node bench-worker.mjs <artifact-dir> <wasi-verifier.wasm> <out.json> [runs]
//
// Env:
//   BLS12381_BENCH_RUNS    measured warm runs (default 20, minimum 20)
//   BLS12381_BENCH_WARMUP  discarded warmup proves (default 2, minimum 0)
//
// Exit codes: 0 = PASS, 1 = measurement/assertion failure,
//             3 = browser environment unavailable (NOT MEASURED).
import assert from "node:assert/strict";
import { readFile, writeFile, mkdir } from "node:fs/promises";
import { createServer } from "node:http";
import { createRequire } from "node:module";
import { openSync, closeSync, writeFileSync } from "node:fs";
import { createHash } from "node:crypto";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { performance } from "node:perf_hooks";
import { WASI } from "node:wasi";

const webDir = fileURLToPath(new URL(".", import.meta.url));
const pkgDir = join(webDir, "pkg");
const [artifactDir, wasiPath, outPath, runsArg] = process.argv.slice(2);
if (!artifactDir || !wasiPath || !outPath) {
  throw new Error(
    "usage: node bench-worker.mjs <artifact-dir> <wasi-verifier.wasm> <out.json> [runs]",
  );
}

function parseCount(raw, name, minimum) {
  const value = Number.parseInt(raw, 10);
  if (!Number.isSafeInteger(value) || value < minimum || String(value) !== String(raw).trim()) {
    throw new Error(`${name} must be an integer >= ${minimum}, got ${raw}`);
  }
  return value;
}

const runs = parseCount(process.env.BLS12381_BENCH_RUNS ?? runsArg ?? "20", "runs", 20);
const warmup = parseCount(process.env.BLS12381_BENCH_WARMUP ?? "2", "warmup", 0);
const proofLen = 276;

const require = createRequire(new URL("./package.json", import.meta.url));

function sha256(buffer) {
  return createHash("sha256").update(buffer).digest("hex");
}

async function writeNotMeasured(reason) {
  const report = {
    target: "browser-worker",
    status: "NOT MEASURED",
    reason,
    generatedAt: new Date().toISOString(),
    nodeVersion: process.version,
    config: { warmup, runs },
    caveats: [
      "No browser proof was produced or measured; do not infer browser numbers from Node.",
      "Experimental Groth16/BLS12-381 profile; development fixed-seed fixture only.",
    ],
  };
  await mkdir(dirname(outPath), { recursive: true });
  await writeFile(outPath, `${JSON.stringify(report, null, 2)}\n`);
  console.error(`NOT MEASURED (browser Worker): ${reason}`);
  process.exitCode = 3;
}

let chromium;
try {
  chromium = require("playwright").chromium;
  if (!chromium) throw new Error("playwright did not export chromium");
} catch (error) {
  await writeNotMeasured(`Playwright is unavailable: ${String(error?.message ?? error)}`);
  process.exit(3);
}

const [indexHtml, workerMjs, pkgJs, wasm, fixtureText] = await Promise.all([
  readFile(join(webDir, "index.html")),
  readFile(join(webDir, "worker.mjs")),
  readFile(join(pkgDir, "groth16_bls12381_browser.js")),
  readFile(join(pkgDir, "groth16_bls12381_browser_bg.wasm")),
  readFile(join(artifactDir, "fixture.hex"), "utf8"),
]);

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

const profile = fixtureField(fixtureText, "PROFILE");
const circuit = decodeHex(fixtureField(fixtureText, "CIRCUIT"));
const publicInputs = decodeHex(fixtureField(fixtureText, "INPUTS"));
const fixtureProof = decodeHex(fixtureField(fixtureText, "PROOF"));
if (publicInputs.length !== 32) throw new Error("committed fixture public input must be one Fr");
if (BigInt(`0x${publicInputs.toString("hex")}`) !== 9n) {
  throw new Error("expected the committed square fixture public input to be 9");
}
assert.equal(fixtureProof.length, proofLen, "committed fixture proof envelope length");

// Page-side harness. It imports only the existing worker.mjs; the wasm package
// is still imported solely inside the Worker.
const benchPage = `// generated by bench-worker.mjs
const RUNS = ${runs};
const WARMUP = ${warmup};
const CALL_TIMEOUT_MS = 600000;
let nextId = 1;

function callWorker(worker, op, payload = {}, transfer = []) {
  const id = nextId++;
  return new Promise((resolve, reject) => {
    const timer = setTimeout(() => {
      cleanup();
      reject(new Error("worker " + op + " timed out after " + CALL_TIMEOUT_MS + " ms"));
    }, CALL_TIMEOUT_MS);
    const cleanup = () => {
      clearTimeout(timer);
      worker.removeEventListener("message", onMessage);
      worker.removeEventListener("error", onError);
    };
    const onMessage = ({ data }) => {
      if (data?.id !== id) return;
      cleanup();
      if (data.error) reject(new Error(data.error));
      else resolve(data);
    };
    const onError = event => {
      cleanup();
      reject(new Error(event.message || "worker error"));
    };
    worker.addEventListener("message", onMessage);
    worker.addEventListener("error", onError);
    worker.postMessage({ id, op, ...payload }, transfer);
  });
}

function hexToBytes(text) {
  if (text.length % 2 !== 0 || !/^[0-9a-fA-F]*$/.test(text)) {
    throw new Error("invalid fixture hex");
  }
  const out = new Uint8Array(text.length / 2);
  for (let i = 0; i < out.length; i++) out[i] = Number.parseInt(text.slice(i * 2, i * 2 + 2), 16);
  return out;
}

function toHex(bytes) {
  let text = "";
  for (const byte of bytes) text += byte.toString(16).padStart(2, "0");
  return text;
}

function fixtureField(text, key) {
  const prefix = key + "=";
  const line = text.split("\\n").find(candidate => candidate.startsWith(prefix));
  if (!line) throw new Error("fixture is missing " + key + "=");
  return line.slice(prefix.length);
}

async function fetchBytes(name) {
  const response = await fetch("./artifacts/" + name);
  if (!response.ok) throw new Error("missing artifact: " + name);
  return new Uint8Array(await response.arrayBuffer());
}

function checkProof(proof) {
  if (!(proof instanceof Uint8Array) || proof.length !== 276) {
    throw new Error("expected a 276-byte proof, got " + proof?.length);
  }
  const magic = new TextDecoder().decode(proof.subarray(0, 8));
  if (magic !== "RCG16B2P") throw new Error("bad proof magic: " + magic);
  const view = new DataView(proof.buffer, proof.byteOffset, proof.byteLength);
  if (view.getUint32(8, false) !== 2) throw new Error("bad codec version");
  if (view.getUint32(12, false) !== 2) throw new Error("bad profile id");
  if (view.getUint32(80, false) !== 192) throw new Error("bad body length");
}

async function proveOnce(worker, circuit, key, inputs, witnessTemplate) {
  const witness = witnessTemplate.slice();
  const wallStart = performance.now();
  const proved = await callWorker(
    worker,
    "prove",
    { circuit, key, publicInputs: inputs, witness },
    [witness.buffer],
  );
  const wallMs = performance.now() - wallStart;
  checkProof(proved.proof);
  if (proved.witnessZeroized !== true) throw new Error("Worker witness buffer was not zeroized");
  if (proved.metrics.inWorker !== true) throw new Error("prove did not run in a Worker");
  return {
    proveMs: proved.metrics.milliseconds,
    wallMs,
    proofBytes: proved.proof.length,
    memoryBytes: proved.metrics.memoryBytes,
    proofHex: toHex(proved.proof),
  };
}

async function run() {
  const crossOriginIsolated = globalThis.crossOriginIsolated === true;
  if (crossOriginIsolated !== false) {
    throw new Error("expected crossOriginIsolated === false, got " + crossOriginIsolated);
  }

  const [circuit, key, fixtureText] = await Promise.all([
    fetchBytes("circuit.bin"),
    fetchBytes("proving-key.bin"),
    fetchBytes("fixture.hex").then(bytes => new TextDecoder().decode(bytes)),
  ]);
  const inputs = hexToBytes(fixtureField(fixtureText, "INPUTS"));
  if (inputs.length !== 32) throw new Error("expected one 32-byte public input");
  const witnessTemplate = hexToBytes("00".repeat(31) + "03");

  // Cold starts before the Worker exists so worker startup and wasm
  // instantiation are included once, and only once, in the cold sample.
  const coldWallStart = performance.now();
  const worker = new Worker("./worker.mjs", { type: "module" });
  try {
    const coldProved = await proveOnce(worker, circuit, key, inputs, witnessTemplate);
    const coldWallMs = performance.now() - coldWallStart;

    const info = await callWorker(worker, "info");
    if (info.profile !== 2 || info.codecVersion !== 2) {
      throw new Error("unexpected profile/codec id from Worker");
    }
    if (info.metrics.inWorker !== true) throw new Error("info did not run in Worker");

    const warmupSamples = [];
    for (let index = 0; index < WARMUP; index++) {
      warmupSamples.push(await proveOnce(worker, circuit, key, inputs, witnessTemplate));
    }

    const warmSamples = [];
    for (let index = 0; index < RUNS; index++) {
      const sample = await proveOnce(worker, circuit, key, inputs, witnessTemplate);
      warmSamples.push({ index, ...sample });
    }

    const allProofs = [coldProved, ...warmupSamples, ...warmSamples];
    const distinctProofs = new Set(allProofs.map(sample => sample.proofHex)).size;
    const proofsDiffer = distinctProofs === allProofs.length;

    const result = {
      ok:
        proofsDiffer &&
        coldProved.proofBytes === 276 &&
        warmSamples.every(sample => sample.proofBytes === 276),
      profile: info.profile,
      codecVersion: info.codecVersion,
      inWorker: info.metrics.inWorker,
      crossOriginIsolated,
      sharedArrayBufferAvailable: typeof SharedArrayBuffer !== "undefined",
      publicInputsHex: toHex(inputs),
      circuitHex: toHex(circuit),
      cold: {
        wallMs: coldWallMs,
        proveMs: coldProved.proveMs,
        proofBytes: coldProved.proofBytes,
        memoryBytes: coldProved.memoryBytes,
        proofHex: coldProved.proofHex,
      },
      warmup: warmupSamples.map((sample, index) => ({ index, ...sample })),
      warm: warmSamples,
      distinctProofs,
      totalProofs: allProofs.length,
      proofsDiffer,
    };
    document.querySelector("#result").textContent = JSON.stringify({
      ok: result.ok,
      warmRuns: result.warm.length,
      proofsDiffer,
    });
    window.__benchResult = result;
    return result;
  } finally {
    worker.terminate();
  }
}

window.runBench = () =>
  run().catch(error => {
    const result = { ok: false, error: String(error?.stack ?? error) };
    document.querySelector("#result").textContent = JSON.stringify(result);
    window.__benchResult = result;
    return result;
  });
window.runBench();
`;

const benchHtml = `<!doctype html>
<meta charset="utf-8">
<title>Groth16/BLS12-381 Worker benchmark</title>
<div id="result">running</div>
<script type="module" src="/bench-page.mjs"></script>
`;

const routes = new Map([
  ["/", ["text/html; charset=utf-8", Buffer.from(benchHtml)]],
  ["/index.html", ["text/html; charset=utf-8", Buffer.from(benchHtml)]],
  ["/bench-page.mjs", ["text/javascript; charset=utf-8", Buffer.from(benchPage)]],
  ["/worker.mjs", ["text/javascript; charset=utf-8", workerMjs]],
  ["/pkg/groth16_bls12381_browser.js", ["text/javascript; charset=utf-8", pkgJs]],
  ["/pkg/groth16_bls12381_browser_bg.wasm", ["application/wasm", wasm]],
]);

// Deliberately no COOP/COEP: a single-thread Worker must run without
// cross-origin isolation, and no SharedArrayBuffer path is exercised.
const server = createServer(async (request, response) => {
  try {
    const pathname = new URL(request.url, "http://127.0.0.1").pathname;
    let route = routes.get(pathname);
    if (!route && pathname.startsWith("/artifacts/")) {
      const name = pathname.slice("/artifacts/".length);
      if (!/^[\w.-]+$/.test(name)) throw new Error("bad artifact name");
      route = ["application/octet-stream", await readFile(join(artifactDir, name))];
    }
    if (!route) {
      response.writeHead(404, { "content-type": "text/plain" }).end("not found");
      return;
    }
    response
      .writeHead(200, { "content-type": route[0], "cache-control": "no-store" })
      .end(route[1]);
  } catch {
    response.writeHead(404, { "content-type": "text/plain" }).end("not found");
  }
});
await new Promise(resolve => server.listen(0, "127.0.0.1", resolve));
const origin = `http://127.0.0.1:${server.address().port}`;
console.log(
  `Groth16/BLS12-381 Worker benchmark origin: ${origin} (no COOP/COEP, warmup=${warmup}, runs=${runs})`,
);

let browser;
let browserVersion = null;
let result;
try {
  try {
    browser = await chromium.launch({ headless: true, args: ["--no-sandbox"] });
  } catch (error) {
    await new Promise(resolve => server.close(resolve));
    await writeNotMeasured(`Chromium launch failed: ${String(error?.message ?? error)}`);
    process.exit(3);
  }
  browserVersion = browser.version();
  const page = await browser.newPage();
  const pageErrors = [];
  page.on("pageerror", error => pageErrors.push(String(error?.stack ?? error)));
  await page.goto(origin, { waitUntil: "load", timeout: 60_000 });
  await page.waitForFunction(
    () => window.__benchResult !== undefined,
    null,
    { timeout: 900_000 },
  );
  result = await page.evaluate(() => window.__benchResult);
  assert.deepEqual(pageErrors, [], `page errors: ${pageErrors.join("\n")}`);
} finally {
  await browser?.close();
  await new Promise(resolve => server.close(resolve));
}

assert.equal(result.error, undefined, result.error);
assert.equal(result.ok, true, "Worker prove benchmark did not succeed");
assert.equal(result.inWorker, true, "prove did not run in a Worker");
assert.equal(result.crossOriginIsolated, false, "expected a non-isolated origin");
assert.equal(result.profile, 2);
assert.equal(result.codecVersion, 2);
assert.equal(result.cold.proofBytes, proofLen);
assert.equal(result.warm.length, runs);
assert.equal(result.warmup.length, warmup);
assert.equal(result.proofsDiffer, true, "at least two proofs were identical");

// Node-side WASI verification. The module is compiled once; each proof gets a
// fresh WASI instance and stdin file, and only wasi.start is timed.
const wasiModule = await WebAssembly.compile(await readFile(wasiPath));
const verifyInputPath = join(dirname(outPath), "verify-input-worker.txt");
async function wasiVerify(proof, inputs) {
  assert.equal(proof.length, proofLen, "proof envelope length");
  writeFileSync(
    verifyInputPath,
    `${Buffer.from(proof).toString("hex")}\n${Buffer.from(inputs).toString("hex")}\n`,
  );
  const fd = openSync(verifyInputPath, "r");
  try {
    const wasi = new WASI({
      version: "preview1",
      args: [],
      env: {},
      preopens: {},
      stdin: fd,
      returnOnExit: true,
    });
    const instance = await WebAssembly.instantiate(wasiModule, {
      wasi_snapshot_preview1: wasi.wasiImport,
    });
    const start = performance.now();
    const code = wasi.start(instance);
    return {
      code,
      ms: performance.now() - start,
      wasmLinearMemoryHighWaterBytes: instance.exports.memory.buffer.byteLength,
    };
  } finally {
    closeSync(fd);
  }
}

const publicInputsBytes = Buffer.from(result.publicInputsHex, "hex");

const coldVerify = await wasiVerify(Buffer.from(result.cold.proofHex, "hex"), publicInputsBytes);
assert.equal(coldVerify.code, 0, "WASI verifier rejected the cold browser proof");

const warmupVerified = [];
for (const sample of result.warmup) {
  const check = await wasiVerify(Buffer.from(sample.proofHex, "hex"), publicInputsBytes);
  assert.equal(check.code, 0, "WASI verifier rejected a warmup browser proof");
  warmupVerified.push(check);
}

const warmVerified = [];
for (const sample of result.warm) {
  const check = await wasiVerify(Buffer.from(sample.proofHex, "hex"), publicInputsBytes);
  assert.equal(check.code, 0, `WASI verifier rejected warm proof ${sample.index}`);
  warmVerified.push(check);
}

const fixtureVerify = await wasiVerify(fixtureProof, publicInputs);
assert.equal(fixtureVerify.code, 0, "WASI verifier rejected the committed fixture proof");

const tampered = Buffer.from(result.warm[0].proofHex, "hex");
tampered[tampered.length - 1] ^= 1;
const tamperedVerify = await wasiVerify(tampered, publicInputsBytes);
assert.equal(tamperedVerify.code, 1, "WASI verifier accepted a tampered browser proof");

const wrongInputs = Buffer.from(publicInputsBytes);
wrongInputs[wrongInputs.length - 1] ^= 1;
const wrongInputVerify = await wasiVerify(Buffer.from(result.warm[0].proofHex, "hex"), wrongInputs);
assert.equal(wrongInputVerify.code, 1, "WASI verifier accepted a wrong public input");

function stats(values) {
  if (values.length === 0) return null;
  const sorted = [...values].sort((a, b) => a - b);
  const mean = values.reduce((sum, value) => sum + value, 0) / values.length;
  const percentile = p => {
    const rank = (sorted.length - 1) * (p / 100);
    const low = Math.floor(rank);
    const high = Math.ceil(rank);
    if (low === high) return sorted[low];
    return sorted[low] + (sorted[high] - sorted[low]) * (rank - low);
  };
  return {
    count: values.length,
    min: sorted[0],
    p50: percentile(50),
    p95: percentile(95),
    mean,
    max: sorted[sorted.length - 1],
    method: "percentiles use linear interpolation between closest ranks (R-7) on sorted samples",
  };
}

const warmSamples = result.warm.map((sample, index) => ({
  index,
  proveMs: sample.proveMs,
  wallMs: sample.wallMs,
  verifyMs: warmVerified[index].ms,
  proofBytes: sample.proofBytes,
  memoryBytes: sample.memoryBytes,
  verified: warmVerified[index].code === 0,
}));

const report = {
  target: "browser-worker",
  status: "PASS",
  generatedAt: new Date().toISOString(),
  environment: {
    nodeVersion: process.version,
    browserVersion,
    chromiumExecutable: chromium.executablePath(),
    headless: true,
    crossOriginIsolated: result.crossOriginIsolated,
    sharedArrayBufferAvailable: result.sharedArrayBufferAvailable,
    coopCoep: "not set",
    hardware: "NOT RECORDED",
  },
  fixture: {
    path: join(artifactDir, "fixture.hex"),
    sha256: sha256(fixtureText),
    profile,
    circuitSha256: sha256(circuit),
    circuitBytes: circuit.length,
    publicInputsBytes: publicInputs.length,
    publicInputInteger: publicInputs.toString("hex").replace(/^0+/, "") || "0",
    witness: "synthetic test witness 3 (00...03); not stored in the fixture",
    semantics: "square: public[0] = private[0]^2 (9 = 3^2)",
  },
  config: {
    warmup,
    runs,
    cold:
      "the first prove after Worker construction; includes worker startup and wasm fetch/compile/instantiate",
    warm:
      "measured after the cold sample and warmup; each proof uses fresh Web Crypto entropy",
  },
  cold: {
    wallMs: result.cold.wallMs,
    proveMs: result.cold.proveMs,
    verifyMs: coldVerify.ms,
    proofBytes: result.cold.proofBytes,
    memoryBytes: result.cold.memoryBytes,
    verified: coldVerify.code === 0,
  },
  warmup: result.warmup.map((sample, index) => ({
    index,
    proveMs: sample.proveMs,
    wallMs: sample.wallMs,
    verifyMs: warmupVerified[index].ms,
    proofBytes: sample.proofBytes,
    memoryBytes: sample.memoryBytes,
    verified: warmupVerified[index].code === 0,
  })),
  warm: {
    stats: {
      proveMs: stats(warmSamples.map(sample => sample.proveMs)),
      wallMs: stats(warmSamples.map(sample => sample.wallMs)),
      verifyMs: stats(warmSamples.map(sample => sample.verifyMs)),
      memoryBytes: stats(warmSamples.map(sample => sample.memoryBytes)),
    },
    samples: warmSamples,
  },
  proof: {
    bytes: result.cold.proofBytes,
    totalProofs: result.totalProofs,
    distinctProofs: result.distinctProofs,
    proofsDiffer: result.proofsDiffer,
    envelope: "RCG16B2P v2 profile 2, 276 bytes",
  },
  verification: {
    wasi: {
      verifierPath: wasiPath,
      verifierSha256: sha256(await readFile(wasiPath)),
      allWorkerProofsVerified:
        coldVerify.code === 0 &&
        warmupVerified.every(check => check.code === 0) &&
        warmVerified.every(check => check.code === 0),
      committedFixtureProofVerified: fixtureVerify.code === 0,
      tamperedProofRejected: tamperedVerify.code === 1,
      wrongPublicInputRejected: wrongInputVerify.code === 1,
      verifierWasmLinearMemoryHighWaterBytes: fixtureVerify.wasmLinearMemoryHighWaterBytes,
    },
  },
  caveats: [
    "Experimental Groth16/BLS12-381 profile with a development fixed-seed fixture; not a ceremony, audit, or production performance approval.",
    "Single machine; hardware is NOT RECORDED. These numbers are not a portable guarantee.",
    "Single-thread module Worker with no COOP/COEP and no SharedArrayBuffer claim. No multi-threaded or mobile claim.",
    "WASI verification timing is not an ICP instruction/cycle measurement.",
    "Node smoke numbers are not browser numbers; only this Worker run is reported as browser evidence.",
  ],
};

await mkdir(dirname(outPath), { recursive: true });
await writeFile(outPath, `${JSON.stringify(report, null, 2)}\n`);

const csvPath = join(dirname(outPath), "worker-samples.csv");
const csvRows = [
  "phase,index,prove_ms,wall_ms,verify_ms,proof_bytes,memory_bytes,verified",
  [
    "cold",
    0,
    report.cold.proveMs,
    report.cold.wallMs,
    report.cold.verifyMs,
    report.cold.proofBytes,
    report.cold.memoryBytes,
    report.cold.verified,
  ].join(","),
  ...report.warmup.map(sample =>
    [
      "warmup",
      sample.index,
      sample.proveMs,
      sample.wallMs,
      sample.verifyMs,
      sample.proofBytes,
      sample.memoryBytes,
      sample.verified,
    ].join(","),
  ),
  ...report.warm.samples.map(sample =>
    [
      "warm",
      sample.index,
      sample.proveMs,
      sample.wallMs,
      sample.verifyMs,
      sample.proofBytes,
      sample.memoryBytes,
      sample.verified,
    ].join(","),
  ),
];
await writeFile(csvPath, `${csvRows.join("\n")}\n`);

console.log(
  JSON.stringify({
    status: report.status,
    browserVersion,
    nodeVersion: process.version,
    coldProveWallMs: report.cold.wallMs,
    warmProveP50Ms: report.warm.stats.proveMs.p50,
    warmProveP95Ms: report.warm.stats.proveMs.p95,
    warmVerifyP50Ms: report.warm.stats.verifyMs.p50,
    warmVerifyP95Ms: report.warm.stats.verifyMs.p95,
    proofBytes: report.proof.bytes,
    distinctProofs: report.proof.distinctProofs,
    allWorkerProofsVerified: report.verification.wasi.allWorkerProofsVerified,
    tamperedProofRejected: report.verification.wasi.tamperedProofRejected,
    wrongPublicInputRejected: report.verification.wasi.wrongPublicInputRejected,
    json: outPath,
    csv: csvPath,
  }),
);
