// Browser Worker smoke for the experimental Groth16/BLS12-381 prover.
//
// Serves index.html / page.mjs / worker.mjs / pkg/* and the CI artifact
// directory over a plain HTTP origin **without** COOP/COEP, then drives
// headless Chromium. The page prepares the proving key once in a single-thread
// module Worker, proves twice with the cached prepared key, releases it and
// checks the negative lifecycle cases; this script then verifies the Worker
// proof and the committed fixture proof with the pinned WASI verifier.
//
// This does not test threads, SharedArrayBuffer, multi-threaded proving,
// mobile browsers, or ICP. If Playwright/Chromium is unavailable, the CI script
// prints NOT MEASURED instead of running this file.
//
// Usage: node smoke.mjs <artifact-dir> <wasi-verifier.wasm> <report.json>
import assert from "node:assert/strict";
import { readFile, writeFile } from "node:fs/promises";
import { createServer } from "node:http";
import { createRequire } from "node:module";
import { openSync, closeSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { performance } from "node:perf_hooks";
import { WASI } from "node:wasi";

const webDir = fileURLToPath(new URL(".", import.meta.url));
const [artifactDir, wasiPath, reportPath] = process.argv.slice(2);
if (!artifactDir || !wasiPath || !reportPath) {
  throw new Error("usage: node smoke.mjs <artifact-dir> <wasi-verifier.wasm> <report.json>");
}
const pkgDir = join(webDir, "pkg");

// T01 cross-runtime KAT expected digests: the Rust `prf_kat_cases` literals
// re-encoded as canonical 32-byte big-endian Fr hex. The Worker must return
// these exact strings from `prf_digest_hex`.
const T01_EXPECTED = [
  "2d760560a0179f6afb6c050cd4b7dfcf01e56eb7a388835356c2b6a62bf1c2b8",
  "5dc82f0e980a0381665b6c1d5757dc25f2b367f93aca5f4e70229c0d27ff1666",
  "671cc2ad1cc7b58d50cac0f79db4c8312c2e665aa809f15e53757c075060a6ef",
  "5085d7ca2c1e620672c2da442fd6c6b2181d660231c7ac75eebac0dd305a9048",
  "0033af1f4f5c2e69e546dedde5a8c5e46fe2939bbd438df19b206ee13e59a80e",
  "680a007072c8ac7ad00d5d35935be26a4702f60737347fca9da648ddf08cb321",
  "0106f5f58a687d47c68235834c3a46f843d253af0207f417409ad8e7db8d8e9b",
];
const T01_POSEIDON_EXPECTED = [
  "48fe0b1331196f6cdb33a7c6e5af61b76fd388e1ef1d3d418be5147f0e4613d4",
  "6d6f8106657f1f4d7babcbaf436a9d7669c04e726e5896d89317d9833e5fa9be",
  "552f67590dc235deab3edc5f6d3250a36580d241b01735290881d1902f017004",
];
const T01_MERKLE_EXPECTED =
  "7380346e644c7ac0783d8c80ce7bd2aa8697742d434e40db5966eb552faf78d6";

const [indexHtml, pageMjs, workerMjs, pkgJs, wasm] = await Promise.all([
  readFile(join(webDir, "index.html")),
  readFile(join(webDir, "page.mjs")),
  readFile(join(webDir, "worker.mjs")),
  readFile(join(pkgDir, "groth16_bls12381_browser.js")),
  readFile(join(pkgDir, "groth16_bls12381_browser_bg.wasm")),
]);

const artifactRoutes = new Map();
async function artifact(name) {
  if (!artifactRoutes.has(name)) artifactRoutes.set(name, await readFile(join(artifactDir, name)));
  return artifactRoutes.get(name);
}

const routes = new Map([
  ["/", ["text/html; charset=utf-8", indexHtml]],
  ["/index.html", ["text/html; charset=utf-8", indexHtml]],
  ["/page.mjs", ["text/javascript; charset=utf-8", pageMjs]],
  ["/worker.mjs", ["text/javascript; charset=utf-8", workerMjs]],
  ["/pkg/groth16_bls12381_browser.js", ["text/javascript; charset=utf-8", pkgJs]],
  ["/pkg/groth16_bls12381_browser_bg.wasm", ["application/wasm", wasm]],
]);

// Deliberately no Cross-Origin-Opener-Policy / Cross-Origin-Embedder-Policy:
// the single-thread Worker must work without cross-origin isolation.
const server = createServer(async (request, response) => {
  try {
    const pathname = new URL(request.url, "http://127.0.0.1").pathname;
    let route = routes.get(pathname);
    if (!route && pathname.startsWith("/artifacts/")) {
      const name = pathname.slice("/artifacts/".length);
      if (!/^[\w.-]+$/.test(name)) throw new Error("bad artifact name");
      route = ["application/octet-stream", await artifact(name)];
    }
    if (!route) {
      response.writeHead(404, { "content-type": "text/plain" }).end("not found");
      return;
    }
    response
      .writeHead(200, {
        "content-type": route[0],
        "cache-control": "no-store",
      })
      .end(route[1]);
  } catch {
    response.writeHead(404, { "content-type": "text/plain" }).end("not found");
  }
});
await new Promise(resolve => server.listen(0, "127.0.0.1", resolve));
const origin = `http://127.0.0.1:${server.address().port}`;
console.log(`Groth16/BLS12-381 browser smoke origin: ${origin} (no COOP/COEP)`);

const require = createRequire(new URL("./package.json", import.meta.url));
const { chromium } = require("playwright");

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

async function wasiVerify(proof, inputs) {
  assert.equal(proof.length, 276, "proof envelope length");
  const file = join(artifactDir, "verify-input.txt");
  writeFileSync(file, `${Buffer.from(proof).toString("hex")}\n${Buffer.from(inputs).toString("hex")}\n`);
  const fd = openSync(file, "r");
  try {
    const wasi = new WASI({ version: "preview1", args: [], env: {}, preopens: {}, stdin: fd, returnOnExit: true });
    const module = await WebAssembly.compile(await readFile(wasiPath));
    const instance = await WebAssembly.instantiate(module, { wasi_snapshot_preview1: wasi.wasiImport });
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

const fixtureText = (await artifact("fixture.hex")).toString("utf8");
const fixtureInputs = decodeHex(fixtureField(fixtureText, "INPUTS"));
const fixtureProof = decodeHex(fixtureField(fixtureText, "PROOF"));

let browser;
let browserVersion = null;
let result;
try {
  browser = await chromium.launch({ headless: true, args: ["--no-sandbox"] });
  browserVersion = browser.version();
  const page = await browser.newPage();
  const pageErrors = [];
  page.on("pageerror", error => pageErrors.push(String(error?.stack ?? error)));
  await page.goto(origin, { waitUntil: "load", timeout: 60_000 });
  await page.waitForFunction(() => window.__bls12381Result !== undefined, null, { timeout: 600_000 });
  result = await page.evaluate(() => window.__bls12381Result);
  // Persist the Worker proof as soon as it exists. The cross-runtime matrix
  // consumes browser-proof.bin and a later assertion failure must not remove
  // evidence of the proof that was actually produced.
  if (Array.isArray(result?.proof) && result.proof.length === 276) {
    await writeFile(join(artifactDir, "browser-proof.bin"), Buffer.from(result.proof));
  }
  if (Array.isArray(result?.inputs) && result.inputs.length > 0) {
    await writeFile(join(artifactDir, "public-inputs.bin"), Buffer.from(result.inputs));
  }
  assert.deepEqual(pageErrors, [], `page errors: ${pageErrors.join("\n")}`);
} finally {
  await browser?.close();
  await new Promise(resolve => server.close(resolve));
}

assert.equal(result.error, undefined, result.error);
assert.equal(result.ok, true, "Worker prove roundtrip did not succeed");
assert.equal(result.inWorker, true, "prove did not run in a Worker");
assert.equal(result.crossOriginIsolated, false, "expected a non-isolated origin");
assert.equal(result.profile, 2);
assert.equal(result.codecVersion, 2);
assert.ok(result.t01Kat, "missing T01 cross-runtime KAT result");
assert.equal(result.t01Kat.cases, 7, "T01 KAT did not run seven cases");
assert.equal(result.t01Kat.matches, true, "T01 KAT did not match the Rust native digests");
assert.equal(result.t01Kat.inWorker, true, "T01 KAT did not run in the Worker");
assert.deepEqual(
  result.t01Kat.wasm.map(entry => entry.digest),
  T01_EXPECTED,
  "T01 KAT Worker digests drifted from the pinned Rust vectors",
);
assert.ok(result.t01Kat.poseidon, "missing T01 Poseidon KAT result");
assert.equal(result.t01Kat.poseidon.cases, 3, "T01 Poseidon KAT did not run three cases");
assert.equal(result.t01Kat.poseidon.matches, true, "T01 Poseidon KAT did not match");
assert.equal(result.t01Kat.poseidon.inWorker, true, "T01 Poseidon KAT did not run in the Worker");
assert.deepEqual(
  result.t01Kat.poseidon.wasm.map(entry => entry.digest),
  T01_POSEIDON_EXPECTED,
  "T01 Poseidon Worker digests drifted from the pinned Rust vectors",
);
assert.ok(result.t01Kat.merkle, "missing T01 Merkle KAT result");
assert.equal(result.t01Kat.merkle.matches, true, "T01 Merkle root did not match");
assert.equal(result.t01Kat.merkle.inWorker, true, "T01 Merkle KAT did not run in the Worker");
assert.equal(result.t01Kat.merkle.root, T01_MERKLE_EXPECTED, "T01 Merkle root drifted");
assert.equal(result.proofBytes, 276);
assert.equal(result.proof.length, 276);
assert.equal(result.proofsDiffer, true, "two proofs were identical");
assert.equal(result.rejectsBadWitness, true, "bad witness was accepted");
assert.equal(result.rejectsEntropyFailure, true, "entropy failure did not fail closed");
assert.equal(result.witnessZeroized, true, "Worker witness buffer was not zeroized");
assert.ok(Number.isInteger(result.handle) && result.handle > 0, "missing prepared handle");
assert.equal(result.preparedCountAfterPrepare, 1, "prepare did not cache one handle");
assert.equal(result.preparedCount, 0, "release did not empty the prepared cache");
assert.equal(result.preparedBytes, 0, "release did not free prepared bytes");
assert.equal(result.rejectsDoubleRelease, true, "double release was accepted");
assert.equal(result.rejectsReleasedHandle, true, "a released handle was accepted");
assert.equal(result.rejectsZeroHandle, true, "handle 0 was accepted");
assert.equal(result.rejectsUnknownHandle, true, "an unknown handle was accepted");
assert.ok(result.metrics.prepareMs > 0, "prepare time was not measured");
assert.ok(result.metrics.firstProveMs > 0, "first prove time was not measured");
assert.ok(result.metrics.cachedProveMs > 0, "cached prove time was not measured");

const browserProof = Buffer.from(result.proof);
await writeFile(join(artifactDir, "browser-proof.bin"), browserProof);
await writeFile(join(artifactDir, "public-inputs.bin"), Buffer.from(result.inputs));
const browserVerify = await wasiVerify(browserProof, Buffer.from(result.inputs));
assert.equal(browserVerify.code, 0, "WASI verifier rejected the browser Worker proof");
const fixtureVerify = await wasiVerify(fixtureProof, fixtureInputs);
assert.equal(fixtureVerify.code, 0, "WASI verifier rejected the committed fixture proof");
const tampered = Buffer.from(browserProof);
tampered[tampered.length - 1] ^= 1;
const tamperedVerify = await wasiVerify(tampered, Buffer.from(result.inputs));
assert.equal(tamperedVerify.code, 1, "WASI verifier accepted a tampered browser proof");

const report = {
  browserVersion,
  nodeVersion: process.version,
  t01Kat: result.t01Kat,
  browser: {
    prepareMs: result.metrics.prepareMs,
    firstProveMs: result.metrics.firstProveMs,
    cachedProveMs: result.metrics.cachedProveMs,
    // Backwards-compatible aliases: proveMs is the first (post-prepare) proof.
    proveMs: result.metrics.proveMs,
    secondProveMs: result.metrics.secondProveMs,
    wasmLinearMemoryHighWaterBytes: result.metrics.memoryBytes,
    inWorker: result.inWorker,
    crossOriginIsolated: result.crossOriginIsolated,
    sharedArrayBufferAvailable: result.sharedArrayBufferAvailable,
    proofsDiffer: result.proofsDiffer,
    rejectsBadWitness: result.rejectsBadWitness,
    rejectsEntropyFailure: result.rejectsEntropyFailure,
    rejectsDoubleRelease: result.rejectsDoubleRelease,
    rejectsReleasedHandle: result.rejectsReleasedHandle,
    rejectsZeroHandle: result.rejectsZeroHandle,
    rejectsUnknownHandle: result.rejectsUnknownHandle,
    witnessZeroized: result.witnessZeroized,
    preparedCountAfterPrepare: result.preparedCountAfterPrepare,
    preparedBytesAfterPrepare: result.preparedBytesAfterPrepare,
    preparedCount: result.preparedCount,
    preparedBytes: result.preparedBytes,
    keyBytes: result.keyBytes,
  },
  wasi: {
    browserProofVerifies: browserVerify.code === 0,
    committedFixtureVerifies: fixtureVerify.code === 0,
    tamperedRejected: tamperedVerify.code === 1,
    ms: browserVerify.ms,
    wasmLinearMemoryHighWaterBytes: browserVerify.wasmLinearMemoryHighWaterBytes,
  },
  note: "Single-thread Browser Worker smoke with no COOP/COEP or SharedArrayBuffer claim. WASI timing is not an ICP instruction/cycle measurement.",
};
await writeFile(reportPath, `${JSON.stringify(report, null, 2)}\n`);
console.log(JSON.stringify(report));
