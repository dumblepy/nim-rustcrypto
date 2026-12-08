// Browser smoke for the opt-in Zakura namespace.
//
// Serves index.html / page.mjs / worker.mjs / pkg/* from this directory over a
// plain HTTP origin **without** COOP/COEP headers, then drives headless
// Chromium. The page prepares, proves and verifies the built-in cubic circuit
// (x=3 => public y=35) in a module Web Worker, then exercises the negative
// paths: tampered proof, wrong public instance, mismatched pinned VK digest
// and a released handle.
//
// This is deliberately a single-thread Worker test. It does not test threads,
// SharedArrayBuffer, COOP/COEP, a multi-threaded prover, ICP, mobile Safari /
// Android, or key artifacts.
//
// Usage: node smoke.mjs [artifact-dir]
import assert from "node:assert/strict";
import { readFile, writeFile } from "node:fs/promises";
import { createServer } from "node:http";
import { createRequire } from "node:module";
import { join } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";

const webDir = fileURLToPath(new URL(".", import.meta.url));
const artifactDir = process.argv[2];
const pkgDir = join(webDir, "pkg");
const jsFile = "zakura_web.js";
const wasmFile = "zakura_web_bg.wasm";

const [indexHtml, pageMjs, workerMjs, pkgJs, wasm] = await Promise.all([
  readFile(join(webDir, "index.html")),
  readFile(join(webDir, "page.mjs")),
  readFile(join(webDir, "worker.mjs")),
  readFile(join(pkgDir, jsFile)),
  readFile(join(pkgDir, wasmFile)),
]);

const routes = new Map([
  ["/", ["text/html; charset=utf-8", indexHtml]],
  ["/index.html", ["text/html; charset=utf-8", indexHtml]],
  ["/page.mjs", ["text/javascript; charset=utf-8", pageMjs]],
  ["/worker.mjs", ["text/javascript; charset=utf-8", workerMjs]],
  [`/pkg/${jsFile}`, ["text/javascript; charset=utf-8", pkgJs]],
  [`/pkg/${wasmFile}`, ["application/wasm", wasm]],
]);

// Deliberately no Cross-Origin-Opener-Policy / Cross-Origin-Embedder-Policy:
// the single-thread Worker must work without cross-origin isolation and
// without SharedArrayBuffer.
const server = createServer((request, response) => {
  const pathname = new URL(request.url, "http://127.0.0.1").pathname;
  const route = routes.get(pathname);
  if (!route) {
    response.writeHead(404, { "content-type": "text/plain" }).end("not found");
    return;
  }
  const [contentType, body] = route;
  response
    .writeHead(200, {
      "content-type": contentType,
      "cache-control": "no-store",
    })
    .end(body);
});
await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
const origin = `http://127.0.0.1:${server.address().port}`;
console.log(`Zakura browser smoke origin: ${origin} (no COOP/COEP)`);

const require = createRequire(
  new URL("../groth16-prover/package.json", import.meta.url),
);
const { chromium } = require("playwright");

let browser;
let result;
try {
  browser = await chromium.launch({ headless: true, args: ["--no-sandbox"] });
  const page = await browser.newPage();
  const pageErrors = [];
  page.on("pageerror", (error) => pageErrors.push(String(error?.stack ?? error)));
  page.on("console", (message) => {
    if (message.type() === "error") console.error("browser console:", message.text());
  });
  await page.goto(origin, { waitUntil: "load", timeout: 60_000 });
  await page.waitForFunction(() => window.__zakuraResult !== undefined, null, {
    timeout: 600_000,
  });
  result = await page.evaluate(() => window.__zakuraResult);
  assert.deepEqual(pageErrors, [], `page errors: ${pageErrors.join("\n")}`);
} finally {
  await browser?.close();
  await new Promise((resolve) => server.close(resolve));
}

// --- Worker/origin evidence -------------------------------------------------
assert.equal(result.error, undefined, result.error);
assert.equal(result.ok, true, "cubic Worker roundtrip did not succeed");
assert.equal(result.worker, true, "prepare/prove/verify did not run in a Worker");
assert.equal(result.inWorker, true, "result.inWorker must be true");
assert.equal(result.crossOriginIsolated, false, "expected a non-isolated origin");
assert.equal(result.capabilities, 15, "expected prepare|prove|verify|verifyPinned");
assert.equal(result.cubicCircuitId, 1);
assert.equal(typeof result.handle, "string");
assert.ok(result.handle.length > 0, "missing prepared handle");

assert.equal(result.prepare.inWorker, true, "prepare did not run in the Worker");
assert.equal(result.prove.inWorker, true, "prove did not run in the Worker");
assert.equal(result.verify.inWorker, true, "verify did not run in the Worker");
assert.equal(result.verify.pinnedInWorker, true);

// --- Proof and pinned-VK evidence ------------------------------------------
assert.ok(result.prove.proofBytes > 0, "empty proof");
assert.equal(result.proofBytes, result.prove.proofBytes);
assert.equal(result.prove.proof.length, result.prove.proofBytes);
assert.equal(result.prepare.vkDigestBytes, 32, "VK digest must be 32 bytes");
assert.equal(result.vkDigestBytes, 32);
assert.equal(result.prepare.vkDigest.length, 32);
assert.equal(result.prove.witnessZeroized, true, "worker witness was not zeroized");
assert.equal(result.verify.ok, true, "honest proof did not verify");
assert.equal(result.verify.pinnedOk, true, "honest proof did not verify pinned");

// --- Negative paths ---------------------------------------------------------
assert.equal(result.tamperedProof.ok, false, "tampered proof was accepted");
assert.equal(result.wrongInstance.ok, false, "wrong public instance was accepted");
assert.equal(result.wrongInstance.x, 4);
assert.equal(result.pinMismatch.rejected, true, "mismatched pinned VK digest was accepted");
assert.match(
  result.pinMismatch.error,
  /VerifyingKeyMismatch/,
  "pin mismatch error name",
);
assert.equal(result.postRelease.rejected, true, "released handle was accepted");
assert.match(
  result.postRelease.error,
  /InvalidHandle/,
  "released handle error name",
);

// --- Envelope wire checks ---------------------------------------------------
const instances = Uint8Array.from(result.prove.instances);
// "RCZKURIN" | version | profile | circuit | circuit_version | k
// | column_count | value_count | y[32] = 68 bytes.
assert.equal(instances.length, 8 + 20 + 4 + 4 + 32);
assert.equal(Buffer.from(instances.subarray(0, 8)).toString("ascii"), "RCZKURIN");
const instancesView = new DataView(
  instances.buffer,
  instances.byteOffset,
  instances.byteLength,
);
assert.equal(instancesView.getUint32(8, false), 1, "codec version");
assert.equal(instancesView.getUint32(12, false), 1, "profile id");
assert.equal(instancesView.getUint32(16, false), 1, "cubic circuit id");
assert.equal(instancesView.getUint32(20, false), 1, "circuit version");
assert.equal(instancesView.getUint32(24, false), 8, "k");
assert.equal(instancesView.getUint32(28, false), 1, "column count");
assert.equal(instancesView.getUint32(32, false), 1, "value count");
assert.equal(instances.at(-1), 35, "expected public y = 35");

const proof = Uint8Array.from(result.prove.proof);
assert.equal(Buffer.from(proof.subarray(0, 8)).toString("ascii"), "RCZKURPF");
const proofView = new DataView(proof.buffer, proof.byteOffset, proof.byteLength);
assert.equal(proofView.getUint32(8, false), 1, "codec version");
assert.equal(proofView.getUint32(12, false), 1, "profile id");
assert.equal(proofView.getUint32(16, false), 1, "cubic circuit id");
assert.equal(proofView.getUint32(20, false), 1, "circuit version");
assert.equal(proofView.getUint32(24, false), 8, "k");
assert.equal(
  proof.length,
  32 + proofView.getUint32(28, false),
  "proof envelope length",
);

// --- Independent Node recheck ----------------------------------------------
// Verify the Worker-produced proof in Node's own wasm instance. The handle is
// process-local, so Node prepares its own deterministic key for the same
// circuit/k; deterministic params/keygen makes the pinned digest equal.
const bindings = await import(pathToFileURL(join(pkgDir, jsFile)));
await bindings.default({ module_or_path: wasm });
const nodeHandle = bindings.zakura_prepare_cubic(8);
let nodeRecheck;
try {
  const nodeDigest = bindings.zakura_vk_digest(nodeHandle);
  assert.equal(
    Buffer.from(nodeDigest).toString("hex"),
    Buffer.from(result.prepare.vkDigest).toString("hex"),
    "Node and browser VK digests differ",
  );
  const nodeVerifyStarted = performance.now();
  assert.equal(
    bindings.zakura_verify(nodeHandle, proof, instances),
    true,
    "Node could not verify the Worker-produced proof",
  );
  nodeRecheck = {
    ok: true,
    verifyMs: performance.now() - nodeVerifyStarted,
    vkDigestMatches: true,
  };
} finally {
  bindings.zakura_release(nodeHandle);
}

const report = {
  ok: result.ok,
  worker: result.worker,
  inWorker: result.inWorker,
  inWorkerDetail: {
    prepare: result.prepare.inWorker,
    prove: result.prove.inWorker,
    verify: result.verify.inWorker,
  },
  crossOriginIsolated: result.crossOriginIsolated,
  sharedArrayBufferAvailable: result.sharedArrayBufferAvailable,
  capabilities: result.capabilities,
  wasmBytes: wasm.length,
  proofBytes: result.prove.proofBytes,
  vkDigestBytes: result.prepare.vkDigestBytes,
  negative: {
    tamperedProof: result.tamperedProof.ok,
    wrongInstance: result.wrongInstance.ok,
    pinMismatchRejected: result.pinMismatch.rejected,
    postReleaseRejected: result.postRelease.rejected,
  },
  chromiumVersion: browser?.version() ?? null,
  nodeVersion: process.version,
  nodeRecheck,
  singleThreadOnly: true,
};

if (artifactDir) {
  await writeFile(
    join(artifactDir, "zakura-browser-report.json"),
    JSON.stringify(report, null, 2) + "\n",
  );
}
console.log(JSON.stringify(report, null, 2));
console.log("Zakura browser Web Worker smoke: PASS (single-thread)");
console.log(
  "ST-only: threads, SharedArrayBuffer, COOP/COEP, and the MT prover were NOT tested.",
);
