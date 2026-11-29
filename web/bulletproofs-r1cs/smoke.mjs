import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { readFile, writeFile } from "node:fs/promises";
import { createServer } from "node:http";
import { createRequire } from "node:module";
import { join } from "node:path";
import { pathToFileURL } from "node:url";
import { WASI } from "node:wasi";

const [dir, wasiModule] = process.argv.slice(2);
const require = createRequire(new URL("../groth16-prover/package.json", import.meta.url));
const { chromium } = require("playwright");
const read = (name) => readFile(join(dir, name));
const [circuit, publicInputs, witness, context, native] = await Promise.all(
  ["circuit", "public", "witness", "context", "native"].map((name) => read(name + ".bin")),
);

// New envelope constants: `BPR1C`/`BPR1P` + revision u16 = 2.
const CIRCUIT_HEADER_BYTES = 23;
const PROOF_HEADER_BYTES = 47;
const PROOF_COMMITTED_OFFSET = 39;
const PROOF_BODY_LEN_OFFSET = 43;
const INSPECT_BYTES = 91;
const MAX_PROOF_BYTES = 3536;
const MAX_CONTEXT_BYTES = 1024;

const sha256 = (bytes) => createHash("sha256").update(bytes).digest();

function readMagic(bytes, expected) {
  assert.equal(Buffer.from(bytes.subarray(0, expected.length)).toString("latin1"), expected);
}

function parseInspect(bytes) {
  assert.equal(bytes.length, INSPECT_BYTES);
  readMagic(bytes, "BPR1I");
  const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
  assert.equal(view.getUint16(5, true), 2);
  return {
    circuitId: bytes.subarray(7, 39),
    specRevision: view.getUint16(5, true),
    publicInputs: view.getUint32(39, true),
    witness: view.getUint32(43, true),
    committed: view.getUint32(47, true),
    constraints: view.getUint32(51, true),
    linearConstraints: view.getUint32(55, true),
    multiplyConstraints: view.getUint32(59, true),
    totalTerms: view.getUint32(63, true),
    actualGates: view.getUint32(67, true),
    paddedGates: view.getUint32(71, true),
    proofBodyLen: view.getUint32(75, true),
    proofLen: view.getUint32(79, true),
    generatorBytes: view.getUint32(83, true),
    circuitBytes: view.getUint32(87, true),
  };
}

function parseCircuitHeader(bytes) {
  assert(bytes.length >= CIRCUIT_HEADER_BYTES);
  readMagic(bytes, "BPR1C");
  const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
  assert.equal(view.getUint16(5, true), 2);
  return {
    publicInputs: view.getUint32(7, true),
    witness: view.getUint32(11, true),
    committed: view.getUint32(15, true),
    constraints: view.getUint32(19, true),
  };
}

function proofLayout(actualGates) {
  const paddedGates = 2 ** Math.ceil(Math.log2(Math.max(1, actualGates)));
  const proofBodyLen = 1 + (13 + 2 * Math.log2(paddedGates)) * 32;
  return { paddedGates, proofBodyLen };
}

function assertRejects(fn, code) {
  try {
    fn();
  } catch (error) {
    assert.equal(error, code, `expected status ${code}, got ${error}`);
    return;
  }
  assert.fail(`expected status ${code}`);
}

function assertControlled(fn) {
  try {
    const value = fn();
    assert.equal(value, false, "malformed input must return false or a status error");
    return false;
  } catch (error) {
    assert(
      Number.isInteger(error) && error >= -7 && error <= -1,
      `unexpected exception ${error}`,
    );
    return error;
  }
}

const jsFile = "pkg/bulletproofs_r1cs_web.js";
const wasmFile = "pkg/bulletproofs_r1cs_web_bg.wasm";
const wasm = await read(wasmFile);
const bindings = await import(pathToFileURL(join(dir, jsFile)));
const { memory } = await bindings.default({ module_or_path: wasm });
const nativeInspect = await read("inspect.bin").catch(() => undefined);

// ---- circuit metadata / inspect round-trip ---------------------------------
const header = parseCircuitHeader(circuit);
const inspectBytes = bindings.inspect(circuit);
assert.deepEqual(Buffer.from(bindings.inspect(circuit)), Buffer.from(inspectBytes));
if (nativeInspect !== undefined) {
  assert.deepEqual(Buffer.from(inspectBytes), nativeInspect);
}
const info = parseInspect(inspectBytes);
assert.deepEqual(Buffer.from(info.circuitId), sha256(circuit));
assert.equal(info.circuitBytes, circuit.length);
assert.equal(info.publicInputs, header.publicInputs);
assert.equal(info.witness, header.witness);
assert.equal(info.committed, header.committed);
assert.equal(info.constraints, header.constraints);
assert.equal(info.linearConstraints + info.multiplyConstraints, info.constraints);
assert(info.constraints > 0);
assert(info.actualGates >= info.multiplyConstraints);
assert(info.committed <= info.witness);
assert.equal(info.publicInputs * 32, publicInputs.length);
assert.equal(info.witness * 32, witness.length);
const layout = proofLayout(info.actualGates);
assert.equal(info.paddedGates, layout.paddedGates);
assert.equal(info.proofBodyLen, layout.proofBodyLen);
assert.equal(info.proofLen, PROOF_HEADER_BYTES + layout.proofBodyLen + info.committed * 32);
assert.equal(info.generatorBytes, (2 + 2 * info.paddedGates) * 32);
const required = bindings.requiredProofLen(circuit);
assert.equal(required, native.length);
assert.equal(required, info.proofLen);

// ---- native proof / commitments --------------------------------------------
const verifyStarted = performance.now();
assert(bindings.verify(circuit, publicInputs, context, native));
const verifierMs = performance.now() - verifyStarted;
const expected = bindings.proofCommitments(native);
assert.equal(expected.length, info.committed * 32);
assert(bindings.verifyWithCommitments(circuit, publicInputs, context, native, expected));
if (info.committed >= 2) {
  const reordered = new Uint8Array([...expected.subarray(32), ...expected.subarray(0, 32)]);
  assert.equal(bindings.verifyWithCommitments(circuit, publicInputs, context, native, reordered), false);
}
if (expected.length > 0) {
  assertRejects(
    () =>
      bindings.verifyWithCommitments(
        circuit,
        publicInputs,
        context,
        native,
        expected.subarray(0, expected.length - 32),
      ),
    -3,
  );
  assertRejects(
    () =>
      bindings.verifyWithCommitments(
        circuit,
        publicInputs,
        context,
        native,
        new Uint8Array(expected.length).fill(0xff),
      ),
    -1,
  );
}

// ---- old v1 wire formats must be rejected ----------------------------------
const u16 = (value) => [value & 0xff, (value >> 8) & 0xff];
const oldCircuit = Uint8Array.from([
  ...Buffer.from("BPC1"),
  ...u16(0), ...u16(1), ...u16(0), ...u16(1),
  ...u16(0), ...u16(0), ...u16(0),
]);
const oldProof = Uint8Array.from([
  ...Buffer.from("BPPF"), 1, 1,
  ...new Uint8Array(32),
  ...u16(0), ...u16(0),
]);
assertRejects(() => bindings.inspect(oldCircuit), -1);
assertRejects(() => bindings.requiredProofLen(oldCircuit), -1);
assertRejects(() => bindings.verify(oldCircuit, publicInputs, context, native), -1);
assertRejects(() => bindings.verify(circuit, publicInputs, context, oldProof), -1);
assertRejects(() => bindings.proofCommitments(oldProof), -1);

// ---- malformed proof envelopes ---------------------------------------------
assertRejects(
  () => bindings.verify(circuit, publicInputs, context, native.subarray(0, native.length - 1)),
  -1,
);
assertRejects(
  () => bindings.verify(circuit, publicInputs, context, Uint8Array.from([...native, 0])),
  -1,
);
{
  const wrongMagic = Uint8Array.from(native);
  wrongMagic[0] ^= 1;
  assertRejects(() => bindings.verify(circuit, publicInputs, context, wrongMagic), -1);
}
{
  const wrongRevision = Uint8Array.from(native);
  wrongRevision[5] ^= 1;
  assertRejects(() => bindings.verify(circuit, publicInputs, context, wrongRevision), -1);
}
{
  const wrongCount = Uint8Array.from(native);
  new DataView(wrongCount.buffer).setUint32(
    PROOF_COMMITTED_OFFSET,
    info.committed === 0 ? 1 : info.committed - 1,
    true,
  );
  assertRejects(() => bindings.verify(circuit, publicInputs, context, wrongCount), -1);
}
{
  // One byte shorter than the approved body: the parser must fail closed
  // instead of reading into the commitments region.
  const wrongBodyLength = Uint8Array.from(native);
  new DataView(wrongBodyLength.buffer).setUint32(
    PROOF_BODY_LEN_OFFSET,
    info.proofBodyLen - 1,
    true,
  );
  assertRejects(() => bindings.verify(circuit, publicInputs, context, wrongBodyLength), -1);
}
{
  const wrongId = Uint8Array.from(native);
  wrongId[7] ^= 1;
  assert.equal(bindings.verify(circuit, publicInputs, context, wrongId), false);
}
{
  const tamperedBody = Uint8Array.from(native);
  tamperedBody[PROOF_HEADER_BYTES] ^= 1;
  assertRejects(() => bindings.verify(circuit, publicInputs, context, tamperedBody), -1);
}
{
  // A tampered point may either fail canonical decoding or simply not verify.
  const tamperedPoint = Uint8Array.from(native);
  tamperedPoint[PROOF_HEADER_BYTES + 1] ^= 1;
  assertControlled(() => bindings.verify(circuit, publicInputs, context, tamperedPoint));
}
if (info.committed > 0) {
  {
    const zeroCommitment = Uint8Array.from(native);
    zeroCommitment.fill(0, zeroCommitment.length - 32);
    assertRejects(() => bindings.verify(circuit, publicInputs, context, zeroCommitment), -1);
  }
  if (info.committed >= 2) {
    const swapped = Uint8Array.from(native);
    const end = swapped.length;
    const first = swapped.subarray(end - 64, end - 32);
    const second = swapped.subarray(end - 32);
    const copy = Uint8Array.from(first);
    first.set(second);
    second.set(copy);
    assertControlled(() => bindings.verify(circuit, publicInputs, context, swapped));
  }
}
assertRejects(
  () => bindings.verify(circuit, publicInputs, context, new Uint8Array(MAX_PROOF_BYTES + 1)),
  -2,
);
const wrongPublic =
  publicInputs.length >= 32
    ? publicInputs.subarray(0, publicInputs.length - 32)
    : new Uint8Array(32);
assertRejects(() => bindings.verify(circuit, wrongPublic, context, native), -3);
assertRejects(
  () => bindings.verify(circuit, publicInputs, new Uint8Array(MAX_CONTEXT_BYTES + 1), native),
  -2,
);

// ---- malformed circuit artifacts -------------------------------------------
assertRejects(() => bindings.inspect(circuit.subarray(0, circuit.length - 1)), -1);
assertRejects(() => bindings.inspect(Uint8Array.from([...circuit, 0])), -1);
{
  const wrongMagic = Uint8Array.from(circuit);
  wrongMagic[0] ^= 1;
  assertRejects(() => bindings.inspect(wrongMagic), -1);
}
{
  const wrongRevision = Uint8Array.from(circuit);
  wrongRevision[5] ^= 1;
  assertRejects(() => bindings.inspect(wrongRevision), -1);
}
{
  const tooManyConstraints = Uint8Array.from(circuit);
  new DataView(tooManyConstraints.buffer).setUint32(19, 65537, true);
  assertRejects(() => bindings.inspect(tooManyConstraints), -2);
}

// ---- Node prover ------------------------------------------------------------
const nodeWitness = Uint8Array.from(witness);
const start = performance.now();
const nodeProof = bindings.prove(circuit, publicInputs, nodeWitness, context);
const node = { proverMs: performance.now() - start, verifierMs, memoryBytes: memory.buffer.byteLength };
assert(nodeWitness.every((value) => value === 0));
assert.notDeepEqual(Buffer.from(nodeProof), Buffer.from(native));
assert.equal(nodeProof.length, required);
assert(bindings.verify(circuit, publicInputs, context, nodeProof));
await writeFile(join(dir, "node.bin"), nodeProof);

if (info.committed > 0) {
  const openingWitness = Uint8Array.from(witness);
  const blindings = new Uint8Array(expected.length);
  for (let index = 0; index < blindings.length; index += 32) {
    blindings[index] = index / 32 + 1;
  }
  const opening = bindings.proveWithBlindings(
    circuit,
    publicInputs,
    openingWitness,
    blindings,
    context,
  );
  assert(openingWitness.every((value) => value === 0));
  assert(blindings.every((value) => value === 0));
  assert.equal(opening.length, required);
  assert(bindings.verify(circuit, publicInputs, context, opening));
  assert.equal(bindings.verifyWithCommitments(circuit, publicInputs, context, opening, expected), false);
}

const invalidWitness = Uint8Array.from(witness);
invalidWitness[0] ^= 1;
assertRejects(() => bindings.prove(circuit, publicInputs, invalidWitness, context), -4);
assert(invalidWitness.every((value) => value === 0));
if (info.committed > 0) {
  const badWitness = Uint8Array.from(witness);
  badWitness[0] ^= 1;
  const badBlindings = new Uint8Array(expected.length);
  for (let index = 0; index < badBlindings.length; index += 32) {
    badBlindings[index] = 1;
  }
  assertRejects(
    () => bindings.proveWithBlindings(circuit, publicInputs, badWitness, badBlindings, context),
    -4,
  );
  assert(badWitness.every((value) => value === 0));
  assert(badBlindings.every((value) => value === 0));
}

// ---- browser Worker ---------------------------------------------------------
const routes = new Map([
  ["/", ["text/html", "<!doctype html><title>Bulletproofs R1CS PoC</title>"]],
  ["/worker.mjs", ["text/javascript", await readFile(new URL("./worker.mjs", import.meta.url))]],
  ["/" + jsFile, ["text/javascript", await read(jsFile)]],
  ["/" + wasmFile, ["application/wasm", wasm]],
]);
const server = createServer((req, res) => {
  const route = routes.get(req.url);
  if (!route) {
    res.writeHead(404).end();
    return;
  }
  const [type, body] = route;
  res
    .writeHead(200, {
      "content-type": type,
      "content-security-policy":
        "default-src 'self'; script-src 'self' 'wasm-unsafe-eval'; worker-src 'self'",
    })
    .end(body);
});
await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
let browser;
let web;
let webProofBytes;
let chromiumVersion;
try {
  browser = await chromium.launch();
  chromiumVersion = browser.version();
  const page = await browser.newPage();
  await page.goto(`http://127.0.0.1:${server.address().port}`, { timeout: 30_000 });
  const result = await page.evaluate(
    async ({ circuit, publicInputs, witness, context, native }) => {
      const worker = new Worker("/worker.mjs", { type: "module" });
      const packed = {
        circuit: Uint8Array.from(circuit),
        publicInputs: Uint8Array.from(publicInputs),
        context: Uint8Array.from(context),
      };
      const call = (data, transfer = []) =>
        new Promise((resolve, reject) => {
          const timer = setTimeout(() => reject(new Error("worker timeout")), 30_000);
          worker.onmessage = ({ data }) => {
            clearTimeout(timer);
            resolve(data);
          };
          worker.onerror = (error) => {
            clearTimeout(timer);
            reject(new Error(error.message));
          };
          worker.postMessage({ ...packed, ...data }, transfer);
        });
      try {
        const checked = await call({ operation: "verify", proof: Uint8Array.from(native) });
        if (checked.error) throw new Error(checked.error);
        const inspected = await call({ operation: "inspect" });
        if (inspected.error) throw new Error(inspected.error);
        const required = await call({ operation: "requiredProofLen" });
        if (required.error) throw new Error(required.error);
        const secret = Uint8Array.from(witness);
        const proved = await call({ operation: "prove", witness: secret }, [secret.buffer]);
        if (proved.error) throw new Error(proved.error);
        const bad = Uint8Array.from(native);
        bad[0] ^= 1;
        const rejected = await call({ operation: "verify", proof: bad });
        return {
          valid: checked.result,
          inspect: Array.from(inspected.result),
          required: required.result,
          proof: Array.from(proved.result),
          metrics: {
            proverMs: proved.metrics.milliseconds,
            verifierMs: checked.metrics.milliseconds,
            memoryBytes: proved.metrics.memoryBytes,
          },
          malformedError: rejected.error,
        };
      } finally {
        worker.terminate();
      }
    },
    {
      circuit: [...circuit],
      publicInputs: [...publicInputs],
      witness: [...witness],
      context: [...context],
      native: [...native],
    },
  );
  assert(result.valid);
  assert.equal(result.required, required);
  assert.deepEqual(Uint8Array.from(result.inspect), Uint8Array.from(inspectBytes));
  assert.equal(String(result.malformedError), "-1");
  assert(bindings.verify(circuit, publicInputs, context, Uint8Array.from(result.proof)));
  await writeFile(join(dir, "web.bin"), Uint8Array.from(result.proof));
  web = result.metrics;
  webProofBytes = result.proof.length;
} finally {
  await browser?.close();
  server.close();
}

// ---- WASI cross-verification -----------------------------------------------
const wasiBytes = await readFile(wasiModule);
const wasi = new WASI({
  version: "preview1",
  args: ["r1cs", "verify", "/fixture", "web.bin"],
  preopens: { "/fixture": dir },
  returnOnExit: true,
});
const wasiInstance = await WebAssembly.instantiate(await WebAssembly.compile(wasiBytes), wasi.getImportObject());
const wasiStart = performance.now();
assert.equal(wasi.start(wasiInstance), 0);

const measurements = {
  node: { ...node, proofBytes: nodeProof.length },
  web: { ...web, proofBytes: webProofBytes },
  nodeVersion: process.version,
  chromiumVersion,
  circuit: {
    bytes: circuit.length,
    ...info,
    circuitId: Buffer.from(info.circuitId).toString("hex"),
  },
  wasi: {
    startupAndVerifyMs: performance.now() - wasiStart,
    memoryBytes: wasiInstance.exports.memory.buffer.byteLength,
    binaryBytes: wasiBytes.length,
    sha256: sha256(wasiBytes).toString("hex"),
  },
  browserWasm: { binaryBytes: wasm.length, sha256: sha256(wasm).toString("hex") },
};
await writeFile(join(dir, "wasm-measurements.json"), JSON.stringify(measurements, null, 2) + "\n");
const csv = [
  "target,prover_ms,verifier_ms,memory_bytes,proof_bytes",
  `node,${node.proverMs.toFixed(3)},${node.verifierMs.toFixed(3)},${node.memoryBytes},${nodeProof.length}`,
  `web,${web.proverMs.toFixed(3)},${web.verifierMs.toFixed(3)},${web.memoryBytes},${webProofBytes}`,
];
await writeFile(join(dir, "wasm-measurements.csv"), csv.join("\n") + "\n");
