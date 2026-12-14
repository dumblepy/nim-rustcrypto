// Node + headless Chromium smoke for the P2 external-circuit prover.
//
// Node runs the wasm adapter in-process.  Chromium runs `worker.mjs` as a real
// module Worker over a plain HTTP origin **without** COOP/COEP, then
// cross-verifies the Node-produced proof and lets Node cross-verify the
// Worker-produced proof.  All proving is single-thread wasm.
//
// Usage: node smoke.mjs [pkg-dir] [artifact-dir]
import assert from "node:assert/strict";
import { createServer } from "node:http";
import { mkdir, readFile, writeFile } from "node:fs/promises";
import { join, resolve } from "node:path";
import { fileURLToPath } from "node:url";

const K = 14;
const skipBrowser = process.env.ZAKURA_EXTERNAL_SKIP_BROWSER === "1";
const WITNESS_LEN = 2320;
const PUBLIC_VALUES = 6;
const HEADER_LEN = 36;
// Single-PRF circuit `0x2_0004`: k=8, 96-byte witness, one public instance.
const PRF_K = 8;
const PRF_WITNESS_LEN = 96;
const PRF_PUBLIC_VALUES = 1;
const webDir = fileURLToPath(new URL(".", import.meta.url));
const pkgDir = resolve(process.argv[2] ?? join(webDir, "pkg"));
const artifacts = process.argv[3] ? resolve(process.argv[3]) : null;
const jsFile = "zakura_external_circuit_wasm.js";
const wasmFile = "zakura_external_circuit_wasm_bg.wasm";

const [pkgJs, wasm] = await Promise.all([
  readFile(join(pkgDir, jsFile)),
  readFile(join(pkgDir, wasmFile)),
]);

function splitFixture(fixture, expectedWitness = WITNESS_LEN) {
  const view = new DataView(fixture.buffer, fixture.byteOffset, fixture.byteLength);
  const length = view.getUint32(0, true);
  assert.equal(length, expectedWitness);
  return {
    witness: fixture.slice(4, 4 + length),
    instances: fixture.slice(4 + length),
  };
}

function flip(bytes, index) {
  const copy = bytes.slice();
  copy[index] ^= 1;
  return copy;
}

function errorName(error) {
  return String(error?.message ?? error).split(" ")[0];
}

async function expectReject(promise, name, label) {
  try {
    await promise;
  } catch (error) {
    assert.equal(errorName(error), name, label + ": " + String(error));
    return;
  }
  assert.fail(label + ": operation unexpectedly succeeded");
}

// ---------------------------------------------------------------- Node phase
const nodeStarted = performance.now();
const nodeModule = await import(new URL("./pkg/" + jsFile, import.meta.url));
const nodeInstance = await nodeModule.default({ module_or_path: wasm });
const nodeInitMs = performance.now() - nodeStarted;
const digest = nodeModule.circuit_digest();
assert.equal(digest.length, 32);
assert.equal(nodeModule.circuit_id(), 0x2_0003);
assert.equal(nodeModule.circuit_version(), 1);
assert.equal(nodeModule.witness_len(), WITNESS_LEN);
assert.equal(nodeModule.public_values(), PUBLIC_VALUES);

let step = performance.now();
const nodeHandle = nodeModule.prepare(K);
const nodePrepareMs = performance.now() - step;
const nodeVkDigest = nodeModule.vk_digest(nodeHandle);
assert.equal(nodeVkDigest.length, 32);

step = performance.now();
const nodeFixture = splitFixture(nodeModule.fixture());
const nodeFixtureMs = performance.now() - step;
assert.equal(nodeFixture.witness.length, WITNESS_LEN);
assert.equal(nodeFixture.instances.length, HEADER_LEN + PUBLIC_VALUES * 32);

// The packed-values export must reproduce the fixture envelope byte for byte.
const encoded = nodeModule.instances(K, nodeFixture.instances.subarray(HEADER_LEN));
assert.deepEqual(encoded, nodeFixture.instances);

step = performance.now();
let nodeProof = nodeModule.prove(nodeHandle, nodeFixture.witness.slice(), nodeFixture.instances);
const nodeProveMs = performance.now() - step;
assert.ok(nodeProof.length > 0);
assert.equal(nodeModule.verify(nodeHandle, nodeProof, nodeFixture.instances), true);
assert.equal(nodeModule.verify_pinned(nodeHandle, nodeVkDigest, nodeProof, nodeFixture.instances), true);

assert.equal(
  nodeModule.verify(nodeHandle, nodeProof, flip(nodeFixture.instances, nodeFixture.instances.length - 1)),
  false,
  "Node accepted wrong public values",
);
const nodeTampered = flip(nodeProof, Math.floor(nodeProof.length / 2));
try {
  assert.equal(nodeModule.verify(nodeHandle, nodeTampered, nodeFixture.instances), false);
} catch (error) {
  assert.equal(errorName(error), "InvalidProofFormat", String(error));
}
await expectReject(
  Promise.resolve().then(() => nodeModule.verify_pinned(
    nodeHandle, flip(nodeVkDigest, 0), nodeProof, nodeFixture.instances)),
  "VerifyingKeyMismatch",
  "wrong pinned VK digest",
);

// Entropy failure: the getrandom wasm_js backend reads Web Crypto lazily.
const originalGetRandomValues = globalThis.crypto.getRandomValues;
globalThis.crypto.getRandomValues = () => {
  throw new Error("fixture entropy");
};
try {
  await expectReject(
    Promise.resolve().then(() => nodeModule.prove(
      nodeHandle, nodeFixture.witness.slice(), nodeFixture.instances)),
    "RandomFailed",
    "entropy failure",
  );
} finally {
  globalThis.crypto.getRandomValues = originalGetRandomValues;
}

const nodeMemoryBytes = nodeInstance.memory.buffer.byteLength;
nodeModule.release(nodeHandle);
await expectReject(
  Promise.resolve().then(() => nodeModule.release(nodeHandle)),
  "InvalidHandle",
  "double release",
);
await expectReject(
  Promise.resolve().then(() => nodeModule.verify(
    nodeHandle, nodeProof, nodeFixture.instances)),
  "InvalidHandle",
  "verify after release",
);

// --------------------------------------------------- Node phase, `0x2_0004`
assert.equal(nodeModule.prf_circuit_id(), 0x2_0004);
assert.equal(nodeModule.prf_circuit_version(), 1);
assert.equal(nodeModule.prf_witness_len(), PRF_WITNESS_LEN);
assert.equal(nodeModule.prf_public_values(), PRF_PUBLIC_VALUES);
assert.equal(nodeModule.prf_circuit_digest().length, 32);

step = performance.now();
const prfHandle = nodeModule.prf_prepare(PRF_K);
const prfPrepareMs = performance.now() - step;
const prfVkDigest = nodeModule.prf_vk_digest(prfHandle);
assert.equal(prfVkDigest.length, 32);
const prfFixture = splitFixture(nodeModule.prf_fixture(), PRF_WITNESS_LEN);
assert.equal(prfFixture.witness.length, PRF_WITNESS_LEN);
assert.equal(prfFixture.instances.length, HEADER_LEN + PRF_PUBLIC_VALUES * 32);
assert.deepEqual(
  nodeModule.prf_instances(prfFixture.instances.subarray(HEADER_LEN)),
  prfFixture.instances,
);
step = performance.now();
const prfProof = nodeModule.prf_prove(prfHandle, prfFixture.witness.slice(), prfFixture.instances);
const prfProveMs = performance.now() - step;
assert.ok(prfProof.length > 0);
assert.equal(nodeModule.prf_verify(prfHandle, prfProof, prfFixture.instances), true);
assert.equal(
  nodeModule.prf_verify_pinned(prfHandle, prfVkDigest, prfProof, prfFixture.instances),
  true,
);
assert.equal(
  nodeModule.prf_verify(
    prfHandle, prfProof, flip(prfFixture.instances, prfFixture.instances.length - 1)),
  false,
  "Node accepted wrong PRF public values",
);
const prfTampered = flip(prfProof, Math.floor(prfProof.length / 2));
try {
  assert.equal(nodeModule.prf_verify(prfHandle, prfTampered, prfFixture.instances), false);
} catch (error) {
  assert.equal(errorName(error), "InvalidProofFormat", String(error));
}
await expectReject(
  Promise.resolve().then(() => nodeModule.prf_verify_pinned(
    prfHandle, flip(prfVkDigest, 0), prfProof, prfFixture.instances)),
  "VerifyingKeyMismatch",
  "wrong pinned PRF VK digest",
);
await expectReject(
  Promise.resolve().then(() => nodeModule.prf_prepare(K)),
  "InvalidParameter",
  "wrong k for 0x2_0004",
);
const originalPrfEntropy = globalThis.crypto.getRandomValues;
globalThis.crypto.getRandomValues = () => {
  throw new Error("prf fixture entropy");
};
try {
  await expectReject(
    Promise.resolve().then(() => nodeModule.prf_prove(
      prfHandle, prfFixture.witness.slice(), prfFixture.instances)),
    "RandomFailed",
    "PRF entropy failure",
  );
} finally {
  globalThis.crypto.getRandomValues = originalPrfEntropy;
}
nodeModule.prf_release(prfHandle);
await expectReject(
  Promise.resolve().then(() => nodeModule.prf_release(prfHandle)),
  "InvalidHandle",
  "PRF double release",
);
await expectReject(
  Promise.resolve().then(() => nodeModule.prf_verify(
    prfHandle, prfProof, prfFixture.instances)),
  "InvalidHandle",
  "PRF verify after release",
);

const node = {
  initMs: nodeInitMs,
  prepareMs: nodePrepareMs,
  fixtureMs: nodeFixtureMs,
  proveMs: nodeProveMs,
  proofBytes: nodeProof.length,
  publicBytes: nodeFixture.instances.length,
  witnessBytes: nodeFixture.witness.length,
  vkDigest: Array.from(nodeVkDigest),
  wasmBytes: wasm.length,
  linearMemoryBytes: nodeMemoryBytes,
  inWorker: false,
  prf: {
    circuitId: nodeModule.prf_circuit_id(),
    k: PRF_K,
    prepareMs: prfPrepareMs,
    proveMs: prfProveMs,
    proofBytes: prfProof.length,
    publicBytes: prfFixture.instances.length,
    witnessBytes: prfFixture.witness.length,
    vkDigest: Array.from(prfVkDigest),
  },
};

// ------------------------------------------------------------- Browser phase
let browserResult;
let browserVersion = null;
let recheck;
if (!skipBrowser) {
const assets = new Map([
  ["/", ["text/html; charset=utf-8", Buffer.from("<!doctype html><meta charset=utf-8><title>Zakura P2 Worker</title>")]],
  ["/client.mjs", ["text/javascript; charset=utf-8", await readFile(join(webDir, "client.mjs"))]],
  ["/worker.mjs", ["text/javascript; charset=utf-8", await readFile(join(webDir, "worker.mjs"))]],
  ["/entropy-failure-worker.mjs", ["text/javascript; charset=utf-8", await readFile(join(webDir, "entropy-failure-worker.mjs"))]],
  ["/pkg/" + jsFile, ["text/javascript; charset=utf-8", pkgJs]],
  ["/pkg/" + wasmFile, ["application/wasm", wasm]],
]);
const server = createServer((request, response) => {
  const route = assets.get(new URL(request.url, "http://127.0.0.1").pathname);
  if (!route) {
    response.writeHead(404).end();
    return;
  }
  response.writeHead(200, {
    "content-type": route[0],
    "cache-control": "no-store",
  }).end(route[1]);
});
await new Promise((done) => server.listen(0, "127.0.0.1", done));

let browser;
try {
  const { chromium } = await import("../groth16-prover/node_modules/playwright/index.mjs");
  browser = await chromium.launch({ headless: true, args: ["--no-sandbox"] });
  browserVersion = browser.version();
  const page = await browser.newPage();
  const pageErrors = [];
  page.on("pageerror", (error) => pageErrors.push(String(error?.stack ?? error)));
  page.on("console", (message) => {
    if (message.type() === "error") console.error("browser console:", message.text());
  });
  await page.goto("http://127.0.0.1:" + server.address().port, { waitUntil: "load" });
  browserResult = await page.evaluate(async ({
    k, proof, instances, vkDigest,
    prfK, prfWitnessLen, prfPublicValues, prfProof, prfInstances, prfVkDigest,
  }) => {
    const { ZakuraExternalWorker } = await import("/client.mjs");
    const check = (condition, message) => {
      if (!condition) throw new Error(message);
    };
    const name = (error) => String(error?.message ?? error).split(" ")[0];
    const flip = (bytes, index) => {
      const copy = bytes.slice();
      copy[index] ^= 1;
      return copy;
    };
    async function expectReject(promise, expected, label) {
      try {
        await promise;
      } catch (error) {
        check(name(error) === expected, label + ": " + String(error));
        return;
      }
      throw new Error(label + ": operation unexpectedly succeeded");
    }
    function splitFixture(fixture) {
      const view = new DataView(fixture.buffer, fixture.byteOffset, fixture.byteLength);
      const length = view.getUint32(0, true);
      check(length === 2320, "fixture witness length");
      return {
        witness: fixture.slice(4, 4 + length),
        instances: fixture.slice(4 + length),
      };
    }
    function splitPrfFixture(fixture) {
      const view = new DataView(fixture.buffer, fixture.byteOffset, fixture.byteLength);
      const length = view.getUint32(0, true);
      check(length === prfWitnessLen, "PRF fixture witness length");
      return {
        witness: fixture.slice(4, 4 + length),
        instances: fixture.slice(4 + length),
      };
    }

    const prover = new ZakuraExternalWorker();
    const init = await prover.request("init");
    check(init.inWorker && !init.crossOriginIsolated && !crossOriginIsolated,
      "module Worker required without cross-origin isolation");
    check(init.circuitId === 0x2_0003 && init.circuitVersion === 1, "circuit pin");
    check(init.witnessBytes === 2320 && init.publicValues === 6, "profile lengths");

    const prepare = await prover.request("prepare", { k });
    check(typeof prepare.handle === "bigint", "handle must be bigint");
    check(prepare.vkDigest.length === 32, "vk digest length");

    const fixture = await prover.request("fixture");
    check(fixture.witness.length === 2320 && fixture.instances.length === 228,
      "fixture envelope lengths");
    const encoded = await prover.request("instances", {
      k, values: fixture.instances.slice(36),
    });
    check(encoded.instances.length === 228, "instances envelope length");

    const prove = await prover.request("prove", {
      handle: prepare.handle,
      witness: fixture.witness.slice(),
      instances: fixture.instances.slice(),
    });
    check(prove.witnessZeroized, "worker witness was not zeroized");
    check(prove.proof.length > 0, "empty proof");
    const verify = await prover.request("verify", {
      handle: prepare.handle, proof: prove.proof.slice(), instances: fixture.instances.slice(),
    });
    check(verify.ok, "worker honest proof rejected");
    const pinned = await prover.request("verify", {
      handle: prepare.handle,
      digest: prepare.vkDigest.slice(),
      proof: prove.proof.slice(),
      instances: fixture.instances.slice(),
    });
    check(pinned.ok && pinned.pinned, "worker pinned honest proof rejected");

    // Cross-runtime: verify the Node-generated proof in this Worker.
    const cross = await prover.request("verify", {
      handle: prepare.handle,
      proof: Uint8Array.from(proof),
      instances: Uint8Array.from(instances),
    });
    check(cross.ok, "worker could not verify the Node proof");
    check(
      prepare.vkDigest.length === vkDigest.length
        && prepare.vkDigest.every((byte, i) => byte === vkDigest[i]),
      "Node and Worker VK digests differ",
    );

    const wrongPublic = await prover.request("verify", {
      handle: prepare.handle,
      proof: prove.proof.slice(),
      instances: flip(fixture.instances, fixture.instances.length - 1),
    });
    check(!wrongPublic.ok, "worker accepted wrong public values");
    const tamperedProof = flip(prove.proof, Math.floor(prove.proof.length / 2));
    let tampered = false;
    try {
      const response = await prover.request("verify", {
        handle: prepare.handle,
        proof: tamperedProof,
        instances: fixture.instances.slice(),
      });
      tampered = !response.ok;
    } catch (error) {
      tampered = name(error) === "InvalidProofFormat";
    }
    check(tampered, "worker accepted a tampered proof");
    await expectReject(prover.request("verify", {
      handle: prepare.handle,
      digest: flip(prepare.vkDigest, 0),
      proof: prove.proof.slice(),
      instances: fixture.instances.slice(),
    }), "VerifyingKeyMismatch", "wrong pinned VK digest");

    // Entropy failure in a real Worker.  Handles are process-local, so this
    // Worker prepares its own key before Web Crypto is broken.
    const entropy = new ZakuraExternalWorker(new URL("/entropy-failure-worker.mjs", location.href));
    await entropy.request("init");
    const entropyPrepare = await entropy.request("prepare", { k });
    const entropyFixture = await entropy.request("fixture");
    const entropyPrfPrepare = await entropy.request("prf-prepare", { k: prfK });
    const entropyPrfFixture = await entropy.request("prf-fixture");
    await entropy.request("break-entropy");
    await expectReject(entropy.request("prove", {
      handle: entropyPrepare.handle,
      witness: entropyFixture.witness.slice(),
      instances: entropyFixture.instances.slice(),
    }), "RandomFailed", "entropy failure");
    await expectReject(entropy.request("prf-prove", {
      handle: entropyPrfPrepare.handle,
      witness: entropyPrfFixture.witness.slice(),
      instances: entropyPrfFixture.instances.slice(),
    }), "RandomFailed", "PRF entropy failure");
    entropy.cancel();

    await prover.request("release", { handle: prepare.handle });
    await expectReject(prover.request("release", { handle: prepare.handle }),
      "InvalidHandle", "double release");
    await expectReject(prover.request("verify", {
      handle: prepare.handle,
      proof: prove.proof.slice(),
      instances: fixture.instances.slice(),
    }), "InvalidHandle", "verify after release");

    // `0x2_0004` in the same real module Worker.
    const prfInit = await prover.request("prf-init");
    check(prfInit.circuitId === 0x2_0004 && prfInit.circuitVersion === 1,
      "PRF circuit pin");
    check(prfInit.witnessBytes === prfWitnessLen
      && prfInit.publicValues === prfPublicValues, "PRF profile lengths");
    const prfPrepare = await prover.request("prf-prepare", { k: prfK });
    check(typeof prfPrepare.handle === "bigint", "PRF handle must be bigint");
    check(prfPrepare.vkDigest.length === 32, "PRF vk digest length");
    const prfFixture = await prover.request("prf-fixture");
    check(prfFixture.witness.length === prfWitnessLen
      && prfFixture.instances.length === 36 + prfPublicValues * 32,
    "PRF fixture envelope lengths");
    const prfEncoded = await prover.request("prf-instances", {
      value: prfFixture.instances.slice(36),
    });
    check(prfEncoded.instances.length === 36 + prfPublicValues * 32,
      "PRF instances envelope length");
    const prfProveResult = await prover.request("prf-prove", {
      handle: prfPrepare.handle,
      witness: prfFixture.witness.slice(),
      instances: prfFixture.instances.slice(),
    });
    check(prfProveResult.witnessZeroized, "PRF worker witness was not zeroized");
    check(prfProveResult.proof.length > 0, "PRF empty proof");
    const prfVerify = await prover.request("prf-verify", {
      handle: prfPrepare.handle,
      proof: prfProveResult.proof.slice(),
      instances: prfFixture.instances.slice(),
    });
    check(prfVerify.ok, "PRF worker honest proof rejected");
    const prfPinned = await prover.request("prf-verify", {
      handle: prfPrepare.handle,
      digest: prfPrepare.vkDigest.slice(),
      proof: prfProveResult.proof.slice(),
      instances: prfFixture.instances.slice(),
    });
    check(prfPinned.ok && prfPinned.pinned, "PRF worker pinned proof rejected");

    const prfCross = await prover.request("prf-verify", {
      handle: prfPrepare.handle,
      proof: Uint8Array.from(prfProof),
      instances: Uint8Array.from(prfInstances),
    });
    check(prfCross.ok, "PRF worker could not verify the Node proof");
    check(
      prfPrepare.vkDigest.length === prfVkDigest.length
        && prfPrepare.vkDigest.every((byte, i) => byte === prfVkDigest[i]),
      "Node and Worker PRF VK digests differ",
    );
    const prfWrongPublic = await prover.request("prf-verify", {
      handle: prfPrepare.handle,
      proof: prfProveResult.proof.slice(),
      instances: flip(prfFixture.instances, prfFixture.instances.length - 1),
    });
    check(!prfWrongPublic.ok, "PRF worker accepted wrong public values");
    const prfTamperedProof = flip(
      prfProveResult.proof, Math.floor(prfProveResult.proof.length / 2));
    let prfTampered = false;
    try {
      const response = await prover.request("prf-verify", {
        handle: prfPrepare.handle,
        proof: prfTamperedProof,
        instances: prfFixture.instances.slice(),
      });
      prfTampered = !response.ok;
    } catch (error) {
      prfTampered = name(error) === "InvalidProofFormat";
    }
    check(prfTampered, "PRF worker accepted a tampered proof");
    await expectReject(prover.request("prf-verify", {
      handle: prfPrepare.handle,
      digest: flip(prfPrepare.vkDigest, 0),
      proof: prfProveResult.proof.slice(),
      instances: prfFixture.instances.slice(),
    }), "VerifyingKeyMismatch", "PRF wrong pinned VK digest");
    await expectReject(prover.request("prf-prepare", { k: 14 }),
      "InvalidParameter", "PRF wrong k");

    await prover.request("prf-release", { handle: prfPrepare.handle });
    await expectReject(prover.request("prf-release", { handle: prfPrepare.handle }),
      "InvalidHandle", "PRF double release");
    await expectReject(prover.request("prf-verify", {
      handle: prfPrepare.handle,
      proof: prfProveResult.proof.slice(),
      instances: prfFixture.instances.slice(),
    }), "InvalidHandle", "PRF verify after release");

    prover.cancel();
    return {
      init,
      prepare,
      prove,
      verify,
      pinned,
      cross,
      wrongPublic,
      proof: Array.from(prove.proof),
      instances: Array.from(fixture.instances),
      witnessZeroized: prove.witnessZeroized,
      prf: {
        init: prfInit,
        prepare: { vkDigest: Array.from(prfPrepare.vkDigest) },
        prove: {
          proof: Array.from(prfProveResult.proof),
          metrics: prfProveResult.metrics,
          witnessZeroized: prfProveResult.witnessZeroized,
        },
        verify: prfVerify,
        pinned: prfPinned,
        cross: prfCross,
        wrongPublic: prfWrongPublic,
        instances: Array.from(prfFixture.instances),
      },
    };
  }, {
    k: K,
    proof: Array.from(nodeProof),
    instances: Array.from(nodeFixture.instances),
    vkDigest: Array.from(nodeVkDigest),
    prfK: PRF_K,
    prfWitnessLen: PRF_WITNESS_LEN,
    prfPublicValues: PRF_PUBLIC_VALUES,
    prfProof: Array.from(prfProof),
    prfInstances: Array.from(prfFixture.instances),
    prfVkDigest: Array.from(prfVkDigest),
  });
  assert.deepEqual(pageErrors, [], "page errors: " + pageErrors.join("\n"));
} finally {
  await browser?.close();
  await new Promise((done) => server.close(done));
}

assert.equal(browserResult.verify.ok, true);
assert.equal(browserResult.pinned.ok, true);
assert.equal(browserResult.cross.ok, true);
assert.equal(browserResult.wrongPublic.ok, false);
assert.equal(browserResult.witnessZeroized, true);
assert.equal(browserResult.init.inWorker, true);
assert.equal(browserResult.init.crossOriginIsolated, false);
assert.equal(browserResult.prepare.metrics.inWorker, true);
assert.equal(browserResult.prove.metrics.inWorker, true);
assert.equal(browserResult.verify.metrics.inWorker, true);
assert.equal(browserResult.prf.verify.ok, true);
assert.equal(browserResult.prf.pinned.ok, true);
assert.equal(browserResult.prf.cross.ok, true);
assert.equal(browserResult.prf.wrongPublic.ok, false);
assert.equal(browserResult.prf.prove.witnessZeroized, true);
assert.equal(browserResult.prf.init.circuitId, 0x2_0004);
assert.equal(browserResult.prf.prove.metrics.inWorker, true);

// Node cross-verifies the Worker-produced proof with a fresh wasm instance.
const recheckModule = await import(new URL("./pkg/" + jsFile, import.meta.url));
const recheckInstance = await recheckModule.default({ module_or_path: wasm });
const recheckHandle = recheckModule.prepare(K);
try {
  const recheckDigest = recheckModule.vk_digest(recheckHandle);
  assert.deepEqual(Array.from(recheckDigest), node.vkDigest);
  const recheckStarted = performance.now();
  assert.equal(
    recheckModule.verify(
      recheckHandle,
      Uint8Array.from(browserResult.proof),
      Uint8Array.from(browserResult.instances),
    ),
    true,
    "Node could not verify the Worker proof",
  );
  const recheckMs = performance.now() - recheckStarted;
  const recheckPrfHandle = recheckModule.prf_prepare(PRF_K);
  try {
    const recheckPrfDigest = recheckModule.prf_vk_digest(recheckPrfHandle);
    assert.deepEqual(Array.from(recheckPrfDigest), node.prf.vkDigest);
    const recheckPrfStarted = performance.now();
    assert.equal(
      recheckModule.prf_verify(
        recheckPrfHandle,
        Uint8Array.from(browserResult.prf.prove.proof),
        Uint8Array.from(browserResult.prf.instances),
      ),
      true,
      "Node could not verify the Worker PRF proof",
    );
    recheck = {
      ok: true,
      verifyMs: recheckMs,
      vkDigestMatches: true,
      linearMemoryBytes: recheckInstance.memory.buffer.byteLength,
      prf: {
        ok: true,
        verifyMs: performance.now() - recheckPrfStarted,
        vkDigestMatches: true,
      },
    };
  } finally {
    recheckModule.prf_release(recheckPrfHandle);
  }
} finally {
  recheckModule.release(recheckHandle);
}
}

const browser = skipBrowser ? {
  skipped: true,
  reason: "ZAKURA_EXTERNAL_SKIP_BROWSER=1 or Playwright/Chromium unavailable",
} : {
  version: browserVersion,
  inWorker: browserResult.init.inWorker,
  crossOriginIsolated: browserResult.init.crossOriginIsolated,
  sharedArrayBufferAvailable: browserResult.init.sharedArrayBufferAvailable,
  prepareMs: browserResult.prepare.metrics.elapsedMs,
  proveMs: browserResult.prove.metrics.elapsedMs,
  verifyMs: browserResult.verify.metrics.elapsedMs,
  linearMemoryBytes: Math.max(
    browserResult.prepare.metrics.wasmMemoryBytes ?? 0,
    browserResult.prove.metrics.wasmMemoryBytes ?? 0,
    browserResult.verify.metrics.wasmMemoryBytes ?? 0,
  ),
  proofBytes: browserResult.prove.proof.length,
  publicBytes: browserResult.instances.length,
  negative: {
    wrongPublicRejected: !browserResult.wrongPublic.ok,
    nodeProofAccepted: browserResult.cross.ok,
  },
  prf: {
    circuitId: browserResult.prf.init.circuitId,
    proveMs: browserResult.prf.prove.metrics.elapsedMs,
    verifyMs: browserResult.prf.verify.metrics.elapsedMs,
    proofBytes: browserResult.prf.prove.proof.length,
    publicBytes: browserResult.prf.instances.length,
    witnessZeroized: browserResult.prf.prove.witnessZeroized,
    nodeProofAccepted: browserResult.prf.cross.ok,
    wrongPublicRejected: !browserResult.prf.wrongPublic.ok,
  },
};

const report = {
  ok: true,
  k: K,
  prfK: PRF_K,
  node,
  browser,
  recheck: skipBrowser ? { skipped: true } : recheck,
  singleThreadOnly: true,
  crossRuntime: skipBrowser ? {
    nodeToWorker: "SKIPPED",
    workerToNode: "SKIPPED",
  } : {
    nodeToWorker: true,
    workerToNode: recheck.ok,
  },
};

if (artifacts) {
  await mkdir(artifacts, { recursive: true });
  await Promise.all([
    writeFile(join(artifacts, "proof.bin"), nodeProof),
    writeFile(join(artifacts, "instances.bin"), nodeFixture.instances),
    writeFile(join(artifacts, "witness.bin"), nodeFixture.witness),
    writeFile(join(artifacts, "vk-digest.bin"), Buffer.from(nodeVkDigest)),
    writeFile(join(artifacts, "prf-unit-proof.bin"), prfProof),
    writeFile(join(artifacts, "prf-unit-instances.bin"), prfFixture.instances),
    writeFile(join(artifacts, "prf-unit-witness.bin"), prfFixture.witness),
    writeFile(join(artifacts, "prf-unit-vk-digest.bin"), Buffer.from(prfVkDigest)),
    writeFile(join(artifacts, "runtime-report.json"), JSON.stringify(report, null, 2) + "\n"),
  ]);
}
console.log(JSON.stringify(report, null, 2));
console.log(skipBrowser
  ? "Zakura external-circuit runtime smoke: PASS (Node only; Browser SKIPPED)"
  : "Zakura external-circuit runtime smoke: PASS (Node + Chromium Worker)");
