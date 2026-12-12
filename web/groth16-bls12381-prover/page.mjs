// Main-thread orchestration for the experimental Groth16/BLS12-381 browser
// Worker smoke.
//
// The wasm module is imported only by worker.mjs. The page loads the committed
// development fixture, the test witness and the test-only proving key generated
// by `fixture_keygen`, asks the Worker to prepare the proving key once
// (`prepare` -> u32 handle), then proves the fixture statement twice with
// `prepared_prove(handle, ...)` (square for the committed fixture, or the
// T10/H3 PRF composite when CI selects that fixture). It checks:
//
// - a 276-byte RCG16B2P envelope is returned for both proofs,
// - the two proofs differ (fresh entropy, no deterministic fallback),
// - a bad witness is rejected by the circuit constraints,
// - a simulated getRandomValues failure fails closed,
// - releasing the handle empties the cache, double release / a released handle
//   / invalid handles are rejected,
// - the Worker witness buffer is zeroized,
// - crossOriginIsolated is false and no SharedArrayBuffer claim is made.
//
// Prepare time and the first vs cached prove time are recorded separately.
// This is a single-thread Worker smoke, not a mobile, ICP, multi-thread or
// statistical benchmark.
const CALL_TIMEOUT_MS = 600_000;
let nextId = 1;

function callWorker(worker, op, payload = {}, transfer = []) {
  const id = nextId++;
  return new Promise((resolve, reject) => {
    const timer = setTimeout(() => {
      cleanup();
      reject(new Error(`worker ${op} timed out after ${CALL_TIMEOUT_MS} ms`));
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

function fixtureField(text, key) {
  const prefix = `${key}=`;
  const line = text.split("\n").find(candidate => candidate.startsWith(prefix));
  if (!line) throw new Error(`fixture is missing ${key}=`);
  return line.slice(prefix.length);
}

async function fetchBytes(name) {
  const response = await fetch(`./artifacts/${name}`);
  if (!response.ok) throw new Error(`missing artifact: ${name}`);
  return new Uint8Array(await response.arrayBuffer());
}

function checkProof(proof) {
  if (!(proof instanceof Uint8Array) || proof.length !== 276) {
    throw new Error(`expected a 276-byte proof, got ${proof?.length}`);
  }
  const magic = new TextDecoder().decode(proof.subarray(0, 8));
  if (magic !== "RCG16B2P") throw new Error(`bad proof magic: ${magic}`);
  const view = new DataView(proof.buffer, proof.byteOffset, proof.byteLength);
  if (view.getUint32(8, false) !== 2) throw new Error("bad codec version");
  if (view.getUint32(12, false) !== 2) throw new Error("bad profile id");
  if (view.getUint32(80, false) !== 192) throw new Error("bad body length");
}

async function expectWorkerError(worker, op, payload, label) {
  try {
    await callWorker(worker, op, payload);
  } catch {
    return true;
  }
  throw new Error(`${label} was accepted`);
}

async function run() {
  const crossOriginIsolated = globalThis.crossOriginIsolated === true;
  if (crossOriginIsolated !== false) {
    throw new Error(`expected crossOriginIsolated === false, got ${crossOriginIsolated}`);
  }

  const [circuit, key, witness, fixtureText] = await Promise.all([
    fetchBytes("circuit.bin"),
    fetchBytes("proving-key.bin"),
    fetchBytes("witness.bin"),
    fetchBytes("fixture.hex").then(bytes => new TextDecoder().decode(bytes)),
  ]);
  if (witness.length === 0 || witness.length % 32 !== 0) {
    throw new Error(`witness.bin length ${witness.length} is not a non-empty multiple of 32`);
  }
  const inputs = hexToBytes(fixtureField(fixtureText, "INPUTS"));

  const worker = new Worker("./worker.mjs", { type: "module" });
  try {
    const info = await callWorker(worker, "info");
    if (info.profile !== 2 || info.codecVersion !== 2) {
      throw new Error("unexpected profile/codec id from Worker");
    }
    if (info.metrics.inWorker !== true) throw new Error("info did not run in Worker");
    if (info.preparedCount !== 0 || info.preparedBytes !== 0) {
      throw new Error("a fresh Worker module already had cached prepared keys");
    }

    // 1. Decode the RCG16B2K envelope once.
    const prepared = await callWorker(worker, "prepare", { circuit, key });
    const handle = prepared.handle;
    if (!Number.isInteger(handle) || handle <= 0 || handle > 0xffffffff) {
      throw new Error(`invalid prepared handle: ${handle}`);
    }
    if (prepared.preparedCount !== 1) throw new Error("prepare did not cache one handle");
    if (prepared.preparedBytes !== key.length) {
      throw new Error(`preparedBytes ${prepared.preparedBytes} != key length ${key.length}`);
    }

    // 2. First proof with the cached key (no PK decode).
    const witness1 = witness.slice();
    const proved = await callWorker(
      worker,
      "prove",
      { handle, circuit, publicInputs: inputs, witness: witness1 },
      [witness1.buffer],
    );
    checkProof(proved.proof);
    if (proved.witnessZeroized !== true) throw new Error("Worker witness buffer was not zeroized");

    // 3. Second proof with the same cached key.
    const witness2 = witness.slice();
    const proved2 = await callWorker(
      worker,
      "prove",
      { handle, circuit, publicInputs: inputs, witness: witness2 },
      [witness2.buffer],
    );
    checkProof(proved2.proof);
    const proofsDiffer = proved.proof.some((byte, index) => byte !== proved2.proof[index]);
    if (!proofsDiffer) throw new Error("two proofs were identical; entropy/randomness regression");

    // Flip the final witness byte. This breaks the fixture statement for both
    // the square circuit (public[0] != private[0]^2) and the T10/PRF composite
    // (value conservation no longer holds), without assuming a witness shape.
    const badWitness = witness.slice();
    badWitness[badWitness.length - 1] ^= 0x01;
    let rejectsBadWitness = false;
    try {
      await callWorker(
        worker,
        "prove",
        { handle, circuit, publicInputs: inputs, witness: badWitness },
        [badWitness.buffer],
      );
    } catch {
      rejectsBadWitness = true;
    }
    if (!rejectsBadWitness) throw new Error("bad witness was accepted");

    const entropyWitness = witness.slice();
    const entropy = await callWorker(
      worker,
      "entropyFailure",
      { handle, circuit, publicInputs: inputs, witness: entropyWitness },
      [entropyWitness.buffer],
    );
    if (entropy.patched !== true) throw new Error("could not simulate Web Crypto failure");
    if (entropy.rejected !== true) throw new Error("entropy failure did not fail closed");

    // 4. Release, then check the negative lifecycle cases.
    const released = await callWorker(worker, "release", { handle });
    if (released.released !== true) throw new Error("release did not report success");
    if (released.preparedCount !== 0 || released.preparedBytes !== 0) {
      throw new Error("release did not empty the cache");
    }
    const rejectsDoubleRelease = await expectWorkerError(
      worker,
      "release",
      { handle },
      "double release",
    );
    const rejectsReleasedHandle = await expectWorkerError(
      worker,
      "prove",
      { handle, circuit, publicInputs: inputs, witness: witness.slice() },
      "prove with a released handle",
    );
    const rejectsZeroHandle = await expectWorkerError(
      worker,
      "prove",
      { handle: 0, circuit, publicInputs: inputs, witness: witness.slice() },
      "prove with handle 0",
    );
    const rejectsUnknownHandle = await expectWorkerError(
      worker,
      "prove",
      { handle: 0xffffffff, circuit, publicInputs: inputs, witness: witness.slice() },
      "prove with an unknown handle",
    );

    const after = await callWorker(worker, "info");
    if (after.preparedCount !== 0 || after.preparedBytes !== 0) {
      throw new Error("prepared cache was not empty after release");
    }

    const inWorker =
      info.metrics.inWorker === true &&
      proved.metrics.inWorker === true &&
      proved2.metrics.inWorker === true;

    const result = {
      ok:
        inWorker &&
        proved.proofBytes === 276 &&
        rejectsBadWitness &&
        rejectsDoubleRelease &&
        rejectsReleasedHandle &&
        rejectsZeroHandle &&
        rejectsUnknownHandle &&
        entropy.rejected === true,
      inWorker,
      crossOriginIsolated,
      sharedArrayBufferAvailable: typeof SharedArrayBuffer !== "undefined",
      profile: info.profile,
      codecVersion: info.codecVersion,
      handle,
      proof: Array.from(proved.proof),
      proofBytes: proved.proof.length,
      inputs: Array.from(inputs),
      proofsDiffer,
      rejectsBadWitness,
      rejectsEntropyFailure: entropy.rejected,
      rejectsDoubleRelease,
      rejectsReleasedHandle,
      rejectsZeroHandle,
      rejectsUnknownHandle,
      witnessZeroized: proved.witnessZeroized,
      preparedCount: after.preparedCount,
      preparedBytes: after.preparedBytes,
      preparedCountAfterPrepare: prepared.preparedCount,
      preparedBytesAfterPrepare: prepared.preparedBytes,
      keyBytes: key.length,
      metrics: {
        prepareMs: prepared.metrics.milliseconds,
        firstProveMs: proved.metrics.milliseconds,
        cachedProveMs: proved2.metrics.milliseconds,
        // Backwards-compatible aliases for the earlier smoke reader.
        proveMs: proved.metrics.milliseconds,
        secondProveMs: proved2.metrics.milliseconds,
        memoryBytes: proved.metrics.memoryBytes,
        preparedCount: proved.metrics.preparedCount,
        preparedBytes: proved.metrics.preparedBytes,
      },
    };
    document.querySelector("#result").textContent = JSON.stringify(result);
    window.__bls12381Result = result;
    return result;
  } finally {
    worker.terminate();
  }
}

window.runProof = () =>
  run().catch(error => {
    const result = { ok: false, error: String(error?.stack ?? error) };
    document.querySelector("#result").textContent = JSON.stringify(result);
    window.__bls12381Result = result;
    return result;
  });

window.runProof();
