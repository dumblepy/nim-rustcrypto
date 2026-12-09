// Main-thread orchestration for the opt-in Zakura browser smoke.
//
// The wasm module is imported only by worker.mjs. This page creates a module
// Worker, then runs the built-in cubic circuit `y = x^3 + x + 5` at k=8:
//
// - x = 3 => public y = 35 (canonical 32-byte big-endian Fp encodings).
// - public instances are produced by `zakura_cubic_instances` in the Worker.
//
// The proof is verified in the Worker with `zakura_verify` and
// `zakura_verify_pinned`. Negative checks cover a tampered proof, a wrong
// public instance (the x=4 output), a 1-bit-flipped pinned VK digest, and a
// post-release handle. The final object is published on
// `window.__zakuraResult` for smoke.mjs.
//
// This is a single-thread Worker test: `crossOriginIsolated` is expected to
// be false, and threads/SharedArrayBuffer are neither used nor claimed.
const CALL_TIMEOUT_MS = 600_000;
const CAP_PREPARE = 1 << 0;
const CAP_PROVE = 1 << 1;
const CAP_VERIFY = 1 << 2;
const CAP_VERIFY_PINNED = 1 << 3;
const FULL_CAPABILITIES =
  CAP_PREPARE | CAP_PROVE | CAP_VERIFY | CAP_VERIFY_PINNED;

// Canonical 32-byte big-endian Fp encoding for a small integer.
function fieldBe(value) {
  if (!Number.isInteger(value) || value < 0 || value > 255) {
    throw new Error(
      `fieldBe expects a small non-negative integer, got ${value}`,
    );
  }
  const out = new Uint8Array(32);
  out[31] = value;
  return out;
}

function callWorker(worker, op, payload = {}, transfer = []) {
  const id = callWorker.nextId++;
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
    const onError = (event) => {
      cleanup();
      reject(new Error(event.message || "worker error"));
    };
    worker.addEventListener("message", onMessage);
    worker.addEventListener("error", onError);
    worker.postMessage({ id, op, ...payload }, transfer);
  });
}
callWorker.nextId = 1;

async function expectRejection(promise, label) {
  try {
    await promise;
  } catch (error) {
    return { rejected: true, error: String(error?.message ?? error) };
  }
  throw new Error(`${label} was accepted but must reject`);
}

function flipLastByte(bytes) {
  const out = bytes.slice();
  out[out.length - 1] ^= 1;
  return out;
}

function flipFirstByte(bytes) {
  const out = bytes.slice();
  out[0] ^= 1;
  return out;
}

async function run() {
  const crossOriginIsolated = globalThis.crossOriginIsolated === true;
  if (crossOriginIsolated !== false) {
    throw new Error(
      `expected crossOriginIsolated === false, got ${crossOriginIsolated}`,
    );
  }

  const worker = new Worker("./worker.mjs", { type: "module" });
  try {
    const info = await callWorker(worker, "info");
    if (info.capabilities !== FULL_CAPABILITIES) {
      throw new Error(
        `expected capabilities ${FULL_CAPABILITIES}, got ${info.capabilities}`,
      );
    }
    if (info.metrics.inWorker !== true || info.cubicCircuitId !== 1) {
      throw new Error("worker info did not report the cubic profile in-worker");
    }

    const prepared = await callWorker(worker, "prepare", { k: 8 });
    if (typeof prepared.handle !== "bigint") {
      throw new Error(
        `u64 handle must be a bigint, got ${typeof prepared.handle}`,
      );
    }
    if (
      !(prepared.vkDigest instanceof Uint8Array) ||
      prepared.vkDigest.length !== 32
    ) {
      throw new Error("verifying-key digest must be 32 bytes");
    }

    // Canonical BE x=3: 31 zero bytes followed by 0x03.
    const x3 = fieldBe(3);
    if (
      x3.length !== 32 ||
      x3[31] !== 3 ||
      !x3.subarray(0, 31).every((byte) => byte === 0)
    ) {
      throw new Error("x=3 is not a canonical 32-byte BE encoding");
    }

    // `prove` builds the public instances from the same witness bytes and
    // zeroizes the transferred JS witness buffer in the Worker.
    const proved = await callWorker(
      worker,
      "prove",
      { handle: prepared.handle, k: 8, witness: x3 },
      [x3.buffer],
    );
    if (proved.proofBytes <= 0) {
      throw new Error("empty proof envelope");
    }
    if (proved.witnessZeroized !== true) {
      throw new Error("worker witness buffer was not zeroized");
    }

    const verified = await callWorker(worker, "verify", {
      handle: prepared.handle,
      proof: proved.proof,
      instances: proved.instances,
    });
    const pinned = await callWorker(worker, "verify", {
      handle: prepared.handle,
      digest: prepared.vkDigest,
      proof: proved.proof,
      instances: proved.instances,
    });

    const tampered = await callWorker(worker, "verify", {
      handle: prepared.handle,
      proof: flipLastByte(proved.proof),
      instances: proved.instances,
    });

    // Wrong public instance: the x=4 output, built by the Worker export.
    const x4 = fieldBe(4);
    const wrong = await callWorker(
      worker,
      "instances",
      { k: 8, x: x4 },
      [x4.buffer],
    );
    const wrongInstance = await callWorker(worker, "verify", {
      handle: prepared.handle,
      proof: proved.proof,
      instances: wrong.instances,
    });

    // A 1-bit-flipped pinned VK digest must fail closed (throw), not return
    // false.
    const pinMismatch = await expectRejection(
      callWorker(worker, "verify", {
        handle: prepared.handle,
        digest: flipFirstByte(prepared.vkDigest),
        proof: proved.proof,
        instances: proved.instances,
      }),
      "mismatched pinned VK digest",
    );

    const released = await callWorker(worker, "release", {
      handle: prepared.handle,
    });
    if (released.released !== true) {
      throw new Error("worker did not confirm release");
    }

    const postRelease = await expectRejection(
      callWorker(worker, "verify", {
        handle: prepared.handle,
        proof: proved.proof,
        instances: proved.instances,
      }),
      "post-release verify",
    );
    if (!/InvalidHandle/.test(postRelease.error)) {
      throw new Error(
        `post-release verify did not report InvalidHandle: ${postRelease.error}`,
      );
    }

    const inWorker =
      info.metrics.inWorker === true &&
      prepared.metrics.inWorker === true &&
      proved.metrics.inWorker === true &&
      verified.metrics.inWorker === true;

    const ok =
      inWorker &&
      verified.ok === true &&
      pinned.pinned === true &&
      pinned.ok === true &&
      tampered.ok === false &&
      wrongInstance.ok === false &&
      pinMismatch.rejected === true &&
      postRelease.rejected === true;

    return {
      ok,
      worker: inWorker,
      inWorker,
      crossOriginIsolated,
      sharedArrayBufferAvailable: typeof SharedArrayBuffer !== "undefined",
      capabilities: info.capabilities,
      cubicCircuitId: info.cubicCircuitId,
      handle: prepared.handle.toString(),
      prepare: {
        inWorker: prepared.metrics.inWorker,
        milliseconds: prepared.metrics.milliseconds,
        memoryBytes: prepared.metrics.memoryBytes,
        vkDigest: Array.from(prepared.vkDigest),
        vkDigestBytes: prepared.vkDigest.length,
      },
      prove: {
        inWorker: proved.metrics.inWorker,
        milliseconds: proved.metrics.milliseconds,
        memoryBytes: proved.metrics.memoryBytes,
        proof: Array.from(proved.proof),
        proofBytes: proved.proof.length,
        instances: Array.from(proved.instances),
        instancesBytes: proved.instances.length,
        witnessZeroized: proved.witnessZeroized,
      },
      verify: {
        inWorker: verified.metrics.inWorker,
        milliseconds: verified.metrics.milliseconds,
        memoryBytes: verified.metrics.memoryBytes,
        ok: verified.ok,
        pinnedOk: pinned.ok,
        pinnedInWorker: pinned.metrics.inWorker,
      },
      tamperedProof: { ok: tampered.ok },
      wrongInstance: { ok: wrongInstance.ok, x: 4 },
      pinMismatch,
      postRelease,
      proofBytes: proved.proof.length,
      vkDigestBytes: prepared.vkDigest.length,
    };
  } finally {
    worker.terminate();
  }
}

function publish(result) {
  window.__zakuraResult = result;
  document.querySelector("#result").textContent = JSON.stringify(result);
}

run()
  .then(publish)
  .catch((error) => {
    publish({
      error: String(error?.stack ?? error),
      crossOriginIsolated: globalThis.crossOriginIsolated === true,
    });
  });
