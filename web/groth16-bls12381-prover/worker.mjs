// Web Worker wrapper around the experimental Groth16/BLS12-381 wasm-bindgen
// adapter.
//
// This is a **single-thread** Worker: no SharedArrayBuffer, no wasm-bindgen
// rayon pool, no COOP/COEP, and no browser-thread isolation claim. The main
// thread never imports the wasm package; prove runs in this Worker.
//
// Messages are `{ id, op, ... }` and replies are `{ id, op, ... }` or
// `{ id, op, error }`.
import init, {
  codec_version,
  profile_id,
  prove,
} from "./pkg/groth16_bls12381_browser.js";

let exportsPromise;

function ensureWasm() {
  exportsPromise ??= init(new URL("./pkg/groth16_bls12381_browser_bg.wasm", import.meta.url));
  return exportsPromise;
}

function metrics(started) {
  const exports = globalThis.__bls12381Wasm;
  return {
    milliseconds: performance.now() - started,
    memoryBytes: exports?.memory?.buffer.byteLength ?? null,
    inWorker:
      typeof WorkerGlobalScope !== "undefined" &&
      self instanceof WorkerGlobalScope,
    crossOriginIsolated: globalThis.crossOriginIsolated === true,
    sharedArrayBufferAvailable: typeof SharedArrayBuffer !== "undefined",
  };
}

async function callProve(data) {
  const circuit = data.circuit;
  const key = data.key;
  const publicInputs = data.publicInputs;
  const witness = data.witness;
  let proof;
  try {
    proof = prove(circuit, key, publicInputs, witness);
  } finally {
    // The Rust adapter copies and zeroizes its own witness copy. Wipe the
    // transferred worker-side JS buffer as well.
    if (witness instanceof Uint8Array) witness.fill(0);
  }
  return {
    proof,
    witnessZeroized:
      witness instanceof Uint8Array && witness.every(byte => byte === 0),
  };
}

self.onmessage = async ({ data }) => {
  const { id, op } = data ?? {};
  try {
    const exports = await ensureWasm();
    globalThis.__bls12381Wasm = exports;

    if (op === "info") {
      self.postMessage({
        id,
        op,
        profile: profile_id(),
        codecVersion: codec_version(),
        capabilities: 1, // prove only; no setup/keygen/seed surface
        metrics: metrics(performance.now()),
      });
      return;
    }

    if (op === "prove") {
      const started = performance.now();
      const { proof, witnessZeroized } = await callProve(data);
      self.postMessage(
        {
          id,
          op,
          proof,
          proofBytes: proof.length,
          witnessZeroized,
          metrics: metrics(started),
        },
        [proof.buffer],
      );
      return;
    }

    if (op === "entropyFailure") {
      const started = performance.now();
      const original = self.crypto.getRandomValues;
      let rejected = false;
      let patched = false;
      try {
        self.crypto.getRandomValues = () => {
          throw new Error("simulated entropy failure");
        };
        patched = self.crypto.getRandomValues !== original;
        try {
          await callProve(data);
        } catch {
          rejected = true;
        }
      } finally {
        self.crypto.getRandomValues = original;
      }
      self.postMessage({
        id,
        op,
        rejected,
        patched,
        metrics: metrics(started),
      });
      return;
    }

    throw new Error(`unknown worker op: ${op}`);
  } catch (error) {
    self.postMessage({ id, op, error: String(error?.stack ?? error) });
  }
};
