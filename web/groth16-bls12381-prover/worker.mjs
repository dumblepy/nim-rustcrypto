// Web Worker wrapper around the experimental Groth16/BLS12-381 wasm-bindgen
// adapter.
//
// This is a **single-thread** Worker: no SharedArrayBuffer, no wasm-bindgen
// rayon pool, no COOP/COEP, and no browser-thread isolation claim. The main
// thread never imports the wasm package; prepare/prove run in this Worker.
//
// The Worker owns the WASM prepared-key cache. `prepare` decodes the
// `RCG16B2K` envelope once and returns a non-zero `u32` handle; `prove` and
// `entropyFailure` use `prepared_prove(handle, ...)`; `release` drops one
// handle. Terminating the Worker drops the whole module instance, and each
// Worker has its own cache (no cross-Worker sharing). See
// `docs/engineering/browser-pk-cache.md`.
//
// Messages are `{ id, op, ... }` and replies are `{ id, op, ... }` or
// `{ id, op, error }`.
import init, {
  codec_version,
  prepare,
  prepared_bytes,
  prepared_count,
  prepared_prove,
  merkle_root_hex,
  poseidon_digest_hex,
  prf_digest_hex,
  profile_id,
  release_prepared,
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
    preparedCount: prepared_count(),
    preparedBytes: prepared_bytes(),
    inWorker:
      typeof WorkerGlobalScope !== "undefined" &&
      self instanceof WorkerGlobalScope,
    crossOriginIsolated: globalThis.crossOriginIsolated === true,
    sharedArrayBufferAvailable: typeof SharedArrayBuffer !== "undefined",
  };
}

async function callProve(data) {
  const circuit = data.circuit;
  const publicInputs = data.publicInputs;
  const witness = data.witness;
  let proof;
  try {
    proof = prepared_prove(data.handle, circuit, publicInputs, witness);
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
        // prove + prepared-key cache only; no setup/keygen/seed surface.
        capabilities: 3,
        preparedCount: prepared_count(),
        preparedBytes: prepared_bytes(),
        metrics: metrics(performance.now()),
      });
      return;
    }

    if (op === "prepare") {
      const started = performance.now();
      const handle = prepare(data.circuit, data.key);
      self.postMessage({
        id,
        op,
        handle,
        preparedCount: prepared_count(),
        preparedBytes: prepared_bytes(),
        metrics: metrics(started),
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
          preparedCount: prepared_count(),
          preparedBytes: prepared_bytes(),
          metrics: metrics(started),
        },
        [proof.buffer],
      );
      return;
    }

    if (op === "prfKat") {
      // T01 direct KAT: diagnostic PRF digest, no proving key or proof.
      const started = performance.now();
      const digest = prf_digest_hex(data.key, data.domain, data.context);
      self.postMessage({
        id,
        op,
        digest,
        metrics: metrics(started),
      });
      return;
    }

    if (op === "poseidonKat") {
      // T01 direct KAT: diagnostic Poseidon node hash, no proof.
      const started = performance.now();
      const digest = poseidon_digest_hex(data.a, data.b);
      self.postMessage({
        id,
        op,
        digest,
        metrics: metrics(started),
      });
      return;
    }

    if (op === "merkleKat") {
      // T01 direct KAT: diagnostic Merkle32 root, no proof.
      const started = performance.now();
      const root = merkle_root_hex(data.leaf, data.siblings, data.directions);
      self.postMessage({
        id,
        op,
        root,
        metrics: metrics(started),
      });
      return;
    }

    if (op === "release") {
      const started = performance.now();
      release_prepared(data.handle);
      self.postMessage({
        id,
        op,
        released: true,
        preparedCount: prepared_count(),
        preparedBytes: prepared_bytes(),
        metrics: metrics(started),
      });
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
