// Web Worker wrapper around the opt-in Zakura wasm-bindgen adapter.
//
// The worker owns the wasm instance; the main thread never imports
// `./pkg/zakura_web.js`. That makes `inWorker` a meaningful observation that
// prepare/prove/verify ran off the page thread.
//
// This is a **single-thread** Worker: no SharedArrayBuffer, no wasm-bindgen
// rayon pool, no COOP/COEP. Messages are `{ id, op, ... }` and replies are
// `{ id, op, ... }` or `{ id, op, error }`.
//
// JS type mapping (wasm-bindgen 0.2.129): `u64` handles are `bigint`, and
// `&[u8]` / `Vec<u8>` are `Uint8Array`.
import init, {
  zakura_cubic_instances,
  zakura_prepare_cubic,
  zakura_profile_capabilities,
  zakura_prove_cubic,
  zakura_release,
  zakura_verify,
  zakura_verify_pinned,
  zakura_vk_digest,
} from "./pkg/zakura_web.js";

let exportsPromise;

function ensureWasm() {
  exportsPromise ??= init(
    new URL("./pkg/zakura_web_bg.wasm", import.meta.url),
  );
  return exportsPromise;
}

function metrics(exports, started) {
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

self.onmessage = async ({ data }) => {
  const { id, op } = data ?? {};
  try {
    const exports = await ensureWasm();

    if (op === "info") {
      self.postMessage({
        id,
        op,
        capabilities: zakura_profile_capabilities(),
        cubicCircuitId: 1,
        createdAtK: 8,
        metrics: metrics(exports, performance.now()),
      });
      return;
    }

    if (op === "prepare") {
      const started = performance.now();
      const k = data.k ?? 8;
      // u64 -> bigint. The handle is opaque and only valid in this instance.
      const handle = zakura_prepare_cubic(k);
      if (typeof handle !== "bigint") {
        throw new Error(`prepare returned ${typeof handle}, expected bigint`);
      }
      const vkDigest = zakura_vk_digest(handle);
      if (!(vkDigest instanceof Uint8Array) || vkDigest.length !== 32) {
        throw new Error("prepare returned an invalid verifying-key digest");
      }
      self.postMessage(
        {
          id,
          op,
          handle,
          vkDigest,
          vkDigestBytes: vkDigest.length,
          metrics: metrics(exports, started),
        },
        [vkDigest.buffer],
      );
      return;
    }

    if (op === "instances") {
      const started = performance.now();
      const instances = zakura_cubic_instances(data.k ?? 8, data.x);
      self.postMessage(
        {
          id,
          op,
          instances,
          instancesBytes: instances.length,
          metrics: metrics(exports, started),
        },
        [instances.buffer],
      );
      return;
    }

    if (op === "prove") {
      const started = performance.now();
      const witness = data.witness;
      let proof;
      let instances;
      try {
        // Canonical public instances are built by the adapter from the same
        // 32-byte BE field encoding used for the witness.
        instances = zakura_cubic_instances(data.k ?? 8, witness);
        proof = zakura_prove_cubic(data.handle, witness, instances);
      } finally {
        // The Rust adapter copies the witness and zeroizes its own copy; wipe
        // the transferred worker-side JS buffer as well.
        if (witness instanceof Uint8Array) witness.fill(0);
      }
      const witnessZeroized =
        witness instanceof Uint8Array && witness.every((byte) => byte === 0);
      self.postMessage(
        {
          id,
          op,
          proof,
          instances,
          proofBytes: proof.length,
          instancesBytes: instances.length,
          witnessZeroized,
          metrics: metrics(exports, started),
        },
        [proof.buffer, instances.buffer],
      );
      return;
    }

    if (op === "verify") {
      const started = performance.now();
      const pinned = data.digest !== undefined;
      const ok = pinned
        ? zakura_verify_pinned(
            data.handle,
            data.digest,
            data.proof,
            data.instances,
          )
        : zakura_verify(data.handle, data.proof, data.instances);
      self.postMessage({
        id,
        op,
        ok,
        pinned,
        metrics: metrics(exports, started),
      });
      return;
    }

    if (op === "release") {
      const started = performance.now();
      zakura_release(data.handle);
      self.postMessage({
        id,
        op,
        released: true,
        metrics: metrics(exports, started),
      });
      return;
    }

    throw new Error(`unknown operation: ${String(op)}`);
  } catch (error) {
    self.postMessage({
      id,
      op,
      error: String(error?.stack ?? error),
    });
  }
};
