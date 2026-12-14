// Module Worker around the wasm-bindgen adapter for `TwoPathU128PrfCircuit`.
//
// The Worker owns the wasm instance; the page never imports the wasm glue.
// This is a single-thread Worker: no SharedArrayBuffer, no COOP/COEP and no
// wasm thread pool.  The P2 k=14 prover is intentionally serial in wasm.
import init, * as zakura from "./pkg/zakura_external_circuit_wasm.js";

let instance;
let loading;
let initTimeMs;

async function ensureWasm() {
  if (!loading) {
    const started = performance.now();
    loading = init().then((value) => {
      instance = value;
      initTimeMs = performance.now() - started;
    });
  }
  await loading;
}

function exact(value, length) {
  if (!(value instanceof Uint8Array) || !(value.buffer instanceof ArrayBuffer)
      || value.byteLength !== value.buffer.byteLength || value.byteLength !== length) {
    throw "InvalidLength";
  }
  return value;
}

function bounded(value, max) {
  if (!(value instanceof Uint8Array) || !(value.buffer instanceof ArrayBuffer)
      || value.byteLength !== value.buffer.byteLength
      || value.byteLength === 0 || value.byteLength > max) {
    throw "InvalidLength";
  }
  return value;
}

function uint32(value) {
  if (!Number.isInteger(value) || value < 0 || value > 0xffffffff) {
    throw "InvalidParameter";
  }
  return value;
}

function handle(value) {
  if (typeof value !== "bigint" || value <= 0n) throw "InvalidHandle";
  return value;
}

function splitFixture(fixture, expectedWitness) {
  const view = new DataView(fixture.buffer, fixture.byteOffset, fixture.byteLength);
  const length = view.getUint32(0, true);
  if (length !== expectedWitness || fixture.length <= 4 + length) {
    throw "InvalidLength";
  }
  return {
    witness: fixture.slice(4, 4 + length),
    instances: fixture.slice(4 + length),
  };
}

function statuses(error) {
  // Rust returns `"<Name> (status N)"`; keep the stable name for JS callers.
  return String(error?.message ?? error).split(" ")[0];
}

self.onmessage = async ({ data }) => {
  const { id, op } = data ?? {};
  const started = performance.now();
  const transfer = [];
  let value;
  let error = null;
  let fatal = false;
  try {
    await ensureWasm();
    switch (op) {
      case "init":
        value = {
          inWorker: typeof WorkerGlobalScope !== "undefined" && self instanceof WorkerGlobalScope,
          crossOriginIsolated: globalThis.crossOriginIsolated === true,
          sharedArrayBufferAvailable: typeof SharedArrayBuffer !== "undefined",
          circuitId: zakura.circuit_id(),
          circuitVersion: zakura.circuit_version(),
          witnessBytes: zakura.witness_len(),
          publicValues: zakura.public_values(),
          circuitDigest: zakura.circuit_digest(),
        };
        transfer.push(value.circuitDigest.buffer);
        break;
      case "fixture": {
        const fixture = zakura.fixture();
        const parts = splitFixture(fixture, zakura.witness_len());
        fixture.fill(0);
        transfer.push(parts.witness.buffer, parts.instances.buffer);
        value = parts;
        break;
      }
      case "prepare": {
        const prepared = zakura.prepare(uint32(data.k));
        const digest = zakura.vk_digest(prepared);
        if (!(digest instanceof Uint8Array) || digest.length !== 32) {
          throw "InvalidLength";
        }
        transfer.push(digest.buffer);
        value = { handle: prepared, vkDigest: digest };
        break;
      }
      case "instances": {
        const values = exact(data.values, zakura.public_values() * 32);
        const instances = zakura.instances(uint32(data.k), values);
        transfer.push(instances.buffer);
        value = { instances };
        break;
      }
      case "prove": {
        const witness = exact(data.witness, zakura.witness_len());
        const instances = bounded(data.instances, 1 << 20);
        self.postMessage({ id, phase: "proving" });
        let proof;
        try {
          proof = zakura.prove(handle(data.handle), witness, instances);
        } finally {
          witness.fill(0);
        }
        transfer.push(proof.buffer);
        value = {
          proof,
          witnessZeroized: witness.every((byte) => byte === 0),
        };
        break;
      }
      case "verify": {
        const proof = bounded(data.proof, 1 << 20);
        const instances = bounded(data.instances, 1 << 20);
        const pinned = data.digest !== undefined;
        const ok = pinned
          ? zakura.verify_pinned(
              handle(data.handle),
              exact(data.digest, 32),
              proof,
              instances,
            )
          : zakura.verify(handle(data.handle), proof, instances);
        value = { ok, pinned };
        break;
      }
      case "release": {
        zakura.release(handle(data.handle));
        value = { released: true };
        break;
      }
      case "prf-init":
        value = {
          circuitId: zakura.prf_circuit_id(),
          circuitVersion: zakura.prf_circuit_version(),
          witnessBytes: zakura.prf_witness_len(),
          publicValues: zakura.prf_public_values(),
          circuitDigest: zakura.prf_circuit_digest(),
        };
        transfer.push(value.circuitDigest.buffer);
        break;
      case "prf-fixture": {
        const fixture = zakura.prf_fixture();
        const parts = splitFixture(fixture, zakura.prf_witness_len());
        fixture.fill(0);
        transfer.push(parts.witness.buffer, parts.instances.buffer);
        value = parts;
        break;
      }
      case "prf-prepare": {
        const prepared = zakura.prf_prepare(uint32(data.k));
        const digest = zakura.prf_vk_digest(prepared);
        if (!(digest instanceof Uint8Array) || digest.length !== 32) {
          throw "InvalidLength";
        }
        transfer.push(digest.buffer);
        value = { handle: prepared, vkDigest: digest };
        break;
      }
      case "prf-instances": {
        const value_ = exact(data.value, 32);
        const instances = zakura.prf_instances(value_);
        transfer.push(instances.buffer);
        value = { instances };
        break;
      }
      case "prf-prove": {
        const witness = exact(data.witness, zakura.prf_witness_len());
        const instances = bounded(data.instances, 1 << 20);
        self.postMessage({ id, phase: "proving" });
        let proof;
        try {
          proof = zakura.prf_prove(handle(data.handle), witness, instances);
        } finally {
          witness.fill(0);
        }
        transfer.push(proof.buffer);
        value = {
          proof,
          witnessZeroized: witness.every((byte) => byte === 0),
        };
        break;
      }
      case "prf-verify": {
        const proof = bounded(data.proof, 1 << 20);
        const instances = bounded(data.instances, 1 << 20);
        const pinned = data.digest !== undefined;
        const ok = pinned
          ? zakura.prf_verify_pinned(
              handle(data.handle),
              exact(data.digest, 32),
              proof,
              instances,
            )
          : zakura.prf_verify(handle(data.handle), proof, instances);
        value = { ok, pinned };
        break;
      }
      case "prf-release": {
        zakura.prf_release(handle(data.handle));
        value = { released: true };
        break;
      }
      default:
        throw "InvalidParameter";
    }
  } catch (reason) {
    fatal = !instance || reason instanceof WebAssembly.RuntimeError;
    error = fatal ? "WorkerFailed" : statuses(reason);
    if (!["InvalidLength", "InvalidParameter", "InvalidHandle", "InvalidWitness",
      "InvalidFieldElement", "VerifyingKeyMismatch", "VersionMismatch",
      "VerificationFailed", "RandomFailed", "InvalidProofFormat",
      "ResourceLimit", "WorkerFailed", "Cancelled"].includes(error)) {
      error = "InternalError";
    }
  } finally {
    if (data?.witness instanceof Uint8Array) data.witness.fill(0);
  }
  const metrics = {
    elapsedMs: performance.now() - started,
    initTimeMs,
    wasmMemoryBytes: instance?.memory?.buffer?.byteLength ?? null,
    inWorker: typeof WorkerGlobalScope !== "undefined" && self instanceof WorkerGlobalScope,
  };
  if (error) {
    self.postMessage({ id, error, fatal, metrics });
  } else {
    self.postMessage({ id, value, metrics }, transfer);
  }
};
