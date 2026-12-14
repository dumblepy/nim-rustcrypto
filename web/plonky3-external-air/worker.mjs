// Each request has one owner. The companion client transfers byte buffers
// into this Worker and rejects stale replies after termination.
import init, * as p3 from "./pkg/plonky3_external_air_wasm.js";

let instance;
let loading;
let initTimeMs;
const registry = new Map();
const statuses = new Set([
  "InvalidParameter", "InvalidLength", "InvalidFieldElement", "InvalidWitness",
  "InvalidPublicValues", "ProofEncoding", "RandomFailed", "Panic",
]);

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

function uint32(value) {
  if (!Number.isInteger(value) || value < 0 || value > 0xffffffff) {
    throw "InvalidParameter";
  }
  return value;
}

function inspect(air, revision) {
  const key = [air, revision].join("/");
  if (!registry.has(key)) {
    const [witnessBytes, publicBytes, maxProofBytes] = p3.limits(air, revision);
    registry.set(key, { witnessBytes, publicBytes, maxProofBytes });
  }
  return registry.get(key);
}

function bytes(value, exact, max = exact) {
  if (!(value instanceof Uint8Array) || !(value.buffer instanceof ArrayBuffer)
      || value.byteLength !== value.buffer.byteLength
      || (exact !== undefined && value.byteLength !== exact)
      || value.byteLength > max) {
    throw "InvalidLength";
  }
  return value;
}

function wipe(value) {
  if (value instanceof Uint8Array) value.fill(0);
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
    const noAir = op === "init" || op === "sponge" || op === "merkle"
      || op === "prf_multi_digest";
    const air = noAir ? null : uint32(data.air);
    const revision = noAir ? null : uint32(data.revision);
    switch (op) {
      case "init":
        value = { inWorker: self instanceof WorkerGlobalScope, crossOriginIsolated };
        break;
      case "inspect": {
        const manifest = p3.inspect(air, revision);
        transfer.push(manifest.buffer);
        value = { manifest, ...inspect(air, revision) };
        break;
      }
      case "prove": {
        const limits = inspect(air, revision);
        const witness = bytes(data.witness, limits.witnessBytes);
        const expected = bytes(data.expected, limits.publicBytes);
        self.postMessage({ id, phase: "proving" });
        const proof = p3.prove(air, revision, witness, expected);
        transfer.push(proof.buffer);
        value = { proof };
        break;
      }
      case "verify": {
        const limits = inspect(air, revision);
        const proof = bytes(data.proof, undefined, limits.maxProofBytes);
        const expected = bytes(data.expected, limits.publicBytes);
        value = { valid: p3.verify(air, revision, proof, expected) };
        break;
      }
      case "sponge": {
        const message = bytes(data.message, undefined, p3.sponge_max_bytes());
        const digest = p3.sponge(uint32(data.domain), message);
        transfer.push(digest.buffer);
        value = { digest };
        break;
      }
      case "merkle": {
        const digest = p3.merkle(bytes(data.left, 32), bytes(data.right, 32));
        transfer.push(digest.buffer);
        value = { digest };
        break;
      }
      case "prf_multi_digest": {
        // Diagnostic direct KAT: hex strings in, hex digest out. It never
        // touches the AIR prover/verifier and does not accept byte buffers.
        if (typeof data.key !== "string" || typeof data.domain !== "string"
            || typeof data.context !== "string") {
          throw "InvalidParameter";
        }
        value = { digest: p3.prf_multi_digest(data.key, data.domain, data.context) };
        break;
      }
      case "fixture": {
        if (typeof p3.fixture !== "function") throw "InvalidParameter";
        const limits = inspect(air, revision);
        const fixture = p3.fixture(air, revision);
        const witness = fixture.slice(0, limits.witnessBytes);
        const expected = fixture.slice(limits.witnessBytes);
        fixture.fill(0);
        transfer.push(witness.buffer, expected.buffer);
        value = { witness, expected };
        break;
      }
      default:
        throw "InvalidParameter";
    }
  } catch (reason) {
    fatal = !instance || reason instanceof WebAssembly.RuntimeError;
    error = statuses.has(reason) ? reason : fatal ? "WorkerFailed" : "InternalError";
  } finally {
    wipe(data?.witness);
    wipe(data?.message);
    wipe(data?.left);
    wipe(data?.right);
  }
  const metrics = {
    elapsedMs: performance.now() - started,
    initTimeMs,
    wasmMemoryBytes: instance?.memory.buffer.byteLength,
  };
  if (error) {
    self.postMessage({ id, error, fatal, metrics });
  } else {
    self.postMessage({ id, value, metrics }, transfer);
  }
};
