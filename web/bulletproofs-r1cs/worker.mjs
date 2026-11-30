import init, {
  inspect,
  prove,
  proveWithBlindings,
  requiredProofLen,
  verify,
  verifyWithCommitments,
} from "./pkg/bulletproofs_r1cs_web.js";

let wasm;

function run({
  operation,
  circuit,
  publicInputs,
  witness,
  blindings,
  context,
  proof,
  expected,
}) {
  if (operation === "inspect") {
    return inspect(circuit);
  }
  if (operation === "requiredProofLen") {
    return requiredProofLen(circuit);
  }
  if (operation !== undefined && operation !== "prove" && operation !== "verify") {
    throw new RangeError("unknown operation");
  }
  if (witness !== undefined) {
    return blindings === undefined
      ? prove(circuit, publicInputs, witness, context)
      : proveWithBlindings(circuit, publicInputs, witness, blindings, context);
  }
  if (proof === undefined) {
    throw new TypeError("missing proof or witness");
  }
  return expected === undefined
    ? verify(circuit, publicInputs, context, proof)
    : verifyWithCommitments(circuit, publicInputs, context, proof, expected);
}

self.onmessage = async ({ data }) => {
  const { operation, witness, blindings } = data;
  try {
    const { memory } = await (wasm ??= init());
    const started = performance.now();
    const result = run(data);
    const metrics = {
      operation: operation ?? (witness === undefined ? "verify" : "prove"),
      milliseconds: performance.now() - started,
      memoryBytes: memory.buffer.byteLength,
    };
    if (result instanceof Uint8Array) {
      metrics.resultBytes = result.length;
    }
    self.postMessage({ result, metrics }, result instanceof Uint8Array ? [result.buffer] : []);
  } catch (error) {
    // Only the numeric status / generic message is exposed. Request bytes,
    // witness values and blindings are never interpolated into the message.
    const message = error instanceof Error ? error.message : String(error);
    self.postMessage({ error: message });
  } finally {
    if (witness instanceof Uint8Array) witness.fill(0);
    if (blindings instanceof Uint8Array) blindings.fill(0);
  }
};
