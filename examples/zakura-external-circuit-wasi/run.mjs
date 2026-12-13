// Run the WASI verify-only binary under Node's WASI implementation.
//
// Usage: node run.mjs <binary.wasm> <proof.bin> <instances.bin> [circuit]
//
// `circuit` is `0x2_0003` (default, keeps the original three-argument
// invocation) or `0x2_0004`.  Both input files must live in the same directory
// (the WASI preopen).
import assert from "node:assert/strict";
import { closeSync, openSync, readFileSync } from "node:fs";
import { readFile } from "node:fs/promises";
import { basename, dirname, resolve } from "node:path";
import { WASI } from "node:wasi";

const [wasmPath, proofPath, instancesPath, circuit = "0x2_0003"] =
  process.argv.slice(2);
assert(wasmPath && proofPath && instancesPath, "expected wasm, proof, instances");
assert(
  circuit === "0x2_0003" || circuit === "0x2_0004",
  `unsupported circuit: ${circuit}`,
);
const dir = resolve(dirname(proofPath));
assert.equal(resolve(dirname(instancesPath)), dir, "inputs must share a directory");

const logPath = resolve(dir, `wasi-output-${circuit.replace(/^0x/, "")}.txt`);
const fd = openSync(logPath, "w");
let code;
try {
  const wasi = new WASI({
    version: "preview1",
    args: [
      "zakura-external-prf-wasi",
      "--circuit",
      circuit,
      basename(proofPath),
      basename(instancesPath),
    ],
    env: {},
    preopens: { ".": dir },
    stdout: fd,
    stderr: fd,
    returnOnExit: true,
  });
  const wasm = await WebAssembly.compile(await readFile(wasmPath));
  const instance = await WebAssembly.instantiate(wasm, wasi.getImportObject());
  code = wasi.start(instance);
} finally {
  closeSync(fd);
}

const output = readFileSync(logPath, "utf8");
process.stdout.write(output);

const line = (pattern) => new RegExp(`^${pattern}$`, "m");
assert.equal(code, 0, `WASI exit code ${code}`);
assert.match(output, line("wasi_verify_only=PASS"));
assert.match(output, line("fixture=ok"));
assert.match(output, line("honest=verify"));
assert.match(output, line("pinned=verify"));
assert.match(output, line("wrong_vk=reject"));
assert.match(output, line("tampered_proof=reject"));
assert.match(output, line("wrong_public=reject"));
assert.match(output, line("truncated_public=reject"));
assert.match(output, line("prove_capability=unsupported"));
assert.match(output, line("release=ok"));

if (circuit === "0x2_0004") {
  // P2 single PRF: k=8, witness 96 B, 1 public value, proof 2,848 B.
  assert.match(output, line("circuit_id=131076"));
  assert.match(output, line("k=8"));
  assert.match(output, line("witness_bytes=96"));
  assert.match(output, line("public_values=1"));
  assert.match(output, line("public_bytes=68"));
  assert.match(output, line("proof_bytes=2848"));
} else {
  // Existing composite: k=14, witness 2,320 B, 6 public values, proof 7,744 B.
  assert.match(output, line("circuit_id=131075"));
  assert.match(output, line("k=14"));
  assert.match(output, line("witness_bytes=2320"));
  assert.match(output, line("public_values=6"));
  assert.match(output, line("public_bytes=228"));
  assert.match(output, line("proof_bytes=7744"));
}

console.log(`WASI verify-only smoke (${circuit}): PASS`);
