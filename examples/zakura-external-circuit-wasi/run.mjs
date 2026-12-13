// Run the WASI verify-only binary under Node's WASI implementation.
//
// Usage: node run.mjs <binary.wasm> <proof.bin> <instances.bin>
// Both input files must live in the same directory (the WASI preopen).
import assert from "node:assert/strict";
import { closeSync, openSync, readFileSync } from "node:fs";
import { readFile } from "node:fs/promises";
import { basename, dirname, resolve } from "node:path";
import { WASI } from "node:wasi";

const [wasmPath, proofPath, instancesPath] = process.argv.slice(2);
assert(wasmPath && proofPath && instancesPath, "expected wasm, proof, instances");
const dir = resolve(dirname(proofPath));
assert.equal(resolve(dirname(instancesPath)), dir, "inputs must share a directory");

const logPath = resolve(dir, "wasi-output.txt");
const fd = openSync(logPath, "w");
let code;
try {
  const wasi = new WASI({
    version: "preview1",
    args: [
      "zakura-external-prf-wasi",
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
assert.equal(code, 0, `WASI exit code ${code}`);
assert.match(output, /wasi_verify_only=PASS/);
assert.match(output, /honest=verify/);
assert.match(output, /pinned=verify/);
assert.match(output, /wrong_vk=reject/);
assert.match(output, /tampered_proof=reject/);
assert.match(output, /wrong_public=reject/);
assert.match(output, /truncated_public=reject/);
assert.match(output, /prove_capability=unsupported/);
console.log("WASI verify-only smoke: PASS");
