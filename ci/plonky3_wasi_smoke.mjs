// Runs the Plonky3 wasm32-wasip1 verifier against the committed fixture.
// Usage: node ci/plonky3_wasi_smoke.mjs <module.wasm> <fixture.hex>
import fs from "node:fs";
import path from "node:path";
import { WASI } from "node:wasi";

const [modulePath, fixturePath] = process.argv.slice(2);
if (!modulePath || !fixturePath) {
  console.error("usage: node plonky3_wasi_smoke.mjs <module.wasm> <fixture.hex>");
  process.exit(2);
}

const wasi = new WASI({
  version: "preview1",
  args: ["plonky3_wasi", `/data/${path.basename(fixturePath)}`],
  env: {},
  preopens: { "/data": fs.realpathSync(fixturePath).replace(/\/[^/]+$/, "") },
  returnOnExit: true,
});

const bytes = fs.readFileSync(modulePath);
const { instance } = await WebAssembly.instantiate(bytes, {
  wasi_snapshot_preview1: wasi.wasiImport,
});
const started = performance.now();
const code = wasi.start(instance);
const elapsed = performance.now() - started;
if (code !== 0) {
  console.error("plonky3 wasi verifier exited with", code);
  process.exit(1);
}
console.log(`plonky3 wasi elapsed_ms=${elapsed.toFixed(3)}`);
