// Node smoke for the wasm32-unknown-unknown Plonky3 adapter.
// This is a Node host smoke, not a browser Worker measurement.
const fs = require("node:fs");
const path = require("node:path");

const [glueDir, fixturePath] = process.argv.slice(2);
const glue = require(path.join(glueDir, "plonky3_web.js"));

function fixtureValue(text, name) {
  for (const line of text.split("\n")) {
    const i = line.indexOf("=");
    if (i > 0 && line.slice(0, i) === name) return line.slice(i + 1);
  }
  throw new Error("missing fixture: " + name);
}
const fixture = fs.readFileSync(fixturePath, "utf8");
const proof = Buffer.from(fixtureValue(fixture, "P0_PROOF"), "hex");
const publicValues = Buffer.from(fixtureValue(fixture, "P0_PUBLIC"), "hex");
const witness = Buffer.from(fixtureValue(fixture, "P0_WITNESS"), "hex");

(async () => {
  let started = performance.now();
  if (!glue.plonky3_verify(1, proof, publicValues)) {
    throw new Error("fixture verification failed");
  }
  const verifyMs = performance.now() - started;
  started = performance.now();
  const fresh = glue.plonky3_prove(1, witness, publicValues);
  const proveMs = performance.now() - started;
  if (!(fresh instanceof Uint8Array) && !Buffer.isBuffer(fresh)) {
    throw new Error("prove did not return bytes");
  }
  if (!glue.plonky3_verify(1, fresh, publicValues)) {
    throw new Error("fresh proof verification failed");
  }
  console.log(
    `plonky3 web(node) verify/prove: true verify_ms=${verifyMs.toFixed(3)} prove_ms=${proveMs.toFixed(3)}`
  );
})();
