import assert from "node:assert/strict";
import { createServer } from "node:http";
import { mkdir, readFile, writeFile } from "node:fs/promises";
import { join, resolve } from "node:path";
import { chromium } from "../groth16-prover/node_modules/playwright/index.mjs";

const packageDir = resolve(process.argv[2]);
const nativeFixtures = resolve(process.argv[3]);
const browserFixtures = resolve(process.argv[4]);
const packageName = "plonky3_fresh_consumer_wasm";
const assets = new Map([
  [`/pkg/${packageName}.js`, join(packageDir, `${packageName}.js`)],
  [`/pkg/${packageName}_bg.wasm`, join(packageDir, `${packageName}_bg.wasm`)],
]);

const nativeProof = Array.from(await readFile(join(nativeFixtures, "fresh.proof")));
const nativePublic = Array.from(await readFile(join(nativeFixtures, "fresh.public")));

const server = createServer(async (req, res) => {
  try {
    if (req.url === "/") {
      res.writeHead(200, { "content-type": "text/html; charset=utf-8" });
      res.end("<!doctype html><meta charset=utf-8><title>fresh Plonky3 WASM</title>");
      return;
    }
    const asset = assets.get(req.url);
    if (!asset) {
      res.writeHead(404).end();
      return;
    }
    res.writeHead(200, {
      "content-type": asset.endsWith(".wasm") ? "application/wasm" : "text/javascript",
    });
    res.end(await readFile(asset));
  } catch {
    res.end();
  }
});

await new Promise((done) => server.listen(0, "127.0.0.1", done));
let browser;
try {
  browser = await chromium.launch();
  const page = await browser.newPage();
  page.on("console", (message) => console.error("fresh-wasm:", message.text()));
  page.on("pageerror", (error) => console.error("fresh-wasm pageerror:", error.message));
  await page.goto("http://127.0.0.1:" + server.address().port);

  const result = await page.evaluate(async ({ nativeProof, nativePublic }) => {
    const module = await import("/pkg/plonky3_fresh_consumer_wasm.js");
    await module.default();

    function check(condition, message) {
      if (!condition) throw new Error(message);
    }
    function same(left, right) {
      return left.length === right.length && left.every((value, index) => value === right[index]);
    }
    function le32(value) {
      const bytes = new Uint8Array(4);
      new DataView(bytes.buffer).setUint32(0, value, true);
      return bytes;
    }
    function le16(value) {
      const bytes = new Uint8Array(2);
      new DataView(bytes.buffer).setUint16(0, value, true);
      return bytes;
    }
    function envelope({ profileId, revision, airId, airRevision, digest, fields }) {
      const body = fields.length * 8;
      const bytes = new Uint8Array(62 + body);
      bytes.set(new TextEncoder().encode("RCP3PUB2"), 0);
      bytes.set(le16(2), 8);
      bytes.set(le32(profileId), 10);
      bytes.set(le32(revision), 14);
      bytes.set(le32(airId), 18);
      bytes.set(le32(airRevision), 22);
      bytes.set(digest, 26);
      bytes.set(le32(body), 58);
      const view = new DataView(bytes.buffer);
      fields.forEach((value, index) => view.setBigUint64(62 + index * 8, value, true));
      return bytes;
    }
    async function rejects(operation) {
      try {
        const value = await operation();
        return value === false;
      } catch {
        return true;
      }
    }

    let stage = "inspect";
    try {
    const manifest = new Uint8Array(module.inspect());
    stage = "limits";
    const [witnessBytes, publicBytes, maxProofBytes] = Array.from(module.limits());
    check(witnessBytes === 16, "witness limit");
    check(publicBytes === 78, "public limit");
    check(maxProofBytes === 1 << 19, "proof limit");
    check(new TextDecoder().decode(manifest.subarray(0, 8)) === "RCP3AIR2", "manifest magic");
    const manifestView = new DataView(manifest.buffer, manifest.byteOffset, manifest.byteLength);
    check(manifestView.getUint32(8, true) === 0x50330003, "profile id");
    check(manifestView.getUint32(12, true) === 1, "profile revision");
    check(manifestView.getUint32(16, true) === 0x70000001, "air id");
    check(manifestView.getUint32(20, true) === 7, "air revision");
    stage = "manifest-digest";
    const digest = new Uint8Array(await crypto.subtle.digest("SHA-256", manifest));

    // x=3, y=4: public = (x+y, x*x+y) = (7, 13).
    const witness = new Uint8Array(16);
    const witnessView = new DataView(witness.buffer);
    witnessView.setBigUint64(0, 3n, true);
    witnessView.setBigUint64(8, 4n, true);
    const expected = envelope({
      profileId: 0x50330003,
      revision: 1,
      airId: 0x70000001,
      airRevision: 7,
      digest,
      fields: [7n, 13n],
    });
    check(expected.length === publicBytes, "independently built public length");

    stage = "prove";
    const proof = new Uint8Array(module.prove(witness, expected));
    check(proof.length > 62 && proof.length <= maxProofBytes, "proof length");
    check(new TextDecoder().decode(proof.subarray(0, 8)) === "RCP3PRF2", "proof magic");
    check(same(proof.subarray(26, 58), digest), "proof descriptor digest");
    stage = "verify";
    check(module.verify(proof, expected) === true, "browser proof rejected by browser verifier");

    stage = "native-verify";
    const nativeProofBytes = new Uint8Array(nativeProof);
    const nativePublicBytes = new Uint8Array(nativePublic);
    check(
      module.verify(nativeProofBytes, nativePublicBytes) === true,
      "native proof rejected by WASM verifier"
    );

    stage = "wrong-public";
    const wrongPublic = expected.slice();
    wrongPublic[62] ^= 1;
    check(await rejects(() => module.verify(proof, wrongPublic)), "wrong public accepted");

    stage = "wrong-air";
    const wrongAir = expected.slice();
    wrongAir.set(le32(0x70000002), 18);
    check(await rejects(() => module.verify(proof, wrongAir)), "wrong AIR id accepted");

    stage = "wrong-revision";
    const wrongRevision = expected.slice();
    wrongRevision.set(le32(8), 22);
    check(await rejects(() => module.verify(proof, wrongRevision)), "wrong AIR revision accepted");

    stage = "digest-mismatch";
    const wrongDigest = expected.slice();
    wrongDigest[26] ^= 1;
    check(await rejects(() => module.verify(proof, wrongDigest)), "wrong descriptor digest accepted");

    stage = "tamper";
    const tampered = proof.slice();
    tampered[(62 + (tampered.length - 62) / 2) | 0] ^= 1;
    check(await rejects(() => module.verify(tampered, expected)), "tampered proof accepted");

    // Entropy failure must be fail-closed. Override Web Crypto only after the
    // positive proof path, then attempt one more proof.
    stage = "entropy";
    Object.defineProperty(globalThis.crypto, "getRandomValues", {
      configurable: true,
      value() {
        throw new DOMException("fixture", "OperationError");
      },
    });
    let entropyRejected = false;
    let entropyError = "";
    try {
      module.prove(witness, expected.slice());
    } catch (reason) {
      entropyRejected = true;
      entropyError = String(reason);
    }
    check(entropyRejected, "entropy failure was not fail-closed");
    check(/RandomFailed|OperationError|getRandomValues|getrandom/i.test(entropyError),
      "unexpected entropy error: " + entropyError);

    return {
      proof: Array.from(proof),
      expected: Array.from(expected),
      manifest: Array.from(manifest),
      digest: Array.from(digest),
      witnessBytes,
      publicBytes,
      maxProofBytes,
      entropyError,
    };
    } catch (reason) {
      throw new Error(stage + ": " + String(reason));
    }
  }, { nativeProof, nativePublic });

  await mkdir(browserFixtures, { recursive: true });
  await writeFile(join(browserFixtures, "fresh.proof"), Buffer.from(result.proof));
  await writeFile(join(browserFixtures, "fresh.public"), Buffer.from(result.expected));
  await writeFile(
    join(browserFixtures, "browser-report.json"),
    JSON.stringify({
      browserVersion: browser.version(),
      proofBytes: result.proof.length,
      publicBytes: result.expected.length,
      maxProofBytes: result.maxProofBytes,
      manifestSha256: Buffer.from(result.digest).toString("hex"),
      entropyError: result.entropyError,
    }, null, 2) + "\n"
  );
  assert.equal(result.proof.length > 62, true);
  assert.equal(result.expected.length, result.publicBytes);
  console.log("PASS browser-prove");
  console.log("PASS browser-native-proof-verify");
  console.log("PASS browser-wrong-public");
  console.log("PASS browser-wrong-air");
  console.log("PASS browser-wrong-revision");
  console.log("PASS browser-digest-mismatch");
  console.log("PASS browser-tamper");
  console.log("PASS browser-entropy-fail-closed");
} finally {
  await browser?.close();
  server.close();
}
