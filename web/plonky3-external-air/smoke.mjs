import assert from "node:assert/strict";
import { createServer } from "node:http";
import { mkdir, readFile, writeFile } from "node:fs/promises";
import { fileURLToPath } from "node:url";
import { join, resolve } from "node:path";
import { chromium } from "../groth16-prover/node_modules/playwright/index.mjs";

const artifacts = resolve(process.argv[2]);
const packagePath = join(artifacts, "test-pkg");
const webPath = fileURLToPath(new URL(".", import.meta.url));
const cases = [
  { name: "deposit", air: 3, revision: 1 },
  { name: "spend", air: 4, revision: 1 },
  { name: "deposit_v2", air: 3, revision: 2 },
  { name: "spend_v2", air: 4, revision: 2 },
];
const repetitions = Number(process.env.PLONKY3_BROWSER_REPETITIONS ?? "1");
assert(Number.isInteger(repetitions) && repetitions >= 1 && repetitions <= 100);

const assets = new Map([
  ["/client.mjs", join(webPath, "client.mjs")],
  ["/worker.mjs", join(webPath, "worker.mjs")],
  ["/entropy-failure-worker.mjs", join(webPath, "entropy-failure-worker.mjs")],
  ["/pkg/plonky3_external_air_wasm.js", join(packagePath, "plonky3_external_air_wasm.js")],
  ["/pkg/plonky3_external_air_wasm_bg.wasm", join(packagePath, "plonky3_external_air_wasm_bg.wasm")],
]);
const server = createServer(async (req, res) => {
  try {
    if (req.url === "/") {
      res.writeHead(200, { "content-type": "text/html; charset=utf-8" });
      res.end("<!doctype html><meta charset=utf-8><title>Plonky3 Worker smoke</title>");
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
let alarm;
try {
  browser = await chromium.launch();
  const browserVersion = browser.version();
  const page = await browser.newPage();
  // Progress markers make a stalled Worker run diagnosable without leaking
  // witness bytes: only operation names and timings are printed.
  page.on("console", (message) => console.error("worker:", message.text()));
  page.on("pageerror", (error) => console.error("worker pageerror:", error.message));
  await page.goto("http://127.0.0.1:" + server.address().port);
  const evaluated = page.evaluate(async ({ cases, repetitions }) => {
    const { Plonky3Worker } = await import("/client.mjs");

    function check(condition, message) {
      if (!condition) throw new Error(message);
    }

    function words(values) {
      const bytes = new Uint8Array(values.length * 8);
      const view = new DataView(bytes.buffer);
      values.forEach((value, index) => view.setBigUint64(index * 8, value, true));
      return bytes;
    }

    function same(left, right) {
      return left.length === right.length && left.every((value, i) => value === right[i]);
    }

    async function timed(client, op, fields) {
      const start = performance.now();
      const result = await client.request(op, fields);
      result.metrics.roundTripMs = performance.now() - start;
      return result;
    }

    async function expectError(promise, code) {
      try {
        await promise;
      } catch (reason) {
        check(reason.message === code, "unexpected error status " + reason.message);
        return reason;
      }
      throw new Error("operation unexpectedly succeeded");
    }

    const mark = (stage) => console.log(stage + " @" + Math.round(performance.now()) + "ms");

    const worker = new Plonky3Worker();
    mark("worker-created");
    const init = await timed(worker, "init");
    check(init.inWorker && !init.crossOriginIsolated && !crossOriginIsolated,
      "module worker required without cross-origin isolation");

    // Application profile identity 0x50330003 revision 1: Pad10Sponge
    // construction retained from the retired 0x50330002/2 profile.
    const kats = [
      [0, [10403775036377189414n, 8637731213742906456n, 6204678513625362465n, 7698917349853579260n]],
      [1, [15279258719213578037n, 1640679024807167424n, 7118154064408083478n, 15915628894965903655n]],
      [7, [12643775271566211422n, 15406767867886330285n, 4120599955294089662n, 15449486568275823870n]],
      [8, [12639684444579640174n, 3881448637705996106n, 14626717867528893376n, 12377882155294681233n]],
      [9, [6053625476408762287n, 4369542903344776983n, 5179168257446227231n, 1534179533825678957n]],
      [16, [3843396724129933368n, 17861589151661720647n, 16954772384446896856n, 10384754560498240640n]],
      [17, [12988456933149785565n, 6993860504226052165n, 13202152493296837781n, 4110523026915850851n]],
    ];
    for (const [length, digest] of kats) {
      const fields = Array.from({ length }, (_, i) => BigInt(i + 1));
      const response = await worker.request("sponge", { domain: 42, message: words(fields) });
      check(same(response.digest, words(digest)), "sponge KAT length " + length);
    }
    const otherDomain = await worker.request("sponge", { domain: 43, message: words([]) });
    check(!same(otherDomain.digest, words(kats[0][1])), "sponge KAT domain");
    const merkleHash = await worker.request("merkle", {
      left: words([1n, 2n, 3n, 4n]), right: words([5n, 6n, 7n, 8n]),
    });
    check(same(merkleHash.digest, words([
      13177513231656103337n, 652627866327198020n, 6261513013230386375n, 9851803982939972527n,
    ])), "ordered Merkle KAT");
    const reversedHash = await worker.request("merkle", {
      left: words([5n, 6n, 7n, 8n]), right: words([1n, 2n, 3n, 4n]),
    });
    check(same(reversedHash.digest, words([
      4272959029301065908n, 2420401999453341712n, 2890676166650347208n, 3047445972460646496n,
    ])), "reversed Merkle KAT");
    await expectError(worker.request("sponge", {
      domain: 42, message: words([0xffffffff00000001n]),
    }), "InvalidFieldElement");
    await expectError(worker.request("inspect", { air: 999, revision: 1 }), "InvalidParameter");
    await expectError(worker.request("inspect", { air: 3, revision: 3 }), "InvalidParameter");

    const verifier = new Plonky3Worker();
    const verifierInit = await timed(verifier, "init");
    mark("verifier-init");
    const results = [];
    for (const { name, air, revision } of cases) {
      const key = { air, revision };
      const descriptor = await worker.request("inspect", key);
      mark(name + "-inspect");
      const samples = [];
      let proof;
      let expected;
      let wrong;
      for (let repetition = 0; repetition < repetitions; repetition++) {
        const fixture = await worker.request("fixture", key);
        mark(name + "-fixture");
        expected = fixture.expected;
        check(fixture.witness.length === descriptor.witnessBytes &&
          expected.length === descriptor.publicBytes, name + " descriptor lengths");
        const result = await timed(worker, "prove", {
          ...key, witness: fixture.witness, expected: expected.slice(),
        });
        mark(name + "-prove");
        check(fixture.witness.byteLength === 0, name + " transferred witness");
        check(result.proof.length <= descriptor.maxProofBytes, name + " proof bound");
        check(!proof || !same(proof, result.proof), name + " independent proving randomness");
        proof = result.proof;
        const verification = await timed(verifier, "verify", {
          ...key, proof: proof.slice(), expected: expected.slice(),
        });
        check(verification.valid, name + " valid proof rejected");
        mark(name + "-verify");
        samples.push({ prove: result.metrics, verify: verification.metrics });
      }
      wrong = expected.slice();
      wrong[62] ^= 1;
      const negative = await timed(verifier, "verify", {
        ...key, proof: proof.slice(), expected: wrong.slice(),
      });
      check(!negative.valid, name + " changed public values accepted");
      const truncated = proof.slice(0, 30);
      await expectError(verifier.request("verify", {
        ...key, proof: truncated, expected: expected.slice(),
      }), "InvalidLength");
      await expectError(worker.request("prove", {
        ...key, witness: new Uint8Array(1), expected: expected.slice(),
      }), "InvalidLength");
      const manifestDigest = new Uint8Array(await crypto.subtle.digest("SHA-256", descriptor.manifest));
      check(same(manifestDigest, proof.subarray(26, 58)), name + " manifest unbound");
      results.push({
        name, proof: Array.from(proof), expected: Array.from(expected),
        wrong: Array.from(wrong), manifest: Array.from(descriptor.manifest),
        manifestDigest: Array.from(manifestDigest),
        measurements: { samples, wrongPublic: negative.metrics },
      });
    }

    const cancelKey = { air: 3, revision: 1 };
    const cancelled = await worker.request("fixture", cancelKey);
    mark("cancel-fixture");
    const running = worker.request("prove", { ...cancelKey, ...cancelled }, () => worker.cancel());
    await expectError(running, "Cancelled");
    mark("cancel-done");
    const reopened = await worker.request("init");
    mark("reopened");
    check(reopened.inWorker, "worker did not restart");
    worker.cancel();
    verifier.cancel();

    const entropyFailure = new Plonky3Worker(new URL("/entropy-failure-worker.mjs", location.href));
    const fixture = await entropyFailure.request("fixture", cancelKey);
    mark("entropy-fixture");
    await expectError(entropyFailure.request("prove", { ...cancelKey, ...fixture }), "RandomFailed");
    mark("entropy-done");
    entropyFailure.cancel();
    mark("done");
    return { init: init.metrics, verifierInit: verifierInit.metrics, reopened: reopened.metrics, results };
  }, { cases, repetitions });
  const timeout = new Promise((_, reject) => {
    // WASM proving of the wide application AIRs is far slower than the legacy
    // profile. Allow an explicit budget instead of failing a correct run.
    const budget = Number(process.env.PLONKY3_BROWSER_TIMEOUT_MS ?? "600000");
    assert(Number.isFinite(budget) && budget >= 60_000);
    alarm = setTimeout(
      () => reject(new Error("Chromium worker timed out")),
      budget * repetitions,
    );
  });
  const { init, verifierInit, reopened, results } = await Promise.race([evaluated, timeout]);
  const fixturesPath = join(artifacts, "fixtures");
  await mkdir(fixturesPath, { recursive: true });
  const metrics = { browserVersion, repetitions, init, verifierInit, reopened, fixtures: {} };
  function summarize(samples, operation) {
    const sorted = samples.map((sample) => sample[operation].elapsedMs).sort((a, b) => a - b);
    const median = (sorted[Math.floor((sorted.length - 1) / 2)] + sorted[Math.floor(sorted.length / 2)]) / 2;
    return {
      medianMs: median,
      p95Ms: sorted[Math.ceil(sorted.length * 0.95) - 1],
      wasmMemoryBytes: Math.max(...samples.map((sample) => sample[operation].wasmMemoryBytes)),
    };
  }
  for (const { name, proof, expected, wrong, manifest, manifestDigest, measurements } of results) {
    await Promise.all(Object.entries({ proof, expected, wrong, manifest }).map(([kind, bytes]) =>
      writeFile(join(fixturesPath, name + "-" + kind + ".bin"), Buffer.from(bytes))));
    metrics.fixtures[name] = {
      proofBytes: proof.length,
      publicBytes: expected.length,
      manifestSha256: Buffer.from(manifestDigest).toString("hex"),
      prove: summarize(measurements.samples, "prove"),
      verify: summarize(measurements.samples, "verify"),
      ...measurements,
    };
  }
  await writeFile(join(artifacts, "worker-metrics.json"), JSON.stringify(metrics, null, 2) + "\n");
  console.log(JSON.stringify(metrics));
} finally {
  clearTimeout(alarm);
  await browser?.close();
  server.close();
}
