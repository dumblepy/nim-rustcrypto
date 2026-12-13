import assert from "node:assert/strict";
import { createServer } from "node:http";
import { mkdir, readFile, writeFile } from "node:fs/promises";
import { fileURLToPath, pathToFileURL } from "node:url";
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
  { name: "spend_u128", air: 6, revision: 1 },
  { name: "spend_u128_prf", air: 8, revision: 1 },
  { name: "prf_unit", air: 9, revision: 1 },
];
// Pinned native `application_prf::prf_bytes_multi` vectors. Inputs are the
// canonical little-endian Goldilocks ABI of the diagnostic export: 24-byte key
// (3 limbs), 8-byte domain and 32-byte context (4 limbs). These are
// self-generated regression constants from the native helper, not third-party
// KATs.
const prfKats = [
  {
    name: "zero",
    key: "000000000000000000000000000000000000000000000000",
    domain: "0000000000000000",
    context: "0000000000000000000000000000000000000000000000000000000000000000",
    digest: "afd804cd3eddd5b65c4166dc239e06e1cdd85f11d5ab027f7396a2c60913c7c8",
  },
  {
    name: "one",
    key: "010000000000000001000000000000000100000000000000",
    domain: "0100000000000000",
    context: "0100000000000000010000000000000001000000000000000100000000000000",
    digest: "55e69a3494a787e37aaa5bdcceed59ac7ff79847ec394054ee68411d1741d64b",
  },
  {
    name: "p-minus-one",
    key: "00000000ffffffff00000000ffffffff00000000ffffffff",
    domain: "00000000ffffffff",
    context: "00000000ffffffff00000000ffffffff00000000ffffffff00000000ffffffff",
    digest: "7c501eb2225e2781461a1eac2de88544003de26aef89336af925cbec7a70300a",
  },
  {
    name: "base",
    key: "efcdab89674523011032547698badcfe78695a4b3c2d1e0f",
    domain: "21436587a9cbed0f",
    context: "44443333222211118888777766665555ccccbbbbaaaa99990000ffffeeeedddd",
    digest: "e6935dc062e300bd974e0ed24de38aa70e43f52a86a6612d0d0cf4bb4f5761f0",
  },
  {
    name: "key-limb-0",
    key: "f0cdab89674523011032547698badcfe78695a4b3c2d1e0f",
    domain: "21436587a9cbed0f",
    context: "44443333222211118888777766665555ccccbbbbaaaa99990000ffffeeeedddd",
    digest: "d12e0e5cae83e858e804951ecd3bfbc1a7ae685ccb79fddb24fac8954dc4d343",
  },
  {
    name: "key-limb-2",
    key: "efcdab89674523011032547698badcfe79695a4b3c2d1e0f",
    domain: "21436587a9cbed0f",
    context: "44443333222211118888777766665555ccccbbbbaaaa99990000ffffeeeedddd",
    digest: "306f49925fd0b5652a10ffce37449bca2b26d3eb8756957e40220fc01cad7a11",
  },
  {
    name: "domain",
    key: "efcdab89674523011032547698badcfe78695a4b3c2d1e0f",
    domain: "22436587a9cbed0f",
    context: "44443333222211118888777766665555ccccbbbbaaaa99990000ffffeeeedddd",
    digest: "790a60373a0adf8a55c4bdc2e003a3957ba04c24a0f0c2df9bb0d820f8a8f710",
  },
  {
    name: "context-limb-0",
    key: "efcdab89674523011032547698badcfe78695a4b3c2d1e0f",
    domain: "21436587a9cbed0f",
    context: "45443333222211118888777766665555ccccbbbbaaaa99990000ffffeeeedddd",
    digest: "0d0b97efc4f017221c12f382a31d5631f72ec26c0d447541bfa55ca6f5d20875",
  },
  {
    name: "context-limb-3",
    key: "efcdab89674523011032547698badcfe78695a4b3c2d1e0f",
    domain: "21436587a9cbed0f",
    context: "44443333222211118888777766665555ccccbbbbaaaa99990100ffffeeeedddd",
    digest: "a70340968c60ffde87428b77509d444a826073c9728740da9da496dbcdf04314",
  },
];
const repetitions = Number(process.env.PLONKY3_BROWSER_REPETITIONS ?? "1");
assert(Number.isInteger(repetitions) && repetitions >= 1 && repetitions <= 100);

async function expectStatus(run, code, label) {
  try {
    await run();
  } catch (reason) {
    assert.equal(String(reason), code, `${label} unexpected status ${reason}`);
    return;
  }
  throw new Error(`${label} unexpectedly succeeded`);
}

// Real Node/WASM prove+verify, independent of the Chromium Worker. This keeps
// the Node target a prover (not just a script that drives a browser) and
// cross-checks every Worker proof with the Node-hosted verifier.
async function nodeWasmSmoke(cases, fixturesPath) {
  const moduleUrl = pathToFileURL(join(packagePath, "plonky3_external_air_wasm.js")).href;
  const { default: init, ...p3 } = await import(moduleUrl);
  const wasmBytes = await readFile(join(packagePath, "plonky3_external_air_wasm_bg.wasm"));
  const instance = await init({ module_or_path: wasmBytes });
  const memoryBytes = () => instance.memory.buffer.byteLength;

  // The retired AIR 7 is rejected by every Node registry entry point.
  for (const revision of [1, 2]) {
    await expectStatus(() => p3.inspect(7, revision), "InvalidParameter", `node inspect(7,${revision})`);
    await expectStatus(() => p3.limits(7, revision), "InvalidParameter", `node limits(7,${revision})`);
    await expectStatus(() => p3.fixture(7, revision), "InvalidParameter", `node fixture(7,${revision})`);
    await expectStatus(
      () => p3.prove(7, revision, new Uint8Array(0), new Uint8Array(0)),
      "InvalidParameter",
      `node prove(7,${revision})`,
    );
    await expectStatus(
      () => p3.verify(7, revision, new Uint8Array(0), new Uint8Array(0)),
      "InvalidParameter",
      `node verify(7,${revision})`,
    );
  }

  // Direct native-helper KAT for the AIR 9 multi-context PRF. This compares
  // the exported `prf_bytes_multi` value against pinned native constants; it is
  // independent of the AIR 9 proof (which is bound to its own expected public).
  const digests = new Set();
  for (const kat of prfKats) {
    const digest = p3.prf_multi_digest(kat.key, kat.domain, kat.context);
    assert.equal(digest, kat.digest, `node prf KAT ${kat.name}`);
    assert(!digests.has(digest), `node prf KAT ${kat.name} collides`);
    digests.add(digest);
  }
  const baseKat = prfKats.find(({ name }) => name === "base");
  await expectStatus(
    () => p3.prf_multi_digest(baseKat.key.slice(0, 46), baseKat.domain, baseKat.context),
    "InvalidLength",
    "node prf short key",
  );
  await expectStatus(
    () => p3.prf_multi_digest(baseKat.key, baseKat.domain, baseKat.context.slice(0, 62)),
    "InvalidLength",
    "node prf short context",
  );
  await expectStatus(
    () => p3.prf_multi_digest(
      "01000000ffffffff" + "00".repeat(16),
      baseKat.domain,
      baseKat.context,
    ),
    "InvalidFieldElement",
    "node prf noncanonical key limb",
  );
  await expectStatus(
    () => p3.prf_multi_digest(baseKat.key, "01000000ffffffff", baseKat.context),
    "InvalidFieldElement",
    "node prf noncanonical domain",
  );

  const fixtures = {};
  for (const { name, air, revision } of cases) {
    const [witnessBytes, publicBytes, maxProofBytes] = p3.limits(air, revision);
    const fixture = p3.fixture(air, revision);
    const witness = fixture.slice(0, witnessBytes);
    const expected = fixture.slice(witnessBytes);
    assert.equal(witness.length, witnessBytes, `node ${name} witness length`);
    assert.equal(expected.length, publicBytes, `node ${name} public length`);
    const started = performance.now();
    const proof = p3.prove(air, revision, witness, expected);
    const proveMs = performance.now() - started;
    assert.ok(proof.length <= maxProofBytes, `node ${name} proof bound`);
    assert.equal(p3.verify(air, revision, proof, expected), true, `node ${name} proof`);
    const wrong = expected.slice();
    wrong[62] ^= 1;
    assert.equal(p3.verify(air, revision, proof, wrong), false, `node ${name} wrong public`);
    await expectStatus(
      () => p3.verify(air, revision, proof.subarray(0, 30), expected),
      "InvalidLength",
      `node ${name} truncated proof`,
    );
    witness.fill(0);
    fixture.fill(0);

    // Cross-verify the Chromium Worker proof with the Node verifier.
    const workerProof = await readFile(join(fixturesPath, name + "-proof.bin"));
    const workerExpected = await readFile(join(fixturesPath, name + "-expected.bin"));
    const workerWrong = await readFile(join(fixturesPath, name + "-wrong.bin"));
    assert.equal(p3.verify(air, revision, workerProof, workerExpected), true,
      `node ${name} rejected the Worker proof`);
    assert.equal(p3.verify(air, revision, workerProof, workerWrong), false,
      `node ${name} accepted the Worker wrong public`);

    fixtures[name] = {
      proofBytes: proof.length,
      publicBytes: expected.length,
      proveMs,
      workerProofBytes: workerProof.length,
      workerCrossVerified: true,
    };
  }
  return { wasmMemoryBytes: memoryBytes(), fixtures };
}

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
  const evaluated = page.evaluate(async ({ cases, repetitions, prfKats }) => {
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
    // The retired linear-context AIR 7 is not registered. Reject it through
    // every registry entry point, not just `inspect`.
    for (const revision of [1, 2]) {
      await expectError(worker.request("inspect", { air: 7, revision }), "InvalidParameter");
      await expectError(worker.request("fixture", { air: 7, revision }), "InvalidParameter");
      await expectError(worker.request("prove", {
        air: 7, revision, witness: new Uint8Array(0), expected: new Uint8Array(0),
      }), "InvalidParameter");
      await expectError(worker.request("verify", {
        air: 7, revision, proof: new Uint8Array(0), expected: new Uint8Array(0),
      }), "InvalidParameter");
    }

    // Direct native-helper KAT for AIR 9 in the real module Worker.
    const workerDigests = new Set();
    for (const kat of prfKats) {
      const response = await worker.request("prf_multi_digest", kat);
      check(response.digest === kat.digest, "worker prf KAT " + kat.name);
      check(!workerDigests.has(response.digest), "worker prf KAT collision " + kat.name);
      workerDigests.add(response.digest);
    }
    const baseKat = prfKats.find(({ name }) => name === "base");
    await expectError(worker.request("prf_multi_digest", {
      ...baseKat, key: baseKat.key.slice(0, 46),
    }), "InvalidLength");
    await expectError(worker.request("prf_multi_digest", {
      ...baseKat, key: "01000000ffffffff" + "00".repeat(16),
    }), "InvalidFieldElement");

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
    // Apply the Web Crypto failure path to the legacy and the new paid AIRs.
    for (const entropyKey of [
      cancelKey,
      { air: 6, revision: 1 },
      { air: 8, revision: 1 },
      { air: 9, revision: 1 },
    ]) {
      const fixture = await entropyFailure.request("fixture", entropyKey);
      mark("entropy-fixture-" + entropyKey.air);
      await expectError(entropyFailure.request("prove", { ...entropyKey, ...fixture }), "RandomFailed");
      mark("entropy-done-" + entropyKey.air);
    }
    entropyFailure.cancel();
    mark("done");
    return { init: init.metrics, verifierInit: verifierInit.metrics, reopened: reopened.metrics, results };
  }, { cases, repetitions, prfKats });
  const timeout = new Promise((_, reject) => {
    // WASM proving of the wide application AIRs is far slower than the legacy
    // profile. Allow an explicit budget instead of failing a correct run.
    const budget = Number(process.env.PLONKY3_BROWSER_TIMEOUT_MS ?? "600000");
    assert(Number.isFinite(budget) && budget >= 60_000);
    // The default budget covers four AIRs; scale it for the wider paid registry
    // (AIR 6/8 prove much larger traces than deposit/spend) instead of failing a
    // correct, slow run.
    alarm = setTimeout(
      () => reject(new Error("Chromium worker timed out")),
      budget * repetitions * Math.ceil(cases.length / 4),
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
  // Run the real Node/WASM prover after the Worker artifacts exist so it can
  // cross-verify every Chromium proof with the Node-hosted verifier.
  metrics.node = await nodeWasmSmoke(cases, fixturesPath);
  await writeFile(join(artifacts, "worker-metrics.json"), JSON.stringify(metrics, null, 2) + "\n");
  console.log(JSON.stringify(metrics));
} finally {
  clearTimeout(alarm);
  await browser?.close();
  server.close();
}
