// PocketIC smoke for the P2 single-PRF (`0x2_0004`, k=8) verify-only canister.
//
// Usage:
//   node smoke.cjs <prf-unit-proof.bin> <prf-unit-instances.bin> <canister.wasm> <report.json>
const assert = require("node:assert/strict");
const fs = require("node:fs");
const path = require("node:path");
const { createHash } = require("node:crypto");
const { createRequire } = require("node:module");

const picRequire = createRequire(
  path.join(__dirname, "../../web/groth16-prover/package.json"),
);
const { PocketIc, PocketIcServer } = picRequire("@dfinity/pic");

const [proofPath, instancesPath, wasmPath, reportPath] = process.argv.slice(2);
assert(
  proofPath && instancesPath && wasmPath && reportPath,
  "expected proof, instances, wasm and report paths",
);
const CIRCUIT_ID = 0x2_0004;
const CIRCUIT_VERSION = 1;
const INVALID_ARGUMENT = -100;
const BLOB_PREFIX = Buffer.from("4449444c016d7b0100", "hex");
const sha256 = (bytes) => createHash("sha256").update(bytes).digest("hex");

function leb128(value) {
  const bytes = [];
  do {
    const low = value & 127;
    value >>>= 7;
    bytes.push(value ? low | 128 : low);
  } while (value);
  return Buffer.from(bytes);
}

function blob(bytes) {
  return Buffer.concat([BLOB_PREFIX, leb128(bytes.length), bytes]);
}

function replyBody(reply) {
  const bytes = Buffer.from(reply);
  assert.deepEqual(bytes.subarray(0, BLOB_PREFIX.length), BLOB_PREFIX);
  const length = bytes[BLOB_PREFIX.length];
  assert(length < 128, "unexpected long reply");
  assert.equal(bytes.length, BLOB_PREFIX.length + 1 + length);
  return bytes.subarray(BLOB_PREFIX.length + 1);
}

function verifyArg(proof, instances, id = CIRCUIT_ID, version = CIRCUIT_VERSION) {
  const header = Buffer.alloc(16);
  header.writeUInt32LE(id, 0);
  header.writeUInt32LE(version, 4);
  header.writeUInt32LE(proof.length, 8);
  header.writeUInt32LE(instances.length, 12);
  return blob(Buffer.concat([header, proof, instances]));
}

async function measure(pic, canisterId, method, arg) {
  const before = await pic.getCyclesBalance(canisterId);
  const reply = await pic.updateCall({ canisterId, method, arg });
  const after = await pic.getCyclesBalance(canisterId);
  const body = replyBody(reply);
  return {
    status: body.readInt32LE(0),
    verifierInstructions: Number(body.readBigUInt64LE(4)),
    entryToReplyInstructions: Number(body.readBigUInt64LE(12)),
    memoryPages: body.readUInt32LE(20),
    ingressArgumentBytes: arg.length,
    pocketIcCyclesDebited: (before - after).toString(),
  };
}

(async () => {
  const proof = fs.readFileSync(proofPath);
  const instances = fs.readFileSync(instancesPath);
  const wasm = fs.readFileSync(wasmPath);
  const module = new WebAssembly.Module(wasm);
  const exports = WebAssembly.Module.exports(module).map(({ name }) => name).sort();
  const imports = WebAssembly.Module.imports(module).map(({ module }) => module);
  assert.deepEqual(exports, [
    "canister_init", "canister_update release", "canister_update verify", "memory",
  ]);
  assert.deepEqual([...new Set(imports)], ["ic0"]);

  const timeoutMs = Number(process.env.ZAKURA_IC_TIMEOUT_MS ?? "120000");
  const logs = process.env.ZAKURA_IC_LOGS === "1";
  const server = await PocketIcServer.start({
    showRuntimeLogs: logs,
    showCanisterLogs: logs,
    ttl: 3600,
  });
  let pic;
  try {
    pic = await PocketIc.create(server.getUrl(), { processingTimeoutMs: timeoutMs });
    const canisterId = await pic.createCanister({ cycles: 20_000_000_000_000n });
    const installStarted = performance.now();
    await pic.installCode({ canisterId, wasm });
    const installMs = performance.now() - installStarted;
    // `installCode` resolves only when `canister_init` succeeds. The honest
    // verify below additionally proves that a non-zero handle was prepared.

    const honest = await measure(pic, canisterId, "verify", verifyArg(proof, instances));
    assert.equal(honest.status, 0, "honest proof rejected on ICP");

    const wrongPublic = Buffer.from(instances);
    wrongPublic[wrongPublic.length - 1] ^= 1;
    const wrongPublicResult = await measure(
      pic, canisterId, "verify", verifyArg(proof, wrongPublic));
    assert.equal(wrongPublicResult.status, 8, "wrong public status");

    const tamperedProof = Buffer.from(proof);
    tamperedProof[Math.floor(tamperedProof.length / 2)] ^= 1;
    const tamperedResult = await measure(
      pic, canisterId, "verify", verifyArg(tamperedProof, instances));
    assert([8, 22].includes(tamperedResult.status),
      `tampered proof status ${tamperedResult.status}`);

    const wrongCircuit = await measure(
      pic, canisterId, "verify", verifyArg(proof, instances, 0x2_0003));
    assert.equal(wrongCircuit.status, INVALID_ARGUMENT, "wrong circuit id status");

    const wrongVersion = await measure(
      pic, canisterId, "verify", verifyArg(proof, instances, CIRCUIT_ID, 2));
    assert.equal(wrongVersion.status, INVALID_ARGUMENT, "wrong version status");

    const release = await measure(pic, canisterId, "release", blob(Buffer.alloc(0)));
    assert.equal(release.status, 0, "release status");
    const afterRelease = await measure(
      pic, canisterId, "verify", verifyArg(proof, instances));
    assert.equal(afterRelease.status, INVALID_ARGUMENT, "verify after release");

    const report = {
      pocketIcVersion: picRequire("@dfinity/pic/package.json").version,
      circuitId: `0x${CIRCUIT_ID.toString(16)}`,
      circuitVersion: CIRCUIT_VERSION,
      k: 8,
      wasmBytes: wasm.length,
      wasmSha256: sha256(wasm),
      proofBytes: proof.length,
      publicBytes: instances.length,
      proofSha256: sha256(proof),
      publicSha256: sha256(instances),
      exports,
      importModules: [...new Set(imports)],
      installMs,
      honest,
      negative: {
        wrongPublic: wrongPublicResult,
        tamperedProof: tamperedResult,
        wrongCircuit,
        wrongVersion,
        verifyAfterRelease: afterRelease,
        release,
      },
    };
    fs.writeFileSync(reportPath, JSON.stringify(report, null, 2) + "\n");
    console.log(JSON.stringify(report, null, 2));
    console.log("Zakura 0x2_0004 ICP verify-only smoke: PASS");
  } finally {
    if (pic) await pic.tearDown();
    await server.stop();
  }
})().catch((error) => {
  console.error(error);
  process.exitCode = 1;
});
