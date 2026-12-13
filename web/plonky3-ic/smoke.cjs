// Drive the Rust and Nim canisters with identical Candid-encoded arguments.
const assert = require("node:assert/strict");
const fs = require("node:fs");
const path = require("node:path");
const { createHash } = require("node:crypto");
const { createRequire } = require("node:module");

const picRequire = createRequire(path.join(__dirname, "../groth16-prover/package.json"));
const { PocketIc, PocketIcServer } = picRequire("@dfinity/pic");
const [fixtures, rustWasm, nimWasm, reportPath] = process.argv.slice(2);
assert(fixtures && rustWasm && nimWasm && reportPath, "expected fixture dir, Rust Wasm, Nim Wasm, report path");

const BLOB_PREFIX = Buffer.from("4449444c016d7b0100", "hex");
const INVALID_ARGUMENT = -100;
const MAX_INGRESS_BYTES = 2 * 1024 * 1024;
const sha256 = (bytes) => createHash("sha256").update(bytes).digest("hex");
const nativeFixtureNames = [
  "deposit.proof", "deposit.public", "spend.proof", "spend.public",
  "deposit_v2.proof", "deposit_v2.public", "spend_v2.proof", "spend_v2.public",
  "spend_u128.proof", "spend_u128.public",
  "spend_u128_prf.proof", "spend_u128_prf.public",
  "prf_unit.proof", "prf_unit.public",
];
const nativeFixtures = nativeFixtureNames.every((name) => fs.existsSync(path.join(fixtures, name)));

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

function verifyArg(fixture, { proof = fixture.proof, expected = fixture.expected, id = fixture.id, rev = fixture.rev } = {}) {
  const header = Buffer.alloc(16);
  header.writeUInt32LE(id, 0);
  header.writeUInt32LE(rev, 4);
  header.writeUInt32LE(proof.length, 8);
  header.writeUInt32LE(expected.length, 12);
  return blob(Buffer.concat([header, proof, expected]));
}

function loadFixture(name, id, rev, instructionGoal, proofGoal) {
  return {
    name, id, rev, instructionGoal, proofGoal,
    proof: fs.readFileSync(path.join(fixtures, name + (nativeFixtures ? ".proof" : "-proof.bin"))),
    expected: fs.readFileSync(path.join(fixtures, name + (nativeFixtures ? ".public" : "-expected.bin"))),
  };
}

function inspect(wasm) {
  const module = new WebAssembly.Module(wasm);
  const exports = WebAssembly.Module.exports(module).map(({ name }) => name).sort();
  assert.deepEqual(exports, ["canister_update sha256", "canister_update verify", "memory"]);
  const imports = WebAssembly.Module.imports(module);
  assert.deepEqual(imports.map(({ module }) => module), imports.map(() => "ic0"));
  assert.deepEqual(imports.map(({ name }) => name).sort(), [
    "msg_arg_data_copy", "msg_arg_data_size", "msg_reply", "msg_reply_data_append", "performance_counter",
  ]);
  return { module, imports, exports, bytes: wasm.length, sha256: sha256(wasm) };
}

function directOversizeGuard(module) {
  let payload;
  const instance = new WebAssembly.Instance(module, {
    ic0: {
      msg_arg_data_size: () => MAX_INGRESS_BYTES + 1,
      msg_arg_data_copy: () => assert.fail("oversized argument copied"),
      msg_reply_data_append: (ptr, size) => {
        const bytes = Buffer.from(new Uint8Array(instance.exports.memory.buffer, ptr, size));
        payload = payload ? Buffer.concat([payload, bytes]) : bytes;
      },
      msg_reply: () => {},
      performance_counter: () => 0n,
    },
  });
  instance.exports["canister_update verify"]();
  assert.equal(replyBody(payload).readInt32LE(0), INVALID_ARGUMENT);
}

function flipped(bytes, index) {
  const result = Buffer.from(bytes);
  result[index] ^= 1;
  return result;
}

function percentile(values, fraction) {
  return [...values].sort((a, b) => a - b)[Math.ceil(values.length * fraction) - 1];
}

async function measurement(pic, canisterId, method, arg) {
  const before = await pic.getCyclesBalance(canisterId);
  const body = replyBody(await pic.updateCall({ canisterId, method, arg }));
  const after = await pic.getCyclesBalance(canisterId);
  return { body, ingressArgumentBytes: arg.length, pocketIcCyclesDebited: (before - after).toString() };
}

async function verify(pic, canisterId, arg) {
  const { body, ...cost } = await measurement(pic, canisterId, "verify", arg);
  assert.equal(body.length, 24);
  const result = {
    status: body.readInt32LE(0),
    verifierInstructions: Number(body.readBigUInt64LE(4)),
    entryToReplyInstructions: Number(body.readBigUInt64LE(12)),
    memoryPages: body.readUInt32LE(20),
    ...cost,
  };
  assert(result.entryToReplyInstructions >= result.verifierInstructions);
  assert(result.entryToReplyInstructions < 40_000_000_000);
  // The approximation omits consensus framing and the reply tail; the
  // PocketIC balance delta is recorded independently.
  result.estimated13NodeCycles = 1_200_000 + 2_000 * arg.length + result.entryToReplyInstructions;
  return result;
}

async function codeChange(pic, canisterId, wasm, method) {
  const before = await pic.getCyclesBalance(canisterId);
  await pic[method]({ canisterId, wasm });
  const after = await pic.getCyclesBalance(canisterId);
  return (before - after).toString();
}

async function measureCanister(pic, wasmPath, cases) {
  const wasm = fs.readFileSync(wasmPath);
  const { module, ...audit } = inspect(wasm);
  directOversizeGuard(module);
  const canisterId = await pic.createCanister({ cycles: 4_000_000_000_000n });
  const installCycles = await codeChange(pic, canisterId, wasm, "installCode");
  const first = await verify(pic, canisterId, verifyArg(cases[0]));
  assert.equal(first.status, 0);

  const warm = Object.fromEntries(cases.map(({ name }) => [name, []]));
  for (let i = 0; i < 10; i++) {
    for (const fixture of cases) {
      const result = await verify(pic, canisterId, verifyArg(fixture));
      assert.equal(result.status, 0, `${fixture.name} valid proof did not verify`);
      warm[fixture.name].push(result);
    }
  }

  const measurements = {};
  for (const fixture of cases) {
    const { name, proof, expected, instructionGoal, proofGoal } = fixture;
    const lateMalformed = Buffer.from(proof);
    lateMalformed.fill(255, lateMalformed.length - 8);
    const negative = {
      unknownAir: verifyArg(fixture, { id: 0xffffffff }),
      unknownRevision: verifyArg(fixture, { rev: 3 }),
      crossAir: verifyArg(fixture, { id: fixture.id === 3 ? 4 : 3 }),
      wrongExpected: verifyArg(fixture, { expected: flipped(expected, 62) }),
      wrongDescriptor: verifyArg(fixture, { proof: flipped(proof, 26) }),
      tamperedProof: verifyArg(fixture, { proof: flipped(proof, proof.length - 8) }),
      lateMalformed: verifyArg(fixture, { proof: lateMalformed }),
      truncatedCandid: verifyArg(fixture).subarray(0, -1),
    };
    const negatives = {};
    for (const [kind, arg] of Object.entries(negative)) {
      negatives[kind] = await verify(pic, canisterId, arg);
      assert.notEqual(negatives[kind].status, 0, `${name} ${kind} was accepted`);
    }
    for (const kind of ["unknownAir", "unknownRevision", "truncatedCandid"]) {
      assert.equal(negatives[kind].status, INVALID_ARGUMENT);
      assert.equal(negatives[kind].verifierInstructions, 0);
    }
    const instructions = warm[name].map(({ verifierInstructions }) => verifierInstructions);
    measurements[name] = {
      proofBytes: proof.length,
      proofSha256: sha256(proof),
      statementBytes: expected.length,
      statementSha256: sha256(expected),
      medianVerifierInstructions: percentile(instructions, 0.5),
      p95VerifierInstructions: percentile(instructions, 0.95),
      explorationTargetsMet: {
        proofBytes: proof.length <= proofGoal,
        verifierInstructions: percentile(instructions, 0.95) <= instructionGoal,
      },
      warmSamples: warm[name],
      negatives,
    };
  }

  const hashes = {};
  for (const value of [Buffer.from("abc"), Buffer.alloc(0)]) {
    const { body, ...cost } = await measurement(pic, canisterId, "sha256", blob(value));
    assert.equal(body.toString("hex"), sha256(value));
    hashes[value.length === 0 ? "empty" : "abc"] = cost;
  }
  const upgradeCycles = await codeChange(pic, canisterId, wasm, "upgradeCanister");
  const upgraded = await verify(pic, canisterId, verifyArg(cases[1]));
  assert.equal(upgraded.status, 0);
  return { audit, installCycles, upgradeCycles, cold: first, upgraded, measurements, hashes };
}

(async () => {
  const cases = [
    loadFixture("deposit", 3, 1, 200_000_000, 128 * 1024),
    loadFixture("spend", 4, 1, 500_000_000, 512 * 1024),
    loadFixture("deposit_v2", 3, 2, 200_000_000, 128 * 1024),
    loadFixture("spend_v2", 4, 2, 500_000_000, 512 * 1024),
    // P1 u128 composite and its full-digest PRF revision. The target is
    // <= 5B verifier instructions; the proof budget is the 1 MiB envelope cap.
    loadFixture("spend_u128", 6, 1, 5_000_000_000, 1024 * 1024),
    loadFixture("spend_u128_prf", 8, 1, 5_000_000_000, 1024 * 1024),
    // P1 single-context-unit PRF (AIR 9 / revision 1, profile revision 3).
    loadFixture("prf_unit", 9, 1, 5_000_000_000, 1024 * 1024),
  ];
  const server = await PocketIcServer.start();
  let pic;
  try {
    pic = await PocketIc.create(server.getUrl());
    const report = {
      pocketIcClient: picRequire("@dfinity/pic/package.json").version,
      fixtureSource: nativeFixtures ? "native files" : "browser Worker files",
      protocol: "Candid blob containing u32le air, revision, proof length, statement length and both byte buffers",
      cycleEstimate: "13-node application subnet: 1200000 + 2000 * full Candid arg bytes + measured entry-to-reply instructions",
      rust: await measureCanister(pic, rustWasm, cases),
      nim: await measureCanister(pic, nimWasm, cases),
    };
    for (const { name } of cases) {
      for (const [kind, result] of Object.entries(report.rust.measurements[name].negatives)) {
        assert.equal(result.status, report.nim.measurements[name].negatives[kind].status, `${name} ${kind} status differs`);
      }
    }
    fs.writeFileSync(reportPath, JSON.stringify(report, null, 2) + "\n");
    console.log(reportPath);
  } finally {
    if (pic) await pic.tearDown();
    await server.stop();
  }
})().catch((error) => {
  console.error(error);
  process.exitCode = 1;
});
