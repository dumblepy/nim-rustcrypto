// Local PocketIC smoke for the experimental Groth16/BLS12-381 verify-only
// canister. Requires @dfinity/pic. If it is not installed, the CI script prints
// NOT MEASURED instead of running this file.
//
// Usage: node ic-smoke.cjs <artifact-dir> <canister.wasm>
const { PocketIc, PocketIcServer } = require('@dfinity/pic');
const fs = require('node:fs');
const path = require('node:path');
const assert = require('node:assert/strict');

function fixtureField(text, key) {
  const prefix = `${key}=`;
  const line = text.split('\n').find(candidate => candidate.startsWith(prefix));
  if (!line) throw new Error(`fixture is missing ${key}=`);
  return line.slice(prefix.length);
}

function decodeHex(text) {
  if (text.length % 2 !== 0 || !/^[0-9a-fA-F]*$/.test(text)) throw new Error('invalid fixture hex');
  return Buffer.from(text, 'hex');
}

(async () => {
  const [artifactDir, wasmPath] = process.argv.slice(2);
  if (!artifactDir || !wasmPath) throw new Error('usage: ic-smoke.cjs <artifact-dir> <canister.wasm>');
  const read = name => fs.readFileSync(path.join(artifactDir, name));
  const proofFile = fs.existsSync(path.join(artifactDir, 'browser-proof.bin'))
    ? 'browser-proof.bin'
    : 'node-proof.bin';
  let proof;
  let inputs;
  if (fs.existsSync(path.join(artifactDir, proofFile))) {
    proof = read(proofFile);
    inputs = read('public-inputs.bin');
  } else {
    const fixture = fs.readFileSync(path.join(artifactDir, 'fixture.hex'), 'utf8');
    proof = decodeHex(fixtureField(fixture, 'PROOF'));
    inputs = decodeHex(fixtureField(fixture, 'INPUTS'));
  }
  assert.equal(proof.length, 276, 'proof envelope length');

  const server = await PocketIcServer.start();
  let pic;
  try {
    pic = await PocketIc.create(server.getUrl());
    const canisterId = await pic.createCanister();
    await pic.addCycles(canisterId, 2_000_000_000_000n);
    await pic.installCode({ canisterId, wasm: fs.readFileSync(wasmPath) });

    const arg = Buffer.concat([proof, inputs]);
    const before = await pic.getCyclesBalance(canisterId);
    const response = Buffer.from(await pic.updateCall({ canisterId, method: 'verify', arg }));
    const after = await pic.getCyclesBalance(canisterId);
    assert.equal(response.readInt32LE(0), 0, 'canister rejected a valid proof');
    const instructions = response.readBigUInt64LE(4);
    const pages = response.readUInt32LE(12);
    assert(instructions < 10_000_000_000n, 'verifier instruction smoke budget (10B)');
    assert(pages * 65536 < 256 * 1024 * 1024, 'verifier memory smoke budget');

    // Malformed lengths must be rejected before verification.
    const short = Buffer.from(arg.subarray(0, arg.length - 1));
    const malformed = Buffer.from(await pic.updateCall({ canisterId, method: 'verify', arg: short }));
    assert.notEqual(malformed.readInt32LE(0), 0, 'canister accepted a truncated request');

    const bad = Buffer.from(arg);
    bad[bad.length - 1] ^= 1;
    const rejected = Buffer.from(await pic.updateCall({ canisterId, method: 'verify', arg: bad }));
    assert.notEqual(rejected.readInt32LE(0), 0, 'canister accepted a tampered proof');

    const report = {
      runtime: '@dfinity/pic ' + require('@dfinity/pic/package.json').version,
      verifierInstructions: instructions.toString(),
      updateCyclesDebited: (before - after).toString(),
      wasmLinearMemoryHighWaterBytes: pages * 65536,
      malformedRejected: true,
      tamperedRejected: true,
      note: 'Local PocketIC update cost includes ingress/execution fees; not a mainnet quote or an isolated per-verifier cycle tariff. Experimental profile; no audit or ceremony provenance.',
    };
    fs.writeFileSync(path.join(artifactDir, 'ic-measurements.json'), JSON.stringify(report, null, 2) + '\n');
    console.log(JSON.stringify(report));
  } finally {
    if (pic) await pic.tearDown();
    await server.stop();
  }
})().catch(error => { console.error(error); process.exitCode = 1; });
