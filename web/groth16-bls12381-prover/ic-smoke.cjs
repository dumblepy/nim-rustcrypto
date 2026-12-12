// Local PocketIC smoke for the experimental Groth16/BLS12-381 verify-only
// canister. Requires @dfinity/pic. If it is not installed, the CI script prints
// NOT MEASURED instead of running this file.
//
// Usage:
//   node ic-smoke.cjs <artifact-dir> <canister.wasm> \
//     [--proof-source fixture|node|browser] [--report <json>]
//
// Without `--proof-source` the historical selection order is preserved:
// browser-proof.bin -> node-proof.bin -> fixture PROOF. With an explicit
// source, a missing proof fails closed instead of silently falling back.
//
// `--report` writes the measurement JSON to the given path instead of the
// default `<artifact-dir>/ic-measurements.json` so the cross-runtime matrix can
// collect per-source ICP measurements without overwriting pipeline evidence.
const { PocketIc, PocketIcServer } = require('@dfinity/pic');
const fs = require('node:fs');
const path = require('node:path');
const assert = require('node:assert/strict');

const PROOF_SOURCES = new Set(['fixture', 'node', 'browser']);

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

function parseArgs(argv) {
  const positional = [];
  let proofSource = null;
  let reportPath = null;
  for (let index = 0; index < argv.length; index += 1) {
    const arg = argv[index];
    if (arg === '--proof-source') {
      index += 1;
      if (index >= argv.length) throw new Error('--proof-source requires a value');
      proofSource = argv[index];
    } else if (arg === '--report') {
      index += 1;
      if (index >= argv.length) throw new Error('--report requires a value');
      reportPath = argv[index];
    } else if (arg === '--help' || arg === '-h') {
      console.log(
        'usage: ic-smoke.cjs <artifact-dir> <canister.wasm> ' +
          '[--proof-source fixture|node|browser] [--report <json>]',
      );
      process.exit(0);
    } else if (arg.startsWith('--')) {
      throw new Error(`unknown argument: ${arg}`);
    } else {
      positional.push(arg);
    }
  }
  if (proofSource !== null && !PROOF_SOURCES.has(proofSource)) {
    throw new Error(`--proof-source must be fixture|node|browser, got ${proofSource}`);
  }
  return { positional, proofSource, reportPath };
}

function selectProof(artifactDir, explicitSource) {
  const fixture = fs.readFileSync(path.join(artifactDir, 'fixture.hex'), 'utf8');
  const fixturePair = () => ({
    source: 'fixture',
    proof: decodeHex(fixtureField(fixture, 'PROOF')),
    inputs: decodeHex(fixtureField(fixture, 'INPUTS')),
  });
  const artifactPair = source => {
    const proofFile = `${source}-proof.bin`;
    const proofPath = path.join(artifactDir, proofFile);
    if (!fs.existsSync(proofPath)) {
      throw new Error(`${proofFile} is missing; cannot use --proof-source ${source}`);
    }
    const inputsPath = path.join(artifactDir, 'public-inputs.bin');
    return {
      source,
      proof: fs.readFileSync(proofPath),
      inputs: fs.existsSync(inputsPath)
        ? fs.readFileSync(inputsPath)
        : decodeHex(fixtureField(fixture, 'INPUTS')),
    };
  };
  if (explicitSource === 'fixture') return fixturePair();
  if (explicitSource === 'node') return artifactPair('node');
  if (explicitSource === 'browser') return artifactPair('browser');

  // Preserve the original precedence for callers that pass no flag.
  if (fs.existsSync(path.join(artifactDir, 'browser-proof.bin'))) return artifactPair('browser');
  if (fs.existsSync(path.join(artifactDir, 'node-proof.bin'))) return artifactPair('node');
  return fixturePair();
}

(async () => {
  const { positional, proofSource, reportPath } = parseArgs(process.argv.slice(2));
  const [artifactDir, wasmPath] = positional;
  if (!artifactDir || !wasmPath || positional.length !== 2) {
    throw new Error('usage: ic-smoke.cjs <artifact-dir> <canister.wasm> [--proof-source fixture|node|browser]');
  }
  const read = name => fs.readFileSync(path.join(artifactDir, name));
  const { source, proof, inputs } = selectProof(artifactDir, proofSource);
  assert.equal(proof.length, 276, 'proof envelope length');
  assert.equal(inputs.length % 32, 0, 'public input length');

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
    const status = response.readInt32LE(0);
    assert.equal(status, 0, 'canister rejected a valid proof');
    const instructions = response.readBigUInt64LE(4);
    const pages = response.readUInt32LE(12);
    assert(instructions < 10_000_000_000n, 'verifier instruction smoke budget (10B)');
    assert(pages * 65536 < 256 * 1024 * 1024, 'verifier memory smoke budget');

    // Malformed lengths must be rejected before verification.
    const short = Buffer.from(arg.subarray(0, arg.length - 1));
    const malformed = Buffer.from(await pic.updateCall({ canisterId, method: 'verify', arg: short }));
    assert.notEqual(malformed.readInt32LE(0), 0, 'canister accepted a truncated request');

    // A one-bit proof mutation must be rejected.
    const bad = Buffer.from(arg);
    bad[bad.length - 1] ^= 1;
    const rejected = Buffer.from(await pic.updateCall({ canisterId, method: 'verify', arg: bad }));
    assert.notEqual(rejected.readInt32LE(0), 0, 'canister accepted a tampered proof');

    // A wrong (but still fixed-length) public input must be rejected.
    const wrong = Buffer.from(arg);
    if (inputs.length > 0) wrong[wrong.length - 1] ^= 1;
    const wrongInput = Buffer.from(await pic.updateCall({ canisterId, method: 'verify', arg: wrong }));
    assert.notEqual(wrongInput.readInt32LE(0), 0, 'canister accepted a wrong public input');

    const report = {
      source,
      proofSource: source,
      validProofVerified: status === 0,
      runtime: '@dfinity/pic ' + require('@dfinity/pic/package.json').version,
      verifierInstructions: instructions.toString(),
      updateCyclesDebited: (before - after).toString(),
      wasmLinearMemoryHighWaterBytes: pages * 65536,
      malformedRejected: true,
      tamperedRejected: true,
      wrongPublicInputRejected: true,
      note: 'Local PocketIC update cost includes ingress/execution fees; not a mainnet quote or an isolated per-verifier cycle tariff. Experimental profile; no audit or ceremony provenance.',
    };
    const outputPath = reportPath
      ? path.resolve(reportPath)
      : path.join(artifactDir, 'ic-measurements.json');
    fs.writeFileSync(outputPath, JSON.stringify(report, null, 2) + '\n');
    console.log(JSON.stringify(report));
  } finally {
    if (pic) await pic.tearDown();
    await server.stop();
  }
})().catch(error => { console.error(error); process.exitCode = 1; });
