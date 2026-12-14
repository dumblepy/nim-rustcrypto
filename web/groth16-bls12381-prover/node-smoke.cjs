// Node-side smoke for the experimental Groth16/BLS12-381 adapter.
//
// This script:
//   1. runs node-prove.cjs (prepared-key cache + Web Crypto entropy),
//   2. verifies the Node proof with the pinned WASI verifier,
//   3. verifies the committed fixture proof with the same WASI verifier,
//   4. checks tampered proof / wrong public input rejection,
//   5. records the WASM cache results (prepare, first vs cached prove,
//      negative lifecycle cases) in the report.
//
// It does not require Playwright and does not claim a browser run. The browser
// Worker smoke lives in smoke.mjs.
//
// Usage: node node-smoke.cjs <artifact-dir> <wasi-verifier.wasm>
const fs = require('node:fs');
const path = require('node:path');
const assert = require('node:assert/strict');
const { execFileSync } = require('node:child_process');
const { performance } = require('node:perf_hooks');
const { WASI } = require('node:wasi');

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

async function wasiVerify(artifactDir, wasiPath, proof, inputs) {
  assert.equal(proof.length, 276, 'proof envelope length');
  assert.equal(inputs.length % 32, 0, 'public input length');
  const file = path.join(artifactDir, 'verify-input.txt');
  fs.writeFileSync(file, `${Buffer.from(proof).toString('hex')}\n${Buffer.from(inputs).toString('hex')}\n`);
  const fd = fs.openSync(file, 'r');
  try {
    const wasi = new WASI({ version: 'preview1', args: [], env: {}, preopens: {}, stdin: fd, returnOnExit: true });
    const module = await WebAssembly.compile(fs.readFileSync(wasiPath));
    const instance = await WebAssembly.instantiate(module, { wasi_snapshot_preview1: wasi.wasiImport });
    const start = performance.now();
    const code = wasi.start(instance);
    return {
      code,
      ms: performance.now() - start,
      wasmLinearMemoryHighWaterBytes: instance.exports.memory.buffer.byteLength,
    };
  } finally {
    fs.closeSync(fd);
  }
}

(async () => {
  const [artifactDir, wasiPath, fixturePath] = process.argv.slice(2);
  if (!artifactDir || !wasiPath) throw new Error('usage: node-smoke.cjs <artifact-dir> <wasi-verifier.wasm> [fixture.hex]');
  const fixture = fixturePath ? fs.readFileSync(fixturePath, 'utf8') : null;
  const inputs = fixture ? decodeHex(fixtureField(fixture, 'INPUTS')) : fs.readFileSync(path.join(artifactDir, 'public-inputs.bin'));

  const node = JSON.parse(execFileSync(process.execPath, [
    path.join(__dirname, 'node-prove.cjs'),
    artifactDir,
    fixturePath || path.join('..', '..', 'tests', 'fixtures', 'groth16_bls12381_v1.hex'),
  ], { encoding: 'utf8' }));

  const nodeProof = fs.readFileSync(path.join(artifactDir, 'node-proof.bin'));
  assert.equal(node.proofsDiffer, true, 'the two Node proofs were identical');
  assert.equal(node.rejectsThirdPrepare, true, 'a third prepare was not rejected');
  assert.equal(node.rejectsDoubleRelease, true, 'a double release was not rejected');
  assert.equal(node.rejectsReleasedHandle, true, 'a released handle was not rejected');
  assert.equal(node.rejectsZeroHandle, true, 'handle 0 was not rejected');
  assert.equal(node.rejectsUnknownHandle, true, 'an unknown handle was not rejected');
  assert.equal(node.rejectsClearedHandle, true, 'a cleared handle was not rejected');
  assert.equal(node.preparedCountAfterClear, 0, 'clear_prepared left cached handles');
  assert.equal(node.preparedBytesAfterClear, 0, 'clear_prepared left cached bytes');
  assert.ok(node.cachedProveMs > 0, 'cached prove time was not measured');
  assert.ok(node.prepareMs > 0, 'prepare time was not measured');

  const good = await wasiVerify(artifactDir, wasiPath, nodeProof, inputs);
  assert.equal(good.code, 0, 'WASI verifier rejected the Node proof');

  const tampered = Buffer.from(nodeProof);
  tampered[tampered.length - 1] ^= 1;
  const tamperedResult = await wasiVerify(artifactDir, wasiPath, tampered, inputs);
  assert.equal(tamperedResult.code, 1, 'WASI verifier accepted a tampered proof');

  const wrongInputs = Buffer.from(inputs);
  if (wrongInputs.length > 0) wrongInputs[wrongInputs.length - 1] ^= 1;
  const wrongInputResult = await wasiVerify(artifactDir, wasiPath, nodeProof, wrongInputs);
  assert.equal(wrongInputResult.code, 1, 'WASI verifier accepted a wrong public input');

  let fixtureProofResult = null;
  if (fixture) {
    const fixtureProof = decodeHex(fixtureField(fixture, 'PROOF'));
    fixtureProofResult = await wasiVerify(artifactDir, wasiPath, fixtureProof, inputs);
    assert.equal(fixtureProofResult.code, 0, 'WASI verifier rejected the committed fixture proof');
  }

  const report = {
    node: { ...node, proofBytes: nodeProof.length },
    wasmCache: {
      prepareMs: node.prepareMs,
      secondPrepareMs: node.secondPrepareMs,
      firstProveMs: node.firstProveMs,
      cachedProveMs: node.cachedProveMs,
      preparedBytes: node.preparedBytes,
      preparedCount: node.preparedCount,
      proofsDiffer: node.proofsDiffer,
      rejectsThirdPrepare: node.rejectsThirdPrepare,
      rejectsDoubleRelease: node.rejectsDoubleRelease,
      rejectsReleasedHandle: node.rejectsReleasedHandle,
      rejectsZeroHandle: node.rejectsZeroHandle,
      rejectsUnknownHandle: node.rejectsUnknownHandle,
      rejectsClearedHandle: node.rejectsClearedHandle,
      rejectsReleaseAfterClear: node.rejectsReleaseAfterClear,
      preparedCountAfterClear: node.preparedCountAfterClear,
      preparedBytesAfterClear: node.preparedBytesAfterClear,
      maxPreparedKeys: 2,
      maxPreparedBytes: 16 * 1024 * 1024,
    },
    wasi: {
      proofVerifies: good.code === 0,
      tamperedRejected: tamperedResult.code === 1,
      wrongInputRejected: wrongInputResult.code === 1,
      committedFixtureVerifies: fixtureProofResult ? fixtureProofResult.code === 0 : null,
      ms: good.ms,
      wasmLinearMemoryHighWaterBytes: good.wasmLinearMemoryHighWaterBytes,
    },
    note: 'Node WASM smoke only. WASI is not ICP instruction/cycle measurement and Node is not a browser.',
  };
  fs.writeFileSync(path.join(artifactDir, 'node-measurements.json'), `${JSON.stringify(report, null, 2)}\n`);
  console.log(JSON.stringify(report));
})().catch(error => { console.error(error); process.exitCode = 1; });
