#!/usr/bin/env node
// Cross-runtime verification matrix for the experimental Groth16/BLS12-381
// T10/H3 PRF fixture.
//
// Three independent *proof producers* are exercised against three independent
// *verifier runtimes*:
//
//   proof source          origin
//   --------------------  ---------------------------------------------------
//   fixture               native `groth16_bls12381_prf_fixture` (fixed seed)
//   node                  `node-proof.bin` from node-prove.cjs (Node WASM)
//   browser               `browser-proof.bin` from smoke.mjs (Chromium Worker)
//
//   verifier runtime      implementation
//   --------------------  ---------------------------------------------------
//   native                `groth16_bls12381_verify_stdin` native binary
//   wasi                  the same binary built for wasm32-wasip1 in Node WASI
//   ic                    PocketIC canister `verify` update (via ic-smoke.cjs)
//
// Every available source/verifier pair must accept the valid proof. Each
// verifier is also checked against a tampered proof and a wrong public input.
//
// This is experimental evidence. It does not claim that every producer is
// independent of the others (fixture is native-generated; Node and Worker share
// the same Rust prover core) and it is not a mainnet ICP, mobile, or
// non-Chromium claim. Values are written only when actually measured.
//
// Usage:
//   node ic-matrix.cjs --artifacts <dir> --fixture <fixture.hex> \
//     --native <native-verifier> --wasi <wasi-verifier.wasm> \
//     [--ic <canister.wasm>] --report <matrix.json>
const fs = require('node:fs');
const path = require('node:path');
const crypto = require('node:crypto');
const assert = require('node:assert/strict');
const { spawnSync } = require('node:child_process');
const { performance } = require('node:perf_hooks');
const { WASI } = require('node:wasi');

const webDir = __dirname;

function fail(message) {
  console.error(message);
  process.exit(1);
}

function parseArgs(argv) {
  const opts = {
    artifacts: null,
    fixture: null,
    native: null,
    wasi: null,
    ic: null,
    report: null,
  };
  for (let index = 0; index < argv.length; index += 1) {
    const arg = argv[index];
    const value = () => {
      index += 1;
      if (index >= argv.length) fail(`missing value for ${arg}`);
      return argv[index];
    };
    switch (arg) {
      case '--artifacts':
        opts.artifacts = value();
        break;
      case '--fixture':
        opts.fixture = value();
        break;
      case '--native':
        opts.native = value();
        break;
      case '--wasi':
        opts.wasi = value();
        break;
      case '--ic':
        opts.ic = value();
        break;
      case '--report':
        opts.report = value();
        break;
      case '--help':
      case '-h':
        console.log(
          'usage: node ic-matrix.cjs --artifacts <dir> --fixture <fixture.hex> ' +
            '--native <native-verifier> --wasi <wasi-verifier.wasm> ' +
            '[--ic <canister.wasm>] --report <matrix.json>',
        );
        process.exit(0);
        break;
      default:
        fail(`unknown argument: ${arg}`);
    }
  }
  for (const required of ['artifacts', 'fixture', 'native', 'wasi', 'report']) {
    if (!opts[required]) fail(`missing required --${required}`);
  }
  return opts;
}

function fixtureField(text, key) {
  const prefix = `${key}=`;
  const line = text.split('\n').find(candidate => candidate.startsWith(prefix));
  if (!line) throw new Error(`fixture is missing ${key}=`);
  return line.slice(prefix.length);
}

function optionalFixtureField(text, key) {
  const prefix = `${key}=`;
  const line = text.split('\n').find(candidate => candidate.startsWith(prefix));
  return line ? line.slice(prefix.length) : null;
}

function decodeHex(text) {
  if (text.length % 2 !== 0 || !/^[0-9a-fA-F]*$/.test(text)) throw new Error('invalid fixture hex');
  return Buffer.from(text, 'hex');
}

const hex = buffer => Buffer.from(buffer).toString('hex');
const sha256 = buffer => crypto.createHash('sha256').update(buffer).digest('hex');

function main() {
  const opts = parseArgs(process.argv.slice(2));
  const artifactDir = path.resolve(opts.artifacts);
  const fixturePath = path.resolve(opts.fixture);
  const nativePath = path.resolve(opts.native);
  const wasiPath = path.resolve(opts.wasi);
  const reportPath = path.resolve(opts.report);

  const read = name => fs.readFileSync(path.join(artifactDir, name));
  const exists = name => fs.existsSync(path.join(artifactDir, name));
  const requireFile = file => {
    if (!fs.existsSync(file) || fs.statSync(file).size === 0) {
      throw new Error(`missing artifact: ${file}`);
    }
  };
  for (const file of [artifactDir, fixturePath, nativePath, wasiPath]) requireFile(file);

  const fixtureText = fs.readFileSync(fixturePath, 'utf8');
  const profile = fixtureField(fixtureText, 'PROFILE');
  const fixtureProof = decodeHex(fixtureField(fixtureText, 'PROOF'));
  const fixtureInputs = decodeHex(fixtureField(fixtureText, 'INPUTS'));
  assert.equal(fixtureProof.length, 276, 'fixture proof envelope length');
  assert.equal(fixtureInputs.length % 32, 0, 'fixture public input length');

  const circuit = decodeHex(fixtureField(fixtureText, 'CIRCUIT'));
  const verifyingKey = exists('verifying-key.bin')
    ? read('verifying-key.bin')
    : decodeHex(fixtureField(fixtureText, 'VK'));
  const provingKeyBytes = exists('proving-key.bin') ? fs.statSync(path.join(artifactDir, 'proving-key.bin')).size : null;

  const constraints = {
    estimated: (() => {
      const raw =
        optionalFixtureField(fixtureText, 'CONSTRAINTS_ESTIMATED') ??
        optionalFixtureField(fixtureText, 'ESTIMATED_CONSTRAINTS');
      return raw === null ? null : Number(raw);
    })(),
    actual: (() => {
      const raw = optionalFixtureField(fixtureText, 'CONSTRAINTS_ACTUAL');
      return raw === null ? null : Number(raw);
    })(),
    max: 32768,
  };

  const sources = [
    {
      name: 'fixture',
      proof: fixtureProof,
      inputs: fixtureInputs,
      available: true,
      origin: 'native fixed-seed example groth16_bls12381_prf_fixture',
    },
    {
      name: 'node',
      file: 'node-proof.bin',
      origin: 'node-prove.cjs (Node WASM prover)',
    },
    {
      name: 'browser',
      file: 'browser-proof.bin',
      origin: 'smoke.mjs (Chromium single-thread Worker prover)',
    },
  ];

  const sourceState = {};
  for (const source of sources) {
    if (source.name !== 'fixture') {
      if (!exists(source.file)) {
        sourceState[source.name] = {
          available: false,
          reason: `${source.file} is missing (producer did not run)`,
        };
        continue;
      }
      source.proof = read(source.file);
      source.inputs = exists('public-inputs.bin') ? read('public-inputs.bin') : fixtureInputs;
      assert.equal(source.proof.length, 276, `${source.name} proof envelope length`);
      assert.equal(source.inputs.length, fixtureInputs.length, `${source.name} public input length`);
    }
    sourceState[source.name] = {
      available: true,
      origin: source.origin,
      proofBytes: source.proof.length,
      proofSha256: sha256(source.proof),
      publicInputBytes: source.inputs.length,
      publicInputsMatchFixture: source.inputs.equals(fixtureInputs),
    };
  }

  const matrix = [];
  const negative = [];
  const negativeFailures = [];
  const notMeasured = [];

  function record(source, verifier, result, extra = {}) {
    matrix.push({
      source: source.name,
      verifier,
      status: result.pass ? 'PASS' : 'FAIL',
      pass: result.pass,
      ms: Number(result.ms.toFixed(3)),
      proofBytes: source.proof.length,
      proofSha256: sha256(source.proof),
      ...extra,
      ...(result.error ? { error: result.error } : {}),
    });
  }

  // ---- native verifier -----------------------------------------------------
  function nativeVerify(proof, inputs) {
    const start = performance.now();
    const result = spawnSync(nativePath, [], {
      input: `${hex(proof)}\n${hex(inputs)}\n`,
      encoding: 'utf8',
      timeout: 120_000,
    });
    const ms = performance.now() - start;
    if (result.error) return { pass: false, ms, error: String(result.error) };
    const pass = result.status === 0;
    return {
      pass,
      ms,
      exitCode: result.status,
      ...(pass ? {} : { error: (result.stderr || '').trim().slice(0, 500) }),
    };
  }

  for (const source of sources) {
    const state = sourceState[source.name];
    if (!state.available) {
      matrix.push({ source: source.name, verifier: 'native', status: 'NOT MEASURED', pass: null, reason: state.reason });
      notMeasured.push({ verifier: 'native', source: source.name, reason: state.reason });
      continue;
    }
    record(source, 'native', nativeVerify(source.proof, source.inputs));
  }

  const tamperedProof = Buffer.from(fixtureProof);
  tamperedProof[tamperedProof.length - 1] ^= 0x01;
  const wrongInputs = Buffer.from(fixtureInputs);
  if (wrongInputs.length > 0) wrongInputs[wrongInputs.length - 1] ^= 0x01;

  const nativeTampered = nativeVerify(tamperedProof, fixtureInputs);
  const nativeWrongInput = nativeVerify(fixtureProof, wrongInputs);
  negative.push({
    verifier: 'native',
    source: 'fixture',
    tamperedRejected: nativeTampered.pass === false,
    tamperedExitCode: nativeTampered.exitCode ?? null,
    tamperedMs: Number(nativeTampered.ms.toFixed(3)),
    wrongPublicInputRejected: nativeWrongInput.pass === false,
    wrongInputExitCode: nativeWrongInput.exitCode ?? null,
    wrongInputMs: Number(nativeWrongInput.ms.toFixed(3)),
  });
  if (nativeTampered.pass !== false) negativeFailures.push('native verifier accepted a tampered proof');
  if (nativeWrongInput.pass !== false) {
    negativeFailures.push('native verifier accepted a wrong public input');
  }

  // ---- WASI verifier -------------------------------------------------------
  const wasiModule = new WebAssembly.Module(fs.readFileSync(wasiPath));
  let wasiSequence = 0;
  async function wasiVerify(proof, inputs) {
    const file = path.join(artifactDir, `matrix-verify-input-${wasiSequence++}.txt`);
    fs.writeFileSync(file, `${hex(proof)}\n${hex(inputs)}\n`);
    const fd = fs.openSync(file, 'r');
    try {
      const wasi = new WASI({ version: 'preview1', args: [], env: {}, preopens: {}, stdin: fd, returnOnExit: true });
      const instance = await WebAssembly.instantiate(wasiModule, { wasi_snapshot_preview1: wasi.wasiImport });
      const start = performance.now();
      const code = wasi.start(instance);
      return {
        pass: code === 0,
        ms: performance.now() - start,
        exitCode: code,
        wasmLinearMemoryHighWaterBytes: instance.exports.memory.buffer.byteLength,
      };
    } finally {
      fs.closeSync(fd);
    }
  }

  function recordWasi(source, result, verifier = 'wasi') {
    matrix.push({
      source: source.name,
      verifier,
      status: result.pass ? 'PASS' : 'FAIL',
      pass: result.pass,
      ms: Number(result.ms.toFixed(3)),
      proofBytes: source.proof.length,
      proofSha256: sha256(source.proof),
      wasiLinearMemoryHighWaterBytes: result.wasmLinearMemoryHighWaterBytes ?? null,
      ...(result.pass ? {} : { error: `WASI verifier exit code ${result.exitCode}` }),
    });
  }

  // Resolve the async WASI rows after the native rows are already recorded.
  const wasiRows = [];
  for (const source of sources) {
    const state = sourceState[source.name];
    if (!state.available) {
      matrix.push({ source: source.name, verifier: 'wasi', status: 'NOT MEASURED', pass: null, reason: state.reason });
      notMeasured.push({ verifier: 'wasi', source: source.name, reason: state.reason });
      continue;
    }
    wasiRows.push({ source, promise: wasiVerify(source.proof, source.inputs) });
  }
  (async () => {
    for (const row of wasiRows) recordWasi(row.source, await row.promise);

    const wasiTampered = await wasiVerify(tamperedProof, fixtureInputs);
    const wasiWrongInput = await wasiVerify(fixtureProof, wrongInputs);
    negative.push({
      verifier: 'wasi',
      source: 'fixture',
      tamperedRejected: wasiTampered.pass === false,
      tamperedExitCode: wasiTampered.exitCode,
      tamperedMs: Number(wasiTampered.ms.toFixed(3)),
      wrongPublicInputRejected: wasiWrongInput.pass === false,
      wrongInputExitCode: wasiWrongInput.exitCode,
      wrongInputMs: Number(wasiWrongInput.ms.toFixed(3)),
    });
    if (wasiTampered.pass !== false) negativeFailures.push('WASI verifier accepted a tampered proof');
    if (wasiWrongInput.pass !== false) {
      negativeFailures.push('WASI verifier accepted a wrong public input');
    }

    // ---- ICP (PocketIC) verifier ------------------------------------------
    let picAvailable = false;
    try {
      require.resolve('@dfinity/pic');
      picAvailable = true;
    } catch {
      picAvailable = false;
    }
    const icWasm = opts.ic ? path.resolve(opts.ic) : null;
    if (picAvailable && icWasm && fs.existsSync(icWasm)) {
      for (const source of sources) {
        const state = sourceState[source.name];
        if (!state.available) {
          matrix.push({ source: source.name, verifier: 'ic', status: 'NOT MEASURED', pass: null, reason: state.reason });
          notMeasured.push({ verifier: 'ic', source: source.name, reason: state.reason });
          continue;
        }
        const reportFile = path.join(artifactDir, `ic-matrix-${source.name}.json`);
        const start = performance.now();
        const result = spawnSync(
          process.execPath,
          [
            path.join(webDir, 'ic-smoke.cjs'),
            artifactDir,
            icWasm,
            '--proof-source',
            source.name,
            '--report',
            reportFile,
          ],
          { encoding: 'utf8', timeout: 300_000, maxBuffer: 16 * 1024 * 1024 },
        );
        const ms = performance.now() - start;
        if (result.status !== 0) {
          matrix.push({
            source: source.name,
            verifier: 'ic',
            status: 'FAIL',
            pass: false,
            ms: Number(ms.toFixed(3)),
            proofBytes: source.proof.length,
            proofSha256: sha256(source.proof),
            error: (result.stderr || result.stdout || '').trim().slice(0, 500),
          });
          continue;
        }
        const measured = JSON.parse(fs.readFileSync(reportFile, 'utf8'));
        matrix.push({
          source: source.name,
          verifier: 'ic',
          status: measured.validProofVerified ? 'PASS' : 'FAIL',
          pass: measured.validProofVerified === true,
          ms: Number(ms.toFixed(3)),
          proofBytes: source.proof.length,
          proofSha256: sha256(source.proof),
          icInstructions: measured.verifierInstructions,
          icCyclesDebited: measured.updateCyclesDebited,
          icMemoryBytes: measured.wasmLinearMemoryHighWaterBytes,
          icMalformedRejected: measured.malformedRejected,
          icTamperedRejected: measured.tamperedRejected,
          icWrongPublicInputRejected: measured.wrongPublicInputRejected,
        });
        negative.push({
          verifier: 'ic',
          source: source.name,
          tamperedRejected: measured.tamperedRejected === true,
          wrongPublicInputRejected: measured.wrongPublicInputRejected === true,
          malformedRejected: measured.malformedRejected === true,
        });
        if (measured.validProofVerified !== true) {
          negativeFailures.push(`ICP canister rejected the ${source.name} proof`);
        }
        if (measured.tamperedRejected !== true) {
          negativeFailures.push(`ICP canister accepted a tampered ${source.name} proof`);
        }
        if (measured.wrongPublicInputRejected !== true) {
          negativeFailures.push(`ICP canister accepted a wrong public input for the ${source.name} proof`);
        }
      }
    } else {
      const reason = !picAvailable
        ? '@dfinity/pic is unavailable'
        : 'canister wasm path is missing';
      for (const source of sources) {
        matrix.push({ source: source.name, verifier: 'ic', status: 'NOT MEASURED', pass: null, reason });
        notMeasured.push({ verifier: 'ic', source: source.name, reason });
      }
    }

    const failures = matrix.filter(row => row.status === 'FAIL');
    const measuredRows = matrix.filter(row => row.status === 'PASS' || row.status === 'FAIL');
    const expectedRows = sources.filter(source => sourceState[source.name].available).length * 3;
    const validCombinations = matrix.filter(
      row => row.status === 'PASS' && row.source !== undefined && row.verifier !== undefined,
    ).length;

    const report = {
      status:
        failures.length === 0 && negativeFailures.length === 0
          ? notMeasured.length > 0
            ? 'PASS (partial: NOT MEASURED entries listed)'
            : 'PASS'
          : 'FAIL',
      generatedAt: new Date().toISOString(),
      profile,
      target: 'groth16-bls12381 T10/H3 PRF cross-runtime verification matrix',
      proofSources: Object.fromEntries(
        Object.entries(sourceState).map(([name, state]) => [
          name,
          state.available
            ? {
                status: 'MEASURED',
                origin: state.origin,
                proofBytes: state.proofBytes,
                proofSha256: state.proofSha256,
                publicInputBytes: state.publicInputBytes,
                publicInputsMatchFixture: state.publicInputsMatchFixture,
              }
            : { status: 'NOT MEASURED', reason: state.reason },
        ]),
      ),
      verifiers: {
        native: {
          status: 'MEASURED',
          command: path.basename(nativePath),
          pinnedVk: {
            bytes: verifyingKey.length,
            sha256: sha256(verifyingKey),
          },
          inputFraming: 'two hex lines: 276-byte proof, ordered 32-byte Fr inputs',
        },
        wasi: {
          status: 'MEASURED',
          command: `${path.basename(wasiPath)} (wasm32-wasip1, Node WASI preview1)`,
          pinnedVk: {
            bytes: verifyingKey.length,
            sha256: sha256(verifyingKey),
          },
        },
        ic: {
          status: notMeasured.some(entry => entry.verifier === 'ic') ? 'NOT MEASURED' : 'MEASURED',
          runtime: '@dfinity/pic local PocketIC',
          method: 'verify (update call)',
          pinnedVk: {
            bytes: verifyingKey.length,
            sha256: sha256(verifyingKey),
          },
        },
      },
      sizes: {
        circuitBytes: circuit.length,
        proofBytes: fixtureProof.length,
        verifyingKeyBytes: verifyingKey.length,
        provingKeyBytes,
        publicInputBytes: fixtureInputs.length,
        publicInputs: fixtureInputs.length / 32,
      },
      constraints,
      expectedValidCombinations: expectedRows,
      measuredValidCombinations: validCombinations,
      matrix,
      negative,
      negativeFailures,
      notMeasured,
      caveats: [
        'Experimental Groth16/BLS12-381 fixed-seed development fixture; not a ceremony, audit, or production approval.',
        'The fixture proof was generated by the native example; the Node and Chromium Worker programs generated their own proofs. This matrix does not claim the three producers are cryptographically independent: Node and Worker share the same Rust prover core.',
        'Native and WASI verify the same pinned VK bytes read from the run artifacts; ICP pins the same envelope at canister build time.',
        'WASI verification is not an ICP instruction/cycle measurement; ICP instructions come only from local PocketIC, not mainnet.',
        'Single machine and unrecorded hardware; timings are not a portable performance guarantee.',
        'NOT MEASURED: mainnet ICP, mobile browsers, non-Chromium browsers, and p50/p95 distributions.',
      ],
    };

    fs.writeFileSync(reportPath, `${JSON.stringify(report, null, 2)}\n`);
    console.log(
      JSON.stringify({
        status: report.status,
        validCombinations: `${validCombinations}/${expectedRows}`,
        matrix: matrix.map(row => `${row.source}/${row.verifier}=${row.status}`),
        negative: negative.map(
          row => `${row.verifier}:tampered=${row.tamperedRejected},wrongInput=${row.wrongPublicInputRejected}`,
        ),
        report: reportPath,
      }),
    );

    if (failures.length > 0 || negativeFailures.length > 0) {
      console.error(
        `FAIL: ${failures.length} matrix combination(s) failed, ` +
          `${negativeFailures.length} negative check(s) failed`,
      );
      process.exitCode = 1;
    }
  })().catch(error => {
    console.error(error);
    process.exitCode = 1;
  });
}

main();
