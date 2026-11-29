// PocketIC smoke + measurement for the branch-88 composite verify-only
// canister (u128, two-path Merkle x2, secret chained hash, and the u128
// statement with 4/8-bit range lookup range checks).
//
// Usage:
//   node ic-smoke.cjs <artifact-dir> <composite.wasm>
//
// `@dfinity/pic` is reused from `web/groth16-prover/node_modules` (which also
// bundles the PocketIC server binary) so this directory needs no own install.
const fs = require('node:fs');
const path = require('node:path');
const assert = require('node:assert/strict');
const { createRequire } = require('node:module');

const picRequire = createRequire(
  path.resolve(__dirname, '../groth16-prover/package.json'),
);
const { PocketIc, PocketIcServer } = picRequire('@dfinity/pic');
const picVersion = picRequire('@dfinity/pic/package.json').version;

const [artifactDir, wasmPath] = process.argv.slice(2);
if (!artifactDir || !wasmPath) {
  console.error('usage: node ic-smoke.cjs <artifact-dir> <composite.wasm>');
  process.exit(2);
}

const MAX_IPA_INSTRUCTIONS = 60_000_000_000n;
const MAX_IPA_MEMORY_BYTES = 512 * 1024 * 1024;
const MAX_PROOF_BYTES = 2 * 1024 * 1024;
const MAX_INSTANCE_COLUMNS = 8;
const MAX_INSTANCE_VALUES = 4096;
const MAX_INSTANCES_BYTES =
  8 + 4 + MAX_INSTANCE_COLUMNS * 4 + MAX_INSTANCE_VALUES * 32;
const PROOF_HEADER_LEN = 12;

// The fixtures use the min-k measured for each circuit shape. The domain
// variant uses the same depth/row layout as the plain two-path circuit.
const CIRCUITS = [
  {
    name: 'u128',
    method: 'verify_u128',
    circuitId: 0x10010,
    minK: 9,
    instanceValues: 2,
    description: 'u128 range x3 + add + boolean/select + equality',
  },
  {
    name: 'merkle2',
    method: 'verify_merkle2',
    circuitId: 0x10011,
    minK: 13,
    instanceValues: 2,
    description: 'two depth-32 paths, H(left, right)',
  },
  {
    name: 'merkle2_domain',
    method: 'verify_merkle2_domain',
    circuitId: 0x10013,
    minK: 13,
    instanceValues: 2,
    description: 'two depth-32 paths, H(domain, left, right)',
  },
  {
    name: 'chained',
    method: 'verify_chained',
    circuitId: 0x10012,
    minK: 8,
    instanceValues: 2,
    description: 'secret preimage chained hash (h1, h2)',
  },
  {
    name: 'range_lookup8',
    method: 'verify_range_lookup8',
    circuitId: 0x10014,
    minK: 9,
    instanceValues: 2,
    description: 'u128 statement, 8-bit range lookup x3 + add/select/equality',
  },
  {
    name: 'range_lookup4',
    method: 'verify_range_lookup4',
    circuitId: 0x10015,
    minK: 8,
    instanceValues: 2,
    description: 'u128 statement, 4-bit range lookup x3 + add/select/equality',
  },
];

// Same logical circuits as `range_lookup4` / `range_lookup8`, pinned at
// increasing `k`. The circuit id and circuit shape are identical across a
// width; only Params/VK/PK and the proof domain size differ. The min-k points
// reuse the historical methods (`verify_range_lookup4` = k8,
// `verify_range_lookup8` = k9); larger k have their own pinned-VK methods.
// Each entry's VK header `k` is asserted to equal `k` exactly.
const KSCALING = [
  { name: 'range_lookup4_k8', fixture: 'range_lookup4', method: 'verify_range_lookup4', circuitId: 0x10015, width: 4, k: 8 },
  { name: 'range_lookup4_k10', fixture: 'range_lookup4_k10', method: 'verify_range_lookup4_k10', circuitId: 0x10015, width: 4, k: 10 },
  { name: 'range_lookup4_k11', fixture: 'range_lookup4_k11', method: 'verify_range_lookup4_k11', circuitId: 0x10015, width: 4, k: 11 },
  { name: 'range_lookup4_k12', fixture: 'range_lookup4_k12', method: 'verify_range_lookup4_k12', circuitId: 0x10015, width: 4, k: 12 },
  { name: 'range_lookup4_k13', fixture: 'range_lookup4_k13', method: 'verify_range_lookup4_k13', circuitId: 0x10015, width: 4, k: 13 },
  { name: 'range_lookup8_k9', fixture: 'range_lookup8', method: 'verify_range_lookup8', circuitId: 0x10014, width: 8, k: 9 },
  { name: 'range_lookup8_k10', fixture: 'range_lookup8_k10', method: 'verify_range_lookup8_k10', circuitId: 0x10014, width: 8, k: 10 },
  { name: 'range_lookup8_k11', fixture: 'range_lookup8_k11', method: 'verify_range_lookup8_k11', circuitId: 0x10014, width: 8, k: 11 },
  { name: 'range_lookup8_k12', fixture: 'range_lookup8_k12', method: 'verify_range_lookup8_k12', circuitId: 0x10014, width: 8, k: 12 },
  { name: 'range_lookup8_k13', fixture: 'range_lookup8_k13', method: 'verify_range_lookup8_k13', circuitId: 0x10014, width: 8, k: 13 },
];
const KSCALING_BY_NAME = Object.fromEntries(KSCALING.map((entry) => [entry.name, entry]));

function readVarUint(bytes, offset) {
  let result = 0;
  let shift = 0;
  let byte;
  do {
    if (offset >= bytes.length) throw new Error('truncated varuint');
    byte = bytes[offset++];
    result += (byte & 0x7f) * 2 ** shift;
    shift += 7;
    if (shift > 35) throw new Error('varuint too long');
  } while (byte & 0x80);
  return [result, offset];
}

function readName(bytes, offset) {
  const [length, next] = readVarUint(bytes, offset);
  return [bytes.subarray(next, next + length).toString('utf8'), next + length];
}

function functionCounts(bytes) {
  let offset = 8;
  let defined = 0;
  let imported = 0;
  while (offset < bytes.length) {
    const id = bytes[offset++];
    const [size, payloadStart] = readVarUint(bytes, offset);
    const payloadEnd = payloadStart + size;
    if (id === 2) {
      const [count, afterCount] = readVarUint(bytes, payloadStart);
      let cursor = afterCount;
      for (let index = 0; index < count; index += 1) {
        let module;
        let name;
        [module, cursor] = readName(bytes, cursor);
        [name, cursor] = readName(bytes, cursor);
        const kind = bytes[cursor++];
        assert(kind <= 4, `bad import kind for ${module}.${name}`);
        if (kind === 0) {
          imported += 1;
          [, cursor] = readVarUint(bytes, cursor);
        } else if (kind === 1) {
          cursor += 1;
          const [limitsFlags, afterFlags] = readVarUint(bytes, cursor);
          cursor = afterFlags;
          [, cursor] = readVarUint(bytes, cursor);
          if (limitsFlags & 1) [, cursor] = readVarUint(bytes, cursor);
        } else if (kind === 2) {
          const [flags, afterFlags] = readVarUint(bytes, cursor);
          cursor = afterFlags;
          [, cursor] = readVarUint(bytes, cursor);
          if (flags & 1) [, cursor] = readVarUint(bytes, cursor);
        } else if (kind === 3) {
          cursor += 2;
        } else if (kind === 4) {
          [, cursor] = readVarUint(bytes, cursor);
        }
      }
    } else if (id === 3) {
      [defined] = readVarUint(bytes, payloadStart);
    }
    offset = payloadEnd;
  }
  return { imported, defined, total: imported + defined };
}

function inspectWasm(file) {
  const bytes = fs.readFileSync(file);
  const module = new WebAssembly.Module(bytes);
  const imports = WebAssembly.Module.imports(module);
  const exports = WebAssembly.Module.exports(module);
  for (const entry of imports) {
    assert.equal(
      entry.module,
      'ic0',
      `unexpected wasm import ${entry.module}.${entry.name} in ${file}`,
    );
  }
  return {
    file: path.basename(file),
    bytes: bytes.length,
    imports,
    exports: exports.map((entry) => entry.name),
    functions: functionCounts(bytes),
  };
}

function sha256(buffer) {
  return require('node:crypto').createHash('sha256').update(buffer).digest('hex');
}

// Calls an update export against a mock `ic0` to exercise the pre-copy length
// guard for arguments larger than the IC ingress limit (2 MiB).
function directGuardCheck(file, exportName, argSize) {
  const bytes = fs.readFileSync(file);
  const module = new WebAssembly.Module(bytes);
  let memory;
  let copied = false;
  let reply = null;
  const imports = {
    ic0: {
      msg_arg_data_size: () => argSize,
      msg_arg_data_copy: () => {
        copied = true;
      },
      performance_counter: () => 0n,
      msg_reply_data_append: (src, size) => {
        reply = Buffer.from(new Uint8Array(memory.buffer, src, size));
      },
      msg_reply: () => {},
    },
  };
  const instance = new WebAssembly.Instance(module, imports);
  memory = instance.exports.memory;
  instance.exports[exportName]();
  assert(reply !== null, 'mock canister did not reply');
  return { status: reply.readInt32LE(0), argBytes: argSize, copied };
}

function splitReply(reply) {
  assert.equal(reply.length, 16, 'reply length');
  return {
    status: reply.readInt32LE(0),
    instructions: reply.readBigUInt64LE(4),
    pages: reply.readUInt32LE(12),
  };
}

(async () => {
  const read = (name) => fs.readFileSync(path.join(artifactDir, name));
  const fixtures = {};
  for (const circuit of CIRCUITS) {
    const vk = read(`${circuit.name}.vk`);
    const proof = read(`${circuit.name}.proof`);
    const instances = read(`${circuit.name}.instances`);
    const witness = read(`${circuit.name}.witness`);
    assert.equal(vk.subarray(0, 8).toString('ascii'), 'RCH2IPVK', 'canonical VK magic');
    assert.equal(vk.readUInt32BE(8), circuit.circuitId, `${circuit.name} circuit id`);
    const k = vk.readUInt32BE(12);
    assert(k >= circuit.minK, `${circuit.name} k must be >= ${circuit.minK}`);
    assert.equal(proof.subarray(0, 8).toString('ascii'), 'RCH2IPPF', 'proof magic');
    assert.equal(
      instances.subarray(0, 8).toString('ascii'),
      'RCH2IPIN',
      'instances magic',
    );
    assert.equal(instances.readUInt32BE(8), 1, 'one instance column');
    assert.equal(
      instances.readUInt32BE(12),
      circuit.instanceValues,
      `${circuit.name} instance value count`,
    );
    assert.equal(
      instances.length,
      8 + 4 + 4 + circuit.instanceValues * 32,
      `${circuit.name} instances length`,
    );
    fixtures[circuit.name] = {
      vk,
      proof,
      instances,
      witness,
      k,
      arg: Buffer.concat([proof, instances]),
    };
  }

  // k-scaling fixtures. The VK header `k` must match the scaling point
  // exactly; the method pins that same k at build time.
  const scalingFixtures = {};
  for (const entry of KSCALING) {
    const vk = read(`${entry.fixture}.vk`);
    const pk = read(`${entry.fixture}.pk`);
    const proof = read(`${entry.fixture}.proof`);
    const instances = read(`${entry.fixture}.instances`);
    const witness = read(`${entry.fixture}.witness`);
    assert.equal(vk.subarray(0, 8).toString('ascii'), 'RCH2IPVK', 'canonical VK magic');
    assert.equal(
      vk.readUInt32BE(8),
      entry.circuitId,
      `${entry.name} circuit id`,
    );
    assert.equal(
      vk.readUInt32BE(12),
      entry.k,
      `${entry.name} VK header k must equal the pinned k`,
    );
    assert.equal(proof.subarray(0, 8).toString('ascii'), 'RCH2IPPF', 'proof magic');
    assert.equal(
      instances.subarray(0, 8).toString('ascii'),
      'RCH2IPIN',
      'instances magic',
    );
    assert.equal(instances.readUInt32BE(8), 1, 'one instance column');
    assert.equal(instances.readUInt32BE(12), 2, `${entry.name} instance value count`);
    assert.equal(
      instances.length,
      8 + 4 + 4 + 2 * 32,
      `${entry.name} instances length`,
    );
    scalingFixtures[entry.name] = {
      vk,
      pk,
      proof,
      instances,
      witness,
      k: entry.k,
      arg: Buffer.concat([proof, instances]),
    };
  }

  const wasm = inspectWasm(wasmPath);
  for (const circuit of CIRCUITS) {
    assert(
      wasm.exports.includes(`canister_update ${circuit.method}`),
      `wasm must export canister_update ${circuit.method}`,
    );
  }
  for (const forbidden of wasm.exports) {
    assert(
      !/(^|_)prepare$|(^|_)prove$|keygen|create_proof/i.test(forbidden),
      `prover symbol exported from wasm: ${forbidden}`,
    );
  }

  const server = await PocketIcServer.start();
  let pic;
  try {
    pic = await PocketIc.create(server.getUrl());
    const canister = await pic.createCanister();
    await pic.addCycles(canister, 5_000_000_000_000n);
    await pic.installCode({ canisterId: canister, wasm: fs.readFileSync(wasmPath) });

    const call = async (method, arg) =>
      splitReply(
        Buffer.from(await pic.updateCall({ canisterId: canister, method, arg })),
      );

    // Cold/warm per circuit. Existing circuits keep the historical order and
    // therefore the same cold/warm semantics; the two lookup variants are
    // appended so their first call starts with the k=8/k=9 params grown by the
    // earlier circuits but a cold VK/proof path.
    const order = [
      'chained',
      'u128',
      'merkle2',
      'merkle2_domain',
      'range_lookup4',
      'range_lookup8',
    ];
    const measured = {};
    for (const name of order) {
      const circuit = CIRCUITS.find((entry) => entry.name === name);
      const fixture = fixtures[name];
      const cyclesBefore = await pic.getCyclesBalance(canister);
      const cold = await call(circuit.method, fixture.arg);
      const cyclesAfter = await pic.getCyclesBalance(canister);
      assert.equal(cold.status, 0, `${name} fixture must verify`);
      assert(
        cold.instructions < MAX_IPA_INSTRUCTIONS,
        `${name} instruction budget (${cold.instructions})`,
      );
      assert(
        cold.pages * 65536 < MAX_IPA_MEMORY_BYTES,
        `${name} memory budget (${cold.pages} pages)`,
      );

      const warm = await call(circuit.method, fixture.arg);
      assert.equal(warm.status, 0, `${name} warm verify`);
      assert(warm.instructions <= cold.instructions, `${name} warm <= cold`);

      // Negative cases.
      const tampered = Buffer.from(fixture.arg);
      tampered[fixture.proof.length - 1] ^= 1;
      const tamperedStatus = (await call(circuit.method, tampered)).status;
      assert.notEqual(tamperedStatus, 0, `${name} tampered proof must fail`);

      const wrongInstances = Buffer.from(fixture.arg);
      wrongInstances[wrongInstances.length - 1] ^= 1;
      const wrongInstancesStatus = (await call(circuit.method, wrongInstances)).status;
      assert.notEqual(wrongInstancesStatus, 0, `${name} wrong instance must fail`);

      const nonCanonical = Buffer.from(fixture.arg);
      nonCanonical.fill(0xff, nonCanonical.length - 32);
      const nonCanonicalStatus = (await call(circuit.method, nonCanonical)).status;
      assert.notEqual(nonCanonicalStatus, 0, `${name} non-canonical instance must fail`);

      const trailing = Buffer.concat([fixture.arg, Buffer.from([0])]);
      const trailingStatus = (await call(circuit.method, trailing)).status;
      assert.notEqual(trailingStatus, 0, `${name} trailing byte must fail`);

      measured[name] = {
        method: circuit.method,
        circuitId: circuit.circuitId,
        description: circuit.description,
        k: fixture.k,
        vkBytes: fixture.vk.length,
        proofBytes: fixture.proof.length,
        instancesBytes: fixture.instances.length,
        witnessBytes: fixture.witness.length,
        vkSha256: sha256(fixture.vk),
        status: cold.status,
        coldInstructions: cold.instructions.toString(),
        warmStatus: warm.status,
        warmInstructions: warm.instructions.toString(),
        memoryPages: cold.pages,
        memoryBytes: cold.pages * 65536,
        warmMemoryPages: warm.pages,
        warmMemoryBytes: warm.pages * 65536,
        updateCyclesDebited: (cyclesBefore - cyclesAfter).toString(),
        tamperedProofStatus: tamperedStatus,
        wrongInstancesStatus,
        nonCanonicalStatus,
        trailingStatus,
      };
    }

    // A proof from a different circuit must be rejected by this circuit's VK.
    const crossCircuitStatus = (
      await call('verify_merkle2', fixtures.u128.arg)
    ).status;
    assert.notEqual(crossCircuitStatus, 0, 'cross-circuit proof must fail');

    // The lookup variants are distinct circuit ids/VKs from the u128
    // bit-decomposition circuit even though the logical statement is the same.
    const crossCircuitLookupStatus = (
      await call('verify_range_lookup8', fixtures.u128.arg)
    ).status;
    assert.notEqual(
      crossCircuitLookupStatus,
      0,
      'u128 bit-decomposition proof must fail on the 8-bit lookup VK',
    );
    const crossCircuitBitStatus = (
      await call('verify_u128', fixtures.range_lookup8.arg)
    ).status;
    assert.notEqual(
      crossCircuitBitStatus,
      0,
      'lookup proof must fail on the u128 bit-decomposition VK',
    );
    // 4-bit and 8-bit variants are separate VKs with different tables.
    const crossWidthStatus = (
      await call('verify_range_lookup4', fixtures.range_lookup8.arg)
    ).status;
    assert.notEqual(crossWidthStatus, 0, 'cross-width lookup proof must fail');

    // Proof framing negatives.
    const badEnvelope = Buffer.alloc(1024 * 1024);
    badEnvelope.write('RCH2IPPF', 0, 'ascii');
    badEnvelope.writeUInt32BE(0xffffffff, 8);
    const badEnvelopeStatus = (await call('verify_u128', badEnvelope)).status;
    assert.notEqual(badEnvelopeStatus, 0, 'impossible proof length must fail');

    const nonCanonicalMagicArtifact = Buffer.concat([
      Buffer.alloc(158),
      fixtures.u128.instances,
    ]);
    nonCanonicalMagicArtifact.write('RCH2IPZZ', 0, 'ascii');
    const nonCanonicalMagicStatus = (
      await call('verify_u128', nonCanonicalMagicArtifact)
    ).status;
    assert.notEqual(nonCanonicalMagicStatus, 0, 'non-canonical magic must fail');

    const vkArtifactStatus = (
      await call('verify_u128', Buffer.concat([fixtures.u128.vk, fixtures.u128.instances]))
    ).status;
    assert.notEqual(vkArtifactStatus, 0, 'VK artifact must not be a proof');

    const oversized = Buffer.alloc(
      MAX_PROOF_BYTES + MAX_INSTANCES_BYTES + PROOF_HEADER_LEN + 1,
    );
    const oversizedGuard = directGuardCheck(
      wasmPath,
      'canister_update verify_u128',
      oversized.length,
    );
    assert.notEqual(oversizedGuard.status, 0, 'oversized argument must fail');
    assert.equal(oversizedGuard.copied, false, 'oversized rejected before copy');

    const oversizedLookupGuard = directGuardCheck(
      wasmPath,
      'canister_update verify_range_lookup8',
      oversized.length,
    );
    assert.notEqual(
      oversizedLookupGuard.status,
      0,
      'oversized lookup argument must fail',
    );
    assert.equal(
      oversizedLookupGuard.copied,
      false,
      'oversized lookup rejected before copy',
    );

    // Alternating VK/circuit operations in a single canister instance. This
    // exercises the multi-k params cache and the per-type prepared-VK cache.
    const alternating = [];
    const sequence = [
      'u128',
      'merkle2',
      'chained',
      'merkle2_domain',
      'u128',
      'merkle2_domain',
      'chained',
      'merkle2',
      'range_lookup8',
      'u128',
      'range_lookup4',
      'merkle2_domain',
      'range_lookup8',
    ];
    for (const name of sequence) {
      const circuit = CIRCUITS.find((entry) => entry.name === name);
      const result = await call(circuit.method, fixtures[name].arg);
      assert.equal(result.status, 0, `alternating ${name} verify`);
      alternating.push({
        circuit: name,
        method: circuit.method,
        k: fixtures[name].k,
        status: result.status,
        instructions: result.instructions.toString(),
        memoryPages: result.pages,
      });
    }

    // Fresh-canister comparison for the same logical u128 statement. The
    // shared canister above keeps the k=13 heap high-water, so its memory
    // pages do not isolate the lookup circuits. These runs install the same
    // wasm into a new canister per circuit and measure cold/warm independently.
    const freshComparison = {};
    for (const name of ['u128', 'range_lookup8', 'range_lookup4']) {
      const circuit = CIRCUITS.find((entry) => entry.name === name);
      const fixture = fixtures[name];
      const fresh = await pic.createCanister();
      await pic.addCycles(fresh, 5_000_000_000_000n);
      await pic.installCode({
        canisterId: fresh,
        wasm: fs.readFileSync(wasmPath),
      });
      const freshCall = async (method, arg) =>
        splitReply(
          Buffer.from(
            await pic.updateCall({ canisterId: fresh, method, arg }),
          ),
        );
      const cyclesBefore = await pic.getCyclesBalance(fresh);
      const cold = await freshCall(circuit.method, fixture.arg);
      const cyclesAfter = await pic.getCyclesBalance(fresh);
      assert.equal(cold.status, 0, `${name} fresh cold verify`);
      const warm = await freshCall(circuit.method, fixture.arg);
      assert.equal(warm.status, 0, `${name} fresh warm verify`);
      freshComparison[name] = {
        method: circuit.method,
        circuitId: circuit.circuitId,
        k: fixture.k,
        status: cold.status,
        coldInstructions: cold.instructions.toString(),
        warmStatus: warm.status,
        warmInstructions: warm.instructions.toString(),
        coldMemoryPages: cold.pages,
        coldMemoryBytes: cold.pages * 65536,
        warmMemoryPages: warm.pages,
        warmMemoryBytes: warm.pages * 65536,
        updateCyclesDebited: (cyclesBefore - cyclesAfter).toString(),
      };
    }

    // Same circuit shape at increasing k. Each point gets its own fresh
    // canister so the cold call includes that k's Params artifact load and
    // VK decode, and memory pages are not inherited from a larger circuit's
    // heap high-water mark.
    const kscaling = {};
    for (const entry of KSCALING) {
      const fixture = scalingFixtures[entry.name];
      const fresh = await pic.createCanister();
      await pic.addCycles(fresh, 5_000_000_000_000n);
      await pic.installCode({
        canisterId: fresh,
        wasm: fs.readFileSync(wasmPath),
      });
      const freshCall = async (method, arg) =>
        splitReply(
          Buffer.from(
            await pic.updateCall({ canisterId: fresh, method, arg }),
          ),
        );

      const cyclesBeforeCold = await pic.getCyclesBalance(fresh);
      const cold = await freshCall(entry.method, fixture.arg);
      const cyclesAfterCold = await pic.getCyclesBalance(fresh);
      assert.equal(cold.status, 0, `${entry.name} fresh cold verify`);
      assert(
        cold.pages * 65536 < MAX_IPA_MEMORY_BYTES,
        `${entry.name} memory budget (${cold.pages} pages)`,
      );

      const warm = await freshCall(entry.method, fixture.arg);
      const cyclesAfterWarm = await pic.getCyclesBalance(fresh);
      assert.equal(warm.status, 0, `${entry.name} fresh warm verify`);
      assert(
        warm.instructions <= cold.instructions,
        `${entry.name} warm <= cold`,
      );

      // Failed proofs must not be accepted and must not poison the caches.
      const tampered = Buffer.from(fixture.arg);
      tampered[fixture.proof.length - 1] ^= 1;
      const tamperedStatus = (await freshCall(entry.method, tampered)).status;
      assert.notEqual(tamperedStatus, 0, `${entry.name} tampered proof must fail`);

      const wrongInstances = Buffer.from(fixture.arg);
      wrongInstances[wrongInstances.length - 1] ^= 1;
      const wrongInstancesStatus = (await freshCall(entry.method, wrongInstances))
        .status;
      assert.notEqual(
        wrongInstancesStatus,
        0,
        `${entry.name} wrong instance must fail`,
      );

      const recovery = await freshCall(entry.method, fixture.arg);
      assert.equal(recovery.status, 0, `${entry.name} valid call after failures`);

      kscaling[entry.name] = {
        method: entry.method,
        circuitId: entry.circuitId,
        width: entry.width,
        k: entry.k,
        vkBytes: fixture.vk.length,
        pkBytes: fixture.pk.length,
        proofBytes: fixture.proof.length,
        instancesBytes: fixture.instances.length,
        witnessBytes: fixture.witness.length,
        vkSha256: sha256(fixture.vk),
        pkSha256: sha256(fixture.pk),
        status: cold.status,
        coldInstructions: cold.instructions.toString(),
        warmStatus: warm.status,
        warmInstructions: warm.instructions.toString(),
        coldMemoryPages: cold.pages,
        coldMemoryBytes: cold.pages * 65536,
        warmMemoryPages: warm.pages,
        warmMemoryBytes: warm.pages * 65536,
        coldUpdateCycles: (cyclesBeforeCold - cyclesAfterCold).toString(),
        warmUpdateCycles: (cyclesAfterCold - cyclesAfterWarm).toString(),
        instructionBudgetExceeded:
          cold.instructions >= MAX_IPA_INSTRUCTIONS ||
          warm.instructions >= MAX_IPA_INSTRUCTIONS,
        tamperedProofStatus: tamperedStatus,
        wrongInstancesStatus,
        recoveryStatus: recovery.status,
        recoveryInstructions: recovery.instructions.toString(),
      };
    }

    // A proof is bound to the Params/VK domain of its own k. Replaying it on
    // a method pinned at a different k (same circuit id and shape) must fail,
    // as must a cross-width replay at the same k.
    const crossK = {};
    const crossKSpecs = [
      ['lookup4_k8_proof_on_k10', 'verify_range_lookup4_k10', 'range_lookup4_k8'],
      ['lookup4_k13_proof_on_k10', 'verify_range_lookup4_k10', 'range_lookup4_k13'],
      ['lookup4_k10_proof_on_k13', 'verify_range_lookup4_k13', 'range_lookup4_k10'],
      ['lookup4_k13_proof_on_k8', 'verify_range_lookup4', 'range_lookup4_k13'],
      ['lookup8_k9_proof_on_k12', 'verify_range_lookup8_k12', 'range_lookup8_k9'],
      ['lookup8_k13_proof_on_k9', 'verify_range_lookup8', 'range_lookup8_k13'],
      ['lookup4_k10_proof_on_lookup8_k10', 'verify_range_lookup8_k10', 'range_lookup4_k10'],
      ['lookup8_k12_proof_on_lookup4_k12', 'verify_range_lookup4_k12', 'range_lookup8_k12'],
    ];
    for (const [label, method, proofName] of crossKSpecs) {
      const result = await call(method, scalingFixtures[proofName].arg);
      assert.notEqual(result.status, 0, `${label} must fail`);
      crossK[label] = { method, proof: proofName, status: result.status };
    }

    const badEnvelopeScalingStatus = (
      await call('verify_range_lookup4_k13', badEnvelope)
    ).status;
    assert.notEqual(
      badEnvelopeScalingStatus,
      0,
      'impossible proof length must fail on a k-scaled method',
    );

    const oversizedKscalingGuard = directGuardCheck(
      wasmPath,
      'canister_update verify_range_lookup8_k13',
      oversized.length,
    );
    assert.notEqual(
      oversizedKscalingGuard.status,
      0,
      'oversized k-scaled argument must fail',
    );
    assert.equal(
      oversizedKscalingGuard.copied,
      false,
      'oversized k-scaled argument rejected before copy',
    );

    // Alternating calls across k values and widths on one canister. The
    // params cache holds only 4 k entries, so this intentionally exercises
    // eviction and re-load rather than assuming every k stays resident.
    const alternatingK = [];
    const sequenceK = [
      'range_lookup4_k8',
      'range_lookup4_k10',
      'range_lookup8_k9',
      'range_lookup8_k10',
      'range_lookup4_k11',
      'range_lookup8_k11',
      'range_lookup4_k12',
      'range_lookup8_k12',
      'range_lookup4_k13',
      'range_lookup8_k13',
      'range_lookup4_k8',
      'range_lookup8_k9',
      'range_lookup4_k13',
      'range_lookup8_k13',
    ];
    for (const name of sequenceK) {
      const entry = KSCALING_BY_NAME[name];
      const result = await call(entry.method, scalingFixtures[name].arg);
      assert.equal(result.status, 0, `alternating-k ${name} verify`);
      alternatingK.push({
        circuit: name,
        method: entry.method,
        width: entry.width,
        k: entry.k,
        status: result.status,
        instructions: result.instructions.toString(),
        memoryPages: result.pages,
      });
    }

    const report = {
      runtime: { pocketIc: picVersion, node: process.version },
      wasm,
      circuits: measured,
      freshComparison,
      kscaling,
      kscalingNegatives: {
        crossK,
        badEnvelopeStatus: badEnvelopeScalingStatus,
        oversizedDirectGuard: oversizedKscalingGuard,
      },
      negatives: {
        crossCircuitStatus,
        crossCircuitLookupStatus,
        crossCircuitBitStatus,
        crossWidthStatus,
        badEnvelopeStatus,
        nonCanonicalMagicStatus,
        vkArtifactStatus,
        oversizedDirectGuard: oversizedGuard,
        oversizedLookupGuard,
      },
      alternating,
      alternatingK,
      budgets: {
        maxInstructions: MAX_IPA_INSTRUCTIONS.toString(),
        maxMemoryBytes: MAX_IPA_MEMORY_BYTES,
        maxProofBytes: MAX_PROOF_BYTES,
        maxInstancesBytes: MAX_INSTANCES_BYTES,
      },
      note: 'Local PocketIC update cost includes ingress and execution fees. It is not a mainnet cycle quote. Instructions are the in-canister performance_counter delta around verify only.',
    };
    fs.writeFileSync(
      path.join(artifactDir, 'ic-measurements.json'),
      `${JSON.stringify(report, null, 2)}\n`,
    );
    console.log(JSON.stringify(report, null, 2));
  } finally {
    if (pic) await pic.tearDown();
    await server.stop();
  }
})().catch((error) => {
  console.error(error);
  process.exitCode = 1;
});
