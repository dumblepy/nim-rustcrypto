// Main-thread orchestration for the experimental Groth16/BLS12-381 browser
// Worker smoke.
//
// The wasm module is imported only by worker.mjs. The page loads the committed
// development fixture, the test witness and the test-only proving key generated
// by `fixture_keygen`, asks the Worker to prepare the proving key once
// (`prepare` -> u32 handle), then proves the fixture statement twice with
// `prepared_prove(handle, ...)` (square for the committed fixture, or the
// T10/H3 PRF composite when CI selects that fixture). It checks:
//
// - a 276-byte RCG16B2P envelope is returned for both proofs,
// - the two proofs differ (fresh entropy, no deterministic fallback),
// - a bad witness is rejected by the circuit constraints,
// - a simulated getRandomValues failure fails closed,
// - releasing the handle empties the cache, double release / a released handle
//   / invalid handles are rejected,
// - the Worker witness buffer is zeroized,
// - crossOriginIsolated is false and no SharedArrayBuffer claim is made.
//
// Prepare time and the first vs cached prove time are recorded separately.
// This is a single-thread Worker smoke, not a mobile, ICP, multi-thread or
// statistical benchmark.
const CALL_TIMEOUT_MS = 600_000;
let nextId = 1;

// T01 cross-runtime KAT: the pinned Rust `prf_kat_cases` digests re-encoded as
// canonical 32-byte big-endian Fr hex. `prf_digest_hex` takes and returns BE.
const BE_ZERO = "00".repeat(32);
const beSmall = value => value.toString(16).padStart(64, "0");
const BE_P_MINUS_ONE =
  "73eda753299d7d483339d80809a1d80553bda402fffe5bfeffffffff00000000";
const BE_P_MINUS_TWO =
  "73eda753299d7d483339d80809a1d80553bda402fffe5bfefffffffeffffffff";
const BE_NEGATIVE_CAP_TAG =
  "33a9185a75ff290e6c5063073c45b20fca319fad6c6e62918ea8da98f9c7eea7";
const T01_CASES = [
  {
    label: "zero_key_and_inputs",
    key: BE_ZERO,
    domain: BE_ZERO,
    context: BE_ZERO,
    expected: "2d760560a0179f6afb6c050cd4b7dfcf01e56eb7a388835356c2b6a62bf1c2b8",
  },
  {
    label: "one_key",
    key: beSmall(1),
    domain: BE_ZERO,
    context: BE_ZERO,
    expected: "5dc82f0e980a0381665b6c1d5757dc25f2b367f93aca5f4e70229c0d27ff1666",
  },
  {
    label: "p_minus_one_key",
    key: BE_P_MINUS_ONE,
    domain: BE_ZERO,
    context: BE_ZERO,
    expected: "671cc2ad1cc7b58d50cac0f79db4c8312c2e665aa809f15e53757c075060a6ef",
  },
  {
    label: "small_key_domain_context",
    key: beSmall(1),
    domain: beSmall(2),
    context: beSmall(3),
    expected: "5085d7ca2c1e620672c2da442fd6c6b2181d660231c7ac75eebac0dd305a9048",
  },
  {
    label: "negative_key_domain_context",
    key: BE_P_MINUS_ONE,
    domain: beSmall(1),
    context: BE_P_MINUS_TWO,
    expected: "0033af1f4f5c2e69e546dedde5a8c5e46fe2939bbd438df19b206ee13e59a80e",
  },
  {
    label: "fixed_random_looking",
    key: "0201eeddccbbaa998877665544332211edcba9876543210fd8b694725e3c1a8f",
    domain: "02695a4b3c2d1e0f1032547698badcfeffeeddccbbaa99887766554433221100",
    context: "03695a4b3c2d1e0f1032547698badcfeffeeddccbbaa99887766554433221100",
    expected: "680a007072c8ac7ad00d5d35935be26a4702f60737347fca9da648ddf08cb321",
  },
  {
    label: "negative_capacity_tag_key",
    key: BE_NEGATIVE_CAP_TAG,
    domain: beSmall(1),
    context: beSmall(2),
    expected: "0106f5f58a687d47c68235834c3a46f843d253af0207f417409ad8e7db8d8e9b",
  },
];

// T01 Poseidon node-hash KAT (H0d `zeros`, `one_two`, `p_minus_one_zero`).
const T01_POSEIDON_CASES = [
  {
    label: "zeros",
    a: BE_ZERO,
    b: BE_ZERO,
    expected: "48fe0b1331196f6cdb33a7c6e5af61b76fd388e1ef1d3d418be5147f0e4613d4",
  },
  {
    label: "one_two",
    a: beSmall(1),
    b: beSmall(2),
    expected: "6d6f8106657f1f4d7babcbaf436a9d7669c04e726e5896d89317d9833e5fa9be",
  },
  {
    label: "p_minus_one_zero",
    a: BE_P_MINUS_ONE,
    b: BE_ZERO,
    expected: "552f67590dc235deab3edc5f6d3250a36580d241b01735290881d1902f017004",
  },
];

// T01 Merkle32 reference root, same fixture as the Nim `MerkleRootHex` KAT.
const T01_MERKLE = {
  leaf: beSmall(7),
  siblings: Array.from({ length: 32 }, (_, i) => beSmall(100 + i)).join(""),
  directions: Array.from({ length: 32 }, (_, i) => (i % 3 === 0 ? "01" : "00")).join(""),
  expected: "7380346e644c7ac0783d8c80ce7bd2aa8697742d434e40db5966eb552faf78d6",
};

function callWorker(worker, op, payload = {}, transfer = []) {
  const id = nextId++;
  return new Promise((resolve, reject) => {
    const timer = setTimeout(() => {
      cleanup();
      reject(new Error(`worker ${op} timed out after ${CALL_TIMEOUT_MS} ms`));
    }, CALL_TIMEOUT_MS);
    const cleanup = () => {
      clearTimeout(timer);
      worker.removeEventListener("message", onMessage);
      worker.removeEventListener("error", onError);
    };
    const onMessage = ({ data }) => {
      if (data?.id !== id) return;
      cleanup();
      if (data.error) reject(new Error(data.error));
      else resolve(data);
    };
    const onError = event => {
      cleanup();
      reject(new Error(event.message || "worker error"));
    };
    worker.addEventListener("message", onMessage);
    worker.addEventListener("error", onError);
    worker.postMessage({ id, op, ...payload }, transfer);
  });
}

function hexToBytes(text) {
  if (text.length % 2 !== 0 || !/^[0-9a-fA-F]*$/.test(text)) {
    throw new Error("invalid fixture hex");
  }
  const out = new Uint8Array(text.length / 2);
  for (let i = 0; i < out.length; i++) out[i] = Number.parseInt(text.slice(i * 2, i * 2 + 2), 16);
  return out;
}

function fixtureField(text, key) {
  const prefix = `${key}=`;
  const line = text.split("\n").find(candidate => candidate.startsWith(prefix));
  if (!line) throw new Error(`fixture is missing ${key}=`);
  return line.slice(prefix.length);
}

async function fetchBytes(name) {
  const response = await fetch(`./artifacts/${name}`);
  if (!response.ok) throw new Error(`missing artifact: ${name}`);
  return new Uint8Array(await response.arrayBuffer());
}

function checkProof(proof) {
  if (!(proof instanceof Uint8Array) || proof.length !== 276) {
    throw new Error(`expected a 276-byte proof, got ${proof?.length}`);
  }
  const magic = new TextDecoder().decode(proof.subarray(0, 8));
  if (magic !== "RCG16B2P") throw new Error(`bad proof magic: ${magic}`);
  const view = new DataView(proof.buffer, proof.byteOffset, proof.byteLength);
  if (view.getUint32(8, false) !== 2) throw new Error("bad codec version");
  if (view.getUint32(12, false) !== 2) throw new Error("bad profile id");
  if (view.getUint32(80, false) !== 192) throw new Error("bad body length");
}

async function expectWorkerError(worker, op, payload, label) {
  try {
    await callWorker(worker, op, payload);
  } catch {
    return true;
  }
  throw new Error(`${label} was accepted`);
}

async function run() {
  const crossOriginIsolated = globalThis.crossOriginIsolated === true;
  if (crossOriginIsolated !== false) {
    throw new Error(`expected crossOriginIsolated === false, got ${crossOriginIsolated}`);
  }

  const [circuit, key, witness, fixtureText] = await Promise.all([
    fetchBytes("circuit.bin"),
    fetchBytes("proving-key.bin"),
    fetchBytes("witness.bin"),
    fetchBytes("fixture.hex").then(bytes => new TextDecoder().decode(bytes)),
  ]);
  if (witness.length === 0 || witness.length % 32 !== 0) {
    throw new Error(`witness.bin length ${witness.length} is not a non-empty multiple of 32`);
  }
  const inputs = hexToBytes(fixtureField(fixtureText, "INPUTS"));

  const worker = new Worker("./worker.mjs", { type: "module" });
  try {
    const info = await callWorker(worker, "info");
    if (info.profile !== 2 || info.codecVersion !== 2) {
      throw new Error("unexpected profile/codec id from Worker");
    }
    if (info.metrics.inWorker !== true) throw new Error("info did not run in Worker");
    if (info.preparedCount !== 0 || info.preparedBytes !== 0) {
      throw new Error("a fresh Worker module already had cached prepared keys");
    }

    // 0. T01 direct KAT in the Worker. This does not involve a proving key or
    //    a proof; the adapter must return the Rust native digest exactly.
    const t01Wasm = [];
    for (const testCase of T01_CASES) {
      const reply = await callWorker(worker, "prfKat", {
        key: testCase.key,
        domain: testCase.domain,
        context: testCase.context,
      });
      if (typeof reply.digest !== "string" || !/^[0-9a-f]{64}$/.test(reply.digest)) {
        throw new Error(`T01 KAT ${testCase.label} returned invalid hex: ${reply.digest}`);
      }
      if (reply.metrics?.inWorker !== true) {
        throw new Error(`T01 KAT ${testCase.label} did not run in the Worker`);
      }
      if (reply.digest !== testCase.expected) {
        throw new Error(
          `T01 KAT ${testCase.label} mismatch: ${reply.digest} != ${testCase.expected}`,
        );
      }
      t01Wasm.push({ label: testCase.label, digest: reply.digest });
    }

    // 0b. T01 Poseidon node-hash and Merkle32 root direct KATs in the Worker.
    const t01Poseidon = [];
    for (const testCase of T01_POSEIDON_CASES) {
      const reply = await callWorker(worker, "poseidonKat", {
        a: testCase.a,
        b: testCase.b,
      });
      if (typeof reply.digest !== "string" || !/^[0-9a-f]{64}$/.test(reply.digest)) {
        throw new Error(`T01 Poseidon ${testCase.label} returned invalid hex: ${reply.digest}`);
      }
      if (reply.metrics?.inWorker !== true) {
        throw new Error(`T01 Poseidon ${testCase.label} did not run in the Worker`);
      }
      if (reply.digest !== testCase.expected) {
        throw new Error(
          `T01 Poseidon ${testCase.label} mismatch: ${reply.digest} != ${testCase.expected}`,
        );
      }
      t01Poseidon.push({ label: testCase.label, digest: reply.digest });
    }
    const merkleReply = await callWorker(worker, "merkleKat", {
      leaf: T01_MERKLE.leaf,
      siblings: T01_MERKLE.siblings,
      directions: T01_MERKLE.directions,
    });
    if (typeof merkleReply.root !== "string" || !/^[0-9a-f]{64}$/.test(merkleReply.root)) {
      throw new Error(`T01 Merkle returned invalid hex: ${merkleReply.root}`);
    }
    if (merkleReply.metrics?.inWorker !== true) {
      throw new Error("T01 Merkle did not run in the Worker");
    }
    if (merkleReply.root !== T01_MERKLE.expected) {
      throw new Error(
        `T01 Merkle mismatch: ${merkleReply.root} != ${T01_MERKLE.expected}`,
      );
    }

    const t01Kat = {
      cases: T01_CASES.length,
      matches: t01Wasm.every(
        (entry, index) => entry.digest === T01_CASES[index].expected,
      ),
      inWorker: t01Wasm.length === T01_CASES.length,
      wasm: t01Wasm,
      poseidon: {
        cases: T01_POSEIDON_CASES.length,
        matches: t01Poseidon.every(
          (entry, index) => entry.digest === T01_POSEIDON_CASES[index].expected,
        ),
        inWorker: t01Poseidon.length === T01_POSEIDON_CASES.length,
        wasm: t01Poseidon,
      },
      merkle: {
        depth: 32,
        siblingsCount: 32,
        matches: merkleReply.root === T01_MERKLE.expected,
        inWorker: true,
        root: merkleReply.root,
        expected: T01_MERKLE.expected,
      },
      encoding: "canonical 32-byte big-endian Fr hex",
      source: "Rust prf_kat_cases / native_poseidon / native_merkle_root32 literals re-encoded big-endian",
    };

    // 1. Decode the RCG16B2K envelope once.
    const prepared = await callWorker(worker, "prepare", { circuit, key });
    const handle = prepared.handle;
    if (!Number.isInteger(handle) || handle <= 0 || handle > 0xffffffff) {
      throw new Error(`invalid prepared handle: ${handle}`);
    }
    if (prepared.preparedCount !== 1) throw new Error("prepare did not cache one handle");
    if (prepared.preparedBytes !== key.length) {
      throw new Error(`preparedBytes ${prepared.preparedBytes} != key length ${key.length}`);
    }

    // 2. First proof with the cached key (no PK decode).
    const witness1 = witness.slice();
    const proved = await callWorker(
      worker,
      "prove",
      { handle, circuit, publicInputs: inputs, witness: witness1 },
      [witness1.buffer],
    );
    checkProof(proved.proof);
    if (proved.witnessZeroized !== true) throw new Error("Worker witness buffer was not zeroized");

    // 3. Second proof with the same cached key.
    const witness2 = witness.slice();
    const proved2 = await callWorker(
      worker,
      "prove",
      { handle, circuit, publicInputs: inputs, witness: witness2 },
      [witness2.buffer],
    );
    checkProof(proved2.proof);
    const proofsDiffer = proved.proof.some((byte, index) => byte !== proved2.proof[index]);
    if (!proofsDiffer) throw new Error("two proofs were identical; entropy/randomness regression");

    // Flip the final witness byte. This breaks the fixture statement for both
    // the square circuit (public[0] != private[0]^2) and the T10/PRF composite
    // (value conservation no longer holds), without assuming a witness shape.
    const badWitness = witness.slice();
    badWitness[badWitness.length - 1] ^= 0x01;
    let rejectsBadWitness = false;
    try {
      await callWorker(
        worker,
        "prove",
        { handle, circuit, publicInputs: inputs, witness: badWitness },
        [badWitness.buffer],
      );
    } catch {
      rejectsBadWitness = true;
    }
    if (!rejectsBadWitness) throw new Error("bad witness was accepted");

    const entropyWitness = witness.slice();
    const entropy = await callWorker(
      worker,
      "entropyFailure",
      { handle, circuit, publicInputs: inputs, witness: entropyWitness },
      [entropyWitness.buffer],
    );
    if (entropy.patched !== true) throw new Error("could not simulate Web Crypto failure");
    if (entropy.rejected !== true) throw new Error("entropy failure did not fail closed");

    // 4. Release, then check the negative lifecycle cases.
    const released = await callWorker(worker, "release", { handle });
    if (released.released !== true) throw new Error("release did not report success");
    if (released.preparedCount !== 0 || released.preparedBytes !== 0) {
      throw new Error("release did not empty the cache");
    }
    const rejectsDoubleRelease = await expectWorkerError(
      worker,
      "release",
      { handle },
      "double release",
    );
    const rejectsReleasedHandle = await expectWorkerError(
      worker,
      "prove",
      { handle, circuit, publicInputs: inputs, witness: witness.slice() },
      "prove with a released handle",
    );
    const rejectsZeroHandle = await expectWorkerError(
      worker,
      "prove",
      { handle: 0, circuit, publicInputs: inputs, witness: witness.slice() },
      "prove with handle 0",
    );
    const rejectsUnknownHandle = await expectWorkerError(
      worker,
      "prove",
      { handle: 0xffffffff, circuit, publicInputs: inputs, witness: witness.slice() },
      "prove with an unknown handle",
    );

    const after = await callWorker(worker, "info");
    if (after.preparedCount !== 0 || after.preparedBytes !== 0) {
      throw new Error("prepared cache was not empty after release");
    }

    const inWorker =
      info.metrics.inWorker === true &&
      proved.metrics.inWorker === true &&
      proved2.metrics.inWorker === true;

    const result = {
      ok:
        inWorker &&
        t01Kat.matches &&
        t01Kat.poseidon.matches &&
        t01Kat.merkle.matches &&
        proved.proofBytes === 276 &&
        rejectsBadWitness &&
        rejectsDoubleRelease &&
        rejectsReleasedHandle &&
        rejectsZeroHandle &&
        rejectsUnknownHandle &&
        entropy.rejected === true,
      inWorker,
      crossOriginIsolated,
      sharedArrayBufferAvailable: typeof SharedArrayBuffer !== "undefined",
      profile: info.profile,
      codecVersion: info.codecVersion,
      handle,
      proof: Array.from(proved.proof),
      proofBytes: proved.proof.length,
      inputs: Array.from(inputs),
      proofsDiffer,
      rejectsBadWitness,
      rejectsEntropyFailure: entropy.rejected,
      rejectsDoubleRelease,
      rejectsReleasedHandle,
      rejectsZeroHandle,
      rejectsUnknownHandle,
      witnessZeroized: proved.witnessZeroized,
      preparedCount: after.preparedCount,
      preparedBytes: after.preparedBytes,
      preparedCountAfterPrepare: prepared.preparedCount,
      preparedBytesAfterPrepare: prepared.preparedBytes,
      keyBytes: key.length,
      t01Kat,
      metrics: {
        prepareMs: prepared.metrics.milliseconds,
        firstProveMs: proved.metrics.milliseconds,
        cachedProveMs: proved2.metrics.milliseconds,
        // Backwards-compatible aliases for the earlier smoke reader.
        proveMs: proved.metrics.milliseconds,
        secondProveMs: proved2.metrics.milliseconds,
        memoryBytes: proved.metrics.memoryBytes,
        preparedCount: proved.metrics.preparedCount,
        preparedBytes: proved.metrics.preparedBytes,
      },
    };
    document.querySelector("#result").textContent = JSON.stringify(result);
    window.__bls12381Result = result;
    return result;
  } finally {
    worker.terminate();
  }
}

window.runProof = () =>
  run().catch(error => {
    const result = { ok: false, error: String(error?.stack ?? error) };
    document.querySelector("#result").textContent = JSON.stringify(result);
    window.__bls12381Result = result;
    return result;
  });

window.runProof();
