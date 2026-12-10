// Cold/warm statistics for the experimental Groth16/BLS12-381 verify-only
// canister on a local PocketIC instance.
//
// The canister is the already-built `groth16_bls12381_ic_verifier.wasm`
// (build-time pinned fixture VK). Requests use the committed fixture proof and
// public input, so no prover or secret witness is involved here.
//
// Sequence:
//   1. cold: first verify update after install,
//   2. warmup: 2 verify updates (recorded but excluded from warm statistics),
//   3. runs: 20 verify updates by default (env/argv overridable).
//
// Tampered proof / wrong public input / truncated request checks run afterwards
// and are recorded separately; they are never included in successful samples.
//
// This is a local PocketIC development measurement. It is not a mainnet quote,
// not an isolated per-verifier cycle tariff, and not a security approval.
//
// Usage:
//   node bench-ic.cjs <artifact-dir> <canister.wasm> <out.json> [runs]
//
// Env:
//   BLS12381_BENCH_RUNS    measured warm runs (default 20, minimum 20)
//   BLS12381_BENCH_WARMUP  discarded warmup updates (default 2, minimum 0)
//
// Exit codes: 0 = PASS, 1 = measurement/assertion failure,
//             3 = PocketIC environment unavailable (NOT MEASURED).
const fs = require("node:fs");
const path = require("node:path");
const { performance } = require("node:perf_hooks");
const { createHash } = require("node:crypto");

const proofLen = 276;

function parseCount(raw, name, minimum) {
  const value = Number.parseInt(raw, 10);
  if (!Number.isSafeInteger(value) || value < minimum || String(value) !== String(raw).trim()) {
    throw new Error(`${name} must be an integer >= ${minimum}, got ${raw}`);
  }
  return value;
}

function sha256(buffer) {
  return createHash("sha256").update(buffer).digest("hex");
}

function fixtureField(text, key) {
  const prefix = `${key}=`;
  const line = text.split("\n").find(candidate => candidate.startsWith(prefix));
  if (!line) throw new Error(`fixture is missing ${key}=`);
  return line.slice(prefix.length);
}

function decodeHex(text) {
  if (text.length % 2 !== 0 || !/^[0-9a-fA-F]*$/.test(text)) throw new Error("invalid fixture hex");
  return Buffer.from(text, "hex");
}

function stats(values) {
  if (values.length === 0) return null;
  const sorted = [...values].sort((a, b) => a - b);
  const mean = values.reduce((sum, value) => sum + value, 0) / values.length;
  const percentile = p => {
    const rank = (sorted.length - 1) * (p / 100);
    const low = Math.floor(rank);
    const high = Math.ceil(rank);
    if (low === high) return sorted[low];
    return sorted[low] + (sorted[high] - sorted[low]) * (rank - low);
  };
  return {
    count: values.length,
    min: sorted[0],
    p50: percentile(50),
    p95: percentile(95),
    mean,
    max: sorted[sorted.length - 1],
    method: "percentiles use linear interpolation between closest ranks (R-7) on sorted samples",
  };
}

function writeReport(outPath, report) {
  fs.mkdirSync(path.dirname(outPath), { recursive: true });
  fs.writeFileSync(outPath, `${JSON.stringify(report, null, 2)}\n`);
}

function writeNotMeasured(outPath, reason, context) {
  const report = {
    target: "ic-pocket-ic",
    status: "NOT MEASURED",
    reason,
    generatedAt: new Date().toISOString(),
    nodeVersion: process.version,
    ...context,
    caveats: [
      "No ICP update was executed; do not infer ICP instructions, cycles, or memory from other targets.",
      "Experimental Groth16/BLS12-381 profile; development fixture only.",
    ],
  };
  writeReport(outPath, report);
  console.error(`NOT MEASURED (ICP PocketIC): ${reason}`);
}

(async () => {
  const [artifactDir, wasmPath, outPath, runsArg] = process.argv.slice(2);
  if (!artifactDir || !wasmPath || !outPath) {
    throw new Error("usage: node bench-ic.cjs <artifact-dir> <canister.wasm> <out.json> [runs]");
  }
  const runs = parseCount(process.env.BLS12381_BENCH_RUNS ?? runsArg ?? "20", "runs", 20);
  const warmup = parseCount(process.env.BLS12381_BENCH_WARMUP ?? "2", "warmup", 0);

  let picModule;
  try {
    picModule = require("@dfinity/pic");
  } catch (error) {
    writeNotMeasured(outPath, `@dfinity/pic is unavailable: ${String(error?.message ?? error)}`, {
      config: { warmup, runs },
    });
    process.exitCode = 3;
    return;
  }
  const { PocketIc, PocketIcServer } = picModule;
  if (!PocketIc || !PocketIcServer) {
    writeNotMeasured(outPath, "@dfinity/pic did not export PocketIc/PocketIcServer", {
      config: { warmup, runs },
    });
    process.exitCode = 3;
    return;
  }
  const picVersion = require("@dfinity/pic/package.json").version;

  const fixturePath = path.join(artifactDir, "fixture.hex");
  const fixtureText = fs.readFileSync(fixturePath, "utf8");
  const profile = fixtureField(fixtureText, "PROFILE");
  const proof = decodeHex(fixtureField(fixtureText, "PROOF"));
  const inputs = decodeHex(fixtureField(fixtureText, "INPUTS"));
  if (proof.length !== proofLen) throw new Error(`fixture proof must be ${proofLen} bytes`);
  if (inputs.length === 0 || inputs.length % 32 !== 0) {
    throw new Error("fixture public inputs must be a non-empty multiple of 32 bytes");
  }
  const arg = Buffer.concat([proof, inputs]);
  const wasm = fs.readFileSync(wasmPath);
  const wasmSha256 = sha256(wasm);

  let server;
  try {
    server = await PocketIcServer.start();
  } catch (error) {
    writeNotMeasured(outPath, `PocketIcServer.start() failed: ${String(error?.message ?? error)}`, {
      config: { warmup, runs },
      canister: { path: wasmPath, sha256: wasmSha256, bytes: wasm.length },
    });
    process.exitCode = 3;
    return;
  }

  let pic;
  try {
    try {
      pic = await PocketIc.create(server.getUrl());
    } catch (error) {
      writeNotMeasured(outPath, `PocketIc.create() failed: ${String(error?.message ?? error)}`, {
        config: { warmup, runs },
        canister: { path: wasmPath, sha256: wasmSha256, bytes: wasm.length },
      });
      process.exitCode = 3;
      return;
    }

    const canisterId = await pic.createCanister();
    await pic.addCycles(canisterId, 10_000_000_000_000n);
    await pic.installCode({ canisterId, wasm });

    async function update(requestArg) {
      const before = await pic.getCyclesBalance(canisterId);
      const start = performance.now();
      const response = Buffer.from(
        await pic.updateCall({ canisterId, method: "verify", arg: requestArg }),
      );
      const wallMs = performance.now() - start;
      const after = await pic.getCyclesBalance(canisterId);
      if (response.length < 16) {
        throw new Error(`canister reply is ${response.length} bytes, expected 16`);
      }
      const status = response.readInt32LE(0);
      const instructions = Number(response.readBigUInt64LE(4));
      const memoryPages = response.readUInt32LE(12);
      const cyclesDebited = Number(before - after);
      if (!Number.isSafeInteger(instructions) || !Number.isSafeInteger(cyclesDebited)) {
        throw new Error("instruction/cycle values exceed Number.MAX_SAFE_INTEGER");
      }
      return {
        status,
        instructions,
        cyclesDebited,
        memoryPages,
        memoryBytes: memoryPages * 65536,
        wallMs,
      };
    }

    const cold = await update(arg);
    if (cold.status !== 0) {
      throw new Error(`cold valid proof was rejected with status ${cold.status}`);
    }

    const warmupSamples = [];
    for (let index = 0; index < warmup; index++) {
      const sample = await update(arg);
      if (sample.status !== 0) {
        throw new Error(`warmup ${index} valid proof was rejected with status ${sample.status}`);
      }
      warmupSamples.push({ index, ...sample });
    }

    const warmSamples = [];
    for (let index = 0; index < runs; index++) {
      const sample = await update(arg);
      if (sample.status !== 0) {
        throw new Error(`warm ${index} valid proof was rejected with status ${sample.status}`);
      }
      warmSamples.push({ index, ...sample });
    }

    // Negative checks are separate from the successful samples above.
    const tamperedProof = Buffer.from(arg);
    tamperedProof[100] ^= 1; // inside the RCG16B1P point body
    const tamperedProofResult = await update(tamperedProof);

    const wrongPublicInput = Buffer.from(arg);
    wrongPublicInput[wrongPublicInput.length - 1] ^= 1;
    const wrongPublicInputResult = await update(wrongPublicInput);

    const malformed = arg.subarray(0, arg.length - 1); // truncate one byte
    const malformedResult = await update(malformed);

    const negative = {
      tamperedProof: {
        rejected: tamperedProofResult.status !== 0,
        ...tamperedProofResult,
      },
      wrongPublicInput: {
        rejected: wrongPublicInputResult.status !== 0,
        ...wrongPublicInputResult,
      },
      malformedTruncated: {
        rejected: malformedResult.status !== 0,
        ...malformedResult,
      },
    };
    if (!negative.tamperedProof.rejected) throw new Error("canister accepted a tampered proof");
    if (!negative.wrongPublicInput.rejected) throw new Error("canister accepted a wrong public input");
    if (!negative.malformedTruncated.rejected) throw new Error("canister accepted a truncated request");

    const report = {
      target: "ic-pocket-ic",
      status: "PASS",
      generatedAt: new Date().toISOString(),
      environment: {
        nodeVersion: process.version,
        picVersion,
        pocketIc: "local PocketIC server",
        network: "local imitation; not mainnet",
        hardware: "NOT RECORDED",
      },
      canister: {
        path: wasmPath,
        sha256: wasmSha256,
        bytes: wasm.length,
        method: "verify",
        replyFraming: "i32 status LE || u64 verifier instructions LE || u32 wasm memory pages LE",
        verifyOnly: true,
        note: "built with the fixture VK pinned at build time; experimental, no audit or ceremony provenance",
      },
      fixture: {
        path: fixturePath,
        sha256: sha256(fixtureText),
        profile,
        proofSource: "fixture.hex PROOF",
        proofBytes: proof.length,
        inputBytes: inputs.length,
        publicInputInteger: inputs.toString("hex").replace(/^0+/, "") || "0",
        semantics: "square: public[0] = private[0]^2 (9 = 3^2)",
      },
      config: {
        warmup,
        runs,
        cold: "first verify update after install",
        warm: "measured after the cold sample and warmup",
      },
      cold: { ...cold, verified: cold.status === 0 },
      warmup: warmupSamples,
      warm: {
        stats: {
          instructions: stats(warmSamples.map(sample => sample.instructions)),
          cyclesDebited: stats(warmSamples.map(sample => sample.cyclesDebited)),
          memoryBytes: stats(warmSamples.map(sample => sample.memoryBytes)),
          wallMs: stats(warmSamples.map(sample => sample.wallMs)),
        },
        samples: warmSamples,
      },
      negative,
      caveats: [
        "Local PocketIC measurement with a development fixture; not a mainnet quote or a per-verifier cycle tariff.",
        "Update cycles include ingress and execution fees charged by the local PocketIC runtime.",
        "Hardware is NOT RECORDED; numbers are from one machine and are not a portable guarantee.",
        "The canister key is a build-time pin of the fixed-seed development VK, not ceremony provenance or an audited key.",
        "Experimental Groth16/BLS12-381 profile; this is not a production or security approval.",
      ],
    };

    writeReport(outPath, report);

    const csvPath = path.join(path.dirname(outPath), "ic-samples.csv");
    const csvRows = [
      "phase,index,status,instructions,cycles_debited,memory_pages,memory_bytes,wall_ms",
      [
        "cold",
        0,
        report.cold.status,
        report.cold.instructions,
        report.cold.cyclesDebited,
        report.cold.memoryPages,
        report.cold.memoryBytes,
        report.cold.wallMs,
      ].join(","),
      ...report.warmup.map(sample =>
        [
          "warmup",
          sample.index,
          sample.status,
          sample.instructions,
          sample.cyclesDebited,
          sample.memoryPages,
          sample.memoryBytes,
          sample.wallMs,
        ].join(","),
      ),
      ...report.warm.samples.map(sample =>
        [
          "warm",
          sample.index,
          sample.status,
          sample.instructions,
          sample.cyclesDebited,
          sample.memoryPages,
          sample.memoryBytes,
          sample.wallMs,
        ].join(","),
      ),
    ];
    fs.writeFileSync(csvPath, `${csvRows.join("\n")}\n`);

    console.log(
      JSON.stringify({
        status: report.status,
        picVersion,
        nodeVersion: process.version,
        coldInstructions: report.cold.instructions,
        coldCyclesDebited: report.cold.cyclesDebited,
        warmInstructionsP50: report.warm.stats.instructions.p50,
        warmInstructionsP95: report.warm.stats.instructions.p95,
        warmCyclesDebitedP50: report.warm.stats.cyclesDebited.p50,
        warmCyclesDebitedP95: report.warm.stats.cyclesDebited.p95,
        memoryBytes: report.warm.stats.memoryBytes.p50,
        tamperedProofRejected: report.negative.tamperedProof.rejected,
        wrongPublicInputRejected: report.negative.wrongPublicInput.rejected,
        malformedTruncatedRejected: report.negative.malformedTruncated.rejected,
        json: outPath,
        csv: csvPath,
      }),
    );
  } finally {
    if (pic) await pic.tearDown();
    await server.stop();
  }
})().catch(error => {
  console.error(error);
  process.exitCode = 1;
});
