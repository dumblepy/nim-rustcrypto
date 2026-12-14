## Native Nim-side benchmark for the canonical H3 keyed-sponge PRF circuit.
##
## This measures the canonical Groth16/BLS12-381 prover through the Nim wrapper:
## one `RCCIRB2` circuit with a single tag-9 PRF operation, a development
## setup, then separate `prepare` (checked PK decode), canonical `prove`
## (decode on every call), `prove` with a prepared handle, and `verify` phases.
## It is a regression/performance harness, not an independent KAT, audit, or
## production approval.
##
## Cold vs warm:
##   * `prepare_cold_ms` is the first `prepare` call in this process (1 sample).
##   * every later `prepare` is a warm decode sample (`runs` samples).
##   * canonical and prepared prove/verify phases each use their own warmup.
##
## Every measured honest proof is verified. A tampered proof and a wrong public
## input are also checked (rejection cost), and the two negative cases are kept
## out of the honest sample distributions.
##
## Usage:
##   RUNS=20 WARMUP=2 nim r --hints:off --warnings:off --path:src \
##     ci/groth16_bls12381_prf_bench.nim
##
## `RUNS` (default 20, minimum 1) and `WARMUP` (default 2, minimum 2) are read
## from the environment. The JSON result uses the same field names as the Rust
## benches where possible; p50/p95 are computed from the measured samples only.

import std/[algorithm, monotimes, os, strutils, times]

import ../src/rustcrypto/algorithm/[
    common, groth16_bls12381, groth16_bls12381_prover,
]

const
  ## H3 PRF KAT for key = 1, domain = 2, context = 3. The Rust vector is
  ## canonical little-endian; this is the same value as canonical 32-byte
  ## big-endian for `parseFrHex`.
  PrfKatHex =
    "5085d7ca2c1e620672c2da442fd6c6b2181d660231c7ac75eebac0dd305a9048"

proc fr(value: int): Groth16Bls12381Fr =
  Groth16Bls12381.parseFrHex("00".repeat(31) & toHex(value, 2))

proc percentile(sorted: seq[float]; p: float): float =
  if sorted.len == 0:
    return 0.0
  let index = int(p * float(sorted.len - 1) + 0.5)
  sorted[min(max(index, 0), sorted.high)]

proc envCount(name: string; default: int; minimum: int): int =
  let raw = getEnv(name)
  result = default
  if raw.len > 0:
    try:
      result = parseInt(raw)
    except ValueError:
      result = default
  result = max(result, minimum)

proc elapsedMs(start: MonoTime): float =
  (getMonoTime() - start).inMicroseconds.float / 1000.0

proc peakRssKiB(): int =
  ## Linux `/proc/self/status` `VmHWM` (process peak RSS, not a decode budget).
  result = 0
  try:
    for line in lines("/proc/self/status"):
      if line.startsWith("VmHWM:"):
        let text = line["VmHWM:".len .. ^1].strip()
        let number = text.splitWhitespace()[0]
        result = parseInt(number)
        break
  except CatchableError:
    result = 0

proc main() =
  let runs = envCount("RUNS", 20, 1)
  let warmup = envCount("WARMUP", 2, 2)

  var circuit = Groth16Bls12381Prover.circuit(1, 3)
  let domain = circuit.privateInput(0)
  let key = circuit.privateInput(1)
  let context = circuit.privateInput(2)
  let digest = circuit.prf(domain, key, context)
  circuit.enforceEqual(digest, circuit.publicInput(0))

  let circuitBytes = circuit.toBytes().len
  let estimatedConstraints = circuit.estimatedConstraints()

  # ---- setup (measured `runs` times; the last key pair is reused) ----
  var setupSamples: seq[float] = @[]
  var keys: Groth16Bls12381KeyPair
  for iteration in 0 ..< (warmup + runs):
    let start = getMonoTime()
    keys = Groth16Bls12381Prover.setup(circuit)
    let elapsed = elapsedMs(start)
    if iteration >= warmup:
      setupSamples.add(elapsed)

  let inputs = [Groth16Bls12381.parseFrHex(PrfKatHex)]
  var witness = [fr(2), fr(1), fr(3)]

  # ---- cold prepare (first checked decode in this process) ----
  let coldStart = getMonoTime()
  var prepared = Groth16Bls12381Prover.prepare(circuit, keys.provingKey)
  let prepareColdMs = elapsedMs(coldStart)

  # ---- warm prepare samples ----
  var prepareSamples: seq[float] = @[]
  for _ in 0 ..< warmup:
    # Release the previous handle so the native prepared-key cap (8) is never
    # the reason a decode fails.
    Groth16Bls12381Prover.release(prepared)
    prepared = Groth16Bls12381Prover.prepare(circuit, keys.provingKey)
  for _ in 0 ..< runs:
    Groth16Bls12381Prover.release(prepared)
    let start = getMonoTime()
    prepared = Groth16Bls12381Prover.prepare(circuit, keys.provingKey)
    prepareSamples.add(elapsedMs(start))

  # ---- canonical prove (checked decode on every call) + verify ----
  var proveCanonicalSamples: seq[float] = @[]
  var verifyCanonicalSamples: seq[float] = @[]
  var canonicalProof: array[Groth16Bls12381ProofLen, byte]
  var allCanonicalVerified = true
  for iteration in 0 ..< (warmup + runs):
    let start = getMonoTime()
    let proof = Groth16Bls12381Prover.prove(
      circuit, keys.provingKey, inputs, witness
    )
    let proveMs = elapsedMs(start)
    let verifyStart = getMonoTime()
    let verified = Groth16Bls12381.verify(keys.verifyingKey, proof, inputs)
    let verifyMs = elapsedMs(verifyStart)
    allCanonicalVerified = allCanonicalVerified and verified
    canonicalProof = proof
    if iteration >= warmup:
      proveCanonicalSamples.add(proveMs)
      verifyCanonicalSamples.add(verifyMs)

  # ---- prepared prove (decode removed) + verify ----
  var provePreparedSamples: seq[float] = @[]
  var verifyPreparedSamples: seq[float] = @[]
  var preparedProof: array[Groth16Bls12381ProofLen, byte]
  var allPreparedVerified = true
  for iteration in 0 ..< (warmup + runs):
    let start = getMonoTime()
    let proof = Groth16Bls12381Prover.prove(prepared, circuit, inputs, witness)
    let proveMs = elapsedMs(start)
    let verifyStart = getMonoTime()
    let verified = Groth16Bls12381.verify(keys.verifyingKey, proof, inputs)
    let verifyMs = elapsedMs(verifyStart)
    allPreparedVerified = allPreparedVerified and verified
    preparedProof = proof
    if iteration >= warmup:
      provePreparedSamples.add(proveMs)
      verifyPreparedSamples.add(verifyMs)

  let proofsMatch = canonicalProof == preparedProof

  # ---- rejection cost: tampered proof / wrong public input ----
  var invalidSamples: seq[float] = @[]
  var wrongPublicSamples: seq[float] = @[]
  var invalidRejected = true
  var wrongPublicRejected = true
  for _ in 0 ..< runs:
    var tampered = canonicalProof
    tampered[tampered.high] = tampered[tampered.high] xor 1
    let invalidStart = getMonoTime()
    var rejected = false
    try:
      rejected = not Groth16Bls12381.verify(keys.verifyingKey, tampered, inputs)
    except ValueError:
      rejected = true
    invalidSamples.add(elapsedMs(invalidStart))
    invalidRejected = invalidRejected and rejected

    var wrongInputs = [inputs[0]]
    wrongInputs[0] = fr(9999)
    let wrongStart = getMonoTime()
    var wrongRejected = false
    try:
      wrongRejected = not Groth16Bls12381.verify(
        keys.verifyingKey, canonicalProof, wrongInputs
      )
    except ValueError:
      wrongRejected = true
    wrongPublicSamples.add(elapsedMs(wrongStart))
    wrongPublicRejected = wrongPublicRejected and wrongRejected

  Groth16Bls12381Prover.release(prepared)
  Groth16Bls12381Prover.clearWitness(witness)

  setupSamples.sort()
  prepareSamples.sort()
  proveCanonicalSamples.sort()
  verifyCanonicalSamples.sort()
  provePreparedSamples.sort()
  verifyPreparedSamples.sort()
  invalidSamples.sort()
  wrongPublicSamples.sort()

  echo "{\"kind\":\"result\",\"runtime\":\"nim\",\"air\":\"RCCIRB2/H3/prf\",",
    "\"runs\":", runs, ",\"warmup\":", warmup,
    ",\"setup_runs\":", runs,
    ",\"setup_ms\":", percentile(setupSamples, 0.5),
    ",\"setup_ms_p50\":", percentile(setupSamples, 0.5),
    ",\"setup_ms_p95\":", percentile(setupSamples, 0.95),
    ",\"prepare_cold_runs\":1,\"prepare_cold_ms\":", prepareColdMs,
    ",\"prepare_ms_p50\":", percentile(prepareSamples, 0.5),
    ",\"prepare_ms_p95\":", percentile(prepareSamples, 0.95),
    ",\"prove_canonical_ms_p50\":", percentile(proveCanonicalSamples, 0.5),
    ",\"prove_canonical_ms_p95\":", percentile(proveCanonicalSamples, 0.95),
    ",\"prove_prepared_ms_p50\":", percentile(provePreparedSamples, 0.5),
    ",\"prove_prepared_ms_p95\":", percentile(provePreparedSamples, 0.95),
    ",\"verify_canonical_ms_p50\":", percentile(verifyCanonicalSamples, 0.5),
    ",\"verify_canonical_ms_p95\":", percentile(verifyCanonicalSamples, 0.95),
    ",\"verify_prepared_ms_p50\":", percentile(verifyPreparedSamples, 0.5),
    ",\"verify_prepared_ms_p95\":", percentile(verifyPreparedSamples, 0.95),
    ",\"prove_ms_p50\":", percentile(proveCanonicalSamples, 0.5),
    ",\"prove_ms_p95\":", percentile(proveCanonicalSamples, 0.95),
    ",\"invalid_proof_rejected\":", invalidRejected,
    ",\"invalid_verify_ms_p50\":", percentile(invalidSamples, 0.5),
    ",\"invalid_verify_ms_p95\":", percentile(invalidSamples, 0.95),
    ",\"wrong_public_rejected\":", wrongPublicRejected,
    ",\"wrong_public_verify_ms_p50\":", percentile(wrongPublicSamples, 0.5),
    ",\"wrong_public_verify_ms_p95\":", percentile(wrongPublicSamples, 0.95),
    ",\"proof_bytes\":", canonicalProof.len,
    ",\"pk_bytes\":", keys.provingKey.len,
    ",\"vk_bytes\":", keys.verifyingKey.len,
    ",\"circuit_bytes\":", circuitBytes,
    ",\"estimated_constraints\":", estimatedConstraints,
    ",\"peak_rss_kib\":", peakRssKiB(),
    ",\"all_canonical_proofs_verify\":", allCanonicalVerified,
    ",\"all_prepared_proofs_verify\":", allPreparedVerified,
    ",\"all_samples_verified\":",
      allCanonicalVerified and allPreparedVerified,
    ",\"proofs_match_canonical_prove\":", proofsMatch,
    "}"

main()
