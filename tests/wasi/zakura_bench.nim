## Shared Native/WASI benchmark witness for the opt-in Zakura/Pasta profile.
##
## This is a measurement witness, not an acceptance gate.  The exact same
## source, fixtures, statements, and security target are compiled for Native
## and wasm32-wasip1; only the JSON `target` tag differs by compile-time
## target.  Output is stdout-only so WASI needs no filesystem preopen.
##
## Compile-time defines:
##   -d:rustcryptoZakura
##   -d:zakuraBenchRuns=20     (default 20; must be >= 20)
##   -d:zakuraBenchWarmup=2    (default 2; must be >= 2)
## Runtime environment overrides `ZAKURA_BENCH_RUNS` and
## `ZAKURA_BENCH_WARMUP` are also accepted (used by the WASI script because
## ci/test_wasi.sh --nim-define currently accepts define names without values).
## Both effective values are still required to be >= 20 and >= 2.
##
## Percentiles use the nearest-rank method over sorted samples:
##   rank = ceil(pct * n / 100), index = max(0, min(n - 1, rank - 1)).
## Times are milliseconds from CLOCK_MONOTONIC.  Proofs are verified on every
## measured sample.  The tampered-proof rejection cost flips the final byte of
## the last valid proof and requires `verify` to return false without raising.
## Witness contents and private inputs are never logged.

import std/[algorithm, monotimes, os, strutils]
import rustcrypto/algorithm/sha256
import rustcrypto/algorithm/zakura

const
  ZakuraBenchRuns {.intdefine.} = 20
  ZakuraBenchWarmup {.intdefine.} = 2
  BenchSchema = "zakura-bench-122-v1"
  BenchTarget =
    when defined(rustcryptoWasi) or defined(wasi):
      "wasi"
    else:
      "native"
  SecurityModel = "classical-128-bit target; transparent Pasta IPA; not post-quantum; experimental"
  Scheme = "zakura-vesta-ipa"
  CurveField = "vesta-fp/pasta-fp"

proc fail(message: string) {.noreturn.} =
  echo "ZAKURA_BENCH_ERROR ", message
  quit(1)

proc nowNs(): int64 {.inline.} =
  getMonoTime().ticks

proc elapsedMs(startNs: int64): float64 {.inline.} =
  float64(nowNs() - startNs) / 1_000_000.0

proc percentile(samples: openArray[float64], pct: int): float64 =
  ## Nearest-rank percentile over sorted samples (see module comment).
  doAssert samples.len > 0
  doAssert pct >= 1 and pct <= 100
  var sorted = @samples
  sorted.sort()
  var rank = (pct * sorted.len + 99) div 100
  if rank < 1:
    rank = 1
  var index = rank - 1
  if index >= sorted.len:
    index = sorted.len - 1
  sorted[index]

proc minOf(samples: openArray[float64]): float64 =
  doAssert samples.len > 0
  result = samples[0]
  for value in samples:
    if value < result:
      result = value

proc maxOf(samples: openArray[float64]): float64 =
  doAssert samples.len > 0
  result = samples[0]
  for value in samples:
    if value > result:
      result = value

proc ms3(value: float64): string =
  formatFloat(value, ffDecimal, 3)

type
  Measurement = object
    circuit: string
    circuitId: uint32
    circuitVersion: uint32
    k: uint32
    statement: string
    witnessBytes: int
    instanceColumns: uint32
    instanceValues: uint32
    prepareMs: float64
    proveP50Ms: float64
    proveP95Ms: float64
    proveMinMs: float64
    proveMaxMs: float64
    verifyP50Ms: float64
    verifyP95Ms: float64
    verifyMinMs: float64
    verifyMaxMs: float64
    invalidVerifyP50Ms: float64
    invalidVerifyP95Ms: float64
    proofBytes: int
    publicInstancesBytes: int
    paramsArtifactBytes: int
    paramsDigest: ZakuraDigest
    vkDigest: ZakuraDigest
    pkDigest: ZakuraDigest

proc effectiveCount(name: string, compiled: int): int =
  let raw = getEnv(name)
  if raw.len == 0:
    return compiled
  try:
    result = parseInt(raw)
  except ValueError:
    fail(name & " must be an integer (got '" & raw & "')")

proc measure(
    circuit: string,
    circuitId: ZakuraCircuit,
    k: uint32,
    statement: string,
    witness: openArray[byte],
    instances: ZakuraInstances,
    runs: int,
    warmup: int,
): Measurement =
  let info = Zakura.circuitInfo(circuitId)

  # Cold prepare: fresh process/handle deterministic key generation.  The
  # first circuit in the process (and the first use of each k) has no
  # process-local params cache entry.
  let prepareStart = nowNs()
  let keys = Zakura.prepare(circuitId, k)
  let prepareMs = elapsedMs(prepareStart)

  try:
    if keys.paramsDigest() != Zakura.paramsDigest(k):
      fail(circuit & ": params digest differs between handle and k APIs")
    let paramsDigest = keys.paramsDigest()
    let vkDigest = keys.vkDigest()
    let pkDigest = keys.pkDigest()
    let paramsArtifactBytes = Zakura.paramsArtifact(k).len
    if ($paramsDigest).len != 64 or ($vkDigest).len != 64 or ($pkDigest).len != 64:
      fail(circuit & ": unexpected digest length")

    # Warmup proofs/verifiers before sampling.
    var lastProof = ZakuraProof(bytes: newSeq[byte](0))
    for _ in 0 ..< warmup:
      let proof = Zakura.prove(keys, witness, instances)
      if proof.bytes.len == 0:
        fail(circuit & ": empty warmup proof")
      if not Zakura.verify(keys, proof, instances):
        fail(circuit & ": warmup verify returned false")
      if not Zakura.verifyPinned(keys, vkDigest, proof, instances):
        fail(circuit & ": warmup verifyPinned returned false")
      lastProof = proof

    var proveTimes = newSeq[float64](runs)
    var verifyTimes = newSeq[float64](runs)
    var proofBytes = 0
    for index in 0 ..< runs:
      let proveStart = nowNs()
      let proof = Zakura.prove(keys, witness, instances)
      proveTimes[index] = elapsedMs(proveStart)
      if proof.bytes.len == 0:
        fail(circuit & ": empty proof")
      proofBytes = proof.bytes.len
      lastProof = proof

      let verifyStart = nowNs()
      let ok = Zakura.verify(keys, proof, instances)
      verifyTimes[index] = elapsedMs(verifyStart)
      if not ok:
        fail(circuit & ": verify returned false for valid proof")

    # Tampered proof rejection cost.  Require verify to return false (not
    # raise and not accept).
    if lastProof.bytes.len == 0:
      fail(circuit & ": no proof available for tamper check")
    var tamperedBytes = lastProof.bytes
    tamperedBytes[^1] = tamperedBytes[^1] xor 1'u8
    let tampered = ZakuraProof(bytes: tamperedBytes)
    var invalidTimes = newSeq[float64](runs)
    for index in 0 ..< runs:
      let invalidStart = nowNs()
      var rejected = false
      try:
        rejected = not Zakura.verify(keys, tampered, instances)
      except ZakuraError as error:
        fail(circuit & ": tampered verify raised instead of returning false: " & error.msg)
      invalidTimes[index] = elapsedMs(invalidStart)
      if not rejected:
        fail(circuit & ": tampered proof verified as valid")

    result = Measurement(
      circuit: circuit,
      circuitId: uint32(ord(circuitId)),
      circuitVersion: info.circuitVersion,
      k: k,
      statement: statement,
      witnessBytes: witness.len,
      instanceColumns: info.instanceColumns,
      instanceValues: info.instanceValues,
      prepareMs: prepareMs,
      proveP50Ms: percentile(proveTimes, 50),
      proveP95Ms: percentile(proveTimes, 95),
      proveMinMs: minOf(proveTimes),
      proveMaxMs: maxOf(proveTimes),
      verifyP50Ms: percentile(verifyTimes, 50),
      verifyP95Ms: percentile(verifyTimes, 95),
      verifyMinMs: minOf(verifyTimes),
      verifyMaxMs: maxOf(verifyTimes),
      invalidVerifyP50Ms: percentile(invalidTimes, 50),
      invalidVerifyP95Ms: percentile(invalidTimes, 95),
      proofBytes: proofBytes,
      publicInstancesBytes: instances.bytes.len,
      paramsArtifactBytes: paramsArtifactBytes,
      paramsDigest: paramsDigest,
      vkDigest: vkDigest,
      pkDigest: pkDigest,
    )
  finally:
    keys.release()

proc toJsonLine(m: Measurement, runs, warmup: int): string =
  ## One JSON object per circuit.  `params_artifact_bytes` is the strict
  ## wrapper RCZKURPS artifact size for the same k; params are also identified
  ## by params_digest.
  "{\"schema\":\"" & BenchSchema & "\"" &
    ",\"record\":\"circuit\"" &
    ",\"target\":\"" & BenchTarget & "\"" &
    ",\"scheme\":\"" & Scheme & "\"" &
    ",\"curve_field\":\"" & CurveField & "\"" &
    ",\"profile_id\":1" &
    ",\"security_target_bits\":128" &
    ",\"security_model\":\"" & SecurityModel & "\"" &
    ",\"full_zk\":true" &
    ",\"circuit\":\"" & m.circuit & "\"" &
    ",\"circuit_id\":" & $m.circuitId &
    ",\"circuit_version\":" & $m.circuitVersion &
    ",\"k\":" & $m.k &
    ",\"domain_rows\":" & $(1 shl int(m.k)) &
    ",\"statement\":\"" & m.statement & "\"" &
    ",\"witness_bytes\":" & $m.witnessBytes &
    ",\"instance_columns\":" & $m.instanceColumns &
    ",\"instance_values\":" & $m.instanceValues &
    ",\"warmup\":" & $warmup &
    ",\"runs\":" & $runs &
    ",\"prepare_ms\":" & ms3(m.prepareMs) &
    ",\"prove_p50_ms\":" & ms3(m.proveP50Ms) &
    ",\"prove_p95_ms\":" & ms3(m.proveP95Ms) &
    ",\"prove_min_ms\":" & ms3(m.proveMinMs) &
    ",\"prove_max_ms\":" & ms3(m.proveMaxMs) &
    ",\"verify_p50_ms\":" & ms3(m.verifyP50Ms) &
    ",\"verify_p95_ms\":" & ms3(m.verifyP95Ms) &
    ",\"verify_min_ms\":" & ms3(m.verifyMinMs) &
    ",\"verify_max_ms\":" & ms3(m.verifyMaxMs) &
    ",\"invalid_proof_runs\":" & $runs &
    ",\"invalid_proof_verify_p50_ms\":" & ms3(m.invalidVerifyP50Ms) &
    ",\"invalid_proof_verify_p95_ms\":" & ms3(m.invalidVerifyP95Ms) &
    ",\"invalid_proof_rejected\":true" &
    ",\"proof_bytes\":" & $m.proofBytes &
    ",\"public_instances_bytes\":" & $m.publicInstancesBytes &
    ",\"params_artifact_bytes\":" & $m.paramsArtifactBytes &
    ",\"params_digest\":\"" & $m.paramsDigest & "\"" &
    ",\"vk_digest\":\"" & $m.vkDigest & "\"" &
    ",\"pk_digest\":\"" & $m.pkDigest & "\"}"

proc main() =
  let runs = effectiveCount("ZAKURA_BENCH_RUNS", ZakuraBenchRuns)
  let warmup = effectiveCount("ZAKURA_BENCH_WARMUP", ZakuraBenchWarmup)
  if runs < 20:
    fail("zakuraBenchRuns must be >= 20 for evidence (got " & $runs & ")")
  if warmup < 2:
    fail("zakuraBenchWarmup must be >= 2 for evidence (got " & $warmup & ")")

  # Keep the shared sha256 FFI root linked and verified in both targets.
  if sha256Hex("abc") !=
      "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad":
    fail("sha256 KAT mismatch")

  var results: seq[Measurement] = @[]

  # 1) cubic k=8 (full ZK representative statement)
  let cubicX = Zakura.u64ToField(3'u64)
  let cubicOutput = Zakura.cubicOutput(cubicX)
  let cubicInstances = Zakura.encodeInstances(zcCubic, 8, [cubicOutput])
  let cubicWitness = Zakura.fieldWitness(cubicX)
  results.add measure(
    "cubic",
    zcCubic,
    8'u32,
    "private cubic input x satisfies public y = x^3 + x + 5 over Pasta Fp",
    cubicWitness,
    cubicInstances,
    runs,
    warmup,
  )

  # 2) poseidon-preimage k=8
  let preimageFirst = Zakura.u64ToField(7'u64)
  let preimageSecond = Zakura.u64ToField(11'u64)
  let preimageDigest =
    Zakura.poseidonPreimageDigest([preimageFirst, preimageSecond])
  let preimageInstances =
    Zakura.encodeInstances(zcPoseidonPreimage, 8, [preimageDigest])
  let preimageWitness =
    Zakura.preimageWitness(preimageFirst, preimageSecond)
  results.add measure(
    "poseidon-preimage",
    zcPoseidonPreimage,
    8'u32,
    "private two-field Poseidon preimage matches public Pasta Fp digest",
    preimageWitness,
    preimageInstances,
    runs,
    warmup,
  )

  # 3) range-u64 k=8
  let amount = 1_234_567_890'u64
  let rangeField = Zakura.u64ToField(amount)
  let rangeInstances = Zakura.encodeInstances(zcRangeU64, 8, [rangeField])
  let rangeWitness = Zakura.u64Witness(amount)
  results.add measure(
    "range-u64",
    zcRangeU64,
    8'u32,
    "private u64 amount is range-constrained and matches public Fp value",
    rangeWitness,
    rangeInstances,
    runs,
    warmup,
  )

  # 4) value-conservation k=9 (2-in/2-out, 10 + 20 = 5 + 25)
  var valueWitness = newSeq[byte](32)
  var offset = 0
  for value in [10'u64, 20'u64, 5'u64, 25'u64]:
    let encoded = Zakura.u64Witness(value)
    for index in 0 ..< encoded.len:
      valueWitness[offset + index] = encoded[index]
    offset += encoded.len
  let valueInstances = Zakura.encodeInstances(
    zcValueConservation,
    9,
    [Zakura.u64ToField(30'u64), Zakura.u64ToField(0x5a4b3c2d'u64)],
  )
  results.add measure(
    "value-conservation",
    zcValueConservation,
    9'u32,
    "private 2-in/2-out u64 values satisfy conservation and public sum",
    valueWitness,
    valueInstances,
    runs,
    warmup,
  )

  if results.len != 4:
    fail("expected 4 benchmark cases")

  echo "circuit\tk\tprepare_ms\tprove_p50_ms\tprove_p95_ms\tverify_p50_ms\tverify_p95_ms\tproof_bytes\tpublic_bytes\tinvalid_p50_ms"
  for item in results:
    echo item.circuit, "\t", $item.k, "\t", ms3(item.prepareMs), "\t",
      ms3(item.proveP50Ms), "\t", ms3(item.proveP95Ms), "\t",
      ms3(item.verifyP50Ms), "\t", ms3(item.verifyP95Ms), "\t",
      $item.proofBytes, "\t", $item.publicInstancesBytes, "\t",
      ms3(item.invalidVerifyP50Ms)
  for item in results:
    echo "ZAKURA_BENCH_JSON ", item.toJsonLine(runs, warmup)
  echo "WASI_TESTS_EXECUTED 1"
  echo "WASI_TESTS_FAILED 0"

main()
