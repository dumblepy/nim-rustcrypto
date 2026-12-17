## Shared Native/WASI benchmark driver for the two consumer-owned Pasta/IPA
## migration circuits:
##   * `0x2_1001` version 1 single (k=8, witness 32 B canonical BE Fp, [1] public, 1 row)
##   * `0x2_1002` version 2 multi common statement (k=10, witness 32 B canonical
##     BE Fp s, [2,2] public, 256 rows b=2a, progression 0..254, 16-bit range on a)
##
## The same source is compiled for Native Linux x86_64 and wasm32-wasip1 and
## run under the pinned Wasmer.  Public fixture instances and vk/params digest
## pins are embedded with `staticRead`; the deterministic synthetic witnesses
## (`x=42`, `start=1`) are constructed in memory only and are never written to
## disk or logged.  The existing consumer-owned staticlib is linked through
## the example-local manifest resolver.
##
## Environment:
##   `HALO2_KZG_BENCH_RUNS`   measured runs per profile (default 20, must be >= 20)
##   `HALO2_KZG_BENCH_WARMUP` warmup iterations (default 2, must be >= 2)
##
## Each profile measures:
##   * first fresh-handle prepare (process/cache cold for that profile) and two
##     further fresh-handle prepares of the same k (params cache hit), with
##     deterministic keygen still running for every handle,
##   * warmup >= 2 and runs >= 20 prove/verify/verifyPinned samples (every proof
##     verified both ways; every measured proof checked for length/magic),
##   * tampered-proof verify rejection measured for every run plus a pinned
##     tampered rejection check,
##   * nearest-rank p50/p95 (same formula as external_bench.nim),
##   * proof/public/params artifact bytes, VK/params/PK digests, and on
##     wasm32 sampled guest linear-memory pages with the benchmark-only
##     `__builtin_wasm_memory_size(0)` hook.  Output is stdout-only.
##
## Native is run with RAYON_NUM_THREADS=1 by the script; WASI is serial.

import std/[algorithm, monotimes, os, strutils]

import ./halo2_kzg_migration_link
import ./halo2_kzg_single
import ./halo2_kzg_multi

const
  BenchRuns {.intdefine.} = 20
  BenchWarmup {.intdefine.} = 2
  BenchSchema = "halo2-kzg-migration-bench-v2"
  BenchTarget =
    when defined(rustcryptoWasi) or defined(wasi):
      "wasi"
    else:
      "native"
  SecurityModel =
    "classical-128-bit target; transparent Pasta IPA; not post-quantum; experimental/unaudited"
  Scheme = "zakura-vesta-ipa"
  FixtureRevision = "halo2-kzg-migration-pasta-ipa-fixtures-v2"
  FixtureDir = currentSourcePath.parentDir / "../../../tests/fixtures/halo2_kzg_migration"
  Implementation = "halo2-kzg-migration-pasta-ipa"
  CurveField = "vesta-fp/pasta-fp"
  SecurityParameters =
    "transparent Pasta IPA over Pasta/Vesta Fp; classical 128-bit target; " &
    "no trusted setup/SRS; 128-bit target is a design target, not a verified guarantee"
  MeasurementBoundary =
    "typed consumer Nim API boundary: Halo2KzgSingle/Halo2KzgMulti prepare/prove/verify/verifyPinned; " &
    "same Nim release flags, percentile formula, wait4 RSS helper and JSONL schema as the FRI benchmark; " &
    "one fresh process per profile and target"
  ProcessIsolation =
    "one fresh process per profile and target; the first fresh-handle prepare for each profile is " &
    "process-cold and misses the params cache; warm prepares are later fresh handles in the same process"
  DescriptorUnavailableReason =
    "Pasta IPA circuit identity uses circuit_digest plus VK/params digests; there is no Plonky3 descriptor manifest"
  SetupUnavailableReason =
    "IPA params initialization and deterministic keygen are combined in prepare_ms; no separate public setup timing boundary"
  KeygenUnavailableReason =
    "deterministic keygen is included in each fresh-handle prepare_ms; the public API does not expose a separate keygen-only call"
  VkUnavailableReason =
    "upstream zakura-halo2-proofs 4.0.0 exposes no canonical VK wire format; prepared keys are process-local handles"
  PkUnavailableReason =
    "upstream zakura-halo2-proofs 4.0.0 exposes no canonical PK wire format; prepared keys are process-local handles"
  SrsUnavailableReason =
    "transparent Pasta IPA has no trusted setup or SRS artifact"
  DoubleReleaseNaReason = "not-applicable"

  SingleInstances = staticRead(FixtureDir / "single_v1.instances")
  SingleVkDigest = staticRead(FixtureDir / "single_v1.vk_digest")
  SingleParamsDigest = staticRead(FixtureDir / "single_v1.params_digest")
  MultiInstances = staticRead(FixtureDir / "multi_v2.instances")
  MultiVkDigest = staticRead(FixtureDir / "multi_v2.vk_digest")
  MultiParamsDigest = staticRead(FixtureDir / "multi_v2.params_digest")
  ManifestJson = staticRead(FixtureDir / "manifest.json")

  SingleCircuitDigest =
    "a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1"
  MultiCircuitDigest =
    "9972b56b2a9939f1b8847483a682450a03b50badd63c8d4f10fe2b01dbca8eb2"

  SingleStatement =
    "k=8 witness x=42 (canonical Fp), public instance column 0 = [42], one constrained advice cell equal to instance 0"
  MultiStatement =
    "k=10 witness s=1 (canonical Fp), 256 rows a[r]=s+r and b[r]=2*a[r], progression a[r+1]=a[r]+1 rows 0..254 no wrap, all rows a[r] 16-bit unsigned via 16 boolean bits + recomposition, public instance columns [1,2] and [2,4]"

  FieldLen = 32
  WarmPrepareSamples = 2
  BenchCacheBasis =
    "first fresh-handle prepare for each profile in this process misses the params cache; " &
    "the next two fresh-handle prepares of the same k hit the params cache; " &
    "deterministic keygen still runs for every fresh handle"
  CircuitMetadataNote =
    "rows is the pinned statement row count from the fixture manifest/circuit source " &
    "(single: 1 constrained advice cell; multi v2: 256 constrained rows with b=2a, " &
    "progression rows 0..254, and 16-bit range via 16 boolean bit columns + recomposition), " &
    "domain_rows=2^k; per-gate/constraint counts are not exposed by the Nim public bindings"

proc fail(message: string) {.noreturn.} =
  echo "HALO2_KZG_BENCH_ERROR ", message
  quit(1)

proc nowNs(): int64 {.inline.} =
  getMonoTime().ticks

proc elapsedMs(startNs: int64): float64 {.inline.} =
  float64(nowNs() - startNs) / 1_000_000.0

proc percentile(samples: openArray[float64], pct: int): float64 =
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

proc meanOf(samples: openArray[float64]): float64 =
  doAssert samples.len > 0
  var total = 0.0
  for value in samples:
    total += value
  total / float64(samples.len)

proc ms3(value: float64): string =
  if value != value or value < 0.0 or value > 1.0e300:
    fail("non-finite or negative timing value")
  formatFloat(value, ffDecimal, 3)

proc boolStr(value: bool): string =
  if value: "true" else: "false"

proc hex(bytes: openArray[byte]): string =
  const digits = "0123456789abcdef"
  result = newStringOfCap(bytes.len * 2)
  for value in bytes:
    result.add digits[int(value shr 4)]
    result.add digits[int(value and 0x0f'u8)]

proc embeddedBytes(data: string): seq[byte] =
  result = newSeq[byte](data.len)
  if data.len > 0:
    copyMem(addr result[0], unsafeAddr data[0], data.len)

proc stripped(s: string): string = s.strip()

proc startsWithMagic(bytes: seq[byte], magic: string): bool =
  if bytes.len < magic.len:
    return false
  for index in 0 ..< magic.len:
    if bytes[index] != byte(ord(magic[index])):
      return false
  true

proc wasmMemoryPages(): uint32 {.inline.} =
  when defined(wasm32):
    var pages: uint32
    {.emit: [pages, " = (unsigned int)__builtin_wasm_memory_size(0);"].}
    pages
  else:
    0'u32

proc sampleLinearMemory(maxPages: var uint32) {.inline.} =
  when defined(wasm32):
    let pages = wasmMemoryPages()
    if pages > maxPages:
      maxPages = pages

proc linearPagesJson(pages: uint32, sampled: bool): string =
  when defined(wasm32):
    if sampled: $pages else: "null"
  else:
    discard pages
    discard sampled
    "null"

proc linearBytesJson(pages: uint32, sampled: bool): string =
  when defined(wasm32):
    if sampled: $(uint64(pages) * 65536'u64) else: "null"
  else:
    discard pages
    discard sampled
    "null"

proc linearScopeText(): string =
  when defined(wasm32):
    "sampled after prepare/warmup/prove/verify/invalid-verify via " &
    "__builtin_wasm_memory_size(0) in the benchmark source; capacity=pages*65536; " &
    "sampled capacity, not allocator usage, growth is grow-only"
  else:
    "not-applicable: Native host process has no Wasm linear memory"

# Existing core C ABI roots present in the self-contained consumer staticlib.
# Only digest and params-artifact sizing calls are needed; no new product ABI
# or core archive is linked.
proc coreParamsArtifactRaw(k: uint32, outBytes: ptr uint8, outCap: csize_t,
  outLen: ptr csize_t): cint {.cdecl, importc: "rustcrypto_zakura_params_artifact".}

proc coreHandleDigestRaw(handle: uint64, kind: uint32, outBytes: ptr uint8,
  outCap: csize_t, outLen: ptr csize_t): cint {.
  cdecl, importc: "rustcrypto_zakura_handle_digest".}

proc bytesPtr(bytes: seq[byte]): ptr uint8 =
  if bytes.len == 0: nil else: unsafeAddr bytes[0]

proc handleDigestBytes(handle: uint64, kind: uint32): seq[byte] =
  var length: csize_t
  let sized = coreHandleDigestRaw(handle, kind, nil, 0, addr length)
  if sized notin [0.cint, 1.cint]:
    fail("handle digest sizing failed: " & $sized)
  result = newSeq[byte](int(length))
  let status = coreHandleDigestRaw(
    handle, kind, bytesPtr(result), csize_t(result.len), addr length)
  if status != 0:
    fail("handle digest failed: " & $status)
  result.setLen(int(length))

proc paramsArtifactLength(k: uint32): int =
  var length: csize_t
  let sized = coreParamsArtifactRaw(k, nil, 0, addr length)
  if sized notin [0.cint, 1.cint] or length == 0:
    fail("params artifact sizing failed: " & $sized)
  result = int(length)

proc expectedParamsArtifactBytes(k: uint32): int =
  64 + 4 + (((1 shl int(k)) * 2) + 2) * 32

proc syntheticWitness(value: byte): seq[byte] =
  ## Deterministic test-only synthetic witness: canonical 32-byte big-endian
  ## Fp with `value` in the last byte and zeros elsewhere.  Never written or
  ## logged.
  result = newSeq[byte](FieldLen)
  result[FieldLen - 1] = value

proc publicFieldBytes(value: byte): seq[byte] =
  ## Canonical 32-byte big-endian Fp public value with a small integer value.
  result = newSeq[byte](FieldLen)
  result[FieldLen - 1] = value

proc independentSingleInstances(): seq[byte] =
  ## Independently built expected public from the fixed statement [42], not
  ## read from a proof or accepted from embedded fixture metadata alone.
  Halo2KzgSingle.encodeInstances(publicFieldBytes(42'u8), Halo2KzgSingleK)

proc independentMultiInstances(): seq[byte] =
  ## Independently built expected public from the fixed statement values
  ## [1,2,2,4] (two columns x two values), not read from the proof.
  var values: seq[byte] = @[]
  for value in [1'u8, 2'u8, 2'u8, 4'u8]:
    values.add publicFieldBytes(value)
  Halo2KzgMulti.encodeInstances(values, Halo2KzgMultiK)

# ---------------------------------------------------------------------------
# Profile operation adapters (reusing the existing Nim wrapper surface)
# ---------------------------------------------------------------------------

proc singlePrepare(k: uint32): uint64 =
  var prepared = Halo2KzgSingle.prepare(k)
  prepared.handle

proc singleProve(handle: uint64, witness, instances: seq[byte]): seq[byte] =
  Halo2KzgSingle.prove(Halo2KzgSinglePrepared(handle: handle),
    witness, instances)

proc singleVerify(handle: uint64, proof, instances: seq[byte]): bool =
  Halo2KzgSingle.verify(Halo2KzgSinglePrepared(handle: handle),
    proof, instances)

proc singleVerifyPinned(handle: uint64, vkDigest, proof,
    instances: seq[byte]): bool =
  Halo2KzgSingle.verifyPinned(Halo2KzgSinglePrepared(handle: handle),
    vkDigest, proof, instances)

proc singleRelease(handle: uint64): cint =
  Halo2KzgSingle.releaseStatus(handle)

proc multiPrepare(k: uint32): uint64 =
  var prepared = Halo2KzgMulti.prepare(k)
  prepared.handle

proc multiProve(handle: uint64, witness, instances: seq[byte]): seq[byte] =
  Halo2KzgMulti.prove(Halo2KzgMultiPrepared(handle: handle),
    witness, instances)

proc multiVerify(handle: uint64, proof, instances: seq[byte]): bool =
  Halo2KzgMulti.verify(Halo2KzgMultiPrepared(handle: handle),
    proof, instances)

proc multiVerifyPinned(handle: uint64, vkDigest, proof,
    instances: seq[byte]): bool =
  Halo2KzgMulti.verifyPinned(Halo2KzgMultiPrepared(handle: handle),
    vkDigest, proof, instances)

proc multiRelease(handle: uint64): cint =
  Halo2KzgMulti.releaseStatus(handle)

type
  PrepareFn = proc(k: uint32): uint64
  ProveFn = proc(handle: uint64, witness, instances: seq[byte]): seq[byte]
  VerifyFn = proc(handle: uint64, proof, instances: seq[byte]): bool
  VerifyPinnedFn = proc(handle: uint64, vkDigest, proof,
    instances: seq[byte]): bool
  ReleaseFn = proc(handle: uint64): cint

  MigrationMeasurement = object
    circuit: string
    circuitId: uint32
    circuitVersion: uint32
    k: uint32
    rows: int
    circuitDigest: string
    statement: string
    instanceShape: string
    witnessBytes: int
    instanceColumns: int
    publicValues: int
    prepareMs: float64
    prepareScope: string
    prepareParamsCacheState: string
    prepareProcessCold: bool
    prepareWarmMeanMs: float64
    prepareWarmMinMs: float64
    prepareWarmMaxMs: float64
    proveP50Ms: float64
    proveP95Ms: float64
    proveMinMs: float64
    proveMaxMs: float64
    verifyP50Ms: float64
    verifyP95Ms: float64
    verifyMinMs: float64
    verifyMaxMs: float64
    verifyPinnedP50Ms: float64
    verifyPinnedP95Ms: float64
    verifyPinnedMinMs: float64
    verifyPinnedMaxMs: float64
    invalidVerifyP50Ms: float64
    invalidVerifyP95Ms: float64
    invalidVerifyMinMs: float64
    invalidVerifyMaxMs: float64
    invalidRejectedCount: int
    invalidFalseCount: int
    invalidExceptionCount: int
    proofBytes: int
    proofMinBytes: int
    proofMaxBytes: int
    publicInstancesBytes: int
    paramsArtifactBytes: int
    paramsDigest: string
    vkDigest: string
    pkDigest: string
    maxLinearPages: uint32
    linearSampled: bool

proc checkHandleDigests(
    circuit: string,
    handle: uint64,
    expectedVkDigest: string,
    expectedParamsDigest: string,
    paramsDigestOut, vkDigestOut, pkDigestOut: var string) =
  let paramsDigest = handleDigestBytes(handle, 0'u32)
  let vkDigest = handleDigestBytes(handle, 1'u32)
  let pkDigest = handleDigestBytes(handle, 2'u32)
  paramsDigestOut = hex(paramsDigest)
  vkDigestOut = hex(vkDigest)
  pkDigestOut = hex(pkDigest)
  if paramsDigestOut != stripped(expectedParamsDigest):
    fail(circuit & ": params digest does not match checked-in fixture pin")
  if vkDigestOut != stripped(expectedVkDigest):
    fail(circuit & ": vk digest does not match checked-in fixture pin")
  if paramsDigestOut.len != 64 or vkDigestOut.len != 64 or pkDigestOut.len != 64:
    fail(circuit & ": unexpected digest length")

proc measureProfile(
    circuit: string,
    circuitId: uint32,
    circuitVersion: uint32,
    k: uint32,
    rows: int,
    circuitDigest: string,
    statement: string,
    instanceShape: string,
    witness: seq[byte],
    instances: seq[byte],
    expectedVkDigest: string,
    expectedParamsDigest: string,
    expectedProofBytes: int,
    expectedInstancesBytes: int,
    prepareFn: PrepareFn,
    proveFn: ProveFn,
    verifyFn: VerifyFn,
    verifyPinnedFn: VerifyPinnedFn,
    releaseFn: ReleaseFn,
    runs: int,
    warmup: int,
    prepareScope: string,
    prepareProcessCold: bool,
): MigrationMeasurement =
  var maxLinearPages: uint32 = 0
  if witness.len != FieldLen:
    fail(circuit & ": unexpected witness length")
  if instances.len != expectedInstancesBytes:
    fail(circuit & ": embedded fixture instances length mismatch")
  if not startsWithMagic(instances, "RCZKURIN"):
    fail(circuit & ": embedded fixture instances RCZKURIN magic missing")
  if stripped(expectedVkDigest).len != 64 or
      stripped(expectedParamsDigest).len != 64:
    fail(circuit & ": fixture digest pin length mismatch")

  var coldHandle = 0'u64
  var handle = 0'u64
  var handleReleased = false
  try:
    let coldStart = nowNs()
    coldHandle = prepareFn(k)
    let coldMs = elapsedMs(coldStart)
    sampleLinearMemory(maxLinearPages)
    if coldHandle == 0:
      fail(circuit & ": cold prepare returned zero handle")
    var coldParamsDigest = ""
    var coldVkDigest = ""
    var coldPkDigest = ""
    checkHandleDigests(circuit, coldHandle, expectedVkDigest,
      expectedParamsDigest, coldParamsDigest, coldVkDigest, coldPkDigest)

    var warmPrepareTimes = newSeq[float64](WarmPrepareSamples)
    var warmHandles = newSeq[uint64](WarmPrepareSamples)
    for index in 0 ..< WarmPrepareSamples:
      let warmStart = nowNs()
      warmHandles[index] = prepareFn(k)
      warmPrepareTimes[index] = elapsedMs(warmStart)
      sampleLinearMemory(maxLinearPages)
      if warmHandles[index] == 0:
        fail(circuit & ": warm prepare returned zero handle")
      var warmParamsDigest = ""
      var warmVkDigest = ""
      var warmPkDigest = ""
      checkHandleDigests(circuit, warmHandles[index], expectedVkDigest,
        expectedParamsDigest, warmParamsDigest, warmVkDigest, warmPkDigest)
      if warmParamsDigest != coldParamsDigest or
          warmVkDigest != coldVkDigest or warmPkDigest != coldPkDigest:
        fail(circuit & ": warm prepare digest differs from cold prepare")
    handle = warmHandles[0]
    for index in 1 ..< WarmPrepareSamples:
      let status = releaseFn(warmHandles[index])
      warmHandles[index] = 0
      if status != 0:
        fail(circuit & ": extra warm handle release failed: " & $status)
    let coldRelease = releaseFn(coldHandle)
    coldHandle = 0
    if coldRelease != 0:
      fail(circuit & ": cold handle release failed: " & $coldRelease)

    let paramsDigest = handleDigestBytes(handle, 0'u32)
    let vkDigest = handleDigestBytes(handle, 1'u32)
    let pkDigest = handleDigestBytes(handle, 2'u32)
    let paramsDigestHex = hex(paramsDigest)
    let vkDigestHex = hex(vkDigest)
    let pkDigestHex = hex(pkDigest)
    if paramsDigestHex != coldParamsDigest or vkDigestHex != coldVkDigest or
        pkDigestHex != coldPkDigest:
      fail(circuit & ": warm handle digest differs from cold prepare")
    let paramsArtifactBytes = paramsArtifactLength(k)
    let expectedArtifactBytes = expectedParamsArtifactBytes(k)
    if paramsArtifactBytes <= 64 or paramsArtifactBytes != expectedArtifactBytes:
      fail(circuit & ": invalid params artifact length " & $paramsArtifactBytes &
        " (expected " & $expectedArtifactBytes & ")")
    sampleLinearMemory(maxLinearPages)

    var lastProof: seq[byte] = @[]
    var proofMinBytes = high(int)
    var proofMaxBytes = 0
    for _ in 0 ..< warmup:
      let proof = proveFn(handle, witness, instances)
      sampleLinearMemory(maxLinearPages)
      if proof.len != expectedProofBytes:
        fail(circuit & ": warmup proof length mismatch")
      if not startsWithMagic(proof, "RCZKURPF"):
        fail(circuit & ": warmup proof RCZKURPF magic missing")
      if proof.len < proofMinBytes:
        proofMinBytes = proof.len
      if proof.len > proofMaxBytes:
        proofMaxBytes = proof.len
      if not verifyFn(handle, proof, instances):
        fail(circuit & ": warmup verify returned false")
      sampleLinearMemory(maxLinearPages)
      if not verifyPinnedFn(handle, vkDigest, proof, instances):
        fail(circuit & ": warmup verifyPinned returned false")
      sampleLinearMemory(maxLinearPages)
      lastProof = proof

    var proveTimes = newSeq[float64](runs)
    var verifyTimes = newSeq[float64](runs)
    var verifyPinnedTimes = newSeq[float64](runs)
    var proofBytes = 0
    for index in 0 ..< runs:
      let proveStart = nowNs()
      let proof = proveFn(handle, witness, instances)
      proveTimes[index] = elapsedMs(proveStart)
      sampleLinearMemory(maxLinearPages)
      if proof.len != expectedProofBytes:
        fail(circuit & ": measured proof length mismatch")
      if not startsWithMagic(proof, "RCZKURPF"):
        fail(circuit & ": measured proof RCZKURPF magic missing")
      if proof.len < proofMinBytes:
        proofMinBytes = proof.len
      if proof.len > proofMaxBytes:
        proofMaxBytes = proof.len
      proofBytes = proof.len
      lastProof = proof

      let verifyStart = nowNs()
      let ok = verifyFn(handle, proof, instances)
      verifyTimes[index] = elapsedMs(verifyStart)
      sampleLinearMemory(maxLinearPages)
      if not ok:
        fail(circuit & ": verify returned false for valid proof")

      let pinnedStart = nowNs()
      let pinnedOk = verifyPinnedFn(handle, vkDigest, proof, instances)
      verifyPinnedTimes[index] = elapsedMs(pinnedStart)
      sampleLinearMemory(maxLinearPages)
      if not pinnedOk:
        fail(circuit & ": verifyPinned returned false for valid proof")

    if lastProof.len == 0:
      fail(circuit & ": no proof available for tamper check")
    var tampered = lastProof
    tampered[^1] = tampered[^1] xor 1'u8
    var invalidTimes = newSeq[float64](runs)
    for index in 0 ..< runs:
      let invalidStart = nowNs()
      var rejected = false
      try:
        rejected = not verifyFn(handle, tampered, instances)
      except CatchableError as error:
        fail(circuit & ": tampered verify raised instead of returning false: " &
          error.msg)
      invalidTimes[index] = elapsedMs(invalidStart)
      sampleLinearMemory(maxLinearPages)
      if not rejected:
        fail(circuit & ": tampered proof verified as valid")
    let invalidRejectedCount = runs
    let invalidFalseCount = runs
    let invalidExceptionCount = 0

    var tamperedPinnedRejected = false
    try:
      tamperedPinnedRejected = not verifyPinnedFn(handle, vkDigest,
        tampered, instances)
    except CatchableError as error:
      fail(circuit & ": tampered verifyPinned raised instead of returning false: " &
        error.msg)
    if not tamperedPinnedRejected:
      fail(circuit & ": tampered proof accepted by verifyPinned")

    if not verifyPinnedFn(handle, vkDigest, lastProof, instances):
      fail(circuit & ": final verifyPinned returned false")
    sampleLinearMemory(maxLinearPages)

    let staleHandle = handle
    let firstRelease = releaseFn(handle)
    if firstRelease != 0:
      fail(circuit & ": release failed: " & $firstRelease)
    handleReleased = true
    handle = 0
    let secondRelease = releaseFn(staleHandle)
    if secondRelease == 0:
      fail(circuit & ": double release unexpectedly succeeded")

    result = MigrationMeasurement(
      circuit: circuit,
      circuitId: circuitId,
      circuitVersion: circuitVersion,
      k: k,
      rows: rows,
      circuitDigest: circuitDigest,
      statement: statement,
      instanceShape: instanceShape,
      witnessBytes: witness.len,
      instanceColumns: instanceShape.count(',') + 1,
      publicValues: 0, # filled by caller in toJsonLine
      prepareMs: coldMs,
      prepareScope: prepareScope,
      prepareParamsCacheState: "miss",
      prepareProcessCold: prepareProcessCold,
      prepareWarmMeanMs: meanOf(warmPrepareTimes),
      prepareWarmMinMs: minOf(warmPrepareTimes),
      prepareWarmMaxMs: maxOf(warmPrepareTimes),
      proveP50Ms: percentile(proveTimes, 50),
      proveP95Ms: percentile(proveTimes, 95),
      proveMinMs: minOf(proveTimes),
      proveMaxMs: maxOf(proveTimes),
      verifyP50Ms: percentile(verifyTimes, 50),
      verifyP95Ms: percentile(verifyTimes, 95),
      verifyMinMs: minOf(verifyTimes),
      verifyMaxMs: maxOf(verifyTimes),
      verifyPinnedP50Ms: percentile(verifyPinnedTimes, 50),
      verifyPinnedP95Ms: percentile(verifyPinnedTimes, 95),
      verifyPinnedMinMs: minOf(verifyPinnedTimes),
      verifyPinnedMaxMs: maxOf(verifyPinnedTimes),
      invalidVerifyP50Ms: percentile(invalidTimes, 50),
      invalidVerifyP95Ms: percentile(invalidTimes, 95),
      invalidVerifyMinMs: minOf(invalidTimes),
      invalidVerifyMaxMs: maxOf(invalidTimes),
      invalidRejectedCount: invalidRejectedCount,
      invalidFalseCount: invalidFalseCount,
      invalidExceptionCount: invalidExceptionCount,
      proofBytes: proofBytes,
      proofMinBytes: proofMinBytes,
      proofMaxBytes: proofMaxBytes,
      publicInstancesBytes: instances.len,
      paramsArtifactBytes: paramsArtifactBytes,
      paramsDigest: paramsDigestHex,
      vkDigest: vkDigestHex,
      pkDigest: pkDigestHex,
      maxLinearPages: maxLinearPages,
      linearSampled: defined(wasm32),
    )
  except:
    if coldHandle != 0:
      discard releaseFn(coldHandle)
    if not handleReleased and handle != 0:
      discard releaseFn(handle)
    raise

proc toJsonLine(m: MigrationMeasurement, publicValues: int,
    runs, warmup: int): string =
  let linearPages = linearPagesJson(m.maxLinearPages, m.linearSampled)
  let linearBytes = linearBytesJson(m.maxLinearPages, m.linearSampled)
  let comparisonGroup =
    if m.circuit == "multi": "common-multi-v2" else: "single-v1"
  let comparisonRole =
    if m.circuit == "multi": "ipa_common_multi_v2" else: "ipa_single_v1_unchanged"
  let fixtureSet =
    if m.circuit == "multi": "multi_v2" else: "single_v1"
  let domainBasis =
    if m.circuit == "multi":
      "IPA 2^k domain (k=10, 1024 domain rows) for 256 logical rows"
    else:
      "IPA 2^k domain (k=8, 256 domain rows) for 1 logical row"
  "{\"schema\":\"" & BenchSchema & "\"" &
    ",\"record\":\"halo2-kzg-migration-profile\"" &
    ",\"target\":\"" & BenchTarget & "\"" &
    ",\"implementation\":\"" & Implementation & "\"" &
    ",\"scheme\":\"" & Scheme & "\"" &
    ",\"curve_field\":\"" & CurveField & "\"" &
    ",\"profile_id\":1" &
    ",\"application_profile_id\":null" &
    ",\"application_profile_revision\":null" &
    ",\"application_profile_unavailable_reason\":\"IPA uses its own VK/params identity; no Plonky3 application profile envelope\"" &
    ",\"comparison_group\":\"" & comparisonGroup & "\"" &
    ",\"comparison_role\":\"" & comparisonRole & "\"" &
    ",\"measurement_boundary\":\"" & MeasurementBoundary & "\"" &
    ",\"benchmark_process_isolation\":\"" & ProcessIsolation & "\"" &
    ",\"security_target_bits\":128" &
    ",\"security_target_kind\":\"classical-128-bit design target (not a verified guarantee)\"" &
    ",\"security_model\":\"" & SecurityModel & "\"" &
    ",\"security_parameters\":\"" & SecurityParameters & "\"" &
    ",\"full_zk\":true" &
    ",\"circuit_origin\":\"external\"" &
    ",\"circuit\":\"" & m.circuit & "\"" &
    ",\"circuit_id\":" & $m.circuitId &
    ",\"circuit_version\":" & $m.circuitVersion &
    ",\"circuit_digest\":\"" & m.circuitDigest & "\"" &
    ",\"air_id\":null" &
    ",\"air_revision\":null" &
    ",\"fixture_revision\":\"" & FixtureRevision & "\"" &
    ",\"fixture_set\":\"" & fixtureSet & "\"" &
    ",\"descriptor_digest\":null" &
    ",\"descriptor_bytes\":null" &
    ",\"source_digest\":null" &
    ",\"layout_digest\":null" &
    ",\"dependency_digest\":null" &
    ",\"context_digest\":null" &
    ",\"descriptor_fields_note\":\"" & DescriptorUnavailableReason & "\"" &
    ",\"k\":" & $m.k &
    ",\"committed_degree_bits\":null" &
    ",\"domain_rows\":" & $(1 shl int(m.k)) &
    ",\"domain_rows_basis\":\"" & domainBasis & "\"" &
    ",\"rows\":" & $m.rows &
    ",\"logical_rows\":" & $m.rows &
    ",\"trace_width\":null" &
    ",\"max_constraint_degree\":null" &
    ",\"constraint_count_bound\":null" &
    ",\"quotient_chunks\":null" &
    ",\"preprocessing_columns\":null" &
    ",\"periodic_columns\":null" &
    ",\"next_row_columns\":null" &
    ",\"max_proof_bytes\":null" &
    ",\"max_decode_alloc_bytes\":null" &
    ",\"public_field_count\":null" &
    ",\"public_bytes\":null" &
    ",\"public_schema\":null" &
    ",\"witness_schema\":null" &
    ",\"statement\":\"" & m.statement & "\"" &
    ",\"witness_bytes\":" & $m.witnessBytes &
    ",\"instance_columns\":" & $m.instanceColumns &
    ",\"instance_shape\":\"" & m.instanceShape & "\"" &
    ",\"instance_values\":" & $publicValues &
    ",\"warmup\":" & $warmup &
    ",\"runs\":" & $runs &
    ",\"prepare_ms\":" & ms3(m.prepareMs) &
    ",\"prepare_scope\":\"" & m.prepareScope & "\"" &
    ",\"prepare_params_cache_state\":\"" & m.prepareParamsCacheState & "\"" &
    ",\"prepare_process_cold\":" & boolStr(m.prepareProcessCold) &
    ",\"prepare_warm_mean_ms\":" & ms3(m.prepareWarmMeanMs) &
    ",\"prepare_warm_min_ms\":" & ms3(m.prepareWarmMinMs) &
    ",\"prepare_warm_max_ms\":" & ms3(m.prepareWarmMaxMs) &
    ",\"prepare_warm_runs\":" & $WarmPrepareSamples &
    ",\"prepare_warm_scope\":\"params_hit_keygen\"" &
    ",\"prepare_warm_params_cache_state\":\"hit\"" &
    ",\"prepare_params_cache_basis\":\"" & BenchCacheBasis & "\"" &
    ",\"prepare_unavailable_reason\":null" &
    ",\"setup_ms\":null" &
    ",\"setup_scope\":null" &
    ",\"setup_process_cold\":null" &
    ",\"setup_warm_mean_ms\":null" &
    ",\"setup_warm_min_ms\":null" &
    ",\"setup_warm_max_ms\":null" &
    ",\"setup_warm_runs\":null" &
    ",\"setup_warm_scope\":null" &
    ",\"setup_unavailable_reason\":\"" & SetupUnavailableReason & "\"" &
    ",\"keygen_ms\":null" &
    ",\"keygen_unavailable_reason\":\"" & KeygenUnavailableReason & "\"" &
    ",\"prove_p50_ms\":" & ms3(m.proveP50Ms) &
    ",\"prove_p95_ms\":" & ms3(m.proveP95Ms) &
    ",\"prove_min_ms\":" & ms3(m.proveMinMs) &
    ",\"prove_max_ms\":" & ms3(m.proveMaxMs) &
    ",\"verify_p50_ms\":" & ms3(m.verifyP50Ms) &
    ",\"verify_p95_ms\":" & ms3(m.verifyP95Ms) &
    ",\"verify_min_ms\":" & ms3(m.verifyMinMs) &
    ",\"verify_max_ms\":" & ms3(m.verifyMaxMs) &
    ",\"verify_pinned_p50_ms\":" & ms3(m.verifyPinnedP50Ms) &
    ",\"verify_pinned_p95_ms\":" & ms3(m.verifyPinnedP95Ms) &
    ",\"verify_pinned_min_ms\":" & ms3(m.verifyPinnedMinMs) &
    ",\"verify_pinned_max_ms\":" & ms3(m.verifyPinnedMaxMs) &
    ",\"verify_pinned_valid\":true" &
    ",\"invalid_proof_runs\":" & $runs &
    ",\"invalid_proof_rejected_count\":" & $m.invalidRejectedCount &
    ",\"invalid_proof_false_count\":" & $m.invalidFalseCount &
    ",\"invalid_proof_exception_count\":" & $m.invalidExceptionCount &
    ",\"invalid_proof_rejection_mode\":\"false (no exception)\"" &
    ",\"invalid_proof_verify_p50_ms\":" & ms3(m.invalidVerifyP50Ms) &
    ",\"invalid_proof_verify_p95_ms\":" & ms3(m.invalidVerifyP95Ms) &
    ",\"invalid_proof_verify_min_ms\":" & ms3(m.invalidVerifyMinMs) &
    ",\"invalid_proof_verify_max_ms\":" & ms3(m.invalidVerifyMaxMs) &
    ",\"invalid_proof_rejected\":true" &
    ",\"invalid_proof_pinned_rejected\":true" &
    ",\"double_release_rejected\":true" &
    ",\"proof_bytes\":" & $m.proofBytes &
    ",\"proof_bytes_min\":" & $m.proofMinBytes &
    ",\"proof_bytes_max\":" & $m.proofMaxBytes &
    ",\"proof_bytes_variable\":false" &
    ",\"public_instances_bytes\":" & $m.publicInstancesBytes &
    ",\"params_artifact_bytes\":" & $m.paramsArtifactBytes &
    ",\"params_digest\":\"" & m.paramsDigest & "\"" &
    ",\"params_unavailable_reason\":null" &
    ",\"vk_digest\":\"" & m.vkDigest & "\"" &
    ",\"vk_artifact_bytes\":null" &
    ",\"vk_unavailable_reason\":\"" & VkUnavailableReason & "\"" &
    ",\"pk_digest\":\"" & m.pkDigest & "\"" &
    ",\"pk_artifact_bytes\":null" &
    ",\"pk_unavailable_reason\":\"" & PkUnavailableReason & "\"" &
    ",\"srs_artifact_bytes\":null" &
    ",\"srs_unavailable_reason\":\"" & SrsUnavailableReason & "\"" &
    ",\"key_artifact_note\":\"" & VkUnavailableReason & "\"" &
    ",\"circuit_metadata_note\":\"" & CircuitMetadataNote & "\"" &
    ",\"linear_memory_pages_max_sampled\":" & linearPages &
    ",\"linear_memory_bytes_capacity_max_sampled\":" & linearBytes &
    ",\"linear_memory_page_size_bytes\":65536" &
    ",\"linear_memory_sampling_scope\":\"" & linearScopeText() & "\"}"

proc effectiveCount(name: string, compiled: int): int =
  let raw = getEnv(name)
  if raw.len == 0:
    return compiled
  try:
    result = parseInt(raw)
  except ValueError:
    fail(name & " must be an integer (got '" & raw & "')")

proc main() =
  let runs = effectiveCount("HALO2_KZG_BENCH_RUNS", BenchRuns)
  let warmup = effectiveCount("HALO2_KZG_BENCH_WARMUP", BenchWarmup)
  if runs < 20:
    fail("benchmark runs must be >= 20 for evidence (got " & $runs & ")")
  if warmup < 2:
    fail("benchmark warmup must be >= 2 for evidence (got " & $warmup & ")")

  if ManifestJson.len == 0 or not ManifestJson.contains(FixtureRevision):
    fail("embedded fixture manifest missing pinned revision")
  let fixtureSingleInst = embeddedBytes(SingleInstances)
  let fixtureMultiInst = embeddedBytes(MultiInstances)
  if fixtureSingleInst.len != 68 or fixtureMultiInst.len != 168:
    fail("embedded migration fixture instances have unexpected length")
  let singleInst = independentSingleInstances()
  let multiInst = independentMultiInstances()
  if singleInst != fixtureSingleInst:
    fail("independently built single public instances disagree with fixture pin")
  if multiInst != fixtureMultiInst:
    fail("independently built multi v2 public instances disagree with fixture pin")

  let singleWitness = syntheticWitness(42'u8)
  let multiWitness = syntheticWitness(1'u8)
  if singleWitness.len != FieldLen or multiWitness.len != FieldLen:
    fail("deterministic synthetic witness length mismatch")

  let caseRaw = getEnv("HALO2_KZG_BENCH_CASE")
  let caseName = if caseRaw.len == 0: "all" else: caseRaw
  if caseName notin ["all", "single", "multi"]:
    fail("HALO2_KZG_BENCH_CASE must be all, single, or multi (got '" &
      caseName & "')")

  var results: seq[MigrationMeasurement] = @[]

  if caseName in ["all", "single"]:
    let singleCold = true
    results.add measureProfile(
      "single",
      Halo2KzgSingleCircuitId,
      Halo2KzgSingleCircuitVersion,
      Halo2KzgSingleK,
      1,
      SingleCircuitDigest,
      SingleStatement,
      "[1]",
      singleWitness,
      singleInst,
      SingleVkDigest,
      SingleParamsDigest,
      Halo2KzgSingleProofLen,
      Halo2KzgSingleInstancesLen,
      singlePrepare, singleProve, singleVerify, singleVerifyPinned, singleRelease,
      runs, warmup,
      "process_cold_params_miss_keygen", singleCold,
    )

  if caseName in ["all", "multi"]:
    let multiCold = caseName == "multi"
    let multiScope =
      if multiCold: "process_cold_params_miss_keygen"
      else: "params_miss_in_process_keygen"
    results.add measureProfile(
      "multi",
      Halo2KzgMultiCircuitId,
      Halo2KzgMultiCircuitVersion,
      Halo2KzgMultiK,
      256,
      MultiCircuitDigest,
      MultiStatement,
      "[2,2]",
      multiWitness,
      multiInst,
      MultiVkDigest,
      MultiParamsDigest,
      Halo2KzgMultiProofLen,
      Halo2KzgMultiInstancesLen,
      multiPrepare, multiProve, multiVerify, multiVerifyPinned, multiRelease,
      runs, warmup,
      multiScope, multiCold,
    )

  let expectedCount = if caseName == "all": 2 else: 1
  if results.len != expectedCount:
    fail("expected " & $expectedCount & " migration benchmark cases")

  echo "circuit\tid\tk\trows\tprepare_cold_ms\tprepare_warm_mean_ms\tprove_p50_ms\tprove_p95_ms\tverify_p50_ms\tverify_p95_ms\tverify_pinned_p50_ms\tinvalid_p50_ms\tproof_bytes\tpublic_bytes\tparams_bytes"
  for item in results:
    let publicCount =
      if item.circuit == "single": int(Halo2KzgSinglePublicValues)
      else: int(Halo2KzgMultiPublicValues)
    echo item.circuit, "\t0x", toHex(item.circuitId, 8).toLowerAscii(), "\t",
      $item.k, "\t", $item.rows, "\t", ms3(item.prepareMs), "\t",
      ms3(item.prepareWarmMeanMs), "\t", ms3(item.proveP50Ms), "\t",
      ms3(item.proveP95Ms), "\t", ms3(item.verifyP50Ms), "\t",
      ms3(item.verifyP95Ms), "\t", ms3(item.verifyPinnedP50Ms), "\t",
      ms3(item.invalidVerifyP50Ms), "\t", $item.proofBytes, "\t",
      $item.publicInstancesBytes, "\t", $item.paramsArtifactBytes
    echo "HALO2_KZG_BENCH_JSON ", toJsonLine(
      item, publicCount, runs, warmup)

  echo "HALO2_KZG_BENCH_EXECUTED 1"
  echo "HALO2_KZG_BENCH_FAILED 0"

main()
