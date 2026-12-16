## Shared Native/WASI benchmark driver for the consumer-owned external circuits.
##
## Profiles (compile-time Rust `ApprovedCircuit`s, never built-in ids):
##   * `0x2_0002` two-path-u128       (k=14, witness 2256 B, 4 public values)
##   * `0x2_0003` two-path-u128-prf   (k=14, witness 2320 B, 6 public values)
##   * `0x2_0004` prf                 (k=8,  witness 96 B,   1 public value)
##
## The same source is compiled for Native and wasm32-wasip1/Wasmer.  Public
## fixture instances and digest pins are embedded with `staticRead`; the
## deterministic synthetic witness is constructed in memory only and is never
## written to disk or logged.  The existing consumer staticlib is linked
## through the example-local manifest resolver (method-specific archive).
##
## Environment/defines:
##   -d:rustcryptoWasi / -d:rustcryptoZakura are not required by this example
##   `ZAKURA_BENCH_RUNS` (default 20, must be >= 20)
##   `ZAKURA_BENCH_WARMUP` (default 2, must be >= 2)
##
## Each profile measures fresh-handle deterministic prepare, warmup >= 2 and
## runs >= 20 prove/verify/verifyPinned samples (every proof verified both
## ways), tampered-proof rejection, nearest-rank p50/p95, sizes/digests, and
## on wasm32 samples guest linear-memory pages with the benchmark-only
## `__builtin_wasm_memory_size(0)` hook.  Output is stdout-only.

import std/[algorithm, monotimes, os, strutils]

import ./zakura_external_prf_link
import ./zakura_external_two_path_u128 as u128mod
import ./zakura_external_prf as compmod
import ./zakura_external_prf_unit as unitmod

const
  ExternalBenchRuns {.intdefine.} = 20
  ExternalBenchWarmup {.intdefine.} = 2
  BenchSchema = "zakura-bench-122-v2"
  BenchTarget =
    when defined(rustcryptoWasi) or defined(wasi):
      "wasi"
    else:
      "native"
  SecurityModel = "classical-128-bit target; transparent Pasta IPA; not post-quantum; experimental"
  Scheme = "zakura-vesta-ipa"
  CurveField = "vesta-fp/pasta-fp"
  FixtureRevision = "zakura-external-consumer-fixtures-v1"
  FixtureDir = currentSourcePath.parentDir / "../../../tests/fixtures/zakura/external"
  TwoPathInstances = staticRead(FixtureDir / "two-path-u128.instances")
  TwoPathVkDigest = staticRead(FixtureDir / "two-path-u128.vk_digest")
  TwoPathParamsDigest = staticRead(FixtureDir / "two-path-u128.params_digest")
  CompositeInstances = staticRead(FixtureDir / "two-path-u128-prf.instances")
  CompositeVkDigest = staticRead(FixtureDir / "two-path-u128-prf.vk_digest")
  CompositeParamsDigest = staticRead(FixtureDir / "two-path-u128-prf.params_digest")
  UnitInstances = staticRead(FixtureDir / "prf.instances")
  UnitVkDigest = staticRead(FixtureDir / "prf.vk_digest")
  UnitParamsDigest = staticRead(FixtureDir / "prf.params_digest")

  TwoPathCircuitDigest = "7c7c7c7c7c7c7c7c7c7c7c7c7c7c7c7c7c7c7c7c7c7c7c7c7c7c7c7c7c7c7c7c"
  CompositeCircuitDigest = "9e9e9e9e9e9e9e9e9e9e9e9e9e9e9e9e9e9e9e9e9e9e9e9e9e9e9e9e9e9e9e9e"
  UnitCircuitDigest = "9f9f9f9f9f9f9f9f9f9f9f9f9f9f9f9f9f9f9f9f9f9f9f9f9f9f9f9f9f9f9f9f"

  FieldLen = 32
  MerkleDepth = 32
  Limbs = 8
  ExternalMetadataNote =
    "constraints and used_rows are not exposed by the public external Nim bindings; " &
    "domain_rows=2^k; fixture pins and statement are checked against the checked-in " &
    "external fixture manifest"
  ExternalCacheBasis =
    "first/repeated use of k in this single benchmark process (k=14 then k=8); " &
    "documented cache cap is 4 entries / 16 MiB serialized bytes; prefix " &
    "deterministic keygen still runs for every fresh handle"

proc fail(message: string) {.noreturn.} =
  echo "ZAKURA_EXTERNAL_BENCH_ERROR ", message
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

proc ms3(value: float64): string =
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
# Only the params-artifact and handle-digest sizing calls are needed here; no
# new product ABI or core archive is linked.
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

# ---------------------------------------------------------------------------
# Deterministic synthetic witnesses (same construction as external_consumer.nim;
# never written or logged)
# ---------------------------------------------------------------------------

proc rawFieldBE(limbs: array[4, uint64]): array[32, byte] =
  for limbIndex in 0 ..< 4:
    for byteIndex in 0 ..< 8:
      let value = byte((limbs[limbIndex] shr (8 * byteIndex)) and 0xff'u64)
      result[31 - (limbIndex * 8 + byteIndex)] = value

proc rawFieldLE(limbs: array[4, uint64]): array[32, byte] =
  for limbIndex in 0 ..< 4:
    for byteIndex in 0 ..< 8:
      let value = byte((limbs[limbIndex] shr (8 * byteIndex)) and 0xff'u64)
      result[limbIndex * 8 + byteIndex] = value

proc smallFieldBE(value: uint64): array[32, byte] =
  rawFieldBE([value, 0'u64, 0'u64, 0'u64])

proc appendPath(witness: var seq[byte], leaf: uint64, otherLeaf: uint64,
                firstDirection: byte) =
  witness.add(smallFieldBE(leaf))
  witness.add(smallFieldBE(otherLeaf))
  for level in 1 ..< MerkleDepth:
    witness.add(smallFieldBE(1000'u64 + uint64(level)))
  witness.add(firstDirection)
  for level in 1 ..< MerkleDepth:
    witness.add(if level mod 2 == 0: 1'u8 else: 0'u8)

proc appendU128LE(witness: var seq[byte], value: uint64) =
  for byteIndex in 0 ..< 16:
    if byteIndex < 8:
      witness.add(byte((value shr (8 * byteIndex)) and 0xff'u64))
    else:
      witness.add(0'u8)

proc appendSumCarries(witness: var seq[byte], a, b: uint64) =
  var carry = 0'u64
  for index in 0 ..< Limbs:
    let limbA = (a shr (16 * index)) and 0xffff'u64
    let limbB = (b shr (16 * index)) and 0xffff'u64
    let total = limbA + limbB + carry
    witness.add(byte((total shr 16) and 0xff'u64))
    carry = total shr 16

proc appendSum3Carries(witness: var seq[byte], a, b, c: uint64) =
  var carry = 0'u64
  for index in 0 ..< Limbs:
    let limbA = (a shr (16 * index)) and 0xffff'u64
    let limbB = (b shr (16 * index)) and 0xffff'u64
    let limbC = (c shr (16 * index)) and 0xffff'u64
    let total = limbA + limbB + limbC + carry
    witness.add(byte((total shr 16) and 0xff'u64))
    carry = total shr 16

proc deterministicBaseWitness(): seq[byte] =
  result = newSeqOfCap[byte](2256)
  appendPath(result, 11'u64, 22'u64, 0'u8)
  appendPath(result, 22'u64, 11'u64, 1'u8)
  for amount in [1000'u64, 2500'u64, 1200'u64, 1800'u64]:
    appendU128LE(result, amount)
  appendSumCarries(result, 1000'u64, 2500'u64)
  appendSum3Carries(result, 1200'u64, 1800'u64, 500'u64)
  doAssert result.len == 2256

const
  CompositeKey0Limbs = [
    0x0123456789abcdef'u64, 0xfedcba9876543210'u64,
    0x0f1e2d3c4b5a6978'u64, 0x0011223344556677'u64,
  ]
  CompositeKey1Limbs = [
    0x8899aabbccddeeff'u64, 0x1020304050607080'u64,
    0x90a0b0c0d0e0f001'u64, 0x0022446688aacc01'u64,
  ]
  UnitKeyLimbs = [
    0x0123456789abcdef'u64, 0xfedcba9876543210'u64,
    0x0f1e2d3c4b5a6978'u64, 0x0011223344556677'u64,
  ]
  UnitDomainLimbs = [
    0x9e3779b97f4a7c15'u64, 0xbf58476d1ce4e5b9'u64,
    0x94d049bb133111eb'u64, 0x0000000000000001'u64,
  ]
  UnitContextLimbs = [
    0xdeadbeefcafebabe'u64, 0x0000000000000000'u64,
    0x1111222233334444'u64, 0x0000000000000002'u64,
  ]

proc deterministicCompositeWitness(): seq[byte] =
  result = deterministicBaseWitness()
  result.add(rawFieldLE(CompositeKey0Limbs))
  result.add(rawFieldLE(CompositeKey1Limbs))
  doAssert result.len == 2320

proc deterministicUnitWitness(): seq[byte] =
  result = newSeqOfCap[byte](96)
  result.add(rawFieldBE(UnitKeyLimbs))
  result.add(rawFieldBE(UnitDomainLimbs))
  result.add(rawFieldBE(UnitContextLimbs))
  doAssert result.len == 96

# ---------------------------------------------------------------------------
# Profile operation adapters (all reuse the existing consumer staticlib roots)
# ---------------------------------------------------------------------------

proc twoPathPrepare(k: uint32): uint64 =
  var prepared = u128mod.ZakuraExternalTwoPathU128.prepare(k)
  result = prepared.handle

proc twoPathProve(handle: uint64, witness, instances: seq[byte]): seq[byte] =
  u128mod.prove(u128mod.ZakuraExternalTwoPathU128Prepared(handle: handle),
    witness, instances)

proc twoPathVerify(handle: uint64, proof, instances: seq[byte]): bool =
  u128mod.verify(u128mod.ZakuraExternalTwoPathU128Prepared(handle: handle),
    proof, instances)

proc twoPathVerifyPinned(handle: uint64, vkDigest: seq[byte], proof,
    instances: seq[byte]): bool =
  u128mod.verifyPinned(u128mod.ZakuraExternalTwoPathU128Prepared(handle: handle),
    vkDigest, proof, instances)

proc twoPathRelease(handle: uint64): cint =
  u128mod.releaseStatus(handle)

proc compositePrepare(k: uint32): uint64 =
  var prepared = compmod.ZakuraExternalPrf.prepare(k)
  result = prepared.handle

proc compositeProve(handle: uint64, witness, instances: seq[byte]): seq[byte] =
  compmod.prove(compmod.ZakuraExternalPrepared(handle: handle),
    witness, instances)

proc compositeVerify(handle: uint64, proof, instances: seq[byte]): bool =
  compmod.verify(compmod.ZakuraExternalPrepared(handle: handle),
    proof, instances)

proc compositeVerifyPinned(handle: uint64, vkDigest: seq[byte], proof,
    instances: seq[byte]): bool =
  compmod.verifyPinned(compmod.ZakuraExternalPrepared(handle: handle),
    vkDigest, proof, instances)

proc compositeRelease(handle: uint64): cint =
  compmod.releaseStatus(handle)

proc unitPrepare(k: uint32): uint64 =
  var prepared = unitmod.ZakuraExternalPrfUnit.prepare(k)
  result = prepared.handle

proc unitProve(handle: uint64, witness, instances: seq[byte]): seq[byte] =
  unitmod.prove(unitmod.ZakuraPrfUnitPrepared(handle: handle),
    witness, instances)

proc unitVerify(handle: uint64, proof, instances: seq[byte]): bool =
  unitmod.verify(unitmod.ZakuraPrfUnitPrepared(handle: handle),
    proof, instances)

proc unitVerifyPinned(handle: uint64, vkDigest: seq[byte], proof,
    instances: seq[byte]): bool =
  unitmod.verifyPinned(unitmod.ZakuraPrfUnitPrepared(handle: handle),
    vkDigest, proof, instances)

proc unitRelease(handle: uint64): cint =
  unitmod.releaseStatus(handle)

type
  PrepareFn = proc(k: uint32): uint64
  ProveFn = proc(handle: uint64, witness, instances: seq[byte]): seq[byte]
  VerifyFn = proc(handle: uint64, proof, instances: seq[byte]): bool
  VerifyPinnedFn = proc(handle: uint64, vkDigest, proof,
    instances: seq[byte]): bool
  ReleaseFn = proc(handle: uint64): cint

  ExternalMeasurement = object
    circuit: string
    circuitId: uint32
    circuitVersion: uint32
    k: uint32
    circuitDigest: string
    statement: string
    witnessBytes: int
    publicValues: uint32
    prepareMs: float64
    prepareScope: string
    prepareParamsCacheState: string
    prepareProcessCold: bool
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
    proofBytes: int
    publicInstancesBytes: int
    paramsArtifactBytes: int
    paramsDigest: string
    vkDigest: string
    pkDigest: string
    maxLinearPages: uint32
    linearSampled: bool

proc measureExternal(
    circuit: string,
    circuitId: uint32,
    circuitVersion: uint32,
    k: uint32,
    circuitDigest: string,
    statement: string,
    witness: seq[byte],
    instances: seq[byte],
    expectedVkDigest: string,
    expectedParamsDigest: string,
    prepareFn: PrepareFn,
    proveFn: ProveFn,
    verifyFn: VerifyFn,
    verifyPinnedFn: VerifyPinnedFn,
    releaseFn: ReleaseFn,
    runs: int,
    warmup: int,
    prepareScope: string,
    prepareCacheState: string,
    prepareProcessCold: bool,
): ExternalMeasurement =
  var maxLinearPages: uint32 = 0
  let prepareStart = nowNs()
  let handle = prepareFn(k)
  let prepareMs = elapsedMs(prepareStart)
  sampleLinearMemory(maxLinearPages)
  try:
    if handle == 0:
      fail(circuit & ": prepare returned zero handle")
    let paramsDigest = handleDigestBytes(handle, 0'u32)
    let vkDigest = handleDigestBytes(handle, 1'u32)
    let pkDigest = handleDigestBytes(handle, 2'u32)
    let paramsDigestHex = hex(paramsDigest)
    let vkDigestHex = hex(vkDigest)
    let pkDigestHex = hex(pkDigest)
    if paramsDigestHex != stripped(expectedParamsDigest):
      fail(circuit & ": params digest does not match checked-in fixture pin")
    if vkDigestHex != stripped(expectedVkDigest):
      fail(circuit & ": vk digest does not match checked-in fixture pin")
    if paramsDigestHex.len != 64 or vkDigestHex.len != 64 or pkDigestHex.len != 64:
      fail(circuit & ": unexpected digest length")
    let paramsArtifactBytes = paramsArtifactLength(k)
    if paramsArtifactBytes <= 64:
      fail(circuit & ": invalid params artifact length")
    sampleLinearMemory(maxLinearPages)

    var lastProof: seq[byte] = @[]
    for _ in 0 ..< warmup:
      let proof = proveFn(handle, witness, instances)
      sampleLinearMemory(maxLinearPages)
      if proof.len == 0:
        fail(circuit & ": empty warmup proof")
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
      if proof.len == 0:
        fail(circuit & ": empty proof")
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
        fail(circuit & ": tampered verify raised instead of returning false: " & error.msg)
      invalidTimes[index] = elapsedMs(invalidStart)
      sampleLinearMemory(maxLinearPages)
      if not rejected:
        fail(circuit & ": tampered proof verified as valid")

    if not verifyPinnedFn(handle, vkDigest, lastProof, instances):
      fail(circuit & ": final verifyPinned returned false")
    sampleLinearMemory(maxLinearPages)

    let firstRelease = releaseFn(handle)
    if firstRelease != 0:
      fail(circuit & ": release failed: " & $firstRelease)
    let secondRelease = releaseFn(handle)
    if secondRelease == 0:
      fail(circuit & ": double release unexpectedly succeeded")

    result = ExternalMeasurement(
      circuit: circuit,
      circuitId: circuitId,
      circuitVersion: circuitVersion,
      k: k,
      circuitDigest: circuitDigest,
      statement: statement,
      witnessBytes: witness.len,
      publicValues: 0'u32, # filled by caller via instance shape; see toJsonLine
      prepareMs: prepareMs,
      prepareScope: prepareScope,
      prepareParamsCacheState: prepareCacheState,
      prepareProcessCold: prepareProcessCold,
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
      proofBytes: proofBytes,
      publicInstancesBytes: instances.len,
      paramsArtifactBytes: paramsArtifactBytes,
      paramsDigest: paramsDigestHex,
      vkDigest: vkDigestHex,
      pkDigest: pkDigestHex,
      maxLinearPages: maxLinearPages,
      linearSampled: defined(wasm32),
    )
  except:
    discard releaseFn(handle)
    raise

proc externalToJsonLine(m: ExternalMeasurement, publicValues: int,
    runs, warmup: int): string =
  let linearPages = linearPagesJson(m.maxLinearPages, m.linearSampled)
  let linearBytes = linearBytesJson(m.maxLinearPages, m.linearSampled)
  "{\"schema\":\"" & BenchSchema & "\"" &
    ",\"record\":\"external-circuit\"" &
    ",\"target\":\"" & BenchTarget & "\"" &
    ",\"scheme\":\"" & Scheme & "\"" &
    ",\"curve_field\":\"" & CurveField & "\"" &
    ",\"profile_id\":1" &
    ",\"security_target_bits\":128" &
    ",\"security_model\":\"" & SecurityModel & "\"" &
    ",\"full_zk\":true" &
    ",\"circuit_origin\":\"external\"" &
    ",\"circuit\":\"" & m.circuit & "\"" &
    ",\"circuit_id\":" & $m.circuitId &
    ",\"circuit_version\":" & $m.circuitVersion &
    ",\"circuit_digest\":\"" & m.circuitDigest & "\"" &
    ",\"fixture_revision\":\"" & FixtureRevision & "\"" &
    ",\"k\":" & $m.k &
    ",\"domain_rows\":" & $(1 shl int(m.k)) &
    ",\"statement\":\"" & m.statement & "\"" &
    ",\"witness_bytes\":" & $m.witnessBytes &
    ",\"instance_columns\":1" &
    ",\"instance_values\":" & $publicValues &
    ",\"warmup\":" & $warmup &
    ",\"runs\":" & $runs &
    ",\"prepare_ms\":" & ms3(m.prepareMs) &
    ",\"prepare_scope\":\"" & m.prepareScope & "\"" &
    ",\"prepare_params_cache_state\":\"" & m.prepareParamsCacheState & "\"" &
    ",\"prepare_process_cold\":" & boolStr(m.prepareProcessCold) &
    ",\"prepare_params_cache_basis\":\"" & ExternalCacheBasis & "\"" &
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
    ",\"invalid_proof_verify_p50_ms\":" & ms3(m.invalidVerifyP50Ms) &
    ",\"invalid_proof_verify_p95_ms\":" & ms3(m.invalidVerifyP95Ms) &
    ",\"invalid_proof_rejected\":true" &
    ",\"double_release_rejected\":true" &
    ",\"proof_bytes\":" & $m.proofBytes &
    ",\"public_instances_bytes\":" & $m.publicInstancesBytes &
    ",\"params_artifact_bytes\":" & $m.paramsArtifactBytes &
    ",\"params_digest\":\"" & m.paramsDigest & "\"" &
    ",\"vk_digest\":\"" & m.vkDigest & "\"" &
    ",\"pk_digest\":\"" & m.pkDigest & "\"" &
    ",\"vk_artifact_bytes\":null" &
    ",\"pk_artifact_bytes\":null" &
    ",\"key_artifact_note\":\"upstream zakura-halo2-proofs 4.0.0 exposes no canonical VK/PK wire format\"" &
    ",\"constraints\":null" &
    ",\"used_rows\":null" &
    ",\"constraint_count\":null" &
    ",\"gate_count\":null" &
    ",\"circuit_metadata_note\":\"" & ExternalMetadataNote & "\"" &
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
  let runs = effectiveCount("ZAKURA_BENCH_RUNS", ExternalBenchRuns)
  let warmup = effectiveCount("ZAKURA_BENCH_WARMUP", ExternalBenchWarmup)
  if runs < 20:
    fail("external benchmark runs must be >= 20 for evidence (got " & $runs & ")")
  if warmup < 2:
    fail("external benchmark warmup must be >= 2 for evidence (got " & $warmup & ")")

  let twoPathInst = embeddedBytes(TwoPathInstances)
  let compositeInst = embeddedBytes(CompositeInstances)
  let unitInst = embeddedBytes(UnitInstances)
  if twoPathInst.len != 164 or compositeInst.len != 228 or unitInst.len != 68:
    fail("embedded external fixture instances have unexpected length")

  let baseWitness = deterministicBaseWitness()
  let compositeWitness = deterministicCompositeWitness()
  let unitWitness = deterministicUnitWitness()
  if baseWitness.len != 2256 or compositeWitness.len != 2320 or unitWitness.len != 96:
    fail("deterministic external witness length mismatch")

  var results: seq[ExternalMeasurement] = @[]

  results.add measureExternal(
    "two-path-u128",
    u128mod.ZakuraExternalTwoPathU128CircuitId,
    u128mod.ZakuraExternalTwoPathU128CircuitVersion,
    u128mod.ZakuraExternalTwoPathU128K,
    TwoPathCircuitDigest,
    "private two depth-32 Merkle paths and u128 2-in/2-out conservation match public root, totals and fee",
    baseWitness,
    twoPathInst,
    stripped(TwoPathVkDigest),
    stripped(TwoPathParamsDigest),
    twoPathPrepare, twoPathProve, twoPathVerify, twoPathVerifyPinned, twoPathRelease,
    runs, warmup,
    "process_cold_params_miss_keygen", "miss", true,
  )

  results.add measureExternal(
    "two-path-u128-prf",
    compmod.ZakuraExternalCircuitId,
    compmod.ZakuraExternalCircuitVersion,
    compmod.ZakuraExternalK,
    CompositeCircuitDigest,
    "private two Merkle paths, u128 conservation and two keyed PRF evaluations match public root, totals, fee and PRF outputs",
    compositeWitness,
    compositeInst,
    stripped(CompositeVkDigest),
    stripped(CompositeParamsDigest),
    compositePrepare, compositeProve, compositeVerify, compositeVerifyPinned, compositeRelease,
    runs, warmup,
    "params_hit_keygen", "hit", false,
  )

  results.add measureExternal(
    "prf",
    unitmod.ZakuraPrfUnitCircuitId,
    unitmod.ZakuraPrfUnitCircuitVersion,
    unitmod.ZakuraPrfUnitK,
    UnitCircuitDigest,
    "private key, domain and context match public Pasta P128Pow5T3 keyed-sponge PRF output",
    unitWitness,
    unitInst,
    stripped(UnitVkDigest),
    stripped(UnitParamsDigest),
    unitPrepare, unitProve, unitVerify, unitVerifyPinned, unitRelease,
    runs, warmup,
    "params_miss_in_process_keygen", "miss", false,
  )

  if results.len != 3:
    fail("expected 3 external benchmark cases")

  let publicCounts = [
    int(u128mod.ZakuraExternalTwoPathU128PublicValues),
    int(compmod.ZakuraExternalPublicValues),
    int(unitmod.ZakuraPrfUnitPublicValues),
  ]
  echo "circuit\tid\tk\tprepare_ms\tprove_p50_ms\tprove_p95_ms\tverify_p50_ms\tverify_p95_ms\tverify_pinned_p50_ms\tproof_bytes\tpublic_bytes"
  for index, item in results:
    echo item.circuit, "\t0x", toHex(item.circuitId, 8).toLowerAscii(), "\t",
      $item.k, "\t", ms3(item.prepareMs), "\t", ms3(item.proveP50Ms), "\t",
      ms3(item.proveP95Ms), "\t", ms3(item.verifyP50Ms), "\t",
      ms3(item.verifyP95Ms), "\t", ms3(item.verifyPinnedP50Ms), "\t",
      $item.proofBytes, "\t", $item.publicInstancesBytes
    echo "ZAKURA_BENCH_JSON ", externalToJsonLine(
      item, publicCounts[index], runs, warmup)

  echo "EXTERNAL_BENCH_EXECUTED 1"
  echo "EXTERNAL_BENCH_FAILED 0"

main()
