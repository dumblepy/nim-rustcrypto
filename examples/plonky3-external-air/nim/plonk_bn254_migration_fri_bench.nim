## Shared Native/WASI benchmark driver for the #120 PLONK/BN254 migration
## Plonky3 FRI external AIRs `(11, 1)` add, `(12, 1)` mul-add and `(13, 1)`
## u128 conservation.
##
## The same Nim source is compiled for Native (`-d:release`) and WASI
## (`wasm32-wasip1`, `-d:runtime` style WASI flags plus
## `-d:rustCryptoProfile=plonky3-app`) and uses the consumer typed public API:
## `PlonkBn254AddFri` / `PlonkBn254MulAddFri` / `PlonkBn254U128Fri`
## `inspect`, `prove`, `verify` and `verifyPinned`.
##
## The reviewed descriptor pins live in `plonk_bn254_migration_fri_pin` and
## are validated before every measured operation; the embedded public-only
## fixture descriptors/public envelopes are checked against independently
## constructed expected values.  The synthetic witnesses (`a=3,b=5`; u128
## `7,11,5,13`) are constructed in memory only and are never written to disk,
## logs or benchmark records.  Every honest proof is generated with fresh OS
## CSPRNG entropy and verified; no fixed seed or deterministic fallback is used.
##
## Transparent HidingFRI is stateless: there is no SRS, PK/VK/params artifact,
## keygen or prepare phase.  Descriptor inspect + reviewed pin/schema/limit
## validation is measured as `setup_ms_*` (and repeated per cold sample);
## prepare/keygen/params/VK/PK/SRS metrics are JSON null with explicit reasons.
##
## Environment:
##   PLONK_BN254_FRI_BENCH_RUNS         measured warm runs per AIR (default 20, >=20)
##   PLONK_BN254_FRI_BENCH_WARMUP       warmup iterations per AIR (default 2, >=2)
##   PLONK_BN254_FRI_BENCH_COLD_RUNS    independent cold samples per AIR (default 20, >=20)
##   PLONK_BN254_FRI_BENCH_INVALID_RUNS invalid rejection runs per AIR (default 20, >=20)
##   PLONK_BN254_FRI_BENCH_META         JSON object with provenance/security/definition
##                                      metadata merged into every emitted v2 record
##   PLONK_BN254_FRI_BENCH_WASM_BYTES   optional WASI wasm byte size (normally supplied
##                                      by the script through the metadata JSON)

import std/[algorithm, json, math, monotimes, os, strutils]

import rustcrypto/algorithm/plonky3_app
import ./plonk_bn254_migration_fri

const
  BenchSchema = "plonk-bn254-migration-bench-v2"
  BenchBackend = "plonky3-hiding-fri-goldilocks"
  BenchTarget =
    when defined(rustcryptoWasi) or defined(wasi) or defined(wasm32):
      "wasi"
    else:
      "native"
  DefaultRuns = 20
  DefaultWarmup = 2
  DefaultColdRuns = 20
  DefaultInvalidRuns = 20

  FriFixtureDir =
    currentSourcePath.parentDir /
      "../../../tests/fixtures/plonk_bn254_migration/fri"
  AddDescriptorText = staticRead(FriFixtureDir / "add.descriptor")
  AddPublicText = staticRead(FriFixtureDir / "add.public")
  AddDigestText = staticRead(FriFixtureDir / "add.descriptor.sha256")
  MulAddDescriptorText = staticRead(FriFixtureDir / "mul_add.descriptor")
  MulAddPublicText = staticRead(FriFixtureDir / "mul_add.public")
  MulAddDigestText = staticRead(FriFixtureDir / "mul_add.descriptor.sha256")
  U128DescriptorText = staticRead(FriFixtureDir / "u128.descriptor")
  U128PublicText = staticRead(FriFixtureDir / "u128.public")
  U128DigestText = staticRead(FriFixtureDir / "u128.descriptor.sha256")

  ProofMagic = "RCP3PRF2"
  OffsetDigests = 24
  OffsetShape = 152
  OffsetNextRowCount = 188
  OffsetNextRowColumns = 192
  PageBytes = 65536'u64

type
  AirSpec = object
    statement: string
    airId: uint32
    revision: uint32
    pinHex: string
    pinDigest: array[32, byte]
    descriptorBytes: int
    descriptorFixture: string
    publicFixture: string
    digestFixtureText: string
    publicFields: seq[uint64]
    witness: seq[byte]
    expectedRows: uint32
    expectedCommittedBits: uint32
    expectedTraceWidth: uint32
    expectedPublicCount: uint32
    expectedMaxConstraintDegree: uint32
    expectedConstraintCountBound: uint32
    expectedQuotientChunks: uint32
    expectedMaxDecodeAllocBytes: uint64
    expectedPublicBytes: int
    expectedMaxProofBytes: uint32
    expectedWitnessBytes: int
    statementDescription: string
    constraints: string

  DescriptorInfo = object
    sourceDigest: string
    layoutDigest: string
    dependencyDigest: string
    contextDigest: string
    rows: uint32
    committedBits: uint32
    traceWidth: uint32
    publicCount: uint32
    maxConstraintDegree: uint32
    constraintCountBound: uint32
    quotientChunks: uint32
    preprocessingColumns: uint32
    periodicColumns: uint32
    nextColumns: seq[uint32]
    witnessBytes: uint32
    publicBytes: uint32
    maxProofBytes: uint32
    maxDecodeAllocBytes: uint64

proc fail(message: string) {.noreturn.} =
  stderr.writeLine("PLONK_BN254_FRI_BENCH_ERROR " & message)
  quit(1)

proc nowNs(): int64 {.inline.} =
  getMonoTime().ticks

proc round6(value: float64): float64 =
  if value != value or value < 0.0 or value > 1.0e300:
    fail("non-finite or negative timing value")
  round(value * 1_000_000.0) / 1_000_000.0

proc elapsedMs(startNs: int64): float64 {.inline.} =
  let delta = nowNs() - startNs
  if delta < 0:
    fail("monotonic clock moved backwards")
  round6(float64(delta) / 1_000_000.0)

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

proc hex(bytes: openArray[byte]): string =
  const digits = "0123456789abcdef"
  result = newStringOfCap(bytes.len * 2)
  for value in bytes:
    result.add digits[int(value shr 4)]
    result.add digits[int(value and 0x0f'u8)]

proc hexSlice(data: openArray[byte]; offset, length: int): string =
  if offset < 0 or length < 0 or offset + length > data.len:
    fail("descriptor field slice out of range")
  hex(data[offset ..< offset + length])

proc textBytes(text: string): seq[byte] =
  result = newSeq[byte](text.len)
  if text.len > 0:
    copyMem(addr result[0], unsafeAddr text[0], text.len)

proc readU32Le(data: openArray[byte]; offset: int): uint32 =
  if offset < 0 or offset + 4 > data.len:
    fail("descriptor u32 read out of range")
  uint32(data[offset]) or
    (uint32(data[offset + 1]) shl 8) or
    (uint32(data[offset + 2]) shl 16) or
    (uint32(data[offset + 3]) shl 24)

proc readU64Le(data: openArray[byte]; offset: int): uint64 =
  if offset < 0 or offset + 8 > data.len:
    fail("descriptor u64 read out of range")
  for index in 0 ..< 8:
    result = result or (uint64(data[offset + index]) shl (8 * index))

proc startsWithAscii(bytes: openArray[byte]; text: string): bool =
  if bytes.len < text.len:
    return false
  for index in 0 ..< text.len:
    if bytes[index] != byte(ord(text[index])):
      return false
  true

proc fieldWitness(a, b: uint64): seq[byte] =
  ## Synthetic test-only witness: two canonical little-endian Goldilocks
  ## fields. Kept in memory only and never written or logged.
  for value in [a, b]:
    for index in 0 ..< 8:
      result.add byte((value shr (8 * index)) and 0xFF'u64)

proc u128ValueBytes(value: uint64): seq[byte] =
  for index in 0 ..< 16:
    if index < 8:
      result.add byte((value shr (8 * index)) and 0xFF'u64)
    else:
      result.add 0'u8

proc u128Witness(values: openArray[uint64]): seq[byte] =
  for value in values:
    result.add u128ValueBytes(value)

proc u128PublicFields(totalIn, totalOut: uint64): seq[uint64] =
  result = newSeq[uint64](16)
  for limb in 0 ..< 8:
    if limb < 4:
      result[limb] = (totalIn shr (16 * limb)) and 0xFFFF'u64
      result[8 + limb] = (totalOut shr (16 * limb)) and 0xFFFF'u64
    else:
      result[limb] = 0'u64
      result[8 + limb] = 0'u64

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

proc linearMemoryNode(pages: uint32, wasmTarget: bool): JsonNode =
  if wasmTarget:
    when defined(wasm32):
      %(uint64(pages) * PageBytes)
    else:
      discard pages
      newJNull()
  else:
    newJNull()

proc linearScopeText(): string =
  when defined(wasm32):
    "sampled capacity via __builtin_wasm_memory_size(0) in the benchmark source " &
    "after setup/warmup/prove/verify/invalid-verify; capacity=pages*65536; " &
    "sampled capacity, not allocator usage; Wasm memory growth is grow-only"
  else:
    "not-applicable: Native host process has no Wasm linear memory"

proc effectiveCount(name: string, compiled: int): int =
  let raw = getEnv(name)
  if raw.len == 0:
    return compiled
  try:
    result = parseInt(raw)
  except ValueError:
    fail(name & " must be an integer (got '" & raw & "')")

proc parseDescriptor(descriptor: openArray[byte]; spec: AirSpec): DescriptorInfo =
  if descriptor.len != spec.descriptorBytes:
    fail("descriptor length mismatch for AIR " & $spec.airId)
  if descriptor.len < OffsetNextRowColumns + 20:
    fail("descriptor too short")
  result.sourceDigest = hexSlice(descriptor, OffsetDigests, 32)
  result.layoutDigest = hexSlice(descriptor, OffsetDigests + 32, 32)
  result.dependencyDigest = hexSlice(descriptor, OffsetDigests + 64, 32)
  result.contextDigest = hexSlice(descriptor, OffsetDigests + 96, 32)
  result.rows = readU32Le(descriptor, OffsetShape)
  result.committedBits = readU32Le(descriptor, OffsetShape + 4)
  result.traceWidth = readU32Le(descriptor, OffsetShape + 8)
  result.publicCount = readU32Le(descriptor, OffsetShape + 12)
  result.maxConstraintDegree = readU32Le(descriptor, OffsetShape + 16)
  result.constraintCountBound = readU32Le(descriptor, OffsetShape + 20)
  result.quotientChunks = readU32Le(descriptor, OffsetShape + 24)
  result.preprocessingColumns = readU32Le(descriptor, OffsetShape + 28)
  result.periodicColumns = readU32Le(descriptor, OffsetShape + 32)
  let nextRowCount = readU32Le(descriptor, OffsetNextRowCount)
  if nextRowCount != result.traceWidth:
    fail("unexpected descriptor next_row_count for AIR " & $spec.airId)
  for index in 0 ..< int(nextRowCount):
    let column = readU32Le(descriptor, OffsetNextRowColumns + index * 4)
    if column != uint32(index):
      fail("descriptor next_row_columns mismatch for AIR " & $spec.airId)
    result.nextColumns.add column
  let limitsStart = OffsetNextRowColumns + int(nextRowCount) * 4
  result.witnessBytes = readU32Le(descriptor, limitsStart)
  result.publicBytes = readU32Le(descriptor, limitsStart + 4)
  result.maxProofBytes = readU32Le(descriptor, limitsStart + 8)
  result.maxDecodeAllocBytes = readU64Le(descriptor, limitsStart + 12)
  if result.rows != spec.expectedRows or
      result.committedBits != spec.expectedCommittedBits or
      result.traceWidth != spec.expectedTraceWidth or
      result.publicCount != spec.expectedPublicCount or
      result.maxConstraintDegree != spec.expectedMaxConstraintDegree or
      result.constraintCountBound != spec.expectedConstraintCountBound or
      result.quotientChunks != spec.expectedQuotientChunks or
      result.preprocessingColumns != 0'u32 or
      result.periodicColumns != 0'u32 or
      int(result.witnessBytes) != spec.expectedWitnessBytes or
      int(result.publicBytes) != spec.expectedPublicBytes or
      result.maxProofBytes != spec.expectedMaxProofBytes or
      result.maxDecodeAllocBytes != spec.expectedMaxDecodeAllocBytes:
    fail("descriptor shape/limits mismatch for AIR " & $spec.airId)

proc makeAddSpec(): AirSpec =
  result = AirSpec(
    statement: "add",
    airId: PlonkBn254AddAirId,
    revision: PlonkBn254AddAirRevision,
    pinHex: PlonkBn254AddDescriptorDigestHex,
    pinDigest: PlonkBn254AddDescriptorDigest,
    descriptorBytes: PlonkBn254AddDescriptorBytes,
    descriptorFixture: AddDescriptorText,
    publicFixture: AddPublicText,
    digestFixtureText: AddDigestText,
    publicFields: @[8'u64],
    witness: fieldWitness(3'u64, 5'u64),
    expectedRows: 128'u32,
    expectedCommittedBits: 8'u32,
    expectedTraceWidth: 8'u32,
    expectedPublicCount: 1'u32,
    expectedMaxConstraintDegree: 2'u32,
    expectedConstraintCountBound: 128'u32,
    expectedQuotientChunks: 4'u32,
    expectedMaxDecodeAllocBytes: 1'u64 shl 20,
    expectedPublicBytes: PlonkBn254AddPublicBytes,
    expectedMaxProofBytes: uint32(PlonkBn254AddMaxProofBytes),
    expectedWitnessBytes: PlonkBn254AddWitnessBytes,
    statementDescription:
      "a + b = c with copy-constrained reuse gate (a=3,b=5 => c=8)",
    constraints:
      "row0 selector gate0: gate0*(a+b-c)=0 and gate0*(c-public_c)=0; " &
      "transition row0->row1 copy gate0*(next_a_copy-a)=0, " &
      "gate0*(next_b_copy-b)=0, gate0*(next_c_copy-c)=0; row1 selector " &
      "gate1: gate1*(a_copy+b_copy-c_copy)=0; selector bool/first/transition " &
      "schedule and inactive/copy column zero pins; public schema [c]",
  )

proc makeMulAddSpec(): AirSpec =
  result = AirSpec(
    statement: "mul_add",
    airId: PlonkBn254MulAddAirId,
    revision: PlonkBn254MulAddAirRevision,
    pinHex: PlonkBn254MulAddDescriptorDigestHex,
    pinDigest: PlonkBn254MulAddDescriptorDigest,
    descriptorBytes: PlonkBn254MulAddDescriptorBytes,
    descriptorFixture: MulAddDescriptorText,
    publicFixture: MulAddPublicText,
    digestFixtureText: MulAddDigestText,
    publicFields: @[18'u64],
    witness: fieldWitness(3'u64, 5'u64),
    expectedRows: 128'u32,
    expectedCommittedBits: 8'u32,
    expectedTraceWidth: 7'u32,
    expectedPublicCount: 1'u32,
    expectedMaxConstraintDegree: 3'u32,
    expectedConstraintCountBound: 128'u32,
    expectedQuotientChunks: 8'u32,
    expectedMaxDecodeAllocBytes: 1'u64 shl 20,
    expectedPublicBytes: PlonkBn254MulAddPublicBytes,
    expectedMaxProofBytes: uint32(PlonkBn254MulAddMaxProofBytes),
    expectedWitnessBytes: PlonkBn254MulAddWitnessBytes,
    statementDescription:
      "m = a*b, c = m + a with copy-constrained reuse gate (a=3,b=5 => c=18)",
    constraints:
      "row0 selector gate0: gate0*(m-a*b)=0; transition row0->row1 copy " &
      "gate0*(next_a_copy-a)=0, gate0*(next_m_copy-m)=0; row1 selector " &
      "gate1: gate1*(m_copy+a_copy-public_c)=0; selector bool/first/" &
      "transition schedule and inactive/copy column zero pins; public schema [c]",
  )

proc makeU128Spec(): AirSpec =
  result = AirSpec(
    statement: "u128_conservation",
    airId: PlonkBn254U128AirId,
    revision: PlonkBn254U128AirRevision,
    pinHex: PlonkBn254U128DescriptorDigestHex,
    pinDigest: PlonkBn254U128DescriptorDigest,
    descriptorBytes: PlonkBn254U128DescriptorBytes,
    descriptorFixture: U128DescriptorText,
    publicFixture: U128PublicText,
    digestFixtureText: U128DigestText,
    publicFields: u128PublicFields(18'u64, 18'u64),
    witness: u128Witness([7'u64, 11'u64, 5'u64, 13'u64]),
    expectedRows: 128'u32,
    expectedCommittedBits: 8'u32,
    expectedTraceWidth: 209'u32,
    expectedPublicCount: 16'u32,
    expectedMaxConstraintDegree: 2'u32,
    expectedConstraintCountBound: 1024'u32,
    expectedQuotientChunks: 4'u32,
    expectedMaxDecodeAllocBytes: 2'u64 shl 20,
    expectedPublicBytes: PlonkBn254U128PublicBytes,
    expectedMaxProofBytes: uint32(PlonkBn254U128MaxProofBytes),
    expectedWitnessBytes: PlonkBn254U128WitnessBytes,
    statementDescription:
      "in0 + in1 = total_in = total_output = out0 + out1; public totals are " &
      "two u128 values as 16 u16 limbs (in0=7,in1=11,out0=5,out1=13 => totals 18,18)",
    constraints:
      "row0 binds public 16 u16 limbs (total_in[8], total_output[8]); checked " &
      "8-limb additions in0+in1=total_in and out0+out1=total_output with " &
      "boolean carries, carry[0]=0 and carry[8]=0 rejecting u128 overflow; " &
      "total_in == total_output via copy/equality; rows1..6 16-bit range " &
      "checks (16 bool bits + recomposition per limb) for the four amounts " &
      "and two totals; selector schedule and inactive/control cell zero pins; " &
      "public schema [total_in,total_output]",
  )

proc loadMeta(): JsonNode =
  let raw = getEnv("PLONK_BN254_FRI_BENCH_META")
  if raw.len == 0:
    fail("PLONK_BN254_FRI_BENCH_META is required")
  try:
    result = parseJson(raw)
  except CatchableError as error:
    fail("PLONK_BN254_FRI_BENCH_META is not valid JSON: " & error.msg)
  if result.kind != JObject:
    fail("PLONK_BN254_FRI_BENCH_META must be a JSON object")

proc mergeMetadata(record: JsonNode; meta: JsonNode) =
  if meta.kind != JObject:
    fail("metadata must be a JSON object")
  for key, value in meta:
    if record.hasKey(key):
      fail("metadata field collides with measured field: " & key)
    record[key] = value

proc runAir[FriT](
    spec: AirSpec;
    runs, warmup, coldRuns, invalidRuns: int;
    meta: JsonNode;
  ): JsonNode =
  let fixtureDescriptor = textBytes(spec.descriptorFixture)
  if fixtureDescriptor.len != spec.descriptorBytes:
    fail("embedded fixture descriptor length mismatch for AIR " & $spec.airId)
  if strip(spec.digestFixtureText) != spec.pinHex:
    fail("embedded fixture descriptor digest text mismatch for AIR " & $spec.airId)
  if not FriT.validateDescriptorManifest(fixtureDescriptor):
    fail("embedded fixture descriptor failed reviewed pin validation for AIR " & $spec.airId)
  if not FriT.validateDescriptorManifest(fixtureDescriptor, spec.pinDigest):
    fail("embedded fixture descriptor failed explicit pin validation for AIR " & $spec.airId)

  let expectedPublic = FriT.expectedPublicValues(spec.publicFields)
  if expectedPublic.len != spec.expectedPublicBytes:
    fail("expected public envelope length mismatch for AIR " & $spec.airId)
  if expectedPublic != textBytes(spec.publicFixture):
    fail("expected public envelope differs from embedded fixture for AIR " & $spec.airId)
  if not FriT.validatePublicValues(expectedPublic):
    fail("expected public envelope validation failed for AIR " & $spec.airId)
  if spec.witness.len != spec.expectedWitnessBytes:
    fail("synthetic witness length mismatch for AIR " & $spec.airId)

  let linkedDescriptor = FriT.inspect()
  if linkedDescriptor != fixtureDescriptor:
    fail("linked descriptor differs from embedded fixture descriptor for AIR " & $spec.airId)
  if not FriT.validateDescriptorManifest(linkedDescriptor):
    fail("linked descriptor failed reviewed pin validation for AIR " & $spec.airId)
  if not FriT.validateDescriptorManifest(linkedDescriptor, spec.pinDigest):
    fail("linked descriptor failed explicit pin validation for AIR " & $spec.airId)
  let info = parseDescriptor(linkedDescriptor, spec)
  if linkedDescriptor.len > 0 and not startsWithAscii(linkedDescriptor, "RCP3AIR2"):
    fail("linked descriptor magic mismatch for AIR " & $spec.airId)

  var maxLinearPages: uint32 = 0

  var lastWarmProof: seq[byte] = @[]
  var warmupVerified = 0
  var proofMinObserved = high(int)
  var proofMaxObserved = 0

  # Warmup: descriptor setup is already complete. Every warmup proof is a fresh
  # CSPRNG proof and must validate and verify.
  for _ in 0 ..< warmup:
    let proof = FriT.prove(spec.witness, expectedPublic).asBytes
    sampleLinearMemory(maxLinearPages)
    if proof.len <= Plonky3AppHeaderLen or proof.len > int(info.maxProofBytes):
      fail("warmup proof length out of range for AIR " & $spec.airId)
    if not startsWithAscii(proof, ProofMagic):
      fail("warmup proof magic missing for AIR " & $spec.airId)
    if not FriT.validateProof(proof):
      fail("warmup proof structural validation failed for AIR " & $spec.airId)
    if proof.len < proofMinObserved: proofMinObserved = proof.len
    if proof.len > proofMaxObserved: proofMaxObserved = proof.len
    if not FriT.verify(proof, expectedPublic):
      fail("warmup verify returned false for AIR " & $spec.airId)
    if not FriT.verifyPinned(proof, expectedPublic, spec.pinDigest):
      fail("warmup verifyPinned returned false for AIR " & $spec.airId)
    sampleLinearMemory(maxLinearPages)
    warmupVerified += 1
    lastWarmProof = proof

  var warmProveTimes = newSeq[float64](runs)
  var warmVerifyTimes = newSeq[float64](runs)
  var warmVerified = 0
  for index in 0 ..< runs:
    let proveStart = nowNs()
    let proof = FriT.prove(spec.witness, expectedPublic).asBytes
    warmProveTimes[index] = elapsedMs(proveStart)
    sampleLinearMemory(maxLinearPages)
    if proof.len <= Plonky3AppHeaderLen or proof.len > int(info.maxProofBytes):
      fail("measured warm proof length out of range for AIR " & $spec.airId)
    if not startsWithAscii(proof, ProofMagic):
      fail("measured warm proof magic missing for AIR " & $spec.airId)
    if not FriT.validateProof(proof):
      fail("measured warm proof structural validation failed for AIR " & $spec.airId)
    if proof.len < proofMinObserved: proofMinObserved = proof.len
    if proof.len > proofMaxObserved: proofMaxObserved = proof.len
    let verifyStart = nowNs()
    let ok = FriT.verify(proof, expectedPublic)
    warmVerifyTimes[index] = elapsedMs(verifyStart)
    sampleLinearMemory(maxLinearPages)
    if not ok:
      fail("measured warm verify returned false for AIR " & $spec.airId)
    if not FriT.verifyPinned(proof, expectedPublic, spec.pinDigest):
      fail("measured warm verifyPinned returned false for AIR " & $spec.airId)
    sampleLinearMemory(maxLinearPages)
    warmVerified += 1
    lastWarmProof = proof

  if lastWarmProof.len == 0:
    fail("no warm proof available for invalid rejection for AIR " & $spec.airId)

  # Cold: each independent sample re-inspects the linked descriptor and
  # revalidates the reviewed pin/schema/limit contract (fresh setup state),
  # then generates a fresh CSPRNG proof and verifies it. No warmup is applied
  # and no warm sample or proof is shared with cold.
  var setupTimes = newSeq[float64](coldRuns)
  var coldProveTimes = newSeq[float64](coldRuns)
  var coldVerifyTimes = newSeq[float64](coldRuns)
  var coldTotalTimes = newSeq[float64](coldRuns)
  var coldVerified = 0
  for index in 0 ..< coldRuns:
    let totalStart = nowNs()
    let setupStart = nowNs()
    let descriptor = FriT.inspect()
    if descriptor != fixtureDescriptor:
      fail("cold descriptor inspect returned different descriptor for AIR " & $spec.airId)
    if not FriT.validateDescriptorManifest(descriptor, spec.pinDigest):
      fail("cold descriptor failed explicit pin validation for AIR " & $spec.airId)
    setupTimes[index] = elapsedMs(setupStart)
    sampleLinearMemory(maxLinearPages)
    let proveStart = nowNs()
    let proof = FriT.prove(spec.witness, expectedPublic).asBytes
    coldProveTimes[index] = elapsedMs(proveStart)
    sampleLinearMemory(maxLinearPages)
    if proof.len <= Plonky3AppHeaderLen or proof.len > int(info.maxProofBytes):
      fail("cold proof length out of range for AIR " & $spec.airId)
    if not startsWithAscii(proof, ProofMagic):
      fail("cold proof magic missing for AIR " & $spec.airId)
    if not FriT.validateProof(proof):
      fail("cold proof structural validation failed for AIR " & $spec.airId)
    if proof.len < proofMinObserved: proofMinObserved = proof.len
    if proof.len > proofMaxObserved: proofMaxObserved = proof.len
    let verifyStart = nowNs()
    let ok = FriT.verifyPinned(proof, expectedPublic, spec.pinDigest)
    coldVerifyTimes[index] = elapsedMs(verifyStart)
    sampleLinearMemory(maxLinearPages)
    if not ok:
      fail("cold verifyPinned returned false for AIR " & $spec.airId)
    coldTotalTimes[index] = elapsedMs(totalStart)
    coldVerified += 1

  # Invalid rejection: independent tampered-proof calls; tampered proofs are
  # never included in warm/cold valid samples.
  var tampered = lastWarmProof
  tampered[^1] = tampered[^1] xor 1'u8
  var invalidTimes = newSeq[float64](invalidRuns)
  var invalidFalseCount = 0
  var invalidErrorCount = 0
  var invalidAcceptedCount = 0
  for index in 0 ..< invalidRuns:
    let start = nowNs()
    var rejected = false
    try:
      let ok = FriT.verify(tampered, expectedPublic)
      if ok:
        invalidAcceptedCount += 1
        fail("tampered FRI proof verified as valid for AIR " & $spec.airId)
      rejected = true
      invalidFalseCount += 1
    except ValueError:
      rejected = true
      invalidErrorCount += 1
    invalidTimes[index] = elapsedMs(start)
    sampleLinearMemory(maxLinearPages)
    if not rejected:
      fail("tampered FRI proof was not rejected for AIR " & $spec.airId)
  if invalidFalseCount + invalidErrorCount != invalidRuns or invalidAcceptedCount != 0:
    fail("tampered FRI proof rejection count mismatch for AIR " & $spec.airId)

  var tamperedPinnedRejected = false
  try:
    tamperedPinnedRejected =
      not FriT.verifyPinned(tampered, expectedPublic, spec.pinDigest)
  except ValueError:
    tamperedPinnedRejected = true
  if not tamperedPinnedRejected:
    fail("tampered FRI proof accepted by verifyPinned for AIR " & $spec.airId)

  if proofMinObserved == high(int) or proofMaxObserved == 0:
    fail("no honest proof size samples for AIR " & $spec.airId)

  if defined(wasm32):
    if maxLinearPages == 0'u32:
      fail("WASI linear memory pages were not sampled for AIR " & $spec.airId)

  let proofBytesNode = %proofMaxObserved
  let rawSamples = %*{
    "warm_prove_ms": warmProveTimes,
    "warm_verify_ms": warmVerifyTimes,
    "cold_prepare_ms": setupTimes,
    "cold_prove_ms": coldProveTimes,
    "cold_verify_ms": coldVerifyTimes,
    "cold_total_ms": coldTotalTimes,
    "invalid_verify_ms": invalidTimes,
    "setup_ms": setupTimes,
  }

  let publicValues = spec.publicFields.len
  let instanceColumns = %*[publicValues]
  let publicSchema =
    if spec.airId == PlonkBn254U128AirId: "total_in,total_output"
    else: "c"
  let witnessSchema =
    if spec.airId == PlonkBn254U128AirId: "in0,in1,out0,out1"
    else: "a,b"
  let record = %*{
    "schema_version": BenchSchema,
    "backend": BenchBackend,
    "target": BenchTarget,
    "statement": spec.statement,
    "circuit_or_air_id": "(" & $spec.airId & "," & $spec.revision & ")",
    "air_id": spec.airId,
    "air_revision": spec.revision,
    "descriptor_digest": spec.pinHex,
    "descriptor_digest_bytes": 32,
    "descriptor_bytes": linkedDescriptor.len,
    "descriptor_source_digest": info.sourceDigest,
    "descriptor_layout_digest": info.layoutDigest,
    "descriptor_dependency_digest": info.dependencyDigest,
    "descriptor_context_digest": info.contextDigest,
    "statement_description": spec.statementDescription,
    "constraints": spec.constraints,
    "constraint_count_bound": info.constraintCountBound,
    "max_constraint_degree": info.maxConstraintDegree,
    "trace_width": info.traceWidth,
    "quotient_chunks": info.quotientChunks,
    "preprocessing_columns": info.preprocessingColumns,
    "periodic_columns": info.periodicColumns,
    "public_schema": publicSchema,
    "witness_schema": witnessSchema,
    "rows": info.rows,
    "rows_scope":
      "rows/logical_rows=128 from pinned descriptor; domain_rows=2^8=256 is " &
      "the HidingFRI committed PCS domain (committed_degree_bits=8) for 128 " &
      "logical rows; hiding/PCS domain doubling is profile-specific, not " &
      "additional logical rows",
    "domain_rows": 1'u32 shl info.committedBits,
    "k": info.committedBits,
    "instance_columns": instanceColumns,
    "public_values": publicValues,
    "witness_bytes": spec.witness.len,
    "expected_public_bytes": spec.expectedPublicBytes,
    "instances_bytes": expectedPublic.len,
    "proof_bytes": proofBytesNode,
    "proof_bytes_min": proofMinObserved,
    "proof_bytes_max": proofMaxObserved,
    "proof_bytes_variable": true,
    "setup_ms_min": minOf(setupTimes),
    "setup_ms_p50": percentile(setupTimes, 50),
    "setup_ms_p95": percentile(setupTimes, 95),
    "setup_ms_max": maxOf(setupTimes),
    "runs": runs,
    "warmup": warmup,
    "valid_samples": runs,
    "warm_valid_samples": runs,
    "warm_honest_proofs_verified": warmupVerified + warmVerified,
    "valid_samples_all_verified": true,
    "warm_prove_ms_min": minOf(warmProveTimes),
    "warm_prove_ms_p50": percentile(warmProveTimes, 50),
    "warm_prove_ms_p95": percentile(warmProveTimes, 95),
    "warm_prove_ms_max": maxOf(warmProveTimes),
    "warm_verify_ms_min": minOf(warmVerifyTimes),
    "warm_verify_ms_p50": percentile(warmVerifyTimes, 50),
    "warm_verify_ms_p95": percentile(warmVerifyTimes, 95),
    "warm_verify_ms_max": maxOf(warmVerifyTimes),
    "cold_runs": coldRuns,
    "cold_valid_samples": coldRuns,
    "cold_honest_proofs_verified": coldVerified,
    "cold_all_proofs_verified": true,
    "cold_prove_ms_min": minOf(coldProveTimes),
    "cold_prove_ms_p50": percentile(coldProveTimes, 50),
    "cold_prove_ms_p95": percentile(coldProveTimes, 95),
    "cold_prove_ms_max": maxOf(coldProveTimes),
    "cold_verify_ms_min": minOf(coldVerifyTimes),
    "cold_verify_ms_p50": percentile(coldVerifyTimes, 50),
    "cold_verify_ms_p95": percentile(coldVerifyTimes, 95),
    "cold_verify_ms_max": maxOf(coldVerifyTimes),
    "cold_total_ms_min": minOf(coldTotalTimes),
    "cold_total_ms_p50": percentile(coldTotalTimes, 50),
    "cold_total_ms_p95": percentile(coldTotalTimes, 95),
    "cold_total_ms_max": maxOf(coldTotalTimes),
    "invalid_runs": invalidRuns,
    "invalid_rejected_count": invalidFalseCount + invalidErrorCount,
    "invalid_accepted_count": invalidAcceptedCount,
    "invalid_proof_accepted": false,
    "invalid_rejected_ok_false_count": invalidFalseCount,
    "invalid_rejected_error_count": invalidErrorCount,
    "invalid_verify_ms_min": minOf(invalidTimes),
    "invalid_verify_ms_p50": percentile(invalidTimes, 50),
    "invalid_verify_ms_p95": percentile(invalidTimes, 95),
    "invalid_verify_ms_max": maxOf(invalidTimes),
    "wasi_linear_memory_bytes": linearMemoryNode(
      maxLinearPages, defined(wasm32)),
    "wasi_linear_memory_scope": linearScopeText(),
    "raw_sample_units": "ms",
    "raw_samples": rawSamples,
  }
  result = record
  mergeMetadata(result, meta)

proc main() =
  let runs = effectiveCount("PLONK_BN254_FRI_BENCH_RUNS", DefaultRuns)
  let warmup = effectiveCount("PLONK_BN254_FRI_BENCH_WARMUP", DefaultWarmup)
  let coldRuns = effectiveCount(
    "PLONK_BN254_FRI_BENCH_COLD_RUNS", DefaultColdRuns)
  let invalidRuns = effectiveCount(
    "PLONK_BN254_FRI_BENCH_INVALID_RUNS", DefaultInvalidRuns)
  if runs < 20:
    fail("benchmark runs must be >= 20 for evidence (got " & $runs & ")")
  if warmup < 2:
    fail("benchmark warmup must be >= 2 for evidence (got " & $warmup & ")")
  if coldRuns < 20:
    fail("benchmark cold runs must be >= 20 for evidence (got " & $coldRuns & ")")
  if invalidRuns < 20:
    fail("benchmark invalid runs must be >= 20 for evidence (got " & $invalidRuns & ")")

  let meta = loadMeta()
  if defined(wasm32):
    let expectedWasm = getEnv("PLONK_BN254_FRI_BENCH_WASM_BYTES")
    if expectedWasm.len > 0:
      let wasmBytes = meta{"wasm_bytes"}
      if wasmBytes.isNil or wasmBytes.kind != JInt or wasmBytes.getInt <= 0:
        fail("WASI metadata must contain positive wasm_bytes")
      if $wasmBytes.getInt != expectedWasm:
        fail("PLONK_BN254_FRI_BENCH_WASM_BYTES differs from metadata wasm_bytes")

  let records = @[
    runAir[PlonkBn254AddFri](makeAddSpec(), runs, warmup, coldRuns, invalidRuns, meta),
    runAir[PlonkBn254MulAddFri](makeMulAddSpec(), runs, warmup, coldRuns, invalidRuns, meta),
    runAir[PlonkBn254U128Fri](makeU128Spec(), runs, warmup, coldRuns, invalidRuns, meta),
  ]
  for record in records:
    echo "PLONK_BN254_FRI_BENCH_JSON ", $record
  echo "PLONK_BN254_FRI_BENCH_EXECUTED 3"
  echo "PLONK_BN254_FRI_BENCH_FAILED 0"

main()
