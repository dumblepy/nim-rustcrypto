## Shared Native/WASI benchmark driver for the Plonky3 FRI migration AIR
## `(10, 2)` revision 2 (256-row common multi statement over Goldilocks).
##
## This file follows the same measurement boundary, percentile formula,
## JSONL schema v2 shape, environment contract and wait4 RSS helper protocol
## as `examples/halo2-kzg-migration/nim/bench.nim` used for Pasta/IPA.  The
## consumer-owned typed FRI API `Halo2KzgMigrationFri` is used directly:
## `inspect` (descriptor setup), `prove`, `verify` and `verifyPinned`.
##
## FRI is transparent and stateless: there is no SRS, proving key, verifying
## key artifact or keygen/prepare phase.  Descriptor inspection and pin
## validation are measured as `setup_*`; unavailable IPA-style prepare/keygen/
## params/VK/PK/SRS metrics are recorded as JSON null with explicit reasons.
##
## The witness is a deterministic 16-byte in-memory synthetic witness
## (`advice0_start=1`, redundant `advice1_start=2`, both canonical little-endian
## Goldilocks fields).  It is never written to disk or logged.
##
## Environment:
##   `HALO2_KZG_BENCH_RUNS`   measured runs per profile (default 20, must be >= 20)
##   `HALO2_KZG_BENCH_WARMUP` warmup iterations (default 2, must be >= 2)

import std/[algorithm, monotimes, os, strutils]

import rustcrypto/algorithm/plonky3_app
import ./halo2_kzg_migration_fri

const
  BenchRuns {.intdefine.} = 20
  BenchWarmup {.intdefine.} = 2
  BenchSchema = "halo2-kzg-migration-bench-v2"
  BenchTarget =
    when defined(rustcryptoWasi) or defined(wasi) or defined(wasm32):
      "wasi"
    else:
      "native"
  Implementation = "plonky3-external-air-fri"
  Scheme = "plonky3-hiding-fri-goldilocks"
  CurveField = "goldilocks64/320-bit-challenge"
  SecurityModel =
    "classical-128-bit target; transparent HidingFRI/Poseidon2 over Goldilocks with 320-bit degree-5 challenge; not post-quantum; experimental/unaudited"
  SecurityParameters =
    "Goldilocks64 base field; binomial extension challenge degree 5 (320 bits); " &
    "Poseidon2 width 12 rate 8 capacity 4; HidingFRI log_blowup=5 (32x), " &
    "num_queries=48, log_final_poly_len=0, max_log_arity=1, " &
    "batch_proof_of_work_bits=16, query_proof_of_work_bits=16, " &
    "ood_proof_of_work_bits=16, commit_proof_of_work_bits=0, " &
    "hiding_random_codewords=5, hiding_salt_elems=4, mmcs_cap_height=0; " &
    "application security floor 127 bits; proven security report 127 bits; " &
    "classical 128-bit target is a design target, not a verified guarantee"
  FixtureRevision = "halo2-kzg-migration-fri-fixtures-v1"
  FixtureSet = "fri/v2"
  FriFixtureDir =
    currentSourcePath.parentDir / "../../../tests/fixtures/halo2_kzg_migration/fri"
  FriManifestJson = staticRead(FriFixtureDir / "manifest.json")
  FriV2DescriptorText = staticRead(FriFixtureDir / "v2/fixture.descriptor")
  FriV2PublicText = staticRead(FriFixtureDir / "v2/fixture.public")
  FriV2DescriptorDigestText = staticRead(FriFixtureDir / "v2/fixture.descriptor.sha256")

  Statement =
    "k=n/a committed_degree_bits=9 witness 16B two canonical LE Goldilocks fields " &
    "s=1 and b_start=2 (b_start constrained =2s), 256 rows a[r]=s+r and b[r]=2*a[r], " &
    "progression a[r+1]=a[r]+1 rows 0..254 no wrap, all rows a[r] 16-bit unsigned via " &
    "16 boolean bits + recomposition, public flattened " &
    "[instance0_value0,instance0_value1,instance1_value0,instance1_value1]=[1,2,2,4]"

  MeasurementBoundary =
    "typed consumer Nim API boundary: Halo2KzgMigrationFri inspect/prove/verify/verifyPinned; " &
    "same Nim release flags, percentile formula, wait4 RSS helper and JSONL schema as the IPA benchmark; " &
    "one fresh process per profile and target"
  ProcessIsolation =
    "one fresh process for the FRI profile and target; the first descriptor inspect is process-cold and " &
    "subsequent warm inspect repeats validate the same pinned descriptor in the same process"
  DescriptorUnavailableReason = "not-applicable"
  PrepareUnavailableReason =
    "transparent stateless FRI has no SRS/params preparation, keygen, prepared handle or release lifecycle; " &
    "descriptor inspect and pin validation are measured in setup_*"
  SetupUnavailableReason = "not-applicable"
  KeygenUnavailableReason =
    "transparent stateless FRI has no trusted setup or keygen phase"
  ParamsUnavailableReason =
    "transparent HidingFRI has no SRS/params artifact; the verifier holds only the pinned static AIR descriptor"
  VkUnavailableReason =
    "transparent HidingFRI has no VK artifact; verifier configuration is derived from the pinned descriptor and fixed profile"
  PkUnavailableReason =
    "transparent HidingFRI has no PK/SRS artifact; the prover uses only the fixed profile and OS entropy per proof"
  SrsUnavailableReason =
    "transparent FRI has no trusted setup or SRS artifact"
  DoubleReleaseUnavailableReason =
    "stateless FRI has no prepared handle or release lifecycle"
  CircuitMetadataNote =
    "rows/logical_rows=256 from the descriptor/statement; committed_degree_bits=9 is the " &
    "HidingFRI committed PCS domain (512) and does not add logical rows; descriptor " &
    "constraint_count_bound=64, max_constraint_degree=2, quotient_chunks=4; exact symbolic " &
    "constraint count is not exposed through the Nim public API"
  WitnessLen = 16
  SetupWarmSamples = 2

  OffsetDigests = 24
  OffsetTraceRows = 152
  OffsetCommittedDegreeBits = 156
  OffsetTraceWidth = 160
  OffsetPublicCount = 164
  OffsetMaxConstraintDegree = 168
  OffsetConstraintCountBound = 172
  OffsetQuotientChunks = 176
  OffsetPreprocessingColumns = 180
  OffsetPeriodicColumns = 184
  OffsetNextRowCount = 188
  OffsetNextRowColumns = 192
  OffsetWitnessBytes = 204
  OffsetPublicBytes = 208
  OffsetMaxProofBytes = 212
  OffsetMaxDecodeAllocBytes = 216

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

proc startsWithMagic(bytes: openArray[byte]; magic: string): bool =
  if bytes.len < magic.len:
    return false
  for index in 0 ..< magic.len:
    if bytes[index] != byte(ord(magic[index])):
      return false
  true

proc friWitness(startValue: uint64): seq[byte] =
  ## Deterministic test-only synthetic witness: two canonical little-endian
  ## Goldilocks fields `advice0_start=startValue` and redundant
  ## `advice1_start=2*startValue`. Never written or logged.
  result = newSeqOfCap[byte](WitnessLen)
  for value in [startValue, 2'u64 * startValue]:
    for index in 0 ..< 8:
      result.add byte((value shr (8 * index)) and 0xFF'u64)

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
    "sampled after setup/warmup/prove/verify/invalid-verify via " &
    "__builtin_wasm_memory_size(0) in the benchmark source; capacity=pages*65536; " &
    "sampled capacity, not allocator usage, growth is grow-only"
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

proc joinedSchema(schema: openArray[string]): string =
  result = ""
  for index, name in schema:
    if index > 0:
      result.add ","
    result.add name

proc main() =
  let runs = effectiveCount("HALO2_KZG_BENCH_RUNS", BenchRuns)
  let warmup = effectiveCount("HALO2_KZG_BENCH_WARMUP", BenchWarmup)
  if runs < 20:
    fail("benchmark runs must be >= 20 for evidence (got " & $runs & ")")
  if warmup < 2:
    fail("benchmark warmup must be >= 2 for evidence (got " & $warmup & ")")

  if FriManifestJson.len == 0 or
      not FriManifestJson.contains(FixtureRevision) or
      not FriManifestJson.contains("\"current_air_revision\": 2"):
    fail("embedded FRI fixture manifest missing pinned revision/air revision")
  if strip(FriV2DescriptorDigestText) !=
      Halo2KzgMigrationFriDescriptorDigestHex:
    fail("embedded FRI fixture descriptor digest text mismatch")
  let fixtureDescriptor = textBytes(FriV2DescriptorText)
  if fixtureDescriptor.len != Halo2KzgMigrationFriDescriptorBytes:
    fail("embedded FRI fixture descriptor length mismatch")
  if not Halo2KzgMigrationFri.validateDescriptorManifest(fixtureDescriptor):
    fail("embedded FRI fixture descriptor failed independent pin validation")
  let fixturePublic = textBytes(FriV2PublicText)
  let expectedPublic = Halo2KzgMigrationFri.expectedPublicValues(
    @[1'u64, 2'u64, 2'u64, 4'u64])
  if fixturePublic != expectedPublic:
    fail("independently built FRI expected public differs from fixture pin")
  if not Halo2KzgMigrationFri.validatePublicValues(expectedPublic):
    fail("independently built FRI expected public validation failed")

  let witness = friWitness(1'u64)
  if witness.len != WitnessLen:
    fail("deterministic synthetic FRI witness length mismatch")
  let providerMaxProofLen = Plonky3ExampleBackend.maxProofLen
  if providerMaxProofLen <= Plonky3AppHeaderLen or
      providerMaxProofLen > Plonky3AppMaxProofLen:
    fail("FRI provider maxProofLen is outside the validated bounds")

  var maxLinearPages: uint32 = 0

  # Setup: cold descriptor inspect + pin/schema/limit validation.
  let setupColdStart = nowNs()
  let descriptor = Halo2KzgMigrationFri.inspect()
  let setupColdMs = elapsedMs(setupColdStart)
  sampleLinearMemory(maxLinearPages)
  if descriptor != fixtureDescriptor:
    fail("linked FRI descriptor differs from embedded fixture descriptor")
  if descriptor.len != Halo2KzgMigrationFriDescriptorBytes:
    fail("linked FRI descriptor length mismatch")

  var setupWarmTimes = newSeq[float64](SetupWarmSamples)
  for index in 0 ..< SetupWarmSamples:
    let start = nowNs()
    let again = Halo2KzgMigrationFri.inspect()
    setupWarmTimes[index] = elapsedMs(start)
    sampleLinearMemory(maxLinearPages)
    if again != descriptor:
      fail("warm FRI descriptor inspect returned different descriptor")

  let descriptorSourceDigest = hexSlice(descriptor, OffsetDigests, 32)
  let descriptorLayoutDigest = hexSlice(descriptor, OffsetDigests + 32, 32)
  let descriptorDependencyDigest = hexSlice(descriptor, OffsetDigests + 64, 32)
  let descriptorContextDigest = hexSlice(descriptor, OffsetDigests + 96, 32)
  let traceRows = readU32Le(descriptor, OffsetTraceRows)
  let committedDegreeBits = readU32Le(descriptor, OffsetCommittedDegreeBits)
  let traceWidth = readU32Le(descriptor, OffsetTraceWidth)
  let publicCount = readU32Le(descriptor, OffsetPublicCount)
  let maxConstraintDegree = readU32Le(descriptor, OffsetMaxConstraintDegree)
  let constraintCountBound = readU32Le(descriptor, OffsetConstraintCountBound)
  let quotientChunks = readU32Le(descriptor, OffsetQuotientChunks)
  let preprocessingColumns = readU32Le(descriptor, OffsetPreprocessingColumns)
  let periodicColumns = readU32Le(descriptor, OffsetPeriodicColumns)
  let nextRowCount = readU32Le(descriptor, OffsetNextRowCount)
  var nextColumns = ""
  if nextRowCount != 3'u32:
    fail("unexpected FRI descriptor next-row column count")
  for index in 0 ..< int(nextRowCount):
    if index > 0:
      nextColumns.add ","
    nextColumns.add $readU32Le(descriptor, OffsetNextRowColumns + index * 4)
  if nextColumns != "0,3,4":
    fail("unexpected FRI descriptor next-row columns: " & nextColumns)
  let witnessBytes = readU32Le(descriptor, OffsetWitnessBytes)
  let publicBytes = readU32Le(descriptor, OffsetPublicBytes)
  let maxProofBytes = readU32Le(descriptor, OffsetMaxProofBytes)
  let maxDecodeAllocBytes = readU64Le(descriptor, OffsetMaxDecodeAllocBytes)
  if traceRows != 256'u32 or committedDegreeBits != 9'u32 or
      traceWidth != 21'u32 or publicCount != 4'u32 or
      maxConstraintDegree != 2'u32 or constraintCountBound != 64'u32 or
      quotientChunks != 4'u32 or preprocessingColumns != 0'u32 or
      periodicColumns != 0'u32 or witnessBytes != 16'u32 or
      publicBytes != 94'u32 or maxProofBytes != 262144'u32 or
      maxDecodeAllocBytes != 2097152'u64:
    fail("FRI descriptor shape/limits mismatch")

  var lastProof: seq[byte] = @[]
  var proofMinBytes = high(int)
  var proofMaxBytes = 0

  for _ in 0 ..< warmup:
    let proof = Halo2KzgMigrationFri.prove(witness, expectedPublic).asBytes
    sampleLinearMemory(maxLinearPages)
    if proof.len <= Plonky3AppHeaderLen or proof.len > int(maxProofBytes):
      fail("warmup FRI proof length out of range")
    if not startsWithMagic(proof, "RCP3PRF2"):
      fail("warmup FRI proof RCP3PRF2 magic missing")
    if not Halo2KzgMigrationFri.validateProof(proof):
      fail("warmup FRI proof structural validation failed")
    if proof.len < proofMinBytes: proofMinBytes = proof.len
    if proof.len > proofMaxBytes: proofMaxBytes = proof.len
    if not Halo2KzgMigrationFri.verify(proof, expectedPublic):
      fail("warmup FRI verify returned false")
    sampleLinearMemory(maxLinearPages)
    if not Halo2KzgMigrationFri.verifyPinned(proof, expectedPublic):
      fail("warmup FRI verifyPinned returned false")
    sampleLinearMemory(maxLinearPages)
    lastProof = proof

  var proveTimes = newSeq[float64](runs)
  var verifyTimes = newSeq[float64](runs)
  var verifyPinnedTimes = newSeq[float64](runs)
  for index in 0 ..< runs:
    let proveStart = nowNs()
    let proof = Halo2KzgMigrationFri.prove(witness, expectedPublic).asBytes
    proveTimes[index] = elapsedMs(proveStart)
    sampleLinearMemory(maxLinearPages)
    if proof.len <= Plonky3AppHeaderLen or proof.len > int(maxProofBytes):
      fail("measured FRI proof length out of range")
    if not startsWithMagic(proof, "RCP3PRF2"):
      fail("measured FRI proof RCP3PRF2 magic missing")
    if not Halo2KzgMigrationFri.validateProof(proof):
      fail("measured FRI proof structural validation failed")
    if proof.len < proofMinBytes: proofMinBytes = proof.len
    if proof.len > proofMaxBytes: proofMaxBytes = proof.len
    lastProof = proof

    let verifyStart = nowNs()
    let ok = Halo2KzgMigrationFri.verify(proof, expectedPublic)
    verifyTimes[index] = elapsedMs(verifyStart)
    sampleLinearMemory(maxLinearPages)
    if not ok:
      fail("FRI verify returned false for valid proof")

    let pinnedStart = nowNs()
    let pinnedOk = Halo2KzgMigrationFri.verifyPinned(proof, expectedPublic)
    verifyPinnedTimes[index] = elapsedMs(pinnedStart)
    sampleLinearMemory(maxLinearPages)
    if not pinnedOk:
      fail("FRI verifyPinned returned false for valid proof")

  if lastProof.len == 0 or proofMinBytes == high(int) or proofMaxBytes == 0:
    fail("no FRI proof available for tamper check")
  var tampered = lastProof
  tampered[^1] = tampered[^1] xor 1'u8
  var invalidTimes = newSeq[float64](runs)
  var invalidFalseCount = 0
  var invalidExceptionCount = 0
  for index in 0 ..< runs:
    let invalidStart = nowNs()
    var rejected = false
    try:
      let ok = Halo2KzgMigrationFri.verify(tampered, expectedPublic)
      if not ok:
        rejected = true
        invalidFalseCount += 1
    except ValueError:
      rejected = true
      invalidExceptionCount += 1
    invalidTimes[index] = elapsedMs(invalidStart)
    sampleLinearMemory(maxLinearPages)
    if not rejected:
      fail("tampered FRI proof verified as valid")
  if invalidFalseCount + invalidExceptionCount != runs:
    fail("FRI tampered rejection count mismatch")

  var tamperedPinnedRejected = false
  try:
    tamperedPinnedRejected = not Halo2KzgMigrationFri.verifyPinned(
      tampered, expectedPublic, Halo2KzgMigrationFriDescriptorDigest)
  except ValueError:
    tamperedPinnedRejected = true
  if not tamperedPinnedRejected:
    fail("tampered FRI proof accepted by verifyPinned")

  if not Halo2KzgMigrationFri.verifyPinned(lastProof, expectedPublic):
    fail("final FRI verifyPinned returned false")
  sampleLinearMemory(maxLinearPages)

  let linearPages = linearPagesJson(maxLinearPages, defined(wasm32))
  let linearBytes = linearBytesJson(maxLinearPages, defined(wasm32))
  let profileId = uint64(Plonky3AppProfileId)
  let profileRevision = uint64(Plonky3AppProfileRevision)

  let jsonLine =
    "{\"schema\":\"" & BenchSchema & "\"" &
    ",\"record\":\"halo2-kzg-migration-profile\"" &
    ",\"target\":\"" & BenchTarget & "\"" &
    ",\"implementation\":\"" & Implementation & "\"" &
    ",\"scheme\":\"" & Scheme & "\"" &
    ",\"curve_field\":\"" & CurveField & "\"" &
    ",\"profile_id\":1" &
    ",\"application_profile_id\":" & $profileId &
    ",\"application_profile_revision\":" & $profileRevision &
    ",\"application_profile_unavailable_reason\":null" &
    ",\"comparison_group\":\"common-multi-v2\"" &
    ",\"comparison_role\":\"fri_same_common_multi_v2\"" &
    ",\"measurement_boundary\":\"" & MeasurementBoundary & "\"" &
    ",\"benchmark_process_isolation\":\"" & ProcessIsolation & "\"" &
    ",\"security_target_bits\":128" &
    ",\"security_target_kind\":\"classical-128-bit design target (not a verified guarantee)\"" &
    ",\"security_model\":\"" & SecurityModel & "\"" &
    ",\"security_parameters\":\"" & SecurityParameters & "\"" &
    ",\"full_zk\":true" &
    ",\"circuit_origin\":\"external\"" &
    ",\"circuit\":\"fri\"" &
    ",\"circuit_id\":null" &
    ",\"circuit_version\":null" &
    ",\"circuit_digest\":null" &
    ",\"circuit_identity_unavailable_reason\":\"FRI AIR identity is air_id 10 revision 2 plus descriptor digest; not a Pasta IPA circuit\"" &
    ",\"air_id\":" & $Halo2KzgMigrationFriAirId &
    ",\"air_revision\":" & $Halo2KzgMigrationFriAirRevision &
    ",\"fixture_revision\":\"" & FixtureRevision & "\"" &
    ",\"fixture_set\":\"" & FixtureSet & "\"" &
    ",\"descriptor_digest\":\"" & Halo2KzgMigrationFriDescriptorDigestHex & "\"" &
    ",\"descriptor_bytes\":" & $descriptor.len &
    ",\"source_digest\":\"" & descriptorSourceDigest & "\"" &
    ",\"layout_digest\":\"" & descriptorLayoutDigest & "\"" &
    ",\"dependency_digest\":\"" & descriptorDependencyDigest & "\"" &
    ",\"context_digest\":\"" & descriptorContextDigest & "\"" &
    ",\"descriptor_fields_note\":\"parsed from linked Halo2KzgMigrationFri.inspect descriptor and matched to checked-in fri/v2 descriptor pin\"" &
    ",\"k\":null" &
    ",\"committed_degree_bits\":" & $committedDegreeBits &
    ",\"domain_rows\":" & $(1 shl int(committedDegreeBits)) &
    ",\"domain_rows_basis\":\"FRI committed_degree_bits=9 hiding PCS domain (512) for 256 logical rows; hiding/PCS domain doubling is profile-specific, not additional logical rows\"" &
    ",\"rows\":" & $traceRows &
    ",\"logical_rows\":" & $traceRows &
    ",\"trace_width\":" & $traceWidth &
    ",\"max_constraint_degree\":" & $maxConstraintDegree &
    ",\"constraint_count_bound\":" & $constraintCountBound &
    ",\"quotient_chunks\":" & $quotientChunks &
    ",\"preprocessing_columns\":" & $preprocessingColumns &
    ",\"periodic_columns\":" & $periodicColumns &
    ",\"next_row_columns\":\"" & nextColumns & "\"" &
    ",\"max_proof_bytes\":" & $maxProofBytes &
    ",\"max_decode_alloc_bytes\":" & $maxDecodeAllocBytes &
    ",\"public_field_count\":" & $publicCount &
    ",\"public_bytes\":" & $publicBytes &
    ",\"public_schema\":\"" & joinedSchema(Halo2KzgMigrationFriPublicSchema) & "\"" &
    ",\"witness_schema\":\"" & joinedSchema(Halo2KzgMigrationFriWitnessSchema) & "\"" &
    ",\"statement\":\"" & Statement & "\"" &
    ",\"witness_bytes\":" & $witness.len &
    ",\"instance_columns\":null" &
    ",\"instance_columns_unavailable_reason\":\"FRI descriptor exposes a flattened 4-field public schema rather than IPA instance columns\"" &
    ",\"instance_shape\":\"flattened[4]\"" &
    ",\"instance_values\":4" &
    ",\"warmup\":" & $warmup &
    ",\"runs\":" & $runs &
    ",\"prepare_ms\":null" &
    ",\"prepare_scope\":null" &
    ",\"prepare_params_cache_state\":null" &
    ",\"prepare_process_cold\":null" &
    ",\"prepare_warm_mean_ms\":null" &
    ",\"prepare_warm_min_ms\":null" &
    ",\"prepare_warm_max_ms\":null" &
    ",\"prepare_warm_runs\":null" &
    ",\"prepare_warm_scope\":null" &
    ",\"prepare_warm_params_cache_state\":null" &
    ",\"prepare_params_cache_basis\":null" &
    ",\"prepare_unavailable_reason\":\"" & PrepareUnavailableReason & "\"" &
    ",\"setup_ms\":" & ms3(setupColdMs) &
    ",\"setup_scope\":\"process_cold_descriptor_inspect_pin_validation\"" &
    ",\"setup_process_cold\":true" &
    ",\"setup_warm_mean_ms\":" & ms3(meanOf(setupWarmTimes)) &
    ",\"setup_warm_min_ms\":" & ms3(minOf(setupWarmTimes)) &
    ",\"setup_warm_max_ms\":" & ms3(maxOf(setupWarmTimes)) &
    ",\"setup_warm_runs\":" & $SetupWarmSamples &
    ",\"setup_warm_scope\":\"descriptor_inspect_pin_validation_warm\"" &
    ",\"setup_unavailable_reason\":null" &
    ",\"keygen_ms\":null" &
    ",\"keygen_unavailable_reason\":\"" & KeygenUnavailableReason & "\"" &
    ",\"prove_p50_ms\":" & ms3(percentile(proveTimes, 50)) &
    ",\"prove_p95_ms\":" & ms3(percentile(proveTimes, 95)) &
    ",\"prove_min_ms\":" & ms3(minOf(proveTimes)) &
    ",\"prove_max_ms\":" & ms3(maxOf(proveTimes)) &
    ",\"verify_p50_ms\":" & ms3(percentile(verifyTimes, 50)) &
    ",\"verify_p95_ms\":" & ms3(percentile(verifyTimes, 95)) &
    ",\"verify_min_ms\":" & ms3(minOf(verifyTimes)) &
    ",\"verify_max_ms\":" & ms3(maxOf(verifyTimes)) &
    ",\"verify_pinned_p50_ms\":" & ms3(percentile(verifyPinnedTimes, 50)) &
    ",\"verify_pinned_p95_ms\":" & ms3(percentile(verifyPinnedTimes, 95)) &
    ",\"verify_pinned_min_ms\":" & ms3(minOf(verifyPinnedTimes)) &
    ",\"verify_pinned_max_ms\":" & ms3(maxOf(verifyPinnedTimes)) &
    ",\"verify_pinned_valid\":true" &
    ",\"invalid_proof_runs\":" & $runs &
    ",\"invalid_proof_rejected_count\":" & $(invalidFalseCount + invalidExceptionCount) &
    ",\"invalid_proof_false_count\":" & $invalidFalseCount &
    ",\"invalid_proof_exception_count\":" & $invalidExceptionCount &
    ",\"invalid_proof_rejection_mode\":\"false_or_value_error\"" &
    ",\"invalid_proof_verify_p50_ms\":" & ms3(percentile(invalidTimes, 50)) &
    ",\"invalid_proof_verify_p95_ms\":" & ms3(percentile(invalidTimes, 95)) &
    ",\"invalid_proof_verify_min_ms\":" & ms3(minOf(invalidTimes)) &
    ",\"invalid_proof_verify_max_ms\":" & ms3(maxOf(invalidTimes)) &
    ",\"invalid_proof_rejected\":true" &
    ",\"invalid_proof_pinned_rejected\":true" &
    ",\"double_release_rejected\":null" &
    ",\"double_release_unavailable_reason\":\"" & DoubleReleaseUnavailableReason & "\"" &
    ",\"proof_bytes\":" & $proofMaxBytes &
    ",\"provider_max_proof_len_bytes\":" & $providerMaxProofLen &
    ",\"proof_bytes_min\":" & $proofMinBytes &
    ",\"proof_bytes_max\":" & $proofMaxBytes &
    ",\"proof_bytes_variable\":true" &
    ",\"public_instances_bytes\":" & $expectedPublic.len &
    ",\"params_artifact_bytes\":null" &
    ",\"params_digest\":null" &
    ",\"params_unavailable_reason\":\"" & ParamsUnavailableReason & "\"" &
    ",\"vk_digest\":null" &
    ",\"vk_artifact_bytes\":null" &
    ",\"vk_unavailable_reason\":\"" & VkUnavailableReason & "\"" &
    ",\"pk_digest\":null" &
    ",\"pk_artifact_bytes\":null" &
    ",\"pk_unavailable_reason\":\"" & PkUnavailableReason & "\"" &
    ",\"srs_artifact_bytes\":null" &
    ",\"srs_unavailable_reason\":\"" & SrsUnavailableReason & "\"" &
    ",\"key_artifact_note\":\"transparent FRI has no SRS/PK/VK artifact; descriptor digest is the independent verifier pin\"" &
    ",\"circuit_metadata_note\":\"" & CircuitMetadataNote & "\"" &
    ",\"linear_memory_pages_max_sampled\":" & linearPages &
    ",\"linear_memory_bytes_capacity_max_sampled\":" & linearBytes &
    ",\"linear_memory_page_size_bytes\":65536" &
    ",\"linear_memory_sampling_scope\":\"" & linearScopeText() & "\"}"

  echo "circuit\tid\tk\trows\tsetup_cold_ms\tsetup_warm_mean_ms\tprove_p50_ms\tprove_p95_ms\tverify_p50_ms\tverify_p95_ms\tverify_pinned_p50_ms\tinvalid_p50_ms\tproof_bytes_min\tproof_bytes_max\tpublic_bytes\tparams_bytes"
  echo "fri\t10,n/a\tn/a\t", $traceRows, "\t", ms3(setupColdMs), "\t",
    ms3(meanOf(setupWarmTimes)), "\t", ms3(percentile(proveTimes, 50)), "\t",
    ms3(percentile(proveTimes, 95)), "\t", ms3(percentile(verifyTimes, 50)),
    "\t", ms3(percentile(verifyTimes, 95)), "\t",
    ms3(percentile(verifyPinnedTimes, 50)), "\t",
    ms3(percentile(invalidTimes, 50)), "\t", $proofMinBytes, "\t",
    $proofMaxBytes, "\t", $expectedPublic.len, "\tn/a"
  echo "HALO2_KZG_BENCH_JSON ", jsonLine
  echo "HALO2_KZG_BENCH_EXECUTED 1"
  echo "HALO2_KZG_BENCH_FAILED 0"

main()
