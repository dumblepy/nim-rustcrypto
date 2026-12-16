## Shared Native/WASI Nim consumer for the consumer-owned external circuits.
##
## Profiles (all compile-time Rust `ApprovedCircuit`s, never built-in ids):
##   * `0x2_0002` two-path-u128       (k=14, witness 2256 B, 4 public values)
##   * `0x2_0003` two-path-u128-prf   (k=14, witness 2320 B, 6 public values)
##   * `0x2_0004` prf                 (k=8,  witness 96 B,   1 public value)
##
## The same source, embedded public fixtures and assertions run on Native and
## wasm32-wasip1/Wasmer.  Public proof/instances/digest fixtures are embedded
## with `staticRead`; no filesystem preopen is needed for the normal run.  The
## deterministic synthetic witness is constructed in memory only and is never
## written to disk or logged.
##
## Optional arguments (used by the standalone gate for Native<->WASI proof
## exchange):
##   --emit DIR         write generated public proofs to DIR (no witness)
##   --verify-dir DIR   verify proof files produced by the other target

import std/[os, strutils]

import ./zakura_external_prf_link
import ./zakura_external_two_path_u128 as u128mod
import ./zakura_external_prf as compmod
import ./zakura_external_prf_unit as unitmod

const
  FixtureDir = currentSourcePath.parentDir / "../../../tests/fixtures/zakura/external"
  TwoPathProof = staticRead(FixtureDir / "two-path-u128.proof")
  TwoPathInstances = staticRead(FixtureDir / "two-path-u128.instances")
  TwoPathVkDigest = staticRead(FixtureDir / "two-path-u128.vk_digest")
  TwoPathParamsDigest = staticRead(FixtureDir / "two-path-u128.params_digest")
  CompositeProof = staticRead(FixtureDir / "two-path-u128-prf.proof")
  CompositeInstances = staticRead(FixtureDir / "two-path-u128-prf.instances")
  CompositeVkDigest = staticRead(FixtureDir / "two-path-u128-prf.vk_digest")
  CompositeParamsDigest = staticRead(FixtureDir / "two-path-u128-prf.params_digest")
  UnitProof = staticRead(FixtureDir / "prf.proof")
  UnitInstances = staticRead(FixtureDir / "prf.instances")
  UnitVkDigest = staticRead(FixtureDir / "prf.vk_digest")
  UnitParamsDigest = staticRead(FixtureDir / "prf.params_digest")

  FieldLen = 32
  MerkleDepth = 32
  Limbs = 8

type
  Fixture = object
    proof: seq[byte]
    instances: seq[byte]
    vkDigest: seq[byte]
    paramsDigest: seq[byte]

var
  executed = 0
  failed = 0

proc check(condition: bool, label: string) =
  inc executed
  if not condition:
    inc failed
    echo "EXTERNAL_CHECK_FAIL ", label
    quit(1)

proc embeddedBytes(data: string): seq[byte] =
  result = newSeq[byte](data.len)
  if data.len > 0:
    copyMem(addr result[0], unsafeAddr data[0], data.len)

proc binaryString(bytes: seq[byte]): string =
  result = newString(bytes.len)
  if bytes.len > 0:
    copyMem(addr result[0], unsafeAddr bytes[0], bytes.len)

proc parseHexDigest(text: string): seq[byte] =
  let trimmed = text.strip()
  if trimmed.len != 64:
    raise newException(ValueError, "fixture digest must be 64 hex chars")
  result = newSeq[byte](32)
  for index in 0 ..< 32:
    result[index] = byte(parseHexInt(trimmed[2 * index .. 2 * index + 1]))

proc loadFixture(proof, instances, vkDigest, paramsDigest: string): Fixture =
  Fixture(
    proof: embeddedBytes(proof),
    instances: embeddedBytes(instances),
    vkDigest: parseHexDigest(vkDigest),
    paramsDigest: parseHexDigest(paramsDigest),
  )

proc flipped(bytes: seq[byte], index: int): seq[byte] =
  result = bytes
  result[index] = result[index] xor 1'u8

proc rawFieldBE(limbs: array[4, uint64]): array[32, byte] =
  ## Canonical big-endian `Fp` bytes for a `from_raw` little-endian limb value.
  for limbIndex in 0 ..< 4:
    for byteIndex in 0 ..< 8:
      let value = byte((limbs[limbIndex] shr (8 * byteIndex)) and 0xff'u64)
      result[31 - (limbIndex * 8 + byteIndex)] = value

proc rawFieldLE(limbs: array[4, uint64]): array[32, byte] =
  ## Canonical little-endian Pasta `Repr` bytes for a `from_raw` value.
  for limbIndex in 0 ..< 4:
    for byteIndex in 0 ..< 8:
      let value = byte((limbs[limbIndex] shr (8 * byteIndex)) and 0xff'u64)
      result[limbIndex * 8 + byteIndex] = value

proc smallFieldBE(value: uint64): array[32, byte] =
  rawFieldBE([value, 0'u64, 0'u64, 0'u64])

proc appendPath(witness: var seq[byte], leaf: uint64, otherLeaf: uint64,
                firstDirection: byte) =
  witness.add(smallFieldBE(leaf))
  witness.add(smallFieldBE(otherLeaf)) # level-0 sibling
  for level in 1 ..< MerkleDepth:
    witness.add(smallFieldBE(1000'u64 + uint64(level)))
  witness.add(firstDirection)
  for level in 1 ..< MerkleDepth:
    witness.add(if level mod 2 == 0: 1'u8 else: 0'u8)

proc appendU128LE(witness: var seq[byte], value: uint64) =
  ## Our synthetic test amounts fit in 64 bits; the upper 8 bytes are zero.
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
  ## Synthetic test-only witness matching the public fixture statement.  It is
  ## built in memory and never written or logged.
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

proc expectRaisesStatus(label: string, allowed: openArray[cint],
                        action: proc()) =
  var raised = false
  try:
    action()
  except ZakuraExternalConsumerError as error:
    raised = allowed.contains(error.status)
    if not raised:
      echo "EXTERNAL_CHECK_FAIL ", label, " status=", error.status, " ", error.msg
      inc failed
      quit(1)
  inc executed
  if not raised:
    echo "EXTERNAL_CHECK_FAIL ", label, " (no exception)"
    inc failed
    quit(1)

# ---------------------------------------------------------------------------
# 0x2_0002 two-path-u128
# ---------------------------------------------------------------------------

proc runTwoPath(verifyDir, emitDir: string, doProve: bool) =
  let fixture = loadFixture(TwoPathProof, TwoPathInstances,
    TwoPathVkDigest, TwoPathParamsDigest)
  check(fixture.proof.len > 0 and fixture.instances.len == 164 and
    fixture.vkDigest.len == 32 and fixture.paramsDigest.len == 32,
    "two-path fixture shape")
  check(u128mod.ZakuraExternalTwoPathU128CircuitId == 0x2_0002'u32 and
    u128mod.ZakuraExternalTwoPathU128WitnessLen == 2256 and
    u128mod.ZakuraExternalTwoPathU128PublicValues == 4,
    "two-path profile constants")

  var prepared = u128mod.ZakuraExternalTwoPathU128.prepare()
  check(prepared.vkDigest() == fixture.vkDigest, "two-path vk digest pin")
  check(prepared.paramsDigest() == fixture.paramsDigest,
    "two-path params digest pin")
  check(u128mod.ZakuraExternalTwoPathU128.encodeInstances(
      fixture.instances[36 .. ^1]) == fixture.instances,
    "two-path instances encoding")
  check(u128mod.verify(prepared, fixture.proof, fixture.instances),
    "two-path fixture verify")
  check(u128mod.verifyPinned(prepared, fixture.vkDigest,
      fixture.proof, fixture.instances),
    "two-path fixture verifyPinned")

  let wrongPublic = flipped(fixture.instances, fixture.instances.len - 1)
  check(not u128mod.verify(prepared, fixture.proof, wrongPublic),
    "two-path wrong public rejected")
  check(not u128mod.verifyPinned(prepared, fixture.vkDigest,
      fixture.proof, wrongPublic),
    "two-path pinned wrong public rejected")

  let tamperedProof = flipped(fixture.proof, fixture.proof.len div 2)
  var tamperRejected = false
  try:
    tamperRejected = not u128mod.verify(prepared, tamperedProof,
      fixture.instances)
  except u128mod.ZakuraExternalTwoPathU128Error as error:
    tamperRejected = error.status in [8.cint, 9.cint, 22.cint]
  check(tamperRejected, "two-path tampered proof rejected")

  expectRaisesStatus("two-path truncated instances rejected", [8.cint, 9.cint, 22.cint, 24.cint],
    proc() =
      discard u128mod.verify(prepared, fixture.proof,
        fixture.instances[0 ..< fixture.instances.len - 1]))

  let wrongDigest = flipped(fixture.vkDigest, 0)
  expectRaisesStatus("two-path wrong pinned digest rejected", [23.cint],
    proc() =
      discard u128mod.verifyPinned(prepared, wrongDigest,
        fixture.proof, fixture.instances))
  expectRaisesStatus("two-path wrong pin length rejected", [9.cint],
    proc() =
      discard u128mod.verifyPinned(prepared, fixture.vkDigest[0 ..< 31],
        fixture.proof, fixture.instances))

  expectRaisesStatus("two-path wrong k rejected", [15.cint, 27.cint],
    proc() =
      discard u128mod.ZakuraExternalTwoPathU128.prepare(13'u32))

  # Profile isolation: a handle from another external circuit is rejected.
  expectRaisesStatus("two-path rejects other profile handle", [32.cint],
    proc() =
      var unitPrepared = unitmod.ZakuraExternalPrfUnit.prepare()
      try:
        discard u128mod.ZakuraExternalTwoPathU128.verify(
          u128mod.ZakuraExternalTwoPathU128Prepared(
            handle: unitPrepared.handle),
          fixture.proof, fixture.instances)
      finally:
        unitPrepared.release())

  if verifyDir.len > 0:
    let externalProof = embeddedBytes(readFile(verifyDir / "two-path-u128.proof"))
    check(u128mod.verifyPinned(prepared, fixture.vkDigest,
        externalProof, fixture.instances),
      "two-path cross-target proof verifyPinned")

  if doProve:
    let witness = deterministicBaseWitness()
    let proof = u128mod.prove(prepared, witness, fixture.instances)
    check(proof.len > 0, "two-path prove non-empty")
    check(u128mod.verify(prepared, proof, fixture.instances),
      "two-path prove verify")
    check(u128mod.verifyPinned(prepared, prepared.vkDigest(),
        proof, fixture.instances),
      "two-path prove verifyPinned")
    if emitDir.len > 0:
      writeFile(emitDir / "two-path-u128.proof", binaryString(proof))

  let handle = prepared.handle
  prepared.release()
  check(u128mod.releaseStatus(handle) != 0, "two-path double release rejected")
  echo "EXTERNAL_PROFILE 0x20002 fixture=pass prove=", (if doProve: "pass" else: "skipped")

# ---------------------------------------------------------------------------
# 0x2_0003 two-path-u128-prf
# ---------------------------------------------------------------------------

proc runComposite(verifyDir, emitDir: string, doProve: bool) =
  let fixture = loadFixture(CompositeProof, CompositeInstances,
    CompositeVkDigest, CompositeParamsDigest)
  check(fixture.proof.len > 0 and fixture.instances.len == 228 and
    fixture.vkDigest.len == 32 and fixture.paramsDigest.len == 32,
    "composite fixture shape")
  check(compmod.ZakuraExternalCircuitId == 0x2_0003'u32 and
    compmod.ZakuraExternalWitnessLen == 2320 and
    compmod.ZakuraExternalPublicValues == 6,
    "composite profile constants")

  var prepared = compmod.ZakuraExternalPrf.prepare()
  check(prepared.vkDigest() == fixture.vkDigest,
    "composite vk digest pin")
  check(prepared.paramsDigest() == fixture.paramsDigest,
    "composite params digest pin")
  check(compmod.ZakuraExternalPrf.encodeInstances(
      fixture.instances[36 .. ^1]) == fixture.instances,
    "composite instances encoding")
  check(compmod.verify(prepared, fixture.proof, fixture.instances),
    "composite fixture verify")
  check(compmod.verifyPinned(prepared, fixture.vkDigest,
      fixture.proof, fixture.instances),
    "composite fixture verifyPinned")

  let wrongPublic = flipped(fixture.instances, fixture.instances.len - 1)
  check(not compmod.verify(prepared, fixture.proof, wrongPublic),
    "composite wrong public rejected")
  check(not compmod.verifyPinned(prepared, fixture.vkDigest,
      fixture.proof, wrongPublic),
    "composite pinned wrong public rejected")

  let tamperedProof = flipped(fixture.proof, fixture.proof.len div 2)
  var tamperRejected = false
  try:
    tamperRejected = not compmod.verify(prepared, tamperedProof,
      fixture.instances)
  except compmod.ZakuraExternalError as error:
    tamperRejected = error.status in [8.cint, 9.cint, 22.cint]
  check(tamperRejected, "composite tampered proof rejected")

  expectRaisesStatus("composite truncated instances rejected",
    [8.cint, 9.cint, 22.cint, 24.cint],
    proc() =
      discard compmod.verify(prepared, fixture.proof,
        fixture.instances[0 ..< fixture.instances.len - 1]))

  let wrongDigest = flipped(fixture.vkDigest, 0)
  expectRaisesStatus("composite wrong pinned digest rejected", [23.cint],
    proc() =
      discard compmod.verifyPinned(prepared, wrongDigest,
        fixture.proof, fixture.instances))
  expectRaisesStatus("composite wrong pin length rejected", [9.cint],
    proc() =
      discard compmod.verifyPinned(prepared, fixture.vkDigest[0 ..< 31],
        fixture.proof, fixture.instances))

  expectRaisesStatus("composite wrong k rejected", [15.cint, 27.cint],
    proc() =
      discard compmod.ZakuraExternalPrf.prepare(13'u32))

  expectRaisesStatus("composite rejects unit profile handle", [32.cint],
    proc() =
      var unitPrepared = unitmod.ZakuraExternalPrfUnit.prepare()
      try:
        discard compmod.ZakuraExternalPrf.verify(
          compmod.ZakuraExternalPrepared(handle: unitPrepared.handle),
          fixture.proof, fixture.instances)
      finally:
        unitPrepared.release())

  if verifyDir.len > 0:
    let externalProof =
      embeddedBytes(readFile(verifyDir / "two-path-u128-prf.proof"))
    check(compmod.verifyPinned(prepared, fixture.vkDigest,
        externalProof, fixture.instances),
      "composite cross-target proof verifyPinned")

  if doProve:
    let witness = deterministicCompositeWitness()
    let proof = compmod.prove(prepared, witness, fixture.instances)
    check(proof.len > 0, "composite prove non-empty")
    check(compmod.verify(prepared, proof, fixture.instances),
      "composite prove verify")
    check(compmod.verifyPinned(prepared, prepared.vkDigest(),
        proof, fixture.instances),
      "composite prove verifyPinned")
    if emitDir.len > 0:
      writeFile(emitDir / "two-path-u128-prf.proof", binaryString(proof))

  let handle = prepared.handle
  prepared.release()
  check(compmod.releaseStatus(handle) != 0, "composite double release rejected")
  echo "EXTERNAL_PROFILE 0x20003 fixture=pass prove=", (if doProve: "pass" else: "skipped")

# ---------------------------------------------------------------------------
# 0x2_0004 single PRF
# ---------------------------------------------------------------------------

proc runUnit(verifyDir, emitDir: string, doProve: bool) =
  let fixture = loadFixture(UnitProof, UnitInstances,
    UnitVkDigest, UnitParamsDigest)
  check(fixture.proof.len > 0 and fixture.instances.len == 68 and
    fixture.vkDigest.len == 32 and fixture.paramsDigest.len == 32,
    "unit fixture shape")
  check(unitmod.ZakuraPrfUnitCircuitId == 0x2_0004'u32 and
    unitmod.ZakuraPrfUnitWitnessLen == 96 and
    unitmod.ZakuraPrfUnitPublicValues == 1,
    "unit profile constants")

  var prepared = unitmod.ZakuraExternalPrfUnit.prepare()
  check(prepared.vkDigest() == fixture.vkDigest, "unit vk digest pin")
  check(prepared.paramsDigest() == fixture.paramsDigest,
    "unit params digest pin")
  check(unitmod.ZakuraExternalPrfUnit.encodeInstances(
      fixture.instances[36 .. ^1]) == fixture.instances,
    "unit instances encoding")
  check(unitmod.verify(prepared, fixture.proof, fixture.instances),
    "unit fixture verify")
  check(unitmod.verifyPinned(prepared, fixture.vkDigest,
      fixture.proof, fixture.instances),
    "unit fixture verifyPinned")

  let wrongPublic = flipped(fixture.instances, fixture.instances.len - 1)
  check(not unitmod.verify(prepared, fixture.proof, wrongPublic),
    "unit wrong public rejected")
  check(not unitmod.verifyPinned(prepared, fixture.vkDigest,
      fixture.proof, wrongPublic),
    "unit pinned wrong public rejected")

  let tamperedProof = flipped(fixture.proof, fixture.proof.len div 2)
  var tamperRejected = false
  try:
    tamperRejected = not unitmod.verify(prepared, tamperedProof,
      fixture.instances)
  except unitmod.ZakuraPrfUnitError as error:
    tamperRejected = error.status in [8.cint, 9.cint, 22.cint]
  check(tamperRejected, "unit tampered proof rejected")

  expectRaisesStatus("unit truncated instances rejected",
    [8.cint, 9.cint, 22.cint, 24.cint],
    proc() =
      discard unitmod.verify(prepared, fixture.proof,
        fixture.instances[0 ..< fixture.instances.len - 1]))

  let wrongDigest = flipped(fixture.vkDigest, 0)
  expectRaisesStatus("unit wrong pinned digest rejected", [23.cint],
    proc() =
      discard unitmod.verifyPinned(prepared, wrongDigest,
        fixture.proof, fixture.instances))
  expectRaisesStatus("unit wrong pin length rejected", [9.cint],
    proc() =
      discard unitmod.verifyPinned(prepared, fixture.vkDigest[0 ..< 31],
        fixture.proof, fixture.instances))

  expectRaisesStatus("unit wrong k rejected", [15.cint, 27.cint],
    proc() =
      discard unitmod.ZakuraExternalPrfUnit.prepare(14'u32))

  if verifyDir.len > 0:
    let externalProof = embeddedBytes(readFile(verifyDir / "prf.proof"))
    check(unitmod.verifyPinned(prepared, fixture.vkDigest,
        externalProof, fixture.instances),
      "unit cross-target proof verifyPinned")

  if doProve:
    let witness = deterministicUnitWitness()
    let proof = unitmod.prove(prepared, witness, fixture.instances)
    check(proof.len > 0, "unit prove non-empty")
    check(unitmod.verify(prepared, proof, fixture.instances),
      "unit prove verify")
    check(unitmod.verifyPinned(prepared, prepared.vkDigest(),
        proof, fixture.instances),
      "unit prove verifyPinned")
    if emitDir.len > 0:
      writeFile(emitDir / "prf.proof", binaryString(proof))

  let handle = prepared.handle
  prepared.release()
  check(unitmod.releaseStatus(handle) != 0, "unit double release rejected")
  echo "EXTERNAL_PROFILE 0x20004 fixture=pass prove=", (if doProve: "pass" else: "skipped")

proc main() =
  var emitDir = ""
  var verifyDir = ""
  var index = 0
  let args = commandLineParams()
  while index < args.len:
    case args[index]
    of "--emit":
      if index + 1 >= args.len:
        quit("--emit requires a directory", 2)
      emitDir = args[index + 1]
      index += 2
    of "--verify-dir":
      if index + 1 >= args.len:
        quit("--verify-dir requires a directory", 2)
      verifyDir = args[index + 1]
      index += 2
    else:
      quit("unknown argument: " & args[index], 2)

  let doProve = verifyDir.len == 0 or emitDir.len > 0
  runTwoPath(verifyDir, emitDir, doProve)
  runComposite(verifyDir, emitDir, doProve)
  runUnit(verifyDir, emitDir, doProve)

  echo "EXTERNAL_TESTS_EXECUTED ", executed
  echo "EXTERNAL_TESTS_FAILED ", failed
  if failed != 0:
    quit(1)
  echo "NIM_EXTERNAL_CONSUMER=PASS"

main()
