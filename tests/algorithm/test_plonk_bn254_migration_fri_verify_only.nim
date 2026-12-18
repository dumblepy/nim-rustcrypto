## Shared Native/WASI verification suite for the legacy PLONK/BN254 ->
## Plonky3 FRI migration AIRs `(11, 1)` add, `(12, 1)` mul-add and
## `(13, 1)` u128 conservation under the official `plonky3-app-verify-only`
## profile.
##
## The public-only fixture under `tests/fixtures/plonk_bn254_migration/fri` is
## embedded at compile time so Native and WASI run identical bytes and
## assertions without a filesystem preopen. Synthetic witnesses are never
## needed or stored here. The reviewed descriptor pins live in the
## consumer-owned example package.

import std/[json, strutils, unittest]
import ../support/test_event_formatter
import ./utils
import "../../examples/plonky3-external-air/nim/plonk_bn254_migration_fri"
import "../../examples/plonky3-external-air/nim/plonk_bn254_migration_fri_fixture"
import "../../examples/plonky3-external-air/nim/plonky3_app_raw"
import rustcrypto/algorithm/ffi/types
import rustcrypto/algorithm/plonky3_app
import rustcrypto/algorithm/sha256

const
  # Inert legacy-shaped negative vectors. The retired BN254 fixture file is
  # intentionally removed from tests/fixtures; the RCPLK1 envelope shape is
  # reconstructed in memory only for rejection checks.
  LegacyProofHex =
    "5243504c4b31" &
    "0000000000000000000000000000000000000000000000000000000000000000"
  LegacyVkHex =
    "5243504c4b31" &
    "0000000000000000000000000000000000000000000000000000000000000000"
  LegacyInputsHex =
    "0000000000000000000000000000000000000000000000000000000000000000"
  IpaLegacyProof = staticRead(
    "../fixtures/plonk_bn254_migration/add_v1.proof"
  )
  IpaLegacyInstances = staticRead(
    "../fixtures/plonk_bn254_migration/add_v1.instances"
  )
  GoldilocksModulus = 0xFFFF_FFFF_0000_0001'u64
  AirNames = ["add", "mul_add", "u128"]
  ApiProveRaw = "rustcrypto_plonky3_app_prove"

when Plonky3AppProverEnabled:
  {.error: "the verify-only FRI suite must not be built with the prover enabled".}

when declared(plonky3AppProveRaw):
  {.error: "verify-only must not declare the raw plonky3AppProveRaw entry point".}

when compiles(providerHasProve(Plonky3ExampleProvider)):
  {.error: "verify-only must not expose the example providerHasProve hook".}

when compiles(providerProve(
    Plonky3ExampleProvider, 0'u32, 0'u32, nil, 0.csize_t, nil, 0.csize_t,
    nil, 0.csize_t, nil
  )):
  {.error: "verify-only must not expose the example providerProve hook".}

when compiles(Plonky3ExampleBackend.prove(
    0'u32, 0'u32, newSeq[byte](1), newSeq[byte](1)
  )):
  {.error: "verify-only must not expose the generic prove entry point".}

when compiles(PlonkBn254AddFri.prove(
    newSeq[byte](PlonkBn254AddWitnessBytes),
    newSeq[byte](PlonkBn254AddPublicBytes),
  )):
  {.error: "verify-only must not expose PlonkBn254AddFri.prove".}

when compiles(PlonkBn254MulAddFri.prove(
    newSeq[byte](PlonkBn254MulAddWitnessBytes),
    newSeq[byte](PlonkBn254MulAddPublicBytes),
  )):
  {.error: "verify-only must not expose PlonkBn254MulAddFri.prove".}

when compiles(PlonkBn254U128Fri.prove(
    newSeq[byte](PlonkBn254U128WitnessBytes),
    newSeq[byte](PlonkBn254U128PublicBytes),
  )):
  {.error: "verify-only must not expose PlonkBn254U128Fri.prove".}

proc asString*(bytes: openArray[byte]): string =
  plonkBn254MigrationFriText(bytes)

proc textBytes*(text: string): seq[byte] =
  plonkBn254MigrationFriBytes(text)

proc fixtureBytes*(relative: string): seq[byte] =
  plonkBn254MigrationFriFixtureBytes(relative)

proc fixtureFixtureText*(relative: string): string =
  plonkBn254MigrationFriFixtureText(relative)

proc readU16Le(data: openArray[byte]; offset: int): uint16 =
  uint16(data[offset]) or (uint16(data[offset + 1]) shl 8)

proc readU32Le(data: openArray[byte]; offset: int): uint32 =
  uint32(data[offset]) or
    (uint32(data[offset + 1]) shl 8) or
    (uint32(data[offset + 2]) shl 16) or
    (uint32(data[offset + 3]) shl 24)

proc readU64Le(data: openArray[byte]; offset: int): uint64 =
  for index in 0 ..< 8:
    result = result or (uint64(data[offset + index]) shl (8 * index))

proc setU32Le(data: var seq[byte]; offset: int; value: uint32) =
  for index in 0 ..< 4:
    data[offset + index] = byte((value shr (8 * index)) and 0xFF'u32)

proc setU64Le(data: var seq[byte]; offset: int; value: uint64) =
  for index in 0 ..< 8:
    data[offset + index] = byte((value shr (8 * index)) and 0xFF'u64)

proc flipped(data: openArray[byte]; index: int): seq[byte] =
  result = @data
  result[index] = result[index] xor 1'u8

proc startsWithMagic(data: openArray[byte]; magic: string): bool =
  if data.len < magic.len:
    return false
  for index in 0 ..< magic.len:
    if data[index] != byte(ord(magic[index])):
      return false
  true

proc u128Fields(totalIn, totalOut: uint64): seq[uint64] =
  result = newSeq[uint64](16)
  for limb in 0 ..< 8:
    if limb < 4:
      result[limb] = (totalIn shr (16 * limb)) and 0xFFFF'u64
      result[8 + limb] = (totalOut shr (16 * limb)) and 0xFFFF'u64

proc fieldsOf(idx: int): seq[uint64] =
  case idx
  of 0: @[8'u64]
  of 1: @[18'u64]
  of 2: u128Fields(18, 18)
  else: raise newException(ValueError, "invalid air index")

proc wrongFieldsOf(idx: int): seq[uint64] =
  case idx
  of 0: @[9'u64]
  of 1: @[19'u64]
  of 2: u128Fields(18, 19)
  else: raise newException(ValueError, "invalid air index")

proc airIdOf(idx: int): uint32 =
  case idx
  of 0: PlonkBn254AddAirId
  of 1: PlonkBn254MulAddAirId
  of 2: PlonkBn254U128AirId
  else: raise newException(ValueError, "invalid air index")

proc revisionOf(idx: int): uint32 =
  PlonkBn254MigrationAirRevision

proc descriptorBytesOf(idx: int): int =
  case idx
  of 0: PlonkBn254AddDescriptorBytes
  of 1: PlonkBn254MulAddDescriptorBytes
  of 2: PlonkBn254U128DescriptorBytes
  else: raise newException(ValueError, "invalid air index")

proc publicFieldCountOf(idx: int): int =
  case idx
  of 0: PlonkBn254AddPublicFieldCount
  of 1: PlonkBn254MulAddPublicFieldCount
  of 2: PlonkBn254U128PublicFieldCount
  else: raise newException(ValueError, "invalid air index")

proc publicBytesOf(idx: int): int =
  case idx
  of 0: PlonkBn254AddPublicBytes
  of 1: PlonkBn254MulAddPublicBytes
  of 2: PlonkBn254U128PublicBytes
  else: raise newException(ValueError, "invalid air index")

proc witnessBytesOf(idx: int): int =
  case idx
  of 0: PlonkBn254AddWitnessBytes
  of 1: PlonkBn254MulAddWitnessBytes
  of 2: PlonkBn254U128WitnessBytes
  else: raise newException(ValueError, "invalid air index")

proc maxProofBytesOf(idx: int): int =
  case idx
  of 0: PlonkBn254AddMaxProofBytes
  of 1: PlonkBn254MulAddMaxProofBytes
  of 2: PlonkBn254U128MaxProofBytes
  else: raise newException(ValueError, "invalid air index")

proc pinHexOf(idx: int): string =
  case idx
  of 0: PlonkBn254AddDescriptorDigestHex
  of 1: PlonkBn254MulAddDescriptorDigestHex
  of 2: PlonkBn254U128DescriptorDigestHex
  else: raise newException(ValueError, "invalid air index")

proc pinDigestOf(idx: int): seq[byte] =
  bytesFromHex(pinHexOf(idx))

proc expectedPublicAir(idx: int; fields: openArray[uint64]): seq[byte] =
  case idx
  of 0: PlonkBn254AddFri.expectedPublicValues(fields)
  of 1: PlonkBn254MulAddFri.expectedPublicValues(fields)
  of 2: PlonkBn254U128Fri.expectedPublicValues(fields)
  else: raise newException(ValueError, "invalid air index")

proc validateDescriptorAir(idx: int; manifest: openArray[byte]): bool =
  case idx
  of 0: PlonkBn254AddFri.validateDescriptorManifest(manifest)
  of 1: PlonkBn254MulAddFri.validateDescriptorManifest(manifest)
  of 2: PlonkBn254U128Fri.validateDescriptorManifest(manifest)
  else: false

proc validateDescriptorWithDigestAir(
    idx: int; manifest, digest: openArray[byte]
  ): bool =
  case idx
  of 0: PlonkBn254AddFri.validateDescriptorManifest(manifest, digest)
  of 1: PlonkBn254MulAddFri.validateDescriptorManifest(manifest, digest)
  of 2: PlonkBn254U128Fri.validateDescriptorManifest(manifest, digest)
  else: false

proc inspectAir(idx: int): seq[byte] =
  case idx
  of 0: PlonkBn254AddFri.inspect()
  of 1: PlonkBn254MulAddFri.inspect()
  of 2: PlonkBn254U128Fri.inspect()
  else: raise newException(ValueError, "invalid air index")

proc validateProofAir(idx: int; proof: openArray[byte]): bool =
  case idx
  of 0: PlonkBn254AddFri.validateProof(proof)
  of 1: PlonkBn254MulAddFri.validateProof(proof)
  of 2: PlonkBn254U128Fri.validateProof(proof)
  else: false

proc validatePublicAir(idx: int; expectedValues: openArray[byte]): bool =
  case idx
  of 0: PlonkBn254AddFri.validatePublicValues(expectedValues)
  of 1: PlonkBn254MulAddFri.validatePublicValues(expectedValues)
  of 2: PlonkBn254U128Fri.validatePublicValues(expectedValues)
  else: false

proc verifyAir(
    idx: int; proof, expectedValues: openArray[byte]
  ): bool =
  case idx
  of 0: PlonkBn254AddFri.verify(proof, expectedValues)
  of 1: PlonkBn254MulAddFri.verify(proof, expectedValues)
  of 2: PlonkBn254U128Fri.verify(proof, expectedValues)
  else: false

proc verifyPinnedAir(
    idx: int; proof, expectedValues, digest: openArray[byte]
  ): bool =
  case idx
  of 0: PlonkBn254AddFri.verifyPinned(proof, expectedValues, digest)
  of 1: PlonkBn254MulAddFri.verifyPinned(proof, expectedValues, digest)
  of 2: PlonkBn254U128Fri.verifyPinned(proof, expectedValues, digest)
  else: false

template rejected(call: untyped): bool =
  block:
    var wasRejected = false
    try:
      wasRejected = not call
    except ValueError:
      wasRejected = true
    wasRejected

template raisesValueError(call: untyped): bool =
  block:
    var raised = false
    try:
      discard call
    except ValueError:
      raised = true
    raised

proc rejectedOwnDigest(idx: int; mutated: openArray[byte]): bool =
  let hex = sha256Hex(asString(mutated))
  let digest = bytesFromHex(hex)
  (not validateDescriptorWithDigestAir(idx, mutated, digest)) and
    (not validateDescriptorAir(idx, mutated))

proc schemaEnd(manifest: openArray[byte]; start: int): int =
  if start + 4 > manifest.len:
    return -1
  let count = int(readU32Le(manifest, start))
  var position = start + 4
  for _ in 0 ..< count:
    if position + 2 > manifest.len:
      return -1
    let nameLen = int(manifest[position + 1])
    position += 2 + nameLen
    if position > manifest.len:
      return -1
  position

proc checkManifestMetadata(
    entry: JsonNode;
    idx: int;
    digestHex: string;
    proofSha, publicSha, descriptorSha, digestFileSha: string;
    proofBytes: int;
  ) =
  check entry.kind == JObject
  check entry["role"].getStr() == "current"
  check entry["statement"].getStr().len > 0
  check entry["air_id"].getInt() == int64(airIdOf(idx))
  check entry["air_revision"].getInt() == 1
  check entry["public_values"].getInt() == int64(publicFieldCountOf(idx))
  check entry["witness_bytes"].getInt() == int64(witnessBytesOf(idx))
  check entry["public_schema"].kind == JArray
  check entry["witness_schema"].kind == JArray
  check entry.len == 12
  for key in [
      "role", "statement", "air_id", "air_revision", "public_values",
      "witness_bytes", "public_schema", "witness_schema", "proof", "public",
      "descriptor", "descriptor_digest",
    ]:
    check entry.hasKey(key)
  for key in entry.keys:
    check "witness_file" notin key
    check "proving" notin key
    check "secret" notin key
    check "key" notin key

  let name = AirNames[idx]
  for item in [
      ("proof", proofSha, proofBytes, false),
      ("public", publicSha, publicBytesOf(idx), false),
      ("descriptor", descriptorSha, descriptorBytesOf(idx), false),
      ("descriptor_digest", digestFileSha, 65, true),
    ]:
    let meta = entry[item[0]]
    check meta.kind == JObject
    let expectedFile =
      if item[0] == "descriptor_digest":
        name & ".descriptor.sha256"
      else:
        name & "." & item[0]
    check meta["file"].getStr() == expectedFile
    let relative = meta["file"].getStr()
    let bytes = fixtureBytes(relative)
    let text = fixtureFixtureText(relative)
    check meta["bytes"].getInt() == int64(item[2])
    check bytes.len == item[2]
    check meta["sha256"].getStr() == item[1]
    check sha256Hex(text) == item[1]
    if item[3]:
      check meta.len == 4
      check meta["hex"].getStr() == digestHex
      check bytes.len == 65
      check text == digestHex & "\n"
    else:
      check meta.len == 3

suite "PlonkBn254MigrationFri verify-only profile and fixture":
  test "profile constants and descriptor pins match the checked-in fixtures":
    check PlonkBn254AddAirId == 11'u32
    check PlonkBn254MulAddAirId == 12'u32
    check PlonkBn254U128AirId == 13'u32
    check PlonkBn254MigrationAirRevision == 1'u32
    check PlonkBn254AddPublicFieldCount == 1
    check PlonkBn254MulAddPublicFieldCount == 1
    check PlonkBn254U128PublicFieldCount == 16
    check PlonkBn254AddPublicBytes == 70
    check PlonkBn254MulAddPublicBytes == 70
    check PlonkBn254U128PublicBytes == 190
    check PlonkBn254AddWitnessBytes == 16
    check PlonkBn254MulAddWitnessBytes == 16
    check PlonkBn254U128WitnessBytes == 64
    check PlonkBn254AddMaxProofBytes == 1 shl 20
    check PlonkBn254MulAddMaxProofBytes == 1 shl 20
    check PlonkBn254U128MaxProofBytes == 1 shl 20
    check PlonkBn254AddDescriptorBytes == 261
    check PlonkBn254MulAddDescriptorBytes == 257
    check PlonkBn254U128DescriptorBytes == 1102
    check PlonkBn254FieldEncoding == 1'u8
    check PlonkBn254U128Encoding == 5'u8
    check PlonkBn254AddPublicSchema == ["c"]
    check PlonkBn254MulAddPublicSchema == ["c"]
    check PlonkBn254U128PublicSchema == ["total_in", "total_output"]
    check PlonkBn254AddPublicEncodings == [PlonkBn254FieldEncoding]
    check PlonkBn254U128PublicEncodings == [
      PlonkBn254U128Encoding, PlonkBn254U128Encoding
    ]
    check PlonkBn254AddWitnessSchema == ["a", "b"]
    check PlonkBn254MulAddWitnessSchema == ["a", "b"]
    check PlonkBn254U128WitnessSchema == ["in0", "in1", "out0", "out1"]
    check PlonkBn254AddWitnessEncodings == [
      PlonkBn254FieldEncoding, PlonkBn254FieldEncoding
    ]
    check PlonkBn254U128WitnessEncodings == [
      PlonkBn254U128Encoding, PlonkBn254U128Encoding,
      PlonkBn254U128Encoding, PlonkBn254U128Encoding,
    ]
    check PlonkBn254AddDescriptorDigestHex ==
      "ad5dcba0fd97a759cc142b86e3f001622660179fce24db592801ff0004603742"
    check PlonkBn254MulAddDescriptorDigestHex ==
      "7fff79cad6c75a75c7d5cc17429a215a62d4308e9904f38929e6622ccae63efe"
    check PlonkBn254U128DescriptorDigestHex ==
      "cd3a0658899e58607805701800128000c5a3ef23258853d51cf0d30e34ae715a"
    check Plonky3AppProfileId == 0x5033_0003'u32
    check Plonky3AppProfileRevision == 1'u32
    check Plonky3AppHeaderLen == 62
    check Plonky3ExampleBackend.abiMatchesRust()
    check Plonky3ExampleBackend.profileId == Plonky3AppProfileId
    check Plonky3ExampleBackend.profileRevision == Plonky3AppProfileRevision
    check sha256Hex(PlonkBn254MigrationFriManifestJson) == FriManifestSha256

    for idx in 0 ..< 3:
      let descriptor = inspectAir(idx)
      check descriptor.len == descriptorBytesOf(idx)
      check descriptor == fixtureBytes(AirNames[idx] & ".descriptor")
      check descriptor[0 ..< 8] == textBytes("RCP3AIR2")
      check readU32Le(descriptor, 8) == Plonky3AppProfileId
      check readU32Le(descriptor, 12) == Plonky3AppProfileRevision
      check readU32Le(descriptor, 16) == airIdOf(idx)
      check readU32Le(descriptor, 20) == revisionOf(idx)
      check sha256Hex(asString(descriptor)) == pinHexOf(idx)
      check validateDescriptorAir(idx, descriptor)
      check validateDescriptorWithDigestAir(idx, descriptor, pinDigestOf(idx))
      check PlonkBn254AddFri.validateDescriptorManifest(descriptor) == (idx == 0)
      check PlonkBn254MulAddFri.validateDescriptorManifest(descriptor) == (idx == 1)
      check PlonkBn254U128Fri.validateDescriptorManifest(descriptor) == (idx == 2)
      let digestText = fixtureFixtureText(AirNames[idx] & ".descriptor.sha256")
      check digestText == pinHexOf(idx) & "\n"
      check textBytes(digestText) == textBytes(pinHexOf(idx) & "\n")

  test "all three honest fixtures verify with pinned descriptors and expected public":
    for idx in 0 ..< 3:
      let name = AirNames[idx]
      let proof = fixtureBytes(name & ".proof")
      let public = fixtureBytes(name & ".public")
      let expected = expectedPublicAir(idx, fieldsOf(idx))
      check public.len == publicBytesOf(idx)
      check expected == public
      check proof.len > Plonky3AppHeaderLen
      check proof.len <= maxProofBytesOf(idx)
      check startsWithMagic(proof, "RCP3PRF2")
      check startsWithMagic(public, "RCP3PUB2")
      check readU16Le(public, 8) == 2'u16
      check readU32Le(public, 18) == airIdOf(idx)
      check readU32Le(public, 22) == revisionOf(idx)
      check readU32Le(proof, 18) == airIdOf(idx)
      check readU32Le(proof, 22) == revisionOf(idx)
      for offset in [10, 14, 18, 22]:
        check readU32Le(proof, offset) == readU32Le(public, offset)
      for index in 0 ..< 32:
        check proof[26 + index] == public[26 + index]
        check public[26 + index] == pinDigestOf(idx)[index]
      check validatePublicAir(idx, public)
      check validateProofAir(idx, proof)
      check verifyAir(idx, proof, public)
      check verifyPinnedAir(idx, proof, public, pinDigestOf(idx))
      check inspectAir(idx) == fixtureBytes(name & ".descriptor")
      check validateDescriptorAir(idx, inspectAir(idx))
    # Explicit typed namespace calls.
    check PlonkBn254AddFri.verify(
      fixtureBytes("add.proof"), fixtureBytes("add.public")
    )
    check PlonkBn254MulAddFri.verify(
      fixtureBytes("mul_add.proof"), fixtureBytes("mul_add.public")
    )
    check PlonkBn254U128Fri.verify(
      fixtureBytes("u128.proof"), fixtureBytes("u128.public")
    )

  test "descriptor validation rejects profile, schema, shape and limit mutations":
    for idx in 0 ..< 3:
      let descriptor = inspectAir(idx)
      let limitsStart =
        192 + int(readU32Le(descriptor, 188)) * 4
      let schemaStart = limitsStart + 20
      let witnessSchemaStart = schemaEnd(descriptor, schemaStart)

      proc rejectsMutation(mutated: openArray[byte]): bool =
        rejectedOwnDigest(idx, mutated)

      var wrongProfile = @descriptor
      setU32Le(wrongProfile, 8, 0x5033_0002'u32)
      check rejectsMutation(wrongProfile)
      var wrongProfileRev = @descriptor
      setU32Le(wrongProfileRev, 12, 2'u32)
      check rejectsMutation(wrongProfileRev)
      var wrongAir = @descriptor
      setU32Le(wrongAir, 16, airIdOf((idx + 1) mod 3))
      check rejectsMutation(wrongAir)
      var wrongRevision = @descriptor
      setU32Le(wrongRevision, 20, 2'u32)
      check rejectsMutation(wrongRevision)
      var wrongRows = @descriptor
      setU32Le(wrongRows, 152, 64'u32)
      check rejectsMutation(wrongRows)
      var wrongDegreeBits = @descriptor
      setU32Le(wrongDegreeBits, 156, 7'u32)
      check rejectsMutation(wrongDegreeBits)
      var wrongWidth = @descriptor
      setU32Le(wrongWidth, 160, readU32Le(descriptor, 160) + 1'u32)
      check rejectsMutation(wrongWidth)
      var wrongPublicCount = @descriptor
      setU32Le(
        wrongPublicCount, 164, readU32Le(descriptor, 164) + 1'u32
      )
      check rejectsMutation(wrongPublicCount)
      var wrongMaxDegree = @descriptor
      setU32Le(
        wrongMaxDegree, 168, readU32Le(descriptor, 168) + 1'u32
      )
      check rejectsMutation(wrongMaxDegree)
      var wrongBound = @descriptor
      setU32Le(
        wrongBound, 172, readU32Le(descriptor, 172) + 1'u32
      )
      check rejectsMutation(wrongBound)
      var wrongQuotient = @descriptor
      setU32Le(
        wrongQuotient, 176, readU32Le(descriptor, 176) * 2'u32
      )
      check rejectsMutation(wrongQuotient)
      var wrongPreprocessing = @descriptor
      setU32Le(wrongPreprocessing, 180, 1'u32)
      check rejectsMutation(wrongPreprocessing)
      var wrongPeriodic = @descriptor
      setU32Le(wrongPeriodic, 184, 1'u32)
      check rejectsMutation(wrongPeriodic)
      var wrongNextCount = @descriptor
      setU32Le(
        wrongNextCount, 188, readU32Le(descriptor, 188) - 1'u32
      )
      check rejectsMutation(wrongNextCount)
      var wrongNextColumn = @descriptor
      setU32Le(wrongNextColumn, 192 + 4, 0'u32)
      check rejectsMutation(wrongNextColumn)
      var wrongWitnessLimit = @descriptor
      setU32Le(
        wrongWitnessLimit, limitsStart,
        readU32Le(descriptor, limitsStart) + 1'u32
      )
      check rejectsMutation(wrongWitnessLimit)
      var wrongPublicLimit = @descriptor
      setU32Le(
        wrongPublicLimit, limitsStart + 4,
        readU32Le(descriptor, limitsStart + 4) + 8'u32
      )
      check rejectsMutation(wrongPublicLimit)
      var wrongProofLimit = @descriptor
      setU32Le(wrongProofLimit, limitsStart + 8, 1'u32 shl 21)
      check rejectsMutation(wrongProofLimit)
      var wrongDecodeLimit = @descriptor
      setU64Le(
        wrongDecodeLimit, limitsStart + 12,
        readU64Le(descriptor, limitsStart + 12) + 1'u64
      )
      check rejectsMutation(wrongDecodeLimit)
      var wrongSchemaEncoding = @descriptor
      wrongSchemaEncoding[schemaStart + 4] =
        wrongSchemaEncoding[schemaStart + 4] xor 1'u8
      check rejectsMutation(wrongSchemaEncoding)
      var wrongSchemaName = @descriptor
      let schemaNameIndex = schemaStart + 6
      wrongSchemaName[schemaNameIndex] =
        if wrongSchemaName[schemaNameIndex] == byte(ord('a')):
          byte(ord('b'))
        else:
          byte(ord(wrongSchemaName[schemaNameIndex]) - 1)
      check rejectsMutation(wrongSchemaName)
      var wrongWitnessEncoding = @descriptor
      wrongWitnessEncoding[witnessSchemaStart + 4] =
        wrongWitnessEncoding[witnessSchemaStart + 4] xor 1'u8
      check rejectsMutation(wrongWitnessEncoding)
      var wrongWitnessName = @descriptor
      wrongWitnessName[witnessSchemaStart + 6] =
        wrongWitnessName[witnessSchemaStart + 6] xor 1'u8
      check rejectsMutation(wrongWitnessName)
      let truncated = @(descriptor[0 ..< descriptor.len - 1])
      check rejectsMutation(truncated)
      let trailing = @descriptor & @[0'u8]
      check rejectsMutation(trailing)
      check not validateDescriptorAir(
        idx, flipped(pinDigestOf(idx), 0)
      )
      let wrongPin = flipped(pinDigestOf(idx), 0)
      let proof = fixtureBytes(AirNames[idx] & ".proof")
      let public = fixtureBytes(AirNames[idx] & ".public")
      check raisesValueError(
        verifyPinnedAir(idx, proof, public, wrongPin)
      )

  test "rejects legacy RCPLK1, IPA and cross-AIR artifacts":
    let legacyProof = bytesFromHex(LegacyProofHex)
    let legacyVk = bytesFromHex(LegacyVkHex)
    let legacyInputs = bytesFromHex(LegacyInputsHex)
    check legacyProof.len > 0
    check startsWithMagic(legacyVk, "RCPLK1")
    check legacyInputs.len == 32
    check not startsWithMagic(legacyProof, "RCP3PRF2")
    let ipaProof = textBytes(IpaLegacyProof)
    let ipaInstances = textBytes(IpaLegacyInstances)
    check ipaProof.len > 0 and ipaInstances.len > 0
    check not startsWithMagic(ipaProof, "RCP3PRF2")
    check not startsWithMagic(ipaInstances, "RCP3PUB2")

    for idx in 0 ..< 3:
      let proof = fixtureBytes(AirNames[idx] & ".proof")
      let public = fixtureBytes(AirNames[idx] & ".public")
      let expected = expectedPublicAir(idx, fieldsOf(idx))
      for legacyBytes in [legacyProof, legacyVk, legacyInputs]:
        check not validateProofAir(idx, legacyBytes)
        check not validatePublicAir(idx, legacyBytes)
        check rejected(verifyAir(idx, legacyBytes, expected))
        check rejected(verifyAir(idx, legacyBytes, legacyInputs))
      check rejected(verifyAir(idx, proof, legacyInputs))
      check rejected(verifyAir(idx, proof, legacyVk))
      check rejected(verifyAir(idx, proof, legacyProof))
      # Legacy IPA artifacts are never reinterpreted.
      check not validateProofAir(idx, ipaProof)
      check not validatePublicAir(idx, ipaInstances)
      check rejected(verifyAir(idx, ipaProof, expected))
      check rejected(verifyAir(idx, ipaProof, ipaInstances))
      check rejected(verifyAir(idx, proof, ipaInstances))

      # Header relabeling: wrong AIR id/revision/profile/digest.
      for (offset, value) in [
          (10, Plonky3AppProfileId xor 1'u32),
          (14, Plonky3AppProfileRevision + 1'u32),
          (18, airIdOf((idx + 1) mod 3)),
          (22, revisionOf(idx) + 1'u32),
        ]:
        var wrongProofHeader = @proof
        setU32Le(wrongProofHeader, offset, value)
        check not validateProofAir(idx, wrongProofHeader)
        check rejected(verifyAir(idx, wrongProofHeader, expected))
      check not validateProofAir(idx, flipped(proof, 26))
      check rejected(verifyAir(idx, flipped(proof, 26), expected))
      check not validateProofAir(idx, flipped(proof, 0))
      check rejected(verifyAir(idx, flipped(proof, 0), expected))

      for (offset, value) in [
          (10, Plonky3AppProfileId xor 1'u32),
          (14, Plonky3AppProfileRevision + 1'u32),
          (18, airIdOf((idx + 1) mod 3)),
          (22, revisionOf(idx) + 1'u32),
        ]:
        var wrongPublicHeader = @public
        setU32Le(wrongPublicHeader, offset, value)
        check not validatePublicAir(idx, wrongPublicHeader)
        check rejected(verifyAir(idx, proof, wrongPublicHeader))
      check not validatePublicAir(idx, flipped(public, 26))
      check rejected(verifyAir(idx, proof, flipped(public, 26)))
      check not validatePublicAir(idx, flipped(public, 0))
      check rejected(verifyAir(idx, proof, flipped(public, 0)))

      # Cross-AIR proof/public mixing is rejected in every direction.
      for source in 0 ..< 3:
        if source == idx:
          continue
        let otherProof = fixtureBytes(AirNames[source] & ".proof")
        let otherExpected = expectedPublicAir(source, fieldsOf(source))
        check not validateProofAir(idx, otherProof)
        check rejected(verifyAir(idx, otherProof, expected))
        check rejected(verifyAir(source, proof, otherExpected))

  test "rejects malformed public envelopes and noncanonical fields or limbs":
    for idx in 0 ..< 3:
      let expected = expectedPublicAir(idx, fieldsOf(idx))
      let pinDigest = pinDigestOf(idx)
      let malformedList = block:
        var values: seq[seq[byte]] = @[]
        values.add @(expected[0 ..< expected.len - 1])
        values.add @expected & @[0'u8]
        values.add flipped(expected, 0)
        var wrongVersion = @expected
        wrongVersion[8] = wrongVersion[8] xor 1'u8
        values.add wrongVersion
        var wrongProfile = @expected
        setU32Le(wrongProfile, 10, Plonky3AppProfileId xor 1'u32)
        values.add wrongProfile
        var wrongProfileRev = @expected
        setU32Le(wrongProfileRev, 14, Plonky3AppProfileRevision + 1'u32)
        values.add wrongProfileRev
        var wrongAir = @expected
        setU32Le(wrongAir, 18, airIdOf((idx + 1) mod 3))
        values.add wrongAir
        var wrongRevision = @expected
        setU32Le(wrongRevision, 22, revisionOf(idx) + 1'u32)
        values.add wrongRevision
        var wrongDigest = @expected
        wrongDigest[26] = wrongDigest[26] xor 1'u8
        values.add wrongDigest
        var wrongBodyLen = @expected
        setU32Le(
          wrongBodyLen, 58, uint32(publicBytesOf(idx) - 62 + 8)
        )
        values.add wrongBodyLen
        var noncanonical = @expected
        setU64Le(noncanonical, Plonky3AppHeaderLen, GoldilocksModulus)
        values.add noncanonical
        values

      for malformed in malformedList:
        check not validatePublicAir(idx, malformed)
        check raisesValueError(verifyAir(idx, fixtureBytes(AirNames[idx] & ".proof"), malformed))

      if idx == 2:
        var limbTooLarge = @expected
        setU64Le(limbTooLarge, Plonky3AppHeaderLen, 65_536'u64)
        check not validatePublicAir(idx, limbTooLarge)
        check raisesValueError(
          verifyAir(idx, fixtureBytes(AirNames[idx] & ".proof"), limbTooLarge)
        )
        var secondTotalLimb = @expected
        setU64Le(secondTotalLimb, Plonky3AppHeaderLen + 8 * 8, 65_536'u64)
        check not validatePublicAir(idx, secondTotalLimb)
        var secondTotalNoncanonical = @expected
        setU64Le(
          secondTotalNoncanonical, Plonky3AppHeaderLen + 8 * 8,
          GoldilocksModulus
        )
        check not validatePublicAir(idx, secondTotalNoncanonical)
        var noncanonical = @expected
        setU64Le(noncanonical, Plonky3AppHeaderLen + 7 * 8, GoldilocksModulus)
        check not validatePublicAir(idx, noncanonical)

      let extraFields = fieldsOf(idx) & @[1'u64]
      let extraEnvelope = Plonky3ExampleBackend.encodePublicValues(
        airIdOf(idx), revisionOf(idx), pinDigest, extraFields
      )
      check not validatePublicAir(idx, extraEnvelope)
      check raisesValueError(
        verifyAir(idx, fixtureBytes(AirNames[idx] & ".proof"), extraEnvelope)
      )
      if idx != 2:
        let twoFields = Plonky3ExampleBackend.encodePublicValues(
          airIdOf(idx), revisionOf(idx), pinDigest, @[8'u64, 1'u64]
        )
        check not validatePublicAir(idx, twoFields)

      check raisesValueError(
        expectedPublicAir(idx, @[GoldilocksModulus])
      )
      if idx == 2:
        var badLimbs = fieldsOf(idx)
        badLimbs[0] = 65_536'u64
        check raisesValueError(expectedPublicAir(idx, badLimbs))
        check raisesValueError(expectedPublicAir(idx, @[18'u64]))
      else:
        check raisesValueError(expectedPublicAir(idx, @[8'u64, 1'u64]))
      check raisesValueError(
        PlonkBn254AddFri.expectedPublicValues(
          bytesFromHex("0000"), @[8'u64]
        )
      )
      check raisesValueError(
        PlonkBn254AddFri.expectedPublicValues(
          pinDigest, @[8'u64, 1'u64]
        )
      )

  test "rejects malformed, tampered, trailing and oversized proofs":
    for idx in 0 ..< 3:
      let proof = fixtureBytes(AirNames[idx] & ".proof")
      let expected = expectedPublicAir(idx, fieldsOf(idx))
      # Payload tamper is cryptographic rejection (false or ValueError).
      check rejected(verifyAir(idx, flipped(proof, proof.len div 2), expected))
      check rejected(verifyAir(idx, flipped(proof, proof.len - 1), expected))
      let trailing = @proof & @[0'u8]
      let truncated = @(proof[0 ..< proof.len - 1])
      let emptyProof = newSeq[byte](0)
      let oversized = newSeq[byte](maxProofBytesOf(idx) + 1)
      check not validateProofAir(idx, trailing)
      check not validateProofAir(idx, truncated)
      check not validateProofAir(idx, emptyProof)
      check not validateProofAir(idx, oversized)
      for malformed in [trailing, truncated, emptyProof, oversized,
          flipped(proof, 0), flipped(proof, 10), flipped(proof, 14),
          flipped(proof, 18), flipped(proof, 22), flipped(proof, 26)]:
        check rejected(verifyAir(idx, malformed, expected))
      var wrongRevision = @proof
      setU32Le(wrongRevision, 22, revisionOf(idx) + 1'u32)
      check not validateProofAir(idx, wrongRevision)
      check rejected(verifyAir(idx, wrongRevision, expected))
      var wrongAir = @proof
      setU32Le(wrongAir, 18, airIdOf((idx + 1) mod 3))
      check not validateProofAir(idx, wrongAir)
      check rejected(verifyAir(idx, wrongAir, expected))
      check raisesValueError(
        verifyPinnedAir(idx, proof, expected, flipped(pinDigestOf(idx), 0))
      )

  test "distinguishes valid-but-false public values from malformed envelopes":
    for idx in 0 ..< 3:
      let proof = fixtureBytes(AirNames[idx] & ".proof")
      let public = fixtureBytes(AirNames[idx] & ".public")
      check validateProofAir(idx, proof)
      check validatePublicAir(idx, public)
      check verifyAir(idx, proof, public)
      let wrongPublic = expectedPublicAir(idx, wrongFieldsOf(idx))
      check validatePublicAir(idx, wrongPublic)
      check not verifyAir(idx, proof, wrongPublic)
      if idx == 2:
        var swappedFields = fieldsOf(idx)
        swap(swappedFields[0], swappedFields[1])
        let swappedPublic = expectedPublicAir(idx, swappedFields)
        check validatePublicAir(idx, swappedPublic)
        check not verifyAir(idx, proof, swappedPublic)
      # Malformed expected public envelopes are rejected by exception, not
      # silently treated as a cryptographic false.
      let truncated = @(public[0 ..< public.len - 1])
      let trailing = @public & @[0'u8]
      let badBodyLen = block:
        var mutated = @public
        setU32Le(mutated, 58, uint32(publicBytesOf(idx) - 62 + 8))
        mutated
      for malformed in [truncated, trailing, badBodyLen,
          flipped(public, 26)]:
        check not validatePublicAir(idx, malformed)
        check raisesValueError(verifyAir(idx, proof, malformed))
      check raisesValueError(
        verifyAir(idx, proof, expectedPublicAir(idx, fieldsOf(idx)) & @[0'u8])
      )

  test "fixture metadata is public-only and pinned":
    check sha256Hex(PlonkBn254MigrationFriManifestJson) == FriManifestSha256
    check "RCPLK1" notin PlonkBn254MigrationFriManifestJson
    let manifest = parseJson(PlonkBn254MigrationFriManifestJson)
    check manifest["schemaVersion"].getInt() == 1
    check manifest["revision"].getStr() ==
      "plonk-bn254-migration-fri-fixtures-v1"
    check manifest["profile"]["id"].getInt() == int64(Plonky3AppProfileId)
    check manifest["profile"]["revision"].getInt() ==
      int64(Plonky3AppProfileRevision)
    check manifest["air_revision"].getInt() == 1
    check manifest["generator"].getStr().contains(
      "export_plonk_bn254_migration_fixture"
    )
    check manifest["witness_policy"].getStr().contains("No witness")
    check manifest.hasKey("description")
    check manifest.hasKey("entries")
    let entries = manifest["entries"]
    check entries.kind == JObject and entries.len == 3
    for idx in 0 ..< 3:
      let name = AirNames[idx]
      check entries.hasKey(name)
      checkManifestMetadata(
        entries[name],
        idx,
        pinHexOf(idx),
        case idx
        of 0: FriAddProofSha256
        of 1: FriMulAddProofSha256
        else: FriU128ProofSha256,
        case idx
        of 0: FriAddPublicSha256
        of 1: FriMulAddPublicSha256
        else: FriU128PublicSha256,
        case idx
        of 0: FriAddDescriptorSha256
        of 1: FriMulAddDescriptorSha256
        else: FriU128DescriptorSha256,
        case idx
        of 0: FriAddDigestFileSha256
        of 1: FriMulAddDigestFileSha256
        else: FriU128DigestFileSha256,
        case idx
        of 0: FriAddProofBytes
        of 1: FriMulAddProofBytes
        else: FriU128ProofBytes,
      )
      let proofFixture = fixtureBytes(name & ".proof")
      let publicFixture = fixtureBytes(name & ".public")
      let descriptorFixture = fixtureBytes(name & ".descriptor")
      check proofFixture.len ==
        (case idx
         of 0: FriAddProofBytes
         of 1: FriMulAddProofBytes
         else: FriU128ProofBytes)
      check sha256Hex(asString(proofFixture)) ==
        (case idx
         of 0: FriAddProofSha256
         of 1: FriMulAddProofSha256
         else: FriU128ProofSha256)
      check sha256Hex(asString(publicFixture)) ==
        (case idx
         of 0: FriAddPublicSha256
         of 1: FriMulAddPublicSha256
         else: FriU128PublicSha256)
      check sha256Hex(asString(descriptorFixture)) == pinHexOf(idx)
      check publicFixture == expectedPublicAir(idx, fieldsOf(idx))
      check descriptorFixture == inspectAir(idx)
      check proofFixture.len <= maxProofBytesOf(idx)
      # Public-only fixtures contain no witness/secret/PK/legacy metadata.
      for bad in ["witness", "secret", "proving", "params", "rcplk1"]:
        check bad notin name
      check entries[name]["witness_bytes"].getInt() ==
        int64(witnessBytesOf(idx))

  test "verify-only capability hides prove and repeated verification is deterministic":
    check not Plonky3AppProverEnabled
    check not Plonky3ExampleBackend.supportsProve
    check Plonky3ExampleBackend.supportsSponge
    check Plonky3ExampleBackend.supportsMerkle
    check ApiProveRaw.len > 0
    for idx in 0 ..< 3:
      let proof = fixtureBytes(AirNames[idx] & ".proof")
      let public = fixtureBytes(AirNames[idx] & ".public")
      let wrong = expectedPublicAir(idx, wrongFieldsOf(idx))
      let tampered = flipped(proof, proof.len div 2)
      for _ in 0 ..< 3:
        check validatePublicAir(idx, public)
        check validateProofAir(idx, proof)
        check verifyAir(idx, proof, public)
        check verifyPinnedAir(idx, proof, public, pinDigestOf(idx))
        check not verifyAir(idx, proof, wrong)
        check rejected(verifyAir(idx, tampered, public))
