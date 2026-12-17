## Shared support helpers/constants for the Native/WASI Plonky3 FRI migration
## AIR `(10, 2)` verification suites (prover and verify-only profiles).
##
## The fixture is public-only and embedded at compile time; no witness, proving
## key or secret is present. Synthetic witnesses are constructed in memory only.

import std/[json, strutils, unittest]
import ../support/test_event_formatter
import ./utils
import "../../examples/plonky3-external-air/nim/halo2_kzg_migration_fri"
import "../../examples/plonky3-external-air/nim/halo2_kzg_migration_fri_fixture"
import rustcrypto/algorithm/ffi/types
import rustcrypto/algorithm/plonky3_app
import rustcrypto/algorithm/sha256

const
  LegacyKzgV1Hex* = staticRead("../fixtures/halo2_kzg_bn254_v1.hex")
  LegacyKzgMultiHex* = staticRead("../fixtures/halo2_kzg_bn254_multi_v1.hex")
  IpaMultiProofText* =
    staticRead("../fixtures/halo2_kzg_migration/multi_v2.proof")
  IpaMultiInstancesText* =
    staticRead("../fixtures/halo2_kzg_migration/multi_v2.instances")
  IpaSingleProofText* =
    staticRead("../fixtures/halo2_kzg_migration/single_v1.proof")
  IpaSingleInstancesText* =
    staticRead("../fixtures/halo2_kzg_migration/single_v1.instances")

  FixtureManifestSha256* =
    "904fda45438770859002391a40f120f6846d8171b7fbaf43112661dfdbab8759"
  FixtureV1ProofSha256* =
    "0876a9ac3a224de32da85cc4154a3160bd12dd374026748f69b7640101fd04c7"
  FixtureV1PublicSha256* =
    "6912f00b9dba33c73b4b6791c64cffe0d82884be6d2d39e4289a955e6083b6b3"
  FixtureV1DescriptorSha256* =
    "26fa3058d7c7bf4d20ca158547736628ea8c0e190cd2a67e9fe591445ca180dc"
  FixtureV1DigestHex* =
    "26fa3058d7c7bf4d20ca158547736628ea8c0e190cd2a67e9fe591445ca180dc"
  FixtureV1DigestFileSha256* =
    "2ba7be47a7bd697a84f6e54cd534fa6b5f517349750094c470c3d77974d7e31e"
  FixtureV2ProofSha256* =
    "9649f467728177216c666586a5e56c309c5fbb942a62d4403580df071b0b6272"
  FixtureV2PublicSha256* =
    "1df4d038fddf70781ec525ed80ee830d29aca93818ce9b3cc8f038ff359332e0"
  FixtureV2DescriptorSha256* =
    "614a7cb760bfb3b5c5f579ed7057bf8ddea1864ab8945aaa38c8aadbc0d06eed"
  FixtureV2DigestFileSha256* =
    "ddc20449c946a82d5ba8cb09bc2ee95f44255450c5c1d1be71dad976004bc960"
  GoldilocksModulus* = 0xFFFF_FFFF_0000_0001'u64

type
  LegacyFixture* = object
    params*: seq[byte]
    vk*: seq[byte]
    proof*: seq[byte]
    instances*: seq[byte]

proc asString*(bytes: openArray[byte]): string =
  result = newString(bytes.len)
  if bytes.len > 0:
    copyMem(addr result[0], unsafeAddr bytes[0], bytes.len)

proc textBytes*(text: string): seq[byte] =
  result = newSeq[byte](text.len)
  if text.len > 0:
    copyMem(addr result[0], unsafeAddr text[0], text.len)

proc fixtureFileBytes*(relative: string): seq[byte] =
  case relative
  of "v1/fixture.proof": textBytes(Halo2KzgMigrationFriV1ProofText)
  of "v1/fixture.public": textBytes(Halo2KzgMigrationFriV1PublicText)
  of "v1/fixture.descriptor": textBytes(Halo2KzgMigrationFriV1DescriptorText)
  of "v1/fixture.descriptor.sha256":
    textBytes(Halo2KzgMigrationFriV1DescriptorDigestText)
  of "v2/fixture.proof": textBytes(Halo2KzgMigrationFriV2ProofText)
  of "v2/fixture.public": textBytes(Halo2KzgMigrationFriV2PublicText)
  of "v2/fixture.descriptor": textBytes(Halo2KzgMigrationFriV2DescriptorText)
  of "v2/fixture.descriptor.sha256":
    textBytes(Halo2KzgMigrationFriV2DescriptorDigestText)
  else:
    raise newException(ValueError, "unknown FRI fixture path: " & relative)

proc fixtureFileText*(relative: string): string =
  case relative
  of "v1/fixture.proof": Halo2KzgMigrationFriV1ProofText
  of "v1/fixture.public": Halo2KzgMigrationFriV1PublicText
  of "v1/fixture.descriptor": Halo2KzgMigrationFriV1DescriptorText
  of "v1/fixture.descriptor.sha256": Halo2KzgMigrationFriV1DescriptorDigestText
  of "v2/fixture.proof": Halo2KzgMigrationFriV2ProofText
  of "v2/fixture.public": Halo2KzgMigrationFriV2PublicText
  of "v2/fixture.descriptor": Halo2KzgMigrationFriV2DescriptorText
  of "v2/fixture.descriptor.sha256": Halo2KzgMigrationFriV2DescriptorDigestText
  else:
    raise newException(ValueError, "unknown FRI fixture path: " & relative)

proc readU16Le*(data: openArray[byte]; offset: int): uint16 =
  uint16(data[offset]) or (uint16(data[offset + 1]) shl 8)

proc readU32Le*(data: openArray[byte]; offset: int): uint32 =
  uint32(data[offset]) or
    (uint32(data[offset + 1]) shl 8) or
    (uint32(data[offset + 2]) shl 16) or
    (uint32(data[offset + 3]) shl 24)

proc appendU16Le*(output: var seq[byte]; value: uint16) =
  output.add byte(value and 0xFF'u16)
  output.add byte((value shr 8) and 0xFF'u16)

proc appendU32Le*(output: var seq[byte]; value: uint32) =
  output.add byte(value and 0xFF'u32)
  output.add byte((value shr 8) and 0xFF'u32)
  output.add byte((value shr 16) and 0xFF'u32)
  output.add byte((value shr 24) and 0xFF'u32)

proc appendU64Le*(output: var seq[byte]; value: uint64) =
  for index in 0 ..< 8:
    output.add byte((value shr (8 * index)) and 0xFF'u64)

proc setU64Le*(data: var seq[byte]; offset: int; value: uint64) =
  for index in 0 ..< 8:
    data[offset + index] = byte((value shr (8 * index)) and 0xFF'u64)

proc setU32Le*(data: var seq[byte]; offset: int; value: uint32) =
  for index in 0 ..< 4:
    data[offset + index] = byte((value shr (8 * index)) and 0xFF'u32)

proc flipped*(data: openArray[byte]; index: int): seq[byte] =
  result = @data
  result[index] = result[index] xor 1'u8

proc witnessBytes*(advice0Start, advice1Start: uint64): seq[byte] =
  result = newSeqOfCap[byte](Halo2KzgMigrationFriWitnessLen)
  result.appendU64Le(advice0Start)
  result.appendU64Le(advice1Start)

proc expectedPublic*(fields: openArray[uint64]): seq[byte] =
  Halo2KzgMigrationFri.expectedPublicValues(fields)

proc fixturePublicValues*(): seq[uint64] =
  @[1'u64, 2'u64, 2'u64, 4'u64]

proc buildEnvelope*(
    magic: string;
    airId, revision: uint32;
    descriptorDigest: openArray[byte];
    body: openArray[byte];
  ): seq[byte] =
  result = newSeqOfCap[byte](Plonky3AppHeaderLen + body.len)
  for index in 0 ..< 8:
    result.add byte(ord(magic[index]))
  result.appendU16Le(2'u16)
  result.appendU32Le(Plonky3AppProfileId)
  result.appendU32Le(Plonky3AppProfileRevision)
  result.appendU32Le(airId)
  result.appendU32Le(revision)
  for value in descriptorDigest:
    result.add value
  result.appendU32Le(uint32(body.len))
  for value in body:
    result.add value

proc parseLegacyFixture*(text: string): LegacyFixture =
  var found = 0
  for rawLine in text.splitLines():
    let line = rawLine.strip()
    if line.len == 0:
      continue
    let separator = line.find('=')
    if separator <= 0:
      continue
    let key = line[0 ..< separator]
    let value = bytesFromHex(line[separator + 1 .. ^1])
    case key
    of "PARAMS":
      result.params = value
      inc found
    of "VK":
      result.vk = value
      inc found
    of "PROOF":
      result.proof = value
      inc found
    of "INSTANCES":
      result.instances = value
      inc found
    else:
      discard
  doAssert found == 4

proc startsWithMagic*(data: openArray[byte]; magic: string): bool =
  if data.len < magic.len:
    return false
  for index in 0 ..< magic.len:
    if data[index] != byte(ord(magic[index])):
      return false
  true

proc verifyRejected*(
    proof, expectedValues: openArray[byte]
  ): bool =
  ## A malformed or forged input may return false or raise ValueError; both
  ## are rejections and neither is cryptographic success.
  try:
    result = not Halo2KzgMigrationFri.verify(proof, expectedValues)
  except ValueError:
    result = true

proc verifyRaises*(
    proof, expectedValues: openArray[byte]
  ): bool =
  try:
    discard Halo2KzgMigrationFri.verify(proof, expectedValues)
    result = false
  except ValueError:
    result = true

when Plonky3AppProverEnabled:
  proc proveRejected(
      witness, expectedValues: openArray[byte]
    ): bool =
    try:
      discard Halo2KzgMigrationFri.prove(witness, expectedValues)
      result = false
    except ValueError:
      result = true

proc checkFixtureEntry*(
    entry: JsonNode;
    revision: int;
    digestHex: string;
    proofSha256, publicSha256, descriptorSha256, digestFileSha256: string;
  ) =
  check entry.kind == JObject
  check entry["air_id"].getInt() == 10
  check entry["air_revision"].getInt() == revision
  check entry["public_values"].getInt() == 4
  check entry["witness_bytes"].getInt() == 16
  let expectedKeys = [
    "role", "air_id", "air_revision", "public_values", "witness_bytes",
    "proof", "public", "descriptor", "descriptor_digest",
  ]
  check entry.len == expectedKeys.len
  for key in expectedKeys:
    check entry.hasKey(key)
  # No witness/proving-key/secret metadata is allowed in the public fixture.
  for key in entry.keys:
    check "witness_file" notin key
    check "proving" notin key
    check "secret" notin key

  for item in [
      ("proof", revision, proofSha256),
      ("public", revision, publicSha256),
      ("descriptor", revision, descriptorSha256),
      ("descriptor_digest", revision, digestFileSha256),
    ]:
    let meta = entry[item[0]]
    check meta.kind == JObject
    let relative = meta["file"].getStr()
    let expectedPrefix = "v" & $revision & "/"
    check relative.startsWith(expectedPrefix)
    let bytes = fixtureFileBytes(relative)
    let text = fixtureFileText(relative)
    check meta["bytes"].getInt() == int64(bytes.len)
    check meta["sha256"].getStr() == item[2]
    check sha256Hex(text) == item[2]
    if item[0] == "descriptor_digest":
      check meta["hex"].getStr() == digestHex
      check bytes.len == 65
      check text == digestHex & "\n"
