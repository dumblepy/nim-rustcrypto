## Shared Native/WASI Nim tests for the PLONK/BN254 -> Plonky3 FRI migration
## AIRs `(11, 1)` addition, `(12, 1)` multiplication/addition and
## `(13, 1)` u128 2-in/2-out value conservation.

import std/[strutils, unittest]
import ../support/test_event_formatter
import "../../examples/plonky3-external-air/nim/plonk_bn254_migration_fri"
import rustcrypto/algorithm/plonky3_app
import ./utils as testUtils

const LegacyFixture = staticRead("../fixtures/plonk_bn254_v1.hex")

proc legacyValue(name: string): string =
  for line in LegacyFixture.splitLines:
    let separator = line.find('=')
    if separator > 0 and line[0 ..< separator] == name:
      return line[separator + 1 .. ^1]
  raise newException(ValueError, "missing legacy fixture field: " & name)

proc fieldWitness(a, b: uint64): seq[byte] =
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

proc u128MaxWitness(): seq[byte] =
  for _ in 0 ..< 2:
    for _ in 0 ..< 16:
      result.add 0xFF'u8
  for _ in 0 ..< 2:
    result.add u128ValueBytes(0)

proc u128PublicFields(totalIn, totalOut: uint64): seq[uint64] =
  result = newSeq[uint64](16)
  for limb in 0 ..< 8:
    if limb < 4:
      result[limb] = (totalIn shr (16 * limb)) and 0xFFFF'u64
      result[8 + limb] = (totalOut shr (16 * limb)) and 0xFFFF'u64
    else:
      result[limb] = 0'u64
      result[8 + limb] = 0'u64

proc rejectedEnvelope(verify: proc(): bool): bool =
  try:
    result = not verify()
  except ValueError:
    result = true

proc legacyRejected(proof, expected: openArray[byte]): bool =
  try:
    result = not verify(PlonkBn254AddAirId, proof, expected)
  except ValueError, IndexDefect:
    result = true

suite "plonk bn254 migration plonky3 AIRs":
  test "air 11 addition with copy gate proves and verifies":
    let digest = descriptorDigest(PlonkBn254AddAirId)
    let expected = expectedPublicValues(
      PlonkBn254AddAirId, digest, @[8'u64]
    )
    check validatePublicValues(PlonkBn254AddAirId, expected)
    let witness = fieldWitness(3, 5)
    let proofBytes = prove(PlonkBn254AddAirId, witness, expected).asBytes
    check validateProof(PlonkBn254AddAirId, proofBytes)
    check verify(PlonkBn254AddAirId, proofBytes, expected)
    let wrong = expectedPublicValues(
      PlonkBn254AddAirId, digest, @[9'u64]
    )
    check not verify(PlonkBn254AddAirId, proofBytes, wrong)
    check rejectedEnvelope(proc(): bool =
      prove(PlonkBn254AddAirId, witness, wrong).asBytes.len > 0)
    var tampered = proofBytes
    tampered[^1] = tampered[^1] xor 1'u8
    check not verify(PlonkBn254AddAirId, tampered, expected)

  test "air 12 mul-add with copy gate proves and verifies":
    let digest = descriptorDigest(PlonkBn254MulAddAirId)
    let expected = expectedPublicValues(
      PlonkBn254MulAddAirId, digest, @[18'u64]
    )
    let witness = fieldWitness(3, 5)
    let proofBytes = prove(PlonkBn254MulAddAirId, witness, expected).asBytes
    check verify(PlonkBn254MulAddAirId, proofBytes, expected)
    let wrong = expectedPublicValues(
      PlonkBn254MulAddAirId, digest, @[19'u64]
    )
    check not verify(PlonkBn254MulAddAirId, proofBytes, wrong)
    check rejectedEnvelope(proc(): bool =
      prove(PlonkBn254MulAddAirId, fieldWitness(4, 5), expected).asBytes.len > 0)

  test "air 13 u128 conservation proves and rejects wrong totals and overflow":
    let digest = descriptorDigest(PlonkBn254U128AirId)
    let expected = expectedPublicValues(
      PlonkBn254U128AirId, digest, u128PublicFields(18, 18)
    )
    let witness = u128Witness([7'u64, 11'u64, 5'u64, 13'u64])
    let proofBytes = prove(PlonkBn254U128AirId, witness, expected).asBytes
    check verify(PlonkBn254U128AirId, proofBytes, expected)
    let wrong = expectedPublicValues(
      PlonkBn254U128AirId, digest, u128PublicFields(18, 19)
    )
    check not verify(PlonkBn254U128AirId, proofBytes, wrong)
    check rejectedEnvelope(proc(): bool =
      prove(
        PlonkBn254U128AirId,
        u128MaxWitness(),
        expectedPublicValues(
          PlonkBn254U128AirId, digest, u128PublicFields(18, 18)
        ),
      ).asBytes.len > 0)

  test "old genshi RCPLK1 proof/inputs are never accepted by the new AIRs":
    let legacyProof = testUtils.bytesFromHex(legacyValue("PROOF"))
    let legacyVk = testUtils.bytesFromHex(legacyValue("VK"))
    let legacyInputs = testUtils.bytesFromHex(legacyValue("INPUTS"))
    check legacyProof.len > 0
    check legacyVk.len > 0
    check legacyInputs.len == 32
    let digest = descriptorDigest(PlonkBn254AddAirId)
    let expected = expectedPublicValues(
      PlonkBn254AddAirId, digest, @[8'u64]
    )
    check legacyRejected(legacyProof, legacyInputs)
    check legacyRejected(legacyProof, expected)
    check legacyRejected(legacyVk, expected)
    check not validateProof(PlonkBn254AddAirId, legacyProof)
    check not validatePublicValues(PlonkBn254AddAirId, legacyInputs)
