## Shared Native/WASI Nim tests for the PLONK/BN254 -> Plonky3 FRI migration
## AIRs `(11, 1)` addition, `(12, 1)` multiplication/addition and
## `(13, 1)` u128 2-in/2-out value conservation.
##
## Uses the pinned typed consumer API and reviewed descriptor digests.

import std/[strutils, unittest]
import ../support/test_event_formatter
import "../../examples/plonky3-external-air/nim/plonk_bn254_migration_fri"
import rustcrypto/algorithm/plonky3_app
import ./utils as testUtils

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
    result = not PlonkBn254AddFri.verify(proof, expected)
  except ValueError, IndexDefect:
    result = true

suite "plonk bn254 migration plonky3 AIRs":
  test "air 11 addition with copy gate proves and verifies":
    check PlonkBn254AddFri.inspect().len == PlonkBn254AddDescriptorBytes
    check PlonkBn254AddFri.validateDescriptorManifest(
      PlonkBn254AddFri.inspect()
    )
    let expected = PlonkBn254AddFri.expectedPublicValues(@[8'u64])
    check expected == expectedPublicValues(
      PlonkBn254AddAirId, PlonkBn254AddDescriptorDigest, @[8'u64]
    )
    check PlonkBn254AddFri.validatePublicValues(expected)
    let witness = fieldWitness(3, 5)
    let proof = PlonkBn254AddFri.prove(witness, expected)
    let proofBytes = proof.asBytes
    check PlonkBn254AddFri.validateProof(proof)
    check PlonkBn254AddFri.verify(proofBytes, expected)
    let wrong = PlonkBn254AddFri.expectedPublicValues(@[9'u64])
    check not PlonkBn254AddFri.verify(proofBytes, wrong)
    check rejectedEnvelope(proc(): bool =
      PlonkBn254AddFri.prove(witness, wrong).asBytes.len > 0)
    var tampered = proofBytes
    tampered[^1] = tampered[^1] xor 1'u8
    check not PlonkBn254AddFri.verify(tampered, expected)

  test "air 12 mul-add with copy gate proves and verifies":
    check PlonkBn254MulAddFri.inspect().len == PlonkBn254MulAddDescriptorBytes
    check PlonkBn254MulAddFri.validateDescriptorManifest(
      PlonkBn254MulAddFri.inspect()
    )
    let expected = PlonkBn254MulAddFri.expectedPublicValues(@[18'u64])
    check expected == expectedPublicValues(
      PlonkBn254MulAddAirId, PlonkBn254MulAddDescriptorDigest, @[18'u64]
    )
    check PlonkBn254MulAddFri.validatePublicValues(expected)
    let witness = fieldWitness(3, 5)
    let proofBytes = PlonkBn254MulAddFri.prove(witness, expected).asBytes
    check PlonkBn254MulAddFri.verify(proofBytes, expected)
    let wrong = PlonkBn254MulAddFri.expectedPublicValues(@[19'u64])
    check not PlonkBn254MulAddFri.verify(proofBytes, wrong)
    check rejectedEnvelope(proc(): bool =
      PlonkBn254MulAddFri.prove(
        fieldWitness(4, 5), expected
      ).asBytes.len > 0)

  test "air 13 u128 conservation proves and rejects wrong totals and overflow":
    check PlonkBn254U128Fri.inspect().len == PlonkBn254U128DescriptorBytes
    check PlonkBn254U128Fri.validateDescriptorManifest(
      PlonkBn254U128Fri.inspect()
    )
    let expected = PlonkBn254U128Fri.expectedPublicValues(
      u128PublicFields(18, 18)
    )
    check expected == expectedPublicValues(
      PlonkBn254U128AirId, PlonkBn254U128DescriptorDigest,
      u128PublicFields(18, 18)
    )
    check PlonkBn254U128Fri.validatePublicValues(expected)
    let witness = u128Witness([7'u64, 11'u64, 5'u64, 13'u64])
    let proofBytes = PlonkBn254U128Fri.prove(witness, expected).asBytes
    check PlonkBn254U128Fri.verify(proofBytes, expected)
    let wrong = PlonkBn254U128Fri.expectedPublicValues(
      u128PublicFields(18, 19)
    )
    check not PlonkBn254U128Fri.verify(proofBytes, wrong)
    check rejectedEnvelope(proc(): bool =
      PlonkBn254U128Fri.prove(
        u128MaxWitness(),
        PlonkBn254U128Fri.expectedPublicValues(u128PublicFields(18, 18)),
      ).asBytes.len > 0)

  test "old genshi RCPLK1 proof/inputs are never accepted by the new AIRs":
    let legacyProof = testUtils.bytesFromHex(LegacyProofHex)
    let legacyVk = testUtils.bytesFromHex(LegacyVkHex)
    let legacyInputs = testUtils.bytesFromHex(LegacyInputsHex)
    check legacyProof.len > 0
    check legacyVk.len > 0
    check legacyInputs.len == 32
    let expected = PlonkBn254AddFri.expectedPublicValues(@[8'u64])
    check legacyRejected(legacyProof, legacyInputs)
    check legacyRejected(legacyProof, expected)
    check legacyRejected(legacyVk, expected)
    check not PlonkBn254AddFri.validateProof(legacyProof)
    check not PlonkBn254AddFri.validatePublicValues(legacyInputs)
