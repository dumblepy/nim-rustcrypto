import std/strutils
import unittest
import ./utils
import rustcrypto/algorithm/plonky3

const Fixture = staticRead("../fixtures/plonky3_v1.hex")

proc fixtureValue(name: string): string =
  for line in Fixture.splitLines:
    let separator = line.find('=')
    if separator > 0 and line[0 ..< separator] == name:
      return line[separator + 1 .. ^1]
  raise newException(ValueError, "missing fixture: " & name)

proc rejected(
    airId: uint32; proof, expectedValues: seq[byte]
): bool =
  try:
    result = not Plonky3Stark.verify(airId, proof, expectedValues)
  except ValueError:
    result = true

let
  P0Witness = bytesFromHex(fixtureValue("P0_WITNESS"))
  P0Public = bytesFromHex(fixtureValue("P0_PUBLIC"))
  P0Proof = bytesFromHex(fixtureValue("P0_PROOF"))
  P1Witness = bytesFromHex(fixtureValue("P1_WITNESS"))
  P1Public = bytesFromHex(fixtureValue("P1_PUBLIC"))

suite "plonky3 transparent stark":
  test "profile constants are pinned":
    check Plonky3ProfileId == 0x5033_0001'u32
    check Plonky3ProfileRevision == 1'u32
    check Plonky3ProfileId == plonky3ProfileIdRaw()
    check Plonky3ProfileRevision == plonky3ProfileRevisionRaw()
    check Plonky3Stark.maxProofLen() == Plonky3MaxProofLen
    check publicValueCount(Plonky3AirPoseidon2Preimage) == 4
    check publicValueCount(Plonky3AirComposite) == 8

  test "fixture encodings validate structurally":
    check Plonky3Stark.validatePublicValues(
      Plonky3AirPoseidon2Preimage, P0Public
    )
    check Plonky3Stark.validatePublicValues(Plonky3AirU128Gadget, P1Public)
    check Plonky3Stark.validateProof(Plonky3AirPoseidon2Preimage, P0Proof)

  test "verifies the committed hiding proof":
    check Plonky3Stark.verify(
      Plonky3AirPoseidon2Preimage, P0Proof, P0Public
    )

  test "rejects wrong public values":
    var wrong = P0Public
    wrong[26] = wrong[26] xor 1
    check rejected(Plonky3AirPoseidon2Preimage, P0Proof, wrong)

  test "rejects tampered and truncated proofs":
    var tampered = P0Proof
    tampered[^1] = tampered[^1] xor 1
    check rejected(Plonky3AirPoseidon2Preimage, tampered, P0Public)
    check rejected(
      Plonky3AirPoseidon2Preimage, P0Proof[0 ..< P0Proof.len - 1], P0Public
    )

  test "rejects cross-AIR and cross-revision envelopes":
    check rejected(Plonky3AirU128Gadget, P0Proof, P1Public)
    expect ValueError:
      discard Plonky3Stark.verify(99'u32, P0Proof, P0Public)

  test "proves and verifies the u128 gadget":
    let proof = Plonky3Stark.prove(
      Plonky3AirU128Gadget, P1Witness, P1Public
    )
    check proof.len > 0
    check proof.len <= Plonky3MaxProofLen
    check Plonky3Stark.verify(Plonky3AirU128Gadget, proof, P1Public)
    var wrong = P1Public
    wrong[26] = wrong[26] xor 1
    check rejected(Plonky3AirU128Gadget, proof, wrong)

  test "fresh entropy produces a different but valid proof":
    let a = Plonky3Stark.prove(
      Plonky3AirPoseidon2Preimage, P0Witness, P0Public
    )
    let b = Plonky3Stark.prove(
      Plonky3AirPoseidon2Preimage, P0Witness, P0Public
    )
    check a != b
    check Plonky3Stark.verify(Plonky3AirPoseidon2Preimage, a, P0Public)
    check Plonky3Stark.verify(Plonky3AirPoseidon2Preimage, b, P0Public)

  test "AIR 2 is canonicalized to the AIR 3 envelope id":
    let envelope = Plonky3Stark.encodePublicValues(
      Plonky3AirMerklePath1, [1'u64, 2'u64, 3'u64, 4'u64]
    )
    check envelope[14] == byte(Plonky3AirMerklePath2 and 0xFF'u32)
    check envelope[15] == byte((Plonky3AirMerklePath2 shr 8) and 0xFF'u32)

  test "public envelope builder rejects non-canonical values":
    let values = [
      1'u64, 2'u64, 3'u64, 4'u64
    ]
    let envelope = Plonky3Stark.encodePublicValues(
      Plonky3AirPoseidon2Preimage, values
    )
    check envelope.len == Plonky3PublicEnvelopeHeaderLen + 32
    check cast[string](envelope[0 ..< 8]) == "RCP3PUB1"
    expect ValueError:
      discard Plonky3Stark.encodePublicValues(
        Plonky3AirPoseidon2Preimage, [0xFFFF_FFFF_0000_0001'u64, 0, 0, 0]
      )
    expect ValueError:
      discard Plonky3Stark.encodePublicValues(
        Plonky3AirPoseidon2Preimage, [1'u64, 2, 3]
      )
