import std/strutils
import unittest
import ./utils
import ../../src/rustcrypto/algorithm/groth16_bls12381

const
  Fixture = staticRead("../fixtures/groth16_bls12381_v1.hex")
  ExternalFixture = staticRead("../fixtures/groth16_bls12381_snarkjs_v1.hex")

proc fixtureValue(name: string; source = Fixture): string =
  for line in source.splitLines:
    let separator = line.find('=')
    if separator > 0 and line[0 ..< separator] == name:
      return line[separator + 1 .. ^1]
  raise newException(ValueError, "missing fixture: " & name)

let
  ExternalVk = bytesFromHex(fixtureValue("VK", ExternalFixture))
  ExternalProof = bytesFromHex(fixtureValue("PROOF", ExternalFixture))
  ExternalInputs = @[
    Groth16Bls12381.parseFrHex(fixtureValue("INPUTS", ExternalFixture))
  ]

let
  VkHex = fixtureValue("VK")
  ProofHex = fixtureValue("PROOF")
  InputsHex = fixtureValue("INPUTS")
  VerifyingKey = bytesFromHex(VkHex)
  Proof = bytesFromHex(ProofHex)
  PublicInputs = @[Groth16Bls12381.parseFrHex(InputsHex)]

suite "groth16 bls12-381 verifier":
  test "profile identity is reported by the linked archive":
    check Groth16Bls12381.profileId() == Groth16Bls12381ProfileId
    check Groth16Bls12381.codecVersion() == Groth16Bls12381CodecVersion

  test "fixture encodings are valid":
    check VerifyingKey.len ==
      Groth16Bls12381VkFixedLen + 2 * Groth16Bls12381G1CompressedLen
    check Proof.len == Groth16Bls12381ProofV1Len
    check Groth16Bls12381.validateVerifyingKey(VerifyingKey)
    check Groth16Bls12381.validateProof(Proof)

  test "verifies the known proof":
    check Groth16Bls12381.verify(VerifyingKey, Proof, PublicInputs)

  test "verifies an independent snarkjs/circom BLS12-381 vector":
    ## Cross-implementation vector: snarkjs groth16 over a Circom bls12381
    ## square circuit, converted by tools/groth16_bls12381_snarkjs_convert.cjs.
    check Groth16Bls12381.validateVerifyingKey(ExternalVk)
    check Groth16Bls12381.validateProof(ExternalProof)
    check Groth16Bls12381.verify(ExternalVk, ExternalProof, ExternalInputs)
    check not Groth16Bls12381.verify(
      ExternalVk, ExternalProof,
      @[Groth16Bls12381.parseFrHex("00".repeat(31) & "0a")]
    )

  test "rejects a modified public input":
    let wrong = @[Groth16Bls12381.parseFrHex("00".repeat(31) & "0a")]
    check not Groth16Bls12381.verify(VerifyingKey, Proof, wrong)

  test "rejects a modified proof point":
    var tampered = Proof
    tampered[Groth16Bls12381ProofHeaderLen] =
      tampered[Groth16Bls12381ProofHeaderLen] xor 1
    expect ValueError:
      discard Groth16Bls12381.verify(VerifyingKey, tampered, PublicInputs)

  test "rejects a modified verifying key":
    var tampered = VerifyingKey
    tampered[100] = tampered[100] xor 1
    expect ValueError:
      discard Groth16Bls12381.verify(tampered, Proof, PublicInputs)

  test "rejects wrong version and profile":
    var wrongVersion = Proof
    wrongVersion[11] = 2
    expect ValueError:
      discard Groth16Bls12381.verify(VerifyingKey, wrongVersion, PublicInputs)

    var wrongProfile = Proof
    wrongProfile[15] = 2
    expect ValueError:
      discard Groth16Bls12381.verify(VerifyingKey, wrongProfile, PublicInputs)

  test "rejects truncated, oversized, and empty inputs":
    expect ValueError:
      discard Groth16Bls12381.verify(
        VerifyingKey[0 ..< VerifyingKey.len - 1], Proof, PublicInputs
      )

    var trailing = VerifyingKey
    trailing.add(0'u8)
    expect ValueError:
      discard Groth16Bls12381.verify(trailing, Proof, PublicInputs)

    expect ValueError:
      discard Groth16Bls12381.verify(
        VerifyingKey, Proof[0 ..< Proof.len - 1], PublicInputs
      )

    expect ValueError:
      discard Groth16Bls12381.verify(@[], Proof, PublicInputs)

    expect ValueError:
      discard Groth16Bls12381.verify(VerifyingKey, @[], PublicInputs)

  test "rejects wrong public input count":
    expect ValueError:
      discard Groth16Bls12381.verify(VerifyingKey, Proof, @[])

  test "rejects non-canonical public inputs":
    var bad: Groth16Bls12381Fr
    for i in 0 ..< bad.len:
      bad[i] = 0xff
    expect ValueError:
      discard Groth16Bls12381.verify(VerifyingKey, Proof, @[bad])

  test "vk digest matches the proof binding":
    let digest = Groth16Bls12381.vkDigest(VerifyingKey)
    check @digest == Proof[48 .. 79]

  test "validate helpers return false for malformed values":
    check not Groth16Bls12381.validateVerifyingKey(@[])
    check not Groth16Bls12381.validateProof(@[])
    var trailing = Proof
    trailing.add(0'u8)
    check not Groth16Bls12381.validateProof(trailing)
