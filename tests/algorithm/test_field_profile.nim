import unittest
import std/strutils
import ../../src/rustcrypto/algorithm/ffi/field_profile
import ../../src/rustcrypto/algorithm/field_profile

proc bytesFromHex(hex: string): seq[byte] =
  ## Local decoder so this shared profile contract never imports the aggregate
  ## `tests/utils` module (which links every standard archive).
  doAssert hex.len mod 2 == 0
  result = newSeq[byte](hex.len div 2)
  for i in 0 ..< result.len:
    result[i] = byte(parseHexInt(hex[2 * i ..< 2 * i + 2]))

const
  Bn254FrModulusHex =
    "30644e72e131a029b85045b68181585d2833e84879b9709143e1f593f0000001"
  Bn254FrModulusMinusOneHex =
    "30644e72e131a029b85045b68181585d2833e84879b9709143e1f593f0000000"
  Bn254FrModulusPlusOneHex =
    "30644e72e131a029b85045b68181585d2833e84879b9709143e1f593f0000002"

  PastaFpModulusHex =
    "40000000000000000000000000000000224698fc094cf91b992d30ed00000001"
  PastaFpModulusMinusOneHex =
    "40000000000000000000000000000000224698fc094cf91b992d30ed00000000"
  PastaFpModulusPlusOneHex =
    "40000000000000000000000000000000224698fc094cf91b992d30ed00000002"

  Bls12381ScalarModulusHex =
    "73eda753299d7d483339d80809a1d80553bda402fffe5bfeffffffff00000001"
  Bls12381ScalarModulusMinusOneHex =
    "73eda753299d7d483339d80809a1d80553bda402fffe5bfeffffffff00000000"
  Bls12381ScalarModulusPlusOneHex =
    "73eda753299d7d483339d80809a1d80553bda402fffe5bfeffffffff00000002"

  GoldilocksZero = [0'u8, 0, 0, 0, 0, 0, 0, 0]
  GoldilocksOne = [1'u8, 0, 0, 0, 0, 0, 0, 0]
  GoldilocksModulusMinusOne = [0'u8, 0x00, 0x00, 0x00, 0xff, 0xff, 0xff, 0xff]
  GoldilocksModulus = [0x01'u8, 0x00, 0x00, 0x00, 0xff, 0xff, 0xff, 0xff]
  GoldilocksModulusPlusOne = [0x02'u8, 0x00, 0x00, 0x00, 0xff, 0xff, 0xff, 0xff]
  GoldilocksAllOnes = [
    0xff'u8, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff
  ]

proc beZero(): seq[byte] = newSeq[byte](32)
proc beOne(): seq[byte] =
  result = newSeq[byte](32)
  result[31] = 1

suite "field profile codec":
  test "canonical lengths are profile specific":
    check FieldProfile.canonicalLength(fpBn254FrLegacy) == 32
    check FieldProfile.canonicalLength(fpPastaFp) == 32
    check FieldProfile.canonicalLength(fpBls12381Scalar) == 32
    check FieldProfile.canonicalLength(fpGoldilocks) == 8
    check fieldProfileCanonicalLenRaw(99'u32) == 0

  test "BN254 Fr accepts 0, 1, p-1 and rejects p/p+1":
    check FieldProfile.validate(fpBn254FrLegacy, beZero())
    check FieldProfile.validate(fpBn254FrLegacy, beOne())
    check FieldProfile.validate(
      fpBn254FrLegacy, bytesFromHex(Bn254FrModulusMinusOneHex)
    )
    check not FieldProfile.validate(
      fpBn254FrLegacy, bytesFromHex(Bn254FrModulusHex)
    )
    check not FieldProfile.validate(
      fpBn254FrLegacy, bytesFromHex(Bn254FrModulusPlusOneHex)
    )

  test "Pasta Fp accepts 0, 1, p-1 and rejects p/p+1":
    check FieldProfile.validate(fpPastaFp, beZero())
    check FieldProfile.validate(fpPastaFp, beOne())
    check FieldProfile.validate(
      fpPastaFp, bytesFromHex(PastaFpModulusMinusOneHex)
    )
    check not FieldProfile.validate(fpPastaFp, bytesFromHex(PastaFpModulusHex))
    check not FieldProfile.validate(
      fpPastaFp, bytesFromHex(PastaFpModulusPlusOneHex)
    )

  test "BLS12-381 scalar accepts 0, 1, p-1 and rejects p/p+1":
    check FieldProfile.validate(fpBls12381Scalar, beZero())
    check FieldProfile.validate(fpBls12381Scalar, beOne())
    check FieldProfile.validate(
      fpBls12381Scalar, bytesFromHex(Bls12381ScalarModulusMinusOneHex)
    )
    check not FieldProfile.validate(
      fpBls12381Scalar, bytesFromHex(Bls12381ScalarModulusHex)
    )
    check not FieldProfile.validate(
      fpBls12381Scalar, bytesFromHex(Bls12381ScalarModulusPlusOneHex)
    )

  test "32-byte profiles reject 31/33 byte encodings":
    let short = newSeq[byte](31)
    let long = newSeq[byte](33)
    for profile in [fpBn254FrLegacy, fpPastaFp, fpBls12381Scalar]:
      check FieldProfile.status(profile, short) == fpsInvalidLength
      check FieldProfile.status(profile, long) == fpsInvalidLength
      check not FieldProfile.validate(profile, short)
      check not FieldProfile.validate(profile, long)

  test "Goldilocks is 8-byte little-endian":
    check FieldProfile.status(fpGoldilocks, GoldilocksZero) == fpsCanonical
    check FieldProfile.status(fpGoldilocks, GoldilocksOne) == fpsCanonical
    check FieldProfile.status(
      fpGoldilocks, GoldilocksModulusMinusOne
    ) == fpsCanonical
    check FieldProfile.status(
      fpGoldilocks, GoldilocksModulus
    ) == fpsNonCanonical
    check FieldProfile.status(
      fpGoldilocks, GoldilocksModulusPlusOne
    ) == fpsNonCanonical
    check FieldProfile.status(
      fpGoldilocks, GoldilocksAllOnes
    ) == fpsNonCanonical
    check not FieldProfile.validate(fpGoldilocks, GoldilocksModulus)
    check not FieldProfile.validate(fpGoldilocks, GoldilocksAllOnes)

    check FieldProfile.status(
      fpGoldilocks, newSeq[byte](7)
    ) == fpsInvalidLength
    check FieldProfile.status(
      fpGoldilocks, newSeq[byte](9)
    ) == fpsInvalidLength
    # A 32-byte big-endian value is never re-interpreted as Goldilocks.
    check FieldProfile.status(
      fpGoldilocks, bytesFromHex(Bn254FrModulusMinusOneHex)
    ) == fpsInvalidLength

  test "wrong field/profile is explicit, never reduced":
    # BN254 Fr modulus is smaller than the Pasta Fp and BLS12-381 scalar
    # moduli, so the same bytes are canonical under those profiles.  That is a
    # deliberate profile distinction, not silent conversion.
    check FieldProfile.validate(
      fpPastaFp, bytesFromHex(Bn254FrModulusHex)
    )
    check FieldProfile.validate(
      fpBls12381Scalar, bytesFromHex(Bn254FrModulusHex)
    )

    # Each profile's own modulus is rejected by that profile.  Ordering across
    # profiles is explicit: Pasta Fp < BLS12-381 scalar, so Pasta's modulus is
    # canonical as a BLS scalar but not as a BN254 Fr element.
    check not FieldProfile.validate(
      fpBn254FrLegacy, bytesFromHex(PastaFpModulusHex)
    )
    check FieldProfile.validate(
      fpBls12381Scalar, bytesFromHex(PastaFpModulusHex)
    )
    check not FieldProfile.validate(
      fpBn254FrLegacy, bytesFromHex(Bls12381ScalarModulusHex)
    )
    check not FieldProfile.validate(
      fpPastaFp, bytesFromHex(Bls12381ScalarModulusHex)
    )
    check not FieldProfile.validate(
      fpBls12381Scalar, bytesFromHex(Bls12381ScalarModulusHex)
    )

  test "unknown profile ids are unsupported":
    check FieldProfile.statusRaw(99'u32, beZero()) == fpsUnsupportedProfile
    check FieldProfile.statusRaw(0'u32, beZero()) == fpsUnsupportedProfile
    check FieldProfile.statusRaw(99'u32, []) == fpsUnsupportedProfile
    check not FieldProfile.validate(fpBn254FrLegacy, @[])

  test "empty input is invalid length and never a null-input error":
    for profile in [
      fpBn254FrLegacy, fpPastaFp, fpBls12381Scalar, fpGoldilocks
    ]:
      check FieldProfile.status(profile, []) == fpsInvalidLength
      check not FieldProfile.validate(profile, [])

  test "requireCanonical raises with profile and status":
    FieldProfile.requireCanonical(fpBn254FrLegacy, beOne())

    try:
      FieldProfile.requireCanonical(
        fpBn254FrLegacy, bytesFromHex(Bn254FrModulusHex)
      )
      check false
    except ValueError as error:
      check "bn254_fr_legacy" in error.msg
      check "fpsNonCanonical" in error.msg

    try:
      FieldProfile.requireCanonical(fpGoldilocks, [])
      check false
    except ValueError as error:
      check "goldilocks" in error.msg
      check "fpsInvalidLength" in error.msg

  test "statusRaw matches the typed profile":
    check FieldProfile.statusRaw(
      uint32(ord(fpBn254FrLegacy)), beOne()
    ) == fpsCanonical
    check FieldProfile.statusRaw(
      uint32(ord(fpGoldilocks)), GoldilocksModulus
    ) == fpsNonCanonical

  test "profile names are stable":
    check name(fpBn254FrLegacy) == "bn254_fr_legacy"
    check name(fpPastaFp) == "pasta_fp"
    check name(fpBls12381Scalar) == "bls12_381_scalar"
    check name(fpGoldilocks) == "goldilocks"
