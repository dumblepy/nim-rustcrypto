## Standalone BN254 `Fr` + G1/G2 validation tests.
##
## Compiled with `-d:rustcryptoBn254` on both Native and WASI. The raw FFI
## module is imported directly with the same define so canonicality, length,
## null/status, infinity, off-curve and subgroup contracts are exercised
## alongside the high-level marker API. All raw inputs use valid buffers (or
## the explicit null-with-data contract); no test relies on undefined behavior.

import unittest
import std/strutils
import ../../src/rustcrypto/algorithm/bn254
import ../../src/rustcrypto/algorithm/ffi/bn254
import ../../src/rustcrypto/algorithm/ffi/types

const
  FrModulusHex =
    "30644e72e131a029b85045b68181585d2833e84879b9709143e1f593f0000001"
  FrModulusMinusOneHex =
    "30644e72e131a029b85045b68181585d2833e84879b9709143e1f593f0000000"
  FrModulusPlusOneHex =
    "30644e72e131a029b85045b68181585d2833e84879b9709143e1f593f0000002"

  # Standard alt_bn128 generators (x || y and x.c0 || x.c1 || y.c0 || y.c1).
  G1GeneratorHex =
    "0000000000000000000000000000000000000000000000000000000000000001" &
    "0000000000000000000000000000000000000000000000000000000000000002"
  G2GeneratorHex =
    "1800deef121f1e76426a00665e5c4479674322d4f75edadd46debd5cd992f6ed" &
    "198e9393920d483a7260bfb731fb5d25f1aa493335a9e71297e485b7aef312c2" &
    "12c85ea5db8c6deb4aab71808dcb408fe3d1e7690c43d37b4ce6cc0166fa7daa" &
    "090689d0585ff075ec9e99ad690c3395bc4b313370b38ef355acdadcd122975b"
  # On-curve G2 point with x = (1, 0) that is outside the prime-order subgroup
  # (verified independently: y^2 = x^3 + b and [r]P != infinity).
  G2NonSubgroupHex =
    "0000000000000000000000000000000000000000000000000000000000000001" &
    "0000000000000000000000000000000000000000000000000000000000000000" &
    "2869111d5381f072f8e2728fdb825a51aadd70e52c9830e9ab4b871c0531f1bb" &
    "0d1271953ed9ea0836846e70a1934187998c7f790cb4d7511b7f8da82de048a4"

proc fr(value: string): Bn254Fr = fromHexFr(value)

proc rawFrStatus(value: Bn254Fr): cint =
  bn254FrValidateRaw(cast[ptr uint8](unsafeAddr value[0]), csize_t(value.len))

proc rawG1Status(point: Bn254G1): cint =
  bn254G1ValidateRaw(
    cast[ptr uint8](unsafeAddr point[0]), csize_t(point.len)
  )

proc rawG2Status(point: Bn254G2): cint =
  bn254G2ValidateRaw(
    cast[ptr uint8](unsafeAddr point[0]), csize_t(point.len)
  )

suite "bn254 curve and field":
  test "fr accepts canonical zero, one and p-1":
    let zero = fr("00".repeat(32))
    let one = fr("00".repeat(31) & "01")
    let minusOne = fr(FrModulusMinusOneHex)
    check Bn254.isCanonicalFr(zero)
    check Bn254.isCanonicalFr(one)
    check Bn254.isCanonicalFr(minusOne)
    check rawFrStatus(zero) == RustCryptoOk
    check rawFrStatus(one) == RustCryptoOk
    check rawFrStatus(minusOne) == RustCryptoOk

  test "fr rejects modulus, modulus plus one and all-ff":
    let modulus = fr(FrModulusHex)
    let plusOne = fr(FrModulusPlusOneHex)
    let allFf = fr("ff".repeat(32))
    check not Bn254.isCanonicalFr(modulus)
    check not Bn254.isCanonicalFr(plusOne)
    check not Bn254.isCanonicalFr(allFf)
    check rawFrStatus(modulus) == RustCryptoErrInvalidFieldElement
    check rawFrStatus(plusOne) == RustCryptoErrInvalidFieldElement
    check rawFrStatus(allFf) == RustCryptoErrInvalidFieldElement

  test "fr raw FFI rejects wrong lengths and null pointer with data":
    var buffer = newSeq[byte](33)
    for length in [0, 31, 33]:
      check bn254FrValidateRaw(
        cast[ptr uint8](addr buffer[0]), csize_t(length)
      ) == RustCryptoErrInvalidLength
    check bn254FrValidateRaw(
      cast[ptr uint8](nil), csize_t(Bn254FrLen)
    ) == RustCryptoErrNullInputWithData
    check bn254FrValidateRaw(
      cast[ptr uint8](nil), 0.csize_t
    ) == RustCryptoErrInvalidLength

  test "fr hex round trip":
    let value = fromHexFr(
      "0000000000000000000000000000000000000000000000000000000000000009"
    )
    check value.frToHex ==
      "0000000000000000000000000000000000000000000000000000000000000009"

  test "g1 and g2 accept infinity and known generators":
    var infinityG1: Bn254G1
    var infinityG2: Bn254G2
    check Bn254.isValidG1(infinityG1)
    check Bn254.isValidG2(infinityG2)
    check rawG1Status(infinityG1) == RustCryptoOk
    check rawG2Status(infinityG2) == RustCryptoOk

    let generatorG1 = fromHexG1(G1GeneratorHex)
    let generatorG2 = fromHexG2(G2GeneratorHex)
    check Bn254.isValidG1(generatorG1)
    check Bn254.isValidG2(generatorG2)
    check rawG1Status(generatorG1) == RustCryptoOk
    check rawG2Status(generatorG2) == RustCryptoOk

  test "g1 and g2 reject all-ff coordinates":
    var allFfG1: Bn254G1
    var allFfG2: Bn254G2
    for i in 0 ..< allFfG1.len:
      allFfG1[i] = 0xff'u8
    for i in 0 ..< allFfG2.len:
      allFfG2[i] = 0xff'u8
    check not Bn254.isValidG1(allFfG1)
    check not Bn254.isValidG2(allFfG2)
    check rawG1Status(allFfG1) == RustCryptoErrInvalidFieldElement
    check rawG2Status(allFfG2) == RustCryptoErrInvalidFieldElement

  test "g1 and g2 reject off-curve and non-subgroup points":
    var offCurveG1 = fromHexG1(G1GeneratorHex)
    offCurveG1[offCurveG1.len - 1] =
      offCurveG1[offCurveG1.len - 1] xor 1'u8
    check not Bn254.isValidG1(offCurveG1)
    check rawG1Status(offCurveG1) == RustCryptoErrInvalidCurvePoint

    var offCurveG2 = fromHexG2(G2GeneratorHex)
    offCurveG2[offCurveG2.len - 1] =
      offCurveG2[offCurveG2.len - 1] xor 1'u8
    check not Bn254.isValidG2(offCurveG2)
    check rawG2Status(offCurveG2) == RustCryptoErrInvalidCurvePoint

    let nonSubgroupG2 = fromHexG2(G2NonSubgroupHex)
    check not Bn254.isValidG2(nonSubgroupG2)
    check rawG2Status(nonSubgroupG2) == RustCryptoErrInvalidCurvePoint

  test "g1 and g2 raw FFI rejects wrong lengths and null pointers with data":
    var buffer = newSeq[byte](129)
    for length in [0, 63, 65]:
      check bn254G1ValidateRaw(
        cast[ptr uint8](addr buffer[0]), csize_t(length)
      ) == RustCryptoErrInvalidLength
    for length in [0, 127, 129]:
      check bn254G2ValidateRaw(
        cast[ptr uint8](addr buffer[0]), csize_t(length)
      ) == RustCryptoErrInvalidLength
    check bn254G1ValidateRaw(
      cast[ptr uint8](nil), csize_t(Bn254G1Len)
    ) == RustCryptoErrNullInputWithData
    check bn254G2ValidateRaw(
      cast[ptr uint8](nil), csize_t(Bn254G2Len)
    ) == RustCryptoErrNullInputWithData

  test "curve encoding lengths and hex round trips":
    check Bn254G1Len == 64
    check Bn254G2Len == 128
    check fromHexG1(G1GeneratorHex).g1ToHex == G1GeneratorHex
    check fromHexG2(G2GeneratorHex).g2ToHex == G2GeneratorHex
