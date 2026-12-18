## Standalone BN254 `Fr` canonical codec tests.
##
## Compiled with `-d:rustcryptoBn254` on both Native and WASI. The raw FFI
## module is imported directly with the same define so length/null/status
## contracts are checked in addition to the high-level marker API. Every raw
## call uses a valid buffer or the explicit null-with-data contract; no test
## relies on undefined behavior.

import unittest
import std/strutils
import ../../src/rustcrypto/algorithm/bn254_field
import ../../src/rustcrypto/algorithm/ffi/bn254_field
import ../../src/rustcrypto/algorithm/ffi/types

const
  FrModulusHex =
    "30644e72e131a029b85045b68181585d2833e84879b9709143e1f593f0000001"
  FrModulusMinusOneHex =
    "30644e72e131a029b85045b68181585d2833e84879b9709143e1f593f0000000"
  FrModulusPlusOneHex =
    "30644e72e131a029b85045b68181585d2833e84879b9709143e1f593f0000002"

proc fr(value: string): Bn254Fr =
  fromHexFr(value)

proc rawStatus(value: Bn254Fr): cint =
  bn254FieldFrValidateRaw(
    cast[ptr uint8](unsafeAddr value[0]), csize_t(value.len)
  )

suite "bn254 field codec":
  test "accepts canonical zero, one and p-1":
    let zero = fr("00".repeat(32))
    let one = fr("00".repeat(31) & "01")
    let minusOne = fr(FrModulusMinusOneHex)
    check Bn254Field.isCanonicalFr(zero)
    check Bn254Field.isCanonicalFr(one)
    check Bn254Field.isCanonicalFr(minusOne)
    check rawStatus(zero) == RustCryptoOk
    check rawStatus(one) == RustCryptoOk
    check rawStatus(minusOne) == RustCryptoOk

  test "rejects modulus, modulus plus one and all-ff":
    let modulus = fr(FrModulusHex)
    let plusOne = fr(FrModulusPlusOneHex)
    let allFf = fr("ff".repeat(32))
    check not Bn254Field.isCanonicalFr(modulus)
    check not Bn254Field.isCanonicalFr(plusOne)
    check not Bn254Field.isCanonicalFr(allFf)
    check rawStatus(modulus) == RustCryptoErrInvalidFieldElement
    check rawStatus(plusOne) == RustCryptoErrInvalidFieldElement
    check rawStatus(allFf) == RustCryptoErrInvalidFieldElement

  test "raw FFI rejects wrong lengths":
    var buffer = newSeq[byte](33)
    for length in [0, 31, 33]:
      let status = bn254FieldFrValidateRaw(
        cast[ptr uint8](addr buffer[0]), csize_t(length)
      )
      check status == RustCryptoErrInvalidLength

  test "raw FFI rejects null pointer with data":
    check bn254FieldFrValidateRaw(
      cast[ptr uint8](nil), csize_t(Bn254FrLen)
    ) == RustCryptoErrNullInputWithData
    check bn254FieldFrValidateRaw(
      cast[ptr uint8](nil), 0.csize_t
    ) == RustCryptoErrInvalidLength
    check bn254FieldFrValidateRaw(
      cast[ptr uint8](nil), 31.csize_t
    ) == RustCryptoErrInvalidLength

  test "encoding is fixed at 32 bytes":
    check Bn254FrLen == 32
    let value = default(Bn254Fr)
    check value.len == 32
    check sizeof(Bn254Fr) == 32

  test "hex round trip preserves canonical bytes":
    const Hex =
      "0000000000000000000000000000000000000000000000000000000000000009"
    let value = fromHexFr(Hex)
    check value.frToHex == Hex

    const Other =
      "1234567890abcdef1234567890abcdef1234567890abcdef1234567890abcdef"
    check fromHexFr(Other).frToHex == Other

  test "field profile id and codec version are stable":
    check fieldProfileId() == 1'u32
    check codecVersion() == 1'u32
    check bn254FieldProfileIdRaw() == 1'u32
    check bn254FieldCodecVersionRaw() == 1'u32

  test "Bn254Field namespace validates canonical boundaries":
    check Bn254Field.isCanonicalFr(fr("00".repeat(32)))
    check Bn254Field.isCanonicalFr(fr(FrModulusMinusOneHex))
    check not Bn254Field.isCanonicalFr(fr(FrModulusHex))
    check not Bn254Field.isCanonicalFr(fr("ff".repeat(32)))

    let value = fr("00".repeat(31) & "07")
    check Bn254Field.isCanonicalFr(value)
