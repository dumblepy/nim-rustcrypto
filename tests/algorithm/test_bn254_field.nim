import unittest
import std/strutils
import ./utils
import ../../src/rustcrypto/algorithm/bn254
import ../../src/rustcrypto/algorithm/bn254_field

const
  FrModulusHex =
    "30644e72e131a029b85045b68181585d2833e84879b9709143e1f593f0000001"
  FrModulusMinusOneHex =
    "30644e72e131a029b85045b68181585d2833e84879b9709143e1f593f0000000"
  FrModulusPlusOneHex =
    "30644e72e131a029b85045b68181585d2833e84879b9709143e1f593f0000002"

proc fr(value: string): Bn254Fr =
  fromHexFr(value)

suite "bn254 field-only":
  test "accepts zero, one and p-1":
    check Bn254Field.isCanonicalFr(fr("00".repeat(32)))
    check Bn254Field.isCanonicalFr(fr("00".repeat(31) & "01"))
    check Bn254Field.isCanonicalFr(fr(FrModulusMinusOneHex))

  test "rejects p, p+1 and all-ff":
    check not Bn254Field.isCanonicalFr(fr(FrModulusHex))
    check not Bn254Field.isCanonicalFr(fr(FrModulusPlusOneHex))
    check not Bn254Field.isCanonicalFr(fr("ff".repeat(32)))

  test "encoding is fixed at 32 bytes":
    check Bn254FrLen == 32
    let value = default(Bn254Fr)
    check value.len == 32
    check sizeof(Bn254Fr) == 32

  test "hex round trip":
    const Hex =
      "0000000000000000000000000000000000000000000000000000000000000009"
    let value = fromHexFr(Hex)
    check value.frToHex == Hex

    const Other =
      "1234567890abcdef1234567890abcdef1234567890abcdef1234567890abcdef"
    check fromHexFr(Other).frToHex == Other

  test "alias Bn254 shares the same semantics":
    check Bn254.isCanonicalFr(fr("00".repeat(32)))
    check Bn254.isCanonicalFr(fr(FrModulusMinusOneHex))
    check not Bn254.isCanonicalFr(fr(FrModulusHex))
    check not Bn254.isCanonicalFr(fr("ff".repeat(32)))

    let value = fr("00".repeat(31) & "07")
    check Bn254.isCanonicalFr(value) == Bn254Field.isCanonicalFr(value)

  test "field profile metadata":
    check fieldProfileId() == 1'u32
    check codecVersion() == 1'u32
