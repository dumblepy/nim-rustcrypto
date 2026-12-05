## Nim-level generic structural check for an independent consumer AIR.
##
## This file is compiled with `nim c --compileOnly` by
## `ci/test_plonky3_fresh_air_consumer.sh`. It never links a Rust archive and
## never performs cryptographic proof verification. It exercises the generic
## application profile/types in `rustcrypto/algorithm/plonky3_app`:
##
##   * build a canonical RCP3PUB2 envelope for test-only AIR 0x70000001/7;
##   * accept it through the generic `publicInputs` structural constructor;
##   * verify the profile/wire identity bytes;
##   * reject the retired profile identities.
##
## A runnable Nim verifier for this AIR lives in `fresh_air_verification.nim`;
## it reuses the same library helpers through the consumer provider.

import rustcrypto/algorithm/plonky3_app

const
  FreshAirId = 0x7000_0001'u32
  FreshAirRevision = 7'u32

type
  ## This structural check only calls provider-independent envelope helpers.
  ## No provider hooks or archive are referenced.
  StructuralProvider = object

type
  StructuralBackend = Plonky3Backend[StructuralProvider]

proc freshDigest(): array[Plonky3AppDigestLen, byte] =
  ## Four canonical Goldilocks limbs. Only the low byte of each limb is set.
  for index in 0 ..< 4:
    result[index * 8] = byte(index + 1)

proc writeU32Le(bytes: var seq[byte]; offset: int; value: uint32) =
  for index in 0 ..< 4:
    bytes[offset + index] = byte((value shr (index * 8)) and 0xFF'u32)

proc readU32Le(bytes: openArray[byte]; offset: int): uint32 =
  for index in 0 ..< 4:
    result = result or (uint32(bytes[offset + index]) shl (index * 8))

static:
  let digest = freshDigest()
  let envelope = StructuralBackend.encodePublicValues(
    FreshAirId,
    FreshAirRevision,
    digest,
    [7'u64, 13'u64], # x=3, y=4 => (x+y, x*x+y)
  )

  doAssert envelope.len == Plonky3AppHeaderLen + 2 * 8
  for index, expected in ['R', 'C', 'P', '3', 'P', 'U', 'B', '2']:
    doAssert envelope[index] == byte(ord(expected))
  doAssert (uint16(envelope[8]) or (uint16(envelope[9]) shl 8)) == 2'u16
  doAssert readU32Le(envelope, 10) == Plonky3AppProfileId
  doAssert readU32Le(envelope, 14) == Plonky3AppProfileRevision
  doAssert readU32Le(envelope, 18) == FreshAirId
  doAssert readU32Le(envelope, 22) == FreshAirRevision
  doAssert readU32Le(envelope, 58) == 16'u32

  # Generic structural acceptance. This is not proof verification.
  let typed = publicInputs(envelope)
  doAssert typed.asBytes == envelope

  # The retired application profile identities must be rejected before any
  # consumer registry or AIR id lookup.
  for identity in [
    (0x5033_0002'u32, 1'u32),
    (0x5033_0002'u32, 2'u32),
    (0x5033_0003'u32, 3'u32),
  ]:
    var retired = envelope
    writeU32Le(retired, 10, identity[0])
    writeU32Le(retired, 14, identity[1])
    try:
      discard publicInputs(retired)
      doAssert false, "retired profile identity was accepted"
    except ValueError:
      discard

echo "fresh-air Nim structural check: ok (compile-time only; not verification)"
