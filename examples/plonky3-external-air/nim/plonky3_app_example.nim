## Fixed example adapter for the bundled DepositLike/SpendLike application AIRs.
##
## This module lives in the example package, not in the library. It pins the
## AIR ids, revisions, public field counts and canonical witness lengths of the
## sample bundle in `examples/plonky3-external-air`. The library does not import
## or export it, and `src/rustcrypto.nim` stays consumer-driven.
##
## The generic `plonky3_app` module validates the shared profile header and
## forwards arbitrary AIR identities through a compile-time provider. The
## example provider module owns the `rustcrypto_plonky3_app_*` symbol prefix,
## the `plonky3_app` archive selection and all provider hooks. This module only
## adds the fixed example schema checks before delegating to the generic
## backend.
##
## This profile is experimental and has not been independently audited.

import rustcrypto/algorithm/plonky3_app

import ./plonky3_app_example_provider

export plonky3_app_example_provider

const
  ## Fixed example AIR identifiers. The AIR revision is independent of the
  ## profile revision; both AIR revision 1 and 2 are supported.
  Plonky3AppAirDepositLike* = 3'u32
  Plonky3AppAirSpendLike* = 4'u32
  ## The P1 u128 2-in/2-out composite (revision 1 only).
  Plonky3AppAirSpendU128* = 6'u32
  ## The P1 composite plus two Goldilocks PRFs (revision 1 only).
  Plonky3AppAirSpendU128Prf* = 8'u32
  ## The single-AIR Goldilocks multi-context PRF unit (revision 1 only).
  Plonky3AppAirPrfUnit* = 9'u32
  ## Legacy PLONK/BN254 migration AIRs (revision 1 only).
  Plonky3AppAirPlonkBn254Add* = 11'u32
  Plonky3AppAirPlonkBn254MulAdd* = 12'u32
  Plonky3AppAirPlonkBn254U128* = 13'u32
  ## AIR revision 1 (also see `Plonky3AppRevisionV2`); not the profile revision.
  Plonky3AppAirRevision* = 1'u32
  ## AIR revision 2 (also see `Plonky3AppAirRevision`); not the profile revision.
  Plonky3AppRevisionV2* = 2'u32

  ## Exact public field counts from the example Rust descriptors.
  ##
  ## DepositLike: 1 context + 8 amount limbs + 4 commitment + 4 receipt = 17.
  ## `examples/plonky3-external-air/src/deposit.rs` pins `PUBLIC_COUNT` to 17.
  Plonky3DepositLikePublicFieldCount* = 17
  ## SpendLike: 1 context + 4 root + 4 tag_0 + 4 tag_1 + 4 output_0 +
  ## 4 output_1 + 4 fee limbs + 1 recipient + 1 expiry = 27.
  ## `examples/plonky3-external-air/src/spend.rs` pins `PUBLIC_COUNT` to 27.
  Plonky3SpendLikePublicFieldCount* = 27
  ## SpendU128: 1 context + 4 root + 8 total_input + 8 total_output +
  ## 4 fee = 25. `src/spend_u128.rs` pins the same count.
  Plonky3SpendU128PublicFieldCount* = 25
  ## SpendU128Prf: the same 25 fields plus 4 `prf_0` + 4 `prf_1` = 33.
  ## `src/spend_u128_prf.rs` pins the same count.
  Plonky3SpendU128PrfPublicFieldCount* = 33
  ## PrfUnit: the four Goldilocks digest limbs = 4.
  ## `src/prf_unit.rs` pins the same count.
  Plonky3PrfUnitPublicFieldCount* = 4
  ## PlonkBn254Add: one public field `c`.
  Plonky3PlonkBn254AddPublicFieldCount* = 1
  ## PlonkBn254MulAdd: one public field `c`.
  Plonky3PlonkBn254MulAddPublicFieldCount* = 1
  ## PlonkBn254U128: two U128 totals = 16 limbs.
  Plonky3PlonkBn254U128PublicFieldCount* = 16

  ## Exact canonical witness lengths from the same Rust descriptors.
  ## DepositLike: key + nonce + amount, each as eight LE u16 limbs.
  Plonky3DepositLikeWitnessLen* = 3 * 8 * 2
  ## SpendLike: four 24-byte notes, two flags, and two depth-32 paths.
  Plonky3SpendLikeWitnessLen* = 4 * 24 + 2 + 2 * (32 * 32 + 32)
  ## SpendU128: two notes (own, rho, u128), two u128 outputs, and two
  ## depth-32 paths (32 field digests + 32 direction bytes each).
  Plonky3SpendU128WitnessLen* = 2 * (8 + 8 + 8 * 2) + 2 * 8 * 2 +
    2 * (32 * 32 + 32)
  ## SpendU128Prf: the SpendU128 witness followed by two 3 x 8-byte
  ## canonical little-endian Goldilocks PRF keys.
  Plonky3SpendU128PrfWitnessLen* = Plonky3SpendU128WitnessLen + 2 * 3 * 8
  ## PrfUnit: 3 key limbs + 1 domain + 4 context limbs, each 8 bytes.
  ## `src/prf_unit.rs` pins the same exact 64-byte witness.
  Plonky3PrfUnitWitnessLen* = 8 * 8
  ## PlonkBn254Add: two canonical little-endian Goldilocks fields a, b.
  Plonky3PlonkBn254AddWitnessLen* = 2 * 8
  ## PlonkBn254MulAdd: two canonical little-endian Goldilocks fields a, b.
  Plonky3PlonkBn254MulAddWitnessLen* = 2 * 8
  ## PlonkBn254U128: four U128 amounts (eight u16 limbs each).
  Plonky3PlonkBn254U128WitnessLen* = 4 * 8 * 2

  ## Offsets of the only non-field public schema items.
  DepositAmountFirst = 1
  DepositAmountLimbs = 8
  SpendFeeFirst = 21
  SpendFeeLimbs = 4
  ## SpendU128 / SpendU128Prf share `[context, root, total_input,
  ## total_output, fee, ...]`; the totals are eight u16 limbs each.
  SpendU128TotalInputFirst = 5
  SpendU128TotalOutputFirst = 13
  SpendU128AmountLimbs = 8

type
  ## Namespace marker for the fixed DepositLike AIR (3, revision 1).
  Plonky3DepositLike* = object
  ## Namespace marker for the fixed SpendLike AIR (4, revision 1).
  Plonky3SpendLike* = object
  ## Namespace marker for the compact DepositV2 AIR (3, revision 2).
  Plonky3DepositLikeV2* = object
  ## Namespace marker for the compact SpendV2 AIR (4, revision 2).
  Plonky3SpendLikeV2* = object
  ## Namespace marker for the P1 u128 composite AIR (6, revision 1).
  Plonky3SpendU128* = object
  ## Namespace marker for the P1 PRF composite AIR (8, revision 1).
  Plonky3SpendU128Prf* = object
  ## Namespace marker for the P1 PRF unit AIR (9, revision 1).
  Plonky3PrfUnit* = object

proc publicEnvelopeLen(fieldCount: int): int =
  Plonky3AppHeaderLen + fieldCount * 8

proc checkAirRevision(airId, revision: uint32) =
  case airId
  of Plonky3AppAirDepositLike, Plonky3AppAirSpendLike:
    if revision != Plonky3AppAirRevision and revision != Plonky3AppRevisionV2:
      raise newException(
        ValueError,
        "Plonky3ExampleBackend: unsupported AIR revision " & $revision &
          " for AIR " & $airId,
      )
  of Plonky3AppAirSpendU128, Plonky3AppAirSpendU128Prf, Plonky3AppAirPrfUnit:
    if revision != Plonky3AppAirRevision:
      raise newException(
        ValueError,
        "Plonky3ExampleBackend: unsupported AIR revision " & $revision &
          " for AIR " & $airId,
      )
  else:
    raise newException(
      ValueError, "Plonky3ExampleBackend: unknown AIR id " & $airId
    )

proc expectedWitnessLen(airId, revision: uint32; operation: string): int =
  checkAirRevision(airId, revision)
  case airId
  of Plonky3AppAirDepositLike:
    Plonky3DepositLikeWitnessLen
  of Plonky3AppAirSpendLike:
    Plonky3SpendLikeWitnessLen
  of Plonky3AppAirSpendU128:
    Plonky3SpendU128WitnessLen
  of Plonky3AppAirSpendU128Prf:
    Plonky3SpendU128PrfWitnessLen
  of Plonky3AppAirPrfUnit:
    Plonky3PrfUnitWitnessLen
  else:
    raise newException(
      ValueError, operation & ": unknown AIR id " & $airId
    )

proc checkWitnessInput(
    airId, revision: uint32; witness: openArray[byte]; operation: string
  ) =
  checkAirRevision(airId, revision)
  if witness.len == 0:
    raise newException(ValueError, operation & ": empty witness")
  let expected = expectedWitnessLen(airId, revision, operation)
  if witness.len != expected:
    raise newException(
      ValueError,
      operation & ": expected " & $expected & " witness bytes, got " &
        $witness.len,
    )

proc checkExactPublicLength(
    expectedValues: openArray[byte]; fieldCount: int; operation: string
  ) =
  let expectedLen = publicEnvelopeLen(fieldCount)
  if expectedValues.len != expectedLen:
    raise newException(
      ValueError,
      operation & ": expected " & $expectedLen & " public bytes, got " &
        $expectedValues.len,
    )

proc checkFieldCount(fields: openArray[uint64]; expected: int; operation: string) =
  if fields.len != expected:
    raise newException(
      ValueError,
      operation & ": expected " & $expected & " fields, got " & $fields.len,
    )

proc checkU16Limbs(
    fields: openArray[uint64]; first, count: int; operation: string
  ) =
  for index in first ..< first + count:
    if fields[index] > 0xFFFF'u64:
      raise newException(
        ValueError, operation & ": integer limb exceeds u16 range"
      )

proc verify*(
    T: type Plonky3DepositLike;
    proof, expectedValues: openArray[byte];
  ): bool =
  ## Verifies a DepositLike (AIR 3, revision 1) proof against the exact
  ## 17-field public-value schema.
  checkAirRevision(Plonky3AppAirDepositLike, Plonky3AppAirRevision)
  checkExactPublicLength(
    expectedValues,
    Plonky3DepositLikePublicFieldCount,
    "Plonky3DepositLike.verify",
  )
  Plonky3ExampleBackend.verify(
    Plonky3AppAirDepositLike,
    Plonky3AppAirRevision,
    proof,
    expectedValues,
  )

proc verify*(
    T: type Plonky3SpendLike;
    proof, expectedValues: openArray[byte];
  ): bool =
  ## Verifies a SpendLike (AIR 4, revision 1) proof against the exact
  ## 27-field public-value schema.
  checkAirRevision(Plonky3AppAirSpendLike, Plonky3AppAirRevision)
  checkExactPublicLength(
    expectedValues,
    Plonky3SpendLikePublicFieldCount,
    "Plonky3SpendLike.verify",
  )
  Plonky3ExampleBackend.verify(
    Plonky3AppAirSpendLike,
    Plonky3AppAirRevision,
    proof,
    expectedValues,
  )

proc verify*(
    T: type Plonky3DepositLikeV2;
    proof, expectedValues: openArray[byte];
  ): bool =
  ## Verifies a compact DepositV2 (AIR 3, revision 2) proof against the exact
  ## 17-field public schema.
  checkAirRevision(Plonky3AppAirDepositLike, Plonky3AppRevisionV2)
  checkExactPublicLength(
    expectedValues,
    Plonky3DepositLikePublicFieldCount,
    "Plonky3DepositLikeV2.verify",
  )
  Plonky3ExampleBackend.verify(
    Plonky3AppAirDepositLike,
    Plonky3AppRevisionV2,
    proof,
    expectedValues,
  )

proc verify*(
    T: type Plonky3SpendLikeV2;
    proof, expectedValues: openArray[byte];
  ): bool =
  ## Verifies a compact SpendV2 (AIR 4, revision 2) proof against the exact
  ## 27-field public schema.
  checkAirRevision(Plonky3AppAirSpendLike, Plonky3AppRevisionV2)
  checkExactPublicLength(
    expectedValues,
    Plonky3SpendLikePublicFieldCount,
    "Plonky3SpendLikeV2.verify",
  )
  Plonky3ExampleBackend.verify(
    Plonky3AppAirSpendLike,
    Plonky3AppRevisionV2,
    proof,
    expectedValues,
  )

proc verify*(
    T: type Plonky3DepositLike;
    proof: Plonky3Proof;
    expectedValues: Plonky3PublicInputs;
  ): bool =
  ## Typed DepositLike (AIR 3, revision 1) verification overload. It keeps the
  ## exact 17-field public schema check performed by the byte API.
  Plonky3DepositLike.verify(proof.asBytes, expectedValues.asBytes)

proc verify*(
    T: type Plonky3SpendLike;
    proof: Plonky3Proof;
    expectedValues: Plonky3PublicInputs;
  ): bool =
  ## Typed SpendLike (AIR 4, revision 1) verification overload. It keeps the
  ## exact 27-field public schema check performed by the byte API.
  Plonky3SpendLike.verify(proof.asBytes, expectedValues.asBytes)

proc verify*(
    T: type Plonky3DepositLikeV2;
    proof: Plonky3Proof;
    expectedValues: Plonky3PublicInputs;
  ): bool =
  ## Typed DepositV2 (AIR 3, revision 2) verification overload.
  Plonky3DepositLikeV2.verify(proof.asBytes, expectedValues.asBytes)

proc verify*(
    T: type Plonky3SpendLikeV2;
    proof: Plonky3Proof;
    expectedValues: Plonky3PublicInputs;
  ): bool =
  ## Typed SpendV2 (AIR 4, revision 2) verification overload.
  Plonky3SpendLikeV2.verify(proof.asBytes, expectedValues.asBytes)

when Plonky3AppProverEnabled:
  proc prove*(
      T: type Plonky3DepositLike;
      witness, expectedValues: openArray[byte];
    ): Plonky3Proof =
    ## Proves the fixed DepositLike statement (AIR 3, revision 1).
    ##
    ## Enforces the 48-byte witness schema and the exact 17-field public-value
    ## schema before delegating to the generic proving entry point.
    const operation = "Plonky3DepositLike.prove"
    checkWitnessInput(
      Plonky3AppAirDepositLike,
      Plonky3AppAirRevision,
      witness,
      operation,
    )
    checkExactPublicLength(
      expectedValues,
      Plonky3DepositLikePublicFieldCount,
      operation,
    )
    Plonky3ExampleBackend.prove(
      Plonky3AppAirDepositLike,
      Plonky3AppAirRevision,
      witness,
      expectedValues,
    )

  proc prove*(
      T: type Plonky3SpendLike;
      witness, expectedValues: openArray[byte];
    ): Plonky3Proof =
    ## Proves the fixed SpendLike statement (AIR 4, revision 1).
    ##
    ## Enforces the 2210-byte witness schema and the exact 27-field public-value
    ## schema before delegating to the generic proving entry point.
    const operation = "Plonky3SpendLike.prove"
    checkWitnessInput(
      Plonky3AppAirSpendLike,
      Plonky3AppAirRevision,
      witness,
      operation,
    )
    checkExactPublicLength(
      expectedValues,
      Plonky3SpendLikePublicFieldCount,
      operation,
    )
    Plonky3ExampleBackend.prove(
      Plonky3AppAirSpendLike,
      Plonky3AppAirRevision,
      witness,
      expectedValues,
    )

proc validateProof*(
    T: type Plonky3DepositLike; proof: openArray[byte]
  ): bool =
  ## Structural DepositLike proof-envelope validation. Not cryptographic
  ## verification.
  checkAirRevision(Plonky3AppAirDepositLike, Plonky3AppAirRevision)
  Plonky3ExampleBackend.validateProof(
    Plonky3AppAirDepositLike,
    Plonky3AppAirRevision,
    proof,
  )

proc validateProof*(T: type Plonky3SpendLike; proof: openArray[byte]): bool =
  ## Structural SpendLike proof-envelope validation. Not cryptographic
  ## verification.
  checkAirRevision(Plonky3AppAirSpendLike, Plonky3AppAirRevision)
  Plonky3ExampleBackend.validateProof(
    Plonky3AppAirSpendLike,
    Plonky3AppAirRevision,
    proof,
  )

proc validateProof*(T: type Plonky3DepositLikeV2; proof: openArray[byte]): bool =
  ## Structural DepositV2 proof-envelope validation. Not verification.
  checkAirRevision(Plonky3AppAirDepositLike, Plonky3AppRevisionV2)
  Plonky3ExampleBackend.validateProof(
    Plonky3AppAirDepositLike,
    Plonky3AppRevisionV2,
    proof,
  )

proc validateProof*(T: type Plonky3SpendLikeV2; proof: openArray[byte]): bool =
  ## Structural SpendV2 proof-envelope validation. Not verification.
  checkAirRevision(Plonky3AppAirSpendLike, Plonky3AppRevisionV2)
  Plonky3ExampleBackend.validateProof(
    Plonky3AppAirSpendLike,
    Plonky3AppRevisionV2,
    proof,
  )

proc validateProof*(T: type Plonky3DepositLike; proof: Plonky3Proof): bool =
  ## Typed structural DepositLike proof validation. This is not verification.
  Plonky3DepositLike.validateProof(proof.asBytes)

proc validateProof*(T: type Plonky3SpendLike; proof: Plonky3Proof): bool =
  ## Typed structural SpendLike proof validation. This is not verification.
  Plonky3SpendLike.validateProof(proof.asBytes)

proc validateProof*(T: type Plonky3DepositLikeV2; proof: Plonky3Proof): bool =
  ## Typed structural DepositV2 proof validation. This is not verification.
  Plonky3DepositLikeV2.validateProof(proof.asBytes)

proc validateProof*(T: type Plonky3SpendLikeV2; proof: Plonky3Proof): bool =
  ## Typed structural SpendV2 proof validation. This is not verification.
  Plonky3SpendLikeV2.validateProof(proof.asBytes)

proc validatePublicValues*(
    T: type Plonky3DepositLike; expectedValues: openArray[byte]
  ): bool =
  ## Structural DepositLike public-value validation. Not cryptographic
  ## verification.
  checkAirRevision(Plonky3AppAirDepositLike, Plonky3AppAirRevision)
  if expectedValues.len !=
      publicEnvelopeLen(Plonky3DepositLikePublicFieldCount):
    return false
  Plonky3ExampleBackend.validatePublicValues(
    Plonky3AppAirDepositLike,
    Plonky3AppAirRevision,
    expectedValues,
  )

proc validatePublicValues*(
    T: type Plonky3SpendLike; expectedValues: openArray[byte]
  ): bool =
  ## Structural SpendLike public-value validation. Not cryptographic
  ## verification.
  checkAirRevision(Plonky3AppAirSpendLike, Plonky3AppAirRevision)
  if expectedValues.len != publicEnvelopeLen(Plonky3SpendLikePublicFieldCount):
    return false
  Plonky3ExampleBackend.validatePublicValues(
    Plonky3AppAirSpendLike,
    Plonky3AppAirRevision,
    expectedValues,
  )

proc validatePublicValues*(
    T: type Plonky3DepositLikeV2; expectedValues: openArray[byte]
  ): bool =
  ## Structural DepositV2 public-value validation. Not verification.
  checkAirRevision(Plonky3AppAirDepositLike, Plonky3AppRevisionV2)
  if expectedValues.len !=
      publicEnvelopeLen(Plonky3DepositLikePublicFieldCount):
    return false
  Plonky3ExampleBackend.validatePublicValues(
    Plonky3AppAirDepositLike,
    Plonky3AppRevisionV2,
    expectedValues,
  )

proc validatePublicValues*(
    T: type Plonky3SpendLikeV2; expectedValues: openArray[byte]
  ): bool =
  ## Structural SpendV2 public-value validation. Not verification.
  checkAirRevision(Plonky3AppAirSpendLike, Plonky3AppRevisionV2)
  if expectedValues.len != publicEnvelopeLen(Plonky3SpendLikePublicFieldCount):
    return false
  Plonky3ExampleBackend.validatePublicValues(
    Plonky3AppAirSpendLike,
    Plonky3AppRevisionV2,
    expectedValues,
  )

proc validatePublicValues*(
    T: type Plonky3DepositLike; expectedValues: Plonky3PublicInputs
  ): bool =
  ## Typed structural DepositLike public-value validation. This is not
  ## verification.
  Plonky3DepositLike.validatePublicValues(expectedValues.asBytes)

proc validatePublicValues*(
    T: type Plonky3SpendLike; expectedValues: Plonky3PublicInputs
  ): bool =
  ## Typed structural SpendLike public-value validation. This is not
  ## verification.
  Plonky3SpendLike.validatePublicValues(expectedValues.asBytes)

proc validatePublicValues*(
    T: type Plonky3DepositLikeV2; expectedValues: Plonky3PublicInputs
  ): bool =
  ## Typed structural DepositV2 public-value validation. This is not
  ## verification.
  Plonky3DepositLikeV2.validatePublicValues(expectedValues.asBytes)

proc validatePublicValues*(
    T: type Plonky3SpendLikeV2; expectedValues: Plonky3PublicInputs
  ): bool =
  ## Typed structural SpendV2 public-value validation. This is not
  ## verification.
  Plonky3SpendLikeV2.validatePublicValues(expectedValues.asBytes)

proc inspect*(T: type Plonky3DepositLike): seq[byte] =
  ## Returns the canonical DepositLike descriptor manifest.
  checkAirRevision(Plonky3AppAirDepositLike, Plonky3AppAirRevision)
  Plonky3ExampleBackend.inspect(Plonky3AppAirDepositLike, Plonky3AppAirRevision)

proc inspect*(T: type Plonky3SpendLike): seq[byte] =
  ## Returns the canonical SpendLike descriptor manifest.
  checkAirRevision(Plonky3AppAirSpendLike, Plonky3AppAirRevision)
  Plonky3ExampleBackend.inspect(Plonky3AppAirSpendLike, Plonky3AppAirRevision)

proc inspect*(T: type Plonky3DepositLikeV2): seq[byte] =
  ## Returns the canonical DepositV2 descriptor manifest.
  checkAirRevision(Plonky3AppAirDepositLike, Plonky3AppRevisionV2)
  Plonky3ExampleBackend.inspect(Plonky3AppAirDepositLike, Plonky3AppRevisionV2)

proc inspect*(T: type Plonky3SpendLikeV2): seq[byte] =
  ## Returns the canonical SpendV2 descriptor manifest.
  checkAirRevision(Plonky3AppAirSpendLike, Plonky3AppRevisionV2)
  Plonky3ExampleBackend.inspect(Plonky3AppAirSpendLike, Plonky3AppRevisionV2)

proc encodePublicValues*(
    T: type Plonky3DepositLike;
    descriptorDigest: openArray[byte];
    fields: openArray[uint64];
  ): seq[byte] =
  ## Builds a `RCP3PUB2` envelope for the exact DepositLike 17-field schema.
  ##
  ## The amount field uses eight u16 limbs; each limb must fit in `u16`.
  const operation = "Plonky3DepositLike.encodePublicValues"
  checkAirRevision(Plonky3AppAirDepositLike, Plonky3AppAirRevision)
  if descriptorDigest.len != Plonky3AppDigestLen:
    raise newException(
      ValueError,
      operation & ": descriptor digest must be " & $Plonky3AppDigestLen &
        " bytes, got " & $descriptorDigest.len,
    )
  checkFieldCount(fields, Plonky3DepositLikePublicFieldCount, operation)
  checkU16Limbs(fields, DepositAmountFirst, DepositAmountLimbs, operation)
  Plonky3ExampleBackend.encodePublicValues(
    Plonky3AppAirDepositLike,
    Plonky3AppAirRevision,
    descriptorDigest,
    fields,
  )

proc encodePublicValues*(
    T: type Plonky3SpendLike;
    descriptorDigest: openArray[byte];
    fields: openArray[uint64];
  ): seq[byte] =
  ## Builds a `RCP3PUB2` envelope for the exact SpendLike 27-field schema.
  ##
  ## The fee field uses four u16 limbs; each limb must fit in `u16`.
  const operation = "Plonky3SpendLike.encodePublicValues"
  checkAirRevision(Plonky3AppAirSpendLike, Plonky3AppAirRevision)
  if descriptorDigest.len != Plonky3AppDigestLen:
    raise newException(
      ValueError,
      operation & ": descriptor digest must be " & $Plonky3AppDigestLen &
        " bytes, got " & $descriptorDigest.len,
    )
  checkFieldCount(fields, Plonky3SpendLikePublicFieldCount, operation)
  checkU16Limbs(fields, SpendFeeFirst, SpendFeeLimbs, operation)
  Plonky3ExampleBackend.encodePublicValues(
    Plonky3AppAirSpendLike,
    Plonky3AppAirRevision,
    descriptorDigest,
    fields,
  )

proc encodePublicValues*(T: type Plonky3DepositLikeV2;
    descriptorDigest: openArray[byte]; fields: openArray[uint64]): seq[byte] =
  ## Builds a `RCP3PUB2` envelope for the compact DepositV2 schema.
  const operation = "Plonky3DepositLikeV2.encodePublicValues"
  checkAirRevision(Plonky3AppAirDepositLike, Plonky3AppRevisionV2)
  if descriptorDigest.len != Plonky3AppDigestLen:
    raise newException(ValueError, operation & ": descriptor digest must be " &
      $Plonky3AppDigestLen & " bytes, got " & $descriptorDigest.len)
  checkFieldCount(fields, Plonky3DepositLikePublicFieldCount, operation)
  checkU16Limbs(fields, DepositAmountFirst, DepositAmountLimbs, operation)
  Plonky3ExampleBackend.encodePublicValues(Plonky3AppAirDepositLike,
    Plonky3AppRevisionV2, descriptorDigest, fields)

proc encodePublicValues*(T: type Plonky3SpendLikeV2;
    descriptorDigest: openArray[byte]; fields: openArray[uint64]): seq[byte] =
  ## Builds a `RCP3PUB2` envelope for the compact SpendV2 schema.
  const operation = "Plonky3SpendLikeV2.encodePublicValues"
  checkAirRevision(Plonky3AppAirSpendLike, Plonky3AppRevisionV2)
  if descriptorDigest.len != Plonky3AppDigestLen:
    raise newException(ValueError, operation & ": descriptor digest must be " &
      $Plonky3AppDigestLen & " bytes, got " & $descriptorDigest.len)
  checkFieldCount(fields, Plonky3SpendLikePublicFieldCount, operation)
  checkU16Limbs(fields, SpendFeeFirst, SpendFeeLimbs, operation)
  Plonky3ExampleBackend.encodePublicValues(Plonky3AppAirSpendLike,
    Plonky3AppRevisionV2, descriptorDigest, fields)

# ---------------------------------------------------------------------------
# P1 u128 composite (AIR 6) and PRF composite (AIR 8)
# ---------------------------------------------------------------------------
# Both AIRs are revision 1 only and are owned by the example crate. Their
# public layout is `[context, root(4), total_input(8), total_output(8),
# fee(4)]`; AIR 8 appends `prf_0(4)` and `prf_1(4)`.

proc checkSpendU128Limbs(fields: openArray[uint64]; operation: string) =
  checkU16Limbs(
    fields, SpendU128TotalInputFirst, SpendU128AmountLimbs, operation
  )
  checkU16Limbs(
    fields, SpendU128TotalOutputFirst, SpendU128AmountLimbs, operation
  )
  checkU16Limbs(fields, SpendFeeFirst, SpendFeeLimbs, operation)

proc verify*(
    T: type Plonky3SpendU128;
    proof, expectedValues: openArray[byte];
  ): bool =
  ## Verifies a SpendU128 (AIR 6, revision 1) proof against the exact
  ## 25-field public-value schema.
  checkAirRevision(Plonky3AppAirSpendU128, Plonky3AppAirRevision)
  checkExactPublicLength(
    expectedValues,
    Plonky3SpendU128PublicFieldCount,
    "Plonky3SpendU128.verify",
  )
  Plonky3ExampleBackend.verify(
    Plonky3AppAirSpendU128,
    Plonky3AppAirRevision,
    proof,
    expectedValues,
  )

proc verify*(
    T: type Plonky3SpendU128Prf;
    proof, expectedValues: openArray[byte];
  ): bool =
  ## Verifies a SpendU128Prf (AIR 8, revision 1) proof against the exact
  ## 33-field public-value schema.
  checkAirRevision(Plonky3AppAirSpendU128Prf, Plonky3AppAirRevision)
  checkExactPublicLength(
    expectedValues,
    Plonky3SpendU128PrfPublicFieldCount,
    "Plonky3SpendU128Prf.verify",
  )
  Plonky3ExampleBackend.verify(
    Plonky3AppAirSpendU128Prf,
    Plonky3AppAirRevision,
    proof,
    expectedValues,
  )

proc verify*(
    T: type Plonky3SpendU128;
    proof: Plonky3Proof;
    expectedValues: Plonky3PublicInputs;
  ): bool =
  ## Typed SpendU128 verification overload.
  Plonky3SpendU128.verify(proof.asBytes, expectedValues.asBytes)

proc verify*(
    T: type Plonky3SpendU128Prf;
    proof: Plonky3Proof;
    expectedValues: Plonky3PublicInputs;
  ): bool =
  ## Typed SpendU128Prf verification overload.
  Plonky3SpendU128Prf.verify(proof.asBytes, expectedValues.asBytes)

when Plonky3AppProverEnabled:
  proc prove*(
      T: type Plonky3SpendU128;
      witness, expectedValues: openArray[byte];
    ): Plonky3Proof =
    ## Proves the fixed SpendU128 statement (AIR 6, revision 1).
    const operation = "Plonky3SpendU128.prove"
    checkWitnessInput(
      Plonky3AppAirSpendU128,
      Plonky3AppAirRevision,
      witness,
      operation,
    )
    checkExactPublicLength(
      expectedValues,
      Plonky3SpendU128PublicFieldCount,
      operation,
    )
    Plonky3ExampleBackend.prove(
      Plonky3AppAirSpendU128,
      Plonky3AppAirRevision,
      witness,
      expectedValues,
    )

  proc prove*(
      T: type Plonky3SpendU128Prf;
      witness, expectedValues: openArray[byte];
    ): Plonky3Proof =
    ## Proves the fixed SpendU128Prf statement (AIR 8, revision 1).
    const operation = "Plonky3SpendU128Prf.prove"
    checkWitnessInput(
      Plonky3AppAirSpendU128Prf,
      Plonky3AppAirRevision,
      witness,
      operation,
    )
    checkExactPublicLength(
      expectedValues,
      Plonky3SpendU128PrfPublicFieldCount,
      operation,
    )
    Plonky3ExampleBackend.prove(
      Plonky3AppAirSpendU128Prf,
      Plonky3AppAirRevision,
      witness,
      expectedValues,
    )

proc validateProof*(T: type Plonky3SpendU128; proof: openArray[byte]): bool =
  ## Structural SpendU128 proof-envelope validation. Not verification.
  checkAirRevision(Plonky3AppAirSpendU128, Plonky3AppAirRevision)
  Plonky3ExampleBackend.validateProof(
    Plonky3AppAirSpendU128,
    Plonky3AppAirRevision,
    proof,
  )

proc validateProof*(
    T: type Plonky3SpendU128Prf; proof: openArray[byte]
  ): bool =
  ## Structural SpendU128Prf proof-envelope validation. Not verification.
  checkAirRevision(Plonky3AppAirSpendU128Prf, Plonky3AppAirRevision)
  Plonky3ExampleBackend.validateProof(
    Plonky3AppAirSpendU128Prf,
    Plonky3AppAirRevision,
    proof,
  )

proc validateProof*(T: type Plonky3SpendU128; proof: Plonky3Proof): bool =
  ## Typed structural SpendU128 proof validation. This is not verification.
  Plonky3SpendU128.validateProof(proof.asBytes)

proc validateProof*(T: type Plonky3SpendU128Prf; proof: Plonky3Proof): bool =
  ## Typed structural SpendU128Prf proof validation. This is not verification.
  Plonky3SpendU128Prf.validateProof(proof.asBytes)

proc validatePublicValues*(
    T: type Plonky3SpendU128; expectedValues: openArray[byte]
  ): bool =
  ## Structural SpendU128 public-value validation. Not verification.
  checkAirRevision(Plonky3AppAirSpendU128, Plonky3AppAirRevision)
  if expectedValues.len != publicEnvelopeLen(Plonky3SpendU128PublicFieldCount):
    return false
  Plonky3ExampleBackend.validatePublicValues(
    Plonky3AppAirSpendU128,
    Plonky3AppAirRevision,
    expectedValues,
  )

proc validatePublicValues*(
    T: type Plonky3SpendU128Prf; expectedValues: openArray[byte]
  ): bool =
  ## Structural SpendU128Prf public-value validation. Not verification.
  checkAirRevision(Plonky3AppAirSpendU128Prf, Plonky3AppAirRevision)
  if expectedValues.len !=
      publicEnvelopeLen(Plonky3SpendU128PrfPublicFieldCount):
    return false
  Plonky3ExampleBackend.validatePublicValues(
    Plonky3AppAirSpendU128Prf,
    Plonky3AppAirRevision,
    expectedValues,
  )

proc validatePublicValues*(
    T: type Plonky3SpendU128; expectedValues: Plonky3PublicInputs
  ): bool =
  ## Typed structural SpendU128 public-value validation. Not verification.
  Plonky3SpendU128.validatePublicValues(expectedValues.asBytes)

proc validatePublicValues*(
    T: type Plonky3SpendU128Prf; expectedValues: Plonky3PublicInputs
  ): bool =
  ## Typed structural SpendU128Prf public-value validation. Not verification.
  Plonky3SpendU128Prf.validatePublicValues(expectedValues.asBytes)

proc inspect*(T: type Plonky3SpendU128): seq[byte] =
  ## Returns the canonical SpendU128 descriptor manifest.
  checkAirRevision(Plonky3AppAirSpendU128, Plonky3AppAirRevision)
  Plonky3ExampleBackend.inspect(Plonky3AppAirSpendU128, Plonky3AppAirRevision)

proc inspect*(T: type Plonky3SpendU128Prf): seq[byte] =
  ## Returns the canonical SpendU128Prf descriptor manifest.
  checkAirRevision(Plonky3AppAirSpendU128Prf, Plonky3AppAirRevision)
  Plonky3ExampleBackend.inspect(
    Plonky3AppAirSpendU128Prf, Plonky3AppAirRevision
  )

proc encodePublicValues*(
    T: type Plonky3SpendU128;
    descriptorDigest: openArray[byte];
    fields: openArray[uint64];
  ): seq[byte] =
  ## Builds a `RCP3PUB2` envelope for the exact SpendU128 25-field schema.
  const operation = "Plonky3SpendU128.encodePublicValues"
  checkAirRevision(Plonky3AppAirSpendU128, Plonky3AppAirRevision)
  if descriptorDigest.len != Plonky3AppDigestLen:
    raise newException(
      ValueError,
      operation & ": descriptor digest must be " & $Plonky3AppDigestLen &
        " bytes, got " & $descriptorDigest.len,
    )
  checkFieldCount(fields, Plonky3SpendU128PublicFieldCount, operation)
  checkSpendU128Limbs(fields, operation)
  Plonky3ExampleBackend.encodePublicValues(
    Plonky3AppAirSpendU128,
    Plonky3AppAirRevision,
    descriptorDigest,
    fields,
  )

proc encodePublicValues*(
    T: type Plonky3SpendU128Prf;
    descriptorDigest: openArray[byte];
    fields: openArray[uint64];
  ): seq[byte] =
  ## Builds a `RCP3PUB2` envelope for the exact SpendU128Prf 33-field schema.
  const operation = "Plonky3SpendU128Prf.encodePublicValues"
  checkAirRevision(Plonky3AppAirSpendU128Prf, Plonky3AppAirRevision)
  if descriptorDigest.len != Plonky3AppDigestLen:
    raise newException(
      ValueError,
      operation & ": descriptor digest must be " & $Plonky3AppDigestLen &
        " bytes, got " & $descriptorDigest.len,
    )
  checkFieldCount(fields, Plonky3SpendU128PrfPublicFieldCount, operation)
  checkSpendU128Limbs(fields, operation)
  Plonky3ExampleBackend.encodePublicValues(
    Plonky3AppAirSpendU128Prf,
    Plonky3AppAirRevision,
    descriptorDigest,
    fields,
  )

# ---------------------------------------------------------------------------
# P1 PRF unit (AIR 9, revision 1)
# ---------------------------------------------------------------------------
# The single-AIR Goldilocks multi-context PRF statement. Its public layout is
# the four digest limbs; the exact 64-byte witness is `key(3) | domain |
# context(4)`. This unit AIR is independent of the composite AIR 8.

proc verify*(
    T: type Plonky3PrfUnit;
    proof, expectedValues: openArray[byte];
  ): bool =
  ## Verifies a PrfUnit (AIR 9, revision 1) proof against the exact four-field
  ## digest schema.
  checkAirRevision(Plonky3AppAirPrfUnit, Plonky3AppAirRevision)
  checkExactPublicLength(
    expectedValues, Plonky3PrfUnitPublicFieldCount, "Plonky3PrfUnit.verify"
  )
  Plonky3ExampleBackend.verify(
    Plonky3AppAirPrfUnit,
    Plonky3AppAirRevision,
    proof,
    expectedValues,
  )

proc verify*(
    T: type Plonky3PrfUnit;
    proof: Plonky3Proof;
    expectedValues: Plonky3PublicInputs;
  ): bool =
  ## Typed PrfUnit (AIR 9, revision 1) verification overload.
  Plonky3PrfUnit.verify(proof.asBytes, expectedValues.asBytes)

when Plonky3AppProverEnabled:
  proc prove*(
      T: type Plonky3PrfUnit;
      witness, expectedValues: openArray[byte];
    ): Plonky3Proof =
    ## Proves the fixed PrfUnit statement (AIR 9, revision 1).
    const operation = "Plonky3PrfUnit.prove"
    checkWitnessInput(
      Plonky3AppAirPrfUnit,
      Plonky3AppAirRevision,
      witness,
      operation,
    )
    checkExactPublicLength(
      expectedValues, Plonky3PrfUnitPublicFieldCount, operation
    )
    Plonky3ExampleBackend.prove(
      Plonky3AppAirPrfUnit,
      Plonky3AppAirRevision,
      witness,
      expectedValues,
    )

proc validateProof*(T: type Plonky3PrfUnit; proof: openArray[byte]): bool =
  ## Structural PrfUnit proof-envelope validation. Not verification.
  checkAirRevision(Plonky3AppAirPrfUnit, Plonky3AppAirRevision)
  Plonky3ExampleBackend.validateProof(
    Plonky3AppAirPrfUnit, Plonky3AppAirRevision, proof
  )

proc validateProof*(T: type Plonky3PrfUnit; proof: Plonky3Proof): bool =
  ## Typed structural PrfUnit proof validation. This is not verification.
  Plonky3PrfUnit.validateProof(proof.asBytes)

proc validatePublicValues*(
    T: type Plonky3PrfUnit; expectedValues: openArray[byte]
  ): bool =
  ## Structural PrfUnit public-value validation. Not verification.
  checkAirRevision(Plonky3AppAirPrfUnit, Plonky3AppAirRevision)
  if expectedValues.len != publicEnvelopeLen(Plonky3PrfUnitPublicFieldCount):
    return false
  Plonky3ExampleBackend.validatePublicValues(
    Plonky3AppAirPrfUnit, Plonky3AppAirRevision, expectedValues
  )

proc validatePublicValues*(
    T: type Plonky3PrfUnit; expectedValues: Plonky3PublicInputs
  ): bool =
  ## Typed structural PrfUnit public-value validation. Not verification.
  Plonky3PrfUnit.validatePublicValues(expectedValues.asBytes)

proc inspect*(T: type Plonky3PrfUnit): seq[byte] =
  ## Returns the canonical PrfUnit descriptor manifest.
  checkAirRevision(Plonky3AppAirPrfUnit, Plonky3AppAirRevision)
  Plonky3ExampleBackend.inspect(Plonky3AppAirPrfUnit, Plonky3AppAirRevision)

proc encodePublicValues*(
    T: type Plonky3PrfUnit;
    descriptorDigest: openArray[byte];
    fields: openArray[uint64];
  ): seq[byte] =
  ## Builds a `RCP3PUB2` envelope for the exact PrfUnit four-field schema.
  const operation = "Plonky3PrfUnit.encodePublicValues"
  checkAirRevision(Plonky3AppAirPrfUnit, Plonky3AppAirRevision)
  if descriptorDigest.len != Plonky3AppDigestLen:
    raise newException(
      ValueError,
      operation & ": descriptor digest must be " & $Plonky3AppDigestLen &
        " bytes, got " & $descriptorDigest.len,
    )
  checkFieldCount(fields, Plonky3PrfUnitPublicFieldCount, operation)
  Plonky3ExampleBackend.encodePublicValues(
    Plonky3AppAirPrfUnit,
    Plonky3AppAirRevision,
    descriptorDigest,
    fields,
  )
