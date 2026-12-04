## Fixed example adapter for the bundled DepositLike/SpendLike application AIRs.
##
## This module lives in the example package, not in the library. It pins the
## AIR ids, revisions, public field counts and canonical witness lengths of the
## sample bundle in `examples/plonky3-external-air`. The library does not import
## or export it, and `src/rustcrypto.nim` stays consumer-driven.
##
## The generic `plonky3_app` module validates the shared profile header and
## forwards arbitrary AIR identities through a compile-time provider. This
## example owns the `rustcrypto_plonky3_app_*` symbol prefix and the
## `plonky3_app` archive selection; the per-AIR overloads add the fixed example
## schema checks before delegating to the generic backend.
##
## This profile is experimental and has not been independently audited.

import rustcrypto/algorithm/ffi/link
import rustcrypto/algorithm/ffi/plonky3_app
import rustcrypto/algorithm/plonky3_app

linkRustCryptoArchive("plonky3_app")

type
  ## Compile-time provider for the bundled example C ABI.
  Plonky3ExampleProvider* = object

type
  ## Generic backend instantiated for the bundled example archive.
  Plonky3ExampleBackend* = Plonky3Backend[Plonky3ExampleProvider]

template providerProfileId*(P: typedesc[Plonky3ExampleProvider]): uint32 =
  plonky3AppProfileIdRaw()

template providerProfileRevision*(
    P: typedesc[Plonky3ExampleProvider]
): uint32 =
  plonky3AppProfileRevisionRaw()

template providerHeaderLen*(P: typedesc[Plonky3ExampleProvider]): csize_t =
  plonky3AppHeaderLenRaw()

template providerDigestLen*(P: typedesc[Plonky3ExampleProvider]): csize_t =
  plonky3AppDigestLenRaw()

template providerMaxPublicFields*(
    P: typedesc[Plonky3ExampleProvider]
): csize_t =
  plonky3AppMaxPublicFieldsRaw()

template providerMaxProofLen*(P: typedesc[Plonky3ExampleProvider]): csize_t =
  plonky3AppMaxProofLenRaw()

when Plonky3AppProverEnabled:
  template providerHasProve*(
      P: typedesc[Plonky3ExampleProvider]
    ): bool =
    true

template providerHasSponge*(P: typedesc[Plonky3ExampleProvider]): bool =
  true

template providerHasMerkle*(P: typedesc[Plonky3ExampleProvider]): bool =
  true

template providerInspect*(
    P: typedesc[Plonky3ExampleProvider];
    airId: uint32;
    revision: uint32;
    output: ptr uint8;
    capacity: csize_t;
    written: ptr csize_t;
  ): cint =
  plonky3AppInspectRaw(airId, revision, output, capacity, written)

template providerVerify*(
    P: typedesc[Plonky3ExampleProvider];
    airId: uint32;
    revision: uint32;
    proof: ptr uint8;
    proofLen: csize_t;
    expectedValues: ptr uint8;
    expectedValuesLen: csize_t;
  ): cint =
  plonky3AppVerifyRaw(
    airId, revision, proof, proofLen, expectedValues, expectedValuesLen
  )

template providerProofValidate*(
    P: typedesc[Plonky3ExampleProvider];
    airId: uint32;
    revision: uint32;
    proof: ptr uint8;
    proofLen: csize_t;
  ): cint =
  plonky3AppProofValidateRaw(airId, revision, proof, proofLen)

template providerPublicValuesValidate*(
    P: typedesc[Plonky3ExampleProvider];
    airId: uint32;
    revision: uint32;
    expectedValues: ptr uint8;
    expectedValuesLen: csize_t;
  ): cint =
  plonky3AppPublicValuesValidateRaw(
    airId, revision, expectedValues, expectedValuesLen
  )

when Plonky3AppProverEnabled:
  template providerProve*(
      P: typedesc[Plonky3ExampleProvider];
      airId: uint32;
      revision: uint32;
      witness: ptr uint8;
      witnessLen: csize_t;
      expectedValues: ptr uint8;
      expectedValuesLen: csize_t;
      output: ptr uint8;
      capacity: csize_t;
      written: ptr csize_t;
    ): cint =
    plonky3AppProveRaw(
      airId,
      revision,
      witness,
      witnessLen,
      expectedValues,
      expectedValuesLen,
      output,
      capacity,
      written,
    )

template providerSponge*(
    P: typedesc[Plonky3ExampleProvider];
    domain: uint32;
    message: ptr uint8;
    messageLen: csize_t;
    output: ptr uint8;
    capacity: csize_t;
    written: ptr csize_t;
  ): cint =
  plonky3AppSpongeRaw(
    domain, message, messageLen, output, capacity, written
  )

template providerMerkle*(
    P: typedesc[Plonky3ExampleProvider];
    left: ptr uint8;
    leftLen: csize_t;
    right: ptr uint8;
    rightLen: csize_t;
    output: ptr uint8;
    capacity: csize_t;
    written: ptr csize_t;
  ): cint =
  plonky3AppMerkleRaw(
    left, leftLen, right, rightLen, output, capacity, written
  )

const
  ## Fixed example AIR identifiers. The AIR revision is independent of the
  ## profile revision; both AIR revision 1 and 2 are supported.
  Plonky3AppAirDepositLike* = 3'u32
  Plonky3AppAirSpendLike* = 4'u32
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

  ## Exact canonical witness lengths from the same Rust descriptors.
  ## DepositLike: key + nonce + amount, each as eight LE u16 limbs.
  Plonky3DepositLikeWitnessLen* = 3 * 8 * 2
  ## SpendLike: four 24-byte notes, two flags, and two depth-32 paths.
  Plonky3SpendLikeWitnessLen* = 4 * 24 + 2 + 2 * (32 * 32 + 32)

  ## Offsets of the only non-field public schema items.
  DepositAmountFirst = 1
  DepositAmountLimbs = 8
  SpendFeeFirst = 21
  SpendFeeLimbs = 4

type
  ## Namespace marker for the fixed DepositLike AIR (3, revision 1).
  Plonky3DepositLike* = object
  ## Namespace marker for the fixed SpendLike AIR (4, revision 1).
  Plonky3SpendLike* = object
  ## Namespace marker for the compact DepositV2 AIR (3, revision 2).
  Plonky3DepositLikeV2* = object
  ## Namespace marker for the compact SpendV2 AIR (4, revision 2).
  Plonky3SpendLikeV2* = object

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
