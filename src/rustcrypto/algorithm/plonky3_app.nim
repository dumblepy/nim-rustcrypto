## Typed adapter for the external Plonky3 application AIR registry.
##
## This is the high-level, type-first API for the fixed application profile
## (`0x5033_0002`, revision 1). It covers the two approved example AIRs:
## `DepositLike` (AIR 3, revision 1) and `SpendLike` (AIR 4, revision 1).
##
## Proofs and public-value envelopes are canonical byte strings with the
## `RCP3PRF2` and `RCP3PUB2` magics and a 62-byte application header. The
## application profile is separate from the legacy `Plonky3Stark` profile and
## from its `RCP3PRF1`/`RCP3PUB1` wire format.
##
## This profile is experimental and has not been independently audited.
## Structural validation only checks encoding and shape; it is not proof
## verification. Do not use this profile for mainnet asset custody.
##
## Linking the application archive is opt-in: consumers must build the
## application bundle and compile with `-d:rustcryptoPlonky3App` (and the
## matching `-d:rustCryptoProfile=...`). Importing this module alone does not
## pull the application AIRs into an unrelated consumer.

import ./ffi/types
import ./ffi/plonky3_app
import ./common

const
  ## Normative application profile identity.
  Plonky3AppProfileId* = 0x5033_0002'u32
  Plonky3AppProfileRevision* = 1'u32
  ## `RCP3PUB2`/`RCP3PRF2` application header length in bytes.
  Plonky3AppHeaderLen* = 62
  ## Maximum proof envelope length (header included).
  Plonky3AppMaxProofLen* = 1_048_576

  ## Approved AIR identifiers. Both use revision 1.
  Plonky3AppAirDepositLike* = 3'u32
  Plonky3AppAirSpendLike* = 4'u32
  Plonky3AppAirRevision* = 1'u32
  Plonky3AppRevisionV2* = 2'u32

  ## Envelope magics.
  Plonky3AppPublicMagic* = "RCP3PUB2"
  Plonky3AppProofMagic* = "RCP3PRF2"

  ## Canonical transport sizes.
  Plonky3AppDigestLen* = 32
  Plonky3AppMaxPublicFields* = 128
  Plonky3AppMaxPublicEnvelopeLen* =
    Plonky3AppHeaderLen + Plonky3AppMaxPublicFields * 8
  Plonky3AppSpongeDigestLen* = 32
  Plonky3AppSpongeMaxMessageLen* = 65_536
  Plonky3AppMerkleDigestLen* = 32

  ## Exact public field counts from the Rust descriptors.
  ##
  ## DepositLike: 1 context + 8 amount limbs + 4 commitment + 4 receipt = 17.
  ## `examples/plonky3-external-air/src/deposit.rs` pins `PUBLIC_COUNT` to 17.
  Plonky3DepositLikePublicFieldCount* = 17
  ## SpendLike: 1 context + 4 root + 4 tag_0 + 4 tag_1 + 4 output_0 +
  ## 4 output_1 + 4 fee limbs + 1 recipient + 1 expiry = 27.
  ## `examples/plonky3-external-air/src/spend.rs` pins `PUBLIC_COUNT` to 27.
  Plonky3SpendLikePublicFieldCount* = 27

  Plonky3GoldilocksModulus = 0xFFFF_FFFF_0000_0001'u64

  ## Offsets of the only non-field public schema items.
  DepositAmountFirst = 1
  DepositAmountLimbs = 8
  SpendFeeFirst = 21
  SpendFeeLimbs = 4

type
  ## Namespace marker for the application profile.
  AppPlonky3Stark* = object
  ## Namespace marker for the fixed DepositLike AIR (3, revision 1).
  Plonky3DepositLike* = object
  ## Namespace marker for the fixed SpendLike AIR (4, revision 1).
  Plonky3SpendLike* = object
  ## Namespace marker for the compact DepositV2 AIR (3, revision 2).
  Plonky3DepositLikeV2* = object
  ## Namespace marker for the compact SpendV2 AIR (4, revision 2).
  Plonky3SpendLikeV2* = object

proc appendU16Le(output: var seq[byte]; value: uint16) =
  output.add byte(value and 0xFF'u16)
  output.add byte((value shr 8) and 0xFF'u16)

proc appendU32Le(output: var seq[byte]; value: uint32) =
  output.add byte(value and 0xFF'u32)
  output.add byte((value shr 8) and 0xFF'u32)
  output.add byte((value shr 16) and 0xFF'u32)
  output.add byte((value shr 24) and 0xFF'u32)

proc readLeU64(data: openArray[byte]; offset: int): uint64 =
  for index in 0 ..< 8:
    result = result or (uint64(data[offset + index]) shl (index * 8))

proc requireCanonicalField(value: uint64; operation: string) =
  if value >= Plonky3GoldilocksModulus:
    raise newException(
      ValueError, operation & ": non-canonical Goldilocks element"
    )

proc requireCanonicalDigest(data: openArray[byte]; operation: string) =
  if data.len != Plonky3AppDigestLen:
    raise newException(
      ValueError,
      operation & ": expected " & $Plonky3AppDigestLen & " bytes, got " & $data.len,
    )
  var offset = 0
  while offset < data.len:
    requireCanonicalField(readLeU64(data, offset), operation)
    offset += 8

proc publicEnvelopeLen(fieldCount: int): int =
  Plonky3AppHeaderLen + fieldCount * 8

proc checkAirRevision(airId, revision: uint32) =
  case airId
  of Plonky3AppAirDepositLike, Plonky3AppAirSpendLike:
    if revision != Plonky3AppAirRevision and revision != Plonky3AppRevisionV2:
      raise newException(
        ValueError,
        "AppPlonky3Stark: unsupported AIR revision " & $revision &
          " for AIR " & $airId,
      )
  else:
    raise newException(
      ValueError, "AppPlonky3Stark: unknown AIR id " & $airId
    )

proc isKnownAirRevision(airId, revision: uint32): bool =
  (airId == Plonky3AppAirDepositLike or airId == Plonky3AppAirSpendLike) and
    (revision == Plonky3AppAirRevision or revision == Plonky3AppRevisionV2)

proc checkProofInput(proof: openArray[byte]; operation: string) =
  if proof.len == 0:
    raise newException(ValueError, operation & ": empty proof")
  if proof.len > Plonky3AppMaxProofLen:
    raise newException(ValueError, operation & ": proof too large")

proc checkPublicInput(expectedValues: openArray[byte]; operation: string) =
  if expectedValues.len == 0:
    raise newException(ValueError, operation & ": empty expected values")
  if expectedValues.len > Plonky3AppMaxPublicEnvelopeLen:
    raise newException(ValueError, operation & ": expected values too large")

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

proc publicHeaderLen*(T: type AppPlonky3Stark): int =
  ## Length of the canonical `RCP3PUB2`/`RCP3PRF2` header.
  Plonky3AppHeaderLen

proc maxProofLen*(T: type AppPlonky3Stark): int =
  ## Maximum proof envelope length accepted by the application registry.
  int(plonky3AppMaxProofLenRaw())

proc verify*(
    T: type AppPlonky3Stark;
    airId, revision: uint32;
    proof, expectedValues: openArray[byte];
  ): bool =
  ## Verifies a proof envelope against independently constructed expected
  ## public values.
  ##
  ## Returns `false` only when the Rust registry reports
  ## `RustCryptoErrVerificationFailed`. Unknown AIRs or revisions, empty or
  ## oversized inputs, malformed envelopes and non-canonical public values
  ## raise `ValueError`. Callers must treat an exception as a rejection.
  checkAirRevision(airId, revision)
  checkProofInput(proof, "AppPlonky3Stark.verify")
  checkPublicInput(expectedValues, "AppPlonky3Stark.verify")
  let status = plonky3AppVerifyRaw(
    airId,
    revision,
    bytesPtr(proof),
    csize_t(proof.len),
    bytesPtr(expectedValues),
    csize_t(expectedValues.len),
  )
  case status
  of RustCryptoOk:
    result = true
  of RustCryptoErrVerificationFailed:
    result = false
  else:
    raiseRustCryptoStatus(status, "rustcrypto_plonky3_app_verify")

proc verify*(
    T: type Plonky3DepositLike;
    proof, expectedValues: openArray[byte];
  ): bool =
  ## Verifies a DepositLike (AIR 3, revision 1) proof against the exact
  ## 17-field public-value schema.
  ##
  ## This overload performs its own fixed-identity and schema-length checks;
  ## it is not a validation-skipping alias for the generic entry point.
  checkAirRevision(Plonky3AppAirDepositLike, Plonky3AppAirRevision)
  checkProofInput(proof, "Plonky3DepositLike.verify")
  checkPublicInput(expectedValues, "Plonky3DepositLike.verify")
  checkExactPublicLength(
    expectedValues,
    Plonky3DepositLikePublicFieldCount,
    "Plonky3DepositLike.verify",
  )
  AppPlonky3Stark.verify(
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
  ##
  ## This overload performs its own fixed-identity and schema-length checks;
  ## it is not a validation-skipping alias for the generic entry point.
  checkAirRevision(Plonky3AppAirSpendLike, Plonky3AppAirRevision)
  checkProofInput(proof, "Plonky3SpendLike.verify")
  checkPublicInput(expectedValues, "Plonky3SpendLike.verify")
  checkExactPublicLength(
    expectedValues,
    Plonky3SpendLikePublicFieldCount,
    "Plonky3SpendLike.verify",
  )
  AppPlonky3Stark.verify(
    Plonky3AppAirSpendLike,
    Plonky3AppAirRevision,
    proof,
    expectedValues,
  )

proc validateProof*(
    T: type AppPlonky3Stark;
    airId, revision: uint32;
    proof: openArray[byte];
  ): bool =
  ## Structural proof-envelope validation.
  ##
  ## This is not cryptographic verification and must never be treated as a
  ## successful proof. Unknown AIRs or revisions and malformed input return
  ## `false`.
  if not isKnownAirRevision(airId, revision):
    return false
  if proof.len == 0 or proof.len > Plonky3AppMaxProofLen:
    return false
  plonky3AppProofValidateRaw(
    airId, revision, bytesPtr(proof), csize_t(proof.len)
  ) == RustCryptoOk

proc validateProof*(
    T: type Plonky3DepositLike; proof: openArray[byte]
  ): bool =
  ## Structural DepositLike proof-envelope validation. Not cryptographic
  ## verification.
  if proof.len == 0 or proof.len > Plonky3AppMaxProofLen:
    return false
  plonky3AppProofValidateRaw(
    Plonky3AppAirDepositLike,
    Plonky3AppAirRevision,
    bytesPtr(proof),
    csize_t(proof.len),
  ) == RustCryptoOk

proc validateProof*(T: type Plonky3SpendLike; proof: openArray[byte]): bool =
  ## Structural SpendLike proof-envelope validation. Not cryptographic
  ## verification.
  if proof.len == 0 or proof.len > Plonky3AppMaxProofLen:
    return false
  plonky3AppProofValidateRaw(
    Plonky3AppAirSpendLike,
    Plonky3AppAirRevision,
    bytesPtr(proof),
    csize_t(proof.len),
  ) == RustCryptoOk

proc validatePublicValues*(
    T: type AppPlonky3Stark;
    airId, revision: uint32;
    expectedValues: openArray[byte];
  ): bool =
  ## Structural public-value envelope validation. Not cryptographic
  ## verification.
  if not isKnownAirRevision(airId, revision):
    return false
  if expectedValues.len == 0 or
      expectedValues.len > Plonky3AppMaxPublicEnvelopeLen:
    return false
  plonky3AppPublicValuesValidateRaw(
    airId,
    revision,
    bytesPtr(expectedValues),
    csize_t(expectedValues.len),
  ) == RustCryptoOk

proc validatePublicValues*(
    T: type Plonky3DepositLike; expectedValues: openArray[byte]
  ): bool =
  ## Structural DepositLike public-value validation. Not cryptographic
  ## verification.
  if expectedValues.len !=
      publicEnvelopeLen(Plonky3DepositLikePublicFieldCount):
    return false
  plonky3AppPublicValuesValidateRaw(
    Plonky3AppAirDepositLike,
    Plonky3AppAirRevision,
    bytesPtr(expectedValues),
    csize_t(expectedValues.len),
  ) == RustCryptoOk

proc validatePublicValues*(
    T: type Plonky3SpendLike; expectedValues: openArray[byte]
  ): bool =
  ## Structural SpendLike public-value validation. Not cryptographic
  ## verification.
  if expectedValues.len != publicEnvelopeLen(Plonky3SpendLikePublicFieldCount):
    return false
  plonky3AppPublicValuesValidateRaw(
    Plonky3AppAirSpendLike,
    Plonky3AppAirRevision,
    bytesPtr(expectedValues),
    csize_t(expectedValues.len),
  ) == RustCryptoOk

proc inspect*(T: type AppPlonky3Stark; airId, revision: uint32): seq[byte] =
  ## Returns the canonical descriptor manifest for an approved AIR.
  ##
  ## The raw entry point reports `RustCryptoErrOutputTooShort` without a
  ## length query, so the buffer grows up to a bounded 64 KiB. Unknown AIRs or
  ## revisions raise `ValueError`.
  checkAirRevision(airId, revision)
  var capacity = 4096
  while capacity <= 65_536:
    var buffer = newSeq[byte](capacity)
    var written: csize_t
    let status = plonky3AppInspectRaw(
      airId,
      revision,
      cast[ptr uint8](addr buffer[0]),
      csize_t(capacity),
      addr written,
    )
    if status == RustCryptoOk:
      if written == 0 or written > csize_t(capacity):
        raise newException(
          ValueError, "AppPlonky3Stark.inspect: invalid descriptor length"
        )
      buffer.setLen(int(written))
      return buffer
    if status != RustCryptoErrOutputTooShort:
      raiseRustCryptoStatus(status, "rustcrypto_plonky3_app_inspect")
    capacity *= 2
  raise newException(
    ValueError, "AppPlonky3Stark.inspect: descriptor manifest exceeds 64 KiB"
  )

proc inspect*(T: type Plonky3DepositLike): seq[byte] =
  ## Returns the canonical DepositLike descriptor manifest.
  AppPlonky3Stark.inspect(Plonky3AppAirDepositLike, Plonky3AppAirRevision)

proc inspect*(T: type Plonky3SpendLike): seq[byte] =
  ## Returns the canonical SpendLike descriptor manifest.
  AppPlonky3Stark.inspect(Plonky3AppAirSpendLike, Plonky3AppAirRevision)

proc encodePublicValues*(
    T: type AppPlonky3Stark;
    airId, revision: uint32;
    descriptorDigest: openArray[byte];
    fields: openArray[uint64];
  ): seq[byte] =
  ## Builds the exact 62-byte `RCP3PUB2` application envelope.
  ##
  ## `descriptorDigest` must be exactly 32 bytes. `fields` must contain
  ## between 1 and 128 canonical Goldilocks elements. This generic entry point
  ## does not pin the AIR schema; use the per-AIR overloads for fixed counts.
  ## The caller must supply the digest of the approved descriptor; this
  ## function does not authenticate it.
  checkAirRevision(airId, revision)
  if descriptorDigest.len != Plonky3AppDigestLen:
    raise newException(
      ValueError,
      "AppPlonky3Stark.encodePublicValues: descriptor digest must be " &
        $Plonky3AppDigestLen & " bytes, got " & $descriptorDigest.len,
    )
  if fields.len == 0 or fields.len > Plonky3AppMaxPublicFields:
    raise newException(
      ValueError,
      "AppPlonky3Stark.encodePublicValues: expected 1.." &
        $Plonky3AppMaxPublicFields & " fields, got " & $fields.len,
    )
  for field in fields:
    requireCanonicalField(
      field, "AppPlonky3Stark.encodePublicValues"
    )
  result = newSeqOfCap[byte](publicEnvelopeLen(fields.len))
  result.add Plonky3AppPublicMagic.toOpenArrayByte(0, 7)
  result.appendU16Le(2'u16)
  result.appendU32Le(Plonky3AppProfileId)
  result.appendU32Le(Plonky3AppProfileRevision)
  result.appendU32Le(airId)
  result.appendU32Le(revision)
  for value in descriptorDigest:
    result.add value
  result.appendU32Le(uint32(fields.len * 8))
  for field in fields:
    for index in 0 ..< 8:
      result.add byte((field shr (index * 8)) and 0xFF'u64)

proc encodePublicValues*(
    T: type Plonky3DepositLike;
    descriptorDigest: openArray[byte];
    fields: openArray[uint64];
  ): seq[byte] =
  ## Builds a `RCP3PUB2` envelope for the exact DepositLike 17-field schema.
  ##
  ## The amount field uses eight u16 limbs; each limb must fit in `u16`.
  const operation = "Plonky3DepositLike.encodePublicValues"
  if descriptorDigest.len != Plonky3AppDigestLen:
    raise newException(
      ValueError,
      operation & ": descriptor digest must be " & $Plonky3AppDigestLen &
        " bytes, got " & $descriptorDigest.len,
    )
  checkFieldCount(fields, Plonky3DepositLikePublicFieldCount, operation)
  checkU16Limbs(fields, DepositAmountFirst, DepositAmountLimbs, operation)
  AppPlonky3Stark.encodePublicValues(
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
  if descriptorDigest.len != Plonky3AppDigestLen:
    raise newException(
      ValueError,
      operation & ": descriptor digest must be " & $Plonky3AppDigestLen &
        " bytes, got " & $descriptorDigest.len,
    )
  checkFieldCount(fields, Plonky3SpendLikePublicFieldCount, operation)
  checkU16Limbs(fields, SpendFeeFirst, SpendFeeLimbs, operation)
  AppPlonky3Stark.encodePublicValues(
    Plonky3AppAirSpendLike,
    Plonky3AppAirRevision,
    descriptorDigest,
    fields,
  )

proc verify*(T: type Plonky3DepositLikeV2; proof, expectedValues: openArray[byte]): bool =
  ## Verifies a compact DepositV2 (AIR 3, revision 2) proof against the exact
  ## 17-field public schema.
  checkAirRevision(Plonky3AppAirDepositLike, Plonky3AppRevisionV2)
  checkProofInput(proof, "Plonky3DepositLikeV2.verify")
  checkPublicInput(expectedValues, "Plonky3DepositLikeV2.verify")
  checkExactPublicLength(expectedValues, Plonky3DepositLikePublicFieldCount,
    "Plonky3DepositLikeV2.verify")
  AppPlonky3Stark.verify(Plonky3AppAirDepositLike, Plonky3AppRevisionV2,
    proof, expectedValues)

proc verify*(T: type Plonky3SpendLikeV2; proof, expectedValues: openArray[byte]): bool =
  ## Verifies a compact SpendV2 (AIR 4, revision 2) proof against the exact
  ## 27-field public schema.
  checkAirRevision(Plonky3AppAirSpendLike, Plonky3AppRevisionV2)
  checkProofInput(proof, "Plonky3SpendLikeV2.verify")
  checkPublicInput(expectedValues, "Plonky3SpendLikeV2.verify")
  checkExactPublicLength(expectedValues, Plonky3SpendLikePublicFieldCount,
    "Plonky3SpendLikeV2.verify")
  AppPlonky3Stark.verify(Plonky3AppAirSpendLike, Plonky3AppRevisionV2,
    proof, expectedValues)

proc validateProof*(T: type Plonky3DepositLikeV2; proof: openArray[byte]): bool =
  if proof.len == 0 or proof.len > Plonky3AppMaxProofLen:
    return false
  plonky3AppProofValidateRaw(Plonky3AppAirDepositLike, Plonky3AppRevisionV2,
    bytesPtr(proof), csize_t(proof.len)) == RustCryptoOk

proc validateProof*(T: type Plonky3SpendLikeV2; proof: openArray[byte]): bool =
  if proof.len == 0 or proof.len > Plonky3AppMaxProofLen:
    return false
  plonky3AppProofValidateRaw(Plonky3AppAirSpendLike, Plonky3AppRevisionV2,
    bytesPtr(proof), csize_t(proof.len)) == RustCryptoOk

proc validatePublicValues*(T: type Plonky3DepositLikeV2;
    expectedValues: openArray[byte]): bool =
  if expectedValues.len != publicEnvelopeLen(Plonky3DepositLikePublicFieldCount):
    return false
  plonky3AppPublicValuesValidateRaw(Plonky3AppAirDepositLike,
    Plonky3AppRevisionV2, bytesPtr(expectedValues),
    csize_t(expectedValues.len)) == RustCryptoOk

proc validatePublicValues*(T: type Plonky3SpendLikeV2;
    expectedValues: openArray[byte]): bool =
  if expectedValues.len != publicEnvelopeLen(Plonky3SpendLikePublicFieldCount):
    return false
  plonky3AppPublicValuesValidateRaw(Plonky3AppAirSpendLike,
    Plonky3AppRevisionV2, bytesPtr(expectedValues),
    csize_t(expectedValues.len)) == RustCryptoOk

proc inspect*(T: type Plonky3DepositLikeV2): seq[byte] =
  AppPlonky3Stark.inspect(Plonky3AppAirDepositLike, Plonky3AppRevisionV2)

proc inspect*(T: type Plonky3SpendLikeV2): seq[byte] =
  AppPlonky3Stark.inspect(Plonky3AppAirSpendLike, Plonky3AppRevisionV2)

proc encodePublicValues*(T: type Plonky3DepositLikeV2;
    descriptorDigest: openArray[byte]; fields: openArray[uint64]): seq[byte] =
  const operation = "Plonky3DepositLikeV2.encodePublicValues"
  if descriptorDigest.len != Plonky3AppDigestLen:
    raise newException(ValueError, operation & ": descriptor digest must be " &
      $Plonky3AppDigestLen & " bytes, got " & $descriptorDigest.len)
  checkFieldCount(fields, Plonky3DepositLikePublicFieldCount, operation)
  checkU16Limbs(fields, DepositAmountFirst, DepositAmountLimbs, operation)
  AppPlonky3Stark.encodePublicValues(Plonky3AppAirDepositLike,
    Plonky3AppRevisionV2, descriptorDigest, fields)

proc encodePublicValues*(T: type Plonky3SpendLikeV2;
    descriptorDigest: openArray[byte]; fields: openArray[uint64]): seq[byte] =
  const operation = "Plonky3SpendLikeV2.encodePublicValues"
  if descriptorDigest.len != Plonky3AppDigestLen:
    raise newException(ValueError, operation & ": descriptor digest must be " &
      $Plonky3AppDigestLen & " bytes, got " & $descriptorDigest.len)
  checkFieldCount(fields, Plonky3SpendLikePublicFieldCount, operation)
  checkU16Limbs(fields, SpendFeeFirst, SpendFeeLimbs, operation)
  AppPlonky3Stark.encodePublicValues(Plonky3AppAirSpendLike,
    Plonky3AppRevisionV2, descriptorDigest, fields)

proc sponge*(
    T: type AppPlonky3Stark;
    domain: uint32;
    message: openArray[byte];
  ): seq[byte] =
  ## Computes a 32-byte application sponge digest over canonical
  ## little-endian Goldilocks elements.
  ##
  ## `message` must be a whole number of 8-byte field elements and at most
  ## 64 KiB. Non-canonical elements raise `ValueError`.
  if message.len mod 8 != 0:
    raise newException(
      ValueError,
      "AppPlonky3Stark.sponge: message length must be a multiple of 8",
    )
  if message.len > Plonky3AppSpongeMaxMessageLen:
    raise newException(
      ValueError,
      "AppPlonky3Stark.sponge: message exceeds " &
        $Plonky3AppSpongeMaxMessageLen & " bytes",
    )
  var offset = 0
  while offset < message.len:
    requireCanonicalField(
      readLeU64(message, offset), "AppPlonky3Stark.sponge"
    )
    offset += 8
  result = newSeq[byte](Plonky3AppSpongeDigestLen)
  var written: csize_t
  let status = plonky3AppSpongeRaw(
    domain,
    bytesPtr(message),
    csize_t(message.len),
    cast[ptr uint8](addr result[0]),
    csize_t(result.len),
    addr written,
  )
  if status != RustCryptoOk:
    raiseRustCryptoStatus(status, "rustcrypto_plonky3_app_sponge")
  if written != csize_t(Plonky3AppSpongeDigestLen):
    raise newException(
      ValueError, "AppPlonky3Stark.sponge: invalid digest length"
    )

proc merkle*(
    T: type AppPlonky3Stark;
    left, right: openArray[byte];
  ): seq[byte] =
  ## Ordered binary Merkle compression over two 32-byte canonical digests.
  ##
  ## Both inputs must be exactly 32 bytes and every limb must be a canonical
  ## Goldilocks element.
  requireCanonicalDigest(left, "AppPlonky3Stark.merkle: left digest")
  requireCanonicalDigest(right, "AppPlonky3Stark.merkle: right digest")
  result = newSeq[byte](Plonky3AppMerkleDigestLen)
  var written: csize_t
  let status = plonky3AppMerkleRaw(
    bytesPtr(left),
    csize_t(left.len),
    bytesPtr(right),
    csize_t(right.len),
    cast[ptr uint8](addr result[0]),
    csize_t(result.len),
    addr written,
  )
  if status != RustCryptoOk:
    raiseRustCryptoStatus(status, "rustcrypto_plonky3_app_merkle")
  if written != csize_t(Plonky3AppMerkleDigestLen):
    raise newException(
      ValueError, "AppPlonky3Stark.merkle: invalid digest length"
    )
