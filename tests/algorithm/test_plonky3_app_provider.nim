## Compile-time provider contract tests.
##
## These tests use synthetic providers so cap and identity mismatches can be
## exercised without building a second Rust archive. Fixture-backed positive
## verification through the generic backend is covered by the example adapter
## tests (and by the fresh-consumer Nim verifier).

import unittest
import ../support/test_event_formatter

import rustcrypto/algorithm/ffi/types
import rustcrypto/algorithm/plonky3_app

const
  ArbitraryAirId = 0x7000_0001'u32
  ArbitraryAirRevision = 7'u32
  DescriptorDigestLen = 32

let descriptorDigest = newSeq[byte](DescriptorDigestLen)

template defineProviderMeta(
    Provider: untyped;
    profileId, profileRevision: uint32;
    headerLen, digestLen, maxPublicFields: int;
    maxProofLen: csize_t;
  ) =
  template providerProfileId(P: typedesc[Provider]): uint32 = profileId
  template providerProfileRevision(P: typedesc[Provider]): uint32 =
    profileRevision
  template providerHeaderLen(P: typedesc[Provider]): csize_t =
    csize_t(headerLen)
  template providerDigestLen(P: typedesc[Provider]): csize_t =
    csize_t(digestLen)
  template providerMaxPublicFields(P: typedesc[Provider]): csize_t =
    csize_t(maxPublicFields)
  template providerMaxProofLen(P: typedesc[Provider]): csize_t = maxProofLen

proc appendU16Le(output: var seq[byte]; value: uint16) =
  output.add byte(value and 0xFF'u16)
  output.add byte((value shr 8) and 0xFF'u16)

proc appendU32Le(output: var seq[byte]; value: uint32) =
  output.add byte(value and 0xFF'u32)
  output.add byte((value shr 8) and 0xFF'u32)
  output.add byte((value shr 16) and 0xFF'u32)
  output.add byte((value shr 24) and 0xFF'u32)

proc fakeProofEnvelope(
    airId, revision: uint32; body: openArray[byte]
  ): seq[byte] =
  result = newSeqOfCap[byte](Plonky3AppHeaderLen + body.len)
  result.add Plonky3AppProofMagic.toOpenArrayByte(0, 7)
  result.appendU16Le(2'u16)
  result.appendU32Le(Plonky3AppProfileId)
  result.appendU32Le(Plonky3AppProfileRevision)
  result.appendU32Le(airId)
  result.appendU32Le(revision)
  result.add newSeq[byte](DescriptorDigestLen)
  result.appendU32Le(uint32(body.len))
  for value in body:
    result.add value

type
  GoodProvider = object
  ZeroProofCapProvider = object
  HeaderOnlyProofCapProvider = object
  TooLargeProofCapProvider = object
  WrongProfileProvider = object
  WrongRevisionProvider = object
  WrongHeaderProvider = object
  WrongDigestProvider = object
  WrongPublicFieldsProvider = object
  OversizedCsizeProvider = object
  NoProveProvider = object
  ProveProvider = object
  CapabilityProvider = object

defineProviderMeta(
  GoodProvider,
  Plonky3AppProfileId,
  Plonky3AppProfileRevision,
  Plonky3AppHeaderLen,
  Plonky3AppDigestLen,
  Plonky3AppMaxPublicFields,
  csize_t(1 shl 19),
)
defineProviderMeta(
  ZeroProofCapProvider,
  Plonky3AppProfileId,
  Plonky3AppProfileRevision,
  Plonky3AppHeaderLen,
  Plonky3AppDigestLen,
  Plonky3AppMaxPublicFields,
  csize_t(0),
)
defineProviderMeta(
  HeaderOnlyProofCapProvider,
  Plonky3AppProfileId,
  Plonky3AppProfileRevision,
  Plonky3AppHeaderLen,
  Plonky3AppDigestLen,
  Plonky3AppMaxPublicFields,
  csize_t(Plonky3AppHeaderLen),
)
defineProviderMeta(
  TooLargeProofCapProvider,
  Plonky3AppProfileId,
  Plonky3AppProfileRevision,
  Plonky3AppHeaderLen,
  Plonky3AppDigestLen,
  Plonky3AppMaxPublicFields,
  csize_t(Plonky3AppMaxProofLen + 1),
)
defineProviderMeta(
  WrongProfileProvider,
  0x5033_0002'u32,
  Plonky3AppProfileRevision,
  Plonky3AppHeaderLen,
  Plonky3AppDigestLen,
  Plonky3AppMaxPublicFields,
  csize_t(Plonky3AppMaxProofLen),
)
defineProviderMeta(
  WrongRevisionProvider,
  Plonky3AppProfileId,
  2'u32,
  Plonky3AppHeaderLen,
  Plonky3AppDigestLen,
  Plonky3AppMaxPublicFields,
  csize_t(Plonky3AppMaxProofLen),
)
defineProviderMeta(
  WrongHeaderProvider,
  Plonky3AppProfileId,
  Plonky3AppProfileRevision,
  Plonky3AppHeaderLen - 1,
  Plonky3AppDigestLen,
  Plonky3AppMaxPublicFields,
  csize_t(Plonky3AppMaxProofLen),
)
defineProviderMeta(
  WrongDigestProvider,
  Plonky3AppProfileId,
  Plonky3AppProfileRevision,
  Plonky3AppHeaderLen,
  Plonky3AppDigestLen - 1,
  Plonky3AppMaxPublicFields,
  csize_t(Plonky3AppMaxProofLen),
)
defineProviderMeta(
  WrongPublicFieldsProvider,
  Plonky3AppProfileId,
  Plonky3AppProfileRevision,
  Plonky3AppHeaderLen,
  Plonky3AppDigestLen,
  Plonky3AppMaxPublicFields - 1,
  csize_t(Plonky3AppMaxProofLen),
)
defineProviderMeta(
  OversizedCsizeProvider,
  Plonky3AppProfileId,
  Plonky3AppProfileRevision,
  Plonky3AppHeaderLen,
  Plonky3AppDigestLen,
  Plonky3AppMaxPublicFields,
  csize_t(high(int)) + 1,
)
defineProviderMeta(
  NoProveProvider,
  Plonky3AppProfileId,
  Plonky3AppProfileRevision,
  Plonky3AppHeaderLen,
  Plonky3AppDigestLen,
  Plonky3AppMaxPublicFields,
  csize_t(1 shl 19),
)
defineProviderMeta(
  ProveProvider,
  Plonky3AppProfileId,
  Plonky3AppProfileRevision,
  Plonky3AppHeaderLen,
  Plonky3AppDigestLen,
  Plonky3AppMaxPublicFields,
  csize_t(1 shl 19),
)
defineProviderMeta(
  CapabilityProvider,
  Plonky3AppProfileId,
  Plonky3AppProfileRevision,
  Plonky3AppHeaderLen,
  Plonky3AppDigestLen,
  Plonky3AppMaxPublicFields,
  csize_t(1 shl 19),
)

template providerHasProve(P: typedesc[ProveProvider]): bool =
  true

template providerHasSponge(P: typedesc[CapabilityProvider]): bool =
  true

template providerHasMerkle(P: typedesc[CapabilityProvider]): bool =
  true

template providerVerify(
    P: typedesc[GoodProvider];
    airId: uint32;
    revision: uint32;
    proof: ptr uint8;
    proofLen: csize_t;
    expectedValues: ptr uint8;
    expectedValuesLen: csize_t;
  ): cint =
  if airId == ArbitraryAirId and revision == ArbitraryAirRevision and
      proofLen > 0 and expectedValuesLen > 0:
    RustCryptoOk
  else:
    RustCryptoErrInvalidParameter

template providerProofValidate(
    P: typedesc[GoodProvider];
    airId: uint32;
    revision: uint32;
    proof: ptr uint8;
    proofLen: csize_t;
  ): cint =
  if airId == ArbitraryAirId and revision == ArbitraryAirRevision and
      proofLen > 0:
    RustCryptoOk
  else:
    RustCryptoErrInvalidParameter

template providerPublicValuesValidate(
    P: typedesc[GoodProvider];
    airId: uint32;
    revision: uint32;
    expectedValues: ptr uint8;
    expectedValuesLen: csize_t;
  ): cint =
  if airId == ArbitraryAirId and revision == ArbitraryAirRevision and
      expectedValuesLen > 0:
    RustCryptoOk
  else:
    RustCryptoErrInvalidParameter

template providerProve(
    P: typedesc[ProveProvider];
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
  discard witness
  discard witnessLen
  discard expectedValues
  discard expectedValuesLen
  discard output
  discard capacity
  discard written
  RustCryptoErrOutputTooShort

template providerSponge(
    P: typedesc[CapabilityProvider];
    domain: uint32;
    message: ptr uint8;
    messageLen: csize_t;
    output: ptr uint8;
    capacity: csize_t;
    written: ptr csize_t;
  ): cint =
  discard domain
  discard message
  discard messageLen
  if capacity < csize_t(Plonky3AppSpongeDigestLen):
    RustCryptoErrOutputTooShort
  else:
    let target = cast[ptr UncheckedArray[byte]](output)
    for index in 0 ..< Plonky3AppSpongeDigestLen:
      target[index] = byte(index)
    written[] = csize_t(Plonky3AppSpongeDigestLen)
    RustCryptoOk

template providerMerkle(
    P: typedesc[CapabilityProvider];
    left: ptr uint8;
    leftLen: csize_t;
    right: ptr uint8;
    rightLen: csize_t;
    output: ptr uint8;
    capacity: csize_t;
    written: ptr csize_t;
  ): cint =
  discard left
  discard leftLen
  discard right
  discard rightLen
  if capacity < csize_t(Plonky3AppMerkleDigestLen):
    RustCryptoErrOutputTooShort
  else:
    let target = cast[ptr UncheckedArray[byte]](output)
    for index in 0 ..< Plonky3AppMerkleDigestLen:
      target[index] = byte(0xA0 + index)
    written[] = csize_t(Plonky3AppMerkleDigestLen)
    RustCryptoOk

# A generic fallback keeps deliberately invalid providers compilable so the
# library's own metadata checks can raise before an ABI call is reached. The
# specific GoodProvider hooks above take precedence.
template providerVerify[T](
    P: typedesc[T];
    airId: uint32;
    revision: uint32;
    proof: ptr uint8;
    proofLen: csize_t;
    expectedValues: ptr uint8;
    expectedValuesLen: csize_t;
  ): cint =
  discard airId
  discard revision
  discard proof
  discard proofLen
  discard expectedValues
  discard expectedValuesLen
  RustCryptoErrInvalidParameter

template providerProofValidate[T](
    P: typedesc[T];
    airId: uint32;
    revision: uint32;
    proof: ptr uint8;
    proofLen: csize_t;
  ): cint =
  discard airId
  discard revision
  discard proof
  discard proofLen
  RustCryptoErrInvalidParameter

template providerPublicValuesValidate[T](
    P: typedesc[T];
    airId: uint32;
    revision: uint32;
    expectedValues: ptr uint8;
    expectedValuesLen: csize_t;
  ): cint =
  discard airId
  discard revision
  discard expectedValues
  discard expectedValuesLen
  RustCryptoErrInvalidParameter

type
  GoodBackend = Plonky3Backend[GoodProvider]
  ZeroProofCapBackend = Plonky3Backend[ZeroProofCapProvider]
  HeaderOnlyProofCapBackend = Plonky3Backend[HeaderOnlyProofCapProvider]
  TooLargeProofCapBackend = Plonky3Backend[TooLargeProofCapProvider]
  WrongProfileBackend = Plonky3Backend[WrongProfileProvider]
  WrongRevisionBackend = Plonky3Backend[WrongRevisionProvider]
  WrongHeaderBackend = Plonky3Backend[WrongHeaderProvider]
  WrongDigestBackend = Plonky3Backend[WrongDigestProvider]
  WrongPublicFieldsBackend = Plonky3Backend[WrongPublicFieldsProvider]
  OversizedCsizeBackend = Plonky3Backend[OversizedCsizeProvider]
  NoProveBackend = Plonky3Backend[NoProveProvider]
  ProveBackend = Plonky3Backend[ProveProvider]
  CapabilityBackend = Plonky3Backend[CapabilityProvider]

suite "generic provider positive operations":
  test "arbitrary AIR verify, validate and capabilities":
    let publicBytes = GoodBackend.encodePublicValues(
      ArbitraryAirId,
      ArbitraryAirRevision,
      descriptorDigest,
      @[3'u64, 4'u64],
    )
    let proofBytes = fakeProofEnvelope(
      ArbitraryAirId, ArbitraryAirRevision, @[byte 1]
    )
    let typedProof = proof(proofBytes)
    let typedPublic = publicInputs(publicBytes)

    check GoodBackend.abiMatchesRust()
    check GoodBackend.profileId == Plonky3AppProfileId
    check GoodBackend.profileRevision == Plonky3AppProfileRevision
    check GoodBackend.headerLen == Plonky3AppHeaderLen
    check GoodBackend.digestLen == Plonky3AppDigestLen
    check GoodBackend.maxPublicFields == Plonky3AppMaxPublicFields
    check GoodBackend.maxProofLen == 1 shl 19
    check GoodBackend.maxProofLen < Plonky3AppMaxProofLen

    check GoodBackend.verify(
      ArbitraryAirId, ArbitraryAirRevision, proofBytes, publicBytes
    )
    check GoodBackend.verify(
      ArbitraryAirId, ArbitraryAirRevision, typedProof, typedPublic
    )
    check GoodBackend.validateProof(
      ArbitraryAirId, ArbitraryAirRevision, proofBytes
    )
    check GoodBackend.validateProof(
      ArbitraryAirId, ArbitraryAirRevision, typedProof
    )
    check GoodBackend.validatePublicValues(
      ArbitraryAirId, ArbitraryAirRevision, publicBytes
    )
    check GoodBackend.validatePublicValues(
      ArbitraryAirId, ArbitraryAirRevision, typedPublic
    )

    # A different identity is delegated to the provider, not accepted by Nim.
    check not GoodBackend.validateProof(
      ArbitraryAirId + 1, ArbitraryAirRevision, proofBytes
    )
    check not GoodBackend.validatePublicValues(
      ArbitraryAirId, ArbitraryAirRevision + 1, publicBytes
    )

  test "provider-owned proof cap is enforced before the FFI call":
    let publicBytes = GoodBackend.encodePublicValues(
      ArbitraryAirId,
      ArbitraryAirRevision,
      descriptorDigest,
      @[1'u64],
    )
    expect ValueError:
      discard GoodBackend.verify(
        ArbitraryAirId,
        ArbitraryAirRevision,
        newSeq[byte](GoodBackend.maxProofLen + 1),
        publicBytes,
      )

suite "provider cap and identity mismatches":
  test "zero and header-only proof caps are rejected":
    check not ZeroProofCapBackend.abiMatchesRust()
    expect ValueError:
      discard ZeroProofCapBackend.maxProofLen
    expect ValueError:
      discard ZeroProofCapBackend.verify(
        ArbitraryAirId, ArbitraryAirRevision, @[byte 1], @[byte 1]
      )
    check not HeaderOnlyProofCapBackend.abiMatchesRust()
    expect ValueError:
      discard HeaderOnlyProofCapBackend.maxProofLen
    expect ValueError:
      discard HeaderOnlyProofCapBackend.verify(
        ArbitraryAirId, ArbitraryAirRevision, @[byte 1], @[byte 1]
      )

  test "global proof cap overflow is rejected, not clamped":
    check not TooLargeProofCapBackend.abiMatchesRust()
    expect ValueError:
      discard TooLargeProofCapBackend.maxProofLen
    expect ValueError:
      discard TooLargeProofCapBackend.verify(
        ArbitraryAirId, ArbitraryAirRevision, @[byte 1], @[byte 1]
      )

  test "csize_t values above int range are rejected before conversion":
    check not OversizedCsizeBackend.abiMatchesRust()
    expect ValueError:
      discard OversizedCsizeBackend.maxProofLen

  test "profile identity, header, digest and public-field caps are exact":
    check not WrongProfileBackend.abiMatchesRust()
    expect ValueError:
      discard WrongProfileBackend.maxProofLen
    check not WrongRevisionBackend.abiMatchesRust()
    expect ValueError:
      discard WrongRevisionBackend.maxProofLen
    check not WrongHeaderBackend.abiMatchesRust()
    expect ValueError:
      discard WrongHeaderBackend.headerLen
    check not WrongDigestBackend.abiMatchesRust()
    expect ValueError:
      discard WrongDigestBackend.digestLen
    check not WrongPublicFieldsBackend.abiMatchesRust()
    expect ValueError:
      discard WrongPublicFieldsBackend.maxPublicFields

  test "abi mismatch rejects verification instead of trusting the caller":
    expect ValueError:
      discard WrongProfileBackend.verify(
        ArbitraryAirId, ArbitraryAirRevision, @[byte 1], @[byte 1]
      )
    expect ValueError:
      discard WrongHeaderBackend.validateProof(
        ArbitraryAirId, ArbitraryAirRevision, @[byte 1]
      )

suite "optional provider capabilities":
  test "prove, sponge and merkle are selected at compile time":
    check not NoProveBackend.supportsProve
    check ProveBackend.supportsProve
    check not GoodBackend.supportsSponge
    check not GoodBackend.supportsMerkle
    check CapabilityBackend.supportsSponge
    check CapabilityBackend.supportsMerkle

  test "optional sponge and merkle hooks are reusable":
    let sponge = CapabilityBackend.sponge(42'u32, newSeq[byte](16))
    check sponge.len == Plonky3AppSpongeDigestLen
    for index, value in sponge:
      check value == byte(index)

    let merkle = CapabilityBackend.merkle(
      newSeq[byte](Plonky3AppDigestLen),
      newSeq[byte](Plonky3AppDigestLen),
    )
    check merkle.len == Plonky3AppMerkleDigestLen
    check merkle[0] == 0xA0'u8
