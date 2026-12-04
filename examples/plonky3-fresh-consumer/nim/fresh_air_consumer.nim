## Consumer-owned Nim adapter for the independent fresh test AIR.
##
## This module lives in `examples/plonky3-fresh-consumer`, not in the library.
## It owns the unique C ABI prefix `rustcrypto_fresh_air_*`, registers the
## consumer archive `plonky3_fresh_consumer` through the manifest resolver, and
## exposes a small high-level verification surface for the test-only AIR
## `0x7000_0001 / revision 7`.
##
## Importing this module never selects the example `plonky3_app` archive. A
## verify-only build must be compiled with the matching
## `-d:rustCryptoProfile=plonky3-fresh-consumer-verify-only` so the resolver
## finds the consumer bundle.
##
## This is an experimental, unaudited test profile. Do not use it for mainnet
## asset custody.

import rustcrypto/algorithm/common
import rustcrypto/algorithm/ffi/link
import rustcrypto/algorithm/ffi/types

linkRustCryptoArchive("plonky3_fresh_consumer")

const
  ## Test-only AIR identity owned by this consumer.
  FreshAirId* = 0x7000_0001'u32
  FreshAirRevision* = 7'u32

  ## Application profile identity. Kept local to the consumer; the Rust
  ## introspection entries below are the checked source of truth.
  FreshAirProfileId* = 0x5033_0003'u32
  FreshAirProfileRevision* = 1'u32

  ## Canonical application transport sizes.
  FreshAirHeaderLen* = 62
  FreshAirDigestLen* = 32
  FreshAirMaxPublicFields* = 128
  FreshAirMaxPublicEnvelopeLen* =
    FreshAirHeaderLen + FreshAirMaxPublicFields * 8
  FreshAirPublicMagic* = "RCP3PUB2"
  FreshAirProofMagic* = "RCP3PRF2"

type
  ## Namespace marker for the consumer-owned AIR.
  FreshAirConsumer* = object

# Raw C ABI declarations. The symbol prefix is unique to this consumer and
# never collides with `rustcrypto_plonky3_app_*` or `rustcrypto_plonky3_*`.
proc freshAirInspectRaw*(
    airId: uint32;
    revision: uint32;
    output: ptr uint8;
    outputCapacity: csize_t;
    writtenLen: ptr csize_t;
  ): cint {.cdecl, importc: "rustcrypto_fresh_air_inspect".}

proc freshAirVerifyRaw*(
    airId: uint32;
    revision: uint32;
    proof: ptr uint8;
    proofLen: csize_t;
    expectedValues: ptr uint8;
    expectedValuesLen: csize_t;
  ): cint {.cdecl, importc: "rustcrypto_fresh_air_verify".}

proc freshAirProofValidateRaw*(
    airId: uint32;
    revision: uint32;
    proof: ptr uint8;
    proofLen: csize_t;
  ): cint {.cdecl, importc: "rustcrypto_fresh_air_proof_validate".}

proc freshAirPublicValuesValidateRaw*(
    airId: uint32;
    revision: uint32;
    expectedValues: ptr uint8;
    expectedValuesLen: csize_t;
  ): cint {.cdecl, importc: "rustcrypto_fresh_air_public_values_validate".}

proc freshAirProfileIdRaw*(): uint32
  {.cdecl, importc: "rustcrypto_fresh_air_profile_id".}
proc freshAirProfileRevisionRaw*(): uint32
  {.cdecl, importc: "rustcrypto_fresh_air_profile_revision".}
proc freshAirHeaderLenRaw*(): csize_t
  {.cdecl, importc: "rustcrypto_fresh_air_header_len".}
proc freshAirMaxProofLenRaw*(): csize_t
  {.cdecl, importc: "rustcrypto_fresh_air_max_proof_len".}
proc freshAirDigestLenRaw*(): csize_t
  {.cdecl, importc: "rustcrypto_fresh_air_digest_len".}
proc freshAirMaxPublicFieldsRaw*(): csize_t
  {.cdecl, importc: "rustcrypto_fresh_air_max_public_fields".}

proc profileId*(T: type FreshAirConsumer): uint32 =
  ## Profile id reported by the linked consumer archive.
  freshAirProfileIdRaw()

proc profileRevision*(T: type FreshAirConsumer): uint32 =
  ## Profile revision reported by the linked consumer archive.
  freshAirProfileRevisionRaw()

proc headerLen*(T: type FreshAirConsumer): int =
  ## Canonical envelope header length reported by the linked archive.
  int(freshAirHeaderLenRaw())

proc maxProofLen*(T: type FreshAirConsumer): int =
  ## Maximum proof envelope length reported by the linked archive.
  int(freshAirMaxProofLenRaw())

proc digestLen*(T: type FreshAirConsumer): int =
  ## Digest length reported by the linked archive.
  int(freshAirDigestLenRaw())

proc maxPublicFields*(T: type FreshAirConsumer): int =
  ## Maximum descriptor public-field count reported by the linked archive.
  int(freshAirMaxPublicFieldsRaw())

proc abiMatchesRust*(T: type FreshAirConsumer): bool =
  ## Structural ABI check between the Nim constants and the linked archive.
  T.profileId == FreshAirProfileId and
    T.profileRevision == FreshAirProfileRevision and
    T.headerLen == FreshAirHeaderLen and
    T.digestLen == FreshAirDigestLen and
    T.maxPublicFields == FreshAirMaxPublicFields

proc inspect*(T: type FreshAirConsumer): seq[byte] =
  ## Return the canonical `RCP3AIR2` descriptor manifest from the archive.
  var capacity = 4096
  while capacity <= 65_536:
    var buffer = newSeq[byte](capacity)
    var written: csize_t
    let status = freshAirInspectRaw(
      FreshAirId,
      FreshAirRevision,
      cast[ptr uint8](addr buffer[0]),
      csize_t(capacity),
      addr written,
    )
    if status == RustCryptoOk:
      if written == 0 or written > csize_t(capacity):
        raise newException(
          ValueError, "FreshAirConsumer.inspect: invalid descriptor length"
        )
      buffer.setLen(int(written))
      return buffer
    if status != RustCryptoErrOutputTooShort:
      raiseRustCryptoStatus(status, "rustcrypto_fresh_air_inspect")
    capacity *= 2
  raise newException(
    ValueError, "FreshAirConsumer.inspect: descriptor manifest exceeds 64 KiB"
  )

proc verify*(
    T: type FreshAirConsumer;
    airId, revision: uint32;
    proof, expectedValues: openArray[byte];
  ): bool =
  ## Cryptographically verify a proof against independently constructed public
  ## values for the requested pair. Returns false only for
  ## `RustCryptoErrVerificationFailed`; unknown pairs and malformed input raise.
  if proof.len == 0:
    raise newException(ValueError, "FreshAirConsumer.verify: empty proof")
  if expectedValues.len == 0:
    raise newException(ValueError, "FreshAirConsumer.verify: empty public values")
  let status = freshAirVerifyRaw(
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
    raiseRustCryptoStatus(status, "rustcrypto_fresh_air_verify")

proc verify*(
    T: type FreshAirConsumer;
    proof, expectedValues: openArray[byte];
  ): bool =
  ## Verify against the consumer's registered test identity.
  T.verify(FreshAirId, FreshAirRevision, proof, expectedValues)

proc validateProof*(
    T: type FreshAirConsumer;
    airId, revision: uint32;
    proof: openArray[byte];
  ): bool =
  ## Structural proof validation. Never reports cryptographic success.
  if proof.len == 0 or proof.len > T.maxProofLen:
    return false
  freshAirProofValidateRaw(
    airId, revision, bytesPtr(proof), csize_t(proof.len)
  ) == RustCryptoOk

proc validateProof*(
    T: type FreshAirConsumer;
    proof: openArray[byte];
  ): bool =
  T.validateProof(FreshAirId, FreshAirRevision, proof)

proc validatePublicValues*(
    T: type FreshAirConsumer;
    airId, revision: uint32;
    expectedValues: openArray[byte];
  ): bool =
  ## Structural public-value validation. Never reports cryptographic success.
  if expectedValues.len == 0 or
      expectedValues.len > T.headerLen + T.maxPublicFields * 8:
    return false
  freshAirPublicValuesValidateRaw(
    airId,
    revision,
    bytesPtr(expectedValues),
    csize_t(expectedValues.len),
  ) == RustCryptoOk

proc validatePublicValues*(
    T: type FreshAirConsumer;
    expectedValues: openArray[byte];
  ): bool =
  T.validatePublicValues(FreshAirId, FreshAirRevision, expectedValues)
