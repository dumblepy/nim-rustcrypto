## Consumer-owned Nim provider for the independent fresh test AIR.
##
## This module lives in `examples/plonky3-fresh-consumer`, not in the library.
## It owns the unique C ABI prefix `rustcrypto_fresh_air_*`, registers the
## consumer archive `plonky3_fresh_consumer` through the manifest resolver, and
## instantiates the generic `Plonky3Backend` with a compile-time provider.
##
## The generic library supplies envelope construction, canonical header/wire
## validation, status mapping, FFI pointer handling and provider-cap checks.
## This file only declares the consumer-owned ABI, its identity constants and
## the provider hooks.
##
## Importing this module never selects the example `plonky3_app` archive. A
## verify-only build must be compiled with the matching
## `-d:rustCryptoProfile=plonky3-fresh-consumer-verify-only` so the resolver
## finds the consumer bundle and the optional prover hook is not compiled.
##
## This is an experimental, unaudited test profile. Do not use it for mainnet
## asset custody.

import rustcrypto/algorithm/ffi/link
import rustcrypto/algorithm/plonky3_app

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
  ## Compile-time provider for the consumer-owned test AIR.
  FreshAirProvider* = object
  ## Generic backend instantiated for the consumer archive.
  FreshAirBackend* = Plonky3Backend[FreshAirProvider]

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

when Plonky3AppProverEnabled:
  ## Absent from the verify-only consumer archive.
  proc freshAirProveRaw*(
      airId: uint32;
      revision: uint32;
      witness: ptr uint8;
      witnessLen: csize_t;
      expectedValues: ptr uint8;
      expectedValuesLen: csize_t;
      output: ptr uint8;
      outputCapacity: csize_t;
      writtenLen: ptr csize_t;
    ): cint {.cdecl, importc: "rustcrypto_fresh_air_prove".}

template providerProfileId*(P: typedesc[FreshAirProvider]): uint32 =
  freshAirProfileIdRaw()

template providerProfileRevision*(P: typedesc[FreshAirProvider]): uint32 =
  freshAirProfileRevisionRaw()

template providerHeaderLen*(P: typedesc[FreshAirProvider]): csize_t =
  freshAirHeaderLenRaw()

template providerDigestLen*(P: typedesc[FreshAirProvider]): csize_t =
  freshAirDigestLenRaw()

template providerMaxPublicFields*(P: typedesc[FreshAirProvider]): csize_t =
  freshAirMaxPublicFieldsRaw()

template providerMaxProofLen*(P: typedesc[FreshAirProvider]): csize_t =
  freshAirMaxProofLenRaw()

template providerInspect*(
    P: typedesc[FreshAirProvider];
    airId: uint32;
    revision: uint32;
    output: ptr uint8;
    capacity: csize_t;
    written: ptr csize_t;
  ): cint =
  freshAirInspectRaw(airId, revision, output, capacity, written)

template providerVerify*(
    P: typedesc[FreshAirProvider];
    airId: uint32;
    revision: uint32;
    proof: ptr uint8;
    proofLen: csize_t;
    expectedValues: ptr uint8;
    expectedValuesLen: csize_t;
  ): cint =
  freshAirVerifyRaw(
    airId, revision, proof, proofLen, expectedValues, expectedValuesLen
  )

template providerProofValidate*(
    P: typedesc[FreshAirProvider];
    airId: uint32;
    revision: uint32;
    proof: ptr uint8;
    proofLen: csize_t;
  ): cint =
  freshAirProofValidateRaw(airId, revision, proof, proofLen)

template providerPublicValuesValidate*(
    P: typedesc[FreshAirProvider];
    airId: uint32;
    revision: uint32;
    expectedValues: ptr uint8;
    expectedValuesLen: csize_t;
  ): cint =
  freshAirPublicValuesValidateRaw(
    airId, revision, expectedValues, expectedValuesLen
  )

when Plonky3AppProverEnabled:
  template providerHasProve*(P: typedesc[FreshAirProvider]): bool =
    true

  template providerProve*(
      P: typedesc[FreshAirProvider];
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
    freshAirProveRaw(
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
