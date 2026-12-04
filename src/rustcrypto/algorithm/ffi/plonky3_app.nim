## Raw C ABI declarations for the external `plonky3_app` archive.
##
## The application AIRs are owned by an external crate and are exported under
## the `rustcrypto_plonky3_app_*` symbol prefix. Linking this archive is
## opt-in: a consumer must define `-d:rustcryptoPlonky3App` (and select the
## matching bundle profile) so that ordinary rustcrypto users never pull the
## application AIRs into their link closure.
##
## The application profile is experimental and has not been independently
## audited. Do not use it for mainnet asset custody.

import ./link

when defined(rustcryptoPlonky3App):
  linkRustCryptoArchive("plonky3_app")

const
  ## Normative application profile identity.
  ##
  ## This is a deliberately non-backward-compatible identity cutover: the
  ## current profile is `0x5033_0003` revision 1. The retired identities
  ## `0x5033_0002` revision 1, `0x5033_0002` revision 2 and `0x5033_0003`
  ## revision 3 are not accepted. Old proofs, public-value envelopes and
  ## fixtures are rejected; there is no fallback, migration or multi-profile
  ## registry.
  ##
  ## The AIR revision is independent of the profile revision. The approved
  ## AIRs keep their AIR revisions 1 and 2.
  Plonky3AppProfileId* = 0x5033_0003'u32
  Plonky3AppProfileRevision* = 1'u32
  ## `RCP3PUB2`/`RCP3PRF2` header length in bytes.
  Plonky3AppHeaderLen* = 62
  ## Maximum proof envelope length (header included).
  Plonky3AppMaxProofLen* = 1_048_576
  ## Approved AIR identifiers. AIR revisions are independent of the profile
  ## revision: revision 1 and revision 2 are both supported.
  Plonky3AppAirDepositLike* = 3'u32
  Plonky3AppAirSpendLike* = 4'u32

proc plonky3AppInspectRaw*(
    airId: uint32;
    revision: uint32;
    output: ptr uint8;
    outputCapacity: csize_t;
    writtenLen: ptr csize_t;
  ): cint {.cdecl, importc: "rustcrypto_plonky3_app_inspect".}

proc plonky3AppVerifyRaw*(
    airId: uint32;
    revision: uint32;
    proof: ptr uint8;
    proofLen: csize_t;
    expectedValues: ptr uint8;
    expectedValuesLen: csize_t;
  ): cint {.cdecl, importc: "rustcrypto_plonky3_app_verify".}

proc plonky3AppProofValidateRaw*(
    airId: uint32;
    revision: uint32;
    proof: ptr uint8;
    proofLen: csize_t;
  ): cint {.cdecl, importc: "rustcrypto_plonky3_app_proof_validate".}

proc plonky3AppPublicValuesValidateRaw*(
    airId: uint32;
    revision: uint32;
    expectedValues: ptr uint8;
    expectedValuesLen: csize_t;
  ): cint {.cdecl, importc: "rustcrypto_plonky3_app_public_values_validate".}

## Absent from verify-only builds. The high-level `prove` API is compiled only
## when `rustCryptoProfile` is not `plonky3-app-verify-only`, so a verify-only
## consumer can declare and link the verify/validate entries safely without
## referencing this symbol.
proc plonky3AppProveRaw*(
    airId: uint32;
    revision: uint32;
    witness: ptr uint8;
    witnessLen: csize_t;
    expectedValues: ptr uint8;
    expectedValuesLen: csize_t;
    output: ptr uint8;
    outputCapacity: csize_t;
    writtenLen: ptr csize_t;
  ): cint {.cdecl, importc: "rustcrypto_plonky3_app_prove".}

proc plonky3AppSpongeRaw*(
    domain: uint32;
    message: ptr uint8;
    messageLen: csize_t;
    output: ptr uint8;
    outputCapacity: csize_t;
    writtenLen: ptr csize_t;
  ): cint {.cdecl, importc: "rustcrypto_plonky3_app_sponge".}

proc plonky3AppMerkleRaw*(
    left: ptr uint8;
    leftLen: csize_t;
    right: ptr uint8;
    rightLen: csize_t;
    output: ptr uint8;
    outputCapacity: csize_t;
    writtenLen: ptr csize_t;
  ): cint {.cdecl, importc: "rustcrypto_plonky3_app_merkle".}

proc plonky3AppMaxProofLenRaw*(): csize_t
  {.cdecl, importc: "rustcrypto_plonky3_app_max_proof_len".}

## Rust is the source of truth for the profile identity and canonical sizes.
## These introspection entry points let the Nim wrapper detect an archive whose
## schema no longer matches the compile-time constants.
proc plonky3AppProfileIdRaw*(): uint32
  {.cdecl, importc: "rustcrypto_plonky3_app_profile_id".}
proc plonky3AppProfileRevisionRaw*(): uint32
  {.cdecl, importc: "rustcrypto_plonky3_app_profile_revision".}
proc plonky3AppHeaderLenRaw*(): csize_t
  {.cdecl, importc: "rustcrypto_plonky3_app_header_len".}
proc plonky3AppDigestLenRaw*(): csize_t
  {.cdecl, importc: "rustcrypto_plonky3_app_digest_len".}
proc plonky3AppMaxPublicFieldsRaw*(): csize_t
  {.cdecl, importc: "rustcrypto_plonky3_app_max_public_fields".}
