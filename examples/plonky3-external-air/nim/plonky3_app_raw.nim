## Raw C ABI declarations for the external example `plonky3_app` archive.
##
## The application AIRs are owned by the example crate
## `examples/plonky3-external-air` and are exported under the
## `rustcrypto_plonky3_app_*` symbol prefix.  This module is declaration-only:
## it contains no archive registration and no link side effects.  The example
## provider module is the single place that calls
## `linkRustCryptoArchive("plonky3_app")`.
##
## The application profile is experimental and has not been independently
## audited. Do not use it for mainnet asset custody.

import rustcrypto/algorithm/plonky3_app

## AIR identifiers and revisions are owned by the consumer registry; this
## module deliberately defines none. The raw entry points accept arbitrary
## `airId`/`revision` pairs and forward them to Rust, which rejects pairs that
## the linked archive does not register.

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

## Absent from verify-only builds. The example provider compiles its prover
## hook only when `rustCryptoProfile` does not end in `-verify-only`, so a
## verify-only consumer can declare and link the verify/validate entries safely
## without referencing this symbol.
when Plonky3AppProverEnabled:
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
