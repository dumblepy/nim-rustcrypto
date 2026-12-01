## Raw C ABI declarations for the `plonky3` archive.
## Link registration comes from the manifest-aware resolver.

import ./link

when defined(rustcryptoPlonky3):
  linkRustCryptoArchive("plonky3")

proc plonky3ProveRaw*(
    profileId: uint32;
    airId: uint32;
    revision: uint32;
    witness: ptr uint8;
    witnessLen: csize_t;
    expectedValues: ptr uint8;
    expectedValuesLen: csize_t;
    output: ptr uint8;
    outputCapacity: csize_t;
    writtenLen: ptr csize_t;
  ): cint {.cdecl, importc: "rustcrypto_plonky3_prove".}
proc plonky3VerifyRaw*(
    profileId: uint32;
    airId: uint32;
    revision: uint32;
    proof: ptr uint8;
    proofLen: csize_t;
    expectedValues: ptr uint8;
    expectedValuesLen: csize_t;
  ): cint {.cdecl, importc: "rustcrypto_plonky3_verify".}
proc plonky3ProofValidateRaw*(
    profileId: uint32;
    airId: uint32;
    revision: uint32;
    proof: ptr uint8;
    proofLen: csize_t;
  ): cint {.cdecl, importc: "rustcrypto_plonky3_proof_validate".}
proc plonky3PublicValuesValidateRaw*(
    profileId: uint32;
    airId: uint32;
    revision: uint32;
    expectedValues: ptr uint8;
    expectedValuesLen: csize_t;
  ): cint {.cdecl, importc: "rustcrypto_plonky3_public_values_validate".}
proc plonky3ProfileIdRaw*(): uint32
  {.cdecl, importc: "rustcrypto_plonky3_profile_id".}
proc plonky3ProfileRevisionRaw*(): uint32
  {.cdecl, importc: "rustcrypto_plonky3_profile_revision".}
proc plonky3MaxProofLenRaw*(): csize_t
  {.cdecl, importc: "rustcrypto_plonky3_max_proof_len".}
