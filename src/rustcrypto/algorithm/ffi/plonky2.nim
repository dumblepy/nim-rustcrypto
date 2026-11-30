## Raw C ABI declarations for the `plonky2` archive.
## Link registration comes from the manifest-aware resolver.

import ./link

linkRustCryptoArchive("plonky2")

proc plonky2VerifyRaw*(
    proofWithPublicInputs: ptr uint8,
    proofWithPublicInputsLen: csize_t,
    verifierOnlyCircuitData: ptr uint8,
    verifierOnlyCircuitDataLen: csize_t,
    commonCircuitData: ptr uint8,
    commonCircuitDataLen: csize_t,
  ): cint {.cdecl, importc: "rustcrypto_plonky2_verify".}
proc plonky2VerifierValidateRaw*(
    verifierOnlyCircuitData: ptr uint8,
    verifierOnlyCircuitDataLen: csize_t,
  ): cint {.cdecl, importc: "rustcrypto_plonky2_verifier_validate".}
proc plonky2CommonValidateRaw*(
    commonCircuitData: ptr uint8,
    commonCircuitDataLen: csize_t,
  ): cint {.cdecl, importc: "rustcrypto_plonky2_common_validate".}
