## Raw C ABI declarations for the `groth16` archive.
## Link registration comes from the manifest-aware resolver.

import ./link

linkRustCryptoArchive("groth16")

proc groth16Bn254VerifyRaw*(
    verifyingKey: ptr uint8,
    verifyingKeyLen: csize_t,
    proof: ptr uint8,
    proofLen: csize_t,
    publicInputs: ptr uint8,
    publicInputsLen: csize_t,
    publicInputCount: csize_t,
  ): cint {.cdecl, importc: "rustcrypto_groth16_bn254_verify".}
proc groth16Bn254VkValidateRaw*(
    verifyingKey: ptr uint8,
    verifyingKeyLen: csize_t,
  ): cint {.cdecl, importc: "rustcrypto_groth16_bn254_vk_validate".}
proc groth16Bn254ProofValidateRaw*(
    proof: ptr uint8,
    proofLen: csize_t,
  ): cint {.cdecl, importc: "rustcrypto_groth16_bn254_proof_validate".}
