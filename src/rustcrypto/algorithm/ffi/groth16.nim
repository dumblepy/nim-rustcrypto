## Raw C ABI declarations for the `groth16` archive.
## Link registration comes from the manifest-aware resolver.

when not defined(rustcryptoBn254Legacy):
  {.error: "BN254 legacy curve/proof API is opt-in and not part of the standard bundle; compile with -d:rustcryptoBn254Legacy and install the opt-in bundle via nimble fetchRustFfiBn254Legacy.".}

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
