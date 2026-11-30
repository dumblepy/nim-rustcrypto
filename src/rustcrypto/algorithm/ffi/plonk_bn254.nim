## Raw C ABI declarations for the `plonk_bn254` archive.
## Link registration comes from the manifest-aware resolver.

import ./link

linkRustCryptoArchive("plonk_bn254")

proc plonkBn254VerifyRaw*(
    verifyingKey: ptr uint8,
    verifyingKeyLen: csize_t,
    proof: ptr uint8,
    proofLen: csize_t,
    publicInputs: ptr uint8,
    publicInputsLen: csize_t,
    publicInputCount: csize_t,
  ): cint {.cdecl, importc: "rustcrypto_plonk_bn254_verify".}
proc plonkBn254VkValidateRaw*(
    verifyingKey: ptr uint8,
    verifyingKeyLen: csize_t,
  ): cint {.cdecl, importc: "rustcrypto_plonk_bn254_vk_validate".}
proc plonkBn254ProofValidateRaw*(
    proof: ptr uint8,
    proofLen: csize_t,
  ): cint {.cdecl, importc: "rustcrypto_plonk_bn254_proof_validate".}
