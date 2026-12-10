## Raw C ABI declarations for the experimental `groth16_bls12381` verifier archive.
##
## Link registration comes from the manifest-aware resolver.  This archive is
## only present in bundles built with `--features groth16-bls12381` (and is
## absent from the default `full` bundle).
##
## The BLS12-381 points here use arkworks' checked compressed encoding.  They
## are NOT interchangeable with `rustcrypto/algorithm/bls` (`blst` Zcash
## encoding).

import ./link

linkRustCryptoArchive("groth16_bls12381")

proc groth16Bls12381VerifyRaw*(
    verifyingKey: ptr uint8,
    verifyingKeyLen: csize_t,
    proof: ptr uint8,
    proofLen: csize_t,
    publicInputs: ptr uint8,
    publicInputsLen: csize_t,
    publicInputCount: csize_t,
  ): cint {.cdecl, importc: "rustcrypto_groth16_bls12381_verify".}
proc groth16Bls12381VkValidateRaw*(
    verifyingKey: ptr uint8,
    verifyingKeyLen: csize_t,
  ): cint {.cdecl, importc: "rustcrypto_groth16_bls12381_vk_validate".}
proc groth16Bls12381ProofValidateRaw*(
    proof: ptr uint8,
    proofLen: csize_t,
  ): cint {.cdecl, importc: "rustcrypto_groth16_bls12381_proof_validate".}
proc groth16Bls12381VkDigestRaw*(
    verifyingKey: ptr uint8,
    verifyingKeyLen: csize_t,
    outDigest: ptr uint8,
    outLen: csize_t,
  ): cint {.cdecl, importc: "rustcrypto_groth16_bls12381_vk_digest".}
proc groth16Bls12381ProfileIdRaw*(): uint32 {.
  cdecl, importc: "rustcrypto_groth16_bls12381_profile_id".}
proc groth16Bls12381CodecVersionRaw*(): uint32 {.
  cdecl, importc: "rustcrypto_groth16_bls12381_codec_version".}
