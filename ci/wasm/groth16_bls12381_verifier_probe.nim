## Freestanding Bare Wasm consumer/link probe for the Groth16/BLS12-381
## verifier opt-in profile (build/link compatibility only; never executed).
##
## Calls the public high-level `Groth16Bls12381` APIs so the manifest resolver
## links the `groth16_bls12381` archive closure and keeps every verifier C ABI
## root reachable: verify, vk_validate, proof_validate, vk_digest, profile_id,
## and codec_version.  It deliberately uses only fixed-size stack buffers and
## no entropy, file, or host I/O APIs.

import rustcrypto/algorithm/groth16_bls12381

proc nim_probe_groth16_bls12381_verifier*(): cint {.
    exportc: "nim_probe_groth16_bls12381_verifier", cdecl.} =
  var verifyingKey: array[Groth16Bls12381VkFixedLen, byte]
  var proof: array[Groth16Bls12381ProofLen, byte]
  var publicInputs: array[1, Groth16Bls12381Fr]
  let profileId = Groth16Bls12381.profileId()
  let codecVersion = Groth16Bls12381.codecVersion()
  let vkValid = Groth16Bls12381.validateVerifyingKey(verifyingKey)
  let proofValid = Groth16Bls12381.validateProof(proof)
  let digest = Groth16Bls12381.vkDigest(verifyingKey)
  let verified = Groth16Bls12381.verify(verifyingKey, proof, publicInputs)
  result = cint(
    profileId + codecVersion + uint32(ord(vkValid)) + uint32(ord(proofValid)) +
      uint32(digest[0]) + uint32(ord(verified))
  )
