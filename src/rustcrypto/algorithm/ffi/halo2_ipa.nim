## Raw C ABI declarations for the `halo2_ipa` archive.
## Link registration comes from the manifest-aware resolver.

when not defined(rustcryptoBn254Legacy):
  {.error: "BN254 legacy curve/proof API is opt-in and not part of the standard bundle; compile with -d:rustcryptoBn254Legacy and install the opt-in bundle via nimble fetchRustFfiBn254Legacy.".}

import ./link

linkRustCryptoArchive("halo2_ipa")

proc halo2IpaBn254PrepareRaw*(
    circuitId: uint32,
    k: uint32,
    vk: ptr uint8,
    vkCap: csize_t,
    vkLen: ptr csize_t,
    pk: ptr uint8,
    pkCap: csize_t,
    pkLen: ptr csize_t,
  ): cint {.cdecl, importc: "rustcrypto_halo2_ipa_bn254_prepare".}
proc halo2IpaBn254ProveRaw*(
    pk: ptr uint8,
    pkLen: csize_t,
    witness: ptr uint8,
    witnessLen: csize_t,
    instances: ptr uint8,
    instancesLen: csize_t,
    proof: ptr uint8,
    proofCap: csize_t,
    proofLen: ptr csize_t,
  ): cint {.cdecl, importc: "rustcrypto_halo2_ipa_bn254_prove".}
proc halo2IpaBn254VerifyRaw*(
    verifyingKey: ptr uint8,
    verifyingKeyLen: csize_t,
    proof: ptr uint8,
    proofLen: csize_t,
    publicInstances: ptr uint8,
    publicInstancesLen: csize_t,
  ): cint {.cdecl, importc: "rustcrypto_halo2_ipa_bn254_verify".}
proc halo2IpaBn254VerifyPinnedRaw*(
    verifyingKey: ptr uint8,
    verifyingKeyLen: csize_t,
    verifyingKeySha256: ptr uint8,
    verifyingKeySha256Len: csize_t,
    proof: ptr uint8,
    proofLen: csize_t,
    publicInstances: ptr uint8,
    publicInstancesLen: csize_t,
  ): cint {.cdecl, importc: "rustcrypto_halo2_ipa_bn254_verify_pinned".}
proc halo2IpaBn254VkValidatePinnedRaw*(
    verifyingKey: ptr uint8,
    verifyingKeyLen: csize_t,
    verifyingKeySha256: ptr uint8,
    verifyingKeySha256Len: csize_t,
  ): cint {.cdecl, importc: "rustcrypto_halo2_ipa_bn254_vk_validate_pinned".}
proc halo2IpaBn254VkValidateRaw*(
    verifyingKey: ptr uint8,
    verifyingKeyLen: csize_t,
  ): cint {.cdecl, importc: "rustcrypto_halo2_ipa_bn254_vk_validate".}
proc halo2IpaBn254PkValidateRaw*(
    provingKey: ptr uint8,
    provingKeyLen: csize_t,
  ): cint {.cdecl, importc: "rustcrypto_halo2_ipa_bn254_pk_validate".}
proc halo2IpaBn254ProofValidateRaw*(
    proof: ptr uint8,
    proofLen: csize_t,
  ): cint {.cdecl, importc: "rustcrypto_halo2_ipa_bn254_proof_validate".}
proc halo2IpaBn254InstancesValidateRaw*(
    publicInstances: ptr uint8,
    publicInstancesLen: csize_t,
  ): cint {.cdecl, importc: "rustcrypto_halo2_ipa_bn254_instances_validate".}
