## Raw C ABI declarations for the `halo2_kzg` archive.
## Link registration comes from the manifest-aware resolver.

when not defined(rustcryptoBn254Legacy):
  {.error: "BN254 legacy curve/proof API is opt-in and not part of the standard bundle; compile with -d:rustcryptoBn254Legacy and install the opt-in bundle via nimble fetchRustFfiBn254Legacy.".}

import ./link

linkRustCryptoArchive("halo2_kzg")

proc halo2KzgBn254VerifyRaw*(
  params: ptr uint8,
  paramsLen: csize_t,
  verifyingKey: ptr uint8,
  verifyingKeyLen: csize_t,
  proof: ptr uint8,
  proofLen: csize_t,
  publicInstances: ptr uint8,
  publicInstancesLen: csize_t,
): cint {.cdecl, importc: "rustcrypto_halo2_kzg_bn254_verify".}
proc halo2KzgBn254ParamsValidateRaw*(
  params: ptr uint8,
  paramsLen: csize_t,
): cint {.cdecl, importc: "rustcrypto_halo2_kzg_bn254_params_validate".}
proc halo2KzgBn254VkValidateRaw*(
  verifyingKey: ptr uint8,
  verifyingKeyLen: csize_t,
): cint {.cdecl, importc: "rustcrypto_halo2_kzg_bn254_vk_validate".}
proc halo2KzgBn254InstancesValidateRaw*(
  publicInstances: ptr uint8,
  publicInstancesLen: csize_t,
): cint {.cdecl, importc: "rustcrypto_halo2_kzg_bn254_instances_validate".}
