## Raw C ABI declarations for the `bn254` archive.
## Link registration comes from the manifest-aware resolver.

when not defined(rustcryptoBn254Legacy):
  {.error: "BN254 legacy curve/proof API is opt-in and not part of the standard bundle; compile with -d:rustcryptoBn254Legacy and install the opt-in bundle via nimble fetchRustFfiBn254Legacy.".}

import ./link

linkRustCryptoArchive("bn254")

proc bn254FrValidateRaw*(
    input: ptr uint8,
    inputLen: csize_t,
  ): cint {.cdecl, importc: "rustcrypto_bn254_fr_validate".}
proc bn254G1ValidateRaw*(
    point: ptr uint8,
    pointLen: csize_t,
  ): cint {.cdecl, importc: "rustcrypto_bn254_g1_validate".}
proc bn254G2ValidateRaw*(
    point: ptr uint8,
    pointLen: csize_t,
  ): cint {.cdecl, importc: "rustcrypto_bn254_g2_validate".}
