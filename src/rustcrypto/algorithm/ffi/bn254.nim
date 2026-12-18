## Raw C ABI declarations for the `bn254` archive.
## Link registration comes from the manifest-aware resolver.

when not defined(rustcryptoBn254):
  {.error: "BN254 curve API is opt-in and not part of the standard bundle; compile with -d:rustcryptoBn254 and install the independent bn254 bundle via nimble fetchRustFfiBn254.".}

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
