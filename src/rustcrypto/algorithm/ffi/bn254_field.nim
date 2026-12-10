## Raw C ABI declarations for the `bn254_field` archive.
## Link registration comes from the manifest-aware resolver.
##
## This archive owns only the BN254 `Fr` field-only canonical codec.  It must
## not pull in the BN254 curve/G1/G2 or any proof backend.

import ./link

linkRustCryptoArchive("bn254_field")

proc bn254FieldFrValidateRaw*(
    input: ptr uint8,
    inputLen: csize_t,
  ): cint {.cdecl, importc: "rustcrypto_bn254_field_fr_validate".}
proc bn254FieldProfileIdRaw*(): uint32 {.
  cdecl, importc: "rustcrypto_bn254_field_profile_id".}
proc bn254FieldCodecVersionRaw*(): uint32 {.
  cdecl, importc: "rustcrypto_bn254_field_codec_version".}
