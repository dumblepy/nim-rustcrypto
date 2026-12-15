## Raw C ABI declarations for the `bn254_field` archive.
## Link registration comes from the manifest-aware resolver.
##
## This archive owns only the BN254 `Fr` field-only canonical codec.  It must
## not pull in the BN254 curve/G1/G2 or any proof backend.

when not (defined(rustcryptoBn254FieldOnly) or defined(rustcryptoBn254Legacy)):
  {.error: "BN254 field/hash API is opt-in and not part of the standard bundle; compile with -d:rustcryptoBn254FieldOnly or -d:rustcryptoBn254Legacy and install the matching opt-in bundle via nimble fetchRustFfiBn254FieldOnly or nimble fetchRustFfiBn254Legacy.".}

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
