## Raw C ABI declarations for the `field_profile` archive.
## Link registration comes from the manifest-aware resolver.
##
## This archive owns only the field-specific checked canonical codec.  It must
## not pull in BN254, any hash, curve, or proof backend.

import ./link

linkRustCryptoArchive("field_profile")

proc fieldProfileCanonicalLenRaw*(profileId: uint32): csize_t {.
  cdecl, importc: "rustcrypto_field_profile_canonical_len".}
proc fieldProfileValidateRaw*(
    profileId: uint32,
    input: ptr uint8,
    inputLen: csize_t,
  ): cint {.cdecl, importc: "rustcrypto_field_profile_validate".}
