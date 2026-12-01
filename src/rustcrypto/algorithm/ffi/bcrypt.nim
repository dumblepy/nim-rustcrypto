## Raw C ABI declarations for the `bcrypt` archive.
## Link registration comes from the manifest-aware resolver.

import ./link

linkRustCryptoArchive("bcrypt")

proc bcryptHashPasswordRaw*(
    password: ptr uint8,
    passwordLen: csize_t,
    cost: cuint,
    output: ptr uint8,
    outputLen: csize_t,
    writtenLen: ptr csize_t,
  ): cint {.cdecl, importc: "rustcrypto_bcrypt_hash_password".}
proc bcryptVerifyPasswordRaw*(
    password: ptr uint8,
    passwordLen: csize_t,
    hash: ptr uint8,
    hashLen: csize_t,
  ): cint {.cdecl, importc: "rustcrypto_bcrypt_verify_password".}
proc bcryptValidateHashRaw*(
    hash: ptr uint8,
    hashLen: csize_t,
  ): cint {.cdecl, importc: "rustcrypto_bcrypt_validate_hash".}
proc bcryptCostRaw*(
    hash: ptr uint8,
    hashLen: csize_t,
    cost: ptr cuint,
  ): cint {.cdecl, importc: "rustcrypto_bcrypt_cost".}
