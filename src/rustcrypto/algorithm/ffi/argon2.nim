## Raw C ABI declarations for the `argon2` archive.
## Link registration comes from the manifest-aware resolver.

import ./link

linkRustCryptoArchive("argon2")

proc argon2idDeriveRaw*(
    password: ptr uint8,
    passwordLen: csize_t,
    salt: ptr uint8,
    saltLen: csize_t,
    mCost: cuint,
    tCost: cuint,
    pCost: cuint,
    output: ptr uint8,
    outputLen: csize_t,
    derivedLen: csize_t,
  ): cint {.cdecl, importc: "rustcrypto_argon2id_derive".}
proc argon2idHashPasswordRaw*(
    password: ptr uint8,
    passwordLen: csize_t,
    salt: ptr uint8,
    saltLen: csize_t,
    mCost: cuint,
    tCost: cuint,
    pCost: cuint,
    hashLen: csize_t,
    output: ptr uint8,
    outputLen: csize_t,
    writtenLen: ptr csize_t,
  ): cint {.cdecl, importc: "rustcrypto_argon2id_hash_password".}
proc argon2idVerifyPasswordRaw*(
    password: ptr uint8,
    passwordLen: csize_t,
    phc: ptr uint8,
    phcLen: csize_t,
  ): cint {.cdecl, importc: "rustcrypto_argon2id_verify_password".}
