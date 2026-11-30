## Raw C ABI declarations for the `pbkdf2` archive.
## Link registration comes from the manifest-aware resolver.

import ./link

linkRustCryptoArchive("pbkdf2")

proc pbkdf2HmacSha256Raw*(
    password: ptr uint8,
    passwordLen: csize_t,
    salt: ptr uint8,
    saltLen: csize_t,
    iterations: cuint,
    output: ptr uint8,
    outputLen: csize_t,
    derivedLen: csize_t,
  ): cint {.cdecl, importc: "rustcrypto_pbkdf2_hmac_sha256".}
