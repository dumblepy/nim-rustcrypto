## Raw C ABI declarations for the `scrypt` archive.
## Link registration comes from the manifest-aware resolver.

import ./link

linkRustCryptoArchive("scrypt")

proc scryptRaw*(
    password: ptr uint8,
    passwordLen: csize_t,
    salt: ptr uint8,
    saltLen: csize_t,
    n: csize_t,
    r: csize_t,
    p: csize_t,
    output: ptr uint8,
    outputLen: csize_t,
    derivedLen: csize_t,
  ): cint {.cdecl, importc: "rustcrypto_scrypt".}
