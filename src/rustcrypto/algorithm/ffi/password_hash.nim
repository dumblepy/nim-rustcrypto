## Raw C ABI declarations for the `password_hash` archive.
## Link registration comes from the manifest-aware resolver.

import ./link

linkRustCryptoArchive("password_hash")

proc passwordHashValidateRaw*(
    input: ptr uint8,
    inputLen: csize_t,
  ): cint {.cdecl, importc: "rustcrypto_password_hash_validate".}
proc passwordHashCanonicalizeRaw*(
    input: ptr uint8,
    inputLen: csize_t,
    output: ptr uint8,
    outputLen: csize_t,
    writtenLen: ptr csize_t,
  ): cint {.cdecl, importc: "rustcrypto_password_hash_canonicalize".}
