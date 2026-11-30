## Raw C ABI declarations for the `hmac` archive.
## Link registration comes from the manifest-aware resolver.

import ./link

linkRustCryptoArchive("hmac")

proc hmacSha256Raw*(
    key: ptr uint8,
    keyLen: csize_t,
    message: ptr uint8,
    messageLen: csize_t,
    output: ptr uint8,
    outputLen: csize_t,
  ): cint {.cdecl, importc: "rustcrypto_hmac_sha256".}
