## Raw C ABI declarations for the `sha256` archive.
## Link registration comes from the manifest-aware resolver.

import ./link

linkRustCryptoArchive("sha256")

proc sha256Raw*(
    input: ptr uint8,
    inputLen: csize_t,
    output: ptr uint8,
    outputLen: csize_t,
  ): cint {.cdecl, importc: "rustcrypto_sha256".}
