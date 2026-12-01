## Raw C ABI declarations for the `blake2` archive.
## Link registration comes from the manifest-aware resolver.

import ./link

linkRustCryptoArchive("blake2")

proc blake2b512Raw*(
    input: ptr uint8,
    inputLen: csize_t,
    output: ptr uint8,
    outputLen: csize_t,
  ): cint {.cdecl, importc: "rustcrypto_blake2b_512".}
proc blake2s256Raw*(
    input: ptr uint8,
    inputLen: csize_t,
    output: ptr uint8,
    outputLen: csize_t,
  ): cint {.cdecl, importc: "rustcrypto_blake2s_256".}
