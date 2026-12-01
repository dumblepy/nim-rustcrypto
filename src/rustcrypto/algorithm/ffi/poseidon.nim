## Raw C ABI declarations for the `poseidon` archive.
## Link registration comes from the manifest-aware resolver.

import ./link

linkRustCryptoArchive("poseidon")

proc poseidonBn254HashRaw*(
    inputs: ptr uint8,
    inputsLen: csize_t,
    inputCount: csize_t,
    output: ptr uint8,
    outputLen: csize_t,
  ): cint {.cdecl, importc: "rustcrypto_poseidon_bn254_hash".}
