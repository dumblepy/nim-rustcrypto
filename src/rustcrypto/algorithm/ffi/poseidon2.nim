## Raw C ABI declarations for the `poseidon2` archive.
## Link registration comes from the manifest-aware resolver.

import ./link

linkRustCryptoArchive("poseidon2")

proc poseidon2Bn254PermuteRaw*(
    state: ptr uint8,
    stateLen: csize_t,
    output: ptr uint8,
    outputLen: csize_t,
  ): cint {.cdecl, importc: "rustcrypto_poseidon2_bn254_permute".}
proc poseidon2Bn254HashRaw*(
    inputs: ptr uint8,
    inputsLen: csize_t,
    inputCount: csize_t,
    output: ptr uint8,
    outputLen: csize_t,
  ): cint {.cdecl, importc: "rustcrypto_poseidon2_bn254_hash".}
