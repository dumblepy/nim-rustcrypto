## Raw C ABI declarations for the `poseidon2` archive.
## Link registration comes from the manifest-aware resolver.

when not (defined(rustcryptoBn254FieldOnly) or defined(rustcryptoBn254Legacy)):
  {.error: "BN254 field/hash API is opt-in and not part of the standard bundle; compile with -d:rustcryptoBn254FieldOnly or -d:rustcryptoBn254Legacy and install the matching opt-in bundle via nimble fetchRustFfiBn254FieldOnly or nimble fetchRustFfiBn254Legacy.".}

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
