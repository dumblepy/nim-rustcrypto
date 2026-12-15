## Raw C ABI declarations for the `groth16_prover` archive.
## Link registration comes from the manifest-aware resolver.

when not defined(rustcryptoBn254Legacy):
  {.error: "BN254 legacy curve/proof API is opt-in and not part of the standard bundle; compile with -d:rustcryptoBn254Legacy and install the opt-in bundle via nimble fetchRustFfiBn254Legacy.".}

import ./link

linkRustCryptoArchive("groth16_prover")

type Groth16RandomCallback* = proc(output: ptr uint8; length: csize_t): cint {.cdecl.}

proc groth16Bn254ProveRaw*(
    circuit: ptr uint8; circuitLen: csize_t; key: ptr uint8; keyLen: csize_t;
    publicInputs: ptr uint8; publicLen: csize_t; witness: ptr uint8; witnessLen: csize_t;
    random: Groth16RandomCallback; output: ptr uint8; outputLen: csize_t
  ): cint {.cdecl, importc: "rustcrypto_groth16_bn254_prove".}
proc groth16Bn254SetupRaw*(
    circuit: ptr uint8; circuitLen: csize_t; random: Groth16RandomCallback;
    key: ptr uint8; keyCap: csize_t; keyLen: ptr csize_t;
    vk: ptr uint8; vkCap: csize_t; vkLen: ptr csize_t
  ): cint {.cdecl, importc: "rustcrypto_groth16_bn254_setup".}
