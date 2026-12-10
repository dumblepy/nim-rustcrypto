## Raw C ABI declarations for the experimental `groth16_bls12381_prover` archive.
##
## Link registration comes from the manifest-aware resolver.  This archive is
## only present in bundles built with `--features groth16-bls12381-prover`.
## Verify-only deployments must not import this module.

import ./link

linkRustCryptoArchive("groth16_bls12381_prover")

type Groth16Bls12381RandomCallback* =
  proc(output: ptr uint8; length: csize_t): cint {.cdecl.}

proc groth16Bls12381ProveRaw*(
    circuit: ptr uint8; circuitLen: csize_t; key: ptr uint8; keyLen: csize_t;
    publicInputs: ptr uint8; publicLen: csize_t; witness: ptr uint8; witnessLen: csize_t;
    random: Groth16Bls12381RandomCallback; output: ptr uint8; outputLen: csize_t
  ): cint {.cdecl, importc: "rustcrypto_groth16_bls12381_prove".}
proc groth16Bls12381SetupRaw*(
    circuit: ptr uint8; circuitLen: csize_t; random: Groth16Bls12381RandomCallback;
    key: ptr uint8; keyCap: csize_t; keyLen: ptr csize_t;
    vk: ptr uint8; vkCap: csize_t; vkLen: ptr csize_t
  ): cint {.cdecl, importc: "rustcrypto_groth16_bls12381_setup".}
proc groth16Bls12381KeyPrepareRaw*(
    circuit: ptr uint8; circuitLen: csize_t;
    key: ptr uint8; keyLen: csize_t;
    handle: ptr uint64
  ): cint {.cdecl, importc: "rustcrypto_groth16_bls12381_key_prepare".}
proc groth16Bls12381KeyReleaseRaw*(handle: uint64): cint {.
  cdecl, importc: "rustcrypto_groth16_bls12381_key_release".}
proc groth16Bls12381ProvePreparedRaw*(
    handle: uint64;
    publicInputs: ptr uint8; publicLen: csize_t;
    witness: ptr uint8; witnessLen: csize_t;
    random: Groth16Bls12381RandomCallback;
    output: ptr uint8; outputLen: csize_t
  ): cint {.cdecl, importc: "rustcrypto_groth16_bls12381_prove_prepared".}
