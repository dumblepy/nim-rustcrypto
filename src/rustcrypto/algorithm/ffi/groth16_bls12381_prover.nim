## Raw C ABI declarations for the canonical experimental
## `groth16_bls12381_prover` archive (`RCCIRB2` / `RCG16B2K`).
##
## Link registration comes from the manifest-aware resolver. This archive is
## only present in bundles built with `--features groth16-bls12381-prover`.
## Verify-only deployments must not import this module.
##
## The symbol names are the canonical, version-suffix-free C ABI. The deleted
## `_v2_*` / `_key_*` / `_prove_prepared` roots do not exist. The
## `_prepare` / `_prepared_prove` / `_prepared_release` / `_prepared_count` /
## `_prepared_bytes` / `_prepared_clear` roots are the v2-only prepared-key
## API, not the deleted revision-1 handle ABI.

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

# v2-only prepared-key C ABI. These parse an `RCG16B2K` envelope once and
# reuse it behind a non-zero opaque handle. Handle 0 is never valid.
proc groth16Bls12381PrepareRaw*(
    circuit: ptr uint8; circuitLen: csize_t;
    key: ptr uint8; keyLen: csize_t;
    handleOut: ptr uint64
  ): cint {.cdecl, importc: "rustcrypto_groth16_bls12381_prepare".}
proc groth16Bls12381PreparedProveRaw*(
    handle: uint64;
    circuit: ptr uint8; circuitLen: csize_t;
    publicInputs: ptr uint8; publicLen: csize_t;
    witness: ptr uint8; witnessLen: csize_t;
    random: Groth16Bls12381RandomCallback; output: ptr uint8; outputLen: csize_t
  ): cint {.cdecl, importc: "rustcrypto_groth16_bls12381_prepared_prove".}
proc groth16Bls12381PreparedReleaseRaw*(
    handle: uint64
  ): cint {.cdecl, importc: "rustcrypto_groth16_bls12381_prepared_release".}
proc groth16Bls12381PreparedCountRaw*(): csize_t {.
  cdecl, importc: "rustcrypto_groth16_bls12381_prepared_count".}
proc groth16Bls12381PreparedBytesRaw*(): csize_t {.
  cdecl, importc: "rustcrypto_groth16_bls12381_prepared_bytes".}
proc groth16Bls12381PreparedClearRaw*(): cint {.
  cdecl, importc: "rustcrypto_groth16_bls12381_prepared_clear".}
