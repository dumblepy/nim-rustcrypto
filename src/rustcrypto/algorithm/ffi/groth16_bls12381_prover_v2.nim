## Raw C ABI declarations for the experimental `RCCIRB2` revision-2
## Groth16 / BLS12-381 prover.
##
## Link registration comes from the manifest-aware resolver. The v2 symbols
## live in the same optional `groth16_bls12381_prover` archive as revision 1 and
## are only present when the bundle was built with the
## `groth16-bls12381-hash` feature. Verify-only deployments must not import this
## module.
##
## Verification deliberately reuses the existing profile-v1
## `rustcrypto_groth16_bls12381_verify` C ABI: revision 2 keeps the `RCG16B1P` /
## `RCG16B1V` wire formats and only changes the proving-key envelope and the
## circuit IR revision.

import ./link
import ./groth16_bls12381_prover as revision1

linkRustCryptoArchive("groth16_bls12381_prover")

## Same callback contract and type as the revision-1 prover.
type Groth16Bls12381RandomCallback* =
  revision1.Groth16Bls12381RandomCallback

proc groth16Bls12381V2ProveRaw*(
    circuit: ptr uint8; circuitLen: csize_t; key: ptr uint8; keyLen: csize_t;
    publicInputs: ptr uint8; publicLen: csize_t; witness: ptr uint8; witnessLen: csize_t;
    random: Groth16Bls12381RandomCallback; output: ptr uint8; outputLen: csize_t
  ): cint {.cdecl, importc: "rustcrypto_groth16_bls12381_v2_prove".}
proc groth16Bls12381V2SetupRaw*(
    circuit: ptr uint8; circuitLen: csize_t; random: Groth16Bls12381RandomCallback;
    key: ptr uint8; keyCap: csize_t; keyLen: ptr csize_t;
    vk: ptr uint8; vkCap: csize_t; vkLen: ptr csize_t
  ): cint {.cdecl, importc: "rustcrypto_groth16_bls12381_v2_setup".}
