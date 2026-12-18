## Removed API diagnostic for `Groth16Bn254` (removed in rustcrypto 0.4.0).
## This module intentionally contains no FFI, crypto code, or compatibility shim.

{.warning: "Groth16/BN254 was removed in rustcrypto 0.4.0. Use Plonky3Backend[P] (HP-4 Goldilocks external AIR, preferred) or the Groth16Bls12381 verifier v2 API instead; old BN254 proof/VK bytes cannot be reused.".}
{.error: "Groth16/BN254 was removed in rustcrypto 0.4.0. Use Plonky3Backend[P] (HP-4 Goldilocks external AIR, preferred) or the Groth16Bls12381 verifier v2 API instead; old BN254 proof/VK bytes cannot be reused.".}
