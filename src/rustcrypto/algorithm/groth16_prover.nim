## Removed API diagnostic for `Groth16Bn254Prover` (removed in rustcrypto 0.4.0).
## This module intentionally contains no FFI, crypto code, or compatibility shim.

{.warning: "Groth16/BN254 proving was removed in rustcrypto 0.4.0. Use Groth16Bls12381Prover v2 for pairing/R1CS proving or Plonky3Backend[P] (HP-4 Goldilocks external AIR, preferred); old BN254 proof/PK/VK bytes cannot be reused.".}
{.error: "Groth16/BN254 proving was removed in rustcrypto 0.4.0. Use Groth16Bls12381Prover v2 for pairing/R1CS proving or Plonky3Backend[P] (HP-4 Goldilocks external AIR, preferred); old BN254 proof/PK/VK bytes cannot be reused.".}
