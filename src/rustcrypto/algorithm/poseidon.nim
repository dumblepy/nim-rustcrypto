## Removed API diagnostic for `PoseidonBn254` (removed in rustcrypto 0.4.0).
## This module intentionally contains no FFI, crypto code, or compatibility shim.

{.warning: "Poseidon/BN254 was removed in rustcrypto 0.4.0. Use Plonky3Backend[P].sponge/merkle or application hash profiles (HP-4 Goldilocks Poseidon2, preferred), or Zakura.poseidonPreimageDigest (HP-3 Pasta Poseidon) instead; digests cannot be converted.".}
{.error: "Poseidon/BN254 was removed in rustcrypto 0.4.0. Use Plonky3Backend[P].sponge/merkle or application hash profiles (HP-4 Goldilocks Poseidon2, preferred), or Zakura.poseidonPreimageDigest (HP-3 Pasta Poseidon) instead; digests cannot be converted.".}
