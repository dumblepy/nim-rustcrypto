## Removed API diagnostic for `PlonkBn254` (removed in rustcrypto 0.4.0).
## This module intentionally contains no FFI, crypto code, or compatibility shim.

{.warning: "PLONK/BN254 (genshi KZG) was removed in rustcrypto 0.4.0. Use Plonky3Backend[P] (HP-4 Goldilocks external AIR) or the Zakura ApprovedCircuit with pinned VK/params (HP-3 Pasta IPA) instead; genshi/KZG wire formats are incompatible.".}
{.error: "PLONK/BN254 (genshi KZG) was removed in rustcrypto 0.4.0. Use Plonky3Backend[P] (HP-4 Goldilocks external AIR) or the Zakura ApprovedCircuit with pinned VK/params (HP-3 Pasta IPA) instead; genshi/KZG wire formats are incompatible.".}
