import ./rustcrypto/algorithm/ffi
import ./rustcrypto/algorithm/common
import ./rustcrypto/algorithm/sha256
import ./rustcrypto/algorithm/sha3
import ./rustcrypto/algorithm/hmac
import ./rustcrypto/algorithm/secp256k1
import ./rustcrypto/algorithm/schnorr
import ./rustcrypto/algorithm/p256
import ./rustcrypto/algorithm/bls
import ./rustcrypto/algorithm/bn254
import ./rustcrypto/algorithm/field_profile
import ./rustcrypto/algorithm/poseidon
import ./rustcrypto/algorithm/poseidon2
import ./rustcrypto/algorithm/groth16
when not defined(wasm32):
  import ./rustcrypto/algorithm/groth16_prover
import ./rustcrypto/algorithm/plonk
import ./rustcrypto/algorithm/plonky2
import ./rustcrypto/algorithm/plonky3_app
import ./rustcrypto/algorithm/halo2
import ./rustcrypto/algorithm/halo2_ipa
import ./rustcrypto/algorithm/ed25519
import ./rustcrypto/algorithm/rsa
import ./rustcrypto/algorithm/bcrypt
import ./rustcrypto/bitcoin
import ./rustcrypto/lightning
import ./rustcrypto/ethereum
import ./rustcrypto/jwt

export ffi
export common
export sha256
export sha3
export hmac
export secp256k1
export schnorr
export p256
export bls
export bn254
export field_profile
export poseidon
export poseidon2
export groth16
when not defined(wasm32):
  export groth16_prover
export plonk
export plonky2
export plonky3_app
export halo2
export halo2_ipa
export ed25519
export rsa
export bcrypt
export bitcoin
export lightning
export ethereum
export jwt

import ./rustcrypto/algorithm/hpke
export hpke

# Post-quantum leanEthereum surface is opt-in.  Importing the scheme module
# directly also works; this define only adds it to the umbrella.
when defined(rustcryptoLean):
  import ./rustcrypto/algorithm/lean_sphincs
  import ./rustcrypto/algorithm/lean_xmss
  import ./rustcrypto/algorithm/lean_vm
  export lean_sphincs
  export lean_xmss
  export lean_vm

when defined(rustcryptoBulletproofsR1csPoc):
  import ./rustcrypto/algorithm/bulletproofs_r1cs
  export bulletproofs_r1cs

# Independent Zakura/Pasta transparent ZKP namespace.  Opt-in: it needs the
# separately built `zakura` archive (`--features full,zakura`).
when defined(rustcryptoZakura):
  import ./rustcrypto/algorithm/zakura
  export zakura

# Experimental Groth16/BLS12-381 profile. opt-in: it needs the separately built
# `groth16_bls12381` archive; the prover half additionally needs
# `groth16-bls12381-prover`. The legacy BN254 API stays separate and deprecated.
when defined(rustcryptoGroth16Bls12381):
  import ./rustcrypto/algorithm/groth16_bls12381
  export groth16_bls12381
  when defined(rustcryptoGroth16Bls12381Prover) and not defined(wasm32):
    import ./rustcrypto/algorithm/groth16_bls12381_prover
    export groth16_bls12381_prover
  # Experimental revision-2 `RCCIRB2` Poseidon/Merkle32 prover. It requires the
  # separate `groth16-bls12381-hash` build and an explicit opt-in define so a
  # v1-only prover bundle does not get unresolved v2 symbols.
  when defined(rustcryptoGroth16Bls12381ProverV2) and not defined(wasm32):
    import ./rustcrypto/algorithm/groth16_bls12381_prover_v2
    export groth16_bls12381_prover_v2
