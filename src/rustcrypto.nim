when defined(rustcryptoBn254):
  # Independent BN254 opt-in umbrella.  The standalone `bn254` bundle carries
  # only bn254/bn254_field plus the shared field_profile/common archives, so
  # the umbrella exposes the BN254 surface instead of pulling standard
  # algorithm raw bindings that are absent from that bundle.
  import ./rustcrypto/algorithm/bn254
  import ./rustcrypto/algorithm/bn254_field
  import ./rustcrypto/algorithm/common
  import ./rustcrypto/algorithm/field_profile
  import ./rustcrypto/algorithm/plonky3_app
  export bn254
  export bn254_field
  export common
  export field_profile
  export plonky3_app
else:
  import ./rustcrypto/algorithm/ffi
  import ./rustcrypto/algorithm/common
  import ./rustcrypto/algorithm/sha256
  import ./rustcrypto/algorithm/sha3
  import ./rustcrypto/algorithm/hmac
  import ./rustcrypto/algorithm/secp256k1
  import ./rustcrypto/algorithm/schnorr
  import ./rustcrypto/algorithm/p256
  import ./rustcrypto/algorithm/bls
  import ./rustcrypto/algorithm/field_profile
  import ./rustcrypto/algorithm/plonky2
  import ./rustcrypto/algorithm/plonky3_app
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
  export field_profile
  export plonky2
  export plonky3_app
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
# `groth16-bls12381-prover`.
when defined(rustcryptoGroth16Bls12381):
  import ./rustcrypto/algorithm/groth16_bls12381
  export groth16_bls12381
  when defined(rustcryptoGroth16Bls12381Prover) and
      (not defined(wasm32) or defined(rustcryptoWasi)):
    import ./rustcrypto/algorithm/groth16_bls12381_prover
    export groth16_bls12381_prover
