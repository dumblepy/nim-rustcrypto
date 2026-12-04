## Low-level C ABI facade.
##
## The declarations and archive registration now live in `ffi/<algorithm>.nim`
## modules.  This file is kept as the compatibility umbrella: importing it
## re-exports every raw declaration and registers every algorithm archive.
## New code should import `ffi/types` plus only the raw modules it calls so the
## linker closure stays minimal.

import ./ffi/types
import ./ffi/aes_gcm
import ./ffi/aes_gcm_siv
import ./ffi/argon2
import ./ffi/bcrypt
import ./ffi/blake2
import ./ffi/bls
import ./ffi/bn254
import ./ffi/chacha20poly1305
import ./ffi/ed25519
import ./ffi/groth16
import ./ffi/groth16_prover
import ./ffi/halo2_ipa
import ./ffi/halo2_kzg
import ./ffi/hkdf
import ./ffi/hmac
import ./ffi/hpke
import ./ffi/p256
import ./ffi/p384
import ./ffi/password_hash
import ./ffi/pbkdf2
import ./ffi/plonk_bn254
import ./ffi/plonky2
# Fixed v1 Plonky3 raw ABI is legacy-only; generic application users import
# the application-specific raw module they link.
when defined(rustcryptoPlonky3Legacy):
  import ./ffi/plonky3
import ./ffi/poseidon
import ./ffi/poseidon2
import ./ffi/rsa
import ./ffi/schnorr
import ./ffi/scrypt
import ./ffi/secp256k1
import ./ffi/sha256
import ./ffi/sha3
import ./ffi/x509

when defined(rustcryptoLean):
  import ./ffi/lean_sphincs
  import ./ffi/lean_xmss
  import ./ffi/lean_vm

export types
export aes_gcm
export aes_gcm_siv
export argon2
export bcrypt
export blake2
export bls
export bn254
export chacha20poly1305
export ed25519
export groth16
export groth16_prover
export halo2_ipa
export halo2_kzg
export hkdf
export hmac
export hpke
export p256
export p384
export password_hash
export pbkdf2
export plonk_bn254
export plonky2
when defined(rustcryptoPlonky3Legacy):
  export plonky3
export poseidon
export poseidon2
export rsa
export schnorr
export scrypt
export secp256k1
export sha256
export sha3
export x509

when defined(rustcryptoLean):
  export lean_sphincs
  export lean_xmss
  export lean_vm

when defined(rustcryptoBulletproofsR1csPoc):
  import ./ffi/bulletproofs_r1cs
  export bulletproofs_r1cs
