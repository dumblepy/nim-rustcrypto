#[cfg(all(
    any(
        feature = "lean-sphincs",
        feature = "lean-xmss",
        feature = "lean-vm"
    ),
    target_arch = "wasm32"
))]
compile_error!(
    "leanSPHINCS/leanXMSS/leanVM are native-only in this release; \
     build wasm without the lean features"
);

#[cfg(feature = "bulletproofs-r1cs-poc")]
pub mod bulletproofs_r1cs;
#[cfg(feature = "bulletproofs-r1cs-poc")]
mod bulletproofs_r1cs_ffi;
#[cfg(feature = "full")]
mod hpke;
mod aead_common;
#[cfg(feature = "full")]
mod aes_gcm;
#[cfg(feature = "full")]
mod aes_gcm_siv;
#[cfg(feature = "full")]
mod argon2;
#[cfg(all(feature = "full", not(all(target_arch = "wasm32", target_os = "unknown"))))]
mod bcrypt;
#[cfg(all(feature = "full", target_arch = "wasm32", target_os = "unknown"))]
mod bcrypt_wasm;
#[cfg(feature = "full")]
mod bls;
#[cfg(feature = "full")]
mod blake2;
#[cfg(feature = "bn254")]
mod bn254;
#[cfg(feature = "bn254")]
mod bn254_field;
#[cfg(feature = "full")]
mod chacha20poly1305;
#[cfg(feature = "full")]
mod ed25519;
// Experimental Groth16/BLS12-381 profile. These modules are deliberately not
// behind `full`: a verify-only build must compile from `minimal` plus
// `groth16-bls12381` and must not pull any legacy BN254 module.
#[cfg(feature = "groth16-bls12381")]
pub mod groth16_bls12381;
#[cfg(feature = "groth16-bls12381")]
mod groth16_bls12381_codec;
#[cfg(feature = "groth16-bls12381-prover")]
mod groth16_bls12381_rng;
#[cfg(feature = "groth16-bls12381-prover")]
pub mod groth16_circuit;
#[cfg(feature = "groth16-bls12381-prover")]
pub mod groth16_bls12381_prover;
// Experimental hash core for the pinned Neptune / Filecoin Poseidon profile.
// Prover-side only and deliberately not part of `full`; it adds no C ABI
// symbols. It is part of the canonical `RCCIRB2` prover surface.
#[cfg(feature = "groth16-bls12381-prover")]
pub mod groth16_bls12381_hash;
// Field-specific checked canonical codec. Always compiled and independent of
// any curve/proof backend, including `full`.
pub mod field_profile;
mod hash;
#[cfg(feature = "full")]
mod hkdf;
#[cfg(feature = "full")]
mod hmac;
#[cfg(feature = "full")]
mod oid;
#[cfg(feature = "plonky3")]
pub mod plonky3;
// Independent Zakura/Pasta transparent ZKP namespace.  Opt-in only.
#[cfg(feature = "zakura")]
pub mod zakura;
#[cfg(feature = "full")]
mod plonky2;
#[cfg(feature = "full")]
mod p256;
#[cfg(feature = "full")]
mod p384;
#[cfg(feature = "full")]
mod password_hash;
#[cfg(feature = "full")]
mod pbkdf2;
#[cfg(feature = "full")]
mod rsa;
#[cfg(feature = "full")]
mod schnorr;
#[cfg(feature = "full")]
mod scrypt;
#[cfg(feature = "full")]
mod secp256k1;
#[cfg(feature = "full")]
mod x509;

// leanEthereum/leanVM post-quantum surface. Native-only: the pinned upstream
// crates and the aggregation prover are not part of the wasm release matrix.
#[cfg(all(feature = "lean-sphincs", not(target_arch = "wasm32")))]
pub mod lean_sphincs;
#[cfg(all(feature = "lean-xmss", not(target_arch = "wasm32")))]
pub mod lean_xmss;
#[cfg(all(feature = "lean-vm", not(target_arch = "wasm32")))]
pub mod lean_vm;

#[cfg(all(feature = "full", target_arch = "wasm32", target_os = "unknown"))]
#[allow(unused_imports)]
pub(crate) use bcrypt_wasm as bcrypt;

mod status;
pub use status::*;

pub const SHA256_DIGEST_LEN: usize = 32;
pub const HMAC_SHA256_MAC_LEN: usize = 32;
pub const HKDF_SHA256_PRK_LEN: usize = SHA256_DIGEST_LEN;
pub const HKDF_SHA256_MAX_OKM_LEN: usize = SHA256_DIGEST_LEN * 255;
pub const CHACHA20POLY1305_KEY_LEN: usize = 32;
pub const CHACHA20POLY1305_NONCE_LEN: usize = 12;
pub const CHACHA20POLY1305_TAG_LEN: usize = 16;
pub const AES256GCM_KEY_LEN: usize = 32;
pub const AES256GCM_NONCE_LEN: usize = 12;
pub const AES256GCM_TAG_LEN: usize = 16;
pub const AES256GCMSIV_KEY_LEN: usize = 32;
pub const AES256GCMSIV_NONCE_LEN: usize = 12;
pub const AES256GCMSIV_TAG_LEN: usize = 16;
pub const BLAKE2B_512_DIGEST_LEN: usize = 64;
pub const BLAKE2S_256_DIGEST_LEN: usize = 32;
pub const SHA3_256_DIGEST_LEN: usize = 32;
pub const KECCAK_256_DIGEST_LEN: usize = 32;
pub const SECP256K1_SECRET_KEY_LEN: usize = 32;
pub const SECP256K1_PUBLIC_KEY_COMPRESSED_LEN: usize = 33;
pub const SECP256K1_PUBLIC_KEY_UNCOMPRESSED_LEN: usize = 65;
pub const SECP256K1_SIGNATURE_LEN: usize = 64;
pub const SECP256K1_SIGNATURE_DER_MAX_LEN: usize = 72;
pub const SECP256K1_MESSAGE_DIGEST_LEN: usize = 32;
pub const SECP256K1_SCHNORR_PUBLIC_KEY_LEN: usize = 32;
pub const SECP256K1_SCHNORR_SIGNATURE_LEN: usize = 64;
pub const P256_SECRET_KEY_LEN: usize = 32;
pub const P256_PUBLIC_KEY_COMPRESSED_LEN: usize = 33;
pub const P256_PUBLIC_KEY_UNCOMPRESSED_LEN: usize = 65;
pub const P256_SIGNATURE_LEN: usize = 64;
pub const P256_MESSAGE_DIGEST_LEN: usize = 32;
pub const P256_PRIVATE_KEY_DER_MAX_LEN: usize = 256;
pub const P256_PUBLIC_KEY_DER_MAX_LEN: usize = 128;
pub const P256_PRIVATE_KEY_PEM_MAX_LEN: usize = 512;
pub const P256_PUBLIC_KEY_PEM_MAX_LEN: usize = 256;
pub const P384_SECRET_KEY_LEN: usize = 48;
pub const P384_PUBLIC_KEY_COMPRESSED_LEN: usize = 49;
pub const P384_PUBLIC_KEY_UNCOMPRESSED_LEN: usize = 97;
pub const P384_SIGNATURE_LEN: usize = 96;
pub const P384_MESSAGE_DIGEST_LEN: usize = 48;
pub const P384_PRIVATE_KEY_DER_MAX_LEN: usize = 256;
pub const P384_PUBLIC_KEY_DER_MAX_LEN: usize = 160;
pub const P384_PRIVATE_KEY_PEM_MAX_LEN: usize = 512;
pub const P384_PUBLIC_KEY_PEM_MAX_LEN: usize = 320;
pub const X509_CERT_DER_MAX_LEN: usize = 8192;
pub const X509_CERT_PEM_MAX_LEN: usize = 11000;
pub const RSA_PRIVATE_KEY_DER_MAX_LEN: usize = 4096;
pub const RSA_PUBLIC_KEY_DER_MAX_LEN: usize = 2048;
pub const RSA_SIGNATURE_LEN_MIN: usize = 1;
pub const RSA_SIGNATURE_DER_MAX_LEN: usize = 4096;
pub const RSA_OAEP_MAX_PLAINTEXT_LEN: usize = 4096;
pub const RSA_OAEP_MAX_CIPHERTEXT_LEN: usize = 4096;
pub const RSA_PKCS1V15_MAX_PLAINTEXT_LEN: usize = 4096;
pub const RSA_PKCS1V15_MAX_CIPHERTEXT_LEN: usize = 4096;
pub const ED25519_PRIVATE_KEY_LEN: usize = 32;
pub const ED25519_PUBLIC_KEY_LEN: usize = 32;
pub const ED25519_SIGNATURE_LEN: usize = 64;
pub const ED25519_PRIVATE_KEY_DER_MAX_LEN: usize = 48;
pub const ED25519_PUBLIC_KEY_DER_MAX_LEN: usize = 44;
pub const ED25519_PRIVATE_KEY_PEM_MAX_LEN: usize = 119;
pub const ED25519_PUBLIC_KEY_PEM_MAX_LEN: usize = 113;
#[cfg(feature = "lean-sphincs")]
pub const LEAN_SPHINCS_SEED_LEN: usize = 32;
#[cfg(feature = "lean-sphincs")]
pub const LEAN_SPHINCS_PUBLIC_KEY_LEN: usize = 32;
#[cfg(feature = "lean-sphincs")]
pub const LEAN_SPHINCS_MESSAGE_LEN: usize = 32;
#[cfg(feature = "lean-sphincs")]
pub const LEAN_SPHINCS_SIGNATURE_LEN: usize = 7740;
#[cfg(feature = "lean-xmss")]
pub const LEAN_XMSS_SEED_LEN: usize = 32;
#[cfg(feature = "lean-xmss")]
pub const LEAN_XMSS_PUBLIC_KEY_LEN: usize = 32;
#[cfg(feature = "lean-xmss")]
pub const LEAN_XMSS_MESSAGE_LEN: usize = 32;
#[cfg(feature = "lean-xmss")]
pub const LEAN_XMSS_SIGNATURE_LEN: usize = 2404;
#[cfg(feature = "lean-xmss")]
pub const LEAN_XMSS_LOG_LIFETIME: usize = 32;
#[cfg(feature = "lean-vm")]
pub const LEAN_VM_MAX_CHILDREN: usize = 16;
#[cfg(feature = "lean-vm")]
pub const LEAN_VM_MAX_PROOF_LEN: usize = 64 * 1024 * 1024;
#[cfg(feature = "lean-vm")]
pub const LEAN_VM_MAX_CLAIMS: usize = 1 << 20;
pub const ARGON2ID_MIN_HASH_LEN: usize = 4;
pub const ARGON2ID_MAX_HASH_LEN: usize = u32::MAX as usize;
pub const BCRYPT_HASH_LEN: usize = 60;
pub const BCRYPT_MIN_COST: u32 = 4;
pub const BCRYPT_MAX_COST: u32 = 31;
pub const BCRYPT_DEFAULT_COST: u32 = 12;
pub const BCRYPT_MAX_PASSWORD_LEN: usize = 71;
#[cfg(feature = "full")]
pub const BLS12_381_SCALAR_LEN: usize = bls::BLS12_381_SCALAR_LEN;
#[cfg(feature = "full")]
pub const BLS12_381_G1_COMPRESSED_LEN: usize = bls::BLS12_381_G1_COMPRESSED_LEN;
#[cfg(feature = "full")]
pub const BLS12_381_G1_UNCOMPRESSED_LEN: usize = bls::BLS12_381_G1_UNCOMPRESSED_LEN;
#[cfg(feature = "full")]
pub const BLS12_381_G2_COMPRESSED_LEN: usize = bls::BLS12_381_G2_COMPRESSED_LEN;
#[cfg(feature = "full")]
pub const BLS12_381_G2_UNCOMPRESSED_LEN: usize = bls::BLS12_381_G2_UNCOMPRESSED_LEN;
#[cfg(feature = "bn254")]
pub const BN254_FR_LEN: usize = bn254_field::BN254_FR_LEN;
#[cfg(feature = "bn254")]
pub const BN254_G1_LEN: usize = bn254::BN254_G1_LEN;
#[cfg(feature = "bn254")]
pub const BN254_G2_LEN: usize = bn254::BN254_G2_LEN;
#[cfg(feature = "groth16-bls12381")]
pub const GROTH16_BLS12381_PROFILE_ID: u32 = groth16_bls12381::PROFILE_ID;
#[cfg(feature = "groth16-bls12381")]
pub const GROTH16_BLS12381_CODEC_VERSION: u32 = groth16_bls12381::CODEC_VERSION;
#[cfg(feature = "groth16-bls12381")]
pub const GROTH16_BLS12381_PROOF_LEN: usize = groth16_bls12381::PROOF_LEN;
#[cfg(feature = "groth16-bls12381")]
pub const GROTH16_BLS12381_MAX_IC_LEN: usize = groth16_bls12381::MAX_IC_LEN;
#[cfg(feature = "groth16-bls12381")]
pub const GROTH16_BLS12381_MAX_PUBLIC_INPUTS: usize = groth16_bls12381::MAX_PUBLIC_INPUTS;
#[cfg(feature = "groth16-bls12381")]
pub const GROTH16_BLS12381_VK_MAX_LEN: usize = groth16_bls12381::VK_MAX_LEN;
#[cfg(feature = "full")]
pub const PLONKY2_MAX_BLOB_LEN: usize = plonky2::PLONKY2_MAX_BLOB_LEN;
