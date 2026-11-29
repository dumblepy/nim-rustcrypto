#[cfg(feature = "bulletproofs-r1cs-poc")]
pub mod bulletproofs_r1cs;
#[cfg(feature = "bulletproofs-r1cs-poc")]
mod bulletproofs_r1cs_ffi;
mod hpke;
mod aead_common;
mod aes_gcm;
mod aes_gcm_siv;
mod argon2;
#[cfg(not(target_arch = "wasm32"))]
mod bcrypt;
#[cfg(target_arch = "wasm32")]
mod bcrypt_wasm;
mod bls;
mod blake2;
mod bn254;
mod chacha20poly1305;
mod ed25519;
mod groth16;
pub mod groth16_prover;
pub mod groth16_prover_ffi;
// Public (hidden) so the native/WASI fixture smoke example can call the same
// C ABI entry points that the Nim wrapper links against.
#[doc(hidden)]
pub mod halo2;
pub mod halo2_ipa;
pub mod halo2_ipa_params;
pub mod halo2_ipa_registry;
pub mod halo2_range_lookup;
mod hash;
mod hkdf;
mod hmac;
mod oid;
mod plonk_bn254;
mod plonky2;
mod poseidon;
pub mod poseidon2;
pub mod poseidon2_chip;
pub mod poseidon2_gadget;
pub mod poseidon2_halo2;
pub mod poseidon1_halo2;

/// Helpers for producing deterministic test fixtures (not part of the C ABI).
#[doc(hidden)]
pub mod fixture;
mod p256;
mod p384;
mod password_hash;
mod pbkdf2;
mod rsa;
mod schnorr;
mod scrypt;
mod secp256k1;
mod x509;

#[cfg(target_arch = "wasm32")]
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
pub const ARGON2ID_MIN_HASH_LEN: usize = 4;
pub const ARGON2ID_MAX_HASH_LEN: usize = u32::MAX as usize;
pub const BCRYPT_HASH_LEN: usize = 60;
pub const BCRYPT_MIN_COST: u32 = 4;
pub const BCRYPT_MAX_COST: u32 = 31;
pub const BCRYPT_DEFAULT_COST: u32 = 12;
pub const BCRYPT_MAX_PASSWORD_LEN: usize = 71;
pub const BLS12_381_SCALAR_LEN: usize = bls::BLS12_381_SCALAR_LEN;
pub const BLS12_381_G1_COMPRESSED_LEN: usize = bls::BLS12_381_G1_COMPRESSED_LEN;
pub const BLS12_381_G1_UNCOMPRESSED_LEN: usize = bls::BLS12_381_G1_UNCOMPRESSED_LEN;
pub const BLS12_381_G2_COMPRESSED_LEN: usize = bls::BLS12_381_G2_COMPRESSED_LEN;
pub const BLS12_381_G2_UNCOMPRESSED_LEN: usize = bls::BLS12_381_G2_UNCOMPRESSED_LEN;
pub const BN254_FR_LEN: usize = bn254::BN254_FR_LEN;
pub const BN254_G1_LEN: usize = bn254::BN254_G1_LEN;
pub const BN254_G2_LEN: usize = bn254::BN254_G2_LEN;
pub const GROTH16_BN254_PROOF_V1_LEN: usize = groth16::GROTH16_BN254_PROOF_V1_LEN;
pub const GROTH16_BN254_VK_V1_HEADER_LEN: usize = groth16::GROTH16_BN254_VK_V1_HEADER_LEN;
pub const GROTH16_BN254_MAX_IC_LEN: usize = groth16::GROTH16_BN254_MAX_IC_LEN;
pub const GROTH16_BN254_MAX_PUBLIC_INPUTS: usize = groth16::GROTH16_BN254_MAX_PUBLIC_INPUTS;
pub const POSEIDON_BN254_MAX_INPUTS: usize = poseidon::POSEIDON_BN254_MAX_INPUTS;
pub const POSEIDON2_BN254_WIDTH: usize = poseidon2::POSEIDON2_BN254_WIDTH;
pub const POSEIDON2_BN254_RATE: usize = poseidon2::POSEIDON2_BN254_RATE;
pub const POSEIDON2_BN254_MAX_INPUTS: usize = poseidon2::POSEIDON2_BN254_MAX_INPUTS;
pub const PLONK_BN254_VK_V1_LEN: usize = plonk_bn254::PLONK_BN254_VK_V1_LEN;
pub const PLONK_BN254_PROOF_V1_MIN_LEN: usize = plonk_bn254::PLONK_BN254_PROOF_V1_MIN_LEN;
pub const PLONK_BN254_MAX_PUBLIC_INPUTS: usize = plonk_bn254::PLONK_BN254_MAX_PUBLIC_INPUTS;
pub const PLONKY2_MAX_BLOB_LEN: usize = plonky2::PLONKY2_MAX_BLOB_LEN;
pub const HALO2_KZG_BN254_PARAMS_V1_LEN: usize = halo2::HALO2_KZG_BN254_PARAMS_V1_LEN;
pub const HALO2_KZG_BN254_MAX_PROTOCOL_LEN: usize = halo2::HALO2_KZG_BN254_MAX_PROTOCOL_LEN;
pub const HALO2_KZG_BN254_MAX_PROOF_LEN: usize = halo2::HALO2_KZG_BN254_MAX_PROOF_LEN;
pub const HALO2_IPA_BN254_CIRCUIT_CUBIC_V1: u32 = halo2_ipa::HALO2_IPA_BN254_CIRCUIT_CUBIC_V1;
pub const HALO2_IPA_BN254_CIRCUIT_POSEIDON2_HASH3_V1: u32 =
    halo2_ipa::HALO2_IPA_BN254_CIRCUIT_POSEIDON2_HASH3_V1;
pub const HALO2_IPA_BN254_CIRCUIT_POSEIDON2_HASH_V1_BASE: u32 =
    halo2_ipa::HALO2_IPA_BN254_CIRCUIT_POSEIDON2_HASH_V1_BASE;
pub const HALO2_IPA_EXTERNAL_CIRCUIT_ID_BASE: u32 =
    halo2_ipa_registry::HALO2_IPA_EXTERNAL_CIRCUIT_ID_BASE;
pub const HALO2_IPA_BN254_MIN_K: u32 = halo2_ipa::HALO2_IPA_BN254_MIN_K;
pub const HALO2_IPA_BN254_MAX_K: u32 = halo2_ipa::HALO2_IPA_BN254_MAX_K;
pub const HALO2_IPA_BN254_MAX_VK_LEN: usize = halo2_ipa::HALO2_IPA_BN254_MAX_VK_LEN;
pub const HALO2_IPA_BN254_MAX_PK_LEN: usize = halo2_ipa::HALO2_IPA_BN254_MAX_PK_LEN;
pub const HALO2_IPA_BN254_MAX_PROOF_LEN: usize = halo2_ipa::HALO2_IPA_BN254_MAX_PROOF_LEN;
pub const HALO2_IPA_BN254_MAX_INSTANCE_COLUMNS: usize = halo2_ipa::HALO2_IPA_BN254_MAX_INSTANCE_COLUMNS;
pub const HALO2_IPA_BN254_MAX_INSTANCE_VALUES: usize = halo2_ipa::HALO2_IPA_BN254_MAX_INSTANCE_VALUES;
pub const HALO2_IPA_BN254_VK_DIGEST_LEN: usize = halo2_ipa::HALO2_IPA_BN254_VK_DIGEST_LEN;
pub const HALO2_IPA_BN254_VK_V1_MAGIC: &[u8; 8] = halo2_ipa::HALO2_IPA_BN254_VK_V1_MAGIC;
pub const HALO2_IPA_BN254_PK_V1_MAGIC: &[u8; 8] = halo2_ipa::HALO2_IPA_BN254_PK_V1_MAGIC;
pub const HALO2_IPA_BN254_VK_V2_MAGIC: &[u8; 8] = halo2_ipa::HALO2_IPA_BN254_VK_V2_MAGIC;
pub const HALO2_IPA_BN254_PK_V2_MAGIC: &[u8; 8] = halo2_ipa::HALO2_IPA_BN254_PK_V2_MAGIC;
