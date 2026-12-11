//! Shared BLS12-381 canonical scalar codec and lengths; independent of circuit IR.
//! Also compiled by verify-only consumers. No R1CS or prover dependencies.

use ark_bls12_381::Fr;
use ark_ff::{BigInteger, PrimeField};

pub const MAX_INPUTS: usize = 256;
pub const FR_LEN: usize = 32;
pub const G1_COMPRESSED_LEN: usize = 48;
pub const G2_COMPRESSED_LEN: usize = 96;
pub const CIRCUIT_DIGEST_LEN: usize = 32;

type Result<T> = core::result::Result<T, i32>;

/// Parses a canonical 32-byte big-endian BLS12-381 `Fr` value.
///
/// Values greater than or equal to the modulus are rejected; they are never
/// reduced silently.
pub(crate) fn fr_from_be(bytes: &[u8]) -> Result<Fr> {
    if bytes.len() != 32 {
        return Err(crate::RUSTCRYPTO_ERR_INVALID_LENGTH);
    }
    let value = Fr::from_be_bytes_mod_order(bytes);
    if fr_to_be(&value) != bytes {
        return Err(crate::RUSTCRYPTO_ERR_INVALID_FIELD_ELEMENT);
    }
    Ok(value)
}

/// Encodes a BLS12-381 `Fr` as canonical 32-byte big-endian bytes.
pub(crate) fn fr_to_be(value: &Fr) -> [u8; 32] {
    let mut out = [0u8; 32];
    let bytes = value.into_bigint().to_bytes_be();
    debug_assert!(bytes.len() <= 32);
    out[32 - bytes.len()..].copy_from_slice(&bytes);
    out
}
