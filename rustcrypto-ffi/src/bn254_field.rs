//! BN254 `Fr` field-only canonical codec (C ABI).
//!
//! This module owns the field-only surface: the canonical 32-byte big-endian
//! `Fr` encoding plus its validation helpers. It deliberately depends only on
//! the scalar field (`ark_bn254::Fr` / `ark_ff`) so builds that only need
//! field arithmetic and hashing do not pull in the BN254 G1/G2 curve or any
//! proof backend.
//!
//! # Wire format
//!
//! `Fr` values are exactly 32 bytes big-endian and must be canonical: values
//! greater than or equal to the modulus are rejected and never reduced.
//!
//! The legacy root [`rustcrypto_bn254_fr_validate`](crate::bn254) keeps its
//! original meaning and status codes. The roots defined here are the
//! field-only equivalents and are safe to link without the curve archive.

use crate::{
    RUSTCRYPTO_ERR_INVALID_FIELD_ELEMENT, RUSTCRYPTO_ERR_INVALID_LENGTH,
    RUSTCRYPTO_ERR_NULL_INPUT_WITH_DATA, RUSTCRYPTO_OK,
};
use ark_bn254::Fr;
use ark_ff::{BigInteger, PrimeField};
use core::ffi::c_int;
use std::panic::{AssertUnwindSafe, catch_unwind};

/// Canonical byte length of a BN254 `Fr` element.
pub const BN254_FR_LEN: usize = 32;
/// Legacy BN254 `Fr` field profile identifier.
pub const BN254_FIELD_PROFILE_ID: u32 = 1;
/// Canonical codec version for the BN254 `Fr` field profile.
pub const BN254_FIELD_CODEC_VERSION: u32 = 1;

/// Encodes a field element as a fixed 32-byte big-endian canonical value.
pub(crate) fn canonical_bytes<F: PrimeField>(value: &F, len: usize) -> [u8; 32] {
    let mut out = [0u8; 32];
    let bytes = value.into_bigint().to_bytes_be();
    debug_assert!(bytes.len() <= 32);
    out[32 - bytes.len()..].copy_from_slice(&bytes);
    debug_assert_eq!(len, 32);
    out
}

/// Returns whether `bytes` is exactly the canonical big-endian encoding of `value`.
pub(crate) fn is_canonical<F: PrimeField>(value: &F, bytes: &[u8]) -> bool {
    let canonical = canonical_bytes(value, bytes.len());
    canonical[..] == bytes[..]
}

/// Decodes a canonical 32-byte big-endian `Fr` element.
///
/// Non-canonical inputs (including the modulus and larger values) are rejected
/// with [`RUSTCRYPTO_ERR_INVALID_FIELD_ELEMENT`]; they are never reduced.
pub(crate) fn fr_from_be(bytes: &[u8]) -> Result<Fr, c_int> {
    if bytes.len() != BN254_FR_LEN {
        return Err(RUSTCRYPTO_ERR_INVALID_LENGTH);
    }
    let value = Fr::from_be_bytes_mod_order(bytes);
    if !is_canonical(&value, bytes) {
        return Err(RUSTCRYPTO_ERR_INVALID_FIELD_ELEMENT);
    }
    Ok(value)
}

/// Encodes an `Fr` element as its 32-byte big-endian canonical value.
pub(crate) fn fr_to_be(value: &Fr) -> [u8; BN254_FR_LEN] {
    canonical_bytes(value, BN254_FR_LEN)
}

fn field_fr_validate_impl(input: *const u8, input_len: usize) -> c_int {
    if input_len != BN254_FR_LEN {
        return RUSTCRYPTO_ERR_INVALID_LENGTH;
    }
    if input.is_null() {
        return RUSTCRYPTO_ERR_NULL_INPUT_WITH_DATA;
    }
    let bytes = unsafe { core::slice::from_raw_parts(input, input_len) };
    match fr_from_be(bytes) {
        Ok(_) => RUSTCRYPTO_OK,
        Err(err) => err,
    }
}

/// Validates a canonical 32-byte big-endian BN254 `Fr` element.
///
/// This is the field-only root: it has the same acceptance semantics as
/// `rustcrypto_bn254_fr_validate` but does not require the BN254 curve archive.
#[unsafe(no_mangle)]
pub extern "C" fn rustcrypto_bn254_field_fr_validate(input: *const u8, input_len: usize) -> c_int {
    catch_unwind(AssertUnwindSafe(|| {
        field_fr_validate_impl(input, input_len)
    }))
    .unwrap_or(crate::RUSTCRYPTO_ERR_PANIC)
}

/// Returns the legacy BN254 `Fr` field profile identifier (always `1`).
#[unsafe(no_mangle)]
pub extern "C" fn rustcrypto_bn254_field_profile_id() -> u32 {
    BN254_FIELD_PROFILE_ID
}

/// Returns the canonical codec version for the BN254 `Fr` field profile (always `1`).
#[unsafe(no_mangle)]
pub extern "C" fn rustcrypto_bn254_field_codec_version() -> u32 {
    BN254_FIELD_CODEC_VERSION
}

#[cfg(test)]
mod tests {
    use super::*;
    use ark_ff::Zero;

    const MODULUS: [u8; 32] = [
        0x30, 0x64, 0x4e, 0x72, 0xe1, 0x31, 0xa0, 0x29, 0xb8, 0x50, 0x45, 0xb6, 0x81, 0x81, 0x58,
        0x5d, 0x28, 0x33, 0xe8, 0x48, 0x79, 0xb9, 0x70, 0x91, 0x43, 0xe1, 0xf5, 0x93, 0xf0, 0x00,
        0x00, 0x01,
    ];

    fn sub_one(mut value: [u8; 32]) -> [u8; 32] {
        for byte in value.iter_mut().rev() {
            if *byte == 0 {
                *byte = 0xff;
            } else {
                *byte -= 1;
                break;
            }
        }
        value
    }

    fn add_one(mut value: [u8; 32]) -> [u8; 32] {
        for byte in value.iter_mut().rev() {
            if *byte == 0xff {
                *byte = 0;
            } else {
                *byte += 1;
                break;
            }
        }
        value
    }

    fn validate(bytes: &[u8]) -> c_int {
        field_fr_validate_impl(bytes.as_ptr(), bytes.len())
    }

    #[test]
    fn accepts_zero_one_and_p_minus_one() {
        assert_eq!(validate(&[0u8; 32]), RUSTCRYPTO_OK);
        let mut one = [0u8; 32];
        one[31] = 1;
        assert_eq!(validate(&one), RUSTCRYPTO_OK);
        assert_eq!(validate(&sub_one(MODULUS)), RUSTCRYPTO_OK);
        assert_eq!(fr_from_be(&sub_one(MODULUS)), Ok(-Fr::from(1u64)));
    }

    #[test]
    fn rejects_modulus_and_above() {
        assert_eq!(validate(&MODULUS), RUSTCRYPTO_ERR_INVALID_FIELD_ELEMENT);
        assert_eq!(
            validate(&add_one(MODULUS)),
            RUSTCRYPTO_ERR_INVALID_FIELD_ELEMENT
        );
        assert_eq!(
            validate(&[0xffu8; 32]),
            RUSTCRYPTO_ERR_INVALID_FIELD_ELEMENT
        );
    }

    #[test]
    fn rejects_wrong_length() {
        assert_eq!(validate(&[0u8; 31]), RUSTCRYPTO_ERR_INVALID_LENGTH);
        assert_eq!(validate(&[0u8; 33]), RUSTCRYPTO_ERR_INVALID_LENGTH);
        assert_eq!(validate(&[]), RUSTCRYPTO_ERR_INVALID_LENGTH);
    }

    #[test]
    fn rejects_null_pointer_with_nonzero_length() {
        assert_eq!(
            field_fr_validate_impl(core::ptr::null(), 32),
            RUSTCRYPTO_ERR_NULL_INPUT_WITH_DATA
        );
    }

    #[test]
    fn profile_and_codec_versions_are_stable() {
        assert_eq!(rustcrypto_bn254_field_profile_id(), 1);
        assert_eq!(rustcrypto_bn254_field_codec_version(), 1);
    }

    #[test]
    fn zero_is_the_default_element() {
        assert_eq!(fr_from_be(&[0u8; 32]), Ok(Fr::zero()));
        assert_eq!(fr_to_be(&Fr::zero()), [0u8; 32]);
    }
}
