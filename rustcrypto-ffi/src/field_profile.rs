//! Field-specific checked canonical codec (C ABI).
//!
//! Every field profile has its own modulus, canonical byte length and byte
//! order. A profile never implicitly accepts another field's encoding:
//! callers must select the profile explicitly and the codec rejects
//! non-canonical values, wrong lengths and wrong endianness without reducing
//! modulo the field modulus.
//!
//! This module is pure byte logic (no `ark` dependency) and is always
//! compiled. It deliberately does not own any hash, curve or proof root.

use crate::{
    RUSTCRYPTO_ERR_INVALID_FIELD_ELEMENT, RUSTCRYPTO_ERR_INVALID_LENGTH,
    RUSTCRYPTO_ERR_NULL_INPUT_WITH_DATA, RUSTCRYPTO_ERR_UNSUPPORTED_PROFILE, RUSTCRYPTO_OK,
};
use core::ffi::c_int;
use std::panic::{AssertUnwindSafe, catch_unwind};

/// BN254 `Fr` legacy profile (32-byte big-endian).
pub const FIELD_PROFILE_BN254_FR_LEGACY: u32 = 1;
/// Pasta `Fp` profile (32-byte big-endian).
pub const FIELD_PROFILE_PASTA_FP: u32 = 2;
/// BLS12-381 scalar field profile (32-byte big-endian).
pub const FIELD_PROFILE_BLS12_381_SCALAR: u32 = 3;
/// Goldilocks field profile (8-byte little-endian `u64`).
pub const FIELD_PROFILE_GOLDILOCKS: u32 = 4;

/// BN254 `Fr` modulus in big-endian bytes.
const BN254_FR_MODULUS: [u8; 32] = [
    0x30, 0x64, 0x4e, 0x72, 0xe1, 0x31, 0xa0, 0x29, 0xb8, 0x50, 0x45, 0xb6, 0x81, 0x81, 0x58, 0x5d,
    0x28, 0x33, 0xe8, 0x48, 0x79, 0xb9, 0x70, 0x91, 0x43, 0xe1, 0xf5, 0x93, 0xf0, 0x00, 0x00, 0x01,
];

/// Pasta `Fp` modulus in big-endian bytes.
const PASTA_FP_MODULUS: [u8; 32] = [
    0x40, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x22, 0x46, 0x98, 0xfc, 0x09, 0x4c, 0xf9, 0x1b, 0x99, 0x2d, 0x30, 0xed, 0x00, 0x00, 0x00, 0x01,
];

/// BLS12-381 scalar field modulus in big-endian bytes.
const BLS12_381_SCALAR_MODULUS: [u8; 32] = [
    0x73, 0xed, 0xa7, 0x53, 0x29, 0x9d, 0x7d, 0x48, 0x33, 0x39, 0xd8, 0x08, 0x09, 0xa1, 0xd8, 0x05,
    0x53, 0xbd, 0xa4, 0x02, 0xff, 0xfe, 0x5b, 0xfe, 0xff, 0xff, 0xff, 0xff, 0x00, 0x00, 0x00, 0x01,
];

/// Goldilocks modulus `2^64 - 2^32 + 1`.
const GOLDILOCKS_MODULUS: u64 = 0xffff_ffff_0000_0001;

fn profile_canonical_len(profile_id: u32) -> usize {
    match profile_id {
        FIELD_PROFILE_BN254_FR_LEGACY | FIELD_PROFILE_PASTA_FP | FIELD_PROFILE_BLS12_381_SCALAR => {
            32
        }
        FIELD_PROFILE_GOLDILOCKS => 8,
        _ => 0,
    }
}

fn is_canonical_be(bytes: &[u8], modulus: &[u8; 32]) -> bool {
    // Equal-length big-endian byte strings compare in numeric order.
    bytes < modulus.as_slice()
}

fn is_canonical_goldilocks(bytes: &[u8]) -> bool {
    let mut value = [0u8; 8];
    value.copy_from_slice(bytes);
    u64::from_le_bytes(value) < GOLDILOCKS_MODULUS
}

fn profile_validate_impl(profile_id: u32, input: *const u8, input_len: usize) -> c_int {
    let expected_len = profile_canonical_len(profile_id);
    if expected_len == 0 {
        return RUSTCRYPTO_ERR_UNSUPPORTED_PROFILE;
    }
    if input_len != expected_len {
        return RUSTCRYPTO_ERR_INVALID_LENGTH;
    }
    if input.is_null() {
        return RUSTCRYPTO_ERR_NULL_INPUT_WITH_DATA;
    }
    let bytes = unsafe { core::slice::from_raw_parts(input, input_len) };
    let canonical = match profile_id {
        FIELD_PROFILE_BN254_FR_LEGACY => is_canonical_be(bytes, &BN254_FR_MODULUS),
        FIELD_PROFILE_PASTA_FP => is_canonical_be(bytes, &PASTA_FP_MODULUS),
        FIELD_PROFILE_BLS12_381_SCALAR => is_canonical_be(bytes, &BLS12_381_SCALAR_MODULUS),
        FIELD_PROFILE_GOLDILOCKS => is_canonical_goldilocks(bytes),
        _ => return RUSTCRYPTO_ERR_UNSUPPORTED_PROFILE,
    };
    if canonical {
        RUSTCRYPTO_OK
    } else {
        RUSTCRYPTO_ERR_INVALID_FIELD_ELEMENT
    }
}

/// Returns the canonical byte length for `profile_id`, or `0` for an unknown profile.
#[unsafe(no_mangle)]
pub extern "C" fn rustcrypto_field_profile_canonical_len(profile_id: u32) -> usize {
    match profile_id {
        FIELD_PROFILE_BN254_FR_LEGACY | FIELD_PROFILE_PASTA_FP | FIELD_PROFILE_BLS12_381_SCALAR => {
            32
        }
        FIELD_PROFILE_GOLDILOCKS => 8,
        _ => 0,
    }
}

/// Validates `input` as a canonical element of the explicitly selected field profile.
///
/// Returns `RUSTCRYPTO_OK` on success, `RUSTCRYPTO_ERR_INVALID_LENGTH` for a
/// wrong byte length, `RUSTCRYPTO_ERR_INVALID_FIELD_ELEMENT` for a
/// non-canonical value (including a value greater than or equal to the
/// modulus), `RUSTCRYPTO_ERR_UNSUPPORTED_PROFILE` for an unknown profile and
/// `RUSTCRYPTO_ERR_NULL_INPUT_WITH_DATA` for a null pointer with data.
/// No input is ever reduced modulo the field modulus.
#[unsafe(no_mangle)]
pub extern "C" fn rustcrypto_field_profile_validate(
    profile_id: u32,
    input: *const u8,
    input_len: usize,
) -> c_int {
    catch_unwind(AssertUnwindSafe(|| {
        profile_validate_impl(profile_id, input, input_len)
    }))
    .unwrap_or(crate::RUSTCRYPTO_ERR_PANIC)
}

#[cfg(test)]
mod tests {
    use super::*;

    const PROFILES: [(u32, [u8; 32]); 3] = [
        (FIELD_PROFILE_BN254_FR_LEGACY, BN254_FR_MODULUS),
        (FIELD_PROFILE_PASTA_FP, PASTA_FP_MODULUS),
        (FIELD_PROFILE_BLS12_381_SCALAR, BLS12_381_SCALAR_MODULUS),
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

    fn validate(profile_id: u32, bytes: &[u8]) -> c_int {
        profile_validate_impl(profile_id, bytes.as_ptr(), bytes.len())
    }

    #[test]
    fn canonical_lengths_are_profile_specific() {
        assert_eq!(
            rustcrypto_field_profile_canonical_len(FIELD_PROFILE_BN254_FR_LEGACY),
            32
        );
        assert_eq!(
            rustcrypto_field_profile_canonical_len(FIELD_PROFILE_PASTA_FP),
            32
        );
        assert_eq!(
            rustcrypto_field_profile_canonical_len(FIELD_PROFILE_BLS12_381_SCALAR),
            32
        );
        assert_eq!(
            rustcrypto_field_profile_canonical_len(FIELD_PROFILE_GOLDILOCKS),
            8
        );
        assert_eq!(rustcrypto_field_profile_canonical_len(0), 0);
        assert_eq!(rustcrypto_field_profile_canonical_len(999), 0);
    }

    #[test]
    fn profiles_accept_zero_one_and_p_minus_one() {
        for (profile_id, modulus) in PROFILES {
            let zero = [0u8; 32];
            let mut one = [0u8; 32];
            one[31] = 1;
            assert_eq!(validate(profile_id, &zero), RUSTCRYPTO_OK);
            assert_eq!(validate(profile_id, &one), RUSTCRYPTO_OK);
            assert_eq!(validate(profile_id, &sub_one(modulus)), RUSTCRYPTO_OK);
        }

        assert_eq!(validate(FIELD_PROFILE_GOLDILOCKS, &[0u8; 8]), RUSTCRYPTO_OK);
        assert_eq!(
            validate(FIELD_PROFILE_GOLDILOCKS, &[1, 0, 0, 0, 0, 0, 0, 0]),
            RUSTCRYPTO_OK
        );
        assert_eq!(
            validate(
                FIELD_PROFILE_GOLDILOCKS,
                &[0, 0, 0, 0, 0xff, 0xff, 0xff, 0xff]
            ),
            RUSTCRYPTO_OK
        );
    }

    #[test]
    fn profiles_reject_modulus_and_above() {
        for (profile_id, modulus) in PROFILES {
            assert_eq!(
                validate(profile_id, &modulus),
                RUSTCRYPTO_ERR_INVALID_FIELD_ELEMENT
            );
            assert_eq!(
                validate(profile_id, &add_one(modulus)),
                RUSTCRYPTO_ERR_INVALID_FIELD_ELEMENT
            );
            assert_eq!(
                validate(profile_id, &[0xffu8; 32]),
                RUSTCRYPTO_ERR_INVALID_FIELD_ELEMENT
            );
        }

        // Goldilocks p and p+1 in little-endian.
        assert_eq!(
            validate(
                FIELD_PROFILE_GOLDILOCKS,
                &[0x01, 0x00, 0x00, 0x00, 0xff, 0xff, 0xff, 0xff]
            ),
            RUSTCRYPTO_ERR_INVALID_FIELD_ELEMENT
        );
        assert_eq!(
            validate(
                FIELD_PROFILE_GOLDILOCKS,
                &[0x02, 0x00, 0x00, 0x00, 0xff, 0xff, 0xff, 0xff]
            ),
            RUSTCRYPTO_ERR_INVALID_FIELD_ELEMENT
        );
        assert_eq!(
            validate(FIELD_PROFILE_GOLDILOCKS, &[0xffu8; 8]),
            RUSTCRYPTO_ERR_INVALID_FIELD_ELEMENT
        );
    }

    #[test]
    fn profiles_reject_wrong_length() {
        for profile_id in [
            FIELD_PROFILE_BN254_FR_LEGACY,
            FIELD_PROFILE_PASTA_FP,
            FIELD_PROFILE_BLS12_381_SCALAR,
            FIELD_PROFILE_GOLDILOCKS,
        ] {
            assert_eq!(
                validate(profile_id, &[0u8; 31]),
                RUSTCRYPTO_ERR_INVALID_LENGTH
            );
            assert_eq!(
                validate(profile_id, &[0u8; 33]),
                RUSTCRYPTO_ERR_INVALID_LENGTH
            );
            assert_eq!(validate(profile_id, &[]), RUSTCRYPTO_ERR_INVALID_LENGTH);
        }
    }

    #[test]
    fn goldilocks_rejects_big_endian_out_of_range_patterns() {
        // Goldilocks is defined here as an 8-byte little-endian u64, so the
        // canonical check is on the LE-decoded value. An 8-byte big-endian
        // spelling of an in-range value decodes to a different in-range value
        // by construction and is therefore canonical; what can be rejected is
        // a byte pattern whose LE value is >= p, such as the big-endian
        // spelling of 2^64-1.
        let be_max = [0xffu8; 8];
        assert_eq!(
            validate(FIELD_PROFILE_GOLDILOCKS, &be_max),
            RUSTCRYPTO_ERR_INVALID_FIELD_ELEMENT
        );
        // A 32-byte big-endian encoding meant for another profile is the
        // wrong length for Goldilocks.
        assert_eq!(
            validate(FIELD_PROFILE_GOLDILOCKS, &[0u8; 32]),
            RUSTCRYPTO_ERR_INVALID_LENGTH
        );
    }

    #[test]
    fn cross_profile_modulus_is_rejected() {
        // The BLS12-381 scalar modulus is larger than the BN254 and Pasta
        // moduli, so feeding it to those profiles must not be accepted (and a
        // 32-byte BLS value must not be reinterpreted as another field).
        assert_eq!(
            validate(FIELD_PROFILE_BN254_FR_LEGACY, &BLS12_381_SCALAR_MODULUS),
            RUSTCRYPTO_ERR_INVALID_FIELD_ELEMENT
        );
        assert_eq!(
            validate(FIELD_PROFILE_PASTA_FP, &BLS12_381_SCALAR_MODULUS),
            RUSTCRYPTO_ERR_INVALID_FIELD_ELEMENT
        );
        assert_eq!(
            validate(FIELD_PROFILE_PASTA_FP, &sub_one(BLS12_381_SCALAR_MODULUS)),
            RUSTCRYPTO_ERR_INVALID_FIELD_ELEMENT
        );
    }

    #[test]
    fn unknown_profile_and_null_input_are_rejected() {
        let zero = [0u8; 32];
        assert_eq!(validate(0, &zero), RUSTCRYPTO_ERR_UNSUPPORTED_PROFILE);
        assert_eq!(validate(5, &zero), RUSTCRYPTO_ERR_UNSUPPORTED_PROFILE);
        assert_eq!(
            profile_validate_impl(FIELD_PROFILE_BN254_FR_LEGACY, core::ptr::null(), 32),
            RUSTCRYPTO_ERR_NULL_INPUT_WITH_DATA
        );
        assert_eq!(
            profile_validate_impl(FIELD_PROFILE_GOLDILOCKS, core::ptr::null(), 8),
            RUSTCRYPTO_ERR_NULL_INPUT_WITH_DATA
        );
    }
}
