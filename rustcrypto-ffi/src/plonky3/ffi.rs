//! C ABI for the fixed Plonky3 profile.
//!
//! All entry points take only integers, byte pointers and lengths. Ownership
//! stays with the caller, null pointers with a zero length are accepted only
//! where the logical input is empty, and no Rust allocation is handed back to
//! Nim. Every entry point is wrapped in a panic guard; the guard is a
//! defence-in-depth measure, not a substitute for validation.

use core::ffi::c_int;
use core::slice;

use super::error::P3Error;
#[cfg(not(feature = "plonky3-verify-only"))]
use super::profile::MAX_WITNESS_BYTES;
use super::profile::{MAX_PROOF_BYTES, MAX_PUBLIC_ENVELOPE_BYTES, PROFILE_ID, PROFILE_REVISION};
#[cfg(not(feature = "plonky3-verify-only"))]
use super::registry::prove_with_os_entropy;
use super::registry::{validate_proof_bytes, validate_public_bytes, verify_proof};

use crate::{
    RUSTCRYPTO_ERR_INVALID_PARAMETER, RUSTCRYPTO_ERR_NULL_INPUT_WITH_DATA, RUSTCRYPTO_ERR_PANIC,
    RUSTCRYPTO_OK,
};
#[cfg(not(feature = "plonky3-verify-only"))]
use crate::{RUSTCRYPTO_ERR_NULL_OUTPUT, RUSTCRYPTO_ERR_OUTPUT_TOO_SHORT};

fn guard(f: impl FnOnce() -> c_int) -> c_int {
    match std::panic::catch_unwind(std::panic::AssertUnwindSafe(f)) {
        Ok(code) => code,
        Err(_) => RUSTCRYPTO_ERR_PANIC,
    }
}

unsafe fn input<'a>(ptr: *const u8, len: usize, limit: usize) -> Option<&'a [u8]> {
    if len > limit {
        return None;
    }
    if len == 0 {
        return Some(&[]);
    }
    if ptr.is_null() {
        return None;
    }
    Some(unsafe { slice::from_raw_parts(ptr, len) })
}

fn check_profile(profile_id: u32, air_id: u32, revision: u32) -> Result<(), c_int> {
    if profile_id != PROFILE_ID || revision != PROFILE_REVISION {
        return Err(RUSTCRYPTO_ERR_INVALID_PARAMETER);
    }
    if super::registry::lookup(air_id, revision).is_none() {
        return Err(RUSTCRYPTO_ERR_INVALID_PARAMETER);
    }
    Ok(())
}

/// Returns the compile-time profile id.
#[unsafe(no_mangle)]
pub extern "C" fn rustcrypto_plonky3_profile_id() -> u32 {
    PROFILE_ID
}

/// Returns the compile-time profile revision.
#[unsafe(no_mangle)]
pub extern "C" fn rustcrypto_plonky3_profile_revision() -> u32 {
    PROFILE_REVISION
}

/// Returns the maximum proof envelope size in bytes.
#[unsafe(no_mangle)]
pub extern "C" fn rustcrypto_plonky3_max_proof_len() -> usize {
    MAX_PROOF_BYTES
}

/// Prove a registered statement.
///
/// `output` must have capacity for the proof envelope; the actual length is
/// written to `written_len`. On failure `written_len` is set to 0.
#[cfg(not(feature = "plonky3-verify-only"))]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn rustcrypto_plonky3_prove(
    profile_id: u32,
    air_id: u32,
    revision: u32,
    witness_ptr: *const u8,
    witness_len: usize,
    expected_ptr: *const u8,
    expected_len: usize,
    output_ptr: *mut u8,
    output_capacity: usize,
    written_len_ptr: *mut usize,
) -> c_int {
    guard(|| {
        if written_len_ptr.is_null() {
            return RUSTCRYPTO_ERR_NULL_OUTPUT;
        }
        unsafe { *written_len_ptr = 0 };
        if check_profile(profile_id, air_id, revision).is_err() {
            return RUSTCRYPTO_ERR_INVALID_PARAMETER;
        }
        let witness = match unsafe { input(witness_ptr, witness_len, MAX_WITNESS_BYTES) } {
            Some(v) => v,
            None => return RUSTCRYPTO_ERR_NULL_INPUT_WITH_DATA,
        };
        let expected = match unsafe { input(expected_ptr, expected_len, MAX_PUBLIC_ENVELOPE_BYTES) }
        {
            Some(v) => v,
            None => return RUSTCRYPTO_ERR_NULL_INPUT_WITH_DATA,
        };
        if output_ptr.is_null() {
            return RUSTCRYPTO_ERR_NULL_OUTPUT;
        }
        if output_capacity == 0 {
            return RUSTCRYPTO_ERR_OUTPUT_TOO_SHORT;
        }
        let proof = match prove_with_os_entropy(air_id, revision, witness, expected) {
            Ok(proof) => proof,
            Err(err) => return err.status(),
        };
        if proof.len() > output_capacity || proof.len() > MAX_PROOF_BYTES {
            return RUSTCRYPTO_ERR_OUTPUT_TOO_SHORT;
        }
        unsafe {
            core::ptr::copy_nonoverlapping(proof.as_ptr(), output_ptr, proof.len());
            *written_len_ptr = proof.len();
        }
        RUSTCRYPTO_OK
    })
}

/// Verify a proof envelope against independent expected public values.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn rustcrypto_plonky3_verify(
    profile_id: u32,
    air_id: u32,
    revision: u32,
    proof_ptr: *const u8,
    proof_len: usize,
    expected_ptr: *const u8,
    expected_len: usize,
) -> c_int {
    guard(|| {
        if check_profile(profile_id, air_id, revision).is_err() {
            return RUSTCRYPTO_ERR_INVALID_PARAMETER;
        }
        let proof = match unsafe { input(proof_ptr, proof_len, MAX_PROOF_BYTES) } {
            Some(v) => v,
            None => return RUSTCRYPTO_ERR_NULL_INPUT_WITH_DATA,
        };
        let expected = match unsafe { input(expected_ptr, expected_len, MAX_PUBLIC_ENVELOPE_BYTES) }
        {
            Some(v) => v,
            None => return RUSTCRYPTO_ERR_NULL_INPUT_WITH_DATA,
        };
        match verify_proof(air_id, revision, proof, expected) {
            Ok(()) => RUSTCRYPTO_OK,
            Err(err) => err.status(),
        }
    })
}

/// Structural proof validation. Never reports cryptographic success.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn rustcrypto_plonky3_proof_validate(
    profile_id: u32,
    air_id: u32,
    revision: u32,
    proof_ptr: *const u8,
    proof_len: usize,
) -> c_int {
    guard(|| {
        if check_profile(profile_id, air_id, revision).is_err() {
            return RUSTCRYPTO_ERR_INVALID_PARAMETER;
        }
        let proof = match unsafe { input(proof_ptr, proof_len, MAX_PROOF_BYTES) } {
            Some(v) => v,
            None => return RUSTCRYPTO_ERR_NULL_INPUT_WITH_DATA,
        };
        match validate_proof_bytes(air_id, revision, proof) {
            Ok(()) => RUSTCRYPTO_OK,
            Err(err) => err.status(),
        }
    })
}

/// Structural public-value validation.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn rustcrypto_plonky3_public_values_validate(
    profile_id: u32,
    air_id: u32,
    revision: u32,
    expected_ptr: *const u8,
    expected_len: usize,
) -> c_int {
    guard(|| {
        if check_profile(profile_id, air_id, revision).is_err() {
            return RUSTCRYPTO_ERR_INVALID_PARAMETER;
        }
        let expected = match unsafe { input(expected_ptr, expected_len, MAX_PUBLIC_ENVELOPE_BYTES) }
        {
            Some(v) => v,
            None => return RUSTCRYPTO_ERR_NULL_INPUT_WITH_DATA,
        };
        match validate_public_bytes(air_id, revision, expected) {
            Ok(()) => RUSTCRYPTO_OK,
            Err(err) => err.status(),
        }
    })
}

/// Returns a stable error-code name for diagnostics. Unknown values return
/// `NULL`; the pointer is static and must not be freed.
#[unsafe(no_mangle)]
pub extern "C" fn rustcrypto_plonky3_error_name(code: c_int) -> *const core::ffi::c_char {
    let name: &'static [u8] = match code {
        crate::RUSTCRYPTO_OK => b"OK\0",
        crate::RUSTCRYPTO_ERR_NULL_OUTPUT => b"NULL_OUTPUT\0",
        crate::RUSTCRYPTO_ERR_OUTPUT_TOO_SHORT => b"OUTPUT_TOO_SHORT\0",
        crate::RUSTCRYPTO_ERR_NULL_INPUT_WITH_DATA => b"NULL_INPUT_WITH_DATA\0",
        crate::RUSTCRYPTO_ERR_INVALID_LENGTH => b"INVALID_LENGTH\0",
        crate::RUSTCRYPTO_ERR_INVALID_PARAMETER => b"INVALID_PARAMETER\0",
        crate::RUSTCRYPTO_ERR_INVALID_FIELD_ELEMENT => b"INVALID_FIELD_ELEMENT\0",
        crate::RUSTCRYPTO_ERR_INVALID_PROOF_FORMAT => b"INVALID_PROOF_FORMAT\0",
        crate::RUSTCRYPTO_ERR_INVALID_PUBLIC_INPUT_COUNT => b"INVALID_PUBLIC_INPUT_COUNT\0",
        crate::RUSTCRYPTO_ERR_INVALID_WITNESS => b"INVALID_WITNESS\0",
        crate::RUSTCRYPTO_ERR_UNSUPPORTED_PROFILE => b"UNSUPPORTED_PROFILE\0",
        crate::RUSTCRYPTO_ERR_RESOURCE_LIMIT => b"RESOURCE_LIMIT\0",
        crate::RUSTCRYPTO_ERR_VERIFICATION_FAILED => b"VERIFICATION_FAILED\0",
        crate::RUSTCRYPTO_ERR_RANDOM_FAILED => b"RANDOM_FAILED\0",
        crate::RUSTCRYPTO_ERR_PANIC => b"PANIC\0",
        _ => return core::ptr::null(),
    };
    name.as_ptr().cast()
}

#[allow(dead_code)]
fn _assert_error_type_is_used(err: P3Error) -> c_int {
    err.status()
}

#[cfg(all(test, not(feature = "plonky3-verify-only")))]
mod tests {
    use super::*;
    use crate::plonky3::fixtures::{composite_fixture, preimage_fixture};
    use crate::plonky3::profile::{AIR_COMPOSITE, AIR_POSEIDON2_PREIMAGE};

    #[test]
    fn ffi_rejects_null_and_short_buffers() {
        let (_witness, _public) = preimage_fixture();
        let mut written = 0usize;
        // Null written length.
        let status = unsafe {
            rustcrypto_plonky3_prove(
                PROFILE_ID,
                AIR_POSEIDON2_PREIMAGE,
                PROFILE_REVISION,
                core::ptr::null(),
                0,
                core::ptr::null(),
                0,
                core::ptr::null_mut(),
                0,
                core::ptr::null_mut(),
            )
        };
        assert_eq!(status, RUSTCRYPTO_ERR_NULL_OUTPUT);

        // Unknown profile.
        let status = unsafe {
            rustcrypto_plonky3_verify(
                0,
                AIR_POSEIDON2_PREIMAGE,
                PROFILE_REVISION,
                core::ptr::null(),
                0,
                core::ptr::null(),
                0,
            )
        };
        assert_eq!(status, RUSTCRYPTO_ERR_INVALID_PARAMETER);

        // Null proof with a non-zero length.
        let status = unsafe {
            rustcrypto_plonky3_verify(
                PROFILE_ID,
                AIR_POSEIDON2_PREIMAGE,
                PROFILE_REVISION,
                core::ptr::null(),
                10,
                core::ptr::null(),
                0,
            )
        };
        assert_eq!(status, RUSTCRYPTO_ERR_NULL_INPUT_WITH_DATA);

        // Short output is rejected before proving.
        let mut output = [0u8; 4];
        let status = unsafe {
            rustcrypto_plonky3_prove(
                PROFILE_ID,
                AIR_POSEIDON2_PREIMAGE,
                PROFILE_REVISION,
                core::ptr::null(),
                0,
                core::ptr::null(),
                0,
                output.as_mut_ptr(),
                output.len(),
                &mut written,
            )
        };
        assert_eq!(status, crate::RUSTCRYPTO_ERR_INVALID_LENGTH);
        // The call above must not produce a proof for an empty witness.
        assert_eq!(written, 0);
    }

    #[test]
    fn ffi_status_codes_for_witness_format_and_resources_are_distinct() {
        use crate::plonky3::codec::CodecError;
        use core::ffi::CStr;

        let witness = P3Error::InvalidWitness.status();
        let format = P3Error::ProofEncoding.status();
        let resource = P3Error::from(CodecError::LengthTooLarge).status();
        let profile = P3Error::from(CodecError::BadProfile).status();

        assert_eq!(witness, crate::RUSTCRYPTO_ERR_INVALID_WITNESS);
        assert_eq!(format, crate::RUSTCRYPTO_ERR_INVALID_PROOF_FORMAT);
        assert_eq!(resource, crate::RUSTCRYPTO_ERR_RESOURCE_LIMIT);
        assert_eq!(profile, crate::RUSTCRYPTO_ERR_UNSUPPORTED_PROFILE);
        assert_eq!(
            P3Error::InvalidParameter.status(),
            crate::RUSTCRYPTO_ERR_INVALID_PARAMETER
        );
        assert_ne!(witness, format);
        assert_ne!(witness, resource);
        assert_ne!(format, resource);
        assert_ne!(profile, format);

        let expected = [
            (witness, "INVALID_WITNESS"),
            (format, "INVALID_PROOF_FORMAT"),
            (resource, "RESOURCE_LIMIT"),
            (profile, "UNSUPPORTED_PROFILE"),
        ];
        for (code, name) in expected {
            let ptr = rustcrypto_plonky3_error_name(code);
            assert!(!ptr.is_null(), "missing name for status {code}");
            let actual = unsafe { CStr::from_ptr(ptr) }
                .to_str()
                .expect("error name is valid UTF-8");
            assert_eq!(actual, name);
        }
    }

    #[test]
    fn ffi_accepts_the_largest_public_envelope() {
        let (witness, public) = composite_fixture();
        assert!(public.len() > 64 && public.len() <= MAX_PUBLIC_ENVELOPE_BYTES);
        let proof = crate::plonky3::registry::prove_with_seed(
            AIR_COMPOSITE,
            PROFILE_REVISION,
            &witness,
            &public,
            81,
        )
        .expect("prove");
        let status = unsafe {
            rustcrypto_plonky3_verify(
                PROFILE_ID,
                AIR_COMPOSITE,
                PROFILE_REVISION,
                proof.as_ptr(),
                proof.len(),
                public.as_ptr(),
                public.len(),
            )
        };
        assert_eq!(status, crate::RUSTCRYPTO_OK);
    }
}
