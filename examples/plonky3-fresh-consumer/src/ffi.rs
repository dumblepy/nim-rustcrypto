//! Consumer-owned C ABI for the fresh test AIR.
//!
//! This module is the *consumer* side of the boundary: it fixes the trusted
//! `(air_id, revision) -> AIR type` table for the test-only identity
//! `0x7000_0001 / 7` and exports a unique `rustcrypto_fresh_air_*` symbol
//! prefix. `rustcrypto-ffi` supplies only the generic [`application_ffi`]
//! helpers and the [`application_air_dispatch!`] macro; it never knows this
//! AIR.
//!
//! The prove entry point is compiled only when the consumer's `verify-only`
//! feature is disabled. A verify-only archive therefore has no prover symbol,
//! witness decoder or OS-entropy path, matching the example AIR adapter.
//!
//! [`application_ffi`]: rust_crypto_ffi::plonky3::application_ffi
//! [`application_air_dispatch!`]: rust_crypto_ffi::application_air_dispatch

#![allow(clippy::missing_safety_doc)]

use core::ffi::c_int;

use rust_crypto_ffi::plonky3::application_ffi as app;
use rust_crypto_ffi::plonky3::descriptor::{
    APPLICATION_HEADER_BYTES, APPLICATION_PROFILE_ID, APPLICATION_PROFILE_REVISION,
    MAX_PUBLIC_FIELDS,
};
use rust_crypto_ffi::plonky3::profile::DIGEST_BYTES;

use crate::FreshAir;

/// The consumer registry is declared once; every exported operation reuses it.
/// The only trusted pair is the test identity `0x7000_0001 / 7`.
macro_rules! dispatch {
    ($air:expr, $revision:expr, $operation:tt($($argument:tt)*)) => {
        rust_crypto_ffi::application_air_dispatch!(
            $air,
            $revision,
            { (0x70000001, 7) => FreshAir },
            $operation($($argument)*)
        )
    };
}

/// Application profile identity reported by the library source of truth.
#[unsafe(no_mangle)]
pub extern "C" fn rustcrypto_fresh_air_profile_id() -> u32 {
    APPLICATION_PROFILE_ID
}

/// Application profile revision reported by the library source of truth.
#[unsafe(no_mangle)]
pub extern "C" fn rustcrypto_fresh_air_profile_revision() -> u32 {
    APPLICATION_PROFILE_REVISION
}

/// Canonical application envelope header length in bytes.
#[unsafe(no_mangle)]
pub extern "C" fn rustcrypto_fresh_air_header_len() -> usize {
    APPLICATION_HEADER_BYTES
}

/// Canonical Goldilocks digest length in bytes.
#[unsafe(no_mangle)]
pub extern "C" fn rustcrypto_fresh_air_digest_len() -> usize {
    DIGEST_BYTES
}

/// Maximum public-field count accepted by the descriptor manifest.
#[unsafe(no_mangle)]
pub extern "C" fn rustcrypto_fresh_air_max_public_fields() -> usize {
    MAX_PUBLIC_FIELDS
}

/// Maximum proof envelope length declared by the fresh descriptor.
#[unsafe(no_mangle)]
pub extern "C" fn rustcrypto_fresh_air_max_proof_len() -> usize {
    app::max_proof_bytes::<FreshAir>()
}

/// Write the canonical `RCP3AIR2` descriptor manifest for the fresh AIR.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn rustcrypto_fresh_air_inspect(
    air: u32,
    revision: u32,
    output: *mut u8,
    capacity: usize,
    written: *mut usize,
) -> c_int {
    dispatch!(air, revision, inspect(output, capacity, written))
}

/// Verify a proof envelope against independently constructed expected values.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn rustcrypto_fresh_air_verify(
    air: u32,
    revision: u32,
    proof: *const u8,
    proof_len: usize,
    expected: *const u8,
    expected_len: usize,
) -> c_int {
    dispatch!(
        air,
        revision,
        verify(proof, proof_len, expected, expected_len)
    )
}

/// Structural proof validation. Never reports cryptographic success.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn rustcrypto_fresh_air_proof_validate(
    air: u32,
    revision: u32,
    proof: *const u8,
    proof_len: usize,
) -> c_int {
    dispatch!(air, revision, proof_validate(proof, proof_len))
}

/// Structural public-value validation. Never reports cryptographic success.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn rustcrypto_fresh_air_public_values_validate(
    air: u32,
    revision: u32,
    expected: *const u8,
    expected_len: usize,
) -> c_int {
    dispatch!(
        air,
        revision,
        public_values_validate(expected, expected_len)
    )
}

/// Prove a registered statement with OS entropy. Not exported by a
/// verify-only build; the macro's `prove` arm is likewise unavailable because
/// `prove_entry` is compiled out of the library.
#[cfg(not(feature = "verify-only"))]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn rustcrypto_fresh_air_prove(
    air: u32,
    revision: u32,
    witness: *const u8,
    witness_len: usize,
    expected: *const u8,
    expected_len: usize,
    output: *mut u8,
    capacity: usize,
    written: *mut usize,
) -> c_int {
    dispatch!(
        air,
        revision,
        prove(
            witness,
            witness_len,
            expected,
            expected_len,
            output,
            capacity,
            written,
        )
    )
}
