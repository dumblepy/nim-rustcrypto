//! Application-owned C ABI for the external AIR registry.
//!
//! The library exposes generic helpers only; this crate fixes the approved
//! `(air_id, revision)` table and therefore the exported symbols. A consumer
//! links `librust_crypto_ffi_plonky3_app.a` (plus `sha256` and `common`) and
//! never passes an AIR type or profile parameter chosen by the caller.
//!
//! Unknown or future identifiers are rejected before any decoding. All
//! pointer, length and overlap checks live in the library helpers.

#![allow(clippy::missing_safety_doc)]

use core::ffi::c_int;

use rust_crypto_ffi::plonky3::application_ffi as app;
use rust_crypto_ffi::plonky3::descriptor::{
    APPLICATION_HEADER_BYTES, APPLICATION_PROFILE_ID, APPLICATION_PROFILE_REVISION,
    MAX_PUBLIC_FIELDS,
};
use rust_crypto_ffi::plonky3::profile::DIGEST_BYTES;

use crate::deposit::DepositLike;
use crate::deposit_v2::DepositV2;
use crate::halo2_kzg_migration::Halo2KzgMigration;
use crate::plonk_bn254_migration::{
    PlonkBn254Add, PlonkBn254MulAdd, PlonkBn254U128,
};
use crate::prf_unit::PrfUnit;
use crate::spend::Spend;
use crate::spend_u128::SpendU128;
use crate::spend_u128_prf::SpendU128Prf;
use crate::spend_v2::SpendV2;

/// The registry is declared once; every exported operation reuses this table.
/// `application_air_dispatch!` emits the same match (and the same guards) that
/// the app used to hand-write.
macro_rules! dispatch {
    ($air:expr, $revision:expr, $operation:tt($($argument:tt)*)) => {
        rust_crypto_ffi::application_air_dispatch!(
            $air,
            $revision,
            {
                (3, 1) => DepositLike,
                (3, 2) => DepositV2,
                (4, 1) => Spend,
                (4, 2) => SpendV2,
                (6, 1) => SpendU128,
                (8, 1) => SpendU128Prf,
                (9, 1) => PrfUnit,
                (10, 2) => Halo2KzgMigration,
                (11, 1) => PlonkBn254Add,
                (12, 1) => PlonkBn254MulAdd,
                (13, 1) => PlonkBn254U128,
            },
            $operation($($argument)*)
        )
    };
}

/// Application profile identity, exported so Nim can verify that its
/// compile-time constants still match the Rust source of truth.
#[unsafe(no_mangle)]
pub extern "C" fn rustcrypto_plonky3_app_profile_id() -> u32 {
    APPLICATION_PROFILE_ID
}

/// Application profile revision, exported for the same ABI/schema check.
#[unsafe(no_mangle)]
pub extern "C" fn rustcrypto_plonky3_app_profile_revision() -> u32 {
    APPLICATION_PROFILE_REVISION
}

/// Canonical application envelope header length in bytes.
#[unsafe(no_mangle)]
pub extern "C" fn rustcrypto_plonky3_app_header_len() -> usize {
    APPLICATION_HEADER_BYTES
}

/// Canonical Goldilocks digest length in bytes (four field elements).
#[unsafe(no_mangle)]
pub extern "C" fn rustcrypto_plonky3_app_digest_len() -> usize {
    DIGEST_BYTES
}

/// Maximum number of public fields accepted by the descriptor manifest.
#[unsafe(no_mangle)]
pub extern "C" fn rustcrypto_plonky3_app_max_public_fields() -> usize {
    MAX_PUBLIC_FIELDS
}

/// Maximum proof envelope accepted by the registry (the largest descriptor
/// budget across every registered AIR). A short output buffer is rejected
/// without writing partial output.
#[unsafe(no_mangle)]
pub extern "C" fn rustcrypto_plonky3_app_max_proof_len() -> usize {
    app::max_proof_bytes::<DepositLike>()
        .max(app::max_proof_bytes::<Spend>())
        .max(app::max_proof_bytes::<DepositV2>())
        .max(app::max_proof_bytes::<SpendV2>())
        .max(app::max_proof_bytes::<SpendU128>())
        .max(app::max_proof_bytes::<SpendU128Prf>())
        .max(app::max_proof_bytes::<PrfUnit>())
        .max(app::max_proof_bytes::<Halo2KzgMigration>())
        .max(app::max_proof_bytes::<PlonkBn254Add>())
        .max(app::max_proof_bytes::<PlonkBn254MulAdd>())
        .max(app::max_proof_bytes::<PlonkBn254U128>())
}

/// Write the canonical descriptor manifest for one approved AIR.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn rustcrypto_plonky3_app_inspect(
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
pub unsafe extern "C" fn rustcrypto_plonky3_app_verify(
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
pub unsafe extern "C" fn rustcrypto_plonky3_app_proof_validate(
    air: u32,
    revision: u32,
    proof: *const u8,
    proof_len: usize,
) -> c_int {
    dispatch!(air, revision, proof_validate(proof, proof_len))
}

/// Structural public-value validation. Never reports cryptographic success.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn rustcrypto_plonky3_app_public_values_validate(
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
/// `prove_entry` is compiled out.
#[cfg(not(feature = "verify-only"))]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn rustcrypto_plonky3_app_prove(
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

/// Application sponge digest over canonical little-endian field bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn rustcrypto_plonky3_app_sponge(
    domain: u32,
    message: *const u8,
    message_len: usize,
    output: *mut u8,
    capacity: usize,
    written: *mut usize,
) -> c_int {
    unsafe { app::sponge_entry(domain, message, message_len, output, capacity, written) }
}

/// Ordered application Merkle compression over two canonical digests.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn rustcrypto_plonky3_app_merkle(
    left: *const u8,
    left_len: usize,
    right: *const u8,
    right_len: usize,
    output: *mut u8,
    capacity: usize,
    written: *mut usize,
) -> c_int {
    unsafe { app::merkle_entry(left, left_len, right, right_len, output, capacity, written) }
}

#[cfg(test)]
fn expected_registered_max_proof_len() -> usize {
    [
        app::max_proof_bytes::<DepositLike>(),
        app::max_proof_bytes::<Spend>(),
        app::max_proof_bytes::<DepositV2>(),
        app::max_proof_bytes::<SpendV2>(),
        app::max_proof_bytes::<SpendU128>(),
        app::max_proof_bytes::<SpendU128Prf>(),
        app::max_proof_bytes::<PrfUnit>(),
        app::max_proof_bytes::<Halo2KzgMigration>(),
        app::max_proof_bytes::<PlonkBn254Add>(),
        app::max_proof_bytes::<PlonkBn254MulAdd>(),
        app::max_proof_bytes::<PlonkBn254U128>(),
    ]
    .into_iter()
    .max()
    .expect("non-empty registry")
}

#[cfg(all(test, feature = "verify-only"))]
mod verify_only_tests {
    use super::*;
    use rust_crypto_ffi::RUSTCRYPTO_ERR_INVALID_PARAMETER;

    #[test]
    fn verify_only_exports_dispatch_without_a_prover() {
        let mut written = 7usize;
        assert_eq!(
            unsafe { rustcrypto_plonky3_app_inspect(0, 1, core::ptr::null_mut(), 0, &mut written) },
            RUSTCRYPTO_ERR_INVALID_PARAMETER
        );
        assert_eq!(written, 0);
        assert_eq!(
            unsafe {
                rustcrypto_plonky3_app_verify(0, 1, core::ptr::null(), 0, core::ptr::null(), 0)
            },
            RUSTCRYPTO_ERR_INVALID_PARAMETER
        );
        // `(10, 2)` is registered and inspectable without the prover, while the
        // historical `(10, 1)` revision stays unknown.
        let mut manifest = [0u8; 512];
        assert_eq!(
            unsafe {
                rustcrypto_plonky3_app_inspect(
                    10,
                    2,
                    manifest.as_mut_ptr(),
                    manifest.len(),
                    &mut written,
                )
            },
            rust_crypto_ffi::RUSTCRYPTO_OK
        );
        assert_eq!(&manifest[..8], b"RCP3AIR2");
        written = 7;
        assert_eq!(
            unsafe {
                rustcrypto_plonky3_app_inspect(
                    10,
                    1,
                    manifest.as_mut_ptr(),
                    manifest.len(),
                    &mut written,
                )
            },
            RUSTCRYPTO_ERR_INVALID_PARAMETER
        );
        assert_eq!(written, 0);
        // `rustcrypto_plonky3_app_prove` is intentionally not compiled or
        // exported by a verify-only build.
        assert_eq!(
            rustcrypto_plonky3_app_max_proof_len(),
            expected_registered_max_proof_len()
        );
        assert_eq!(rustcrypto_plonky3_app_max_proof_len(), 1 << 20);
    }
}

#[cfg(all(test, not(feature = "verify-only")))]
mod tests {
    use super::*;
    use crate::deposit;
    use rust_crypto_ffi::RUSTCRYPTO_ERR_INVALID_PARAMETER as INVALID_PARAMETER;
    use rust_crypto_ffi::plonky3::application;

    #[test]
    fn introspection_exports_match_the_rust_profile() {
        assert_eq!(rustcrypto_plonky3_app_profile_id(), APPLICATION_PROFILE_ID);
        assert_eq!(
            rustcrypto_plonky3_app_profile_revision(),
            APPLICATION_PROFILE_REVISION
        );
        assert_eq!(
            rustcrypto_plonky3_app_header_len(),
            APPLICATION_HEADER_BYTES
        );
        assert_eq!(rustcrypto_plonky3_app_digest_len(), DIGEST_BYTES);
        assert_eq!(
            rustcrypto_plonky3_app_max_public_fields(),
            MAX_PUBLIC_FIELDS
        );
    }

    #[test]
    fn unknown_air_and_revision_are_rejected_before_decoding() {
        assert_eq!(
            unsafe {
                rustcrypto_plonky3_app_verify(0, 1, core::ptr::null(), 0, core::ptr::null(), 0)
            },
            INVALID_PARAMETER
        );
        assert_eq!(
            unsafe {
                rustcrypto_plonky3_app_verify(3, 3, core::ptr::null(), 0, core::ptr::null(), 0)
            },
            INVALID_PARAMETER
        );
        assert_eq!(
            unsafe { rustcrypto_plonky3_app_proof_validate(0, 1, core::ptr::null(), 0) },
            INVALID_PARAMETER
        );
        assert_eq!(
            unsafe { rustcrypto_plonky3_app_public_values_validate(3, 3, core::ptr::null(), 0) },
            INVALID_PARAMETER
        );
        let mut written = 7usize;
        assert_eq!(
            unsafe { rustcrypto_plonky3_app_inspect(0, 1, core::ptr::null_mut(), 0, &mut written) },
            INVALID_PARAMETER
        );
        assert_eq!(written, 0);
        assert_eq!(
            unsafe { rustcrypto_plonky3_app_inspect(4, 1, core::ptr::null_mut(), 0, &mut written) },
            rust_crypto_ffi::RUSTCRYPTO_ERR_NULL_OUTPUT
        );
    }

    #[test]
    fn max_proof_len_is_derived_from_all_registered_descriptors() {
        use rust_crypto_ffi::plonky3::application::ApprovedAir;
        let registered = [
            ((3, 1), DepositLike::descriptor()),
            ((3, 2), DepositV2::descriptor()),
            ((4, 1), Spend::descriptor()),
            ((4, 2), SpendV2::descriptor()),
            ((6, 1), SpendU128::descriptor()),
            ((8, 1), SpendU128Prf::descriptor()),
            ((9, 1), PrfUnit::descriptor()),
            ((10, 2), Halo2KzgMigration::descriptor()),
            ((11, 1), PlonkBn254Add::descriptor()),
            ((12, 1), PlonkBn254MulAdd::descriptor()),
            ((13, 1), PlonkBn254U128::descriptor()),
        ];
        let expected = registered
            .iter()
            .map(|(_, descriptor)| descriptor.limits.max_proof_bytes as usize)
            .max()
            .expect("non-empty registry");
        assert_eq!(
            rustcrypto_plonky3_app_max_proof_len(),
            expected,
            "max_proof_len must match the largest registered descriptor budget"
        );
        assert_eq!(rustcrypto_plonky3_app_max_proof_len(), 1 << 20);
        assert_eq!(
            rustcrypto_plonky3_app_max_proof_len(),
            expected_registered_max_proof_len()
        );
        for ((air, revision), descriptor) in registered {
            assert_eq!((descriptor.air_id, descriptor.air_revision), (air, revision));
            let mut buffer = vec![0u8; 64 * 1024];
            let mut written = 0usize;
            assert_eq!(
                unsafe {
                    rustcrypto_plonky3_app_inspect(
                        air,
                        revision,
                        buffer.as_mut_ptr(),
                        buffer.len(),
                        &mut written,
                    )
                },
                rust_crypto_ffi::RUSTCRYPTO_OK,
                "registered pair ({air}, {revision}) must dispatch"
            );
            assert_eq!(&buffer[..8], b"RCP3AIR2");
            assert_eq!(written, descriptor.manifest().unwrap().len());
        }
    }

    #[test]
    fn deposit_fixture_round_trips_through_the_c_abi() {
        let (witness, public) = deposit::fixture();
        let expected = application::encode_public_values::<DepositLike>(&public).unwrap();
        let mut proof = vec![0u8; 1 << 20];
        let mut written = 0usize;
        assert_eq!(
            unsafe {
                rustcrypto_plonky3_app_prove(
                    3,
                    1,
                    witness.as_ptr(),
                    witness.len(),
                    expected.as_ptr(),
                    expected.len(),
                    proof.as_mut_ptr(),
                    proof.len(),
                    &mut written,
                )
            },
            rust_crypto_ffi::RUSTCRYPTO_OK
        );
        proof.truncate(written);
        assert_eq!(
            unsafe {
                rustcrypto_plonky3_app_verify(
                    3,
                    1,
                    proof.as_ptr(),
                    proof.len(),
                    expected.as_ptr(),
                    expected.len(),
                )
            },
            rust_crypto_ffi::RUSTCRYPTO_OK
        );
        assert_eq!(
            unsafe { rustcrypto_plonky3_app_proof_validate(3, 1, proof.as_ptr(), proof.len()) },
            rust_crypto_ffi::RUSTCRYPTO_OK
        );
        let mut altered = expected;
        // Keep the envelope header intact and change the first statement field
        // (offset 62) so the failure is cryptographic, not a format error.
        altered[62] ^= 1;
        assert_eq!(
            unsafe {
                rustcrypto_plonky3_app_verify(
                    3,
                    1,
                    proof.as_ptr(),
                    proof.len(),
                    altered.as_ptr(),
                    altered.len(),
                )
            },
            rust_crypto_ffi::RUSTCRYPTO_ERR_VERIFICATION_FAILED
        );
    }

    #[test]
    fn sponge_and_merkle_exports_are_canonical_and_length_checked() {
        let mut output = [0u8; 32];
        let mut written = 0usize;
        assert_eq!(
            unsafe {
                rustcrypto_plonky3_app_sponge(
                    9,
                    [0u8; 16].as_ptr(),
                    15,
                    output.as_mut_ptr(),
                    output.len(),
                    &mut written,
                )
            },
            rust_crypto_ffi::RUSTCRYPTO_ERR_INVALID_LENGTH
        );
        assert_eq!(written, 0);
        assert_eq!(
            unsafe {
                rustcrypto_plonky3_app_sponge(
                    9,
                    [0u8; 16].as_ptr(),
                    16,
                    output.as_mut_ptr(),
                    output.len(),
                    &mut written,
                )
            },
            rust_crypto_ffi::RUSTCRYPTO_OK
        );
        assert_eq!(written, 32);
    }
}
