//! Rust-side contract for the consumer-owned `rustcrypto_fresh_air_*` C ABI.
//!
//! The Nim acceptance test exercises the same symbols through the emitted
//! static archive. These tests keep pointer/length, dispatch and prover /
//! verify-only behaviour covered without a Nim toolchain.

#[cfg(not(feature = "verify-only"))]
use plonky3_fresh_consumer::WITNESS_BYTES;
use plonky3_fresh_consumer::ffi::{
    rustcrypto_fresh_air_digest_len, rustcrypto_fresh_air_header_len, rustcrypto_fresh_air_inspect,
    rustcrypto_fresh_air_max_proof_len, rustcrypto_fresh_air_max_public_fields,
    rustcrypto_fresh_air_profile_id, rustcrypto_fresh_air_profile_revision,
    rustcrypto_fresh_air_proof_validate, rustcrypto_fresh_air_public_values_validate,
    rustcrypto_fresh_air_verify,
};
use plonky3_fresh_consumer::{
    AIR_ID, AIR_REVISION, FRESH_DESCRIPTOR_VALUE, FreshAir, PUBLIC_BYTES,
};
use rust_crypto_ffi::plonky3::{
    application,
    config::Val,
    descriptor::{
        APPLICATION_HEADER_BYTES, APPLICATION_PROFILE_ID, APPLICATION_PROFILE_REVISION,
        MAX_PUBLIC_FIELDS,
    },
    profile::DIGEST_BYTES,
};
use rust_crypto_ffi::{RUSTCRYPTO_ERR_INVALID_PARAMETER, RUSTCRYPTO_OK};

fn expected_public(x: u64, y: u64) -> Vec<u8> {
    application::encode_public_values::<FreshAir>(&[Val::new(x + y), Val::new(x * x + y)])
        .expect("encode public values")
}

#[test]
fn introspection_matches_the_library_profile_and_descriptor() {
    assert_eq!(rustcrypto_fresh_air_profile_id(), APPLICATION_PROFILE_ID);
    assert_eq!(
        rustcrypto_fresh_air_profile_revision(),
        APPLICATION_PROFILE_REVISION
    );
    assert_eq!(rustcrypto_fresh_air_header_len(), APPLICATION_HEADER_BYTES);
    assert_eq!(rustcrypto_fresh_air_digest_len(), DIGEST_BYTES);
    assert_eq!(rustcrypto_fresh_air_max_public_fields(), MAX_PUBLIC_FIELDS);
    assert_eq!(
        rustcrypto_fresh_air_max_proof_len(),
        FRESH_DESCRIPTOR_VALUE.limits.max_proof_bytes as usize
    );
}

#[test]
fn inspect_writes_the_consumer_descriptor_manifest() {
    let mut buffer = vec![0u8; 4096];
    let mut written = 0usize;
    assert_eq!(
        unsafe {
            rustcrypto_fresh_air_inspect(
                AIR_ID,
                AIR_REVISION,
                buffer.as_mut_ptr(),
                buffer.len(),
                &mut written,
            )
        },
        RUSTCRYPTO_OK
    );
    assert!(written > 24);
    buffer.truncate(written);
    assert_eq!(&buffer[..8], b"RCP3AIR2");
    assert_eq!(
        u32::from_le_bytes(buffer[8..12].try_into().unwrap()),
        APPLICATION_PROFILE_ID
    );
    assert_eq!(
        u32::from_le_bytes(buffer[12..16].try_into().unwrap()),
        APPLICATION_PROFILE_REVISION
    );
    assert_eq!(
        u32::from_le_bytes(buffer[16..20].try_into().unwrap()),
        AIR_ID
    );
    assert_eq!(
        u32::from_le_bytes(buffer[20..24].try_into().unwrap()),
        AIR_REVISION
    );
}

#[test]
fn unknown_air_id_and_revision_are_rejected_by_the_dispatch() {
    let expected = expected_public(3, 4);
    assert_eq!(expected.len(), PUBLIC_BYTES as usize);

    let mut written = 7usize;
    assert_eq!(
        unsafe {
            rustcrypto_fresh_air_inspect(
                0x7000_0002,
                AIR_REVISION,
                core::ptr::null_mut(),
                0,
                &mut written,
            )
        },
        RUSTCRYPTO_ERR_INVALID_PARAMETER
    );
    assert_eq!(written, 0);
    written = 7;
    assert_eq!(
        unsafe {
            rustcrypto_fresh_air_inspect(
                AIR_ID,
                AIR_REVISION + 1,
                core::ptr::null_mut(),
                0,
                &mut written,
            )
        },
        RUSTCRYPTO_ERR_INVALID_PARAMETER
    );
    assert_eq!(written, 0);

    assert_eq!(
        unsafe {
            rustcrypto_fresh_air_proof_validate(
                0x7000_0002,
                AIR_REVISION,
                expected.as_ptr(),
                expected.len(),
            )
        },
        RUSTCRYPTO_ERR_INVALID_PARAMETER
    );
    assert_eq!(
        unsafe {
            rustcrypto_fresh_air_public_values_validate(
                AIR_ID,
                AIR_REVISION + 1,
                expected.as_ptr(),
                expected.len(),
            )
        },
        RUSTCRYPTO_ERR_INVALID_PARAMETER
    );
    assert_eq!(
        unsafe {
            rustcrypto_fresh_air_verify(
                0x7000_0002,
                AIR_REVISION,
                expected.as_ptr(),
                expected.len(),
                expected.as_ptr(),
                expected.len(),
            )
        },
        RUSTCRYPTO_ERR_INVALID_PARAMETER
    );
}

#[cfg(not(feature = "verify-only"))]
#[test]
fn consumer_prover_round_trips_and_rejects_tampering() {
    use plonky3_fresh_consumer::ffi::rustcrypto_fresh_air_prove;

    let (x, y) = (3u64, 4u64);
    let mut witness = Vec::with_capacity(WITNESS_BYTES as usize);
    witness.extend_from_slice(&x.to_le_bytes());
    witness.extend_from_slice(&y.to_le_bytes());
    let expected = expected_public(x, y);

    let mut proof = vec![0u8; rustcrypto_fresh_air_max_proof_len()];
    let mut written = 0usize;
    assert_eq!(
        unsafe {
            rustcrypto_fresh_air_prove(
                AIR_ID,
                AIR_REVISION,
                witness.as_ptr(),
                witness.len(),
                expected.as_ptr(),
                expected.len(),
                proof.as_mut_ptr(),
                proof.len(),
                &mut written,
            )
        },
        RUSTCRYPTO_OK
    );
    assert!(written > APPLICATION_HEADER_BYTES);
    proof.truncate(written);
    assert_eq!(&proof[..8], b"RCP3PRF2");
    assert_eq!(
        u32::from_le_bytes(proof[18..22].try_into().unwrap()),
        AIR_ID
    );
    assert_eq!(
        u32::from_le_bytes(proof[22..26].try_into().unwrap()),
        AIR_REVISION
    );

    assert_eq!(
        unsafe {
            rustcrypto_fresh_air_verify(
                AIR_ID,
                AIR_REVISION,
                proof.as_ptr(),
                proof.len(),
                expected.as_ptr(),
                expected.len(),
            )
        },
        RUSTCRYPTO_OK
    );
    assert_eq!(
        unsafe {
            rustcrypto_fresh_air_proof_validate(AIR_ID, AIR_REVISION, proof.as_ptr(), proof.len())
        },
        RUSTCRYPTO_OK
    );
    assert_eq!(
        unsafe {
            rustcrypto_fresh_air_public_values_validate(
                AIR_ID,
                AIR_REVISION,
                expected.as_ptr(),
                expected.len(),
            )
        },
        RUSTCRYPTO_OK
    );

    let mut tampered = proof.clone();
    let body_start = APPLICATION_HEADER_BYTES;
    let index = body_start + (tampered.len() - body_start) / 2;
    tampered[index] ^= 0x01;
    assert_ne!(
        unsafe {
            rustcrypto_fresh_air_verify(
                AIR_ID,
                AIR_REVISION,
                tampered.as_ptr(),
                tampered.len(),
                expected.as_ptr(),
                expected.len(),
            )
        },
        RUSTCRYPTO_OK
    );

    let mut wrong_public = expected.clone();
    wrong_public[APPLICATION_HEADER_BYTES] ^= 0x01;
    assert_ne!(
        unsafe {
            rustcrypto_fresh_air_verify(
                AIR_ID,
                AIR_REVISION,
                proof.as_ptr(),
                proof.len(),
                wrong_public.as_ptr(),
                wrong_public.len(),
            )
        },
        RUSTCRYPTO_OK
    );
}
