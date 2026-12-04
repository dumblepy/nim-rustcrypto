//! Native prove/verify contract for the fresh consumer AIR.
//!
//! Excluded from the consumer's `verify-only` build, which must not compile
//! the `ProverAir` implementation or reference `application::prove`.

#![cfg(not(feature = "verify-only"))]

use p3_field::PrimeField64;
use plonky3_fresh_consumer::{
    AIR_ID, AIR_REVISION, FRESH_DESCRIPTOR, FRESH_DESCRIPTOR_VALUE, FreshAir, FreshAirType,
};
use rust_crypto_ffi::plonky3::{
    application::{self, ApprovedAir},
    config::Val,
    descriptor::{
        APPLICATION_HEADER_BYTES, APPLICATION_PROFILE_ID, APPLICATION_PROFILE_REVISION,
        AirDescriptor,
    },
    error::P3Error,
};

fn witness_bytes(x: u64, y: u64) -> Vec<u8> {
    let mut bytes = Vec::with_capacity(16);
    bytes.extend_from_slice(&x.to_le_bytes());
    bytes.extend_from_slice(&y.to_le_bytes());
    bytes
}

/// Independently computed expected public values: (x + y, x*x + y).
fn expected_bytes(x: u64, y: u64) -> Vec<u8> {
    application::encode_public_values::<FreshAir>(&[Val::new(x + y), Val::new(x * x + y)]).unwrap()
}

fn read_u32(bytes: &[u8], offset: usize) -> u32 {
    u32::from_le_bytes(bytes[offset..offset + 4].try_into().unwrap())
}

#[test]
fn honest_witness_proves_verifies_and_validates() {
    let witness = witness_bytes(3, 4);
    let expected = expected_bytes(3, 4);

    let proof = application::prove::<FreshAir>(&witness, &expected).unwrap();
    assert!(proof.len() <= FRESH_DESCRIPTOR.limits.max_proof_bytes as usize);
    assert_eq!(&proof[..8], b"RCP3PRF2");
    assert_eq!(read_u32(&proof, 10), APPLICATION_PROFILE_ID);
    assert_eq!(read_u32(&proof, 14), APPLICATION_PROFILE_REVISION);
    assert_eq!(read_u32(&proof, 18), AIR_ID);
    assert_eq!(read_u32(&proof, 22), AIR_REVISION);
    assert_eq!(&proof[26..58], &FRESH_DESCRIPTOR.digest().unwrap());
    assert_eq!(
        u32::from_le_bytes(proof[58..62].try_into().unwrap()) as usize,
        proof.len() - APPLICATION_HEADER_BYTES
    );

    application::validate_public::<FreshAir>(&expected).unwrap();
    application::validate_proof::<FreshAir>(&proof).unwrap();
    application::verify::<FreshAir>(&proof, &expected).unwrap();
}

#[test]
fn wrong_public_values_are_rejected_by_prove_and_verify() {
    let good = expected_bytes(3, 4);
    let wrong = expected_bytes(3, 5);

    assert_eq!(
        application::prove::<FreshAir>(&witness_bytes(3, 4), &wrong),
        Err(P3Error::InvalidWitness)
    );

    let proof = application::prove::<FreshAir>(&witness_bytes(3, 4), &good).unwrap();
    assert_eq!(
        application::verify::<FreshAir>(&proof, &wrong),
        Err(P3Error::VerificationFailed)
    );
}

#[test]
fn wrong_witness_length_and_noncanonical_witness_are_rejected() {
    let expected = expected_bytes(3, 4);
    assert_eq!(
        application::prove::<FreshAir>(&[0u8; 15], &expected),
        Err(P3Error::InvalidLength)
    );

    let mut noncanonical = witness_bytes(3, 4);
    noncanonical[0..8].copy_from_slice(&Val::ORDER_U64.to_le_bytes());
    assert_eq!(
        application::prove::<FreshAir>(&noncanonical, &expected),
        Err(P3Error::InvalidWitness)
    );
}

#[test]
fn tampered_proof_is_rejected() {
    let expected = expected_bytes(3, 4);
    let proof = application::prove::<FreshAir>(&witness_bytes(3, 4), &expected).unwrap();

    let mut tampered = proof;
    let body_start = APPLICATION_HEADER_BYTES;
    let index = body_start + (tampered.len() - body_start) / 2;
    tampered[index] ^= 0x01;
    assert!(
        application::verify::<FreshAir>(&tampered, &expected).is_err(),
        "a modified proof body must not verify"
    );
}

#[test]
fn wrong_air_type_descriptor_id_revision_and_digest_are_rejected() {
    struct OtherFreshAir;
    static OTHER_DESCRIPTOR: AirDescriptor = AirDescriptor {
        air_id: 0x7000_0002,
        context_digest: [0x55; 32],
        ..FRESH_DESCRIPTOR_VALUE
    };

    impl ApprovedAir for OtherFreshAir {
        type Air = FreshAirType;

        fn descriptor() -> &'static AirDescriptor {
            &OTHER_DESCRIPTOR
        }

        fn air() -> Self::Air {
            FreshAirType
        }
    }

    let expected = expected_bytes(3, 4);
    let proof = application::prove::<FreshAir>(&witness_bytes(3, 4), &expected).unwrap();

    // The envelope is bound to FreshAir; selecting a different consumer AIR
    // type fails before any proof decode.
    assert_eq!(
        application::validate_public::<OtherFreshAir>(&expected),
        Err(P3Error::InvalidParameter)
    );
    assert_eq!(
        application::verify::<OtherFreshAir>(&proof, &expected),
        Err(P3Error::InvalidParameter)
    );

    // Explicitly relabel the envelope to the other trusted descriptor. The
    // structure is accepted, but the descriptor digest is part of the
    // Fiat-Shamir transcript, so the proof cannot verify under the new
    // identity.
    let mut relabeled_public = expected.clone();
    let mut relabeled_proof = proof.clone();
    for bytes in [&mut relabeled_public, &mut relabeled_proof] {
        bytes[18..22].copy_from_slice(&OTHER_DESCRIPTOR.air_id.to_le_bytes());
        bytes[22..26].copy_from_slice(&OTHER_DESCRIPTOR.air_revision.to_le_bytes());
        bytes[26..58].copy_from_slice(&OTHER_DESCRIPTOR.digest().unwrap());
    }
    application::validate_public::<OtherFreshAir>(&relabeled_public).unwrap();
    application::validate_proof::<OtherFreshAir>(&relabeled_proof).unwrap();
    assert_eq!(
        application::verify::<OtherFreshAir>(&relabeled_proof, &relabeled_public),
        Err(P3Error::VerificationFailed)
    );

    // Header-only identity changes are rejected structurally.
    let mut wrong_id = proof.clone();
    wrong_id[18..22].copy_from_slice(&0x7000_0002u32.to_le_bytes());
    assert_eq!(
        application::validate_proof::<FreshAir>(&wrong_id),
        Err(P3Error::InvalidParameter)
    );

    let mut wrong_revision = proof.clone();
    wrong_revision[22..26].copy_from_slice(&8u32.to_le_bytes());
    assert_eq!(
        application::validate_proof::<FreshAir>(&wrong_revision),
        Err(P3Error::InvalidParameter)
    );
    assert_eq!(
        application::verify::<FreshAir>(&wrong_revision, &expected),
        Err(P3Error::InvalidParameter)
    );

    let mut wrong_digest = proof;
    wrong_digest[26] ^= 0x01;
    assert_eq!(
        application::validate_proof::<FreshAir>(&wrong_digest),
        Err(P3Error::InvalidParameter)
    );
    assert_eq!(
        application::verify::<FreshAir>(&wrong_digest, &expected),
        Err(P3Error::InvalidParameter)
    );
}
