//! Structural descriptor and envelope checks that run in both prover and
//! verify-only builds. No proving API is used here.

use plonky3_fresh_consumer::{
    AIR_ID, AIR_REVISION, FRESH_DESCRIPTOR, FreshAir, PUBLIC_BYTES, PUBLIC_COUNT, TRACE_ROWS,
    WITNESS_BYTES,
};
use rust_crypto_ffi::plonky3::{
    application,
    config::Val,
    descriptor::{
        APPLICATION_HEADER_BYTES, APPLICATION_PROFILE_ID, APPLICATION_PROFILE_REVISION,
        DescriptorError, resolve_descriptor,
    },
    error::P3Error,
};

fn read_u32(bytes: &[u8], offset: usize) -> u32 {
    u32::from_le_bytes(bytes[offset..offset + 4].try_into().unwrap())
}

#[test]
fn descriptor_is_self_consistent_and_test_identity_is_distinct() {
    assert_eq!(AIR_ID, 0x7000_0001);
    assert_eq!(AIR_REVISION, 7);
    assert_eq!(TRACE_ROWS, 128);
    assert_eq!(PUBLIC_COUNT, 2);
    assert_eq!(PUBLIC_BYTES, 78);
    assert_eq!(WITNESS_BYTES, 16);

    FRESH_DESCRIPTOR.validate().unwrap();
    let key = FRESH_DESCRIPTOR.key().unwrap();
    assert_eq!(key.profile_id, APPLICATION_PROFILE_ID);
    assert_eq!(key.profile_revision, APPLICATION_PROFILE_REVISION);
    assert_eq!((key.air_id, key.air_revision), (AIR_ID, AIR_REVISION));

    let manifest = FRESH_DESCRIPTOR.manifest().unwrap();
    assert_eq!(&manifest[..8], b"RCP3AIR2");
    assert_eq!(read_u32(&manifest, 8), APPLICATION_PROFILE_ID);
    assert_eq!(read_u32(&manifest, 12), APPLICATION_PROFILE_REVISION);
    assert_eq!(read_u32(&manifest, 16), AIR_ID);
    assert_eq!(read_u32(&manifest, 20), AIR_REVISION);

    assert_eq!(
        resolve_descriptor(&[&FRESH_DESCRIPTOR], AIR_ID, AIR_REVISION),
        Ok(&FRESH_DESCRIPTOR)
    );
    assert_eq!(
        resolve_descriptor(&[&FRESH_DESCRIPTOR], AIR_ID, AIR_REVISION + 1),
        Err(DescriptorError::Identity)
    );
}

#[test]
fn public_envelope_uses_current_profile_and_consumer_air_identity() {
    let expected =
        application::encode_public_values::<FreshAir>(&[Val::new(7), Val::new(13)]).unwrap();
    assert_eq!(expected.len(), PUBLIC_BYTES as usize);
    assert_eq!(&expected[..8], b"RCP3PUB2");
    assert_eq!(u16::from_le_bytes(expected[8..10].try_into().unwrap()), 2);
    assert_eq!(read_u32(&expected, 10), 0x5033_0003);
    assert_eq!(read_u32(&expected, 14), 1);
    assert_eq!(read_u32(&expected, 18), 0x7000_0001);
    assert_eq!(read_u32(&expected, 22), 7);
    assert_eq!(&expected[26..58], &FRESH_DESCRIPTOR.digest().unwrap());
    assert_eq!(
        u32::from_le_bytes(expected[58..62].try_into().unwrap()) as usize,
        expected.len() - APPLICATION_HEADER_BYTES
    );
    application::validate_public::<FreshAir>(&expected).unwrap();
}

#[test]
fn retired_profile_identities_are_rejected() {
    let expected =
        application::encode_public_values::<FreshAir>(&[Val::new(7), Val::new(13)]).unwrap();
    for (profile_id, revision) in [(0x5033_0002u32, 1u32), (0x5033_0002, 2), (0x5033_0003, 3)] {
        let mut retired = expected.clone();
        retired[10..14].copy_from_slice(&profile_id.to_le_bytes());
        retired[14..18].copy_from_slice(&revision.to_le_bytes());
        assert_eq!(
            application::validate_public::<FreshAir>(&retired),
            Err(P3Error::InvalidParameter),
            "retired identity {profile_id:#010x}/{revision} must be rejected"
        );
    }
}

#[test]
fn wrong_air_id_revision_and_descriptor_digest_are_rejected() {
    let expected =
        application::encode_public_values::<FreshAir>(&[Val::new(7), Val::new(13)]).unwrap();

    let mut wrong_id = expected.clone();
    wrong_id[18..22].copy_from_slice(&0x7000_0002u32.to_le_bytes());
    assert_eq!(
        application::validate_public::<FreshAir>(&wrong_id),
        Err(P3Error::InvalidParameter)
    );

    let mut wrong_revision = expected.clone();
    wrong_revision[22..26].copy_from_slice(&8u32.to_le_bytes());
    assert_eq!(
        application::validate_public::<FreshAir>(&wrong_revision),
        Err(P3Error::InvalidParameter)
    );

    let mut wrong_digest = expected.clone();
    wrong_digest[26] ^= 0x01;
    assert_eq!(
        application::validate_public::<FreshAir>(&wrong_digest),
        Err(P3Error::InvalidParameter)
    );
}
