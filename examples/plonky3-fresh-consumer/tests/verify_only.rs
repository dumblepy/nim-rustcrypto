//! Verify-only build contract for the fresh consumer AIR.
//!
//! This test file is only compiled when the consumer feature `verify-only` is
//! enabled. It must not reference `application::prove`, `ProverAir`, or any
//! witness decoder.

#![cfg(feature = "verify-only")]

use plonky3_fresh_consumer::{AIR_ID, AIR_REVISION, FreshAir, PROVER_COMPILED, PUBLIC_BYTES};
use rust_crypto_ffi::plonky3::{
    application,
    config::Val,
    descriptor::{APPLICATION_PROFILE_ID, APPLICATION_PROFILE_REVISION},
};

fn read_u32(bytes: &[u8], offset: usize) -> u32 {
    u32::from_le_bytes(bytes[offset..offset + 4].try_into().unwrap())
}

#[test]
fn prover_implementation_is_not_compiled() {
    assert!(
        !PROVER_COMPILED,
        "the verify-only build must not compile the consumer ProverAir impl"
    );
}

#[test]
fn verify_only_structurally_validates_public_envelope_and_manifest() {
    let expected =
        application::encode_public_values::<FreshAir>(&[Val::new(7), Val::new(13)]).unwrap();
    assert_eq!(expected.len(), PUBLIC_BYTES as usize);
    assert_eq!(&expected[..8], b"RCP3PUB2");
    assert_eq!(read_u32(&expected, 10), APPLICATION_PROFILE_ID);
    assert_eq!(read_u32(&expected, 14), APPLICATION_PROFILE_REVISION);
    assert_eq!(read_u32(&expected, 18), AIR_ID);
    assert_eq!(read_u32(&expected, 22), AIR_REVISION);
    application::validate_public::<FreshAir>(&expected).unwrap();

    let descriptor = application::inspect::<FreshAir>().unwrap();
    let manifest = descriptor.manifest().unwrap();
    assert_eq!(&manifest[..8], b"RCP3AIR2");
    assert_eq!(read_u32(&manifest, 8), APPLICATION_PROFILE_ID);
    assert_eq!(read_u32(&manifest, 12), APPLICATION_PROFILE_REVISION);
    assert_eq!(read_u32(&manifest, 16), AIR_ID);
    assert_eq!(read_u32(&manifest, 20), AIR_REVISION);
    assert_eq!(&manifest[24..56], &descriptor.source_digest);

    // A structurally truncated synthetic proof is rejected without ever
    // entering a proving path.
    let mut synthetic = vec![0u8; 62 + 1];
    synthetic[..8].copy_from_slice(b"RCP3PRF2");
    synthetic[8..10].copy_from_slice(&2u16.to_le_bytes());
    synthetic[10..14].copy_from_slice(&APPLICATION_PROFILE_ID.to_le_bytes());
    synthetic[14..18].copy_from_slice(&APPLICATION_PROFILE_REVISION.to_le_bytes());
    synthetic[18..22].copy_from_slice(&AIR_ID.to_le_bytes());
    synthetic[22..26].copy_from_slice(&AIR_REVISION.to_le_bytes());
    synthetic[26..58].copy_from_slice(&descriptor.digest().unwrap());
    synthetic[58..62].copy_from_slice(&1u32.to_le_bytes());
    assert!(application::validate_proof::<FreshAir>(&synthetic).is_err());
}
