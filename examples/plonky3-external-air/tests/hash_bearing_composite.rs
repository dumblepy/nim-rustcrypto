//! H-FRI: consumer-facing hash-bearing composite tests.
//!
//! These tests only use the example crate's public fixtures plus the
//! `application::{encode_public_values, prove, verify, validate_proof}` API.
//! They exercise the two capabilities that are actually available under the
//! approved HP-4/Goldilocks scope:
//!
//! 1. two Merkle32 memberships with 2-in/2-out value conservation
//!    (`SpendV2`, revision 2 of the `Spend` statement), and
//! 2. a u128 amount range statement (`DepositLike`, revision 1).
//!
//! A single composite that combines u128 amounts with 2-in/2-out value
//! conservation is not provided by this example; see the migration document.
//! PRF is unsupported/unapproved and deliberately absent. The tag and
//! commitment digests below are domain-separated hash outputs, not a PRF, and
//! must not be reused for key derivation or a nullifier PRF.
//!
//! Proving is unavailable in verify-only builds, so the whole file is gated the
//! same way as the crate's prover modules.

#![cfg(not(feature = "verify-only"))]

use p3_field::PrimeCharacteristicRing;
use plonky3_external_air::{
    deposit::DepositLike,
    deposit_v2::DepositV2,
    spend::{self, Spend},
    spend_v2::SpendV2,
};
use rust_crypto_ffi::plonky3::{
    application::{self, ApprovedAir},
    config::Val,
    descriptor::{APPLICATION_HEADER_BYTES, AirDescriptor},
    error::P3Error,
};

/// Decode a canonical public envelope into the AIR field values.
fn decode_public<A: ApprovedAir>(encoded: &[u8]) -> Vec<Val> {
    A::descriptor()
        .decode_public_body(&encoded[APPLICATION_HEADER_BYTES..])
        .expect("canonical public body")
}

/// Re-encode field values with the descriptor-owned schema.
fn encode_public<A: ApprovedAir>(values: &[Val]) -> Vec<u8> {
    application::encode_public_values::<A>(values).expect("valid public values")
}

/// Offset of a named top-level public schema field, in AIR field units.
fn public_offset(descriptor: &AirDescriptor, name: &str) -> usize {
    let mut offset = 0;
    for field in descriptor.public_schema {
        if field.name == name {
            return offset;
        }
        offset += field.encoding.field_count();
    }
    panic!("public field {name:?} is not in the schema");
}

fn descriptor_schema_names(descriptor: &AirDescriptor) -> Vec<&'static str> {
    descriptor
        .public_schema
        .iter()
        .map(|field| field.name)
        .collect()
}

#[test]
fn spend_v2_two_memberships_and_value_conservation_reject_wrong_publics() {
    // The revision-1 fixture already produces the shared witness/public body;
    // revision 2 keeps the same schema and relation (see spend_v2 tests).
    let (witness, v1_public) = spend::fixture();
    let values = decode_public::<SpendV2>(&v1_public);
    let public = encode_public::<SpendV2>(&values);

    application::validate_public::<SpendV2>(&public).expect("canonical public envelope");
    let proof = application::prove::<SpendV2>(&witness, &public).expect("honest 2x2 proof");
    application::validate_proof::<SpendV2>(&proof).expect("canonical proof envelope");
    application::verify::<SpendV2>(&proof, &public).expect("honest 2x2 statement verifies");

    let descriptor = SpendV2::descriptor();
    for field in ["root", "tag_0", "fee"] {
        let offset = public_offset(descriptor, field);
        let mut wrong = values.clone();
        wrong[offset] += Val::ONE;
        let wrong_public = encode_public::<SpendV2>(&wrong);
        assert_eq!(
            application::verify::<SpendV2>(&proof, &wrong_public),
            Err(P3Error::VerificationFailed),
            "public field {field:?} was not bound by the proof"
        );
    }

    // Output amounts are private in this fixture, so an inflated output amount
    // must be rejected at proving time instead of being exposed as a public
    // input. Output 0 starts at note byte 2 * 24 and its amount occupies the
    // final eight bytes of the 24-byte note.
    let mut inflated = witness.clone();
    inflated[2 * 24 + 16..2 * 24 + 24].copy_from_slice(&1_000u64.to_le_bytes());
    assert_eq!(
        application::prove::<SpendV2>(&inflated, &public),
        Err(P3Error::InvalidWitness),
        "an inflated output amount was not rejected"
    );

    // A tampered proof must not verify, even though the public statement is
    // unchanged and structurally canonical.
    let mut tampered = proof.clone();
    let last = tampered.len() - 1;
    tampered[last] ^= 1;
    assert!(
        application::verify::<SpendV2>(&tampered, &public).is_err(),
        "a tampered proof was accepted"
    );
}

#[test]
fn deposit_u128_range_rejects_wrong_and_inflated_amounts() {
    let (witness, public_values) = plonky3_external_air::deposit::fixture();
    let public = application::encode_public_values::<DepositLike>(&public_values)
        .expect("valid deposit public values");

    application::validate_public::<DepositLike>(&public).expect("canonical public envelope");
    let proof = application::prove::<DepositLike>(&witness, &public).expect("honest u128 proof");
    application::validate_proof::<DepositLike>(&proof).expect("canonical proof envelope");
    application::verify::<DepositLike>(&proof, &public).expect("honest u128 statement verifies");

    let descriptor = DepositLike::descriptor();
    let amount_offset = public_offset(descriptor, "amount");
    let mut wrong = public_values.to_vec();
    // The fixture amount is the maximum u128, so move one 16-bit limb down
    // rather than overflowing the range encoding.
    wrong[amount_offset] -= Val::ONE;
    let wrong_public = application::encode_public_values::<DepositLike>(&wrong).unwrap();
    assert_eq!(
        application::verify::<DepositLike>(&proof, &wrong_public),
        Err(P3Error::VerificationFailed),
        "a different public u128 amount was not rejected"
    );

    // U128 public limbs above 16 bits are outside the range encoding, so the
    // descriptor rejects them before proof verification.
    let mut out_of_range = public_values.to_vec();
    out_of_range[amount_offset] = Val::new(u64::from(u16::MAX) + 1);
    assert_eq!(
        application::encode_public_values::<DepositLike>(&out_of_range),
        Err(P3Error::InvalidPublicValues),
        "an out-of-range u128 limb was accepted"
    );

    // The public opening binds the private amount. The fixture amount is
    // `u128::MAX`, so an amount above u128 cannot be represented; instead use a
    // different in-range value to show that the commitment/public binding
    // rejects a witness opening that does not match the statement.
    let mut altered = witness;
    altered[32..].copy_from_slice(&1u128.to_le_bytes()); // third 16-byte group
    assert_eq!(
        application::prove::<DepositLike>(&altered, &public),
        Err(P3Error::InvalidWitness),
        "an altered private u128 amount was not rejected"
    );
}

#[test]
fn example_descriptors_expose_no_prf_capability() {
    let spend_public = [
        "context",
        "root",
        "tag_0",
        "tag_1",
        "output_0",
        "output_1",
        "fee",
        "recipient",
        "expiry",
    ];
    assert_eq!(
        descriptor_schema_names(Spend::descriptor()),
        spend_public,
        "Spend public schema changed"
    );
    assert_eq!(
        descriptor_schema_names(SpendV2::descriptor()),
        spend_public,
        "SpendV2 public schema changed"
    );

    // PRF is a separate approval gate (H3). The example only exposes unkeyed
    // domain-separated commitments/tags and Merkle compression. Those hashes
    // are not a PRF and must not be used for key derivation or a nullifier PRF.
    for (label, descriptor) in [
        ("Spend", Spend::descriptor()),
        ("SpendV2", SpendV2::descriptor()),
        ("DepositLike", DepositLike::descriptor()),
        ("DepositV2", DepositV2::descriptor()),
    ] {
        for field in descriptor
            .public_schema
            .iter()
            .chain(descriptor.witness_schema)
        {
            let name = field.name.to_ascii_lowercase();
            assert!(
                !name.contains("prf"),
                "{label} unexpectedly exposes PRF field {:?}",
                field.name
            );
        }
    }
}
