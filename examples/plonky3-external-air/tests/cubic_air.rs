//! End-to-end public-API test for the synthetic cubic external AIR.
//!
//! The statement is `y = x^3 + x + 5` with `x = 3` and `y = 35` over the
//! Plonky3 example field. This test uses only the consumer-facing
//! `application::{encode_public_values, prove, verify, validate_proof}` entry
//! points; it does not reach into the AIR trace builder.
//!
//! Proving is intentionally unavailable in verify-only builds, so the whole file
//! is gated the same way as the crate's prover modules.

#![cfg(not(feature = "verify-only"))]

use p3_field::PrimeField64;
use plonky3_external_air::{
    DEPENDENCY_DIGEST, SOURCE_DIGEST, Square,
    cubic::{Cubic, CubicAir},
};
use rust_crypto_ffi::plonky3::{
    application::{self, ApprovedAir},
    config::Val,
    descriptor::{AirDescriptor, AirLimits, AirShape, SchemaField, ValueEncoding},
    error::P3Error,
};

// Canonical application envelope header offsets:
// magic 0..8, version 8..10, profile id 10..14, profile revision 14..18,
// air id 18..22, air revision 22..26, descriptor digest 26..58, body 58..62.
const AIR_ID_RANGE: std::ops::Range<usize> = 18..22;
const AIR_REVISION_RANGE: std::ops::Range<usize> = 22..26;
const DIGEST_RANGE: std::ops::Range<usize> = 26..58;

const ALTERNATE_ROWS: u32 = 128;

static ALTERNATE_PUBLIC_SCHEMA: [SchemaField; 1] = [SchemaField {
    name: "output",
    encoding: ValueEncoding::Field,
}];
static ALTERNATE_WITNESS_SCHEMA: [SchemaField; 1] = [SchemaField {
    name: "input",
    encoding: ValueEncoding::Field,
}];

/// Same relation and shape as `Cubic`, but a different wire identity. It is a
/// trusted local descriptor used only to test that a relabeled proof does not
/// verify as another approved statement.
static ALTERNATE_DESCRIPTOR: AirDescriptor = AirDescriptor {
    air_id: 6,
    air_revision: 1,
    source_digest: SOURCE_DIGEST,
    layout_digest: *b"p3-cubic-alt:relabel-probe;rev1!",
    dependency_digest: DEPENDENCY_DIGEST,
    context_digest: *b"rustcrypto-p3-external-example01",
    public_schema: &ALTERNATE_PUBLIC_SCHEMA,
    witness_schema: &ALTERNATE_WITNESS_SCHEMA,
    shape: AirShape {
        trace_rows: ALTERNATE_ROWS,
        committed_degree_bits: 8,
        trace_width: 1,
        public_count: 1,
        max_constraint_degree: 3,
        constraint_count_bound: 1,
        quotient_chunks: 8,
        next_row_columns: &[],
    },
    limits: AirLimits {
        witness_bytes: 8,
        public_bytes: 62 + 8,
        max_proof_bytes: 1 << 19,
        max_decode_alloc_bytes: 1 << 20,
    },
};

struct AlternateCubic;

impl ApprovedAir for AlternateCubic {
    type Air = CubicAir;

    fn descriptor() -> &'static AirDescriptor {
        &ALTERNATE_DESCRIPTOR
    }

    fn air() -> CubicAir {
        CubicAir
    }
}

fn encode_cubic(output: u64) -> Vec<u8> {
    application::encode_public_values::<Cubic>(&[Val::new(output)]).expect("valid cubic public")
}

#[test]
fn cubic_statement_proves_and_verifies_through_the_public_api() {
    let witness = 3u64.to_le_bytes();
    let expected = encode_cubic(35);

    application::validate_public::<Cubic>(&expected).expect("canonical public envelope");

    let proof = application::prove::<Cubic>(&witness, &expected).expect("honest cubic proof");
    assert!(
        proof.len() <= Cubic::descriptor().limits.max_proof_bytes as usize,
        "proof exceeds the descriptor budget"
    );
    application::validate_proof::<Cubic>(&proof).expect("canonical proof envelope");
    application::verify::<Cubic>(&proof, &expected).expect("honest cubic statement verifies");

    // `validate_proof` is a structural check, not a verification claim.
    let mut structurally_invalid = proof.clone();
    structurally_invalid[0] ^= 1;
    assert!(application::validate_proof::<Cubic>(&structurally_invalid).is_err());
}

#[test]
fn wrong_public_values_and_witnesses_are_rejected() {
    let expected = encode_cubic(35);
    let proof = application::prove::<Cubic>(&3u64.to_le_bytes(), &expected).unwrap();

    for output in [0u64, 34, 36, Val::ORDER_U64 - 1] {
        let wrong = encode_cubic(output);
        assert_eq!(
            application::verify::<Cubic>(&proof, &wrong),
            Err(P3Error::VerificationFailed),
            "proof verified a different public output y = {output}"
        );
    }

    // A wrong witness cannot produce a proof for the honest public output.
    for witness in [4u64, 0, Val::ORDER_U64 - 1] {
        assert_eq!(
            application::prove::<Cubic>(&witness.to_le_bytes(), &expected),
            Err(P3Error::InvalidWitness),
            "x = {witness} must not satisfy y = 35"
        );
    }

    // Length and canonicality failures are distinguished from a false
    // statement.
    assert_eq!(
        application::prove::<Cubic>(&3u32.to_le_bytes(), &expected),
        Err(P3Error::InvalidLength)
    );
    assert_eq!(
        application::prove::<Cubic>(&Val::ORDER_U64.to_le_bytes(), &expected),
        Err(P3Error::InvalidWitness)
    );

    // Non-canonical public field encodings are rejected at decode time.
    let mut noncanonical = expected;
    noncanonical[62..70].copy_from_slice(&Val::ORDER_U64.to_le_bytes());
    assert_eq!(
        application::verify::<Cubic>(&proof, &noncanonical),
        Err(P3Error::InvalidPublicValues)
    );
}

#[test]
fn relabeled_cubic_proof_does_not_verify_as_another_identity() {
    let expected = encode_cubic(35);
    let proof = application::prove::<Cubic>(&3u64.to_le_bytes(), &expected).unwrap();

    let alternate_public = application::encode_public_values::<AlternateCubic>(&[Val::new(35)])
        .expect("alternate public envelope");
    let digest = ALTERNATE_DESCRIPTOR.digest().unwrap();

    let mut relabeled = proof;
    relabeled[AIR_ID_RANGE].copy_from_slice(&ALTERNATE_DESCRIPTOR.air_id.to_le_bytes());
    relabeled[AIR_REVISION_RANGE].copy_from_slice(&ALTERNATE_DESCRIPTOR.air_revision.to_le_bytes());
    relabeled[DIGEST_RANGE].copy_from_slice(&digest);

    // The alternate descriptor has the same shape, so the envelope still
    // decodes; the transcript-bound digest makes verification fail.
    application::validate_proof::<AlternateCubic>(&relabeled)
        .expect("same-shape relabel is structurally valid");
    assert_eq!(
        application::verify::<AlternateCubic>(&relabeled, &alternate_public),
        Err(P3Error::VerificationFailed),
        "a relabeled cubic proof must not verify under another identity"
    );

    // Relabeling to the Square identity also fails; its proof shape differs, so
    // rejection can happen at structural decode time.
    let square_public = application::encode_public_values::<Square>(&[Val::new(49)]).unwrap();
    let mut square_relabel = relabeled;
    square_relabel[AIR_ID_RANGE].copy_from_slice(&Square::descriptor().air_id.to_le_bytes());
    square_relabel[AIR_REVISION_RANGE]
        .copy_from_slice(&Square::descriptor().air_revision.to_le_bytes());
    square_relabel[DIGEST_RANGE].copy_from_slice(&Square::descriptor().digest().unwrap());
    assert!(
        application::verify::<Square>(&square_relabel, &square_public).is_err(),
        "a cubic proof relabeled as Square must not verify"
    );
}
