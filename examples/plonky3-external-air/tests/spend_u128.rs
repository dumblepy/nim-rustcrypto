//! P1 / H-FRI consumer test for the single-AIR u128 2-in/2-out composite.
//!
//! This file only uses the external crate's public fixture/constants plus the
//! public `application::{encode_public_values, prove, verify, validate_proof}`
//! API. It exercises one honest proof and reuses it for wrong-public,
//! tampered-proof and schema checks; witness-shaped invalid inputs use the
//! public proving entry point's rejection path. Proving is unavailable in
//! verify-only builds, so the file is gated like the crate's prover modules.

#![cfg(not(feature = "verify-only"))]

use p3_air::check_all_constraints;
use p3_field::PrimeCharacteristicRing;
use plonky3_external_air::spend_u128::{
    self, AIR_ID, AIR_REVISION, MERKLE_DIRECTION_COLUMN, MERKLE_FIRST_ROW, SpendU128, SpendU128Air,
    TRACE_WIDTH, WITNESS_INPUT_0_AMOUNT, WITNESS_INPUT_1_AMOUNT, WITNESS_OUTPUT_0_AMOUNT,
    WITNESS_PATH_0, WITNESS_PATH_0_DIRECTIONS, WITNESS_PATH_1, WITNESS_PATH_1_DIRECTIONS,
};
use rust_crypto_ffi::plonky3::{
    application::{self, ApprovedAir, ProverAir},
    config::Val,
    descriptor::{APPLICATION_HEADER_BYTES, AirDescriptor},
    error::P3Error,
};
use std::sync::OnceLock;

struct Honest {
    witness: Vec<u8>,
    public: Vec<u8>,
    proof: Vec<u8>,
}

/// One deterministic proof shared by all tests. Proving is the expensive part;
/// wrong-public and tampered-proof tests deliberately reuse the same proof so
/// the suite stays reasonably quick without weakening the negative cases.
fn honest() -> &'static Honest {
    static HONEST: OnceLock<Honest> = OnceLock::new();
    HONEST.get_or_init(|| {
        let (witness, public) = spend_u128::fixture();
        application::validate_public::<SpendU128>(&public).expect("canonical public envelope");
        let proof = application::prove::<SpendU128>(&witness, &public).expect("honest proof");
        Honest {
            witness,
            public,
            proof,
        }
    })
}

fn decode_public<A: ApprovedAir>(encoded: &[u8]) -> Vec<Val> {
    A::descriptor()
        .decode_public_body(&encoded[APPLICATION_HEADER_BYTES..])
        .expect("canonical public body")
}

fn encode_public<A: ApprovedAir>(values: &[Val]) -> Vec<u8> {
    application::encode_public_values::<A>(values).expect("valid public values")
}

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

fn bump(value: &mut Val) {
    *value = if *value == Val::ZERO {
        Val::ONE
    } else {
        *value - Val::ONE
    };
}

#[test]
fn spend_u128_honest_composite_proves_and_verifies() {
    let honest = honest();
    application::validate_proof::<SpendU128>(&honest.proof).expect("canonical proof envelope");
    application::verify::<SpendU128>(&honest.proof, &honest.public)
        .expect("honest statement verifies");

    // The same trace must satisfy the AIR constraints directly; this catches
    // an honest proof that only passes because the verifier is weakened.
    let values = decode_public::<SpendU128>(&honest.public);
    let decoded = <SpendU128 as ProverAir>::decode_witness(&honest.witness).unwrap();
    let trace = <SpendU128 as ProverAir>::build_trace(&decoded, &values).unwrap();
    let report = check_all_constraints(&SpendU128Air, &trace, &values, Some(1));
    assert!(report.is_ok(), "honest trace failed: {:?}", report.failures);

    println!(
        "SpendU128 rows={} width={} proof_bytes={}",
        spend_u128::TRACE_ROWS,
        spend_u128::TRACE_WIDTH,
        honest.proof.len()
    );
}

#[test]
fn spend_u128_wrong_root_total_and_fee_are_rejected() {
    let honest = honest();
    let values = decode_public::<SpendU128>(&honest.public);
    let descriptor = SpendU128::descriptor();

    for field in ["root", "total_input", "total_output", "fee"] {
        let offset = public_offset(descriptor, field);
        let mut wrong = values.clone();
        bump(&mut wrong[offset]);
        let wrong_public = encode_public::<SpendU128>(&wrong);
        assert_eq!(
            application::verify::<SpendU128>(&honest.proof, &wrong_public),
            Err(P3Error::VerificationFailed),
            "public field {field:?} was not bound by the proof"
        );
    }

    // A different context changes both leaf hashes and must be rejected too.
    let mut wrong_context = values.clone();
    bump(&mut wrong_context[0]);
    let wrong_context = encode_public::<SpendU128>(&wrong_context);
    assert_eq!(
        application::verify::<SpendU128>(&honest.proof, &wrong_context),
        Err(P3Error::VerificationFailed),
        "public context was not bound by the leaf hashes"
    );
}

#[test]
fn spend_u128_amount_overflow_and_underflow_are_rejected() {
    let honest = honest();

    // in0 = u128::MAX and in1 = 1 overflows the 8-limb checked addition.
    let mut overflow = honest.witness.clone();
    overflow[WITNESS_INPUT_0_AMOUNT..WITNESS_INPUT_0_AMOUNT + 16]
        .copy_from_slice(&u128::MAX.to_le_bytes());
    overflow[WITNESS_INPUT_1_AMOUNT..WITNESS_INPUT_1_AMOUNT + 16]
        .copy_from_slice(&1u128.to_le_bytes());
    assert_eq!(
        application::prove::<SpendU128>(&overflow, &honest.public),
        Err(P3Error::InvalidWitness),
        "in0 + in1 overflow was accepted"
    );

    // out0 + out1 no longer equals the public total_output.
    let mut underflow = honest.witness.clone();
    underflow[WITNESS_OUTPUT_0_AMOUNT..WITNESS_OUTPUT_0_AMOUNT + 16].fill(0);
    assert_eq!(
        application::prove::<SpendU128>(&underflow, &honest.public),
        Err(P3Error::InvalidWitness),
        "an unbalanced output total was accepted"
    );
}

#[test]
fn spend_u128_non_boolean_direction_is_rejected_by_witness_and_air() {
    let honest = honest();

    // The directional byte is decoded as a bool; 2 fails witness decoding.
    let mut malformed = honest.witness.clone();
    malformed[WITNESS_PATH_0_DIRECTIONS] = 2;
    assert_eq!(
        application::prove::<SpendU128>(&malformed, &honest.public),
        Err(P3Error::InvalidWitness),
        "direction byte 2 was accepted by witness decoding"
    );

    // Independently, the AIR column itself must be boolean. Mutating a real
    // Merkle row to 2 must fail the constraint system rather than only the host
    // decoder.
    let values = decode_public::<SpendU128>(&honest.public);
    let decoded = <SpendU128 as ProverAir>::decode_witness(&honest.witness).unwrap();
    let honest_trace = <SpendU128 as ProverAir>::build_trace(&decoded, &values).unwrap();
    let mut non_boolean = honest_trace;
    non_boolean.values[MERKLE_FIRST_ROW * TRACE_WIDTH + MERKLE_DIRECTION_COLUMN] = Val::new(2);
    assert!(
        !check_all_constraints(&SpendU128Air, &non_boolean, &values, Some(1)).is_ok(),
        "direction=2 was accepted by the AIR"
    );
}

#[test]
fn spend_u128_both_merkle_paths_are_independently_bound() {
    let honest = honest();
    // One sibling limb and one direction byte in each lane. `build_trace`
    // recomputes all dependent hashes, so rejection isolates the public-root
    // binding rather than a stale hash row.
    for offset in [
        WITNESS_PATH_0 + 8,
        WITNESS_PATH_1 + 8,
        WITNESS_PATH_0_DIRECTIONS + 5,
        WITNESS_PATH_1_DIRECTIONS + 5,
    ] {
        let mut changed = honest.witness.clone();
        changed[offset] ^= 1;
        assert_eq!(
            application::prove::<SpendU128>(&changed, &honest.public),
            Err(P3Error::InvalidWitness),
            "path byte {offset} was not bound to the shared root"
        );
    }
}

#[test]
fn spend_u128_tampered_proof_is_rejected() {
    let honest = honest();
    let mut tampered = honest.proof.clone();
    let last = tampered.len() - 1;
    tampered[last] ^= 1;
    assert!(
        application::verify::<SpendU128>(&tampered, &honest.public).is_err(),
        "a tampered proof was accepted"
    );
}

#[test]
fn spend_u128_descriptor_pins_public_and_witness_schema() {
    let descriptor = SpendU128::descriptor();
    descriptor.validate().expect("valid pinned descriptor");
    assert_eq!(descriptor.air_id, AIR_ID);
    assert_eq!(descriptor.air_revision, AIR_REVISION);
    assert_eq!(
        descriptor_schema_names(descriptor),
        ["context", "root", "total_input", "total_output", "fee"]
    );
    assert_eq!(descriptor.shape.public_count as usize, 1 + 4 + 8 + 8 + 4);
    assert_eq!(descriptor.shape.trace_rows as usize, spend_u128::TRACE_ROWS);
    assert_eq!(
        descriptor.shape.trace_width as usize,
        spend_u128::TRACE_WIDTH
    );
    assert_eq!(descriptor.shape.max_constraint_degree, 8);
    assert_eq!(descriptor.shape.quotient_chunks, 16);
    assert_eq!(
        descriptor.limits.witness_bytes as usize,
        spend_u128::WITNESS_BYTES
    );

    let names: Vec<&str> = descriptor
        .witness_schema
        .iter()
        .map(|field| field.name)
        .collect();
    assert_eq!(
        &names[..8],
        [
            "input_0_owner",
            "input_0_rho",
            "input_0_amount",
            "input_1_owner",
            "input_1_rho",
            "input_1_amount",
            "output_0_amount",
            "output_1_amount",
        ]
    );
    assert_eq!(names.len(), 8 + 2 * (32 + 1));
    for lane in 0..2 {
        for level in 0..32 {
            let name = format!("path{lane}_{level:02}");
            assert!(
                names.contains(&name.as_str()),
                "missing ordered sibling field {name}"
            );
        }
        assert!(
            names.contains(&format!("path{lane}_directions").as_str()),
            "missing path{lane} directions field"
        );
    }
    // This profile exposes no PRF capability.
    assert!(
        names
            .iter()
            .chain(descriptor.public_schema.iter().map(|field| &field.name))
            .all(|name| !name.to_ascii_lowercase().contains("prf"))
    );
}
