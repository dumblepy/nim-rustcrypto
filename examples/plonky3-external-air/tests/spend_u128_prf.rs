//! P1 / R02 consumer test for the u128 2-in/2-out composite with two PRFs.
//!
//! The test uses only the external crate's public fixture/constants plus the
//! public `application::{encode_public_values, prove, verify, validate_proof}`
//! API and `application_prf` helpers. One deterministic honest proof is shared
//! by all negative cases. Proving is unavailable in verify-only builds, so the
//! file is gated like the crate's prover modules.

#![cfg(not(feature = "verify-only"))]

use p3_air::{AirLayout, SymbolicExpr, check_all_constraints, get_symbolic_constraints};
use p3_field::{PrimeCharacteristicRing, PrimeField64};
use plonky3_external_air::spend_u128::{self, SpendU128};
use plonky3_external_air::spend_u128_prf::{
    self, AIR_ID, AIR_REVISION, LEAF_COLUMN, LEGACY_WEAK_AIR_ID, PRF_KEY_COLUMN, PRF_ROW_START,
    PRF_STEP_COLUMN, PUBLIC_COUNT, SpendU128Prf, SpendU128PrfAir, TRACE_ROWS, TRACE_WIDTH,
    WITNESS_BYTES, WITNESS_INPUT_0_AMOUNT, WITNESS_INPUT_0_OWNER, WITNESS_INPUT_1_AMOUNT,
    WITNESS_INPUT_1_RHO, WITNESS_KEY_0, WITNESS_KEY_1, WITNESS_OUTPUT_1_AMOUNT, WITNESS_PATH_0,
    WITNESS_PATH_1_DIRECTIONS,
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
/// wrong-public and tampered-proof tests deliberately reuse the same proof.
fn honest() -> &'static Honest {
    static HONEST: OnceLock<Honest> = OnceLock::new();
    HONEST.get_or_init(|| {
        let (witness, public) = spend_u128_prf::fixture();
        application::validate_public::<SpendU128Prf>(&public).expect("canonical public envelope");
        let proof = application::prove::<SpendU128Prf>(&witness, &public).expect("honest proof");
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

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

#[test]
fn spend_u128_prf_honest_composite_proves_and_verifies() {
    let honest = honest();
    application::validate_public::<SpendU128Prf>(&honest.public)
        .expect("canonical public envelope");
    application::validate_proof::<SpendU128Prf>(&honest.proof).expect("canonical proof envelope");
    application::verify::<SpendU128Prf>(&honest.proof, &honest.public)
        .expect("honest statement verifies");

    // The same trace must satisfy the AIR constraints directly; this catches
    // an honest proof that only passes because the verifier is weakened.
    let values = decode_public::<SpendU128Prf>(&honest.public);
    let decoded = <SpendU128Prf as ProverAir>::decode_witness(&honest.witness).unwrap();
    let trace = <SpendU128Prf as ProverAir>::build_trace(&decoded, &values).unwrap();
    let report = check_all_constraints(&SpendU128PrfAir, &trace, &values, Some(1));
    assert!(report.is_ok(), "honest trace failed: {:?}", report.failures);

    let layout = AirLayout::from_air(&SpendU128PrfAir);
    let constraints = get_symbolic_constraints(&SpendU128PrfAir, layout);
    let degree = constraints
        .iter()
        .map(SymbolicExpr::degree_multiple)
        .max()
        .unwrap_or(0);
    assert_eq!(degree, 8, "descriptor pins max_constraint_degree=8");
    assert!(
        constraints.len() <= 8192,
        "constraint count {} exceeds the descriptor bound",
        constraints.len()
    );

    eprintln!(
        "SpendU128Prf rows={TRACE_ROWS} width={TRACE_WIDTH} public={PUBLIC_COUNT} \
         witness_bytes={WITNESS_BYTES} proof_bytes={} constraints={} max_degree={} \
         descriptor_digest={}",
        honest.proof.len(),
        constraints.len(),
        degree,
        hex(&SpendU128Prf::descriptor().digest().unwrap())
    );

    assert_eq!(TRACE_ROWS, 128);
    assert_eq!(TRACE_WIDTH, 655);
    assert_eq!(PUBLIC_COUNT, 33);
    assert_eq!(WITNESS_BYTES, 2256);
    assert!(honest.proof.len() > APPLICATION_HEADER_BYTES);
    assert!(honest.proof.len() <= (1 << 20));
}

#[test]
fn spend_u128_prf_binds_every_public_field_and_limb() {
    let honest = honest();
    let values = decode_public::<SpendU128Prf>(&honest.public);
    application::verify::<SpendU128Prf>(&honest.proof, &honest.public).expect("baseline verifies");

    // Context, root limbs, both u128 totals, the fee and all eight PRF digest
    // limbs: every public position must be bound by the proof.
    for position in 0..PUBLIC_COUNT {
        let mut wrong = values.clone();
        bump(&mut wrong[position]);
        let wrong_public = encode_public::<SpendU128Prf>(&wrong);
        assert_eq!(
            application::verify::<SpendU128Prf>(&honest.proof, &wrong_public),
            Err(P3Error::VerificationFailed),
            "public position {position} was not bound by the proof"
        );
    }

    // Field-specific checks keep the schema names and offsets honest.
    let descriptor = SpendU128Prf::descriptor();
    for (name, count) in [
        ("context", 1),
        ("root", 4),
        ("total_input", 8),
        ("total_output", 8),
        ("fee", 4),
        ("prf_0", 4),
        ("prf_1", 4),
    ] {
        let offset = public_offset(descriptor, name);
        let mut wrong = values.clone();
        bump(&mut wrong[offset]);
        let wrong_public = encode_public::<SpendU128Prf>(&wrong);
        assert_eq!(
            application::verify::<SpendU128Prf>(&honest.proof, &wrong_public),
            Err(P3Error::VerificationFailed),
            "public field {name:?} (first of {count}) was not bound"
        );
    }

    let mut wrong_context = values;
    bump(&mut wrong_context[public_offset(descriptor, "context")]);
    let wrong_context = encode_public::<SpendU128Prf>(&wrong_context);
    assert_eq!(
        application::verify::<SpendU128Prf>(&honest.proof, &wrong_context),
        Err(P3Error::VerificationFailed),
        "public context was not bound by the leaf hashes"
    );
}

#[test]
fn spend_u128_prf_rejects_every_key_limb_mutation() {
    let honest = honest();
    for (lane, start) in [(0usize, WITNESS_KEY_0), (1, WITNESS_KEY_1)] {
        for limb in 0..3 {
            let mut changed = honest.witness.clone();
            changed[start + limb * 8] ^= 1;
            assert_eq!(
                application::prove::<SpendU128Prf>(&changed, &honest.public),
                Err(P3Error::InvalidWitness),
                "key lane {lane} limb {limb} was not bound to the public PRF digest"
            );
        }
    }
}

#[test]
fn spend_u128_prf_rejects_note_amount_and_path_mutations() {
    let honest = honest();
    for (offset, description) in [
        (WITNESS_INPUT_0_OWNER, "input 0 owner"),
        (WITNESS_INPUT_1_RHO, "input 1 rho"),
        (WITNESS_PATH_0 + 8, "path 0 sibling"),
        (WITNESS_PATH_1_DIRECTIONS + 5, "path 1 direction"),
    ] {
        let mut changed = honest.witness.clone();
        changed[offset] ^= 1;
        assert_eq!(
            application::prove::<SpendU128Prf>(&changed, &honest.public),
            Err(P3Error::InvalidWitness),
            "{description} was not bound"
        );
    }

    // A changed input amount changes both the leaf and the conservation sum.
    let mut input_amount = honest.witness.clone();
    let mut value = u128::from_le_bytes(
        input_amount[WITNESS_INPUT_0_AMOUNT..WITNESS_INPUT_0_AMOUNT + 16]
            .try_into()
            .unwrap(),
    );
    value += 1;
    input_amount[WITNESS_INPUT_0_AMOUNT..WITNESS_INPUT_0_AMOUNT + 16]
        .copy_from_slice(&value.to_le_bytes());
    assert_eq!(
        application::prove::<SpendU128Prf>(&input_amount, &honest.public),
        Err(P3Error::InvalidWitness),
        "input amount was not bound"
    );

    // A changed input 1 amount also changes the leaf and the total.
    let mut other_input = honest.witness.clone();
    let mut value = u128::from_le_bytes(
        other_input[WITNESS_INPUT_1_AMOUNT..WITNESS_INPUT_1_AMOUNT + 16]
            .try_into()
            .unwrap(),
    );
    value -= 1;
    other_input[WITNESS_INPUT_1_AMOUNT..WITNESS_INPUT_1_AMOUNT + 16]
        .copy_from_slice(&value.to_le_bytes());
    assert_eq!(
        application::prove::<SpendU128Prf>(&other_input, &honest.public),
        Err(P3Error::InvalidWitness),
        "second input amount was not bound"
    );

    // A changed output amount breaks conservation.
    let mut output_amount = honest.witness.clone();
    let mut value = u128::from_le_bytes(
        output_amount[WITNESS_OUTPUT_1_AMOUNT..WITNESS_OUTPUT_1_AMOUNT + 16]
            .try_into()
            .unwrap(),
    );
    value -= 1;
    output_amount[WITNESS_OUTPUT_1_AMOUNT..WITNESS_OUTPUT_1_AMOUNT + 16]
        .copy_from_slice(&value.to_le_bytes());
    assert_eq!(
        application::prove::<SpendU128Prf>(&output_amount, &honest.public),
        Err(P3Error::InvalidWitness),
        "output amount was not bound"
    );
}

#[test]
fn spend_u128_prf_rejects_noncanonical_and_wrong_length_witnesses() {
    let honest = honest();

    let mut noncanonical = honest.witness.clone();
    noncanonical[WITNESS_KEY_0..WITNESS_KEY_0 + 8].copy_from_slice(&Val::ORDER_U64.to_le_bytes());
    assert_eq!(
        application::validate_public::<SpendU128Prf>(&honest.public),
        Ok(())
    );
    assert_eq!(
        application::prove::<SpendU128Prf>(&noncanonical, &honest.public),
        Err(P3Error::InvalidWitness)
    );
    assert_eq!(
        <SpendU128Prf as ProverAir>::decode_witness(&noncanonical),
        Err(P3Error::InvalidWitness)
    );

    let short = &honest.witness[..WITNESS_BYTES - 1];
    assert_eq!(
        application::prove::<SpendU128Prf>(short, &honest.public),
        Err(P3Error::InvalidLength)
    );
    assert_eq!(
        <SpendU128Prf as ProverAir>::decode_witness(short),
        Err(P3Error::InvalidLength)
    );

    let mut long = honest.witness.clone();
    long.push(0);
    assert_eq!(
        application::prove::<SpendU128Prf>(&long, &honest.public),
        Err(P3Error::InvalidLength)
    );
    assert_eq!(
        <SpendU128Prf as ProverAir>::decode_witness(&long),
        Err(P3Error::InvalidLength)
    );
}

#[test]
fn spend_u128_prf_air_rejects_direct_trace_mutations() {
    let honest = honest();
    let values = decode_public::<SpendU128Prf>(&honest.public);
    let decoded = <SpendU128Prf as ProverAir>::decode_witness(&honest.witness).unwrap();
    let trace = <SpendU128Prf as ProverAir>::build_trace(&decoded, &values).unwrap();
    let width = TRACE_WIDTH;

    let mut key = trace.clone();
    key.values[PRF_ROW_START * width + PRF_KEY_COLUMN] += Val::ONE;
    assert!(
        !check_all_constraints(&SpendU128PrfAir, &key, &values, Some(1)).is_ok(),
        "mutated PRF key column was accepted"
    );

    // The PRF context is the full leaf digest. Mutating any of the four leaf
    // limbs on a PRF row must break a constrained relation; there is no
    // separate linear-compression column to mutate any more.
    for limb in 0..4 {
        let mut leaf = trace.clone();
        leaf.values[PRF_ROW_START * width + LEAF_COLUMN + limb] += Val::ONE;
        assert!(
            !check_all_constraints(&SpendU128PrfAir, &leaf, &values, Some(1)).is_ok(),
            "mutated PRF-context leaf limb {limb} was accepted"
        );
    }

    let mut step = trace;
    step.values[PRF_ROW_START * width + PRF_STEP_COLUMN] = Val::ONE;
    assert!(
        !check_all_constraints(&SpendU128PrfAir, &step, &values, Some(1)).is_ok(),
        "mutated PRF lane step was accepted"
    );
}

#[test]
fn spend_u128_prf_descriptor_pins_identity_schema_and_shape() {
    let descriptor = SpendU128Prf::descriptor();
    descriptor.validate().expect("valid pinned descriptor");
    assert_eq!(descriptor.air_id, AIR_ID);
    assert_eq!(descriptor.air_revision, AIR_REVISION);
    assert_eq!(AIR_ID, 8);
    assert_eq!(AIR_REVISION, 1);
    assert_eq!(LEGACY_WEAK_AIR_ID, 7);
    assert_ne!(LEGACY_WEAK_AIR_ID, AIR_ID);
    assert_eq!(
        descriptor_schema_names(descriptor),
        [
            "context",
            "root",
            "total_input",
            "total_output",
            "fee",
            "prf_0",
            "prf_1",
        ]
    );
    assert_eq!(descriptor.shape.public_count as usize, 33);
    assert_eq!(descriptor.shape.public_count as usize, PUBLIC_COUNT);
    assert_eq!(
        descriptor.shape.trace_rows as usize,
        spend_u128_prf::TRACE_ROWS
    );
    assert_eq!(
        descriptor.shape.trace_width as usize,
        spend_u128_prf::TRACE_WIDTH
    );
    assert_eq!(descriptor.shape.max_constraint_degree, 8);
    assert_eq!(descriptor.shape.quotient_chunks, 16);
    // The revision-2 layout/context labels are fixed for AIR 8 and differ from
    // the removed AIR 7 labels.
    assert_eq!(
        &descriptor.layout_digest,
        b"p3-spend-u128-prf-layout-v2-0001"
    );
    assert_eq!(
        &descriptor.context_digest,
        b"rustcrypto-p3-spend-u128-prf02v1"
    );
    assert_eq!(
        descriptor.limits.witness_bytes as usize,
        spend_u128_prf::WITNESS_BYTES
    );
    assert_eq!(
        descriptor.limits.public_bytes as usize,
        APPLICATION_HEADER_BYTES + PUBLIC_COUNT * 8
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
    assert_eq!(
        &names[names.len() - 6..],
        [
            "prf_key0_0",
            "prf_key0_1",
            "prf_key0_2",
            "prf_key1_0",
            "prf_key1_1",
            "prf_key1_2",
        ]
    );
    assert_eq!(names.len(), 8 + 2 * (32 + 1) + 6);

    // The new AIR is independent of the existing spend_u128 AIR: distinct id,
    // revision, schema, descriptor digest and every provenance digest.
    let old = SpendU128::descriptor();
    assert_ne!(descriptor.air_id, old.air_id);
    // Both new AIRs start at revision 1; the revision is scoped by AIR id.
    assert_eq!(descriptor.air_revision, old.air_revision);
    assert_eq!(descriptor.air_revision, 1);
    assert_ne!(descriptor.digest().unwrap(), old.digest().unwrap());
    assert_ne!(descriptor.source_digest, old.source_digest);
    assert_ne!(descriptor.layout_digest, old.layout_digest);
    assert_ne!(descriptor.dependency_digest, old.dependency_digest);
    assert_ne!(descriptor.context_digest, old.context_digest);
    assert_eq!(spend_u128::TRACE_ROWS, 128);
}
