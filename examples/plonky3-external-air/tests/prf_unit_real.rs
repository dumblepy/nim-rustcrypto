//! Real proof, negative matrix and independent reference for P1 AIR 9.
//!
//! This suite exercises the single-AIR PRF unit statement through the real
//! `application::prove` / `validate_proof` / `verify` path. It is deliberately
//! not an AIR-only or `MockProver` check: every witness-level negative runs the
//! real prover and, when the prover still emits a proof, the real verifier.
//!
//! One deterministic honest proof is shared by the read-only negative cases.
//! Proving is unavailable in verify-only builds, so the file is gated like the
//! crate's prover modules.

#![cfg(not(feature = "verify-only"))]

use std::sync::OnceLock;

use p3_air::{AirLayout, SymbolicExpr, check_all_constraints, get_symbolic_constraints};
use p3_field::{PrimeCharacteristicRing, PrimeField64};
use plonky3_external_air::prf_unit::{
    self, AIR_ID, AIR_REVISION, CONTEXT_COLUMN, DOMAIN_COLUMN, HASH_COLUMN, KEY_COLUMN,
    PUBLIC_COUNT, PrfUnit, PrfUnitAir, TRACE_ROWS, TRACE_WIDTH, WITNESS_BYTES, WITNESS_CONTEXT,
    WITNESS_DOMAIN, WITNESS_KEY,
};
use rust_crypto_ffi::plonky3::{
    application::{self, ApprovedAir, ProverAir},
    application_hash::SpongeBlock,
    application_prf::{
        PRF_CAPACITY_TAGS, PRF_CONTEXT_ELEMS, PRF_KEY_ELEMS, PRF_MULTI_DOMAIN,
        PRF_MULTI_MESSAGE_LEN, PrfKey, prf_native_multi,
    },
    config::Val,
    descriptor::{APPLICATION_HEADER_BYTES, AirDescriptor},
    error::P3Error,
    profile::{RATE, STATE_WIDTH},
};

struct Honest {
    witness: Vec<u8>,
    public: Vec<u8>,
    proof: Vec<u8>,
}

/// One deterministic proof shared by all read-only negative tests.
fn honest() -> &'static Honest {
    static HONEST: OnceLock<Honest> = OnceLock::new();
    HONEST.get_or_init(|| {
        let (witness, public) = prf_unit::fixture();
        application::validate_public::<PrfUnit>(&public).expect("canonical public envelope");
        let proof = application::prove::<PrfUnit>(&witness, &public).expect("honest proof");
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

/// Builds a canonical 64-byte witness for an explicit key/domain/context.
fn witness_for(key: &PrfKey, domain: Val, context: &[Val; PRF_CONTEXT_ELEMS]) -> Vec<u8> {
    let mut witness = Vec::with_capacity(WITNESS_BYTES);
    witness.extend_from_slice(&key.to_canonical_bytes());
    witness.extend_from_slice(&domain.as_canonical_u64().to_le_bytes());
    for limb in context {
        witness.extend_from_slice(&limb.as_canonical_u64().to_le_bytes());
    }
    assert_eq!(witness.len(), WITNESS_BYTES);
    witness
}

/// Independent revision 3 reference: the pinned upstream permutation plus a
/// hand-written Pad10 frame over `[domain, context[0..4]]`.
///
/// It uses `application_prf` framing constants and the library's permutation
/// wrapper, but it does **not** call `SpongeBlock`, `eval_prf_multi`,
/// `write_prf_row_multi` or `prf_native_multi` to produce the expected value.
fn reference_prf_multi(
    key: &[Val; PRF_KEY_ELEMS],
    domain: Val,
    context: &[Val; PRF_CONTEXT_ELEMS],
) -> [Val; 4] {
    let mut state = [Val::ZERO; STATE_WIDTH];
    for (lane, (limb, tag)) in key.iter().zip(PRF_CAPACITY_TAGS.iter()).enumerate() {
        state[RATE + lane] = *limb + *tag;
    }
    state[0] = domain;
    state[1..=PRF_CONTEXT_ELEMS].copy_from_slice(context);
    state[PRF_MULTI_MESSAGE_LEN] = Val::new(PRF_MULTI_DOMAIN as u64 + 1);
    for lane in PRF_MULTI_MESSAGE_LEN + 1..RATE {
        state[lane] = Val::ZERO;
    }
    rust_crypto_ffi::plonky3::hash::permute(&mut state);
    core::array::from_fn(|i| state[i])
}

/// Real-path rejection: either the prover refuses the witness, or a proof it
/// still emits is rejected by the real verifier.
fn assert_real_rejection(witness: &[u8], public: &[u8], label: &str) {
    match application::prove::<PrfUnit>(witness, public) {
        Err(error) => assert_eq!(
            error,
            P3Error::InvalidWitness,
            "{label}: unexpected real prover error {error:?}"
        ),
        Ok(proof) => assert!(
            application::verify::<PrfUnit>(&proof, public).is_err(),
            "{label}: an invalid statement was accepted by real verification"
        ),
    }
}

#[test]
fn honest_unit_prf_proves_and_verifies() {
    let honest = honest();
    application::validate_public::<PrfUnit>(&honest.public).expect("canonical public envelope");
    application::validate_proof::<PrfUnit>(&honest.proof).expect("canonical proof envelope");
    application::verify::<PrfUnit>(&honest.proof, &honest.public)
        .expect("honest statement verifies");

    // The same trace must satisfy the AIR constraints directly, so an honest
    // proof cannot pass only because the verifier is weakened.
    let values = decode_public::<PrfUnit>(&honest.public);
    let decoded = <PrfUnit as ProverAir>::decode_witness(&honest.witness).unwrap();
    let trace = <PrfUnit as ProverAir>::build_trace(&decoded, &values).unwrap();
    let report = check_all_constraints(&PrfUnitAir, &trace, &values, Some(1));
    assert!(report.is_ok(), "honest trace failed: {:?}", report.failures);

    let layout = AirLayout::from_air(&PrfUnitAir);
    let constraints = get_symbolic_constraints(&PrfUnitAir, layout);
    let degree = constraints
        .iter()
        .map(SymbolicExpr::degree_multiple)
        .max()
        .unwrap_or(0);
    assert_eq!(
        degree,
        PrfUnit::descriptor().shape.max_constraint_degree as usize,
        "descriptor must pin the exact symbolic maximum degree"
    );
    assert!(
        constraints.len() <= PrfUnit::descriptor().shape.constraint_count_bound as usize,
        "constraint count {} exceeds the descriptor bound",
        constraints.len()
    );

    assert_eq!(AIR_ID, 9);
    assert_eq!(AIR_REVISION, 1);
    assert_eq!(TRACE_ROWS, 128);
    assert_eq!(TRACE_WIDTH, 380);
    assert_eq!(PUBLIC_COUNT, 4);
    assert_eq!(WITNESS_BYTES, 64);
    assert_eq!(SpongeBlock::width(), 372);
    assert!(honest.proof.len() > APPLICATION_HEADER_BYTES);
    assert!(honest.proof.len() <= (1 << 20));

    eprintln!(
        "PrfUnit rows={TRACE_ROWS} width={TRACE_WIDTH} public={PUBLIC_COUNT} \
         witness_bytes={WITNESS_BYTES} proof_bytes={} constraints={} max_degree={} \
         descriptor_digest={}",
        honest.proof.len(),
        constraints.len(),
        degree,
        hex(&PrfUnit::descriptor().digest().unwrap())
    );
}

#[test]
fn every_public_digest_limb_mutation_is_rejected_by_real_verification() {
    let honest = honest();
    let values = decode_public::<PrfUnit>(&honest.public);
    application::verify::<PrfUnit>(&honest.proof, &honest.public).expect("baseline verifies");

    for position in 0..PUBLIC_COUNT {
        let mut wrong = values.clone();
        bump(&mut wrong[position]);
        let wrong_public = encode_public::<PrfUnit>(&wrong);
        assert_eq!(
            application::verify::<PrfUnit>(&honest.proof, &wrong_public),
            Err(P3Error::VerificationFailed),
            "public digest limb {position} was not bound by the proof"
        );
    }
}

#[test]
fn every_key_domain_and_context_mutation_is_rejected_by_real_proving() {
    let honest = honest();

    for limb in 0..PRF_KEY_ELEMS {
        let mut changed = honest.witness.clone();
        changed[WITNESS_KEY + limb * 8] ^= 1;
        assert_real_rejection(
            &changed,
            &honest.public,
            &format!("key limb {limb} mutation"),
        );
    }

    let mut changed = honest.witness.clone();
    changed[WITNESS_DOMAIN] ^= 1;
    assert_real_rejection(&changed, &honest.public, "domain mutation");

    for limb in 0..PRF_CONTEXT_ELEMS {
        let mut changed = honest.witness.clone();
        changed[WITNESS_CONTEXT + limb * 8] ^= 1;
        assert_real_rejection(
            &changed,
            &honest.public,
            &format!("context limb {limb} mutation"),
        );
    }
}

#[test]
fn direct_trace_mutations_are_rejected_by_the_air() {
    let honest = honest();
    let values = decode_public::<PrfUnit>(&honest.public);
    let decoded = <PrfUnit as ProverAir>::decode_witness(&honest.witness).unwrap();
    let trace = <PrfUnit as ProverAir>::build_trace(&decoded, &values).unwrap();

    let digest_column = HASH_COLUMN + SpongeBlock::digest_offset();
    let mutations: [(&str, usize); 9] = [
        ("row 0 key limb 0", KEY_COLUMN),
        ("row 0 key limb 2", KEY_COLUMN + PRF_KEY_ELEMS - 1),
        ("row 0 domain", DOMAIN_COLUMN),
        ("row 0 context limb 0", CONTEXT_COLUMN),
        (
            "row 0 context limb 3",
            CONTEXT_COLUMN + PRF_CONTEXT_ELEMS - 1,
        ),
        ("row 0 sponge input lane", HASH_COLUMN),
        ("row 0 digest limb", digest_column),
        ("row 10 key limb 1", 10 * TRACE_WIDTH + KEY_COLUMN + 1),
        (
            "row 10 context limb 2",
            10 * TRACE_WIDTH + CONTEXT_COLUMN + 2,
        ),
    ];
    for (label, index) in mutations {
        let mut changed = trace.clone();
        changed.values[index] += Val::ONE;
        assert!(
            !check_all_constraints(&PrfUnitAir, &changed, &values, Some(1)).is_ok(),
            "direct trace mutation ({label}) was accepted by the AIR"
        );
    }
}

/// Regression vector for the removed 4-to-1 linear context map.
///
/// `context_a = [0, 1, 0, 0]` and `context_b = [2^32, 0, 0, 0]` collided under
/// the old AIR 7 linear map. The revision 3 profile absorbs all four limbs in
/// canonical order, so the PRF outputs differ. Each honest leaf gets its own
/// real proof and neither proof verifies against the other leaf's public.
#[test]
fn full_digest_context_separates_the_removed_linear_collision() {
    let key = PrfKey::from_limbs([
        Val::new(0x0123_4567_89ab_cdef),
        Val::new(0xfedc_ba98_7654_3210),
        Val::new(0x0f1e_2d3c_4b5a_6978),
    ]);
    let domain = Val::new(1);
    let base = Val::new(1 << 32);
    let old_linear = |context: &[Val; PRF_CONTEXT_ELEMS]| {
        context[0]
            + context[1] * base
            + context[2] * (base * base)
            + context[3] * (base * base * base)
    };
    let context_a = [Val::ZERO, Val::ONE, Val::ZERO, Val::ZERO];
    let context_b = [base, Val::ZERO, Val::ZERO, Val::ZERO];
    assert_eq!(
        old_linear(&context_a),
        old_linear(&context_b),
        "the removed linear map must collide on this vector"
    );

    let digest_a = prf_native_multi(&key, domain, &context_a);
    let digest_b = prf_native_multi(&key, domain, &context_b);
    assert_ne!(
        digest_a, digest_b,
        "the multi-context PRF must not inherit the linear collision"
    );
    assert_eq!(
        reference_prf_multi(key.limbs(), domain, &context_a),
        digest_a
    );
    assert_eq!(
        reference_prf_multi(key.limbs(), domain, &context_b),
        digest_b
    );

    let witness_a = witness_for(&key, domain, &context_a);
    let witness_b = witness_for(&key, domain, &context_b);
    let public_a = encode_public::<PrfUnit>(&digest_a);
    let public_b = encode_public::<PrfUnit>(&digest_b);

    let proof_a = application::prove::<PrfUnit>(&witness_a, &public_a).expect("leaf a proof");
    let proof_b = application::prove::<PrfUnit>(&witness_b, &public_b).expect("leaf b proof");
    application::verify::<PrfUnit>(&proof_a, &public_a).expect("leaf a verifies");
    application::verify::<PrfUnit>(&proof_b, &public_b).expect("leaf b verifies");

    assert_eq!(
        application::verify::<PrfUnit>(&proof_a, &public_b),
        Err(P3Error::VerificationFailed),
        "leaf a proof was accepted for leaf b"
    );
    assert_eq!(
        application::verify::<PrfUnit>(&proof_b, &public_a),
        Err(P3Error::VerificationFailed),
        "leaf b proof was accepted for leaf a"
    );
}

#[test]
fn independent_reference_matches_prf_native_multi() {
    // The honest fixture: recompute from raw witness bytes with the independent
    // frame only, then compare with the production helper and the public body.
    let honest = honest();
    let values = decode_public::<PrfUnit>(&honest.public);
    let encoded_key: [u8; PRF_KEY_ELEMS * 8] = honest.witness[WITNESS_KEY..WITNESS_DOMAIN]
        .try_into()
        .unwrap();
    let key = PrfKey::from_canonical_bytes(encoded_key).expect("canonical key");
    let domain = Val::new(u64::from_le_bytes(
        honest.witness[WITNESS_DOMAIN..WITNESS_CONTEXT]
            .try_into()
            .unwrap(),
    ));
    let context: [Val; PRF_CONTEXT_ELEMS] = core::array::from_fn(|i| {
        Val::new(u64::from_le_bytes(
            honest.witness[WITNESS_CONTEXT + i * 8..WITNESS_CONTEXT + (i + 1) * 8]
                .try_into()
                .unwrap(),
        ))
    });

    let independent = reference_prf_multi(key.limbs(), domain, &context);
    assert_eq!(independent, prf_native_multi(&key, domain, &context));
    assert_eq!(independent.as_slice(), values.as_slice());

    // Key, domain and context edges exercise the same independent frame.
    let p_minus_one = Val::new(Val::ORDER_U64 - 1);
    let base_context = [Val::new(1), Val::new(2), Val::new(3), Val::new(4)];
    for lane in 0..PRF_KEY_ELEMS {
        for value in [Val::ZERO, Val::ONE, p_minus_one] {
            let mut limbs = *key.limbs();
            limbs[lane] = value;
            let candidate = PrfKey::from_limbs(limbs);
            assert_eq!(
                reference_prf_multi(candidate.limbs(), domain, &base_context),
                prf_native_multi(&candidate, domain, &base_context),
                "key limb {lane} edge mismatch"
            );
        }
    }
    for lane in 0..PRF_CONTEXT_ELEMS {
        for value in [Val::ZERO, Val::ONE, p_minus_one] {
            let mut context = base_context;
            context[lane] = value;
            assert_eq!(
                reference_prf_multi(key.limbs(), domain, &context),
                prf_native_multi(&key, domain, &context),
                "context limb {lane} edge mismatch"
            );
        }
    }
    for value in [Val::ZERO, Val::ONE, p_minus_one] {
        assert_eq!(
            reference_prf_multi(key.limbs(), value, &base_context),
            prf_native_multi(&key, value, &base_context),
            "domain edge mismatch"
        );
    }
}

#[test]
fn descriptor_pins_identity_schema_and_shape() {
    let descriptor = PrfUnit::descriptor();
    descriptor.validate().expect("valid pinned descriptor");
    assert_eq!(descriptor.air_id, AIR_ID);
    assert_eq!(descriptor.air_revision, AIR_REVISION);
    assert_eq!(descriptor.air_revision, 1);
    assert_eq!(
        descriptor
            .public_schema
            .iter()
            .map(|field| field.name)
            .collect::<Vec<_>>(),
        ["prf_digest"]
    );
    assert_eq!(
        descriptor
            .witness_schema
            .iter()
            .map(|field| field.name)
            .collect::<Vec<_>>(),
        [
            "prf_key0",
            "prf_key1",
            "prf_key2",
            "prf_domain",
            "prf_context0",
            "prf_context1",
            "prf_context2",
            "prf_context3",
        ]
    );
    assert_eq!(descriptor.shape.public_count as usize, PUBLIC_COUNT);
    assert_eq!(descriptor.shape.trace_rows as usize, TRACE_ROWS);
    assert_eq!(descriptor.shape.trace_width as usize, TRACE_WIDTH);
    assert_eq!(descriptor.shape.max_constraint_degree, 7);
    assert_eq!(descriptor.shape.quotient_chunks, 16);
    assert_eq!(
        &descriptor.layout_digest,
        b"p3-prf-unit-layout-v1-0000000000"
    );
    assert_eq!(
        &descriptor.context_digest,
        b"rustcrypto-p3-prf-unit-layout-01"
    );
    assert_eq!(descriptor.limits.witness_bytes as usize, WITNESS_BYTES);
    assert_eq!(
        descriptor.limits.public_bytes as usize,
        APPLICATION_HEADER_BYTES + PUBLIC_COUNT * 8
    );

    // Independent of the composite AIR 8: every provenance field, digest and
    // shape differs.
    let composite = plonky3_external_air::spend_u128_prf::SpendU128Prf::descriptor();
    assert_ne!(descriptor.air_id, composite.air_id);
    assert_ne!(descriptor.digest().unwrap(), composite.digest().unwrap());
    assert_ne!(descriptor.source_digest, composite.source_digest);
    assert_ne!(descriptor.layout_digest, composite.layout_digest);
    assert_ne!(descriptor.dependency_digest, composite.dependency_digest);
    assert_ne!(descriptor.context_digest, composite.context_digest);
}

/// Same AIR under a different descriptor identity.
static OTHER_DESCRIPTOR: OnceLock<AirDescriptor> = OnceLock::new();

struct OtherPrfUnit;

impl ApprovedAir for OtherPrfUnit {
    type Air = PrfUnitAir;

    fn descriptor() -> &'static AirDescriptor {
        OTHER_DESCRIPTOR.get_or_init(|| AirDescriptor {
            air_id: AIR_ID + 1,
            air_revision: AIR_REVISION + 1,
            ..*PrfUnit::descriptor()
        })
    }

    fn air() -> PrfUnitAir {
        PrfUnitAir
    }
}

#[test]
fn wrong_public_envelopes_identity_and_descriptor_are_rejected() {
    let honest = honest();
    let values = decode_public::<PrfUnit>(&honest.public);

    // Truncated and extended public envelopes.
    assert_eq!(
        application::validate_public::<PrfUnit>(&honest.public[..honest.public.len() - 1]),
        Err(P3Error::InvalidLength)
    );
    let mut long = honest.public.clone();
    long.push(0);
    assert_eq!(
        application::validate_public::<PrfUnit>(&long),
        Err(P3Error::InvalidLength)
    );

    // Non-canonical body field (last digest limb = p).
    let mut noncanonical = honest.public.clone();
    let last = APPLICATION_HEADER_BYTES + (PUBLIC_COUNT - 1) * 8;
    noncanonical[last..last + 8].copy_from_slice(&Val::ORDER_U64.to_le_bytes());
    assert_eq!(
        application::validate_public::<PrfUnit>(&noncanonical),
        Err(P3Error::InvalidPublicValues)
    );

    // Pinned public header fields: profile id/revision, air id/revision and
    // descriptor digest.
    for (range, expected) in [
        (0usize..8usize, P3Error::ProofEncoding),
        (8..10, P3Error::ProofEncoding),
        (10..14, P3Error::InvalidParameter),
        (14..18, P3Error::InvalidParameter),
        (18..22, P3Error::InvalidParameter),
        (22..26, P3Error::InvalidParameter),
        (26..58, P3Error::InvalidParameter),
        (58..62, P3Error::InvalidLength),
    ] {
        let mut wrong = honest.public.clone();
        wrong[range.start] ^= 1;
        assert_eq!(
            application::validate_public::<PrfUnit>(&wrong),
            Err(expected),
            "public header bytes {range:?} were not pinned"
        );
    }

    // Wrong descriptor identity: the honest envelopes do not parse or verify.
    assert_eq!(
        application::validate_public::<OtherPrfUnit>(&honest.public),
        Err(P3Error::InvalidParameter)
    );
    assert_eq!(
        application::validate_proof::<OtherPrfUnit>(&honest.proof),
        Err(P3Error::InvalidParameter)
    );
    assert_eq!(
        application::verify::<OtherPrfUnit>(&honest.proof, &honest.public),
        Err(P3Error::InvalidParameter)
    );

    let other_public = encode_public::<OtherPrfUnit>(&values);
    assert_eq!(
        application::prove::<PrfUnit>(&honest.witness, &other_public),
        Err(P3Error::InvalidParameter)
    );
    assert_eq!(
        application::verify::<PrfUnit>(&honest.proof, &other_public),
        Err(P3Error::InvalidParameter)
    );

    // Relabelled proof envelope: parses under its own descriptor but the
    // relabelled statement does not verify.
    let mut relabeled = honest.proof.clone();
    let other = OtherPrfUnit::descriptor();
    relabeled[18..22].copy_from_slice(&other.air_id.to_le_bytes());
    relabeled[22..26].copy_from_slice(&other.air_revision.to_le_bytes());
    relabeled[26..58].copy_from_slice(&other.digest().unwrap());
    application::validate_proof::<OtherPrfUnit>(&relabeled)
        .expect("relabelled envelope parses under its own descriptor");
    assert_eq!(
        application::verify::<OtherPrfUnit>(&relabeled, &other_public),
        Err(P3Error::VerificationFailed),
        "a relabelled proof envelope was accepted"
    );
}

#[test]
fn tampered_proofs_and_noncanonical_witnesses_are_rejected() {
    let honest = honest();

    for position in [honest.proof.len() - 1, honest.proof.len() / 2, 70] {
        let mut tampered = honest.proof.clone();
        tampered[position] ^= 1;
        assert!(
            application::verify::<PrfUnit>(&tampered, &honest.public).is_err(),
            "tampered proof byte {position} was accepted"
        );
    }
    assert_eq!(
        application::validate_proof::<PrfUnit>(&honest.proof[..honest.proof.len() - 1]),
        Err(P3Error::InvalidLength)
    );
    let mut long_proof = honest.proof.clone();
    long_proof.push(0);
    assert!(application::validate_proof::<PrfUnit>(&long_proof).is_err());

    // Non-canonical key limb, domain and context limb are rejected by both the
    // witness decoder and the real prover.
    for (offset, label) in [
        (WITNESS_KEY, "key limb 0"),
        (WITNESS_KEY + 8, "key limb 1"),
        (WITNESS_KEY + 16, "key limb 2"),
        (WITNESS_DOMAIN, "domain"),
        (WITNESS_CONTEXT, "context limb 0"),
        (WITNESS_CONTEXT + 24, "context limb 3"),
    ] {
        let mut noncanonical = honest.witness.clone();
        noncanonical[offset..offset + 8].copy_from_slice(&Val::ORDER_U64.to_le_bytes());
        assert_eq!(
            <PrfUnit as ProverAir>::decode_witness(&noncanonical),
            Err(P3Error::InvalidWitness),
            "{label} non-canonical encoding was accepted by decode_witness"
        );
        assert_eq!(
            application::prove::<PrfUnit>(&noncanonical, &honest.public),
            Err(P3Error::InvalidWitness),
            "{label} non-canonical encoding was accepted by prove"
        );
    }

    // Short and overlong witnesses are structural length errors.
    let short = &honest.witness[..WITNESS_BYTES - 1];
    assert_eq!(
        application::prove::<PrfUnit>(short, &honest.public),
        Err(P3Error::InvalidLength)
    );
    assert_eq!(
        <PrfUnit as ProverAir>::decode_witness(short),
        Err(P3Error::InvalidLength)
    );
    let mut long = honest.witness.clone();
    long.push(0);
    assert_eq!(
        application::prove::<PrfUnit>(&long, &honest.public),
        Err(P3Error::InvalidLength)
    );
    assert_eq!(
        <PrfUnit as ProverAir>::decode_witness(&long),
        Err(P3Error::InvalidLength)
    );
}
