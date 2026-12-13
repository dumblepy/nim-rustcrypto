//! R04 real-proof matrix for the P1 `SpendU128Prf` composite.
//!
//! This suite exists to produce real `application::prove` / `verify` /
//! `validate_proof` evidence rather than another MockProver/AIR-only check. It
//! is intentionally separate from `tests/spend_u128_prf.rs` (the R02 consumer
//! test): the R02 file exercises the public surface, this file records a full
//! negative matrix over the same honest proof, plus direct AIR inspection of
//! the cells that must not be free witnesses.
//!
//! Every negative case reuses one deterministic honest proof. Invalid witness
//! cases run through the real prover, so a rejection means the AIR constraint
//! system (not only a host precheck) refused the statement. Proving is
//! unavailable in verify-only builds, so the file is gated like the crate's
//! prover modules.

#![cfg(not(feature = "verify-only"))]

use std::sync::OnceLock;

use p3_air::{AirLayout, SymbolicExpr, check_all_constraints, get_symbolic_constraints};
use p3_field::{PrimeCharacteristicRing, PrimeField64};
use plonky3_external_air::spend_u128_prf::{
    self, AIR_ID, AIR_REVISION, LEAF_COLUMN, LEAF_DOMAIN, MERKLE_DIRECTION_COLUMN,
    MERKLE_FIRST_ROW, PRF_KEY_COLUMN, PRF_ROW_END, PRF_ROW_START, PRF_STEP_COLUMN, PUBLIC_COUNT,
    SpendU128Prf, SpendU128PrfAir, TRACE_ROWS, TRACE_WIDTH, WITNESS_BYTES, WITNESS_INPUT_0_AMOUNT,
    WITNESS_INPUT_0_OWNER, WITNESS_INPUT_0_RHO, WITNESS_INPUT_1_AMOUNT, WITNESS_INPUT_1_OWNER,
    WITNESS_INPUT_1_RHO, WITNESS_KEY_0, WITNESS_KEY_1, WITNESS_OUTPUT_0_AMOUNT,
    WITNESS_OUTPUT_1_AMOUNT, WITNESS_PATH_0, WITNESS_PATH_0_DIRECTIONS, WITNESS_PATH_1,
    WITNESS_PATH_1_DIRECTIONS,
};
use rust_crypto_ffi::plonky3::{
    application::{self, ApprovedAir, ProverAir},
    application_hash::{SpongeBlock, merkle_compress, sponge},
    application_prf::{PRF_KEY_ELEMS, PRF_MULTI_DOMAIN, PrfKey, prf_native_multi},
    config::Val,
    descriptor::{APPLICATION_HEADER_BYTES, AirDescriptor},
    error::P3Error,
};

const MERKLE_LEVELS: usize = 32;
const AMOUNT_LIMBS: usize = 8;
const LIMB_BASE: u64 = 1 << 16;
const NOTE_WORDS: usize = 2 + AMOUNT_LIMBS;
const LEAF_MESSAGE_LEN: usize = 1 + 2 + AMOUNT_LIMBS / 2;
const PATH_BYTES: usize = MERKLE_LEVELS * 32 + MERKLE_LEVELS;

// Public field offsets in the decoded statement (one field column).
const PUBLIC_CONTEXT: usize = 0;
const PUBLIC_ROOT: usize = 1;
const PUBLIC_PRF_0: usize = 25;
const PUBLIC_PRF_1: usize = 29;

struct Honest {
    witness: Vec<u8>,
    public: Vec<u8>,
    proof: Vec<u8>,
}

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

/// Same AIR with a different identity. Used to prove that a relabelled
/// descriptor/public envelope cannot be verified under the honest descriptor.
static OTHER_DESCRIPTOR: OnceLock<AirDescriptor> = OnceLock::new();

struct OtherSpendU128Prf;

impl ApprovedAir for OtherSpendU128Prf {
    type Air = SpendU128PrfAir;

    fn descriptor() -> &'static AirDescriptor {
        OTHER_DESCRIPTOR.get_or_init(|| AirDescriptor {
            air_id: AIR_ID + 1,
            air_revision: AIR_REVISION + 1,
            ..*SpendU128Prf::descriptor()
        })
    }

    fn air() -> SpendU128PrfAir {
        SpendU128PrfAir
    }
}

/// Independent native recomputation of the honest fixture. It does not call
/// `build_trace`; it reads the witness bytes and uses only the public sponge,
/// Merkle compressor and `prf_native` helpers.
fn native_leaf_message(context: Val, note: &[Val; NOTE_WORDS]) -> [Val; LEAF_MESSAGE_LEN] {
    let mut message = [Val::ZERO; LEAF_MESSAGE_LEN];
    message[0] = context;
    message[1] = note[0];
    message[2] = note[1];
    for pair in 0..AMOUNT_LIMBS / 2 {
        message[3 + pair] = note[2 + 2 * pair] + note[3 + 2 * pair] * Val::from_u64(LIMB_BASE);
    }
    message
}

fn decode_note(bytes: &[u8]) -> [Val; NOTE_WORDS] {
    let mut note = [Val::ZERO; NOTE_WORDS];
    note[0] = Val::new(u64::from_le_bytes(bytes[..8].try_into().unwrap()));
    note[1] = Val::new(u64::from_le_bytes(bytes[8..16].try_into().unwrap()));
    for (limb, chunk) in bytes[16..32].chunks_exact(2).enumerate() {
        note[2 + limb] = Val::from_u16(u16::from_le_bytes(chunk.try_into().unwrap()));
    }
    note
}

fn decode_path(witness: &[u8], start: usize) -> ([[Val; 4]; MERKLE_LEVELS], [bool; MERKLE_LEVELS]) {
    let mut siblings = [[Val::ZERO; 4]; MERKLE_LEVELS];
    for (level, encoded) in witness[start..start + MERKLE_LEVELS * 32]
        .chunks_exact(32)
        .enumerate()
    {
        for (limb, field) in encoded.chunks_exact(8).enumerate() {
            siblings[level][limb] = Val::new(u64::from_le_bytes(field.try_into().unwrap()));
        }
    }
    let mut directions = [false; MERKLE_LEVELS];
    for (level, byte) in witness[start + MERKLE_LEVELS * 32..start + PATH_BYTES]
        .iter()
        .copied()
        .enumerate()
    {
        directions[level] = byte == 1;
    }
    (siblings, directions)
}

#[test]
fn honest_proof_matches_independent_native_recomputation() {
    let honest = honest();
    application::validate_public::<SpendU128Prf>(&honest.public).expect("public envelope");
    application::validate_proof::<SpendU128Prf>(&honest.proof).expect("proof envelope");
    application::verify::<SpendU128Prf>(&honest.proof, &honest.public)
        .expect("honest statement verifies");

    let values = decode_public::<SpendU128Prf>(&honest.public);
    let decoded = <SpendU128Prf as ProverAir>::decode_witness(&honest.witness).unwrap();
    let trace = <SpendU128Prf as ProverAir>::build_trace(&decoded, &values).unwrap();
    let report = check_all_constraints(&SpendU128PrfAir, &trace, &values, Some(1));
    assert!(report.is_ok(), "honest trace failed: {:?}", report.failures);

    // Independently recompute both leaves, both full-digest PRF contexts, both
    // PRF outputs and both Merkle roots from the raw witness.
    let context = values[PUBLIC_CONTEXT];
    for lane in 0..2 {
        let note_start = lane * 32;
        let note = decode_note(&honest.witness[note_start..note_start + 32]);
        let leaf =
            sponge(LEAF_DOMAIN, &native_leaf_message(context, &note)).expect("leaf message shape");
        let key_start = WITNESS_KEY_0 + lane * PRF_KEY_ELEMS * 8;
        let key_bytes: [u8; PRF_KEY_ELEMS * 8] = honest.witness[key_start..key_start + 24]
            .try_into()
            .unwrap();
        let key = PrfKey::from_canonical_bytes(key_bytes).expect("canonical key");
        // The full four-limb leaf digest is the PRF context in canonical order.
        let digest = prf_native_multi(&key, Val::new(PRF_MULTI_DOMAIN as u64), &leaf);
        let public_start = if lane == 0 {
            PUBLIC_PRF_0
        } else {
            PUBLIC_PRF_1
        };
        assert_eq!(
            &values[public_start..public_start + 4],
            &digest,
            "lane {lane} PRF output differs from prf_native_multi"
        );

        let path_start = if lane == 0 {
            WITNESS_PATH_0
        } else {
            WITNESS_PATH_1
        };
        let (siblings, directions) = decode_path(&honest.witness, path_start);
        let mut node = leaf;
        for level in 0..MERKLE_LEVELS {
            let sibling = siblings[level];
            node = if directions[level] {
                merkle_compress(&sibling, &node)
            } else {
                merkle_compress(&node, &sibling)
            };
        }
        assert_eq!(
            &values[PUBLIC_ROOT..PUBLIC_ROOT + 4],
            &node,
            "lane {lane} path does not reach the public root"
        );
    }

    let layout = AirLayout::from_air(&SpendU128PrfAir);
    let constraints = get_symbolic_constraints(&SpendU128PrfAir, layout);
    let degree = constraints
        .iter()
        .map(SymbolicExpr::degree_multiple)
        .max()
        .unwrap_or(0);
    assert_eq!(degree, 8);
    assert!(constraints.len() <= 8192);

    assert_eq!(TRACE_ROWS, 128);
    assert_eq!(TRACE_WIDTH, 655);
    assert_eq!(PUBLIC_COUNT, 33);
    assert_eq!(WITNESS_BYTES, 2256);
    eprintln!(
        "P1 matrix honest: proof_bytes={} public_bytes={} rows={TRACE_ROWS} width={TRACE_WIDTH} \
         public={PUBLIC_COUNT} witness_bytes={WITNESS_BYTES} constraints={} max_degree={degree} \
         prf_rows={PRF_ROW_START}..{PRF_ROW_END} descriptor_digest={}",
        honest.proof.len(),
        honest.public.len(),
        constraints.len(),
        hex(&SpendU128Prf::descriptor().digest().unwrap())
    );
}

#[test]
fn every_public_field_mutation_is_rejected_by_real_verification() {
    let honest = honest();
    let values = decode_public::<SpendU128Prf>(&honest.public);
    application::verify::<SpendU128Prf>(&honest.proof, &honest.public).expect("baseline verifies");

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
}

#[test]
fn wrong_public_bytes_identity_and_descriptor_are_rejected() {
    let honest = honest();
    let values = decode_public::<SpendU128Prf>(&honest.public);

    // Truncated and extended public envelopes.
    assert_eq!(
        application::validate_public::<SpendU128Prf>(&honest.public[..honest.public.len() - 1]),
        Err(P3Error::InvalidLength)
    );
    let mut long = honest.public.clone();
    long.push(0);
    assert_eq!(
        application::validate_public::<SpendU128Prf>(&long),
        Err(P3Error::InvalidLength)
    );

    // Header fields: magic, version, profile id/revision, air id/revision,
    // descriptor digest and body length are all pinned.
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
            application::validate_public::<SpendU128Prf>(&wrong),
            Err(expected),
            "public header bytes {range:?} were not pinned"
        );
    }

    // Non-canonical body field (last public limb = p).
    let mut noncanonical = honest.public.clone();
    let last = APPLICATION_HEADER_BYTES + (PUBLIC_COUNT - 1) * 8;
    noncanonical[last..last + 8].copy_from_slice(&Val::ORDER_U64.to_le_bytes());
    assert_eq!(
        application::validate_public::<SpendU128Prf>(&noncanonical),
        Err(P3Error::InvalidPublicValues)
    );

    // A different descriptor identity must not accept the honest envelope.
    assert_eq!(
        application::verify::<OtherSpendU128Prf>(&honest.proof, &honest.public),
        Err(P3Error::InvalidParameter)
    );
    let other_public = encode_public::<OtherSpendU128Prf>(&values);
    assert_eq!(
        application::prove::<SpendU128Prf>(&honest.witness, &other_public),
        Err(P3Error::InvalidParameter)
    );
    assert_eq!(
        application::verify::<SpendU128Prf>(&honest.proof, &other_public),
        Err(P3Error::InvalidParameter)
    );
}

#[test]
fn every_key_limb_mutation_is_rejected_by_real_proving() {
    let honest = honest();
    for (lane, start) in [(0usize, WITNESS_KEY_0), (1, WITNESS_KEY_1)] {
        for limb in 0..PRF_KEY_ELEMS {
            let mut changed = honest.witness.clone();
            changed[start + limb * 8] ^= 1;
            assert_eq!(
                application::prove::<SpendU128Prf>(&changed, &honest.public),
                Err(P3Error::InvalidWitness),
                "key lane {lane} limb {limb} was not bound to the public PRF digest"
            );
        }
    }

    // Swapping the two secret keys must not satisfy either public PRF digest.
    let mut swapped = honest.witness.clone();
    let key0 = honest.witness[WITNESS_KEY_0..WITNESS_KEY_0 + 24].to_vec();
    let key1 = honest.witness[WITNESS_KEY_1..WITNESS_KEY_1 + 24].to_vec();
    swapped[WITNESS_KEY_0..WITNESS_KEY_0 + 24].copy_from_slice(&key1);
    swapped[WITNESS_KEY_1..WITNESS_KEY_1 + 24].copy_from_slice(&key0);
    assert_eq!(
        application::prove::<SpendU128Prf>(&swapped, &honest.public),
        Err(P3Error::InvalidWitness)
    );
}

#[test]
fn note_amount_path_and_leaf_mutations_are_rejected_by_real_proving() {
    let honest = honest();

    for (offset, description) in [
        (WITNESS_INPUT_0_OWNER, "input 0 owner"),
        (WITNESS_INPUT_0_RHO, "input 0 rho"),
        (WITNESS_INPUT_1_OWNER, "input 1 owner"),
        (WITNESS_INPUT_1_RHO, "input 1 rho"),
        (WITNESS_PATH_0 + 8, "path 0 sibling limb"),
        (WITNESS_PATH_1 + 8, "path 1 sibling limb"),
        (WITNESS_PATH_0_DIRECTIONS + 5, "path 0 direction"),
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

    for (offset, delta, description) in [
        (WITNESS_INPUT_0_AMOUNT, 1i128, "input 0 amount"),
        (WITNESS_INPUT_1_AMOUNT, -1, "input 1 amount"),
        (WITNESS_OUTPUT_0_AMOUNT, 1, "output 0 amount"),
        (WITNESS_OUTPUT_1_AMOUNT, -1, "output 1 amount"),
    ] {
        let mut changed = honest.witness.clone();
        let mut value =
            u128::from_le_bytes(changed[offset..offset + 16].try_into().unwrap()) as i128;
        value += delta;
        changed[offset..offset + 16].copy_from_slice(&(value as u128).to_le_bytes());
        assert_eq!(
            application::prove::<SpendU128Prf>(&changed, &honest.public),
            Err(P3Error::InvalidWitness),
            "{description} was not bound"
        );
    }

    // in0 + in1 overflows the 8-limb checked addition (final carry non-zero).
    let mut overflow = honest.witness.clone();
    overflow[WITNESS_INPUT_0_AMOUNT..WITNESS_INPUT_0_AMOUNT + 16]
        .copy_from_slice(&u128::MAX.to_le_bytes());
    overflow[WITNESS_INPUT_1_AMOUNT..WITNESS_INPUT_1_AMOUNT + 16]
        .copy_from_slice(&1u128.to_le_bytes());
    assert_eq!(
        application::prove::<SpendU128Prf>(&overflow, &honest.public),
        Err(P3Error::InvalidWitness)
    );

    // Outputs no longer sum to the public total_output (underflow).
    let mut underflow = honest.witness.clone();
    underflow[WITNESS_OUTPUT_0_AMOUNT..WITNESS_OUTPUT_0_AMOUNT + 16].fill(0);
    assert_eq!(
        application::prove::<SpendU128Prf>(&underflow, &honest.public),
        Err(P3Error::InvalidWitness)
    );

    // Swap the two leaf preimages (owner/rho/amount records).
    let mut swapped_notes = honest.witness.clone();
    let note0 = honest.witness[0..32].to_vec();
    let note1 = honest.witness[32..64].to_vec();
    swapped_notes[0..32].copy_from_slice(&note1);
    swapped_notes[32..64].copy_from_slice(&note0);
    assert_eq!(
        application::prove::<SpendU128Prf>(&swapped_notes, &honest.public),
        Err(P3Error::InvalidWitness),
        "swapped leaf preimages were accepted"
    );

    // Swap the two ordered Merkle paths (siblings and directions).
    let mut swapped_paths = honest.witness.clone();
    let path0 = honest.witness[WITNESS_PATH_0..WITNESS_PATH_0 + PATH_BYTES].to_vec();
    let path1 = honest.witness[WITNESS_PATH_1..WITNESS_PATH_1 + PATH_BYTES].to_vec();
    swapped_paths[WITNESS_PATH_0..WITNESS_PATH_0 + PATH_BYTES].copy_from_slice(&path1);
    swapped_paths[WITNESS_PATH_1..WITNESS_PATH_1 + PATH_BYTES].copy_from_slice(&path0);
    assert_eq!(
        application::prove::<SpendU128Prf>(&swapped_paths, &honest.public),
        Err(P3Error::InvalidWitness),
        "swapped paths were accepted"
    );
}

#[test]
fn direct_trace_mutations_are_rejected_by_the_air() {
    let honest = honest();
    let values = decode_public::<SpendU128Prf>(&honest.public);
    let decoded = <SpendU128Prf as ProverAir>::decode_witness(&honest.witness).unwrap();
    let trace = <SpendU128Prf as ProverAir>::build_trace(&decoded, &values).unwrap();
    let width = TRACE_WIDTH;

    let hash_start = PRF_KEY_COLUMN - SpongeBlock::width();
    let digest_column = hash_start + SpongeBlock::digest_offset();

    // Every one of these cells is written by the honest witness generator, yet
    // the AIR must also constrain it. A host-side different value that still
    // satisfied the AIR would be an unconstrained witness.
    let mutations: [(usize, &str); 8] = [
        (PRF_ROW_START * width + PRF_KEY_COLUMN, "PRF key lane 0"),
        (
            PRF_ROW_START * width + PRF_KEY_COLUMN + (PRF_KEY_ELEMS - 1),
            "PRF key lane 0 last limb",
        ),
        (
            PRF_ROW_START * width + LEAF_COLUMN,
            "PRF context leaf 0 limb 0",
        ),
        (
            PRF_ROW_START * width + LEAF_COLUMN + 3,
            "PRF context leaf 0 limb 3",
        ),
        (
            (PRF_ROW_START + 1) * width + LEAF_COLUMN + 1,
            "PRF context leaf 1 limb 1",
        ),
        (PRF_ROW_START * width + PRF_STEP_COLUMN, "PRF lane step"),
        (PRF_ROW_START * width + digest_column, "PRF digest limb"),
        (
            (PRF_ROW_START + 1) * width + digest_column + 3,
            "PRF digest limb lane 1",
        ),
    ];
    for (index, description) in mutations {
        let mut changed = trace.clone();
        changed.values[index] += Val::ONE;
        assert!(
            !check_all_constraints(&SpendU128PrfAir, &changed, &values, Some(1)).is_ok(),
            "direct trace mutation ({description}) was accepted by the AIR"
        );
    }

    // Mutating the leaf/current Merkle cells must also break a constrained
    // relation, not merely a host recomputation.
    let mut merkle = trace;
    merkle.values[MERKLE_FIRST_ROW * width + MERKLE_DIRECTION_COLUMN] = Val::new(2);
    assert!(!check_all_constraints(&SpendU128PrfAir, &merkle, &values, Some(1)).is_ok());
}

#[test]
fn tampered_proofs_and_proof_envelopes_are_rejected() {
    let honest = honest();

    for position in [honest.proof.len() - 1, honest.proof.len() / 2, 70] {
        let mut tampered = honest.proof.clone();
        tampered[position] ^= 1;
        assert!(
            application::verify::<SpendU128Prf>(&tampered, &honest.public).is_err(),
            "tampered proof byte {position} was accepted"
        );
    }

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
        let mut wrong = honest.proof.clone();
        wrong[range.start] ^= 1;
        assert_eq!(
            application::validate_proof::<SpendU128Prf>(&wrong),
            Err(expected),
            "proof header bytes {range:?} were not pinned"
        );
    }

    assert_eq!(
        application::validate_proof::<SpendU128Prf>(&honest.proof[..honest.proof.len() - 1]),
        Err(P3Error::InvalidLength)
    );
    let mut long = honest.proof.clone();
    long.push(0);
    assert!(application::validate_proof::<SpendU128Prf>(&long).is_err());

    // Relabelled proof envelope: the honest proof under another descriptor.
    let mut relabeled = honest.proof.clone();
    let other = OtherSpendU128Prf::descriptor();
    relabeled[18..22].copy_from_slice(&other.air_id.to_le_bytes());
    relabeled[22..26].copy_from_slice(&other.air_revision.to_le_bytes());
    relabeled[26..58].copy_from_slice(&other.digest().unwrap());
    application::validate_proof::<OtherSpendU128Prf>(&relabeled)
        .expect("relabelled envelope parses under its own descriptor");
    assert_eq!(
        application::verify::<OtherSpendU128Prf>(&relabeled, &honest.public),
        Err(P3Error::InvalidParameter),
        "a relabelled proof envelope was accepted"
    );
}

/// Regression vector for the removed 4-to-1 linear context map.
///
/// `leaf_a = [0, 1, 0, 0]` and `leaf_b = [2^32, 0, 0, 0]` were the same PRF
/// context under the old AIR 7 map `leaf[0] + B*leaf[1] + B^2*leaf[2] +
/// B^3*leaf[3]`. The full-digest profile revision 3 absorbs all four limbs in
/// canonical order, so the digests must differ. Both limbs are canonical
/// Goldilocks elements (`2^32 < p`).
#[test]
fn full_digest_context_separates_the_removed_linear_collision() {
    assert_eq!(AIR_ID, 8);
    let base = Val::new(1 << 32);
    let old_linear = |leaf: &[Val; 4]| {
        leaf[0]
            + leaf[1] * base
            + leaf[2] * (base * base)
            + leaf[3] * (base * base * base)
    };
    let leaf_a = [Val::ZERO, Val::ONE, Val::ZERO, Val::ZERO];
    let leaf_b = [base, Val::ZERO, Val::ZERO, Val::ZERO];
    assert_eq!(
        old_linear(&leaf_a),
        old_linear(&leaf_b),
        "the removed linear map must collide on this vector"
    );

    let key = PrfKey::from_limbs([
        Val::new(0x0123_4567_89ab_cdef),
        Val::new(0xfedc_ba98_7654_3210),
        Val::new(0x0f1e_2d3c_4b5a_6978),
    ]);
    let domain = Val::new(PRF_MULTI_DOMAIN as u64);
    let digest_a = prf_native_multi(&key, domain, &leaf_a);
    let digest_b = prf_native_multi(&key, domain, &leaf_b);
    assert_ne!(
        digest_a, digest_b,
        "the multi-context PRF must not inherit the linear collision"
    );

    // The byte transport composes the same four canonical limbs.
    let key_bytes = key.to_canonical_bytes();
    let context_bytes = |leaf: &[Val; 4]| {
        core::array::from_fn(|i| leaf[i].as_canonical_u64().to_le_bytes())
    };
    assert_eq!(
        rust_crypto_ffi::plonky3::application_prf::prf_bytes_multi(
            &key_bytes,
            domain.as_canonical_u64().to_le_bytes(),
            &context_bytes(&leaf_a),
        )
        .map(|bytes| bytes.len()),
        Some(32)
    );
    assert_ne!(
        rust_crypto_ffi::plonky3::application_prf::prf_bytes_multi(
            &key_bytes,
            domain.as_canonical_u64().to_le_bytes(),
            &context_bytes(&leaf_a),
        ),
        rust_crypto_ffi::plonky3::application_prf::prf_bytes_multi(
            &key_bytes,
            domain.as_canonical_u64().to_le_bytes(),
            &context_bytes(&leaf_b),
        )
    );
}
