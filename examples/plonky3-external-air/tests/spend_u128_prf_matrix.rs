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

use p3_air::{
    Air, AirBuilder, AirLayout, BaseAir, SymbolicExpr, WindowAccess, check_all_constraints,
    get_symbolic_constraints,
};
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
    descriptor::{
        APPLICATION_HEADER_BYTES, AirDescriptor, AirLimits, AirShape, SchemaField, ValueEncoding,
    },
    error::P3Error,
    profile::MIN_TRACE_ROWS,
};

const MERKLE_LEVELS: usize = 32;
const AMOUNT_LIMBS: usize = 8;
const AMOUNT_GROUPS: usize = 7;
const NOTE_COUNT: usize = 2;
const LIMB_BASE: u64 = 1 << 16;
const NOTE_WORDS: usize = 2 + AMOUNT_LIMBS;
const LEAF_MESSAGE_LEN: usize = 1 + 2 + AMOUNT_LIMBS / 2;
const PATH_BYTES: usize = MERKLE_LEVELS * 32 + MERKLE_LEVELS;

// Largest-layout offsets derived from the public anchors. The trace layout is
// pinned by `TRACE_WIDTH`/`LEAF_COLUMN`; these constants let the test address
// the range and carry cells without re-exporting private implementation
// constants.
const RANGE_SELECTOR_BASE: usize = 1;
const HASH_SELECTOR_BASE: usize = RANGE_SELECTOR_BASE + AMOUNT_GROUPS;
const RANGE_BITS_BASE: usize = HASH_SELECTOR_BASE + 4;
const RANGE_LIMB_BASE: usize = RANGE_BITS_BASE + AMOUNT_LIMBS * 16;
const AMOUNTS_BASE: usize = MERKLE_DIRECTION_COLUMN + 1 + 2 * NOTE_WORDS;
const CARRIES_BASE: usize = AMOUNTS_BASE + AMOUNT_GROUPS * AMOUNT_LIMBS;
const OUT_0_GROUP: usize = 2;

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
    let mut merkle = honest_trace();
    merkle.values[MERKLE_FIRST_ROW * width + MERKLE_DIRECTION_COLUMN] =
        Val::new(Val::ORDER_U64 - 1);
    assert!(
        !check_all_constraints(&SpendU128PrfAir, &merkle, &values, Some(1)).is_ok(),
        "direction p-1 must be rejected by the AIR boolean gate"
    );
}

fn honest_trace() -> p3_matrix::dense::RowMajorMatrix<Val> {
    let honest = honest();
    let values = decode_public::<SpendU128Prf>(&honest.public);
    let decoded = <SpendU128Prf as ProverAir>::decode_witness(&honest.witness).unwrap();
    <SpendU128Prf as ProverAir>::build_trace(&decoded, &values).unwrap()
}

fn p1_limbs(value: u128) -> [Val; AMOUNT_LIMBS] {
    core::array::from_fn(|index| Val::from_u16(((value >> (16 * index)) & 0xffff) as u16))
}

/// Builds a fully consistent P1 statement for arbitrary amounts. Leaves, both
/// Merkle paths, the shared root, both PRF outputs and all public totals are
/// recomputed, so a rejection cannot be attributed to a hash/root/PRF mismatch.
fn wrapping_fixture(
    inputs: [u128; 2],
    outputs: [u128; 2],
    fee: u64,
) -> (Vec<u8>, Vec<Val>) {
    p1_statement(inputs, outputs, fee, false)
}

/// T-A06 fixture: the same fully consistent statement, except that lane 0
/// level 0 uses its own current node as the sibling. The left/right selects
/// and the Merkle compression are then independent of the direction value, so
/// a non-boolean direction can violate only the AIR booleanity gate.
fn sibling_equal_fixture() -> (Vec<u8>, Vec<Val>) {
    p1_statement([1_000, 2_000], [1_200, 1_800], 0, true)
}

fn p1_statement(
    inputs: [u128; 2],
    outputs: [u128; 2],
    fee: u64,
    sibling_equals_current: bool,
) -> (Vec<u8>, Vec<Val>) {
    let context = Val::from_u16(0x1234);
    let owners = [Val::from_u16(7), Val::from_u16(13)];
    let rhos = [Val::from_u16(11), Val::from_u16(17)];

    let mut notes = [[Val::ZERO; NOTE_WORDS]; NOTE_COUNT];
    for lane in 0..NOTE_COUNT {
        notes[lane][0] = owners[lane];
        notes[lane][1] = rhos[lane];
        for (limb, value) in p1_limbs(inputs[lane]).into_iter().enumerate() {
            notes[lane][2 + limb] = value;
        }
    }
    let leaves: [[Val; 4]; NOTE_COUNT] = core::array::from_fn(|lane| {
        sponge(LEAF_DOMAIN, &native_leaf_message(context, &notes[lane]))
            .expect("fixed leaf message shape")
    });

    let keys = [
        PrfKey::from_limbs([
            Val::new(0x0123_4567_89ab_cdef),
            Val::new(0xfedc_ba98_7654_3210),
            Val::new(0x0f1e_2d3c_4b5a_6978),
        ]),
        PrfKey::from_limbs([
            Val::new(0x1111_2222_3333_4444),
            Val::new(0x5555_6666_7777_8888),
            Val::new(0x9999_aaaa_bbbb_cccc),
        ]),
    ];
    let prf_digests: [[Val; 4]; NOTE_COUNT] = core::array::from_fn(|lane| {
        prf_native_multi(
            &keys[lane],
            Val::new(PRF_MULTI_DOMAIN as u64),
            &leaves[lane],
        )
    });

    let mut siblings = [[[Val::ZERO; 4]; MERKLE_LEVELS]; NOTE_COUNT];
    let mut directions = [[false; MERKLE_LEVELS]; NOTE_COUNT];
    let mut branch = leaves;
    for lane in 0..NOTE_COUNT {
        for level in 0..MERKLE_LEVELS - 1 {
            let sibling = if sibling_equals_current && lane == 0 && level == 0 {
                branch[lane]
            } else {
                core::array::from_fn(|limb| Val::from_usize(1 + lane * 257 + level * 11 + limb))
            };
            let right = (lane + level) % 2 != 0;
            siblings[lane][level] = sibling;
            directions[lane][level] = right;
            branch[lane] = if right {
                merkle_compress(&sibling, &branch[lane])
            } else {
                merkle_compress(&branch[lane], &sibling)
            };
        }
    }
    siblings[0][MERKLE_LEVELS - 1] = branch[1];
    siblings[1][MERKLE_LEVELS - 1] = branch[0];
    directions[1][MERKLE_LEVELS - 1] = true;
    let root = merkle_compress(&branch[0], &branch[1]);

    let mut witness = Vec::with_capacity(WITNESS_BYTES);
    for lane in 0..NOTE_COUNT {
        witness.extend_from_slice(&owners[lane].as_canonical_u64().to_le_bytes());
        witness.extend_from_slice(&rhos[lane].as_canonical_u64().to_le_bytes());
        witness.extend_from_slice(&inputs[lane].to_le_bytes());
    }
    for output in outputs {
        witness.extend_from_slice(&output.to_le_bytes());
    }
    for lane in 0..NOTE_COUNT {
        for word in siblings[lane].iter().flatten() {
            witness.extend_from_slice(&word.as_canonical_u64().to_le_bytes());
        }
        witness.extend(directions[lane].iter().map(|&right| u8::from(right)));
    }
    for key in &keys {
        witness.extend_from_slice(&key.to_canonical_bytes());
    }
    assert_eq!(witness.len(), WITNESS_BYTES);

    let mut public = vec![context];
    public.extend(root);
    public.extend(p1_limbs(inputs[0].wrapping_add(inputs[1])));
    public.extend(p1_limbs(outputs[0].wrapping_add(outputs[1])));
    let fee_limbs = p1_limbs(u128::from(fee));
    public.extend_from_slice(&fee_limbs[..4]);
    for digest in &prf_digests {
        public.extend(digest.iter().copied());
    }
    assert_eq!(public.len(), PUBLIC_COUNT);
    (witness, public)
}

/// T-A03: the exact u128 overflow fixture from the P2 matrix, reproduced for
/// P1 with every hash/root/PRF/total relation recomputed. The carry chain is
/// satisfied with a wrapped result and only the final-carry-zero assertion is
/// violated; this is the case that kills removal of that assertion.
#[test]
fn t_a03_wrapping_final_carry_is_isolated_from_hash_and_conservation() {
    let (witness, values) = wrapping_fixture([u128::MAX, 1], [0, 0], 0);
    let public = encode_public::<SpendU128Prf>(&values);
    application::validate_public::<SpendU128Prf>(&public).expect("canonical public envelope");
    let decoded = <SpendU128Prf as ProverAir>::decode_witness(&witness).unwrap();
    let trace = <SpendU128Prf as ProverAir>::build_trace(&decoded, &values).unwrap();

    // Leaves, root and PRF outputs are recomputed from the modified input notes,
    // so the only inconsistent relation is the non-zero final carry.
    assert!(
        !check_all_constraints(&SpendU128PrfAir, &trace, &values, Some(1)).is_ok(),
        "the wrapping final carry must be rejected by the AIR"
    );
    let report = check_all_constraints(&SpendU128PrfAir, &trace, &values, Some(8));
    assert_eq!(
        report.failures.len(),
        1,
        "the wrapping fixture must violate only the final-carry assertion: {:?}",
        report.failures
    );
    assert_eq!(
        application::prove::<SpendU128Prf>(&witness, &public),
        Err(P3Error::InvalidWitness),
        "real proving must reject the wrapping final carry"
    );
}

/// T-A06: isolate the Merkle direction booleanity gate from the direction's
/// use in the left/right select. Lane 0 level 0 uses its own current node as
/// the sibling, so `2` and `p-1` build exactly the same left/right message,
/// compress to the same node and still reach the same public root. Only
/// `assert_bool(direction)` can reject them, which is what kills removal of
/// that assertion.
#[test]
fn t_a06_direction_booleanity_is_isolated_when_sibling_equals_current() {
    let (witness, values) = sibling_equal_fixture();
    let public = encode_public::<SpendU128Prf>(&values);
    application::validate_public::<SpendU128Prf>(&public).expect("canonical public envelope");
    let decoded = <SpendU128Prf as ProverAir>::decode_witness(&witness).unwrap();
    let trace = <SpendU128Prf as ProverAir>::build_trace(&decoded, &values).unwrap();
    let width = TRACE_WIDTH;
    let row = MERKLE_FIRST_ROW; // lane 0, level 0

    // Precondition: the sibling cell equals the current node on this row.
    let note = decode_note(&witness[0..32]);
    let leaf = sponge(
        LEAF_DOMAIN,
        &native_leaf_message(values[PUBLIC_CONTEXT], &note),
    )
    .expect("fixed leaf message shape");
    let (siblings, directions) = decode_path(&witness, WITNESS_PATH_0);
    assert_eq!(siblings[0], leaf, "the fixture must use sibling == current");
    assert!(!directions[0]);
    assert_eq!(
        trace.values[row * width + MERKLE_DIRECTION_COLUMN],
        Val::ZERO
    );

    // The fixture is otherwise a fully consistent statement.
    assert!(
        check_all_constraints(&SpendU128PrfAir, &trace, &values, Some(1)).is_ok(),
        "the sibling-equal fixture must satisfy the AIR for a boolean direction"
    );

    // The honest path still reaches the public root.
    let mut node = leaf;
    for level in 0..MERKLE_LEVELS {
        let sibling = siblings[level];
        node = if directions[level] {
            merkle_compress(&sibling, &node)
        } else {
            merkle_compress(&node, &sibling)
        };
    }
    assert_eq!(&values[PUBLIC_ROOT..PUBLIC_ROOT + 4], &node);

    // The row's hash witness is the compression of (node, node), because the
    // sibling equals the current node. `PRF_STEP_COLUMN` follows the shared
    // hash block, so it anchors the block base exactly.
    let hash_start = PRF_STEP_COLUMN - SpongeBlock::width();
    let digest_column = hash_start + SpongeBlock::digest_offset();
    let expected_digest = merkle_compress(&leaf, &leaf);
    assert_eq!(
        &trace.values[row * width + digest_column..row * width + digest_column + 4],
        &expected_digest,
        "the sibling-equal row must hash (node, node)"
    );

    for bad in [Val::new(2), Val::new(Val::ORDER_U64 - 1)] {
        let mut changed = trace.clone();
        changed.values[row * width + MERKLE_DIRECTION_COLUMN] = bad;
        // With sibling == current the direction cancels out of both select
        // equations, so only the booleanity assertion can fail.
        let report = check_all_constraints(&SpendU128PrfAir, &changed, &values, Some(8));
        assert_eq!(
            report.failures.len(),
            1,
            "direction {bad:?} must violate only the booleanity gate: {:?}",
            report.failures
        );
        assert_eq!(
            report.failures[0].row, row,
            "direction {bad:?} must be rejected on the mutated Merkle row"
        );
        // The hash witness cells are byte-identical: the rejection cannot be
        // attributed to a changed Merkle message or root.
        for column in hash_start..hash_start + SpongeBlock::width() {
            assert_eq!(
                changed.values[row * width + column],
                trace.values[row * width + column],
                "a direction mutation must not change the Merkle hash witness"
            );
        }
    }
}

/// T-A03: isolate the u128 range, final-carry and conservation cells in the
/// real AIR trace. Every mutation changes only one family of cells; the leaf,
/// root and PRF cells are untouched where the case is meant to be independent
/// of hash binding.
#[test]
fn t_a03_trace_range_carry_and_conservation_are_independent() {
    let honest = honest();
    let values = decode_public::<SpendU128Prf>(&honest.public);
    let trace = honest_trace();
    let width = TRACE_WIDTH;
    assert_eq!(MERKLE_DIRECTION_COLUMN + 1 + 2 * NOTE_WORDS, AMOUNTS_BASE);
    assert_eq!(
        AMOUNTS_BASE + AMOUNT_GROUPS * AMOUNT_LIMBS,
        CARRIES_BASE
    );
    assert!(
        check_all_constraints(&SpendU128PrfAir, &trace, &values, Some(1)).is_ok(),
        "baseline trace must satisfy the AIR"
    );

    // Final carry of the `in0 + in1` checked addition: only the final-carry
    // zero assertion and the last carry-chain equation are affected.
    let mut final_carry = trace.clone();
    final_carry.values[CARRIES_BASE + AMOUNT_LIMBS] = Val::ONE;
    assert!(
        !check_all_constraints(&SpendU128PrfAir, &final_carry, &values, Some(1)).is_ok(),
        "a non-zero final carry must be rejected by the AIR"
    );

    // Range-row limb mismatch: the selected u128 limb no longer equals the
    // 16-bit range decomposition. Amount, leaf, root and PRF cells are still
    // the honest values.
    let range_row = 1 + OUT_0_GROUP;
    let mut range_limb = trace.clone();
    range_limb.values[range_row * width + RANGE_LIMB_BASE] += Val::ONE;
    assert!(
        !check_all_constraints(&SpendU128PrfAir, &range_limb, &values, Some(1)).is_ok(),
        "a range limb mismatch must be rejected by the AIR"
    );

    // Non-boolean range bit: only the 16-bit decomposition is affected.
    let mut range_bit = trace.clone();
    range_bit.values[range_row * width + RANGE_BITS_BASE] = Val::new(2);
    assert!(
        !check_all_constraints(&SpendU128PrfAir, &range_bit, &values, Some(1)).is_ok(),
        "a non-boolean range bit must be rejected by the AIR"
    );

    // Conservation: change the output-0 amount consistently in every copied
    // amount cell and in its range row. The leaves/PRF/root are unchanged
    // because outputs are not hashed, so this cannot be confused with a
    // leaf/root/PRF mismatch.
    let mut conservation = trace.clone();
    for row in 0..TRACE_ROWS {
        conservation.values[row * width + AMOUNTS_BASE + OUT_0_GROUP * AMOUNT_LIMBS] = Val::ONE;
    }
    conservation.values[range_row * width + RANGE_LIMB_BASE] = Val::ONE;
    for bit in 0..16 {
        conservation.values[range_row * width + RANGE_BITS_BASE + bit] = if bit == 0 {
            Val::ONE
        } else {
            Val::ZERO
        };
    }
    for column in LEAF_COLUMN..LEAF_COLUMN + 8 {
        assert_eq!(
            conservation.values[column],
            trace.values[column],
            "the conservation negative must not change the leaf cells"
        );
    }
    for column in PRF_KEY_COLUMN..PRF_KEY_COLUMN + 6 {
        assert_eq!(
            conservation.values[column],
            trace.values[column],
            "the conservation negative must not change the PRF key cells"
        );
    }
    assert!(
        !check_all_constraints(&SpendU128PrfAir, &conservation, &values, Some(1)).is_ok(),
        "a conservation-only amount change must be rejected by the AIR"
    );

    // A witness-level output amount change is also rejected by the real
    // prover, while the trace leaves/PRF cells remain identical. This is the
    // host-generated counterpart of the direct trace mutation above.
    let mut output_change = honest.witness.clone();
    output_change[WITNESS_OUTPUT_0_AMOUNT] ^= 1;
    let decoded = <SpendU128Prf as ProverAir>::decode_witness(&output_change).unwrap();
    let output_trace = <SpendU128Prf as ProverAir>::build_trace(&decoded, &values).unwrap();
    for column in LEAF_COLUMN..LEAF_COLUMN + 8 {
        assert_eq!(
            output_trace.values[column],
            trace.values[column],
            "an output amount change must not alter the leaf digest"
        );
    }
    assert!(
        !check_all_constraints(&SpendU128PrfAir, &output_trace, &values, Some(1)).is_ok(),
        "an output amount change must break conservation"
    );
    assert_eq!(
        application::prove::<SpendU128Prf>(&output_change, &honest.public),
        Err(P3Error::InvalidWitness)
    );

    // An input amount change is a combined leaf/root/PRF inconsistency: the
    // recomputed leaf differs, which is deliberately a different failure class
    // from the range/carry/conservation cells above.
    let mut input_change = honest.witness.clone();
    input_change[WITNESS_INPUT_0_AMOUNT] ^= 1;
    let decoded = <SpendU128Prf as ProverAir>::decode_witness(&input_change).unwrap();
    let input_trace = <SpendU128Prf as ProverAir>::build_trace(&decoded, &values).unwrap();
    assert_ne!(
        input_trace.values[LEAF_COLUMN],
        trace.values[LEAF_COLUMN],
        "an input amount change must alter the leaf digest"
    );
    assert_eq!(
        application::prove::<SpendU128Prf>(&input_change, &honest.public),
        Err(P3Error::InvalidWitness)
    );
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

// ---- T-A06: registration fail-closed on an unused public column ------------

const UNUSED_PUBLIC_AIR_ID: u32 = 0x9001;
const BOTH_PUBLIC_AIR_ID: u32 = 0x9002;

static UNUSED_PUBLIC_SCHEMA: [SchemaField; 2] = [
    SchemaField {
        name: "lhs",
        encoding: ValueEncoding::Field,
    },
    SchemaField {
        name: "rhs",
        encoding: ValueEncoding::Field,
    },
];

/// Minimal AIR with two public values. `UnusedPublicAir` deliberately reads
/// only `public[0]`; `BothPublicUsedAir` is the positive control that reads
/// both. Registration must reject the former because a public column that no
/// symbolic constraint references would be an unconstrained statement field.
struct UnusedPublicAir;
struct BothPublicUsedAir;

impl BaseAir<Val> for UnusedPublicAir {
    fn width(&self) -> usize {
        1
    }

    fn num_public_values(&self) -> usize {
        2
    }

    fn main_next_row_columns(&self) -> Vec<usize> {
        Vec::new()
    }
}

impl<AB: AirBuilder<F = Val>> Air<AB> for UnusedPublicAir {
    fn eval(&self, builder: &mut AB) {
        let value = builder.main().current_slice()[0];
        builder.assert_eq(value * value, builder.public_values()[0]);
    }
}

impl BaseAir<Val> for BothPublicUsedAir {
    fn width(&self) -> usize {
        1
    }

    fn num_public_values(&self) -> usize {
        2
    }

    fn main_next_row_columns(&self) -> Vec<usize> {
        Vec::new()
    }
}

impl<AB: AirBuilder<F = Val>> Air<AB> for BothPublicUsedAir {
    fn eval(&self, builder: &mut AB) {
        let value: AB::Expr = builder.main().current_slice()[0].into();
        let public: Vec<AB::Expr> = builder
            .public_values()
            .iter()
            .map(|&value| value.into())
            .collect();
        builder.assert_eq(
            value.clone() * value.clone() + value,
            public[0].clone() + public[1].clone(),
        );
    }
}

fn registration_descriptor(air_id: u32) -> AirDescriptor {
    let public_count = 2u32;
    AirDescriptor {
        air_id,
        air_revision: 1,
        source_digest: [0x11; 32],
        layout_digest: [0x22; 32],
        dependency_digest: [0x33; 32],
        context_digest: [0x44; 32],
        public_schema: &UNUSED_PUBLIC_SCHEMA,
        witness_schema: &[],
        shape: AirShape {
            trace_rows: MIN_TRACE_ROWS as u32,
            committed_degree_bits: MIN_TRACE_ROWS.trailing_zeros() + 1,
            trace_width: 1,
            public_count,
            max_constraint_degree: 2,
            constraint_count_bound: 2,
            quotient_chunks: 4,
            next_row_columns: &[],
        },
        limits: AirLimits {
            witness_bytes: 0,
            public_bytes: (APPLICATION_HEADER_BYTES + public_count as usize * 8) as u32,
            max_proof_bytes: 4096,
            max_decode_alloc_bytes: 4096,
        },
    }
}

static UNUSED_PUBLIC_DESCRIPTOR: OnceLock<AirDescriptor> = OnceLock::new();
static BOTH_PUBLIC_DESCRIPTOR: OnceLock<AirDescriptor> = OnceLock::new();

impl ApprovedAir for UnusedPublicAir {
    type Air = UnusedPublicAir;

    fn descriptor() -> &'static AirDescriptor {
        UNUSED_PUBLIC_DESCRIPTOR.get_or_init(|| registration_descriptor(UNUSED_PUBLIC_AIR_ID))
    }

    fn air() -> Self::Air {
        UnusedPublicAir
    }
}

impl ApprovedAir for BothPublicUsedAir {
    type Air = BothPublicUsedAir;

    fn descriptor() -> &'static AirDescriptor {
        BOTH_PUBLIC_DESCRIPTOR.get_or_init(|| registration_descriptor(BOTH_PUBLIC_AIR_ID))
    }

    fn air() -> Self::Air {
        BothPublicUsedAir
    }
}

/// T-A06 / M05-M08 note: the P1 AIR rejects a mutated root/PRF public column
/// through `application::registration` before any assertion-level negative can
/// run. That framework behaviour is recorded as fail-closed (not a killed
/// mutation), and this test pins it explicitly.
#[test]
fn t_a06_registration_rejects_an_unused_public_column() {
    // Positive control: the same shape with both public values referenced.
    application::inspect::<BothPublicUsedAir>().expect("both public values are referenced");

    // The identical shape with `public[1]` unreferenced must fail closed.
    assert_eq!(
        application::inspect::<UnusedPublicAir>().err(),
        Some(P3Error::InvalidParameter),
        "registration must reject an AIR with an unused public column"
    );
}
