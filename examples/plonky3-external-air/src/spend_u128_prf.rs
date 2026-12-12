//! Single-AIR 2-in/2-out u128 spend composite with two field-native PRFs.
//!
//! This is the R02 consumer example: it keeps the R01 Goldilocks PRF revision 2
//! (`PrfKey`, three elements, `PRF_DOMAIN`) inside the same AIR as two real
//! depth-32 Merkle paths, one shared root, u128 ranges and 2-in/2-out value
//! conservation. It is a new AIR with its own id, revision, descriptor and
//! layout; the existing `spend_u128` AIR is neither edited nor reinterpreted.
//!
//! Statement:
//! - `context` is public and is absorbed by both leaf hashes.
//! - `root` is one shared public Merkle root.
//! - `total_input` and `total_output` are public u128 values (eight 16-bit LE
//!   limbs each) and `fee` is a public u64 (four 16-bit LE limbs).
//! - `prf_0` and `prf_1` are the four public digest limbs of the two PRFs.
//! - The witness supplies two real input notes (owner, rho, u128 amount), two
//!   u128 output amounts, two ordered depth-32 paths and the two secret
//!   three-element PRF keys.
//!
//! Relations (all in-AIR, not host prechecks):
//! - `leaf_i = sponge(LEAF_DOMAIN, context || owner_i || rho_i || amount_i)` and
//!   the same digest is the first node of path `i`.
//! - `context_i = leaf_i[0] + leaf_i[1] * B + leaf_i[2] * B^2
//!   + leaf_i[3] * B^3` with the fixed public constant `B = 2^32`, so all four
//!   leaf limbs participate in the PRF context. Goldilocks reduces
//!   `B^2 = 2^32 - 1` and `B^3 = -1`.
//! - `prf_i = PRF(key_i, PRF_DOMAIN, context_i)` using
//!   `application_prf::eval_prf`; the returned four digest limbs are bound to
//!   the public `prf_i`.
//! - For all 32 levels in leaf-to-root order: `direction_i` is boolean,
//!   `left/right` are selected from the current node and sibling, and
//!   `node' = merkle_compress(left, right)`.
//! - Both terminal digests equal the shared public `root`.
//! - `in0 + in1 = total_input`, `out0 + out1 = total_output` and
//!   `total_output + fee = total_input`, each with an 8-limb checked-add carry
//!   chain whose first and final carries are zero.
//! - Every amount and every running total is range checked as eight 16-bit
//!   limbs (128 bits) through a dedicated range row schedule.
//!
//! Row schedule (128 rows):
//! - row 0: public/private amount binding and the three checked additions.
//! - rows 1..=7: one 128-bit range row per amount group.
//! - rows 8..=9: the two leaf hashes (`LEAF_DOMAIN`).
//! - rows 10..=73: 64 ordered Merkle compressions, two lanes interleaved.
//! - rows 74..=75: one keyed PRF block per lane (`PRF_DOMAIN`).
//! - rows 76..=127: padding; control, range, hash, Merkle, PRF and key cells
//!   are zero.
//!
//! Selectors are witness columns whose one-hot schedule is pinned by
//! transition constraints because `application::registration` rejects periodic
//! columns. The fourth hash selector is the PRF selector; a separate boolean
//! `PRF_STEP` selects lane 0 or lane 1. Both are degree-one gates, so the
//! PRF S-box stays at degree 7 + selector = 8 and the quotient count stays 16.
//!
//! # Security scope
//!
//! This is experimental. It composes the self-generated R01 PRF regression with
//! the existing Merkle/u128 composite; it is not an independent KAT, not an
//! audit and not a production or strict-128-bit claim. The linear leaf-to-
//! context compression makes every leaf limb affect the PRF context, but it is
//! not an injective 256-to-64-bit binding; the leaf itself remains bound to the
//! shared root by the Merkle path. See
//! `docs/engineering/goldilocks-spend-u128-prf.md` for the recorded evidence.

use p3_air::{Air, AirBuilder, BaseAir, WindowAccess};
use p3_field::PrimeCharacteristicRing;
use rust_crypto_ffi::plonky3::{
    application::ApprovedAir,
    application_hash::{SpongeBlock, SpongeLayout},
    application_prf::{PRF_DOMAIN, PRF_KEY_ELEMS, eval_prf},
    application_uint::assert_range_16,
    config::Val,
    descriptor::{AirDescriptor, AirLimits, AirShape, SchemaField, ValueEncoding},
};
#[cfg(not(feature = "verify-only"))]
use {
    p3_field::{Field as _, PrimeField64},
    p3_matrix::dense::RowMajorMatrix,
    rust_crypto_ffi::plonky3::{
        application::ProverAir,
        application_hash::sponge,
        application_prf::{PrfKey, prf_native, write_prf_row},
        application_uint::{decode_limbs, fill_checked_add, fill_range_bits},
        error::P3Error,
        profile::decode_field_elem,
    },
};

use crate::{DEPENDENCY_DIGEST, MERKLE_DEPTH, SOURCE_DIGEST};

pub const AIR_ID: u32 = 7;
pub const AIR_REVISION: u32 = 1;

/// Leaf preimage domain. The ordered Merkle node domain is the upstream
/// `SpongeLayout::merkle()` increment, which cannot collide with a `u32`
/// application domain.
pub const LEAF_DOMAIN: u32 = 0x1020;

/// Fixed public base for the linear leaf-to-PRF-context map: `B = 2^32`.
///
/// In the Goldilocks field `B^2 = 2^32 - 1` and `B^3 = -1`, so the map is
/// `leaf[0] + B*leaf[1] + (B^2 - 1)*leaf[2] - leaf[3]` after constant folding.
pub const CONTEXT_BASE: u64 = 1 << 32;

const LEAF_HASH: SpongeLayout = SpongeLayout::new(LEAF_DOMAIN, LEAF_MESSAGE_LEN).unwrap();
const MERKLE_HASH: SpongeLayout = SpongeLayout::merkle();
const HASH_BLOCK_WIDTH: usize = SpongeBlock::width();

const LEAF_MESSAGE_LEN: usize = 1 + 2 + AMOUNT_LIMBS / 2;
const NOTE_WORDS: usize = 2 + 8;
const NOTE_COUNT: usize = 2;
const AMOUNT_LIMBS: usize = 8;
const AMOUNT_COUNT: usize = 7;
const RANGE_WIDTH: usize = AMOUNT_LIMBS * 16;
const MERKLE_LEVELS: usize = MERKLE_DEPTH;

pub const TRACE_ROWS: usize = 128;
pub const PUBLIC_COUNT: usize = 1 + 4 + 8 + 8 + 4 + 4 + 4;

const NOTE_WITNESS_BYTES: usize = 8 + 8 + AMOUNT_LIMBS * 2;
/// Existing `spend_u128` witness prefix (notes, amounts and both paths).
pub const BASE_WITNESS_BYTES: usize = NOTE_COUNT * NOTE_WITNESS_BYTES
    + NOTE_COUNT * AMOUNT_LIMBS * 2
    + NOTE_COUNT * (MERKLE_LEVELS * 32 + MERKLE_LEVELS);
/// Prefix plus `key0` and `key1` as 3 x 8-byte canonical LE Goldilocks limbs.
pub const WITNESS_BYTES: usize = BASE_WITNESS_BYTES + NOTE_COUNT * PRF_KEY_ELEMS * 8;

const LIMB_BASE: u64 = 1 << 16;
const TERMINAL_STEP: usize = MERKLE_LEVELS - 1;
const RANGE_ROWS: usize = AMOUNT_COUNT;
const LEAF_ROW_START: usize = 1 + RANGE_ROWS;
const MERKLE_ROW_START: usize = LEAF_ROW_START + NOTE_COUNT;
pub const PRF_ROW_START: usize = MERKLE_ROW_START + NOTE_COUNT * MERKLE_LEVELS;
pub const PRF_ROW_END: usize = PRF_ROW_START + NOTE_COUNT;

// Column layout. Selectors come first, then the shared range/hash blocks, then
// the copied private cells. The amount groups are:
// 0 = in0, 1 = in1, 2 = out0, 3 = out1, 4 = total_input, 5 = total_output,
// 6 = fee (high four limbs zero).
const FIRST: usize = 0;
const RANGE_SEL: usize = FIRST + 1;
// Hash kinds: 0 = leaf 0, 1 = leaf 1, 2 = Merkle, 3 = PRF.
const HASH_SEL: usize = RANGE_SEL + AMOUNT_COUNT;
const RANGE_BITS: usize = HASH_SEL + 4;
const RANGE_LIMB: usize = RANGE_BITS + RANGE_WIDTH;
const MERKLE_STEP: usize = RANGE_LIMB + AMOUNT_LIMBS;
const MERKLE_LANE: usize = MERKLE_STEP + 1;
const MERKLE_TERMINAL: usize = MERKLE_LANE + 1;
const MERKLE_TERMINAL_INV: usize = MERKLE_TERMINAL + 1;
const MERKLE_CURRENT: usize = MERKLE_TERMINAL_INV + 1;
const MERKLE_SIBLING: usize = MERKLE_CURRENT + 2 * 4;
const MERKLE_DIRECTION: usize = MERKLE_SIBLING + 4;
const NOTES: usize = MERKLE_DIRECTION + 1;
const AMOUNTS: usize = NOTES + NOTE_COUNT * NOTE_WORDS;
const CARRIES: usize = AMOUNTS + AMOUNT_COUNT * AMOUNT_LIMBS;
const LEAVES: usize = CARRIES + 3 * (AMOUNT_LIMBS + 1);
const HASH: usize = LEAVES + NOTE_COUNT * 4;
const PRF_STEP: usize = HASH + HASH_BLOCK_WIDTH;
const PRF_KEY: usize = PRF_STEP + 1;
pub const PRF_CONTEXT_COLUMN: usize = PRF_KEY + NOTE_COUNT * PRF_KEY_ELEMS;
pub const TRACE_WIDTH: usize = PRF_CONTEXT_COLUMN + NOTE_COUNT;

/// Absolute trace column of the active Merkle direction bit. Exposed for
/// package-level AIR tests that mutate the trace directly.
pub const MERKLE_DIRECTION_COLUMN: usize = MERKLE_DIRECTION;
/// First row that contains an ordered Merkle compression.
pub const MERKLE_FIRST_ROW: usize = MERKLE_ROW_START;
/// Absolute trace column of the PRF lane step (0 = key0, 1 = key1).
pub const PRF_STEP_COLUMN: usize = PRF_STEP;
/// Absolute trace column of the first `key0` limb (three columns per lane).
pub const PRF_KEY_COLUMN: usize = PRF_KEY;

// Witness byte offsets, used by the integration tests to build negative cases.
pub const WITNESS_INPUT_0_AMOUNT: usize = 16;
pub const WITNESS_INPUT_1_AMOUNT: usize = 48;
pub const WITNESS_OUTPUT_0_AMOUNT: usize = 64;
pub const WITNESS_OUTPUT_1_AMOUNT: usize = 80;
pub const WITNESS_INPUT_0_OWNER: usize = 0;
pub const WITNESS_INPUT_0_RHO: usize = 8;
pub const WITNESS_INPUT_1_OWNER: usize = 32;
pub const WITNESS_INPUT_1_RHO: usize = 40;
pub const WITNESS_PATH_0: usize = 96;
pub const WITNESS_PATH_0_DIRECTIONS: usize = WITNESS_PATH_0 + MERKLE_LEVELS * 32;
pub const WITNESS_PATH_1: usize = WITNESS_PATH_0_DIRECTIONS + MERKLE_LEVELS;
pub const WITNESS_PATH_1_DIRECTIONS: usize = WITNESS_PATH_1 + MERKLE_LEVELS * 32;
/// First byte of the 24-byte canonical `key0` (three LE Goldilocks elements).
pub const WITNESS_KEY_0: usize = BASE_WITNESS_BYTES;
/// First byte of the 24-byte canonical `key1` (three LE Goldilocks elements).
pub const WITNESS_KEY_1: usize = WITNESS_KEY_0 + PRF_KEY_ELEMS * 8;

// Public field offsets.
const CONTEXT: usize = 0;
const ROOT: usize = 1;
const TOTAL_INPUT: usize = ROOT + 4;
const TOTAL_OUTPUT: usize = TOTAL_INPUT + AMOUNT_LIMBS;
const FEE: usize = TOTAL_OUTPUT + AMOUNT_LIMBS;
const PRF_0: usize = FEE + 4;
const PRF_1: usize = PRF_0 + 4;

// Amount group indices.
const IN_0: usize = 0;
const IN_1: usize = 1;
const OUT_0: usize = 2;
const OUT_1: usize = 3;
const TOTAL_IN: usize = 4;
const TOTAL_OUT: usize = 5;
const FEE_GROUP: usize = 6;

const fn schema(name: &'static str, encoding: ValueEncoding) -> SchemaField {
    SchemaField { name, encoding }
}

use ValueEncoding::{Bytes32, Digest4, Field, U64, U128};

/// Domain-separates a build-derived digest without losing its provenance: any
/// change to the hashed sources changes the derived value as well.
const fn mix_digest(mut digest: [u8; 32], tag: u8) -> [u8; 32] {
    let mut index = 0;
    while index < digest.len() {
        digest[index] ^= tag;
        index += 1;
    }
    digest
}

const PRF_SOURCE_DIGEST: [u8; 32] = mix_digest(SOURCE_DIGEST, 0xa5);
const PRF_DEPENDENCY_DIGEST: [u8; 32] = mix_digest(DEPENDENCY_DIGEST, 0x5a);

const fn next_columns() -> [u32; TRACE_WIDTH] {
    let mut cols = [0; TRACE_WIDTH];
    let mut index = 0;
    while index < TRACE_WIDTH {
        cols[index] = index as u32;
        index += 1;
    }
    cols
}

static DESCRIPTOR: AirDescriptor = AirDescriptor {
    air_id: AIR_ID,
    air_revision: AIR_REVISION,
    source_digest: PRF_SOURCE_DIGEST,
    layout_digest: *b"p3-spend-u128-prf-layout-v1-0001",
    dependency_digest: PRF_DEPENDENCY_DIGEST,
    context_digest: *b"rustcrypto-p3-spend-u128-prf01v1",
    public_schema: &[
        schema("context", Field),
        schema("root", Digest4),
        schema("total_input", U128),
        schema("total_output", U128),
        schema("fee", U64),
        schema("prf_0", Digest4),
        schema("prf_1", Digest4),
    ],
    witness_schema: &[
        schema("input_0_owner", Field),
        schema("input_0_rho", Field),
        schema("input_0_amount", U128),
        schema("input_1_owner", Field),
        schema("input_1_rho", Field),
        schema("input_1_amount", U128),
        schema("output_0_amount", U128),
        schema("output_1_amount", U128),
        // 32 ordered sibling digests and 32 direction bytes per independent path.
        schema("path0_00", Digest4),
        schema("path0_01", Digest4),
        schema("path0_02", Digest4),
        schema("path0_03", Digest4),
        schema("path0_04", Digest4),
        schema("path0_05", Digest4),
        schema("path0_06", Digest4),
        schema("path0_07", Digest4),
        schema("path0_08", Digest4),
        schema("path0_09", Digest4),
        schema("path0_10", Digest4),
        schema("path0_11", Digest4),
        schema("path0_12", Digest4),
        schema("path0_13", Digest4),
        schema("path0_14", Digest4),
        schema("path0_15", Digest4),
        schema("path0_16", Digest4),
        schema("path0_17", Digest4),
        schema("path0_18", Digest4),
        schema("path0_19", Digest4),
        schema("path0_20", Digest4),
        schema("path0_21", Digest4),
        schema("path0_22", Digest4),
        schema("path0_23", Digest4),
        schema("path0_24", Digest4),
        schema("path0_25", Digest4),
        schema("path0_26", Digest4),
        schema("path0_27", Digest4),
        schema("path0_28", Digest4),
        schema("path0_29", Digest4),
        schema("path0_30", Digest4),
        schema("path0_31", Digest4),
        schema("path0_directions", Bytes32),
        schema("path1_00", Digest4),
        schema("path1_01", Digest4),
        schema("path1_02", Digest4),
        schema("path1_03", Digest4),
        schema("path1_04", Digest4),
        schema("path1_05", Digest4),
        schema("path1_06", Digest4),
        schema("path1_07", Digest4),
        schema("path1_08", Digest4),
        schema("path1_09", Digest4),
        schema("path1_10", Digest4),
        schema("path1_11", Digest4),
        schema("path1_12", Digest4),
        schema("path1_13", Digest4),
        schema("path1_14", Digest4),
        schema("path1_15", Digest4),
        schema("path1_16", Digest4),
        schema("path1_17", Digest4),
        schema("path1_18", Digest4),
        schema("path1_19", Digest4),
        schema("path1_20", Digest4),
        schema("path1_21", Digest4),
        schema("path1_22", Digest4),
        schema("path1_23", Digest4),
        schema("path1_24", Digest4),
        schema("path1_25", Digest4),
        schema("path1_26", Digest4),
        schema("path1_27", Digest4),
        schema("path1_28", Digest4),
        schema("path1_29", Digest4),
        schema("path1_30", Digest4),
        schema("path1_31", Digest4),
        schema("path1_directions", Bytes32),
        // Revision 2 typed PRF keys: three canonical Goldilocks limbs each.
        schema("prf_key0_0", Field),
        schema("prf_key0_1", Field),
        schema("prf_key0_2", Field),
        schema("prf_key1_0", Field),
        schema("prf_key1_1", Field),
        schema("prf_key1_2", Field),
    ],
    shape: AirShape {
        trace_rows: TRACE_ROWS as u32,
        committed_degree_bits: 8,
        trace_width: TRACE_WIDTH as u32,
        public_count: PUBLIC_COUNT as u32,
        max_constraint_degree: 8,
        constraint_count_bound: 8192,
        quotient_chunks: 16,
        next_row_columns: &next_columns(),
    },
    limits: AirLimits {
        witness_bytes: WITNESS_BYTES as u32,
        public_bytes: 62 + PUBLIC_COUNT as u32 * 8,
        max_proof_bytes: 1 << 20,
        max_decode_alloc_bytes: 2 << 20,
    },
};

pub struct SpendU128Prf;
pub struct SpendU128PrfAir;

impl ApprovedAir for SpendU128Prf {
    type Air = SpendU128PrfAir;

    fn descriptor() -> &'static AirDescriptor {
        &DESCRIPTOR
    }

    fn air() -> SpendU128PrfAir {
        SpendU128PrfAir
    }
}

impl BaseAir<Val> for SpendU128PrfAir {
    fn width(&self) -> usize {
        TRACE_WIDTH
    }

    fn num_public_values(&self) -> usize {
        PUBLIC_COUNT
    }

    fn main_next_row_columns(&self) -> Vec<usize> {
        next_columns().iter().map(|&col| col as usize).collect()
    }
}

fn note_offset(note: usize) -> usize {
    NOTES + note * NOTE_WORDS
}

fn amount_offset(amount: usize) -> usize {
    AMOUNTS + amount * AMOUNT_LIMBS
}

fn leaf_offset(lane: usize) -> usize {
    LEAVES + lane * 4
}

fn merkle_current(lane: usize, limb: usize) -> usize {
    MERKLE_CURRENT + lane * 4 + limb
}

fn prf_key_offset(lane: usize, limb: usize) -> usize {
    PRF_KEY + lane * PRF_KEY_ELEMS + limb
}

fn prf_context_offset(lane: usize) -> usize {
    PRF_CONTEXT_COLUMN + lane
}

/// Carry equations of a checked 8-limb addition. The caller owns the range
/// checks (the dedicated range rows) and the public/output bindings.
fn checked_add_carries<AB: AirBuilder<F = Val>>(
    builder: &mut AB,
    a: &[AB::Expr],
    b: &[AB::Expr],
    out: &[AB::Expr],
    carries: &[AB::Expr],
) {
    assert_eq!(a.len(), AMOUNT_LIMBS);
    assert_eq!(b.len(), AMOUNT_LIMBS);
    assert_eq!(out.len(), AMOUNT_LIMBS);
    assert_eq!(carries.len(), AMOUNT_LIMBS + 1);
    builder.assert_zero(carries[0].clone());
    builder.assert_zero(carries[AMOUNT_LIMBS].clone());
    for i in 0..AMOUNT_LIMBS {
        builder.assert_bool(carries[i + 1].clone());
        let next = carries[i + 1].clone() * AB::F::from_u64(LIMB_BASE);
        builder.assert_eq(
            a[i].clone() + b[i].clone() + carries[i].clone(),
            out[i].clone() + next,
        );
    }
}

impl<AB: AirBuilder<F = Val>> Air<AB> for SpendU128PrfAir {
    fn eval(&self, builder: &mut AB) {
        let main = builder.main();
        let row = main.current_slice();
        let next = main.next_slice();
        let expr: Vec<AB::Expr> = row.iter().map(|&x| x.into()).collect();
        let public: Vec<AB::Expr> = builder.public_values().iter().map(|&x| x.into()).collect();
        let one = AB::Expr::ONE;

        let first = expr[FIRST].clone();
        let range_active = expr[RANGE_SEL..RANGE_SEL + AMOUNT_COUNT]
            .iter()
            .fold(AB::Expr::ZERO, |acc, sel| acc + sel.clone());
        let range_inactive = one.clone() - range_active;
        let leaf_active = expr[HASH_SEL].clone() + expr[HASH_SEL + 1].clone();
        let merkle_active = expr[HASH_SEL + 2].clone();
        let prf_active = expr[HASH_SEL + 3].clone();
        let hash_active = leaf_active.clone() + merkle_active.clone() + prf_active.clone();
        let hash_inactive = one.clone() - hash_active;

        // ---- first-row selector -------------------------------------------------
        builder.assert_bool(first.clone());
        builder.when_first_row().assert_one(first.clone());
        builder.when_transition().assert_zero(next[FIRST]);

        // ---- range selector schedule: 0,1,..,7,0,... ----------------------------
        for amount in 0..AMOUNT_COUNT {
            builder.assert_bool(expr[RANGE_SEL + amount].clone());
            builder
                .when_first_row()
                .assert_zero(expr[RANGE_SEL + amount].clone());
        }
        builder
            .when_transition()
            .assert_eq(next[RANGE_SEL], first.clone());
        for amount in 1..AMOUNT_COUNT {
            builder.when_transition().assert_eq(
                next[RANGE_SEL + amount],
                expr[RANGE_SEL + amount - 1].clone(),
            );
        }

        // ---- hash selector schedule --------------------------------------------
        // row 8: leaf 0, row 9: leaf 1, rows 10..=73: Merkle,
        // rows 74..=75: PRF lane 0/1, then zero.
        for kind in 0..4 {
            builder.assert_bool(expr[HASH_SEL + kind].clone());
            builder
                .when_first_row()
                .assert_zero(expr[HASH_SEL + kind].clone());
        }
        let lane = expr[MERKLE_LANE].clone();
        let terminal = expr[MERKLE_TERMINAL].clone();
        let schedule_end = lane.clone() * terminal.clone();
        builder
            .when_transition()
            .assert_eq(next[HASH_SEL], expr[RANGE_SEL + AMOUNT_COUNT - 1].clone());
        builder
            .when_transition()
            .assert_eq(next[HASH_SEL + 1], expr[HASH_SEL].clone());
        builder.when_transition().assert_eq(
            next[HASH_SEL + 2],
            expr[HASH_SEL + 1].clone()
                + expr[HASH_SEL + 2].clone() * (one.clone() - schedule_end.clone()),
        );

        // ---- PRF selector schedule: exactly two rows after the last Merkle row --
        let prf_step = expr[PRF_STEP].clone();
        builder.assert_bool(prf_step.clone());
        builder
            .when(one.clone() - prf_active.clone())
            .assert_zero(prf_step.clone());
        let entering_prf = merkle_active.clone() * schedule_end.clone();
        builder
            .when_transition()
            .when(entering_prf.clone())
            .assert_zero(next[PRF_STEP]);
        builder.when_transition().assert_eq(
            next[HASH_SEL + 3],
            entering_prf + prf_active.clone() * (one.clone() - prf_step.clone()),
        );
        builder
            .when(prf_active.clone())
            .assert_eq(next[PRF_STEP], one.clone() - prf_step.clone());

        // ---- Merkle step / lane schedule ---------------------------------------
        builder.assert_bool(lane.clone());
        builder.assert_bool(terminal.clone());
        let inverse = expr[MERKLE_TERMINAL_INV].clone();
        let distance = expr[MERKLE_STEP].clone() - AB::F::from_u64(TERMINAL_STEP as u64);
        builder
            .when(one.clone() - merkle_active.clone())
            .assert_zero(terminal.clone());
        builder
            .when(one.clone() - merkle_active.clone())
            .assert_zero(inverse.clone());
        builder
            .when(merkle_active.clone())
            .assert_zero(distance.clone() * terminal.clone());
        builder.when(merkle_active.clone()).assert_eq(
            distance.clone() * inverse.clone(),
            one.clone() - terminal.clone(),
        );
        builder
            .when(merkle_active.clone())
            .assert_zero(terminal.clone() * inverse.clone());

        let active_next: AB::Expr = next[HASH_SEL + 2].into();
        let step = expr[MERKLE_STEP].clone();
        let next_step = active_next.clone()
            * merkle_active.clone()
            * (step.clone() + lane.clone() * (one.clone() - schedule_end.clone()));
        builder
            .when_transition()
            .assert_eq(next[MERKLE_STEP], next_step);
        let next_lane = active_next.clone()
            * merkle_active.clone()
            * (one.clone() - lane.clone())
            * (one.clone() - schedule_end.clone());
        builder
            .when_transition()
            .assert_eq(next[MERKLE_LANE], next_lane);

        builder
            .when(one.clone() - merkle_active.clone())
            .assert_zero(step.clone());
        builder
            .when(one.clone() - merkle_active.clone())
            .assert_zero(lane.clone());

        // ---- copied private / amount / leaf cells -------------------------------
        for column in NOTES..NOTES + NOTE_COUNT * NOTE_WORDS {
            builder
                .when_transition()
                .assert_eq(next[column], expr[column].clone());
        }
        for column in AMOUNTS..AMOUNTS + AMOUNT_COUNT * AMOUNT_LIMBS {
            builder
                .when_transition()
                .assert_eq(next[column], expr[column].clone());
        }
        for column in LEAVES..LEAVES + NOTE_COUNT * 4 {
            builder
                .when_transition()
                .assert_eq(next[column], expr[column].clone());
        }

        // ---- padding / control cells -------------------------------------------
        for column in CARRIES..CARRIES + 3 * (AMOUNT_LIMBS + 1) {
            builder
                .when(one.clone() - first.clone())
                .assert_zero(expr[column].clone());
        }
        for column in RANGE_BITS..RANGE_BITS + RANGE_WIDTH {
            builder
                .when(range_inactive.clone())
                .assert_zero(expr[column].clone());
        }
        for column in HASH..HASH + HASH_BLOCK_WIDTH {
            builder
                .when(hash_inactive.clone())
                .assert_zero(expr[column].clone());
        }
        for column in MERKLE_CURRENT..MERKLE_DIRECTION + 1 {
            builder
                .when(one.clone() - merkle_active.clone())
                .assert_zero(expr[column].clone());
        }
        // PRF cells exist only on their lane row.
        for lane_index in 0..NOTE_COUNT {
            let lane_active = if lane_index == 0 {
                prf_active.clone() * (one.clone() - prf_step.clone())
            } else {
                prf_active.clone() * prf_step.clone()
            };
            for limb in 0..PRF_KEY_ELEMS {
                builder
                    .when(one.clone() - lane_active.clone())
                    .assert_zero(expr[prf_key_offset(lane_index, limb)].clone());
            }
            builder
                .when(one.clone() - lane_active)
                .assert_zero(expr[prf_context_offset(lane_index)].clone());
        }

        // ---- row 0: amount binding and checked conservation --------------------
        let mut first_row = builder.when_first_row();
        for amount in 0..NOTE_COUNT {
            for limb in 0..AMOUNT_LIMBS {
                first_row.assert_eq(
                    row[amount_offset(amount) + limb],
                    expr[note_offset(amount) + 2 + limb].clone(),
                );
            }
        }
        for limb in 0..AMOUNT_LIMBS {
            first_row.assert_eq(
                row[amount_offset(TOTAL_IN) + limb],
                public[TOTAL_INPUT + limb].clone(),
            );
            first_row.assert_eq(
                row[amount_offset(TOTAL_OUT) + limb],
                public[TOTAL_OUTPUT + limb].clone(),
            );
        }
        for limb in 0..4 {
            first_row.assert_eq(
                row[amount_offset(FEE_GROUP) + limb],
                public[FEE + limb].clone(),
            );
        }
        for limb in 4..AMOUNT_LIMBS {
            first_row.assert_zero(row[amount_offset(FEE_GROUP) + limb]);
        }
        for (index, (a, b, sum)) in [
            (IN_0, IN_1, TOTAL_IN),
            (OUT_0, OUT_1, TOTAL_OUT),
            (TOTAL_OUT, FEE_GROUP, TOTAL_IN),
        ]
        .into_iter()
        .enumerate()
        {
            let carries = CARRIES + (AMOUNT_LIMBS + 1) * index;
            checked_add_carries(
                &mut first_row,
                &expr[amount_offset(a)..amount_offset(a) + AMOUNT_LIMBS],
                &expr[amount_offset(b)..amount_offset(b) + AMOUNT_LIMBS],
                &expr[amount_offset(sum)..amount_offset(sum) + AMOUNT_LIMBS],
                &expr[carries..carries + AMOUNT_LIMBS + 1],
            );
        }

        // ---- range rows: one full u128 amount per row -------------------------
        let range_bits: Vec<AB::Expr> = expr[RANGE_BITS..RANGE_BITS + RANGE_WIDTH].to_vec();
        let range_limbs: Vec<AB::Expr> = expr[RANGE_LIMB..RANGE_LIMB + AMOUNT_LIMBS].to_vec();
        for limb in 0..AMOUNT_LIMBS {
            let mut selected = AB::Expr::ZERO;
            for amount in 0..AMOUNT_COUNT {
                selected +=
                    expr[RANGE_SEL + amount].clone() * expr[amount_offset(amount) + limb].clone();
            }
            builder.assert_eq(range_limbs[limb].clone(), selected);
        }
        assert_range_16(builder, &range_limbs, &range_bits);

        // ---- leaf hashes and node domain separation ---------------------------
        let leaf_message = |lane: usize| -> [AB::Expr; LEAF_MESSAGE_LEN] {
            let offset = note_offset(lane);
            let limb_base = AB::F::from_u64(LIMB_BASE);
            core::array::from_fn(|index| match index {
                0 => public[CONTEXT].clone(),
                1 => expr[offset].clone(),
                2 => expr[offset + 1].clone(),
                _ => {
                    let pair = index - 3;
                    expr[offset + 2 + 2 * pair].clone()
                        + expr[offset + 3 + 2 * pair].clone() * limb_base
                }
            })
        };
        for lane in 0..NOTE_COUNT {
            let selector = expr[HASH_SEL + lane].clone();
            let digest = LEAF_HASH.eval(
                &mut builder.when(selector.clone()),
                &row[HASH..HASH + LEAF_HASH.width()],
                &leaf_message(lane),
            );
            for limb in 0..4 {
                builder
                    .when(selector.clone())
                    .assert_eq(digest[limb], expr[leaf_offset(lane) + limb].clone());
            }
        }

        // ---- ordered Merkle path: leaf -> root --------------------------------
        builder.assert_bool(expr[MERKLE_DIRECTION].clone());
        let selected_current: [AB::Expr; 4] = core::array::from_fn(|limb| {
            expr[merkle_current(0, limb)].clone()
                + lane.clone()
                    * (expr[merkle_current(1, limb)].clone()
                        - expr[merkle_current(0, limb)].clone())
        });
        let direction = expr[MERKLE_DIRECTION].clone();
        let message: [AB::Expr; 8] = core::array::from_fn(|i| {
            let limb = i % 4;
            let current = &selected_current[limb];
            let sibling = &expr[MERKLE_SIBLING + limb];
            let delta = sibling.clone() - current.clone();
            if i < 4 {
                current.clone() + direction.clone() * delta
            } else {
                sibling.clone() - direction.clone() * delta
            }
        });
        let digest = MERKLE_HASH.eval(
            &mut builder.when(merkle_active.clone()),
            &row[HASH..HASH + MERKLE_HASH.width()],
            &message,
        );

        let gate_start = (one.clone() - merkle_active.clone()) * active_next.clone();
        let gate_continue = merkle_active.clone() * active_next.clone();
        for limb in 0..4 {
            let column0 = merkle_current(0, limb);
            let update0 = expr[column0].clone()
                + (one.clone() - lane.clone())
                    * (AB::Expr::from(digest[limb]) - expr[column0].clone());
            let expected0 = gate_start.clone() * expr[leaf_offset(0) + limb].clone()
                + gate_continue.clone() * update0;
            builder
                .when_transition()
                .assert_eq(next[column0], expected0);

            let column1 = merkle_current(1, limb);
            let update1 = expr[column1].clone()
                + lane.clone() * (AB::Expr::from(digest[limb]) - expr[column1].clone());
            let expected1 = gate_start.clone() * expr[leaf_offset(1) + limb].clone()
                + gate_continue.clone() * update1;
            builder
                .when_transition()
                .assert_eq(next[column1], expected1);
        }

        // Both terminal digests equal the same shared public root.
        let root: [AB::Expr; 4] = core::array::from_fn(|i| public[ROOT + i].clone());
        for limb in 0..4 {
            builder
                .when(terminal.clone())
                .assert_eq(digest[limb], root[limb].clone());
        }

        // ---- two keyed PRFs over the in-circuit leaf contexts -----------------
        // Select key/context by the lane step, but gate by the degree-one PRF
        // selector so the S-box constraint stays at degree 7 + 1 = 8.
        let selected_key: [AB::Expr; PRF_KEY_ELEMS] = core::array::from_fn(|limb| {
            let key0 = expr[prf_key_offset(0, limb)].clone();
            let key1 = expr[prf_key_offset(1, limb)].clone();
            key0.clone() + prf_step.clone() * (key1 - key0)
        });
        let context0 = expr[prf_context_offset(0)].clone();
        let context1 = expr[prf_context_offset(1)].clone();
        let selected_context = context0.clone() + prf_step.clone() * (context1 - context0);

        let base = AB::F::from_u64(CONTEXT_BASE);
        let base2 = base * base;
        let base3 = base2 * base;
        let leaf_context = |lane: usize| -> AB::Expr {
            expr[leaf_offset(lane)].clone()
                + expr[leaf_offset(lane) + 1].clone() * base
                + expr[leaf_offset(lane) + 2].clone() * base2
                + expr[leaf_offset(lane) + 3].clone() * base3
        };
        let leaf_context0 = leaf_context(0);
        let leaf_context1 = leaf_context(1);
        let selected_leaf_context =
            leaf_context0.clone() + prf_step.clone() * (leaf_context1 - leaf_context0);
        builder
            .when(prf_active.clone())
            .assert_eq(selected_context.clone(), selected_leaf_context);

        let domain: AB::Expr = AB::F::from_u64(PRF_DOMAIN as u64).into();
        let prf_digest = eval_prf(
            &mut builder.when(prf_active.clone()),
            &row[HASH..HASH + HASH_BLOCK_WIDTH],
            selected_key,
            domain,
            selected_context,
        );
        let expected_prf: [AB::Expr; 4] = core::array::from_fn(|limb| {
            let prf0 = public[PRF_0 + limb].clone();
            let prf1 = public[PRF_1 + limb].clone();
            prf0.clone() + prf_step.clone() * (prf1 - prf0)
        });
        for limb in 0..4 {
            builder
                .when(prf_active.clone())
                .assert_eq(prf_digest[limb], expected_prf[limb].clone());
        }
    }
}

#[cfg(not(feature = "verify-only"))]
fn note_message(context: Val, note: &[Val; NOTE_WORDS]) -> [Val; LEAF_MESSAGE_LEN] {
    let mut message = [Val::ZERO; LEAF_MESSAGE_LEN];
    message[0] = context;
    message[1] = note[0];
    message[2] = note[1];
    for pair in 0..AMOUNT_LIMBS / 2 {
        message[3 + pair] = note[2 + 2 * pair] + note[3 + 2 * pair] * Val::from_u64(LIMB_BASE);
    }
    message
}

#[cfg(not(feature = "verify-only"))]
fn native_leaf_context(leaf: &[Val; 4]) -> Val {
    let base = Val::from_u64(CONTEXT_BASE);
    let base2 = base * base;
    let base3 = base2 * base;
    leaf[0] + leaf[1] * base + leaf[2] * base2 + leaf[3] * base3
}

#[cfg(not(feature = "verify-only"))]
impl ProverAir for SpendU128Prf {
    type Witness = Vec<u8>;

    fn decode_witness(bytes: &[u8]) -> Result<Self::Witness, P3Error> {
        if bytes.len() != WITNESS_BYTES {
            return Err(P3Error::InvalidLength);
        }
        for lane in 0..NOTE_COUNT {
            let start = WITNESS_KEY_0 + lane * PRF_KEY_ELEMS * 8;
            let key: [u8; PRF_KEY_ELEMS * 8] = bytes[start..start + PRF_KEY_ELEMS * 8]
                .try_into()
                .map_err(|_| P3Error::InvalidWitness)?;
            PrfKey::from_canonical_bytes(key).ok_or(P3Error::InvalidWitness)?;
        }
        Ok(bytes.to_vec())
    }

    fn build_trace(
        witness: &Self::Witness,
        expected: &[Val],
    ) -> Result<RowMajorMatrix<Val>, P3Error> {
        if expected.len() != PUBLIC_COUNT {
            return Err(P3Error::InvalidPublicValues);
        }

        let mut notes = [[Val::ZERO; NOTE_WORDS]; NOTE_COUNT];
        let mut amounts = [[0u16; AMOUNT_LIMBS]; AMOUNT_COUNT];
        for (lane, note) in notes.iter_mut().enumerate() {
            let start = lane * NOTE_WITNESS_BYTES;
            note[0] =
                decode_field_elem(&witness[start..start + 8]).ok_or(P3Error::InvalidWitness)?;
            note[1] = decode_field_elem(&witness[start + 8..start + 16])
                .ok_or(P3Error::InvalidWitness)?;
            amounts[lane] =
                decode_limbs(&witness[start + 16..start + 32]).ok_or(P3Error::InvalidWitness)?;
            for (limb, value) in amounts[lane].into_iter().enumerate() {
                note[2 + limb] = Val::from_u16(value);
            }
        }
        amounts[OUT_0] = decode_limbs(&witness[WITNESS_OUTPUT_0_AMOUNT..WITNESS_OUTPUT_1_AMOUNT])
            .ok_or(P3Error::InvalidWitness)?;
        amounts[OUT_1] = decode_limbs(&witness[WITNESS_OUTPUT_1_AMOUNT..WITNESS_PATH_0])
            .ok_or(P3Error::InvalidWitness)?;
        amounts[TOTAL_IN] =
            core::array::from_fn(|limb| expected[TOTAL_INPUT + limb].as_canonical_u64() as u16);
        amounts[TOTAL_OUT] =
            core::array::from_fn(|limb| expected[TOTAL_OUTPUT + limb].as_canonical_u64() as u16);
        amounts[FEE_GROUP] = [0; AMOUNT_LIMBS];
        for (limb, value) in amounts[FEE_GROUP].iter_mut().take(4).enumerate() {
            *value = expected[FEE + limb].as_canonical_u64() as u16;
        }

        let mut siblings = [[[Val::ZERO; 4]; MERKLE_LEVELS]; NOTE_COUNT];
        let mut directions = [[false; MERKLE_LEVELS]; NOTE_COUNT];
        for lane in 0..NOTE_COUNT {
            let start = WITNESS_PATH_0 + lane * (MERKLE_LEVELS * 32 + MERKLE_LEVELS);
            for (level, encoded) in witness[start..start + MERKLE_LEVELS * 32]
                .chunks_exact(32)
                .enumerate()
            {
                for (limb, field) in encoded.chunks_exact(8).enumerate() {
                    siblings[lane][level][limb] =
                        decode_field_elem(field).ok_or(P3Error::InvalidWitness)?;
                }
                directions[lane][level] = match witness[start + MERKLE_LEVELS * 32 + level] {
                    0 => false,
                    1 => true,
                    _ => return Err(P3Error::InvalidWitness),
                };
            }
        }

        let mut keys = [PrfKey::from_limbs([Val::ZERO; PRF_KEY_ELEMS]); NOTE_COUNT];
        for (lane, key) in keys.iter_mut().enumerate() {
            let start = WITNESS_KEY_0 + lane * PRF_KEY_ELEMS * 8;
            let encoded: [u8; PRF_KEY_ELEMS * 8] = witness[start..start + PRF_KEY_ELEMS * 8]
                .try_into()
                .map_err(|_| P3Error::InvalidWitness)?;
            *key = PrfKey::from_canonical_bytes(encoded).ok_or(P3Error::InvalidWitness)?;
        }

        let context = expected[CONTEXT];
        let leaves: [[Val; 4]; NOTE_COUNT] = core::array::from_fn(|lane| {
            sponge(LEAF_DOMAIN, &note_message(context, &notes[lane]))
                .expect("fixed leaf message shape")
        });
        let prf_contexts: [Val; NOTE_COUNT] =
            core::array::from_fn(|lane| native_leaf_context(&leaves[lane]));
        let prf_digests: [[Val; 4]; NOTE_COUNT] = core::array::from_fn(|lane| {
            prf_native(&keys[lane], Val::new(PRF_DOMAIN as u64), prf_contexts[lane])
        });

        let mut trace = vec![Val::ZERO; TRACE_ROWS * TRACE_WIDTH];
        for r in 0..TRACE_ROWS {
            let row = &mut trace[r * TRACE_WIDTH..(r + 1) * TRACE_WIDTH];
            for lane in 0..NOTE_COUNT {
                row[note_offset(lane)..note_offset(lane) + NOTE_WORDS]
                    .copy_from_slice(&notes[lane]);
                row[leaf_offset(lane)..leaf_offset(lane) + 4].copy_from_slice(&leaves[lane]);
            }
            for amount in 0..AMOUNT_COUNT {
                for (limb, value) in amounts[amount].into_iter().enumerate() {
                    row[amount_offset(amount) + limb] = Val::from_u16(value);
                }
            }
        }

        // Row 0: first selector and the three checked additions.
        {
            let row = &mut trace[..TRACE_WIDTH];
            row[FIRST] = Val::ONE;
            for (index, (a, b)) in [(IN_0, IN_1), (OUT_0, OUT_1), (TOTAL_OUT, FEE_GROUP)]
                .into_iter()
                .enumerate()
            {
                let carries = CARRIES + (AMOUNT_LIMBS + 1) * index;
                let _ = fill_checked_add(
                    &amounts[a],
                    &amounts[b],
                    &mut row[carries..carries + AMOUNT_LIMBS + 1],
                );
            }
        }

        // Rows 1..=7: one 128-bit range row per amount group.
        for amount in 0..AMOUNT_COUNT {
            let r = 1 + amount;
            let row = &mut trace[r * TRACE_WIDTH..(r + 1) * TRACE_WIDTH];
            row[RANGE_SEL + amount] = Val::ONE;
            for (limb, value) in amounts[amount].into_iter().enumerate() {
                row[RANGE_LIMB + limb] = Val::from_u16(value);
            }
            fill_range_bits(
                &amounts[amount],
                &mut row[RANGE_BITS..RANGE_BITS + RANGE_WIDTH],
            );
        }

        // Rows 8..=9: the two leaf hashes.
        for lane in 0..NOTE_COUNT {
            let r = LEAF_ROW_START + lane;
            let row = &mut trace[r * TRACE_WIDTH..(r + 1) * TRACE_WIDTH];
            row[HASH_SEL + lane] = Val::ONE;
            let digest = LEAF_HASH
                .write(
                    &mut row[HASH..HASH + LEAF_HASH.width()],
                    &note_message(context, &notes[lane]),
                )
                .ok_or(P3Error::InvalidWitness)?;
            debug_assert_eq!(digest, leaves[lane]);
        }

        // Rows 10..=73: two interleaved lanes, one compression per row.
        let mut state = leaves;
        for index in 0..NOTE_COUNT * MERKLE_LEVELS {
            let r = MERKLE_ROW_START + index;
            let lane = index % 2;
            let step = index / 2;
            let row = &mut trace[r * TRACE_WIDTH..(r + 1) * TRACE_WIDTH];
            row[HASH_SEL + 2] = Val::ONE;
            row[MERKLE_STEP] = Val::from_usize(step);
            row[MERKLE_LANE] = Val::from_usize(lane);
            let distance = Val::from_usize(step) - Val::from_usize(TERMINAL_STEP);
            let inverse = distance.try_inverse();
            row[MERKLE_TERMINAL] = Val::from_bool(inverse.is_none());
            row[MERKLE_TERMINAL_INV] = inverse.unwrap_or(Val::ZERO);
            for limb in 0..4 {
                row[merkle_current(0, limb)] = state[0][limb];
                row[merkle_current(1, limb)] = state[1][limb];
            }
            let current = state[lane];
            let sibling = siblings[lane][step];
            let direction = directions[lane][step];
            row[MERKLE_SIBLING..MERKLE_SIBLING + 4].copy_from_slice(&sibling);
            row[MERKLE_DIRECTION] = Val::from_bool(direction);
            let (left, right) = if direction {
                (sibling, current)
            } else {
                (current, sibling)
            };
            let message: [Val; 8] =
                core::array::from_fn(|i| if i < 4 { left[i] } else { right[i - 4] });
            state[lane] = MERKLE_HASH
                .write(&mut row[HASH..HASH + MERKLE_HASH.width()], &message)
                .ok_or(P3Error::InvalidWitness)?;
        }

        // Rows 74..=75: one keyed PRF block per lane.
        for lane in 0..NOTE_COUNT {
            let r = PRF_ROW_START + lane;
            let row = &mut trace[r * TRACE_WIDTH..(r + 1) * TRACE_WIDTH];
            row[HASH_SEL + 3] = Val::ONE;
            row[PRF_STEP] = Val::from_usize(lane);
            for (limb, value) in keys[lane].limbs().iter().enumerate() {
                row[prf_key_offset(lane, limb)] = *value;
            }
            row[prf_context_offset(lane)] = prf_contexts[lane];
            let digest = write_prf_row(
                &mut row[HASH..HASH + HASH_BLOCK_WIDTH],
                &keys[lane],
                Val::new(PRF_DOMAIN as u64),
                prf_contexts[lane],
            )
            .ok_or(P3Error::InvalidWitness)?;
            debug_assert_eq!(digest, prf_digests[lane]);
        }

        Ok(RowMajorMatrix::new(trace, TRACE_WIDTH))
    }
}

/// Deterministic honest fixture with non-zero bits above 64 in every input.
#[cfg(not(feature = "verify-only"))]
pub fn fixture() -> (Vec<u8>, Vec<u8>) {
    use p3_field::PrimeField64;
    use rust_crypto_ffi::plonky3::application::encode_public_values;
    use rust_crypto_ffi::plonky3::application_hash::merkle_compress;

    let context = Val::from_u16(0x1234);
    let owner0 = Val::from_u16(7);
    let rho0 = Val::from_u16(11);
    let owner1 = Val::from_u16(13);
    let rho1 = Val::from_u16(17);
    let fee = 12_345u64;
    let input0 = 1u128 << 100;
    let input1 = (1u128 << 90) + 0x5678;
    let output0 = 1u128 << 100;
    let output1 = (1u128 << 90) + 0x5678 - fee as u128;
    let total_input = input0 + input1;
    let total_output = output0 + output1;
    assert_eq!(total_input, total_output + fee as u128);

    let limbs_of = |amount: u128| decode_limbs::<8>(&amount.to_le_bytes()).unwrap();
    let note_limbs = |amount: u128| limbs_of(amount);
    let make_leaf = |owner: Val, rho: Val, amount: u128| -> [Val; 4] {
        let limbs = note_limbs(amount);
        let mut note = [Val::ZERO; NOTE_WORDS];
        note[0] = owner;
        note[1] = rho;
        for (value, limb) in note[2..].iter_mut().zip(limbs) {
            *value = Val::from_u16(limb);
        }
        sponge(LEAF_DOMAIN, &note_message(context, &note)).unwrap()
    };

    let leaves = [
        make_leaf(owner0, rho0, input0),
        make_leaf(owner1, rho1, input1),
    ];
    let mut siblings = [[[Val::ZERO; 4]; MERKLE_LEVELS]; NOTE_COUNT];
    let mut directions = [[false; MERKLE_LEVELS]; NOTE_COUNT];
    let mut branch = leaves;
    for lane in 0..NOTE_COUNT {
        for level in 0..MERKLE_LEVELS - 1 {
            let sibling =
                core::array::from_fn(|limb| Val::from_usize(1 + lane * 257 + level * 11 + limb));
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
    let prf_contexts: [Val; NOTE_COUNT] =
        core::array::from_fn(|lane| native_leaf_context(&leaves[lane]));
    let prf_digests: [[Val; 4]; NOTE_COUNT] = core::array::from_fn(|lane| {
        prf_native(&keys[lane], Val::new(PRF_DOMAIN as u64), prf_contexts[lane])
    });

    let mut witness = Vec::with_capacity(WITNESS_BYTES);
    let mut push_note = |owner: Val, rho: Val, amount: u128| {
        witness.extend_from_slice(&owner.as_canonical_u64().to_le_bytes());
        witness.extend_from_slice(&rho.as_canonical_u64().to_le_bytes());
        witness.extend_from_slice(&amount.to_le_bytes());
    };
    push_note(owner0, rho0, input0);
    push_note(owner1, rho1, input1);
    witness.extend_from_slice(&output0.to_le_bytes());
    witness.extend_from_slice(&output1.to_le_bytes());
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
    for limb in limbs_of(total_input) {
        public.push(Val::from_u16(limb));
    }
    for limb in limbs_of(total_output) {
        public.push(Val::from_u16(limb));
    }
    for limb in decode_limbs::<4>(&fee.to_le_bytes()).unwrap() {
        public.push(Val::from_u16(limb));
    }
    for digest in &prf_digests {
        public.extend(digest.iter().copied());
    }
    assert_eq!(public.len(), PUBLIC_COUNT);
    let encoded = encode_public_values::<SpendU128Prf>(&public).unwrap();
    (witness, encoded)
}
