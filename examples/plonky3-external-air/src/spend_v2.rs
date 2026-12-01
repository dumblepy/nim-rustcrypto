//! Compact revision-2 spend fixture.
//!
//! This AIR keeps the revision-1 public and witness schema and the same
//! relations, but serialises the expensive gadgets over a fixed row schedule so
//! the trace width drops from 1684 to a single shared sponge plus one Merkle
//! hash per row.
//!
//! Row schedule (128 rows):
//! - row 0: amount conservation, tag distinctness, first-row selectors.
//! - rows 1..=7: one dedicated 4x16-bit range row per amount (7 amounts).
//! - rows 8..=13: note commitments (`kind` 1..4) and spend tags (5..6).
//! - rows 14..=77: 64 Merkle compressions, two lanes interleaved
//!   (lane 0/1 at each level, step increments after lane 1).
//! - rows 78..=127: padding. Control, range and hash cells are forced to zero.
//!   Copied private, amount and leaf cells persist only because every row is
//!   tied to the previous one by an explicit copy constraint.
//!
//! Selectors are witness columns whose schedule is fixed by transitions, not
//! periodic columns, because `application::registration` rejects periodic
//! columns. Range and hash selectors are one-hot booleans, so the sponge
//! constraints keep their revision-1 degree (7 + 1) and the quotient count stays
//! 16.

use p3_air::{Air, AirBuilder, BaseAir, WindowAccess};
use p3_field::PrimeCharacteristicRing;
use rust_crypto_ffi::plonky3::{
    application::ApprovedAir,
    application_hash::SpongeLayout,
    application_uint::{assert_all_zero, assert_range_16},
    config::Val,
    descriptor::{AirDescriptor, AirLimits, AirShape, SchemaField, ValueEncoding},
    profile::MERKLE_DEPTH,
};
#[cfg(not(feature = "verify-only"))]
use {
    p3_field::{Field as _, PrimeField64},
    p3_matrix::dense::RowMajorMatrix,
    rust_crypto_ffi::plonky3::{
        application::ProverAir,
        application_hash::sponge,
        application_merkle::MembershipPath,
        application_uint::{decode_limbs, fill_all_zero, fill_checked_add, fill_range_bits},
        profile::decode_field_elem,
        registry::P3Error,
    },
};

use crate::{DEPENDENCY_DIGEST, SOURCE_DIGEST};

pub const AIR_ID: u32 = 4;
pub const AIR_REVISION: u32 = 2;
pub const COMMIT_DOMAIN: u32 = 0x1010;
pub const TAG_DOMAIN: u32 = 0x1011;

const COMMIT: SpongeLayout = SpongeLayout::new(COMMIT_DOMAIN, 7).unwrap();
const TAG: SpongeLayout = SpongeLayout::new(TAG_DOMAIN, 7).unwrap();
const MERKLE_HASH: SpongeLayout = SpongeLayout::merkle();

const ROWS: usize = 128;
const PUBLIC_COUNT: usize = 27;
const WITNESS_BYTES: usize = 4 * 24 + 2 + 2 * (32 * 32 + 32);

const NOTE_WORDS: usize = 6;
const PRIVATE_WORDS: usize = 4 * NOTE_WORDS;
const AMOUNT_COUNT: usize = 7;
const AMOUNT_LIMBS: usize = 4;
const RANGE_WIDTH: usize = 64;
const MERKLE_LEVELS: usize = MERKLE_DEPTH;

// Column layout.
const FIRST: usize = 0;
const RANGE_SEL: usize = FIRST + 1; // 7 one-hot amount selectors (amount 0..6)
const HASH_SEL: usize = RANGE_SEL + 7; // 7 one-hot hash kinds (note0..tag1, merkle)
const RANGE_BITS: usize = HASH_SEL + 7; // 64 shared range bits
const RANGE_LIMB: usize = RANGE_BITS + RANGE_WIDTH; // 4 selected amount limbs
const MERKLE_STEP: usize = RANGE_LIMB + AMOUNT_LIMBS;
const MERKLE_LANE: usize = MERKLE_STEP + 1;
const MERKLE_TERMINAL: usize = MERKLE_LANE + 1;
const MERKLE_TERMINAL_INV: usize = MERKLE_TERMINAL + 1;
const MERKLE_CURRENT: usize = MERKLE_TERMINAL_INV + 1; // [2][4]
const MERKLE_SIBLING: usize = MERKLE_CURRENT + 8;
const MERKLE_DIRECTION: usize = MERKLE_SIBLING + 4;
const PRIVATE: usize = MERKLE_DIRECTION + 1; // 24 note words
const DUMMIES: usize = PRIVATE + PRIVATE_WORDS; // 2
const AMOUNTS: usize = DUMMIES + 2; // 7 * 4
const CARRIES: usize = AMOUNTS + AMOUNT_COUNT * AMOUNT_LIMBS; // 15
const DISTINCT: usize = CARRIES + 15; // 4 flags, 4 inverses, 5 prefixes
const NOTE_LEAVES: usize = DISTINCT + 13; // 4 digests
const HASH: usize = NOTE_LEAVES + 16; // one shared single-block sponge
const WIDTH: usize = HASH + COMMIT.width();

const CONTEXT: usize = 0;
const ROOT: usize = 1;
const TAGS: usize = 5;
const OUTPUTS: usize = 13;
const FEE: usize = 21;
const RECIPIENT: usize = 25;
const EXPIRY: usize = 26;

const LIMB_BASE: u64 = 1 << 16;
const TERMINAL_STEP: usize = MERKLE_LEVELS - 1;

const fn schema(name: &'static str, encoding: ValueEncoding) -> SchemaField {
    SchemaField { name, encoding }
}

use ValueEncoding::{Bool, Digest4, Field, U64};

const fn next_columns() -> [u32; WIDTH] {
    let mut cols = [0; WIDTH];
    let mut index = 0;
    while index < WIDTH {
        cols[index] = index as u32;
        index += 1;
    }
    cols
}

static DESCRIPTOR: AirDescriptor = AirDescriptor {
    air_id: AIR_ID,
    air_revision: AIR_REVISION,
    source_digest: SOURCE_DIGEST,
    layout_digest: *b"p3-spend-compact-layout-v2-00001",
    dependency_digest: DEPENDENCY_DIGEST,
    context_digest: *b"rustcrypto-p3-external-example01",
    public_schema: &[
        schema("context", Field),
        schema("root", Digest4),
        schema("tag_0", Digest4),
        schema("tag_1", Digest4),
        schema("output_0", Digest4),
        schema("output_1", Digest4),
        schema("fee", U64),
        schema("recipient", Field),
        schema("expiry", Field),
    ],
    witness_schema: &[
        schema("input_0_key", Field),
        schema("input_0_rho", Field),
        schema("input_0_amount", U64),
        schema("input_1_key", Field),
        schema("input_1_rho", Field),
        schema("input_1_amount", U64),
        schema("output_0_owner", Field),
        schema("output_0_rho", Field),
        schema("output_0_amount", U64),
        schema("output_1_owner", Field),
        schema("output_1_rho", Field),
        schema("output_1_amount", U64),
        schema("dummy_0", Bool),
        schema("dummy_1", Bool),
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
        schema("path0_directions", ValueEncoding::Bytes32),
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
        schema("path1_directions", ValueEncoding::Bytes32),
    ],
    shape: AirShape {
        trace_rows: ROWS as u32,
        committed_degree_bits: 8,
        trace_width: WIDTH as u32,
        public_count: PUBLIC_COUNT as u32,
        max_constraint_degree: 8,
        constraint_count_bound: 3415,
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

pub struct SpendV2;
pub struct SpendV2Air;

impl ApprovedAir for SpendV2 {
    type Air = SpendV2Air;
    fn descriptor() -> &'static AirDescriptor {
        &DESCRIPTOR
    }
    fn air() -> SpendV2Air {
        SpendV2Air
    }
}

impl BaseAir<Val> for SpendV2Air {
    fn width(&self) -> usize {
        WIDTH
    }
    fn num_public_values(&self) -> usize {
        PUBLIC_COUNT
    }
    fn main_next_row_columns(&self) -> Vec<usize> {
        next_columns().iter().map(|&col| col as usize).collect()
    }
}

fn note_offset(note: usize) -> usize {
    PRIVATE + note * NOTE_WORDS
}

fn amount_offset(amount: usize) -> usize {
    AMOUNTS + amount * AMOUNT_LIMBS
}

fn leaf_offset(lane: usize) -> usize {
    NOTE_LEAVES + lane * 4
}

fn merkle_current(lane: usize, limb: usize) -> usize {
    MERKLE_CURRENT + lane * 4 + limb
}

/// Carry equations of `assert_checked_add`, without its operand range checks.
/// Revision 2 moves those range checks to dedicated rows (one amount per row),
/// so the shared 64-bit range block cannot live in the row that performs three
/// simultaneous additions. The arithmetic is identical and is not weakened.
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

impl<AB: AirBuilder<F = Val>> Air<AB> for SpendV2Air {
    fn eval(&self, builder: &mut AB) {
        let main = builder.main();
        let row = main.current_slice();
        let next = main.next_slice();
        let expr: Vec<AB::Expr> = row.iter().map(|&x| x.into()).collect();
        let public: Vec<AB::Expr> = builder.public_values().iter().map(|&x| x.into()).collect();
        let one = AB::Expr::ONE;

        let first = expr[FIRST].clone();
        let range_active = expr[RANGE_SEL..RANGE_SEL + 7]
            .iter()
            .fold(AB::Expr::ZERO, |acc, sel| acc + sel.clone());
        let range_inactive = one.clone() - range_active.clone();
        let hash_active = expr[HASH_SEL..HASH_SEL + 7]
            .iter()
            .fold(AB::Expr::ZERO, |acc, sel| acc + sel.clone());
        let hash_none = one.clone() - hash_active.clone();
        let merkle_active = expr[HASH_SEL + 6].clone(); // hash kind 7

        // ---- first-row selector -------------------------------------------------
        builder.assert_bool(first.clone());
        builder.when_first_row().assert_one(first.clone());
        builder.when_transition().assert_zero(next[FIRST]);

        // ---- range selector schedule: 0,1,..,7,0,... ----------------------------
        for amount in 0..AMOUNT_COUNT {
            builder.assert_bool(expr[RANGE_SEL + amount].clone());
        }
        builder.when_first_row().assert_zero(expr[RANGE_SEL].clone());
        for amount in 1..AMOUNT_COUNT {
            builder.when_first_row().assert_zero(expr[RANGE_SEL + amount].clone());
        }
        builder
            .when_transition()
            .assert_eq(next[RANGE_SEL], first.clone());
        for amount in 1..AMOUNT_COUNT {
            builder
                .when_transition()
                .assert_eq(next[RANGE_SEL + amount], expr[RANGE_SEL + amount - 1].clone());
        }

        // ---- hash selector schedule: 0,...,0,1,2,3,4,5,6,7,...,7,0 ---------------
        for kind in 0..7 {
            builder.assert_bool(expr[HASH_SEL + kind].clone());
            builder.when_first_row().assert_zero(expr[HASH_SEL + kind].clone());
        }
        builder
            .when_transition()
            .assert_eq(next[HASH_SEL], expr[RANGE_SEL + 6].clone());
        for kind in 1..6 {
            builder
                .when_transition()
                .assert_eq(next[HASH_SEL + kind], expr[HASH_SEL + kind - 1].clone());
        }
        let lane = expr[MERKLE_LANE].clone();
        let terminal = expr[MERKLE_TERMINAL].clone();
        let schedule_end = lane.clone() * terminal.clone();
        builder.when_transition().assert_eq(
            next[HASH_SEL + 6],
            expr[HASH_SEL + 5].clone()
                + expr[HASH_SEL + 6].clone() * (one.clone() - schedule_end.clone()),
        );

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

        let active_next: AB::Expr = next[HASH_SEL + 6].into();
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
        for column in PRIVATE..PRIVATE + PRIVATE_WORDS {
            builder
                .when_transition()
                .assert_eq(next[column], expr[column].clone());
        }
        for column in DUMMIES..DUMMIES + 2 {
            builder
                .when_transition()
                .assert_eq(next[column], expr[column].clone());
        }
        for column in AMOUNTS..AMOUNTS + AMOUNT_COUNT * AMOUNT_LIMBS {
            builder
                .when_transition()
                .assert_eq(next[column], expr[column].clone());
        }
        for column in NOTE_LEAVES..NOTE_LEAVES + 16 {
            builder
                .when_transition()
                .assert_eq(next[column], expr[column].clone());
        }

        // ---- padding / control cells -------------------------------------------
        for column in CARRIES..CARRIES + 15 {
            builder
                .when(one.clone() - first.clone())
                .assert_zero(expr[column].clone());
        }
        for column in DISTINCT..DISTINCT + 13 {
            builder
                .when(one.clone() - first.clone())
                .assert_zero(expr[column].clone());
        }
        for column in RANGE_BITS..RANGE_BITS + RANGE_WIDTH {
            builder
                .when(range_inactive.clone())
                .assert_zero(expr[column].clone());
        }
        for column in HASH..HASH + COMMIT.width() {
            builder
                .when(hash_none.clone())
                .assert_zero(expr[column].clone());
        }

        // ---- row 0: amount conservation and tag distinctness -------------------
        let mut first_row = builder.when_first_row();
        for amount in 0..4 {
            for limb in 0..AMOUNT_LIMBS {
                first_row.assert_eq(
                    row[amount_offset(amount) + limb],
                    expr[note_offset(amount) + 2 + limb].clone(),
                );
            }
        }
        for limb in 0..AMOUNT_LIMBS {
            first_row.assert_eq(
                row[amount_offset(4) + limb],
                public[FEE + limb].clone(),
            );
        }
        for (index, (a, b, sum)) in [(0, 1, 5), (2, 3, 6), (6, 4, 5)].into_iter().enumerate() {
            let carries = CARRIES + 5 * index;
            checked_add_carries(
                &mut first_row,
                &expr[amount_offset(a)..amount_offset(a) + AMOUNT_LIMBS],
                &expr[amount_offset(b)..amount_offset(b) + AMOUNT_LIMBS],
                &expr[amount_offset(sum)..amount_offset(sum) + AMOUNT_LIMBS],
                &expr[carries..carries + 5],
            );
        }
        let differences = core::array::from_fn::<_, 4, _>(|i| {
            public[TAGS + i].clone() - public[TAGS + 4 + i].clone()
        });
        let all_zero = assert_all_zero(
            &mut first_row,
            &differences,
            &expr[DISTINCT..DISTINCT + 4],
            &expr[DISTINCT + 4..DISTINCT + 8],
            &expr[DISTINCT + 8..DISTINCT + 13],
        );
        first_row.assert_zero(all_zero);

        // ---- range rows: one amount per row ------------------------------------
        let range_bits: Vec<AB::Expr> =
            expr[RANGE_BITS..RANGE_BITS + RANGE_WIDTH].to_vec();
        let range_limbs: Vec<AB::Expr> =
            expr[RANGE_LIMB..RANGE_LIMB + AMOUNT_LIMBS].to_vec();
        for limb in 0..AMOUNT_LIMBS {
            let mut selected = AB::Expr::ZERO;
            for amount in 0..AMOUNT_COUNT {
                selected += expr[RANGE_SEL + amount].clone()
                    * expr[amount_offset(amount) + limb].clone();
            }
            builder.assert_eq(range_limbs[limb].clone(), selected);
        }
        assert_range_16(builder, &range_limbs, &range_bits);

        // ---- note headers / dummies --------------------------------------------
        let dummy0 = expr[DUMMIES].clone();
        let dummy1 = expr[DUMMIES + 1].clone();
        builder.assert_bool(dummy0.clone());
        builder.assert_bool(dummy1.clone());
        for word in 0..NOTE_WORDS {
            builder.assert_zero(dummy0.clone() * expr[note_offset(0) + word].clone());
            builder.assert_zero(dummy1.clone() * expr[note_offset(1) + word].clone());
        }
        for limb in 0..4 {
            builder.assert_zero(dummy0.clone() * expr[leaf_offset(0) + limb].clone());
            builder.assert_zero(dummy1.clone() * expr[leaf_offset(1) + limb].clone());
        }

        // ---- Merkle lane selection and sponge -----------------------------------
        builder.assert_bool(expr[MERKLE_DIRECTION].clone());
        for column in MERKLE_CURRENT..MERKLE_CURRENT + 8 {
            builder
                .when(one.clone() - merkle_active.clone())
                .assert_zero(expr[column].clone());
        }
        for column in MERKLE_SIBLING..MERKLE_SIBLING + 4 {
            builder
                .when(one.clone() - merkle_active.clone())
                .assert_zero(expr[column].clone());
        }
        builder
            .when(one.clone() - merkle_active.clone())
            .assert_zero(expr[MERKLE_DIRECTION].clone());

        let dummy_active =
            dummy0.clone() + lane.clone() * (dummy1.clone() - dummy0.clone());
        let dummy_filter = merkle_active.clone() * dummy_active.clone();
        for limb in 0..4 {
            builder
                .when(dummy_filter.clone())
                .assert_zero(expr[MERKLE_SIBLING + limb].clone());
        }
        builder
            .when(dummy_filter)
            .assert_zero(expr[MERKLE_DIRECTION].clone());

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
                // left = (1 - direction) * current + direction * sibling
                current.clone() + direction.clone() * delta
            } else {
                // right = (1 - direction) * sibling + direction * current
                sibling.clone() - direction.clone() * delta
            }
        });
        let digest = MERKLE_HASH.eval(
            &mut builder.when(merkle_active.clone()),
            &row[HASH..HASH + MERKLE_HASH.width()],
            &message,
        );

        // Active lane advances to the digest, inactive lane is copied. The
        // partition `(1-A)*A_next + A*A_next = A_next` also zeroes both lanes as
        // soon as the Merkle phase ends.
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

        // Terminal rows bind each non-dummy active lane to the public root.
        let root: [AB::Expr; 4] = core::array::from_fn(|i| public[ROOT + i].clone());
        let root_filter = terminal.clone() * (one.clone() - dummy_active.clone());
        for limb in 0..4 {
            builder
                .when(root_filter.clone())
                .assert_eq(digest[limb], root[limb].clone());
        }

        // ---- note commitments --------------------------------------------------
        let hash_row = &row[HASH..HASH + COMMIT.width()];
        let note_message = |note: usize| -> [AB::Expr; 7] {
            let offset = note_offset(note);
            [
                public[CONTEXT].clone(),
                expr[offset].clone(),
                expr[offset + 1].clone(),
                expr[offset + 2].clone(),
                expr[offset + 3].clone(),
                expr[offset + 4].clone(),
                expr[offset + 5].clone(),
            ]
        };
        let tag_message = |input: usize| -> [AB::Expr; 7] {
            let offset = note_offset(input);
            [
                public[CONTEXT].clone(),
                expr[offset].clone(),
                expr[offset + 1].clone(),
                public[RECIPIENT].clone(),
                public[EXPIRY].clone(),
                AB::Expr::ZERO,
                AB::Expr::ZERO,
            ]
        };
        for note in 0..4 {
            let selector = expr[HASH_SEL + note].clone();
            let digest = COMMIT.eval(
                &mut builder.when(selector.clone()),
                hash_row,
                &note_message(note),
            );
            if note < 2 {
                let dummy = expr[DUMMIES + note].clone();
                for limb in 0..4 {
                    builder
                        .when(selector.clone() * (one.clone() - dummy.clone()))
                        .assert_eq(digest[limb], expr[leaf_offset(note) + limb].clone());
                }
            } else {
                for limb in 0..4 {
                    builder.when(selector.clone()).assert_eq(
                        digest[limb],
                        public[OUTPUTS + 4 * (note - 2) + limb].clone(),
                    );
                }
            }
        }
        for lane_index in 0..2 {
            let selector = expr[HASH_SEL + 4 + lane_index].clone();
            let digest = TAG.eval(
                &mut builder.when(selector.clone()),
                hash_row,
                &tag_message(lane_index),
            );
            for limb in 0..4 {
                builder.when(selector.clone()).assert_eq(
                    digest[limb],
                    public[TAGS + 4 * lane_index + limb].clone(),
                );
            }
        }
    }
}

#[cfg(not(feature = "verify-only"))]
fn note_message(context: Val, private: &[Val], note: usize) -> [Val; 7] {
    let offset = note * NOTE_WORDS;
    [
        context,
        private[offset],
        private[offset + 1],
        private[offset + 2],
        private[offset + 3],
        private[offset + 4],
        private[offset + 5],
    ]
}

#[cfg(not(feature = "verify-only"))]
fn tag_message(context: Val, private: &[Val], input: usize, recipient: Val, expiry: Val) -> [Val; 7] {
    let offset = input * NOTE_WORDS;
    [
        context,
        private[offset],
        private[offset + 1],
        recipient,
        expiry,
        Val::ZERO,
        Val::ZERO,
    ]
}

#[cfg(not(feature = "verify-only"))]
impl ProverAir for SpendV2 {
    type Witness = Vec<u8>;

    fn decode_witness(bytes: &[u8]) -> Result<Self::Witness, P3Error> {
        if bytes.len() != WITNESS_BYTES {
            return Err(P3Error::InvalidLength);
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
        let mut private = [Val::ZERO; PRIVATE_WORDS];
        let mut amounts = [[0u16; AMOUNT_LIMBS]; AMOUNT_COUNT];
        for (index, bytes) in witness[..96].chunks_exact(24).enumerate() {
            let offset = index * NOTE_WORDS;
            private[offset] = decode_field_elem(&bytes[..8]).ok_or(P3Error::InvalidWitness)?;
            private[offset + 1] =
                decode_field_elem(&bytes[8..16]).ok_or(P3Error::InvalidWitness)?;
            amounts[index] = decode_limbs(&bytes[16..]).ok_or(P3Error::InvalidWitness)?;
            for (limb, value) in amounts[index].into_iter().enumerate() {
                private[offset + 2 + limb] = Val::from_u16(value);
            }
        }
        let local_note = |note: usize| {
            let offset = note * NOTE_WORDS;
            [
                private[offset],
                private[offset + 1],
                private[offset + 2],
                private[offset + 3],
                private[offset + 4],
                private[offset + 5],
            ]
        };
        let context = expected[CONTEXT];
        let recipient = expected[RECIPIENT];
        let expiry = expected[EXPIRY];

        let mut dummy_flags = [false; 2];
        for (lane, flag) in dummy_flags.iter_mut().enumerate() {
            *flag = match witness[96 + lane] {
                0 => false,
                1 => true,
                _ => return Err(P3Error::InvalidWitness),
            };
        }

        let mut paths = [MembershipPath {
            leaf: [Val::ZERO; 4],
            siblings: [[Val::ZERO; 4]; MERKLE_LEVELS],
            directions: [false; MERKLE_LEVELS],
            dummy: false,
        }; 2];
        for (lane, path) in paths.iter_mut().enumerate() {
            let bytes = &witness[98 + lane * 1056..98 + (lane + 1) * 1056];
            path.dummy = dummy_flags[lane];
            for (level, encoded) in bytes[..1024].chunks_exact(32).enumerate() {
                for (limb, field) in encoded.chunks_exact(8).enumerate() {
                    path.siblings[level][limb] =
                        decode_field_elem(field).ok_or(P3Error::InvalidWitness)?;
                }
                path.directions[level] = match bytes[1024 + level] {
                    0 => false,
                    1 => true,
                    _ => return Err(P3Error::InvalidWitness),
                };
            }
            if !path.dummy {
                let message = [
                    context,
                    local_note(lane)[0],
                    local_note(lane)[1],
                    local_note(lane)[2],
                    local_note(lane)[3],
                    local_note(lane)[4],
                    local_note(lane)[5],
                ];
                path.leaf = sponge(COMMIT_DOMAIN, &message).ok_or(P3Error::InvalidWitness)?;
            }
        }

        amounts[4] = core::array::from_fn(|limb| expected[FEE + limb].as_canonical_u64() as u16);

        let mut trace = vec![Val::ZERO; ROWS * WIDTH];
        {
            let row = &mut trace[..WIDTH];
            row[FIRST] = Val::ONE;
            row[PRIVATE..PRIVATE + PRIVATE_WORDS].copy_from_slice(&private);
            row[DUMMIES] = Val::from_bool(dummy_flags[0]);
            row[DUMMIES + 1] = Val::from_bool(dummy_flags[1]);
            for lane in 0..2 {
                row[leaf_offset(lane)..leaf_offset(lane) + 4]
                    .copy_from_slice(&paths[lane].leaf);
            }
            amounts[5] = fill_checked_add(
                &amounts[0],
                &amounts[1],
                &mut row[CARRIES..CARRIES + 5],
            )
            .ok_or(P3Error::InvalidWitness)?;
            amounts[6] = fill_checked_add(
                &amounts[2],
                &amounts[3],
                &mut row[CARRIES + 5..CARRIES + 10],
            )
            .ok_or(P3Error::InvalidWitness)?;
            fill_checked_add(
                &amounts[6],
                &amounts[4],
                &mut row[CARRIES + 10..CARRIES + 15],
            )
            .ok_or(P3Error::InvalidWitness)?;
            let differences =
                core::array::from_fn::<_, 4, _>(|i| expected[TAGS + i] - expected[TAGS + 4 + i]);
            let (flags, rest) = row[DISTINCT..DISTINCT + 13].split_at_mut(4);
            let (inverses, prefixes) = rest.split_at_mut(4);
            fill_all_zero(&differences, flags, inverses, prefixes);
        }
        for r in 0..ROWS {
            let row = &mut trace[r * WIDTH..(r + 1) * WIDTH];
            row[PRIVATE..PRIVATE + PRIVATE_WORDS].copy_from_slice(&private);
            row[DUMMIES] = Val::from_bool(dummy_flags[0]);
            row[DUMMIES + 1] = Val::from_bool(dummy_flags[1]);
            for lane in 0..2 {
                row[leaf_offset(lane)..leaf_offset(lane) + 4]
                    .copy_from_slice(&paths[lane].leaf);
            }
            for amount in 0..AMOUNT_COUNT {
                for (limb, value) in amounts[amount].into_iter().enumerate() {
                    row[amount_offset(amount) + limb] = Val::from_u16(value);
                }
            }
        }

        // Range rows: one dedicated row per amount.
        for amount in 0..AMOUNT_COUNT {
            let r = amount + 1;
            let row = &mut trace[r * WIDTH..(r + 1) * WIDTH];
            row[RANGE_SEL + amount] = Val::ONE;
            for (limb, value) in amounts[amount].into_iter().enumerate() {
                row[RANGE_LIMB + limb] = Val::from_u16(value);
            }
            fill_range_bits(
                &amounts[amount],
                &mut row[RANGE_BITS..RANGE_BITS + RANGE_WIDTH],
            );
        }

        // Note commitment and tag rows.
        for kind in 1..=6usize {
            let r = 7 + kind;
            let row = &mut trace[r * WIDTH..(r + 1) * WIDTH];
            row[HASH_SEL + kind - 1] = Val::ONE;
            let (layout, message) = if kind <= 4 {
                (
                    COMMIT,
                    note_message(context, &private, kind - 1),
                )
            } else {
                (
                    TAG,
                    tag_message(context, &private, kind - 5, recipient, expiry),
                )
            };
            let _ = layout
                .write(&mut row[HASH..HASH + layout.width()], &message)
                .ok_or(P3Error::InvalidWitness)?;
        }

        // Merkle rows: two interleaved lanes, one compression per row.
        let mut state = [paths[0].leaf, paths[1].leaf];
        for r in 14..78 {
            let index = r - 14;
            let lane = index % 2;
            let step = index / 2;
            let row = &mut trace[r * WIDTH..(r + 1) * WIDTH];
            row[HASH_SEL + 6] = Val::ONE;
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
            let sibling = paths[lane].siblings[step];
            let direction = paths[lane].directions[step];
            row[MERKLE_SIBLING..MERKLE_SIBLING + 4].copy_from_slice(&sibling);
            row[MERKLE_DIRECTION] = Val::from_bool(direction);
            let (left, right) = if direction {
                (sibling, current)
            } else {
                (current, sibling)
            };
            let message: [Val; 8] = core::array::from_fn(|i| {
                if i < 4 {
                    left[i]
                } else {
                    right[i - 4]
                }
            });
            state[lane] = MERKLE_HASH
                .write(&mut row[HASH..HASH + MERKLE_HASH.width()], &message)
                .ok_or(P3Error::InvalidWitness)?;
        }

        Ok(RowMajorMatrix::new(trace, WIDTH))
    }
}

/// Deterministic revision-1-compatible statement used by the tests.
#[cfg(all(test, not(feature = "verify-only")))]
fn statement_fixture(
    notes: [(u64, u64, u64); 4],
    dummies: [bool; 2],
    context: Val,
    recipient: Val,
    expiry: Val,
    fee: u64,
) -> (Vec<u8>, Vec<Val>) {
    use rust_crypto_ffi::plonky3::application_hash::merkle_compress;

    assert!(
        !(dummies[0] && dummies[1]),
        "at least one lane must be active"
    );
    let effective: [(u64, u64, u64); 4] = core::array::from_fn(|index| {
        if index < 2 && dummies[index] {
            (0, 0, 0)
        } else {
            notes[index]
        }
    });
    let limbs_of = |amount: u64| decode_limbs::<4>(&amount.to_le_bytes()).unwrap();
    let note_leaf = |note: (u64, u64, u64)| -> [Val; 4] {
        let mut message = [Val::ZERO; 7];
        message[0] = context;
        message[1] = Val::new(note.0);
        message[2] = Val::new(note.1);
        for (value, limb) in message[3..].iter_mut().zip(limbs_of(note.2)) {
            *value = Val::from_u16(limb);
        }
        sponge(COMMIT_DOMAIN, &message).unwrap()
    };
    let note_tag = |note: (u64, u64, u64)| -> [Val; 4] {
        sponge(
            TAG_DOMAIN,
            &[
                context,
                Val::new(note.0),
                Val::new(note.1),
                recipient,
                expiry,
                Val::ZERO,
                Val::ZERO,
            ],
        )
        .unwrap()
    };
    let leaves: [[Val; 4]; 4] = core::array::from_fn(|index| note_leaf(effective[index]));

    let mut witness = Vec::with_capacity(WITNESS_BYTES);
    for note in effective {
        witness.extend_from_slice(&note.0.to_le_bytes());
        witness.extend_from_slice(&note.1.to_le_bytes());
        witness.extend_from_slice(&note.2.to_le_bytes());
    }
    witness.extend(dummies.iter().map(|&dummy| u8::from(dummy)));

    let active = [!dummies[0], !dummies[1]];
    let mut siblings = [[[Val::ZERO; 4]; MERKLE_LEVELS]; 2];
    let mut directions = [[false; MERKLE_LEVELS]; 2];
    let mut branch = [leaves[0], leaves[1]];
    for lane in 0..2 {
        if !active[lane] {
            branch[lane] = [Val::ZERO; 4];
            continue;
        }
        for level in 0..MERKLE_LEVELS - 1 {
            let sibling = core::array::from_fn(|limb| {
                Val::from_usize(1 + lane * 257 + level * 11 + limb)
            });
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
    let root = match active {
        [true, true] => {
            siblings[0][MERKLE_LEVELS - 1] = branch[1];
            siblings[1][MERKLE_LEVELS - 1] = branch[0];
            directions[1][MERKLE_LEVELS - 1] = true;
            merkle_compress(&branch[0], &branch[1])
        }
        [true, false] => {
            let sibling =
                core::array::from_fn(|limb| Val::from_usize(1 + MERKLE_LEVELS * 11 + limb));
            siblings[0][MERKLE_LEVELS - 1] = sibling;
            merkle_compress(&branch[0], &sibling)
        }
        [false, true] => {
            let sibling = core::array::from_fn(|limb| {
                Val::from_usize(1 + 257 + MERKLE_LEVELS * 11 + limb)
            });
            siblings[1][MERKLE_LEVELS - 1] = sibling;
            merkle_compress(&branch[1], &sibling)
        }
        [false, false] => unreachable!(),
    };
    for lane in 0..2 {
        for word in siblings[lane].iter().flatten() {
            witness.extend_from_slice(&word.as_canonical_u64().to_le_bytes());
        }
        witness.extend(directions[lane].iter().map(|&right| u8::from(right)));
    }
    assert_eq!(witness.len(), WITNESS_BYTES);

    let mut public = vec![context];
    public.extend(root);
    for lane in 0..2 {
        public.extend(note_tag(effective[lane]));
    }
    public.extend(leaves[2]);
    public.extend(leaves[3]);
    for limb in limbs_of(fee) {
        public.push(Val::from_u16(limb));
    }
    public.push(recipient);
    public.push(expiry);
    assert_eq!(public.len(), PUBLIC_COUNT);
    (witness, public)
}

#[cfg(all(test, not(feature = "verify-only")))]
mod tests {
    use super::*;
    use p3_air::check_all_constraints;
    use rust_crypto_ffi::plonky3::{
        application, descriptor::APPLICATION_HEADER_BYTES, registry::P3Error,
    };

    fn decode_public(public: &[u8]) -> Vec<Val> {
        DESCRIPTOR
            .decode_public_body(&public[APPLICATION_HEADER_BYTES..])
            .unwrap()
    }

    fn encode(values: &[Val]) -> Vec<u8> {
        application::encode_public_values::<SpendV2>(values).unwrap()
    }

    #[test]
    fn honest_fixture_proves_and_every_public_field_is_bound() {
        // Reuse the revision-1 fixture bytes: the witness and public schema are
        // identical. Only the envelope digest differs.
        let (witness, v1_public) = crate::spend::fixture();
        let values = decode_public(&v1_public);
        let public = encode(&values);
        let trace = SpendV2::build_trace(&witness, &values).unwrap();
        assert!(check_all_constraints(&SpendV2Air, &trace, &values, Some(1)).is_ok());
        let proof = application::prove::<SpendV2>(&witness, &public).unwrap();
        application::verify::<SpendV2>(&proof, &public).unwrap();
        println!("SpendV2 width={} proof_bytes={}", WIDTH, proof.len());

        for index in 0..PUBLIC_COUNT {
            let mut wrong = values.clone();
            wrong[index] += Val::ONE;
            let wrong_public = encode(&wrong);
            assert_eq!(
                application::verify::<SpendV2>(&proof, &wrong_public),
                Err(P3Error::VerificationFailed)
            );
            if let Ok(wrong_trace) = SpendV2::build_trace(&witness, &wrong) {
                assert!(
                    !check_all_constraints(&SpendV2Air, &wrong_trace, &wrong, Some(1)).is_ok(),
                    "public field {index} is not bound by a constraint"
                );
            }
        }
    }

    fn dishonest_notes() -> [(u64, u64, u64); 4] {
        [
            (3, 30, 40),
            (3, 30, 40),
            (7, 70, 50),
            (9, 90, 27),
        ]
    }

    fn balanced_notes() -> [(u64, u64, u64); 4] {
        [
            (3, 30, 100),
            (5, 50, 30),
            (7, 70, 77),
            (9, 90, 50),
        ]
    }

    /// The dummy input contributes zero, so the active input must fund the
    /// outputs and fee on its own.
    fn dummy_notes() -> [(u64, u64, u64); 4] {
        [
            (3, 30, 0),
            (5, 50, 100),
            (7, 70, 77),
            (9, 90, 20),
        ]
    }

    #[test]
    fn every_private_note_word_is_bound_after_hash_recomputation() {
        let (witness, values) = statement_fixture(
            balanced_notes(),
            [false, false],
            Val::from_u16(13),
            Val::from_u16(4),
            Val::from_u16(601),
            3,
        );
        // Rebuild every dependent hash row so rejection cannot rely on a stale
        // hash state: the changed word itself must be constrained.
        for note in 0..4 {
            for word in 0..3 {
                let mut changed = witness.clone();
                changed[note * 24 + word * 8] ^= 1;
                let trace = SpendV2::build_trace(&changed, &values).unwrap();
                assert!(
                    !check_all_constraints(&SpendV2Air, &trace, &values, Some(1)).is_ok(),
                    "unbound private note {note}, word {word}"
                );
            }
        }
    }

    #[test]
    fn dummy_input_lane_proves_and_nonzero_dummy_is_rejected() {
        let (witness, values) = statement_fixture(
            dummy_notes(),
            [true, false],
            Val::from_u16(13),
            Val::from_u16(4),
            Val::from_u16(601),
            3,
        );
        let public = encode(&values);
        let trace = SpendV2::build_trace(&witness, &values).unwrap();
        assert!(check_all_constraints(&SpendV2Air, &trace, &values, Some(1)).is_ok());
        assert_eq!(trace.values[DUMMIES], Val::ONE);
        assert_eq!(trace.values[DUMMIES + 1], Val::ZERO);
        for column in note_offset(0)..note_offset(0) + NOTE_WORDS {
            assert_eq!(trace.values[column], Val::ZERO);
        }
        for column in leaf_offset(0)..leaf_offset(0) + 4 {
            assert_eq!(trace.values[column], Val::ZERO);
        }
        let proof = application::prove::<SpendV2>(&witness, &public).unwrap();
        application::verify::<SpendV2>(&proof, &public).unwrap();

        // A dummy flag outside {0,1} is rejected by witness decoding.
        let mut malformed = witness.clone();
        malformed[96] = 2;
        assert_eq!(
            application::prove::<SpendV2>(&malformed, &public),
            Err(P3Error::InvalidWitness)
        );

        // A nonzero dummy note word must be rejected even after the tag hash is
        // recomputed, so the rejection isolates the dummy-zero rule.
        let mut nonzero_word = witness.clone();
        nonzero_word[0] = 1;
        let mut updated = values.clone();
        updated[TAGS..TAGS + 4].copy_from_slice(&sponge(
            TAG_DOMAIN,
            &[
                values[CONTEXT],
                Val::new(1),
                Val::ZERO,
                values[RECIPIENT],
                values[EXPIRY],
                Val::ZERO,
                Val::ZERO,
            ],
        )
        .unwrap());
        let updated_public = encode(&updated);
        let updated_trace = SpendV2::build_trace(&nonzero_word, &updated).unwrap();
        assert!(
            !check_all_constraints(&SpendV2Air, &updated_trace, &updated, Some(1)).is_ok(),
            "dummy note word was not forced to zero"
        );
        assert_eq!(
            application::prove::<SpendV2>(&nonzero_word, &updated_public),
            Err(P3Error::InvalidWitness)
        );

        // A nonzero sibling on the dummy lane is not a membership claim.
        let mut nonzero_sibling = witness.clone();
        nonzero_sibling[98] ^= 1;
        let sibling_trace = SpendV2::build_trace(&nonzero_sibling, &values).unwrap();
        assert!(
            !check_all_constraints(&SpendV2Air, &sibling_trace, &values, Some(1)).is_ok(),
            "dummy lane sibling was not forced to zero"
        );
    }

    #[test]
    fn every_merkle_level_mutation_with_recomputed_hashes_is_rejected() {
        let (witness, values) = statement_fixture(
            balanced_notes(),
            [false, false],
            Val::from_u16(13),
            Val::from_u16(4),
            Val::from_u16(601),
            3,
        );
        let honest = SpendV2::build_trace(&witness, &values).unwrap();
        assert!(check_all_constraints(&SpendV2Air, &honest, &values, Some(1)).is_ok());
        for lane in 0..2 {
            for level in 0..MERKLE_LEVELS {
                for offset in [level * 32 + 8, 1024 + level] {
                    let mut changed = witness.clone();
                    changed[98 + lane * 1056 + offset] ^= 1;
                    let recomputed = SpendV2::build_trace(&changed, &values).unwrap();
                    assert!(
                        !check_all_constraints(&SpendV2Air, &recomputed, &values, Some(1)).is_ok(),
                        "lane {lane}, level {level}, offset {offset} was accepted"
                    );
                }
            }
        }
        let mut invalid_direction = witness.clone();
        invalid_direction[98 + 1024] = 2;
        assert_eq!(
            SpendV2::build_trace(&invalid_direction, &values).map(|_| ()),
            Err(P3Error::InvalidWitness)
        );
    }

    #[test]
    fn equal_spend_tags_fail_distinctness_with_recomputed_hash_rows() {
        let (witness, values) = statement_fixture(
            dishonest_notes(),
            [false, false],
            Val::from_u16(13),
            Val::from_u16(4),
            Val::from_u16(601),
            3,
        );
        assert_eq!(values[TAGS..TAGS + 4], values[TAGS + 4..TAGS + 8]);
        let public = encode(&values);
        let trace = SpendV2::build_trace(&witness, &values).unwrap();
        assert!(
            !check_all_constraints(&SpendV2Air, &trace, &values, Some(1)).is_ok(),
            "equal tags passed the distinctness gadget"
        );
        assert_eq!(
            application::prove::<SpendV2>(&witness, &public),
            Err(P3Error::InvalidWitness)
        );
    }

    #[test]
    fn amount_overflow_and_underflow_are_rejected() {
        let (witness, values) = statement_fixture(
            balanced_notes(),
            [false, false],
            Val::from_u16(13),
            Val::from_u16(4),
            Val::from_u16(601),
            3,
        );
        let public = encode(&values);

        let mut overflow = witness.clone();
        overflow[16..24].copy_from_slice(&u64::MAX.to_le_bytes());
        overflow[24 + 16..24 + 24].copy_from_slice(&u64::MAX.to_le_bytes());
        assert_eq!(
            SpendV2::build_trace(&overflow, &values).map(|_| ()),
            Err(P3Error::InvalidWitness)
        );
        assert_eq!(
            application::prove::<SpendV2>(&overflow, &public),
            Err(P3Error::InvalidWitness)
        );

        let mut underflow = witness.clone();
        underflow[2 * 24 + 16..2 * 24 + 24].copy_from_slice(&1_000u64.to_le_bytes());
        let trace = SpendV2::build_trace(&underflow, &values).unwrap();
        assert!(
            !check_all_constraints(&SpendV2Air, &trace, &values, Some(1)).is_ok(),
            "unbalanced amount equation was accepted"
        );
        assert_eq!(
            application::prove::<SpendV2>(&underflow, &public),
            Err(P3Error::InvalidWitness)
        );
    }

    #[test]
    fn range_rows_bind_each_amount_limb_to_its_range_bits() {
        let (witness, values) = statement_fixture(
            balanced_notes(),
            [false, false],
            Val::from_u16(13),
            Val::from_u16(4),
            Val::from_u16(601),
            3,
        );
        let honest = SpendV2::build_trace(&witness, &values).unwrap();
        assert!(check_all_constraints(&SpendV2Air, &honest, &values, Some(1)).is_ok());
        // Flip one range bit on the row that checks amount 2.
        let row = 3usize;
        let column = row * WIDTH + RANGE_BITS;
        let mut invalid = honest.clone();
        invalid.values[column] = Val::ONE - invalid.values[column];
        assert!(
            !check_all_constraints(&SpendV2Air, &invalid, &values, Some(1)).is_ok(),
            "range bit {column} was not bound to its amount"
        );
    }

    #[test]
    fn padding_control_hash_range_and_copied_cells_are_constrained() {
        let (witness, values) = statement_fixture(
            balanced_notes(),
            [false, false],
            Val::from_u16(13),
            Val::from_u16(4),
            Val::from_u16(601),
            3,
        );
        let honest = SpendV2::build_trace(&witness, &values).unwrap();
        assert!(check_all_constraints(&SpendV2Air, &honest, &values, Some(1)).is_ok());

        let row = 100usize;
        for (label, column) in [
            ("first", FIRST),
            ("range selector", RANGE_SEL + 2),
            ("hash selector", HASH_SEL + 3),
            ("range bits", RANGE_BITS + 7),
            ("range limb", RANGE_LIMB + 1),
            ("merkle step", MERKLE_STEP),
            ("merkle lane", MERKLE_LANE),
            ("merkle terminal", MERKLE_TERMINAL),
            ("merkle terminal inverse", MERKLE_TERMINAL_INV),
            ("merkle current", MERKLE_CURRENT + 3),
            ("merkle sibling", MERKLE_SIBLING + 1),
            ("merkle direction", MERKLE_DIRECTION),
            ("carry", CARRIES + 2),
            ("distinct", DISTINCT + 6),
            ("hash state", HASH + 17),
        ] {
            let index = row * WIDTH + column;
            assert_eq!(
                honest.values[index],
                Val::ZERO,
                "{label} cell {index} is not zero on the honest padding row"
            );
            let mut invalid = honest.clone();
            invalid.values[index] = Val::ONE;
            assert!(
                !check_all_constraints(&SpendV2Air, &invalid, &values, Some(1)).is_ok(),
                "{label} cell {index} was unconstrained"
            );
        }

        // Copied private, amount and leaf cells may persist, but only through a
        // constrained copy chain.
        for (label, column) in [
            ("private word", PRIVATE + 5),
            ("amount limb", amount_offset(3) + 1),
            ("note leaf", leaf_offset(1) + 2),
        ] {
            let index = row * WIDTH + column;
            let mut invalid = honest.clone();
            invalid.values[index] += Val::ONE;
            assert!(
                !check_all_constraints(&SpendV2Air, &invalid, &values, Some(1)).is_ok(),
                "copied {label} cell {index} was not chained"
            );
        }
    }
}
