//! Compact revision-2 deposit fixture.
//!
//! This AIR keeps the revision-1 public schema (17 fields), the revision-1
//! witness schema (48 bytes) and the exact revision-1 relation, but serialises
//! the sponges over a fixed row schedule. Revision 1 put the whole commitment
//! and receipt sponge into one row each, which made the trace width 1518. This
//! layout keeps a single shared 372-column sponge block and one block per row.
//!
//! Statement (identical to revision 1):
//! - `amount` (eight 16-bit LE limbs) is public and equals the witness amount;
//! - `commitment = sponge(0x1001, context || key || nonce || amount)`;
//! - `receipt = sponge(0x1002, context || amount || commitment)`;
//! - the key, nonce and amount limb groups are each nonzero.
//!
//! Row schedule (128 rows):
//! - row 0: 24 private limbs, three nonzero inverses, first-row selector and
//!   the amount-to-public binding.
//! - rows 1..=6: six range rows, four limbs (64 bits) per row, covering every
//!   private limb exactly once.
//! - rows 7..=10: the four commitment sponge blocks (`25` fields, rate `8`).
//!   Block 0 starts from the all-zero `SpongeBlock::initial_state(0x1001, 25)`
//!   state; the domain is carried by the Pad10 padding increment `0x1002`.
//!   Each later block consumes the previous row's output state.
//! - rows 11..=12: the two receipt sponge blocks (`13` fields).
//! - rows 13..=127: padding. Control, range, link and hash cells are forced to
//!   zero. The copied private limbs persist only through the explicit
//!   per-transition copy chain.
//!
//! Selectors are witness columns whose one-hot schedule is pinned by
//! transition constraints, because `application::registration` rejects
//! periodic columns. Hash selectors gate `SpongeBlock::eval_block`, so the
//! sponge constraints keep degree 7 + 1 = 8 and the quotient count stays 16.
//!
//! Width: 1 first + 6 range + 4 commit + 2 receipt + 3 nonzero inverses +
//! 64 range bits + 12 block-link lanes + 24 private limbs + 372 hash = 488.

use p3_air::{Air, AirBuilder, BaseAir, WindowAccess};
use p3_field::PrimeCharacteristicRing;
use rust_crypto_ffi::plonky3::{
    application::ApprovedAir,
    application_hash::{SpongeBlock, block_message_len},
    application_uint::assert_range_16,
    config::Val,
    descriptor::{AirDescriptor, AirLimits, AirShape, SchemaField, ValueEncoding},
    profile::{RATE, STATE_WIDTH},
};

#[cfg(not(feature = "verify-only"))]
use {
    p3_field::Field,
    p3_matrix::dense::RowMajorMatrix,
    rust_crypto_ffi::plonky3::{
        application::ProverAir,
        application_hash::sponge,
        application_uint::{decode_limbs, fill_range_bits},
        registry::P3Error,
    },
};

use crate::{DEPENDENCY_DIGEST, SOURCE_DIGEST};

pub const AIR_ID: u32 = 3;
pub const AIR_REVISION: u32 = 2;

const ROWS: usize = 128;

const LIMB_COUNT: usize = 24;
const LIMBS_PER_GROUP: usize = 8;
const GROUP_COUNT: usize = 3;
const AMOUNT: usize = 2 * LIMBS_PER_GROUP;

const RANGE_WIDTH: usize = 64;
const RANGE_LIMBS: usize = 4;
const RANGE_ROWS: usize = LIMB_COUNT / RANGE_LIMBS;

const COMMIT_DOMAIN: u32 = 0x1001;
const COMMIT_MESSAGE: usize = 1 + LIMB_COUNT;
const COMMIT_BLOCKS: usize = SpongeBlock::blocks(COMMIT_MESSAGE);

const RECEIPT_DOMAIN: u32 = 0x1002;
const RECEIPT_MESSAGE: usize = 1 + LIMBS_PER_GROUP + 4;
const RECEIPT_BLOCKS: usize = SpongeBlock::blocks(RECEIPT_MESSAGE);

const WITNESS_BYTES: usize = LIMB_COUNT * 2;
const PUBLIC_COUNT: usize = 1 + LIMBS_PER_GROUP + 4 + 4;
const PUBLIC_AMOUNT: usize = 1;
const PUBLIC_COMMITMENT: usize = PUBLIC_AMOUNT + LIMBS_PER_GROUP;
const PUBLIC_RECEIPT: usize = PUBLIC_COMMITMENT + 4;

// Column layout. The one-hot selectors come first so the schedule rows are
// easy to audit; the private limb block and the sponge block stay contiguous
// because both are only ever copied or evaluated as a unit.
const FIRST: usize = 0;
const RANGE_SEL: usize = FIRST + 1; // RANGE_ROWS
const COMMIT_SEL: usize = RANGE_SEL + RANGE_ROWS; // COMMIT_BLOCKS
const RECEIPT_SEL: usize = COMMIT_SEL + COMMIT_BLOCKS; // RECEIPT_BLOCKS
const INVERSE: usize = RECEIPT_SEL + RECEIPT_BLOCKS; // GROUP_COUNT
const RANGE_BITS: usize = INVERSE + GROUP_COUNT; // RANGE_WIDTH
const LINK: usize = RANGE_BITS + RANGE_WIDTH; // STATE_WIDTH
const LIMBS: usize = LINK + STATE_WIDTH; // LIMB_COUNT
const HASH: usize = LIMBS + LIMB_COUNT; // SpongeBlock::width()
const WIDTH: usize = HASH + SpongeBlock::width();

const HASH_DIGEST: usize = HASH + SpongeBlock::digest_offset();

/// Every column that the transition constraints read from the next row. The
/// schedule selectors, the block-link lanes and the copied private limbs are
/// the only cross-row references.
const NEXT_COLUMN_COUNT: usize = (RECEIPT_SEL + RECEIPT_BLOCKS) + STATE_WIDTH + LIMB_COUNT;

const fn next_columns() -> [u32; NEXT_COLUMN_COUNT] {
    let selectors = RECEIPT_SEL + RECEIPT_BLOCKS;
    let mut columns = [0u32; NEXT_COLUMN_COUNT];
    let mut index = 0;
    while index < selectors {
        columns[index] = index as u32;
        index += 1;
    }
    let mut copied = 0;
    while copied < STATE_WIDTH + LIMB_COUNT {
        columns[selectors + copied] = (LINK + copied) as u32;
        copied += 1;
    }
    columns
}

static DESCRIPTOR: AirDescriptor = AirDescriptor {
    air_id: AIR_ID,
    air_revision: AIR_REVISION,
    source_digest: SOURCE_DIGEST,
    layout_digest: *b"deposit:blocks:v2;layout:0000001",
    dependency_digest: DEPENDENCY_DIGEST,
    context_digest: *b"rustcrypto-p3-external-example01",
    public_schema: &[
        SchemaField {
            name: "context",
            encoding: ValueEncoding::Field,
        },
        SchemaField {
            name: "amount",
            encoding: ValueEncoding::U128,
        },
        SchemaField {
            name: "commitment",
            encoding: ValueEncoding::Digest4,
        },
        SchemaField {
            name: "receipt",
            encoding: ValueEncoding::Digest4,
        },
    ],
    witness_schema: &[
        SchemaField {
            name: "key",
            encoding: ValueEncoding::U128,
        },
        SchemaField {
            name: "nonce",
            encoding: ValueEncoding::U128,
        },
        SchemaField {
            name: "amount",
            encoding: ValueEncoding::U128,
        },
    ],
    shape: AirShape {
        trace_rows: ROWS as u32,
        committed_degree_bits: 8,
        trace_width: WIDTH as u32,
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
        max_decode_alloc_bytes: 1 << 21,
    },
};

pub struct DepositV2;
pub struct DepositV2Air;

impl ApprovedAir for DepositV2 {
    type Air = DepositV2Air;

    fn descriptor() -> &'static AirDescriptor {
        &DESCRIPTOR
    }

    fn air() -> Self::Air {
        DepositV2Air
    }
}

impl BaseAir<Val> for DepositV2Air {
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

impl<AB: AirBuilder<F = Val>> Air<AB> for DepositV2Air {
    fn eval(&self, builder: &mut AB) {
        let main = builder.main();
        let row = main.current_slice();
        let next = main.next_slice();
        let expr: Vec<AB::Expr> = row.iter().map(|&value| value.into()).collect();
        let public: Vec<AB::Expr> = builder
            .public_values()
            .iter()
            .map(|&value| value.into())
            .collect();
        let one = AB::Expr::ONE;

        let first = expr[FIRST].clone();
        let range_active = expr[RANGE_SEL..RANGE_SEL + RANGE_ROWS]
            .iter()
            .fold(AB::Expr::ZERO, |sum, sel| sum + sel.clone());
        let commit_active = expr[COMMIT_SEL..COMMIT_SEL + COMMIT_BLOCKS]
            .iter()
            .fold(AB::Expr::ZERO, |sum, sel| sum + sel.clone());
        let receipt_active = expr[RECEIPT_SEL..RECEIPT_SEL + RECEIPT_BLOCKS]
            .iter()
            .fold(AB::Expr::ZERO, |sum, sel| sum + sel.clone());
        let range_inactive = one.clone() - range_active;
        let hash_inactive = one.clone() - commit_active - receipt_active;

        // ---- selector domains and first-row anchor ---------------------------
        builder.assert_bool(first.clone());
        for column in RANGE_SEL..RECEIPT_SEL + RECEIPT_BLOCKS {
            builder.assert_bool(expr[column].clone());
        }
        {
            let mut anchor = builder.when_first_row();
            anchor.assert_one(first.clone());
            for column in RANGE_SEL..RECEIPT_SEL + RECEIPT_BLOCKS {
                anchor.assert_zero(expr[column].clone());
            }
        }
        builder.when_transition().assert_zero(next[FIRST]);

        // ---- deterministic one-hot schedule -----------------------------------
        // row 0: first
        // rows 1..=6: range 0..5
        // rows 7..=10: commit 0..3
        // rows 11..=12: receipt 0..1
        // rows 13..127: all zero
        builder
            .when_transition()
            .assert_eq(next[RANGE_SEL], first.clone());
        for group in 1..RANGE_ROWS {
            builder
                .when_transition()
                .assert_eq(next[RANGE_SEL + group], expr[RANGE_SEL + group - 1].clone());
        }
        builder
            .when_transition()
            .assert_eq(next[COMMIT_SEL], expr[RANGE_SEL + RANGE_ROWS - 1].clone());
        for block in 1..COMMIT_BLOCKS {
            builder.when_transition().assert_eq(
                next[COMMIT_SEL + block],
                expr[COMMIT_SEL + block - 1].clone(),
            );
        }
        builder.when_transition().assert_eq(
            next[RECEIPT_SEL],
            expr[COMMIT_SEL + COMMIT_BLOCKS - 1].clone(),
        );
        for block in 1..RECEIPT_BLOCKS {
            builder.when_transition().assert_eq(
                next[RECEIPT_SEL + block],
                expr[RECEIPT_SEL + block - 1].clone(),
            );
        }

        // ---- copied private limbs ---------------------------------------------
        for column in LIMBS..LIMBS + LIMB_COUNT {
            builder
                .when_transition()
                .assert_eq(next[column], expr[column].clone());
        }

        // ---- row 0: amount binding and the three nonzero checks ---------------
        {
            let limbs = &expr[LIMBS..LIMBS + LIMB_COUNT];
            let mut first_row = builder.when_first_row();
            for limb in 0..LIMBS_PER_GROUP {
                first_row.assert_eq(
                    limbs[AMOUNT + limb].clone(),
                    public[PUBLIC_AMOUNT + limb].clone(),
                );
            }
            for group in 0..GROUP_COUNT {
                let sum = limbs[group * LIMBS_PER_GROUP..(group + 1) * LIMBS_PER_GROUP]
                    .iter()
                    .cloned()
                    .fold(AB::Expr::ZERO, |sum, limb| sum + limb);
                // Every limb is below 2^16 (range rows), so the sum is far below
                // the field modulus and is zero exactly when the group is zero.
                first_row.assert_one(sum * expr[INVERSE + group].clone());
            }
        }
        // The inverses are only meaningful on row 0.
        for group in 0..GROUP_COUNT {
            builder
                .when(one.clone() - first.clone())
                .assert_zero(expr[INVERSE + group].clone());
        }

        // ---- range rows: four limbs (64 bits) per active row ------------------
        let range_bits: Vec<AB::Expr> = expr[RANGE_BITS..RANGE_BITS + RANGE_WIDTH].to_vec();
        let mut range_limbs = [AB::Expr::ZERO; RANGE_LIMBS];
        for (offset, selected) in range_limbs.iter_mut().enumerate() {
            let mut value = AB::Expr::ZERO;
            for group in 0..RANGE_ROWS {
                value += expr[RANGE_SEL + group].clone()
                    * expr[LIMBS + group * RANGE_LIMBS + offset].clone();
            }
            *selected = value;
        }
        assert_range_16(builder, &range_limbs, &range_bits);
        for column in RANGE_BITS..RANGE_BITS + RANGE_WIDTH {
            builder
                .when(range_inactive.clone())
                .assert_zero(expr[column].clone());
        }

        // ---- padding: hash and link cells are zero outside hash rows ----------
        for column in HASH..HASH + SpongeBlock::width() {
            builder
                .when(hash_inactive.clone())
                .assert_zero(expr[column].clone());
        }
        for lane in 0..STATE_WIDTH {
            builder
                .when(hash_inactive.clone())
                .assert_zero(expr[LINK + lane].clone());
        }

        // ---- commitment sponge, one block per row -----------------------------
        let commit_iv: [AB::Expr; STATE_WIDTH] = {
            let iv = SpongeBlock::initial_state(COMMIT_DOMAIN, COMMIT_MESSAGE);
            core::array::from_fn(|lane| iv[lane].into())
        };
        // Block 0 consumes the fixed IV.
        for lane in 0..STATE_WIDTH {
            builder
                .when(expr[COMMIT_SEL].clone())
                .assert_eq(expr[LINK + lane].clone(), commit_iv[lane].clone());
        }
        // Later blocks consume the previous row's output state. The schedule
        // chain pins the row order, so this also pins the block index.
        for block in 1..COMMIT_BLOCKS {
            let mut gated = builder.when_transition();
            let mut gated = gated.when(expr[COMMIT_SEL + block - 1].clone());
            for lane in 0..STATE_WIDTH {
                gated.assert_eq(next[LINK + lane], expr[HASH_DIGEST + lane].clone());
            }
        }
        for block in 0..COMMIT_BLOCKS {
            let selector = expr[COMMIT_SEL + block].clone();
            let input: [AB::Expr; STATE_WIDTH] = if block == 0 {
                core::array::from_fn(|lane| commit_iv[lane].clone())
            } else {
                core::array::from_fn(|lane| expr[LINK + lane].clone())
            };
            let used = block_message_len(block, COMMIT_MESSAGE).expect("valid commit block");
            let message: Vec<AB::Expr> = (0..used)
                .map(|lane| {
                    let position = block * RATE + lane;
                    if position == 0 {
                        public[0].clone()
                    } else {
                        expr[LIMBS + position - 1].clone()
                    }
                })
                .collect();
            let digest = SpongeBlock::eval_block(
                &mut builder.when(selector.clone()),
                &row[HASH..HASH + SpongeBlock::width()],
                block,
                COMMIT_MESSAGE,
                COMMIT_DOMAIN,
                &input,
                &message,
            );
            if block + 1 == COMMIT_BLOCKS {
                let mut binding = builder.when(selector);
                for limb in 0..4 {
                    binding.assert_eq(
                        digest[limb].clone(),
                        public[PUBLIC_COMMITMENT + limb].clone(),
                    );
                }
            }
        }

        // ---- receipt sponge, one block per row --------------------------------
        let receipt_iv: [AB::Expr; STATE_WIDTH] = {
            let iv = SpongeBlock::initial_state(RECEIPT_DOMAIN, RECEIPT_MESSAGE);
            core::array::from_fn(|lane| iv[lane].into())
        };
        for lane in 0..STATE_WIDTH {
            builder
                .when(expr[RECEIPT_SEL].clone())
                .assert_eq(expr[LINK + lane].clone(), receipt_iv[lane].clone());
        }
        for block in 1..RECEIPT_BLOCKS {
            let mut gated = builder.when_transition();
            let mut gated = gated.when(expr[RECEIPT_SEL + block - 1].clone());
            for lane in 0..STATE_WIDTH {
                gated.assert_eq(next[LINK + lane], expr[HASH_DIGEST + lane].clone());
            }
        }
        for block in 0..RECEIPT_BLOCKS {
            let selector = expr[RECEIPT_SEL + block].clone();
            let input: [AB::Expr; STATE_WIDTH] = if block == 0 {
                core::array::from_fn(|lane| receipt_iv[lane].clone())
            } else {
                core::array::from_fn(|lane| expr[LINK + lane].clone())
            };
            let used = block_message_len(block, RECEIPT_MESSAGE).expect("valid receipt block");
            let message: Vec<AB::Expr> = (0..used)
                .map(|lane| public[block * RATE + lane].clone())
                .collect();
            let digest = SpongeBlock::eval_block(
                &mut builder.when(selector.clone()),
                &row[HASH..HASH + SpongeBlock::width()],
                block,
                RECEIPT_MESSAGE,
                RECEIPT_DOMAIN,
                &input,
                &message,
            );
            if block + 1 == RECEIPT_BLOCKS {
                let mut binding = builder.when(selector);
                for limb in 0..4 {
                    binding.assert_eq(digest[limb].clone(), public[PUBLIC_RECEIPT + limb].clone());
                }
            }
        }
    }
}

#[cfg(not(feature = "verify-only"))]
fn commit_message(context: Val, limbs: &[u16; LIMB_COUNT]) -> [Val; COMMIT_MESSAGE] {
    let mut message = [Val::ZERO; COMMIT_MESSAGE];
    message[0] = context;
    for (field, &limb) in message[1..].iter_mut().zip(limbs) {
        *field = Val::from_u16(limb);
    }
    message
}

#[cfg(not(feature = "verify-only"))]
impl ProverAir for DepositV2 {
    type Witness = [u16; LIMB_COUNT];

    fn decode_witness(bytes: &[u8]) -> Result<Self::Witness, P3Error> {
        decode_limbs(bytes).ok_or(P3Error::InvalidLength)
    }

    fn build_trace(
        witness: &Self::Witness,
        expected: &[Val],
    ) -> Result<RowMajorMatrix<Val>, P3Error> {
        if expected.len() != PUBLIC_COUNT {
            return Err(P3Error::InvalidPublicValues);
        }

        let mut trace = vec![Val::ZERO; ROWS * WIDTH];
        // The private limbs live on every row and are tied together by the
        // transition copy constraints.
        for row in trace.chunks_exact_mut(WIDTH) {
            for (column, &limb) in row[LIMBS..LIMBS + LIMB_COUNT].iter_mut().zip(witness) {
                *column = Val::from_u16(limb);
            }
        }

        // Row 0: first-row selector and nonzero inverses.
        {
            let row = &mut trace[..WIDTH];
            row[FIRST] = Val::ONE;
            for (group, inverse) in witness
                .chunks_exact(LIMBS_PER_GROUP)
                .zip(&mut row[INVERSE..INVERSE + GROUP_COUNT])
            {
                let sum = group.iter().map(|&limb| u64::from(limb)).sum::<u64>();
                *inverse = Val::new(sum).try_inverse().unwrap_or(Val::ZERO);
            }
        }

        // Rows 1..=6: one 64-bit range block per four limbs.
        for group in 0..RANGE_ROWS {
            let row = &mut trace[(1 + group) * WIDTH..(2 + group) * WIDTH];
            row[RANGE_SEL + group] = Val::ONE;
            let limbs: [u16; RANGE_LIMBS] = witness[group * RANGE_LIMBS..(group + 1) * RANGE_LIMBS]
                .try_into()
                .expect("fixed range group");
            fill_range_bits(&limbs, &mut row[RANGE_BITS..RANGE_BITS + RANGE_WIDTH]);
        }

        // Rows 7..=10: commitment blocks.
        let message = commit_message(expected[0], witness);
        let mut state = SpongeBlock::initial_state(COMMIT_DOMAIN, COMMIT_MESSAGE);
        for block in 0..COMMIT_BLOCKS {
            let row = &mut trace[(7 + block) * WIDTH..(8 + block) * WIDTH];
            row[COMMIT_SEL + block] = Val::ONE;
            row[LINK..LINK + STATE_WIDTH].copy_from_slice(&state);
            let start = block * RATE;
            let used = block_message_len(block, COMMIT_MESSAGE).expect("valid commit block");
            let _ = SpongeBlock::write_block(
                &mut row[HASH..HASH + SpongeBlock::width()],
                block,
                COMMIT_MESSAGE,
                COMMIT_DOMAIN,
                &state,
                &message[start..start + used],
            )
            .ok_or(P3Error::InvalidWitness)?;
            state.copy_from_slice(&row[HASH_DIGEST..HASH_DIGEST + STATE_WIDTH]);
        }

        // Rows 11..=12: receipt blocks.
        let mut state = SpongeBlock::initial_state(RECEIPT_DOMAIN, RECEIPT_MESSAGE);
        for block in 0..RECEIPT_BLOCKS {
            let row = &mut trace[(11 + block) * WIDTH..(12 + block) * WIDTH];
            row[RECEIPT_SEL + block] = Val::ONE;
            row[LINK..LINK + STATE_WIDTH].copy_from_slice(&state);
            let start = block * RATE;
            let used = block_message_len(block, RECEIPT_MESSAGE).expect("valid receipt block");
            let _ = SpongeBlock::write_block(
                &mut row[HASH..HASH + SpongeBlock::width()],
                block,
                RECEIPT_MESSAGE,
                RECEIPT_DOMAIN,
                &state,
                &expected[start..start + used],
            )
            .ok_or(P3Error::InvalidWitness)?;
            state.copy_from_slice(&row[HASH_DIGEST..HASH_DIGEST + STATE_WIDTH]);
        }

        Ok(RowMajorMatrix::new(trace, WIDTH))
    }
}

#[cfg(all(test, not(feature = "verify-only")))]
mod tests {
    use super::*;
    use p3_air::check_all_constraints;
    use rust_crypto_ffi::plonky3::{application, registry::P3Error};

    fn fixture() -> ([u8; WITNESS_BYTES], [Val; PUBLIC_COUNT]) {
        crate::deposit::fixture()
    }

    /// Recompute the revision-1 statement from an arbitrary limb witness.
    fn fixture_public(context: Val, limbs: &[u16; LIMB_COUNT]) -> [Val; PUBLIC_COUNT] {
        let mut public = [Val::ZERO; PUBLIC_COUNT];
        public[0] = context;
        for (index, &limb) in limbs[AMOUNT..AMOUNT + LIMBS_PER_GROUP].iter().enumerate() {
            public[PUBLIC_AMOUNT + index] = Val::from_u16(limb);
        }
        let message = commit_message(context, limbs);
        let digest = sponge(COMMIT_DOMAIN, &message).expect("fixed commitment shape");
        public[PUBLIC_COMMITMENT..PUBLIC_RECEIPT].copy_from_slice(&digest);
        let receipt =
            sponge(RECEIPT_DOMAIN, &public[..PUBLIC_RECEIPT]).expect("fixed receipt shape");
        public[PUBLIC_RECEIPT..].copy_from_slice(&receipt);
        public
    }

    fn honest_trace() -> (
        [u8; WITNESS_BYTES],
        [Val; PUBLIC_COUNT],
        RowMajorMatrix<Val>,
    ) {
        let (bytes, public) = fixture();
        let witness = DepositV2::decode_witness(&bytes).unwrap();
        let trace = DepositV2::build_trace(&witness, &public).unwrap();
        assert!(
            check_all_constraints(&DepositV2Air, &trace, &public, Some(1)).is_ok(),
            "honest trace must satisfy every constraint"
        );
        (bytes, public, trace)
    }

    #[test]
    fn honest_fixture_proves_and_every_public_field_is_bound() {
        let (bytes, public) = fixture();
        let encoded = application::encode_public_values::<DepositV2>(&public).unwrap();
        let proof = application::prove::<DepositV2>(&bytes, &encoded).unwrap();
        application::validate_proof::<DepositV2>(&proof).unwrap();
        application::verify::<DepositV2>(&proof, &encoded).unwrap();
        println!(
            "DepositV2 width={WIDTH} rows={ROWS} proof_bytes={}",
            proof.len()
        );
        assert!(WIDTH < 900);
        assert!(proof.len() <= DESCRIPTOR.limits.max_proof_bytes as usize);

        let witness = DepositV2::decode_witness(&bytes).unwrap();
        for index in 0..PUBLIC_COUNT {
            let mut altered = public;
            // Amount limbs are constrained to 16 bits by the public encoding, so
            // mutate them to zero instead of overflowing the limb bound.
            altered[index] = if (PUBLIC_AMOUNT..PUBLIC_COMMITMENT).contains(&index) {
                Val::ZERO
            } else {
                altered[index] + Val::ONE
            };
            let wrong = application::encode_public_values::<DepositV2>(&altered).unwrap();
            assert_eq!(
                application::verify::<DepositV2>(&proof, &wrong),
                Err(P3Error::VerificationFailed),
                "public field {index} was not bound by the proof"
            );
            if let Ok(trace) = DepositV2::build_trace(&witness, &altered) {
                assert!(
                    !check_all_constraints(&DepositV2Air, &trace, &altered, Some(1)).is_ok(),
                    "public field {index} was not bound by a constraint"
                );
            }
        }
    }

    #[test]
    fn range_and_limb_copy_rows_reject_mutations() {
        let (_, public, honest) = honest_trace();

        // Flip one bit of the 64-bit range block on row 1 (limbs 0..4).
        let row = 1usize;
        let column = row * WIDTH + RANGE_BITS;
        let mut invalid = honest.clone();
        invalid.values[column] = Val::ONE - invalid.values[column];
        assert!(
            !check_all_constraints(&DepositV2Air, &invalid, &public, Some(1)).is_ok(),
            "range bit {column} was not bound to its limb"
        );

        // Mutating a copied limb after the range rows breaks the copy chain.
        let column = 40 * WIDTH + LIMBS + 3;
        let mut invalid = honest;
        invalid.values[column] += Val::ONE;
        assert!(
            !check_all_constraints(&DepositV2Air, &invalid, &public, Some(1)).is_ok(),
            "copied limb cell {column} was not chained"
        );
    }

    #[test]
    fn zero_key_nonce_and_amount_groups_are_rejected() {
        let (bytes, base) = fixture();
        for group in 0..GROUP_COUNT {
            let mut modified = bytes;
            modified[group * LIMBS_PER_GROUP * 2..(group + 1) * LIMBS_PER_GROUP * 2].fill(0);
            let witness = DepositV2::decode_witness(&modified).unwrap();
            let public = fixture_public(base[0], &witness);
            let encoded = application::encode_public_values::<DepositV2>(&public).unwrap();
            let trace = DepositV2::build_trace(&witness, &public).unwrap();
            assert!(
                !check_all_constraints(&DepositV2Air, &trace, &public, Some(1)).is_ok(),
                "zeroed group {group} passed the nonzero check"
            );
            assert_eq!(
                application::prove::<DepositV2>(&modified, &encoded),
                Err(P3Error::InvalidWitness),
                "zeroed group {group} was provable"
            );
        }
    }

    #[test]
    fn single_hash_round_block_link_and_digest_mutations_are_rejected() {
        let (_, public, honest) = honest_trace();

        // One round output of the first commitment block.
        let column = 7 * WIDTH + HASH + STATE_WIDTH + 5;
        let mut invalid = honest.clone();
        invalid.values[column] += Val::ONE;
        assert!(
            !check_all_constraints(&DepositV2Air, &invalid, &public, Some(1)).is_ok(),
            "commitment round output {column} was not bound"
        );

        // One round output of the first receipt block.
        let column = 11 * WIDTH + HASH + STATE_WIDTH + 5;
        let mut invalid = honest.clone();
        invalid.values[column] += Val::ONE;
        assert!(
            !check_all_constraints(&DepositV2Air, &invalid, &public, Some(1)).is_ok(),
            "receipt round output {column} was not bound"
        );

        // The block link: row 8 must start from row 7's output state.
        let column = 8 * WIDTH + LINK;
        let mut invalid = honest.clone();
        invalid.values[column] += Val::ONE;
        assert!(
            !check_all_constraints(&DepositV2Air, &invalid, &public, Some(1)).is_ok(),
            "commitment block link {column} was not bound"
        );

        // The receipt block link on row 12.
        let column = 12 * WIDTH + LINK + 3;
        let mut invalid = honest.clone();
        invalid.values[column] += Val::ONE;
        assert!(
            !check_all_constraints(&DepositV2Air, &invalid, &public, Some(1)).is_ok(),
            "receipt block link {column} was not bound"
        );

        // Final digest limbs of both sponges.
        for (row, offset) in [(10usize, 0usize), (12, 2)] {
            let column = row * WIDTH + HASH_DIGEST + offset;
            let mut invalid = honest.clone();
            invalid.values[column] += Val::ONE;
            assert!(
                !check_all_constraints(&DepositV2Air, &invalid, &public, Some(1)).is_ok(),
                "final digest cell {column} was not bound"
            );
        }
    }

    #[test]
    fn padding_control_range_link_and_copied_cells_are_constrained() {
        let (_, public, honest) = honest_trace();
        let row = 100usize;

        for (label, column) in [
            ("first", FIRST),
            ("range selector", RANGE_SEL + 2),
            ("commit selector", COMMIT_SEL + 1),
            ("receipt selector", RECEIPT_SEL + 1),
            ("nonzero inverse", INVERSE + 1),
            ("range bit", RANGE_BITS + 7),
            ("block link", LINK + 2),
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
                !check_all_constraints(&DepositV2Air, &invalid, &public, Some(1)).is_ok(),
                "{label} cell {index} was unconstrained"
            );
        }

        // Copied limbs may persist on padding rows, but only through the
        // per-transition copy chain.
        let index = row * WIDTH + LIMBS + 5;
        let mut invalid = honest;
        invalid.values[index] += Val::ONE;
        assert!(
            !check_all_constraints(&DepositV2Air, &invalid, &public, Some(1)).is_ok(),
            "copied limb cell {index} was not chained"
        );
    }
}
