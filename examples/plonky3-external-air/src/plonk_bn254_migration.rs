//! Plonky3 external AIR migration statements for the legacy PLONK/BN254
//! (genshi) examples.
//!
//! The legacy genshi RCPLK1 verifying key, KZG proof and BN254 `Fr` public
//! inputs are not reused or reinterpreted. Each statement is re-described as a
//! Goldilocks external AIR with its own descriptor digest:
//!
//! - AIR 11, revision 1 (`PlonkBn254Add`): private `a, b`, public `c = a + b`.
//!   Row 0 evaluates the addition gate and binds `c` to the public schema. Row 1
//!   copies `a`, `b` and `c` into separate cells through transition copy
//!   constraints and re-evaluates the same gate on the copied cells. Row 0's
//!   copy cells and row 1's original cells are pinned to zero, and every
//!   padding row is pinned to zero by the selector schedule.
//! - AIR 12, revision 1 (`PlonkBn254MulAdd`): private `a, b`, public
//!   `c = a * b + a`. Row 0 computes `m = a * b` and copies `a` and `m` to row
//!   1; row 1 evaluates `m_copy + a_copy = c` and binds `c` to the public
//!   schema. Padding cells are pinned to zero in the same way.
//! - AIR 13, revision 1 (`PlonkBn254U128`): 2-in/2-out `u128` value
//!   conservation. Public `total_in` and `total_output` are two `U128` fields
//!   (16 limbs); private `in0, in1, out0, out1` are four `U128` fields (64
//!   bytes). Row 0 binds the public totals and constrains the two checked
//!   8-limb additions `in0 + in1 = total_in`, `out0 + out1 = total_output` and
//!   `total_in = total_output`. Rows 1..=6 are 128-bit range rows (one per
//!   amount/total group). All other control cells are pinned to zero.
//!
//! These are experimental migration examples and do not change the security
//! status of legacy PLONK/BN254 artifacts or of the application profile.

use p3_air::{Air, AirBuilder, BaseAir, WindowAccess};
use p3_field::PrimeCharacteristicRing;
use rust_crypto_ffi::plonky3::{
    application::ApprovedAir,
    application_uint::assert_range_16,
    config::Val,
    descriptor::{AirDescriptor, AirLimits, AirShape, SchemaField, ValueEncoding},
};

#[cfg(not(feature = "verify-only"))]
use {
    p3_field::PrimeField64,
    p3_matrix::dense::RowMajorMatrix,
    rust_crypto_ffi::plonky3::{
        application::ProverAir,
        application_uint::{decode_limbs, fill_checked_add, fill_range_bits},
        error::P3Error,
        profile::decode_field_elem,
    },
};

use crate::{CURRENT_SOURCE_DIGEST, DEPENDENCY_DIGEST};

const ROWS: usize = 128;
const COMMITTED_DEGREE_BITS: u32 = 8;

const fn schema(name: &'static str, encoding: ValueEncoding) -> SchemaField {
    SchemaField { name, encoding }
}

const fn next_columns<const N: usize>() -> [u32; N] {
    let mut cols = [0; N];
    let mut index = 0;
    while index < N {
        cols[index] = index as u32;
        index += 1;
    }
    cols
}

// ---------------------------------------------------------------------------
// AIR 11 revision 1: addition with a copy-constrained reuse gate
// ---------------------------------------------------------------------------

pub const ADD_AIR_ID: u32 = 11;
pub const ADD_AIR_REVISION: u32 = 1;
pub const ADD_TRACE_ROWS: usize = ROWS;
pub const ADD_PUBLIC_COUNT: usize = 1;
pub const ADD_WITNESS_BYTES: usize = 16;

const ADD_A: usize = 0;
const ADD_B: usize = 1;
const ADD_C: usize = 2;
const ADD_A_COPY: usize = 3;
const ADD_B_COPY: usize = 4;
const ADD_C_COPY: usize = 5;
const ADD_GATE0: usize = 6;
const ADD_GATE1: usize = 7;
pub const ADD_TRACE_WIDTH: usize = 8;

/// Absolute columns exposed for constraint-level negative tests.
pub const ADD_A_COLUMN: usize = ADD_A;
pub const ADD_B_COLUMN: usize = ADD_B;
pub const ADD_C_COLUMN: usize = ADD_C;
pub const ADD_A_COPY_COLUMN: usize = ADD_A_COPY;
pub const ADD_B_COPY_COLUMN: usize = ADD_B_COPY;
pub const ADD_C_COPY_COLUMN: usize = ADD_C_COPY;
pub const ADD_GATE0_COLUMN: usize = ADD_GATE0;
pub const ADD_GATE1_COLUMN: usize = ADD_GATE1;

static ADD_NEXT_COLUMNS: [u32; ADD_TRACE_WIDTH] = next_columns::<ADD_TRACE_WIDTH>();

static ADD_DESCRIPTOR: AirDescriptor = AirDescriptor {
    air_id: ADD_AIR_ID,
    air_revision: ADD_AIR_REVISION,
    source_digest: CURRENT_SOURCE_DIGEST,
    layout_digest: *b"p3-plonkbn254-add-layout-v1-0001",
    dependency_digest: DEPENDENCY_DIGEST,
    context_digest: *b"p3-plonkbn254-add-ctx-v1-0000001",
    public_schema: &[schema("c", ValueEncoding::Field)],
    witness_schema: &[
        schema("a", ValueEncoding::Field),
        schema("b", ValueEncoding::Field),
    ],
    shape: AirShape {
        trace_rows: ROWS as u32,
        committed_degree_bits: COMMITTED_DEGREE_BITS,
        trace_width: ADD_TRACE_WIDTH as u32,
        public_count: ADD_PUBLIC_COUNT as u32,
        max_constraint_degree: 2,
        constraint_count_bound: 128,
        quotient_chunks: 4,
        next_row_columns: &ADD_NEXT_COLUMNS,
    },
    limits: AirLimits {
        witness_bytes: ADD_WITNESS_BYTES as u32,
        public_bytes: 62 + ADD_PUBLIC_COUNT as u32 * 8,
        max_proof_bytes: 1 << 20,
        max_decode_alloc_bytes: 1 << 20,
    },
};

pub struct PlonkBn254Add;
pub struct PlonkBn254AddAir;

impl ApprovedAir for PlonkBn254Add {
    type Air = PlonkBn254AddAir;

    fn descriptor() -> &'static AirDescriptor {
        &ADD_DESCRIPTOR
    }

    fn air() -> Self::Air {
        PlonkBn254AddAir
    }
}

impl BaseAir<Val> for PlonkBn254AddAir {
    fn width(&self) -> usize {
        ADD_TRACE_WIDTH
    }

    fn num_public_values(&self) -> usize {
        ADD_PUBLIC_COUNT
    }

    fn main_next_row_columns(&self) -> Vec<usize> {
        ADD_NEXT_COLUMNS.iter().map(|&column| column as usize).collect()
    }
}

impl<AB: AirBuilder<F = Val>> Air<AB> for PlonkBn254AddAir {
    fn eval(&self, builder: &mut AB) {
        let main = builder.main();
        let row = main.current_slice();
        let next: Vec<AB::Expr> = main
            .next_slice()
            .iter()
            .map(|&value| value.into())
            .collect();
        let expr: Vec<AB::Expr> = row.iter().map(|&value| value.into()).collect();
        let public: Vec<AB::Expr> = builder
            .public_values()
            .iter()
            .map(|&value| value.into())
            .collect();
        let one = AB::Expr::ONE;

        // ---- selector schedule: gate0 on row 0, gate1 on row 1 ---------------
        builder.assert_bool(expr[ADD_GATE0].clone());
        builder.assert_bool(expr[ADD_GATE1].clone());
        builder
            .when_first_row()
            .assert_eq(expr[ADD_GATE0].clone(), one.clone());
        builder.when_first_row().assert_zero(expr[ADD_GATE1].clone());
        builder
            .when_transition()
            .assert_eq(next[ADD_GATE1].clone(), expr[ADD_GATE0].clone());
        builder
            .when_transition()
            .assert_zero(next[ADD_GATE0].clone());

        // ---- padding and inactive-cell pinning -------------------------------
        let inactive = one - expr[ADD_GATE0].clone() - expr[ADD_GATE1].clone();
        for column in [
            ADD_A,
            ADD_B,
            ADD_C,
            ADD_A_COPY,
            ADD_B_COPY,
            ADD_C_COPY,
        ] {
            builder.assert_zero(inactive.clone() * expr[column].clone());
        }
        for column in [ADD_A_COPY, ADD_B_COPY, ADD_C_COPY] {
            builder.assert_zero(expr[ADD_GATE0].clone() * expr[column].clone());
        }
        for column in [ADD_A, ADD_B, ADD_C] {
            builder.assert_zero(expr[ADD_GATE1].clone() * expr[column].clone());
        }

        // ---- row 0: a + b = c and public binding -----------------------------
        builder
            .when(expr[ADD_GATE0].clone())
            .assert_eq(expr[ADD_A].clone() + expr[ADD_B].clone(), expr[ADD_C].clone());
        builder
            .when(expr[ADD_GATE0].clone())
            .assert_eq(expr[ADD_C].clone(), public[0].clone());

        // ---- row 1: copy-constrained reuse gate a_copy + b_copy = c_copy ------
        builder.when(expr[ADD_GATE1].clone()).assert_eq(
            expr[ADD_A_COPY].clone() + expr[ADD_B_COPY].clone(),
            expr[ADD_C_COPY].clone(),
        );

        // Copy transition from row 0 to the row-1 copy cells. Gate0 is pinned
        // to zero on every other row, so this needs no extra transition filter.
        builder.assert_zero(
            expr[ADD_GATE0].clone()
                * (next[ADD_A_COPY].clone() - expr[ADD_A].clone()),
        );
        builder.assert_zero(
            expr[ADD_GATE0].clone()
                * (next[ADD_B_COPY].clone() - expr[ADD_B].clone()),
        );
        builder.assert_zero(
            expr[ADD_GATE0].clone()
                * (next[ADD_C_COPY].clone() - expr[ADD_C].clone()),
        );
    }
}

// ---------------------------------------------------------------------------
// AIR 12 revision 1: multiplication/addition with a copy-constrained reuse gate
// ---------------------------------------------------------------------------

pub const MUL_ADD_AIR_ID: u32 = 12;
pub const MUL_ADD_AIR_REVISION: u32 = 1;
pub const MUL_ADD_TRACE_ROWS: usize = ROWS;
pub const MUL_ADD_PUBLIC_COUNT: usize = 1;
pub const MUL_ADD_WITNESS_BYTES: usize = 16;

const MUL_ADD_A: usize = 0;
const MUL_ADD_B: usize = 1;
const MUL_ADD_M: usize = 2;
const MUL_ADD_A_COPY: usize = 3;
const MUL_ADD_M_COPY: usize = 4;
const MUL_ADD_GATE0: usize = 5;
const MUL_ADD_GATE1: usize = 6;
pub const MUL_ADD_TRACE_WIDTH: usize = 7;

/// Absolute columns exposed for constraint-level negative tests.
pub const MUL_ADD_A_COLUMN: usize = MUL_ADD_A;
pub const MUL_ADD_B_COLUMN: usize = MUL_ADD_B;
pub const MUL_ADD_M_COLUMN: usize = MUL_ADD_M;
pub const MUL_ADD_A_COPY_COLUMN: usize = MUL_ADD_A_COPY;
pub const MUL_ADD_M_COPY_COLUMN: usize = MUL_ADD_M_COPY;
pub const MUL_ADD_GATE0_COLUMN: usize = MUL_ADD_GATE0;
pub const MUL_ADD_GATE1_COLUMN: usize = MUL_ADD_GATE1;

static MUL_ADD_NEXT_COLUMNS: [u32; MUL_ADD_TRACE_WIDTH] =
    next_columns::<MUL_ADD_TRACE_WIDTH>();

static MUL_ADD_DESCRIPTOR: AirDescriptor = AirDescriptor {
    air_id: MUL_ADD_AIR_ID,
    air_revision: MUL_ADD_AIR_REVISION,
    source_digest: CURRENT_SOURCE_DIGEST,
    layout_digest: *b"p3-plonkbn254-muladd-layout-v1-0",
    dependency_digest: DEPENDENCY_DIGEST,
    context_digest: *b"p3-plonkbn254-muladd-ctx-v1-0001",
    public_schema: &[schema("c", ValueEncoding::Field)],
    witness_schema: &[
        schema("a", ValueEncoding::Field),
        schema("b", ValueEncoding::Field),
    ],
    shape: AirShape {
        trace_rows: ROWS as u32,
        committed_degree_bits: COMMITTED_DEGREE_BITS,
        trace_width: MUL_ADD_TRACE_WIDTH as u32,
        public_count: MUL_ADD_PUBLIC_COUNT as u32,
        // The row-0 product gate is selector * (m - a * b), degree 3.
        max_constraint_degree: 3,
        constraint_count_bound: 128,
        quotient_chunks: 8,
        next_row_columns: &MUL_ADD_NEXT_COLUMNS,
    },
    limits: AirLimits {
        witness_bytes: MUL_ADD_WITNESS_BYTES as u32,
        public_bytes: 62 + MUL_ADD_PUBLIC_COUNT as u32 * 8,
        max_proof_bytes: 1 << 20,
        max_decode_alloc_bytes: 1 << 20,
    },
};

pub struct PlonkBn254MulAdd;
pub struct PlonkBn254MulAddAir;

impl ApprovedAir for PlonkBn254MulAdd {
    type Air = PlonkBn254MulAddAir;

    fn descriptor() -> &'static AirDescriptor {
        &MUL_ADD_DESCRIPTOR
    }

    fn air() -> Self::Air {
        PlonkBn254MulAddAir
    }
}

impl BaseAir<Val> for PlonkBn254MulAddAir {
    fn width(&self) -> usize {
        MUL_ADD_TRACE_WIDTH
    }

    fn num_public_values(&self) -> usize {
        MUL_ADD_PUBLIC_COUNT
    }

    fn main_next_row_columns(&self) -> Vec<usize> {
        MUL_ADD_NEXT_COLUMNS
            .iter()
            .map(|&column| column as usize)
            .collect()
    }
}

impl<AB: AirBuilder<F = Val>> Air<AB> for PlonkBn254MulAddAir {
    fn eval(&self, builder: &mut AB) {
        let main = builder.main();
        let row = main.current_slice();
        let next: Vec<AB::Expr> = main
            .next_slice()
            .iter()
            .map(|&value| value.into())
            .collect();
        let expr: Vec<AB::Expr> = row.iter().map(|&value| value.into()).collect();
        let public: Vec<AB::Expr> = builder
            .public_values()
            .iter()
            .map(|&value| value.into())
            .collect();
        let one = AB::Expr::ONE;

        // ---- selector schedule: gate0 on row 0, gate1 on row 1 ---------------
        builder.assert_bool(expr[MUL_ADD_GATE0].clone());
        builder.assert_bool(expr[MUL_ADD_GATE1].clone());
        builder
            .when_first_row()
            .assert_eq(expr[MUL_ADD_GATE0].clone(), one.clone());
        builder
            .when_first_row()
            .assert_zero(expr[MUL_ADD_GATE1].clone());
        builder
            .when_transition()
            .assert_eq(next[MUL_ADD_GATE1].clone(), expr[MUL_ADD_GATE0].clone());
        builder
            .when_transition()
            .assert_zero(next[MUL_ADD_GATE0].clone());

        // ---- padding and inactive-cell pinning -------------------------------
        let inactive = one - expr[MUL_ADD_GATE0].clone() - expr[MUL_ADD_GATE1].clone();
        for column in [
            MUL_ADD_A,
            MUL_ADD_B,
            MUL_ADD_M,
            MUL_ADD_A_COPY,
            MUL_ADD_M_COPY,
        ] {
            builder.assert_zero(inactive.clone() * expr[column].clone());
        }
        for column in [MUL_ADD_A_COPY, MUL_ADD_M_COPY] {
            builder.assert_zero(expr[MUL_ADD_GATE0].clone() * expr[column].clone());
        }
        for column in [MUL_ADD_A, MUL_ADD_B, MUL_ADD_M] {
            builder.assert_zero(expr[MUL_ADD_GATE1].clone() * expr[column].clone());
        }

        // ---- row 0: m = a * b ------------------------------------------------
        builder.when(expr[MUL_ADD_GATE0].clone()).assert_eq(
            expr[MUL_ADD_M].clone(),
            expr[MUL_ADD_A].clone() * expr[MUL_ADD_B].clone(),
        );

        // ---- row 1: m_copy + a_copy = public c --------------------------------
        builder
            .when(expr[MUL_ADD_GATE1].clone())
            .assert_eq(
                expr[MUL_ADD_M_COPY].clone() + expr[MUL_ADD_A_COPY].clone(),
                public[0].clone(),
            );

        // Copy transitions for `a` and `m`. Gate0 is pinned to zero elsewhere.
        builder.assert_zero(
            expr[MUL_ADD_GATE0].clone()
                * (next[MUL_ADD_A_COPY].clone() - expr[MUL_ADD_A].clone()),
        );
        builder.assert_zero(
            expr[MUL_ADD_GATE0].clone()
                * (next[MUL_ADD_M_COPY].clone() - expr[MUL_ADD_M].clone()),
        );
    }
}

// ---------------------------------------------------------------------------
// AIR 13 revision 1: 2-in/2-out u128 value conservation
// ---------------------------------------------------------------------------

pub const U128_AIR_ID: u32 = 13;
pub const U128_AIR_REVISION: u32 = 1;
pub const U128_TRACE_ROWS: usize = ROWS;
pub const U128_AMOUNT_LIMBS: usize = 8;
pub const U128_AMOUNT_COUNT: usize = 6;
pub const U128_RANGE_WIDTH: usize = U128_AMOUNT_LIMBS * 16;
pub const U128_PUBLIC_COUNT: usize = 16;
pub const U128_WITNESS_BYTES: usize = 4 * 16;

const U128_FIRST: usize = 0;
const U128_RANGE_SEL: usize = U128_FIRST + 1;
const U128_RANGE_BITS: usize = U128_RANGE_SEL + U128_AMOUNT_COUNT;
const U128_RANGE_LIMB: usize = U128_RANGE_BITS + U128_RANGE_WIDTH;
const U128_AMOUNTS: usize = U128_RANGE_LIMB + U128_AMOUNT_LIMBS;
const U128_CARRIES: usize = U128_AMOUNTS + U128_AMOUNT_COUNT * U128_AMOUNT_LIMBS;
pub const U128_TRACE_WIDTH: usize =
    U128_CARRIES + 2 * (U128_AMOUNT_LIMBS + 1);

pub const U128_FIRST_COLUMN: usize = U128_FIRST;
pub const U128_RANGE_SEL_COLUMN: usize = U128_RANGE_SEL;
pub const U128_RANGE_BITS_COLUMN: usize = U128_RANGE_BITS;
pub const U128_RANGE_LIMB_COLUMN: usize = U128_RANGE_LIMB;
pub const U128_AMOUNTS_COLUMN: usize = U128_AMOUNTS;
pub const U128_CARRIES_COLUMN: usize = U128_CARRIES;

// Amount group indices: in0, in1, out0, out1, total_in, total_output.
pub const U128_IN_0: usize = 0;
pub const U128_IN_1: usize = 1;
pub const U128_OUT_0: usize = 2;
pub const U128_OUT_1: usize = 3;
pub const U128_TOTAL_IN: usize = 4;
pub const U128_TOTAL_OUT: usize = 5;

// Public field offsets (each U128 is eight 16-bit limbs).
pub const U128_PUBLIC_TOTAL_IN: usize = 0;
pub const U128_PUBLIC_TOTAL_OUTPUT: usize = U128_AMOUNT_LIMBS;

// Witness byte offsets.
pub const U128_WITNESS_IN_0: usize = 0;
pub const U128_WITNESS_IN_1: usize = 16;
pub const U128_WITNESS_OUT_0: usize = 32;
pub const U128_WITNESS_OUT_1: usize = 48;

const U128_LIMB_BASE: u64 = 1 << 16;

/// Absolute column of a 16-bit amount limb for one of the six amount groups.
pub const fn u128_amount_column(group: usize, limb: usize) -> usize {
    U128_AMOUNTS + group * U128_AMOUNT_LIMBS + limb
}

/// Absolute column of one carry cell for checked addition `index` (0 = in,
/// 1 = out); `carry` ranges over `0..=8` including the zero first/final carry.
pub const fn u128_carry_column(index: usize, carry: usize) -> usize {
    U128_CARRIES + index * (U128_AMOUNT_LIMBS + 1) + carry
}

/// Absolute column of one boolean range bit for a 16-bit limb.
pub const fn u128_range_bit_column(limb: usize, bit: usize) -> usize {
    U128_RANGE_BITS + limb * 16 + bit
}

static U128_NEXT_COLUMNS: [u32; U128_TRACE_WIDTH] = next_columns::<U128_TRACE_WIDTH>();

static U128_DESCRIPTOR: AirDescriptor = AirDescriptor {
    air_id: U128_AIR_ID,
    air_revision: U128_AIR_REVISION,
    source_digest: CURRENT_SOURCE_DIGEST,
    layout_digest: *b"p3-plonkbn254-u128-layout-v1-001",
    dependency_digest: DEPENDENCY_DIGEST,
    context_digest: *b"p3-plonkbn254-u128-ctx-v1-000001",
    public_schema: &[
        schema("total_in", ValueEncoding::U128),
        schema("total_output", ValueEncoding::U128),
    ],
    witness_schema: &[
        schema("in0", ValueEncoding::U128),
        schema("in1", ValueEncoding::U128),
        schema("out0", ValueEncoding::U128),
        schema("out1", ValueEncoding::U128),
    ],
    shape: AirShape {
        trace_rows: ROWS as u32,
        committed_degree_bits: COMMITTED_DEGREE_BITS,
        trace_width: U128_TRACE_WIDTH as u32,
        public_count: U128_PUBLIC_COUNT as u32,
        max_constraint_degree: 2,
        constraint_count_bound: 1024,
        quotient_chunks: 4,
        next_row_columns: &U128_NEXT_COLUMNS,
    },
    limits: AirLimits {
        witness_bytes: U128_WITNESS_BYTES as u32,
        public_bytes: 62 + U128_PUBLIC_COUNT as u32 * 8,
        max_proof_bytes: 1 << 20,
        max_decode_alloc_bytes: 2 << 20,
    },
};

pub struct PlonkBn254U128;
pub struct PlonkBn254U128Air;

impl ApprovedAir for PlonkBn254U128 {
    type Air = PlonkBn254U128Air;

    fn descriptor() -> &'static AirDescriptor {
        &U128_DESCRIPTOR
    }

    fn air() -> Self::Air {
        PlonkBn254U128Air
    }
}

impl BaseAir<Val> for PlonkBn254U128Air {
    fn width(&self) -> usize {
        U128_TRACE_WIDTH
    }

    fn num_public_values(&self) -> usize {
        U128_PUBLIC_COUNT
    }

    fn main_next_row_columns(&self) -> Vec<usize> {
        U128_NEXT_COLUMNS
            .iter()
            .map(|&column| column as usize)
            .collect()
    }
}

impl<AB: AirBuilder<F = Val>> Air<AB> for PlonkBn254U128Air {
    fn eval(&self, builder: &mut AB) {
        let main = builder.main();
        let row = main.current_slice();
        let next: Vec<AB::Expr> = main
            .next_slice()
            .iter()
            .map(|&value| value.into())
            .collect();
        let expr: Vec<AB::Expr> = row.iter().map(|&value| value.into()).collect();
        let public: Vec<AB::Expr> = builder
            .public_values()
            .iter()
            .map(|&value| value.into())
            .collect();
        let one = AB::Expr::ONE;

        let first = expr[U128_FIRST].clone();
        let range_active = expr[U128_RANGE_SEL..U128_RANGE_SEL + U128_AMOUNT_COUNT]
            .iter()
            .fold(AB::Expr::ZERO, |acc, sel| acc + sel.clone());
        let range_inactive = one.clone() - range_active;

        // ---- first-row selector ----------------------------------------------
        builder.assert_bool(first.clone());
        builder.when_first_row().assert_one(first.clone());
        builder
            .when_transition()
            .assert_zero(next[U128_FIRST].clone());

        // ---- range selector schedule: one-hot on rows 1..=6, then zero -------
        for amount in 0..U128_AMOUNT_COUNT {
            builder.assert_bool(expr[U128_RANGE_SEL + amount].clone());
            builder
                .when_first_row()
                .assert_zero(expr[U128_RANGE_SEL + amount].clone());
        }
        builder
            .when_transition()
            .assert_eq(next[U128_RANGE_SEL].clone(), first.clone());
        for amount in 1..U128_AMOUNT_COUNT {
            builder.when_transition().assert_eq(
                next[U128_RANGE_SEL + amount].clone(),
                expr[U128_RANGE_SEL + amount - 1].clone(),
            );
        }

        // ---- copied amount and total cells -----------------------------------
        for column in U128_AMOUNTS..U128_AMOUNTS + U128_AMOUNT_COUNT * U128_AMOUNT_LIMBS {
            builder
                .when_transition()
                .assert_eq(next[column].clone(), expr[column].clone());
        }

        // ---- padding / control cells -----------------------------------------
        for column in U128_CARRIES..U128_TRACE_WIDTH {
            builder
                .when(one.clone() - first.clone())
                .assert_zero(expr[column].clone());
        }
        for column in U128_RANGE_BITS..U128_RANGE_BITS + U128_RANGE_WIDTH {
            builder
                .when(range_inactive.clone())
                .assert_zero(expr[column].clone());
        }

        // ---- range rows: one full u128 amount per row -------------------------
        let range_bits: Vec<AB::Expr> =
            expr[U128_RANGE_BITS..U128_RANGE_BITS + U128_RANGE_WIDTH].to_vec();
        let range_limbs: Vec<AB::Expr> =
            expr[U128_RANGE_LIMB..U128_RANGE_LIMB + U128_AMOUNT_LIMBS].to_vec();
        for limb in 0..U128_AMOUNT_LIMBS {
            let mut selected = AB::Expr::ZERO;
            for amount in 0..U128_AMOUNT_COUNT {
                selected += expr[U128_RANGE_SEL + amount].clone()
                    * expr[u128_amount_column(amount, limb)].clone();
            }
            builder.assert_eq(range_limbs[limb].clone(), selected);
        }
        assert_range_16(builder, &range_limbs, &range_bits);

        // Boolean carries are checked unconditionally; padding pins them to
        // zero outside row 0. The carry equations themselves are first-row
        // gated so the zero padding carries do not constrain padding rows.
        for index in 0..2 {
            for carry in 0..=U128_AMOUNT_LIMBS {
                builder.assert_bool(expr[u128_carry_column(index, carry)].clone());
            }
        }

        // ---- row 0: amount/public binding, additions and conservation --------
        let mut first_row = builder.when_first_row();
        for limb in 0..U128_AMOUNT_LIMBS {
            first_row.assert_eq(
                row[u128_amount_column(U128_TOTAL_IN, limb)],
                public[U128_PUBLIC_TOTAL_IN + limb].clone(),
            );
            first_row.assert_eq(
                row[u128_amount_column(U128_TOTAL_OUT, limb)],
                public[U128_PUBLIC_TOTAL_OUTPUT + limb].clone(),
            );
            first_row.assert_eq(
                row[u128_amount_column(U128_TOTAL_IN, limb)],
                row[u128_amount_column(U128_TOTAL_OUT, limb)],
            );
        }
        for (index, (a, b, sum)) in [
            (U128_IN_0, U128_IN_1, U128_TOTAL_IN),
            (U128_OUT_0, U128_OUT_1, U128_TOTAL_OUT),
        ]
        .into_iter()
        .enumerate()
        {
            let carries = u128_carry_column(index, 0);
            first_row.assert_zero(expr[carries].clone());
            first_row.assert_zero(expr[carries + U128_AMOUNT_LIMBS].clone());
            let base = AB::F::from_u64(U128_LIMB_BASE);
            for limb in 0..U128_AMOUNT_LIMBS {
                let carry_in = expr[carries + limb].clone();
                let carry_out = expr[carries + limb + 1].clone() * base.clone();
                first_row.assert_eq(
                    expr[u128_amount_column(a, limb)].clone()
                        + expr[u128_amount_column(b, limb)].clone()
                        + carry_in,
                    expr[u128_amount_column(sum, limb)].clone() + carry_out,
                );
            }
        }
    }
}

// ---------------------------------------------------------------------------
// Prover support and honest fixtures
// ---------------------------------------------------------------------------

#[cfg(not(feature = "verify-only"))]
fn decode_field_pair(bytes: &[u8]) -> Result<(Val, Val), P3Error> {
    if bytes.len() != 16 {
        return Err(P3Error::InvalidLength);
    }
    let first = decode_field_elem(&bytes[..8]).ok_or(P3Error::InvalidWitness)?;
    let second = decode_field_elem(&bytes[8..16]).ok_or(P3Error::InvalidWitness)?;
    Ok((first, second))
}

#[cfg(not(feature = "verify-only"))]
impl ProverAir for PlonkBn254Add {
    type Witness = Vec<u8>;

    fn decode_witness(bytes: &[u8]) -> Result<Self::Witness, P3Error> {
        let _ = decode_field_pair(bytes)?;
        Ok(bytes.to_vec())
    }

    fn build_trace(
        witness: &Self::Witness,
        expected: &[Val],
    ) -> Result<RowMajorMatrix<Val>, P3Error> {
        if expected.len() != ADD_PUBLIC_COUNT {
            return Err(P3Error::InvalidPublicValues);
        }
        let (a, b) = decode_field_pair(witness)?;
        let c = a + b;
        if expected[0] != c {
            return Err(P3Error::InvalidWitness);
        }

        let mut values = vec![Val::ZERO; ROWS * ADD_TRACE_WIDTH];
        {
            let row = &mut values[..ADD_TRACE_WIDTH];
            row[ADD_A] = a;
            row[ADD_B] = b;
            row[ADD_C] = c;
            row[ADD_GATE0] = Val::ONE;
        }
        {
            let row = &mut values[ADD_TRACE_WIDTH..2 * ADD_TRACE_WIDTH];
            row[ADD_A_COPY] = a;
            row[ADD_B_COPY] = b;
            row[ADD_C_COPY] = c;
            row[ADD_GATE1] = Val::ONE;
        }
        Ok(RowMajorMatrix::new(values, ADD_TRACE_WIDTH))
    }
}

#[cfg(not(feature = "verify-only"))]
impl ProverAir for PlonkBn254MulAdd {
    type Witness = Vec<u8>;

    fn decode_witness(bytes: &[u8]) -> Result<Self::Witness, P3Error> {
        let _ = decode_field_pair(bytes)?;
        Ok(bytes.to_vec())
    }

    fn build_trace(
        witness: &Self::Witness,
        expected: &[Val],
    ) -> Result<RowMajorMatrix<Val>, P3Error> {
        if expected.len() != MUL_ADD_PUBLIC_COUNT {
            return Err(P3Error::InvalidPublicValues);
        }
        let (a, b) = decode_field_pair(witness)?;
        let m = a * b;
        let c = m + a;
        if expected[0] != c {
            return Err(P3Error::InvalidWitness);
        }

        let mut values = vec![Val::ZERO; ROWS * MUL_ADD_TRACE_WIDTH];
        {
            let row = &mut values[..MUL_ADD_TRACE_WIDTH];
            row[MUL_ADD_A] = a;
            row[MUL_ADD_B] = b;
            row[MUL_ADD_M] = m;
            row[MUL_ADD_GATE0] = Val::ONE;
        }
        {
            let row = &mut values[MUL_ADD_TRACE_WIDTH..2 * MUL_ADD_TRACE_WIDTH];
            row[MUL_ADD_A_COPY] = a;
            row[MUL_ADD_M_COPY] = m;
            row[MUL_ADD_GATE1] = Val::ONE;
        }
        Ok(RowMajorMatrix::new(values, MUL_ADD_TRACE_WIDTH))
    }
}

#[cfg(not(feature = "verify-only"))]
fn decode_u128_witness(witness: &[u8]) -> Result<[[u16; U128_AMOUNT_LIMBS]; 4], P3Error> {
    if witness.len() != U128_WITNESS_BYTES {
        return Err(P3Error::InvalidLength);
    }
    Ok([
        decode_limbs::<U128_AMOUNT_LIMBS>(&witness[U128_WITNESS_IN_0..U128_WITNESS_IN_1])
            .ok_or(P3Error::InvalidWitness)?,
        decode_limbs::<U128_AMOUNT_LIMBS>(&witness[U128_WITNESS_IN_1..U128_WITNESS_OUT_0])
            .ok_or(P3Error::InvalidWitness)?,
        decode_limbs::<U128_AMOUNT_LIMBS>(&witness[U128_WITNESS_OUT_0..U128_WITNESS_OUT_1])
            .ok_or(P3Error::InvalidWitness)?,
        decode_limbs::<U128_AMOUNT_LIMBS>(&witness[U128_WITNESS_OUT_1..U128_WITNESS_BYTES])
            .ok_or(P3Error::InvalidWitness)?,
    ])
}

#[cfg(not(feature = "verify-only"))]
fn decode_u128_public(
    expected: &[Val],
    offset: usize,
) -> Result<[u16; U128_AMOUNT_LIMBS], P3Error> {
    let mut limbs = [0u16; U128_AMOUNT_LIMBS];
    for (limb, value) in limbs.iter_mut().enumerate() {
        let raw = expected[offset + limb].as_canonical_u64();
        if raw > u64::from(u16::MAX) {
            return Err(P3Error::InvalidPublicValues);
        }
        *value = raw as u16;
    }
    Ok(limbs)
}

#[cfg(not(feature = "verify-only"))]
impl ProverAir for PlonkBn254U128 {
    type Witness = Vec<u8>;

    fn decode_witness(bytes: &[u8]) -> Result<Self::Witness, P3Error> {
        let _ = decode_u128_witness(bytes)?;
        Ok(bytes.to_vec())
    }

    fn build_trace(
        witness: &Self::Witness,
        expected: &[Val],
    ) -> Result<RowMajorMatrix<Val>, P3Error> {
        if expected.len() != U128_PUBLIC_COUNT {
            return Err(P3Error::InvalidPublicValues);
        }
        let [in0, in1, out0, out1] = decode_u128_witness(witness)?;
        let total_in = decode_u128_public(expected, U128_PUBLIC_TOTAL_IN)?;
        let total_output = decode_u128_public(expected, U128_PUBLIC_TOTAL_OUTPUT)?;

        let mut carries_in = [Val::ZERO; U128_AMOUNT_LIMBS + 1];
        let sum_in = fill_checked_add(&in0, &in1, &mut carries_in)
            .ok_or(P3Error::InvalidWitness)?;
        let mut carries_out = [Val::ZERO; U128_AMOUNT_LIMBS + 1];
        let sum_out = fill_checked_add(&out0, &out1, &mut carries_out)
            .ok_or(P3Error::InvalidWitness)?;
        if sum_in != total_in
            || sum_out != total_output
            || total_in != total_output
        {
            return Err(P3Error::InvalidWitness);
        }

        let amounts = [in0, in1, out0, out1, total_in, total_output];
        let mut values = vec![Val::ZERO; U128_TRACE_ROWS * U128_TRACE_WIDTH];
        for row_index in 0..U128_TRACE_ROWS {
            let row = &mut values[row_index * U128_TRACE_WIDTH..(row_index + 1) * U128_TRACE_WIDTH];
            for (group, amount) in amounts.iter().enumerate() {
                for (limb, value) in amount.iter().enumerate() {
                    row[u128_amount_column(group, limb)] = Val::from_u16(*value);
                }
            }
        }

        // Row 0: first selector and the two checked-addition carry chains.
        {
            let row = &mut values[..U128_TRACE_WIDTH];
            row[U128_FIRST] = Val::ONE;
            row[U128_CARRIES..U128_CARRIES + U128_AMOUNT_LIMBS + 1]
                .copy_from_slice(&carries_in);
            let out_start = u128_carry_column(1, 0);
            row[out_start..out_start + U128_AMOUNT_LIMBS + 1]
                .copy_from_slice(&carries_out);
        }

        // Rows 1..=6: one 128-bit range row per amount/total group.
        for (group, amount) in amounts.iter().enumerate() {
            let row_index = 1 + group;
            let row = &mut values[row_index * U128_TRACE_WIDTH..(row_index + 1) * U128_TRACE_WIDTH];
            row[U128_RANGE_SEL + group] = Val::ONE;
            for (limb, value) in amount.iter().enumerate() {
                row[U128_RANGE_LIMB + limb] = Val::from_u16(*value);
            }
            fill_range_bits(
                amount,
                &mut row[U128_RANGE_BITS..U128_RANGE_BITS + U128_RANGE_WIDTH],
            );
        }

        Ok(RowMajorMatrix::new(values, U128_TRACE_WIDTH))
    }
}

/// Honest AIR 11 fixture: `a = 3`, `b = 5`, public `c = 8`.
#[cfg(not(feature = "verify-only"))]
pub fn add_fixture() -> (Vec<u8>, Vec<u8>) {
    use rust_crypto_ffi::plonky3::application::encode_public_values;

    let mut witness = Vec::with_capacity(ADD_WITNESS_BYTES);
    witness.extend_from_slice(&3u64.to_le_bytes());
    witness.extend_from_slice(&5u64.to_le_bytes());
    assert_eq!(witness.len(), ADD_WITNESS_BYTES);
    let public = encode_public_values::<PlonkBn254Add>(&[Val::new(8)]).unwrap();
    (witness, public)
}

/// Honest AIR 12 fixture: `a = 3`, `b = 5`, public `c = 3 * 5 + 3 = 18`.
#[cfg(not(feature = "verify-only"))]
pub fn mul_add_fixture() -> (Vec<u8>, Vec<u8>) {
    use rust_crypto_ffi::plonky3::application::encode_public_values;

    let mut witness = Vec::with_capacity(MUL_ADD_WITNESS_BYTES);
    witness.extend_from_slice(&3u64.to_le_bytes());
    witness.extend_from_slice(&5u64.to_le_bytes());
    assert_eq!(witness.len(), MUL_ADD_WITNESS_BYTES);
    let public = encode_public_values::<PlonkBn254MulAdd>(&[Val::new(18)]).unwrap();
    (witness, public)
}

/// Honest AIR 13 fixture: `in0 = 7`, `in1 = 11`, `out0 = 5`, `out1 = 13`
/// and public totals `[18, 18]` (each as eight little-endian u16 limbs).
#[cfg(not(feature = "verify-only"))]
pub fn u128_fixture() -> (Vec<u8>, Vec<u8>) {
    use rust_crypto_ffi::plonky3::application::encode_public_values;
    use rust_crypto_ffi::plonky3::application_uint::to_limbs;

    let mut witness = Vec::with_capacity(U128_WITNESS_BYTES);
    for amount in [7u128, 11, 5, 13] {
        witness.extend_from_slice(&amount.to_le_bytes());
    }
    assert_eq!(witness.len(), U128_WITNESS_BYTES);
    let mut public_values = Vec::with_capacity(U128_PUBLIC_COUNT);
    for total in [18u128, 18] {
        for limb in to_limbs::<U128_AMOUNT_LIMBS>(total) {
            public_values.push(Val::new(limb));
        }
    }
    assert_eq!(public_values.len(), U128_PUBLIC_COUNT);
    let public =
        encode_public_values::<PlonkBn254U128>(&public_values).expect("honest public values");
    (witness, public)
}
