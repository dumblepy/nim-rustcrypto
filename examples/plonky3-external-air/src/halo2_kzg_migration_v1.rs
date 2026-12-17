//! K4 migration example: legacy Halo2 KZG/BN254 multi-instance fixture as a
//! Plonky3 external AIR.
//!
//! The removed legacy fixture (`tests/fixtures/halo2_kzg_bn254_v1.hex` and
//! `halo2_kzg_bn254_multi_v1.hex`) used:
//!
//! - two instance columns, each holding two public values:
//!   column 0 = `[1, 2]`, column 1 = `[2, 4]`;
//! - two advice columns with `advice0 = 1, 2, 3, ...` and
//!   `advice1 = 2, 4, 6, ...`;
//! - a current-row selector gate `advice1 = 2 * advice0` enabled on every row;
//! - copy constraints binding the first two rows of each advice column to the
//!   corresponding instance column values;
//! - a bounded range/lookup relation (the legacy range-lookup fixture family
//!   constrained values to 16-bit limbs; here the same relation is enforced
//!   in-AIR as an explicit 16-bit bit decomposition).
//!
//! This module re-expresses that same statement over the current application
//! profile (Goldilocks, HidingFRI) with a pinned [`AirDescriptor`]. No old
//! BN254 `Fr` bytes, params, verifying key, proof or public-instance wire is
//! reused or reinterpreted. The old `RCH2P1`/`RCH2V1`/`RCH2I1` artifacts are
//! rejected structurally by the new `RCP3PRF2`/`RCP3PUB2` envelope parser.
//!
//! ## Public schema
//!
//! The two logical instance columns are flattened in this fixed, documented
//! order:
//!
//! ```text
//! [instance0_value0, instance0_value1, instance1_value0, instance1_value1]
//! ```
//!
//! For the legacy multi-instance fixture that is `[1, 2, 2, 4]`.
//!
//! ## Trace layout (128 rows, 21 columns, deterministic)
//!
//! - column 0 (`advice0`): `start + row`, with `start = 1` for the fixture;
//! - column 1 (`advice1`): `2 * advice0` (or `advice1_start + 2 * row`);
//! - column 2 (`gate_sel`): current-row selector pinned to one on every row;
//! - columns 3 and 4 (`copy0_sel`, `copy1_sel`): one-hot row schedule for rows
//!   0 and 1;
//! - columns 5..=20: the 16 little-endian boolean bits of `advice0` on that
//!   row.
//!
//! The range relation is a real in-AIR constraint, not a witness decoder
//! precheck: every one of the 16 bit columns is constrained boolean and its
//! weighted sum must equal the `advice0` field cell. Because the accepted bit
//! strings are exactly those in `[0, 2^16)`, this is equivalent to membership
//! in the 16-bit lookup table used by the legacy range relation, without
//! needing a framework lookup argument. The first two rows of `advice0` and
//! `advice1` are copy-constrained to the four public values; hence the public
//! statement is also 16-bit range bounded.
//!
//! The witness schema carries the two private starting values
//! `advice0_start` and `advice1_start` as canonical little-endian Goldilocks
//! field elements. `build_trace` computes all 128 rows deterministically and
//! rejects a witness or public input that does not match the relation.
//!
//! This is an experimental migration example and does not change the security
//! status of the application profile or of any legacy KZG artifact.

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
        application::ProverAir, error::P3Error, profile::decode_field_elem,
    },
};

use crate::{DEPENDENCY_DIGEST, SOURCE_DIGEST};

/// Example AIR identity. Existing example AIRs use ids 1, 3, 4, 5, 6, 8 and
/// 9 (plus local test-only ids); id 10 / revision 1 is reserved for this
/// migration example and does not collide with any registered AIR.
pub const AIR_ID: u32 = 10;
pub const AIR_REVISION: u32 = 1;

/// Fixed trace height required by the HidingFRI application profile floor.
pub const TRACE_ROWS: usize = 128;

/// Number of flattened public fields: two instance columns x two values.
pub const PUBLIC_COUNT: usize = 4;

/// 16-bit limb width used by the explicit range decomposition.
pub const RANGE_BITS: usize = 16;

// Deterministic column layout.
const ADVICE0: usize = 0;
const ADVICE1: usize = 1;
const GATE_SEL: usize = 2;
const COPY0_SEL: usize = 3;
const COPY1_SEL: usize = 4;
const RANGE_BITS_COL: usize = 5;

/// Total trace width.
pub const TRACE_WIDTH: usize = RANGE_BITS_COL + RANGE_BITS;

/// Absolute advice column positions and selector/range columns exposed for
/// package-level AIR negative tests.
pub const ADVICE0_COLUMN: usize = ADVICE0;
pub const ADVICE1_COLUMN: usize = ADVICE1;
pub const GATE_SELECTOR_COLUMN: usize = GATE_SEL;
pub const COPY0_SELECTOR_COLUMN: usize = COPY0_SEL;
pub const COPY1_SELECTOR_COLUMN: usize = COPY1_SEL;
pub const RANGE_BITS_COLUMN: usize = RANGE_BITS_COL;

/// Public field indices in the documented flattened order.
pub const PUBLIC_INSTANCE0_VALUE0: usize = 0;
pub const PUBLIC_INSTANCE0_VALUE1: usize = 1;
pub const PUBLIC_INSTANCE1_VALUE0: usize = 2;
pub const PUBLIC_INSTANCE1_VALUE1: usize = 3;

/// Witness length: two canonical little-endian Goldilocks field elements.
pub const WITNESS_BYTES: usize = 16;

/// Witness byte offsets.
pub const WITNESS_ADVICE0_START: usize = 0;
pub const WITNESS_ADVICE1_START: usize = 8;

/// Largest starting value such that all 128 rows remain in `[0, 2^16)`.
#[cfg(not(feature = "verify-only"))]
const MAX_ADVICE0_START: u64 = 0xffff - (TRACE_ROWS as u64 - 1);

static NEXT_ROW_COLUMNS: [u32; 2] = [COPY0_SEL as u32, COPY1_SEL as u32];

const fn schema(name: &'static str, encoding: ValueEncoding) -> SchemaField {
    SchemaField { name, encoding }
}

use ValueEncoding::Field;

static DESCRIPTOR: AirDescriptor = AirDescriptor {
    air_id: AIR_ID,
    air_revision: AIR_REVISION,
    source_digest: SOURCE_DIGEST,
    layout_digest: *b"p3-halo2-kzg-mig-layout-v1-00001",
    dependency_digest: DEPENDENCY_DIGEST,
    context_digest: *b"rustcrypto-p3-halo2-kzg-mig-v1-0",
    public_schema: &[
        schema("instance0_value0", Field),
        schema("instance0_value1", Field),
        schema("instance1_value0", Field),
        schema("instance1_value1", Field),
    ],
    witness_schema: &[
        schema("advice0_start", Field),
        schema("advice1_start", Field),
    ],
    shape: AirShape {
        trace_rows: TRACE_ROWS as u32,
        committed_degree_bits: 8,
        trace_width: TRACE_WIDTH as u32,
        public_count: PUBLIC_COUNT as u32,
        // Boolean selector/bit constraints, selector-gated copy constraints
        // and the current-row gate have exact symbolic degree 2.
        max_constraint_degree: 2,
        constraint_count_bound: 64,
        quotient_chunks: 4,
        next_row_columns: &NEXT_ROW_COLUMNS,
    },
    limits: AirLimits {
        witness_bytes: WITNESS_BYTES as u32,
        public_bytes: 62 + PUBLIC_COUNT as u32 * 8,
        max_proof_bytes: 1 << 20,
        max_decode_alloc_bytes: 2 << 20,
    },
};

pub struct Halo2KzgMigrationV1;
pub struct Halo2KzgMigrationV1Air;

impl ApprovedAir for Halo2KzgMigrationV1 {
    type Air = Halo2KzgMigrationV1Air;

    fn descriptor() -> &'static AirDescriptor {
        &DESCRIPTOR
    }

    fn air() -> Self::Air {
        Halo2KzgMigrationV1Air
    }
}

impl BaseAir<Val> for Halo2KzgMigrationV1Air {
    fn width(&self) -> usize {
        TRACE_WIDTH
    }

    fn num_public_values(&self) -> usize {
        PUBLIC_COUNT
    }

    fn main_next_row_columns(&self) -> Vec<usize> {
        NEXT_ROW_COLUMNS.iter().map(|&column| column as usize).collect()
    }
}

impl<AB: AirBuilder<F = Val>> Air<AB> for Halo2KzgMigrationV1Air {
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
        let zero = AB::Expr::ZERO;

        // ---- selector columns -------------------------------------------------
        builder.assert_bool(expr[GATE_SEL].clone());
        builder.assert_bool(expr[COPY0_SEL].clone());
        builder.assert_bool(expr[COPY1_SEL].clone());

        // The legacy gate was enabled on every constrained row. Pin the
        // current-row selector to one so it cannot be switched off.
        builder.assert_eq(expr[GATE_SEL].clone(), one.clone());

        // Copy selector schedule: COPY0=1 only on row 0, COPY1=1 only on row 1.
        builder
            .when_first_row()
            .assert_eq(expr[COPY0_SEL].clone(), one.clone());
        builder.when_first_row().assert_eq(expr[COPY1_SEL].clone(), zero);
        builder
            .when_transition()
            .assert_eq(next[COPY1_SEL].into(), expr[COPY0_SEL].clone());
        builder
            .when_transition()
            .assert_zero(next[COPY0_SEL].into());

        // ---- copy constraints to the flattened multi-instance public schema --
        // row 0: advice0 = instance0_value0, advice1 = instance1_value0
        // row 1: advice0 = instance0_value1, advice1 = instance1_value1
        builder
            .when(expr[COPY0_SEL].clone())
            .assert_eq(row[ADVICE0], public[PUBLIC_INSTANCE0_VALUE0].clone());
        builder
            .when(expr[COPY0_SEL].clone())
            .assert_eq(row[ADVICE1], public[PUBLIC_INSTANCE1_VALUE0].clone());
        builder
            .when(expr[COPY1_SEL].clone())
            .assert_eq(row[ADVICE0], public[PUBLIC_INSTANCE0_VALUE1].clone());
        builder
            .when(expr[COPY1_SEL].clone())
            .assert_eq(row[ADVICE1], public[PUBLIC_INSTANCE1_VALUE1].clone());

        // ---- current-row selector gate: advice1 = 2 * advice0 -----------------
        let advice0: AB::Expr = row[ADVICE0].into();
        let advice1: AB::Expr = row[ADVICE1].into();
        builder.assert_zero(
            expr[GATE_SEL].clone() * (advice1 - advice0.clone() - advice0.clone()),
        );

        // ---- explicit 16-bit range decomposition -----------------------------
        // Every row's advice0 cell is recomposed from 16 boolean bit columns.
        // This enforces advice0 in [0, 2^16), the explicit equivalent of a
        // 16-bit range lookup, and covers the public values via the copy
        // constraints on rows 0 and 1.
        let bits: Vec<AB::Expr> =
            expr[RANGE_BITS_COL..RANGE_BITS_COL + RANGE_BITS].to_vec();
        assert_range_16(builder, &[advice0], &bits);
    }
}

/// Build a canonical witness for explicit private starting values.
///
/// The honest fixture uses `advice0_start = 1`, `advice1_start = 2`.
#[cfg(not(feature = "verify-only"))]
pub fn witness_for(advice0_start: u64, advice1_start: u64) -> Vec<u8> {
    let mut witness = Vec::with_capacity(WITNESS_BYTES);
    witness.extend_from_slice(&advice0_start.to_le_bytes());
    witness.extend_from_slice(&advice1_start.to_le_bytes());
    assert_eq!(witness.len(), WITNESS_BYTES);
    witness
}

/// Deterministic honest fixture: public values `[1, 2, 2, 4]` (legacy
/// multi-instance fixture values) and private starting values `(1, 2)`.
#[cfg(not(feature = "verify-only"))]
pub fn fixture() -> (Vec<u8>, Vec<u8>) {
    use rust_crypto_ffi::plonky3::application::encode_public_values;

    let witness = witness_for(1, 2);
    let public = encode_public_values::<Halo2KzgMigrationV1>(&[
        Val::new(1),
        Val::new(2),
        Val::new(2),
        Val::new(4),
    ])
    .expect("fixed public values fit the descriptor");
    (witness, public)
}

#[cfg(not(feature = "verify-only"))]
impl ProverAir for Halo2KzgMigrationV1 {
    type Witness = Vec<u8>;

    fn decode_witness(bytes: &[u8]) -> Result<Self::Witness, P3Error> {
        if bytes.len() != WITNESS_BYTES {
            return Err(P3Error::InvalidLength);
        }
        for chunk in bytes.chunks_exact(8) {
            if decode_field_elem(chunk).is_none() {
                return Err(P3Error::InvalidWitness);
            }
        }
        Ok(bytes.to_vec())
    }

    fn build_trace(
        witness: &Self::Witness,
        expected: &[Val],
    ) -> Result<RowMajorMatrix<Val>, P3Error> {
        if witness.len() != WITNESS_BYTES {
            return Err(P3Error::InvalidLength);
        }
        if expected.len() != PUBLIC_COUNT {
            return Err(P3Error::InvalidPublicValues);
        }
        let advice0_start =
            decode_field_elem(&witness[0..8]).ok_or(P3Error::InvalidWitness)?;
        let advice1_start =
            decode_field_elem(&witness[8..16]).ok_or(P3Error::InvalidWitness)?;

        // The private starting values must satisfy the gate at row 0.
        if advice1_start != advice0_start + advice0_start {
            return Err(P3Error::InvalidWitness);
        }

        let start = advice0_start.as_canonical_u64();
        // All 128 rows must fit in the 16-bit advice0 range; the adder chain
        // below is deterministic and never wraps.
        if start > MAX_ADVICE0_START {
            return Err(P3Error::InvalidWitness);
        }

        // Row 0 and row 1 must match the flattened public schema exactly:
        // [advice0(0), advice0(1), advice1(0), advice1(1)].
        let expected_start = Val::new(start);
        let expected_second = Val::new(start + 1);
        let expected_twice_start = Val::new(2 * start);
        let expected_twice_second = Val::new(2 * (start + 1));
        if expected[PUBLIC_INSTANCE0_VALUE0] != expected_start
            || expected[PUBLIC_INSTANCE0_VALUE1] != expected_second
            || expected[PUBLIC_INSTANCE1_VALUE0] != expected_twice_start
            || expected[PUBLIC_INSTANCE1_VALUE1] != expected_twice_second
        {
            return Err(P3Error::InvalidWitness);
        }

        let start1 = advice1_start.as_canonical_u64();
        let mut values = vec![Val::ZERO; TRACE_ROWS * TRACE_WIDTH];
        for row_index in 0..TRACE_ROWS {
            let row = &mut values[row_index * TRACE_WIDTH..(row_index + 1) * TRACE_WIDTH];
            let advice0 = start + row_index as u64;
            let advice1 = start1 + 2 * row_index as u64;
            row[ADVICE0] = Val::new(advice0);
            row[ADVICE1] = Val::new(advice1);
            row[GATE_SEL] = Val::ONE;
            row[COPY0_SEL] = Val::from_bool(row_index == 0);
            row[COPY1_SEL] = Val::from_bool(row_index == 1);
            for bit in 0..RANGE_BITS {
                row[RANGE_BITS_COL + bit] = Val::new((advice0 >> bit) & 1);
            }
        }
        Ok(RowMajorMatrix::new(values, TRACE_WIDTH))
    }
}
