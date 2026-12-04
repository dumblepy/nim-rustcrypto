//! Independent Plonky3 AIR consumer with a **test-only** identity.
//!
//! This crate exists to prove that a completely new AIR can be implemented
//! without changing `rustcrypto-ffi/src`, without adding a fixed AIR id to the
//! library registry, and without a sample-specific Nim branch. The AIR id
//! `0x7000_0001` and revision `7` are test identities; they are not product
//! identifiers.
//!
//! Relation (two trace columns, two public fields, two witness fields):
//!
//! * trace row = `(x, y)`, repeated for every one of the 128 rows;
//! * public[0] = `x + y`;
//! * public[1] = `x * x + y`.
//!
//! The schema and counts deliberately differ from the existing example AIRs
//! (DepositLike / Spend / the square fixture).
//!
//! The crate uses only public `rust_crypto_ffi::plonky3` paths:
//! `application`, `config::Val`, `descriptor::*`, and `error::P3Error`.

use p3_air::{Air, AirBuilder, BaseAir, WindowAccess};
use rust_crypto_ffi::plonky3::{
    application::ApprovedAir,
    config::Val,
    descriptor::{AirDescriptor, AirLimits, AirShape, SchemaField, ValueEncoding},
};
#[cfg(not(feature = "verify-only"))]
use {
    p3_matrix::dense::RowMajorMatrix, rust_crypto_ffi::plonky3::application::ProverAir,
    rust_crypto_ffi::plonky3::error::P3Error,
};

/// Test-only AIR id. Not a product identity.
pub const AIR_ID: u32 = 0x7000_0001;
/// Test-only AIR revision. Independent of the application profile revision.
pub const AIR_REVISION: u32 = 7;
/// Padded trace height required by the current profile.
pub const TRACE_ROWS: u32 = 128;
/// Number of committed trace columns: `x` and `y`.
pub const TRACE_WIDTH: u32 = 2;
/// Number of public statement fields: `sum` and `square_plus`.
pub const PUBLIC_COUNT: u32 = 2;
/// Witness size in canonical bytes: two field elements.
pub const WITNESS_BYTES: u32 = 16;
/// Exact public envelope length: 62-byte header plus two fields.
pub const PUBLIC_BYTES: u32 = 62 + PUBLIC_COUNT * 8;

/// True only when the consumer's `verify-only` feature is disabled. The
/// library is expected to be built with `plonky3-verify-only` at the same time.
pub const PROVER_COMPILED: bool = !cfg!(feature = "verify-only");

/// Descriptor template. Kept as a `const` so external tests can derive a
/// distinct trusted descriptor without copying library source.
pub const FRESH_DESCRIPTOR_VALUE: AirDescriptor = AirDescriptor {
    air_id: AIR_ID,
    air_revision: AIR_REVISION,
    // Test-only, non-zero provenance digests. A real consumer derives these
    // from its own source/layout/dependency/context inputs.
    source_digest: [0x51; 32],
    layout_digest: [0x52; 32],
    dependency_digest: [0x53; 32],
    context_digest: [0x54; 32],
    public_schema: &[
        SchemaField {
            name: "sum",
            encoding: ValueEncoding::Field,
        },
        SchemaField {
            name: "square_plus",
            encoding: ValueEncoding::Field,
        },
    ],
    witness_schema: &[
        SchemaField {
            name: "x",
            encoding: ValueEncoding::Field,
        },
        SchemaField {
            name: "y",
            encoding: ValueEncoding::Field,
        },
    ],
    shape: AirShape {
        trace_rows: TRACE_ROWS,
        // 128 rows => log2(128) + 1 = 8.
        committed_degree_bits: 8,
        trace_width: TRACE_WIDTH,
        public_count: PUBLIC_COUNT,
        // Both constraints are at most quadratic.
        max_constraint_degree: 2,
        constraint_count_bound: 2,
        quotient_chunks: 4,
        next_row_columns: &[],
    },
    limits: AirLimits {
        witness_bytes: WITNESS_BYTES,
        public_bytes: PUBLIC_BYTES,
        max_proof_bytes: 1 << 19,
        max_decode_alloc_bytes: 1 << 20,
    },
};

/// The single trusted descriptor returned by [`FreshAir::descriptor`]. The
/// library caches registration metadata by the address of this static.
pub static FRESH_DESCRIPTOR: AirDescriptor = FRESH_DESCRIPTOR_VALUE;

/// The consumer-owned AIR type.
#[derive(Clone, Copy, Debug, Default)]
pub struct FreshAirType;

impl BaseAir<Val> for FreshAirType {
    fn width(&self) -> usize {
        TRACE_WIDTH as usize
    }

    fn num_public_values(&self) -> usize {
        PUBLIC_COUNT as usize
    }

    fn main_next_row_columns(&self) -> Vec<usize> {
        // The relation is row-local; no transition constraints are needed.
        Vec::new()
    }
}

impl<AB: AirBuilder<F = Val>> Air<AB> for FreshAirType {
    fn eval(&self, builder: &mut AB) {
        let main = builder.main();
        let row = main.current_slice();
        let x = row[0];
        let y = row[1];
        let sum = builder.public_values()[0];
        let square_plus = builder.public_values()[1];
        builder.assert_eq(x + y, sum);
        builder.assert_eq(x * x + y, square_plus);
    }
}

/// Marker type implementing the public consumer contract.
#[derive(Clone, Copy, Debug, Default)]
pub struct FreshAir;

impl ApprovedAir for FreshAir {
    type Air = FreshAirType;

    fn descriptor() -> &'static AirDescriptor {
        &FRESH_DESCRIPTOR
    }

    fn air() -> Self::Air {
        FreshAirType
    }
}

/// Witness layout used by the test prover: two canonical little-endian field
/// elements (`x`, `y`).
#[cfg(not(feature = "verify-only"))]
pub type FreshWitness = [u64; 2];

#[cfg(not(feature = "verify-only"))]
impl ProverAir for FreshAir {
    type Witness = FreshWitness;

    fn decode_witness(bytes: &[u8]) -> Result<Self::Witness, P3Error> {
        let payload: [u8; WITNESS_BYTES as usize] =
            bytes.try_into().map_err(|_| P3Error::InvalidLength)?;
        let x = u64::from_le_bytes(
            payload[0..8]
                .try_into()
                .map_err(|_| P3Error::InvalidLength)?,
        );
        let y = u64::from_le_bytes(
            payload[8..16]
                .try_into()
                .map_err(|_| P3Error::InvalidLength)?,
        );
        Ok([x, y])
    }

    fn build_trace(
        witness: &Self::Witness,
        _expected: &[Val],
    ) -> Result<RowMajorMatrix<Val>, P3Error> {
        let [x, y] = *witness;
        let mut values = Vec::with_capacity(TRACE_ROWS as usize * TRACE_WIDTH as usize);
        for _ in 0..TRACE_ROWS {
            values.push(Val::new(x));
            values.push(Val::new(y));
        }
        Ok(RowMajorMatrix::new(values, TRACE_WIDTH as usize))
    }
}

/// Consumer-owned C ABI exports (`rustcrypto_fresh_air_*`).
///
/// The module lives in this crate so a new AIR can expose a dedicated archive
/// without adding an AIR id to `rustcrypto-ffi`.
pub mod ffi;
