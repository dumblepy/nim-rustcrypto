//! External registration smoke fixture with one private field element.
//!
//! The public value is the square of that element. This fixture exercises an
//! external crate's typed adapter; its relation is intended for testing.

use p3_air::{Air, AirBuilder, BaseAir, WindowAccess};
use rust_crypto_ffi::plonky3::{
    application::ApprovedAir,
    config::Val,
    descriptor::{AirDescriptor, AirLimits, AirShape, SchemaField, ValueEncoding},
};

include!(concat!(env!("OUT_DIR"), "/manifest_inputs.rs"));

pub mod cubic;
pub mod deposit;
pub mod deposit_v2;
pub mod ffi;
pub mod halo2_kzg_migration;
pub mod halo2_kzg_migration_v1;
pub mod merkle_pair;
pub mod plonk_bn254_migration;
pub mod prf_unit;
pub mod spend;
pub mod spend_u128;
pub mod spend_u128_prf;
pub mod spend_v2;

const ROWS: u32 = 128;

/// Consumer-owned binary Merkle statement depth. The library exposes a
/// depth-parameterized core; it does not impose this example's shape.
pub const MERKLE_DEPTH: usize = 32;

static SQUARE_DESCRIPTOR: AirDescriptor = AirDescriptor {
    air_id: 1,
    air_revision: 1,
    source_digest: SOURCE_DIGEST,
    layout_digest: *b"square:secret^2=public;layout:v1",
    dependency_digest: DEPENDENCY_DIGEST,
    context_digest: *b"rustcrypto-p3-external-example01",
    public_schema: &[SchemaField {
        name: "square",
        encoding: ValueEncoding::Field,
    }],
    witness_schema: &[SchemaField {
        name: "root",
        encoding: ValueEncoding::Field,
    }],
    shape: AirShape {
        trace_rows: ROWS,
        committed_degree_bits: 8,
        trace_width: 1,
        public_count: 1,
        max_constraint_degree: 2,
        constraint_count_bound: 1,
        quotient_chunks: 4,
        next_row_columns: &[],
    },
    limits: AirLimits {
        witness_bytes: 8,
        public_bytes: 70,
        max_proof_bytes: 1 << 19,
        max_decode_alloc_bytes: 1 << 20,
    },
};

pub struct Square;
pub struct SquareAir;

impl BaseAir<Val> for SquareAir {
    fn width(&self) -> usize {
        1
    }
    fn num_public_values(&self) -> usize {
        1
    }
    fn main_next_row_columns(&self) -> Vec<usize> {
        Vec::new()
    }
}

impl<AB: AirBuilder<F = Val>> Air<AB> for SquareAir {
    fn eval(&self, builder: &mut AB) {
        let root = builder.main().current_slice()[0];
        let expected = builder.public_values()[0];
        builder.assert_eq(root * root, expected);
    }
}

impl ApprovedAir for Square {
    type Air = SquareAir;
    fn descriptor() -> &'static AirDescriptor {
        &SQUARE_DESCRIPTOR
    }
    fn air() -> Self::Air {
        SquareAir
    }
}

#[cfg(not(feature = "verify-only"))]
impl rust_crypto_ffi::plonky3::application::ProverAir for Square {
    type Witness = u64;

    fn decode_witness(bytes: &[u8]) -> Result<u64, rust_crypto_ffi::plonky3::error::P3Error> {
        use rust_crypto_ffi::plonky3::error::P3Error;
        bytes
            .try_into()
            .map(u64::from_le_bytes)
            .map_err(|_| P3Error::InvalidLength)
    }

    fn build_trace(
        witness: &u64,
        _: &[Val],
    ) -> Result<p3_matrix::dense::RowMajorMatrix<Val>, rust_crypto_ffi::plonky3::error::P3Error>
    {
        Ok(p3_matrix::dense::RowMajorMatrix::new(
            vec![Val::new(*witness); ROWS as usize],
            1,
        ))
    }
}

#[cfg(all(test, not(feature = "verify-only")))]
mod tests {
    use super::*;
    use rust_crypto_ffi::plonky3::{application, error::P3Error};

    struct OtherSquare;
    static OTHER_DESCRIPTOR: AirDescriptor = AirDescriptor {
        air_id: 2,
        ..SQUARE_DESCRIPTOR
    };
    impl ApprovedAir for OtherSquare {
        type Air = SquareAir;
        fn descriptor() -> &'static AirDescriptor {
            &OTHER_DESCRIPTOR
        }
        fn air() -> SquareAir {
            SquareAir
        }
    }

    #[test]
    fn external_statement_is_bound_to_its_identity_and_expected_values() {
        let expected = application::encode_public_values::<Square>(&[Val::new(49)]).unwrap();
        let wrong = application::encode_public_values::<Square>(&[Val::new(50)]).unwrap();
        let other = application::encode_public_values::<OtherSquare>(&[Val::new(49)]).unwrap();
        assert_eq!(
            application::prove::<Square>(&7u64.to_le_bytes(), &wrong),
            Err(P3Error::InvalidWitness)
        );
        let proof = application::prove::<Square>(&7u64.to_le_bytes(), &expected).unwrap();
        application::validate_proof::<Square>(&proof).unwrap();
        application::verify::<Square>(&proof, &expected).unwrap();
        assert_eq!(
            application::verify::<Square>(&proof, &wrong),
            Err(P3Error::VerificationFailed)
        );
        assert_eq!(
            application::verify::<OtherSquare>(&proof, &other),
            Err(P3Error::InvalidParameter)
        );

        let mut relabeled = proof;
        relabeled[18..22].copy_from_slice(&OTHER_DESCRIPTOR.air_id.to_le_bytes());
        relabeled[26..58].copy_from_slice(&OTHER_DESCRIPTOR.digest().unwrap());
        application::validate_proof::<OtherSquare>(&relabeled).unwrap();
        assert_eq!(
            application::verify::<OtherSquare>(&relabeled, &other),
            Err(P3Error::VerificationFailed),
        );
    }
}
