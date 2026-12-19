//! Synthetic cubic statement `y = x^3 + x + 5` over the Plonky3 example field.
//!
//! This is the smallest end-to-end demonstration of the R1CS -> external AIR
//! migration described in `docs/engineering/groth16-to-plonky3-migration.md`.
//! The statement has one private witness (`input`) and one public value
//! (`output`). The Groth16/BLS12-381 circuit built for the same equation in
//! `groth16_circuit.rs` cannot be reused directly: the AIR proves the equation
//! over the Goldilocks base field, not over BLS12-381 `Fr`. The consumer therefore
//! re-derives the statement, the wire identity and the descriptor digest.
//!
//! The relation is intentionally evaluated on every trace row with a constant
//! witness so the fixture exercises a degree-3 constraint, not an accumulator or
//! a selector schedule. Fixed rows keep the shape pinned and cheap to test.

use p3_air::{Air, AirBuilder, BaseAir, WindowAccess};
use rust_crypto_ffi::plonky3::{
    application::ApprovedAir,
    config::Val,
    descriptor::{AirDescriptor, AirLimits, AirShape, SchemaField, ValueEncoding},
};

#[cfg(not(feature = "verify-only"))]
use {
    p3_matrix::dense::RowMajorMatrix,
    rust_crypto_ffi::plonky3::{application::ProverAir, error::P3Error},
};

use crate::{DEPENDENCY_DIGEST, SOURCE_DIGEST};

/// Fixed example registry identity. AIR ids 1, 3 and 4 are already used by the
/// Square, DepositLike and Spend fixtures; id 5 is reserved for this statement.
pub const AIR_ID: u32 = 5;
pub const AIR_REVISION: u32 = 1;

const ROWS: usize = 128;
const WIDTH: usize = 1;
const PUBLIC_COUNT: usize = 1;
const INPUT: usize = 0;
const PUBLIC_OUTPUT: usize = 0;
const WITNESS_BYTES: usize = 8;
const COEFFICIENT: u64 = 5;

static DESCRIPTOR: AirDescriptor = AirDescriptor {
    air_id: AIR_ID,
    air_revision: AIR_REVISION,
    source_digest: SOURCE_DIGEST,
    layout_digest: *b"p3-cubic:y=x^3+x+5;layout:rev1.0",
    dependency_digest: DEPENDENCY_DIGEST,
    context_digest: *b"rustcrypto-p3-external-example01",
    public_schema: &[SchemaField {
        name: "output",
        encoding: ValueEncoding::Field,
    }],
    witness_schema: &[SchemaField {
        name: "input",
        encoding: ValueEncoding::Field,
    }],
    shape: AirShape {
        trace_rows: ROWS as u32,
        committed_degree_bits: 8,
        trace_width: WIDTH as u32,
        public_count: PUBLIC_COUNT as u32,
        // `x * x * x + x + 5 - y` has total degree 3. The engine requires the
        // descriptor value to match the symbolic degree exactly, and derives
        // `quotient_chunks = 2 * next_power_of_two(3) = 8`.
        max_constraint_degree: 3,
        constraint_count_bound: 1,
        quotient_chunks: 8,
        next_row_columns: &[],
    },
    limits: AirLimits {
        witness_bytes: WITNESS_BYTES as u32,
        public_bytes: 62 + PUBLIC_COUNT as u32 * 8,
        max_proof_bytes: 1 << 19,
        max_decode_alloc_bytes: 1 << 20,
    },
};

pub struct Cubic;
pub struct CubicAir;

impl BaseAir<Val> for CubicAir {
    fn width(&self) -> usize {
        WIDTH
    }

    fn num_public_values(&self) -> usize {
        PUBLIC_COUNT
    }

    fn main_next_row_columns(&self) -> Vec<usize> {
        Vec::new()
    }
}

impl<AB: AirBuilder<F = Val>> Air<AB> for CubicAir {
    fn eval(&self, builder: &mut AB) {
        let x: AB::Expr = builder.main().current_slice()[INPUT].into();
        let output: AB::Expr = builder.public_values()[PUBLIC_OUTPUT].into();
        // `y = x^3 + x + 5`. Written monolithically so the symbolic degree is
        // exactly 3 and the descriptor's `max_constraint_degree` is truthful.
        builder.assert_eq(
            x.clone() * x.clone() * x.clone() + x + Val::new(COEFFICIENT),
            output,
        );
    }
}

impl ApprovedAir for Cubic {
    type Air = CubicAir;

    fn descriptor() -> &'static AirDescriptor {
        &DESCRIPTOR
    }

    fn air() -> Self::Air {
        CubicAir
    }
}

#[cfg(not(feature = "verify-only"))]
impl ProverAir for Cubic {
    type Witness = u64;

    fn decode_witness(bytes: &[u8]) -> Result<Self::Witness, P3Error> {
        bytes
            .try_into()
            .map(u64::from_le_bytes)
            .map_err(|_| P3Error::InvalidLength)
    }

    fn build_trace(
        witness: &Self::Witness,
        expected: &[Val],
    ) -> Result<RowMajorMatrix<Val>, P3Error> {
        if expected.len() != PUBLIC_COUNT {
            return Err(P3Error::InvalidPublicValues);
        }
        Ok(RowMajorMatrix::new(
            vec![Val::new(*witness); ROWS * WIDTH],
            WIDTH,
        ))
    }
}

/// Deterministic public demonstration inputs: `x = 3` and `y = 35`.
///
/// Proof randomness still comes from the normal system CSPRNG; only the
/// statement values are fixed here.
#[cfg(not(feature = "verify-only"))]
pub fn fixture() -> ([u8; WITNESS_BYTES], [Val; PUBLIC_COUNT]) {
    (3u64.to_le_bytes(), [Val::new(35)])
}

#[cfg(all(test, not(feature = "verify-only")))]
mod tests {
    use super::*;
    use p3_air::check_all_constraints;
    use p3_field::PrimeField64;
    use p3_matrix::Matrix;
    use rust_crypto_ffi::plonky3::{application, descriptor::APPLICATION_HEADER_BYTES};

    fn encoded_output(output: u64) -> Vec<u8> {
        application::encode_public_values::<Cubic>(&[Val::new(output)]).unwrap()
    }

    #[test]
    fn cubic_fixture_proves_and_verifies() {
        let (witness, public) = fixture();
        assert_eq!(public, [Val::new(35)]);
        assert_eq!(
            Val::new(3) * Val::new(3) * Val::new(3) + Val::new(3) + Val::new(COEFFICIENT),
            Val::new(35)
        );

        let x = Cubic::decode_witness(&witness).unwrap();
        let trace = Cubic::build_trace(&x, &public).unwrap();
        assert_eq!(trace.height(), ROWS);
        assert_eq!(trace.width(), WIDTH);
        assert!(check_all_constraints(&CubicAir, &trace, &public, Some(1)).is_ok());

        let expected = application::encode_public_values::<Cubic>(&public).unwrap();
        assert_eq!(&expected[..8], b"RCP3PUB2");
        assert_eq!(&expected[APPLICATION_HEADER_BYTES..], &35u64.to_le_bytes());
        let proof = application::prove::<Cubic>(&witness, &expected).unwrap();
        assert!(proof.len() <= DESCRIPTOR.limits.max_proof_bytes as usize);
        application::validate_proof::<Cubic>(&proof).unwrap();
        application::verify::<Cubic>(&proof, &expected).unwrap();
    }

    #[test]
    fn wrong_public_output_is_rejected() {
        let (witness, public) = fixture();
        let expected = application::encode_public_values::<Cubic>(&public).unwrap();
        let proof = application::prove::<Cubic>(&witness, &expected).unwrap();

        for output in [0u64, 34, 36] {
            let wrong = encoded_output(output);
            assert_eq!(
                application::prove::<Cubic>(&witness, &wrong),
                Err(P3Error::InvalidWitness),
                "x = 3 must not satisfy y = {output}"
            );
            assert_eq!(
                application::verify::<Cubic>(&proof, &wrong),
                Err(P3Error::VerificationFailed),
                "proof must not verify a different public output y = {output}"
            );
        }

        // A non-canonical field encoding is a public-value error, not a
        // cryptographic mismatch.
        let mut noncanonical = expected.clone();
        noncanonical[APPLICATION_HEADER_BYTES..APPLICATION_HEADER_BYTES + 8]
            .copy_from_slice(&Val::ORDER_U64.to_le_bytes());
        assert_eq!(
            application::verify::<Cubic>(&proof, &noncanonical),
            Err(P3Error::InvalidPublicValues)
        );
    }

    #[test]
    fn witness_tamper_and_unsatisfied_trace_are_rejected() {
        let expected = encoded_output(35);

        // 4^3 + 4 + 5 = 73, so x = 4 does not satisfy y = 35.
        assert_eq!(
            application::prove::<Cubic>(&4u64.to_le_bytes(), &expected),
            Err(P3Error::InvalidWitness)
        );
        // Truncated witness.
        assert_eq!(
            application::prove::<Cubic>(&3u32.to_le_bytes(), &expected),
            Err(P3Error::InvalidLength)
        );
        // Field-encoded witness bytes at or above the Goldilocks modulus are
        // rejected before the trace is built.
        assert_eq!(
            application::prove::<Cubic>(&Val::ORDER_U64.to_le_bytes(), &expected),
            Err(P3Error::InvalidWitness)
        );

        // Even with a structurally valid trace, changing any row breaks the
        // cubic relation on that row.
        let x = Cubic::decode_witness(&3u64.to_le_bytes()).unwrap();
        let public = [Val::new(35)];
        let trace = Cubic::build_trace(&x, &public).unwrap();
        assert!(check_all_constraints(&CubicAir, &trace, &public, Some(1)).is_ok());

        for row in [0usize, ROWS / 2, ROWS - 1] {
            let mut invalid = trace.clone();
            invalid.values[row * WIDTH + INPUT] = Val::new(4);
            assert!(
                !check_all_constraints(&CubicAir, &invalid, &public, Some(1)).is_ok(),
                "tampered row {row} was accepted"
            );
        }
    }

    #[test]
    fn descriptor_is_unique_and_pinned_to_the_cubic_statement() {
        assert!(DESCRIPTOR.validate().is_ok());
        let key = DESCRIPTOR.key().unwrap();
        assert_eq!((key.air_id, key.air_revision), (AIR_ID, AIR_REVISION));
        assert_eq!(DESCRIPTOR.shape.public_count, PUBLIC_COUNT as u32);
        assert_eq!(DESCRIPTOR.shape.trace_width, WIDTH as u32);
        assert_eq!(DESCRIPTOR.shape.trace_rows, ROWS as u32);
        assert_eq!(DESCRIPTOR.shape.max_constraint_degree, 3);

        // No collision with the other registered example AIRs.
        for other in [
            crate::Square::descriptor(),
            crate::deposit::DepositLike::descriptor(),
            crate::spend::Spend::descriptor(),
        ] {
            assert_ne!(
                (DESCRIPTOR.air_id, DESCRIPTOR.air_revision),
                (other.air_id, other.air_revision)
            );
            assert_ne!(DESCRIPTOR.layout_digest, other.layout_digest);
            assert_ne!(DESCRIPTOR.digest().unwrap(), other.digest().unwrap());
        }

        // A mutated shape no longer validates, so a wire identity cannot claim
        // this relation with a different public count.
        let mut invalid = DESCRIPTOR;
        invalid.shape.public_count = 2;
        assert_eq!(
            invalid.validate(),
            Err(rust_crypto_ffi::plonky3::descriptor::DescriptorError::Schema)
        );
        let mut invalid = DESCRIPTOR;
        invalid.limits.public_bytes += 8;
        assert_eq!(
            invalid.validate(),
            Err(rust_crypto_ffi::plonky3::descriptor::DescriptorError::Limits)
        );
    }
}
