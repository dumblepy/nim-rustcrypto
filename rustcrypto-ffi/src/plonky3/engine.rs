//! Shared typed proof engine.
//!
//! This module is the single registration / constraint / security / prove /
//! verify core used by both the fixed v1 registry and the descriptor-based
//! application engine. Frontends keep their own envelope and statement
//! decoding; the cryptographic engine is not duplicated.
//!
//! `register` derives a trusted [`Registration`] from an AIR and a set of
//! compile-time limits. `prove_body` and `verify_body` are the only places
//! that call the upstream uni-STARK prover/verifier and the bounded body
//! codec, so both frontends necessarily share the same cryptographic path.

use p3_air::{
    Air, BaseAir, BaseEntry, BaseLeaf, SymbolicAirBuilder, SymbolicExpr, SymbolicExpression,
    get_symbolic_constraints,
};
use p3_security::{fri::FriRegime, grinding::GrindingSites};
use p3_uni_stark::{
    AirLayout, OpeningShape, ProvenSecurity, StarkSecurityParams, VerifierConstraintFolder,
    num_batched_openings,
};

#[cfg(not(feature = "plonky3-verify-only"))]
use {
    p3_air::{DebugConstraintBuilder, check_all_constraints},
    p3_matrix::{Matrix, dense::RowMajorMatrix},
    p3_uni_stark::QuotientAir,
};

#[cfg(not(feature = "plonky3-verify-only"))]
use super::codec::encode_body;
use super::codec::{ProofShape, decode_body};
use super::config::{Plonky3Config, Val};
use super::error::P3Error;
use super::profile::*;

/// Trusted metadata derived from an approved AIR.
///
/// Every field is computed by [`register`] from a compile-time AIR and the
/// frontend's trusted limits. No proof, witness or public input can influence
/// these values.
#[derive(Clone, Debug)]
pub struct Registration {
    /// Shape the bounded body decoder uses for this AIR.
    pub proof_shape: ProofShape,
    /// Number of base constraints produced by symbolic evaluation.
    pub constraint_count: usize,
    /// Maximum symbolic constraint degree.
    pub max_constraint_degree: usize,
    /// Number of quotient chunks committed under the pinned hiding profile.
    pub quotient_chunks: usize,
    /// Upstream proven security report for the derived shape.
    pub security_bits: usize,
    /// Main trace width.
    pub main_width: usize,
    /// Whether the AIR reads the next row.
    pub trace_next: bool,
    /// Declared next-row columns.
    pub next_row_columns: Vec<usize>,
}

/// Compile-time expectations and security floors for [`register`].
///
/// The two frontends pin different legacy policies while sharing the same
/// checks. The application descriptor engine forbids periodic columns and uses
/// its historical 127-bit experimental floor (with a 319-bit modulus cap). The
/// legacy fixed registry allows the periodic selector columns baked into its
/// hash AIRs and keeps the 128-bit floor (with a 320-bit modulus cap).
#[derive(Clone, Copy, Debug)]
pub struct RegistrationLimits<'a> {
    pub trace_rows: usize,
    pub degree_bits: usize,
    pub trace_width: usize,
    pub public_count: usize,
    pub max_constraint_degree: usize,
    pub constraint_count_bound: usize,
    pub quotient_chunks: usize,
    pub next_row_columns: &'a [usize],
    /// Number of periodic columns the AIR may declare. Zero means the AIR must
    /// not use periodic columns at all.
    pub periodic_columns: usize,
    pub max_decode_alloc_bytes: usize,
    /// Modulus bit length used by the upstream security report.
    pub modulus_bits: usize,
    /// Commitment collision cap used by the upstream security report.
    pub collision_resistance: usize,
    /// Proven-security floor checked against the upstream report.
    pub min_security_bits: usize,
}

/// Validate an AIR against trusted limits and derive a [`Registration`].
///
/// This performs every registration-time check formerly split between the
/// descriptor application engine and the legacy registry: layout, rotations,
/// preprocessed/periodic/boolean/boundary policy, symbolic constraint count and
/// degree, quotient chunk derivation, public/next-row reference usage, and the
/// upstream proven-security report.
pub fn register<A>(air: &A, limits: RegistrationLimits<'_>) -> Result<Registration, P3Error>
where
    A: BaseAir<Val> + Air<SymbolicAirBuilder<Val>>,
{
    let layout = AirLayout::from_air(air);
    let next = air.main_next_row_columns();
    let trace_next = !next.is_empty();
    let rows = limits.trace_rows;
    let degree_bits = limits.degree_bits;
    if !rows.is_power_of_two()
        || !(MIN_TRACE_ROWS..=MAX_TRACE_ROWS).contains(&rows)
        || degree_bits != rows.ilog2() as usize + 1
        || layout.main_width != limits.trace_width
        || layout.num_public_values != limits.public_count
        || layout.preprocessed_width != 0
        || air.preprocessed_trace().is_some()
        || air.num_periodic_columns() != limits.periodic_columns
        || air.periodic_columns().len() != limits.periodic_columns
        || air.assumes_boolean_trace()
        || !air.public_boundary_io().is_empty()
        || !next
            .iter()
            .copied()
            .eq(limits.next_row_columns.iter().copied())
        || rows < 2 * (FRI_NUM_QUERIES + CHALLENGE_DEGREE * (1 + usize::from(trace_next)))
    {
        return Err(P3Error::InvalidParameter);
    }

    let constraints = get_symbolic_constraints(air, layout);
    let count = constraints.len();
    let degree = constraints
        .iter()
        .map(SymbolicExpr::degree_multiple)
        .max()
        .unwrap_or(0);
    let chunk_degree = degree.max(air.max_constraint_degree().unwrap_or(0));
    if count == 0
        || count > limits.constraint_count_bound
        || degree != limits.max_constraint_degree
        || chunk_degree > 1 << FRI_LOG_BLOWUP
        || air.num_constraints().is_some_and(|hint| hint != count)
    {
        return Err(P3Error::InvalidParameter);
    }
    let quotient_chunks = chunk_degree.max(1).next_power_of_two() * 2;
    if quotient_chunks != limits.quotient_chunks {
        return Err(P3Error::InvalidParameter);
    }

    // This detects missing references. Algebraic binding still needs review of
    // the constraints, including selector schedules and cancellations.
    let mut public_used = vec![false; layout.num_public_values];
    let mut next_used = vec![false; layout.main_width];
    for constraint in &constraints {
        record_references(constraint, &mut public_used, &mut next_used);
    }
    if public_used.contains(&false)
        || next_used
            .iter()
            .enumerate()
            .any(|(index, used)| *used && !next.contains(&index))
    {
        return Err(P3Error::InvalidParameter);
    }

    let params = StarkSecurityParams::new(
        FriRegime {
            log_blowup: FRI_LOG_BLOWUP,
            num_queries: FRI_NUM_QUERIES,
            log_final_poly_len: FRI_LOG_FINAL_POLY_LEN,
            max_log_arity: FRI_MAX_LOG_ARITY,
            commit_pow_bits: FRI_COMMIT_PROOF_OF_WORK_BITS,
            query_pow_bits: FRI_QUERY_PROOF_OF_WORK_BITS,
        },
        limits.modulus_bits,
        limits.collision_resistance,
        count,
        degree,
        1 + usize::from(trace_next),
        num_batched_openings(
            layout.main_width,
            trace_next,
            0,
            false,
            quotient_chunks,
            CHALLENGE_DEGREE,
            OpeningShape::hiding(HIDING_RANDOM_CODEWORDS),
        ),
        quotient_chunks,
    )
    .with_grinding(GrindingSites {
        out_of_domain: OOD_PROOF_OF_WORK_BITS,
        batch_combination: FRI_BATCH_PROOF_OF_WORK_BITS,
        lookup_challenge: 0,
    });
    let security_bits = ProvenSecurity::compute_from_proof(degree_bits, &params).security_bits();
    if security_bits < limits.min_security_bits {
        return Err(P3Error::InvalidParameter);
    }

    Ok(Registration {
        proof_shape: ProofShape {
            trace_width: layout.main_width,
            trace_next,
            degree_bits,
            quotient_chunks,
            max_decode_alloc_bytes: limits.max_decode_alloc_bytes,
        },
        constraint_count: count,
        max_constraint_degree: degree,
        quotient_chunks,
        security_bits,
        main_width: layout.main_width,
        trace_next,
        next_row_columns: next,
    })
}

fn record_references(expr: &SymbolicExpression<Val>, public: &mut [bool], next: &mut [bool]) {
    match expr {
        SymbolicExpr::Leaf(BaseLeaf::Variable(variable)) => match variable.entry {
            BaseEntry::Public => public[variable.index] = true,
            BaseEntry::Main { offset: 1 } => next[variable.index] = true,
            _ => {}
        },
        SymbolicExpr::Leaf(_) => {}
        SymbolicExpr::Add { x, y, .. }
        | SymbolicExpr::Sub { x, y, .. }
        | SymbolicExpr::Mul { x, y, .. } => {
            record_references(x, public, next);
            record_references(y, public, next);
        }
        SymbolicExpr::Neg { x, .. } => record_references(x, public, next),
    }
}

/// Validate a trace, prove it, and return the canonical proof body.
///
/// This is the only prover call in the crate. The trace width, row count,
/// matrix size and every constraint are checked before the (non-constraint
/// checking) release prover runs. On failure the trace is zeroized.
#[cfg(not(feature = "plonky3-verify-only"))]
pub fn prove_body<A>(
    cfg: &Plonky3Config,
    air: &A,
    mut trace: RowMajorMatrix<Val>,
    public: &[Val],
    max_body_bytes: usize,
) -> Result<Vec<u8>, P3Error>
where
    A: BaseAir<Val> + QuotientAir<Plonky3Config> + for<'a> Air<DebugConstraintBuilder<'a, Val>>,
{
    let width = air.width();
    let rows = trace.height();
    let trace_size = width.checked_mul(rows).ok_or(P3Error::InvalidWitness)?;
    if width == 0
        || trace.width != width
        || trace.values.len() != trace_size
        || !rows.is_power_of_two()
        || !(MIN_TRACE_ROWS..=MAX_TRACE_ROWS).contains(&rows)
        || !check_all_constraints(air, &trace, public, Some(1)).is_ok()
    {
        trace.values.fill(Val::default());
        return Err(P3Error::InvalidWitness);
    }
    // The pinned prover takes ownership of the matrix and internal copies.
    let proof = p3_uni_stark::prove(cfg, air, trace, public).map_err(|_| P3Error::ProofEncoding)?;
    encode_body(&proof, max_body_bytes).map_err(Into::into)
}

/// Decode a canonical proof body and verify it against the trusted shape.
///
/// This is the only verifier call in the crate.
pub fn verify_body<A>(
    cfg: &Plonky3Config,
    air: &A,
    body: &[u8],
    public: &[Val],
    shape: ProofShape,
) -> Result<(), P3Error>
where
    A: Air<SymbolicAirBuilder<Val>> + for<'a> Air<VerifierConstraintFolder<'a, Plonky3Config>>,
{
    let proof = decode_body(shape, body)?;
    p3_uni_stark::verify(cfg, air, &proof, public).map_err(|_| P3Error::VerificationFailed)
}

#[cfg(test)]
mod tests {
    use super::*;
    use p3_air::{AirBuilder, WindowAccess};

    struct SquareAir;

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
            builder.assert_eq(root * root, builder.public_values()[0]);
        }
    }

    fn limits(next: &[usize]) -> RegistrationLimits<'_> {
        RegistrationLimits {
            trace_rows: MIN_TRACE_ROWS,
            degree_bits: (MIN_TRACE_ROWS.trailing_zeros() as usize) + 1,
            trace_width: 1,
            public_count: 1,
            max_constraint_degree: 2,
            constraint_count_bound: 1,
            quotient_chunks: 4,
            next_row_columns: next,
            periodic_columns: 0,
            max_decode_alloc_bytes: MAX_PROOF_BYTES,
            modulus_bits: CHALLENGE_FIELD_BITS - 1,
            collision_resistance: 127,
            min_security_bits: 127,
        }
    }

    #[test]
    fn generic_square_air_registers_stably() {
        let air = SquareAir;
        let next = <SquareAir as BaseAir<Val>>::main_next_row_columns(&air);
        let first = register(&air, limits(&next)).expect("valid generic AIR");
        let second = register(&air, limits(&next)).expect("stable registration");
        assert_eq!(first.constraint_count, 1);
        assert_eq!(first.max_constraint_degree, 2);
        assert_eq!(first.quotient_chunks, 4);
        assert_eq!(first.main_width, 1);
        assert!(!first.trace_next);
        assert_eq!(first.proof_shape.trace_width, 1);
        assert_eq!(first.proof_shape.quotient_chunks, 4);
        assert!(first.security_bits >= 127);
        assert_eq!(second.security_bits, first.security_bits);
    }

    #[test]
    fn registration_rejects_a_shape_that_does_not_match_the_air() {
        let air = SquareAir;
        let next = <SquareAir as BaseAir<Val>>::main_next_row_columns(&air);
        let mut bad = limits(&next);
        bad.trace_width = 2;
        assert_eq!(register(&air, bad).err(), Some(P3Error::InvalidParameter));

        let mut bad = limits(&next);
        bad.quotient_chunks = 8;
        assert_eq!(register(&air, bad).err(), Some(P3Error::InvalidParameter));
    }
}
