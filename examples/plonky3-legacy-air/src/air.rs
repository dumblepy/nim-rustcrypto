//! Fixed v1 Poseidon2 preimage AIR.
//!
//! The permutation constraint core itself lives in the library at
//! `rust_crypto_ffi::plonky3::poseidon2_constraints` so the generic
//! application sponge and this fixed statement share one implementation. This
//! module owns only the v1 statement: an 8-element preimage whose
//! domain-separated capacity-tag compression equals the public digest.

use p3_air::{Air, AirBuilder, BaseAir, WindowAccess};
use p3_field::{Field, PrimeCharacteristicRing};
use p3_matrix::dense::RowMajorMatrix;

use super::config::Val;
use super::profile::*;

pub use rust_crypto_ffi::plonky3::poseidon2_constraints::{
    apply_round, eval_hash_core, permutation_states, permute_state, write_hash_row,
    write_hash_row_at,
};

/// Minimal approved AIR: prove knowledge of an 8-element preimage whose
/// domain-separated Poseidon2 compression equals the public 4-element digest.
///
/// Only the first row is bound to the public values. Padding rows are still
/// required to be valid permutations, so the trace is not a free witness
/// extension.
#[derive(Clone, Copy, Debug, Default)]
pub struct Poseidon2PreimageAir;

impl<F: Field> BaseAir<F> for Poseidon2PreimageAir {
    fn width(&self) -> usize {
        HASH_COLS
    }

    fn num_public_values(&self) -> usize {
        DIGEST_ELEMS
    }

    fn main_next_row_columns(&self) -> Vec<usize> {
        // Every constraint is local to one row.
        Vec::new()
    }
}

impl<AB: AirBuilder> Air<AB> for Poseidon2PreimageAir
where
    AB::F: Field,
{
    fn eval(&self, builder: &mut AB) {
        let local: [AB::Var; HASH_COLS] = {
            let main = builder.main();
            let slice = main.current_slice();
            core::array::from_fn(|i| slice[i])
        };
        eval_hash_core(builder, &local);
        let public = builder.public_values().to_vec();
        let mut first = builder.when_first_row();
        // Bind the input capacity to the preimage domain. Without this the
        // prover could prove any 12-element state whose image starts with the
        // public digest, which would break the H_preimage domain separation.
        first.assert_eq(local[RATE], AB::F::from_u64(DOMAIN_PREIMAGE));
        for i in 1..CAPACITY {
            first.assert_eq(local[RATE + i], AB::F::ZERO);
        }
        let final_base = TOTAL_ROUNDS * STATE_WIDTH;
        for i in 0..DIGEST_ELEMS {
            first.assert_eq(local[final_base + i], public[i]);
        }
    }
}

/// Builds the trace for [`Poseidon2PreimageAir`]. `rows` must be a power of
/// two and at least [`PADDED_TRACE_ROWS`].
pub fn preimage_trace(preimage: &[Val; RATE], rows: usize) -> RowMajorMatrix<Val> {
    assert!(rows.is_power_of_two());
    assert!(rows >= PADDED_TRACE_ROWS && rows <= MAX_TRACE_ROWS);
    let mut trace = RowMajorMatrix::new(Val::zero_vec(rows * HASH_COLS), HASH_COLS);
    for row in 0..rows {
        let (domain, input) = if row == 0 {
            (DOMAIN_PREIMAGE, *preimage)
        } else {
            (DOMAIN_PADDING, [Val::new(0); RATE])
        };
        let _ = write_hash_row(&mut trace, row, domain, &input);
    }
    trace
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::hash;
    use p3_field::PrimeField64;
    use p3_goldilocks::Goldilocks;
    use p3_matrix::Matrix;

    #[test]
    fn air_round_function_matches_upstream_permutation() {
        let input: [Val; STATE_WIDTH] = core::array::from_fn(|i| Val::new((i as u64) + 1));
        let states = permutation_states(&input);
        let mut direct = input;
        hash::permute(&mut direct);
        assert_eq!(states[TOTAL_ROUNDS], direct);
    }

    #[test]
    fn trace_rows_are_valid_and_first_row_digest_matches_compress() {
        let preimage: [Val; RATE] = core::array::from_fn(|i| Val::new((i as u64) + 1));
        let rows = PADDED_TRACE_ROWS;
        let trace = preimage_trace(&preimage, rows);
        assert_eq!(trace.height(), rows);
        let digest = hash::compress(DOMAIN_PREIMAGE, &preimage);
        let last = TOTAL_ROUNDS * STATE_WIDTH;
        for i in 0..DIGEST_ELEMS {
            assert_eq!(trace.values[last + i], digest[i]);
        }
    }

    #[test]
    fn symbolic_constraint_count_and_degree_match_the_layout() {
        use p3_air::{AirLayout, SymbolicExpr, get_symbolic_constraints};
        let air = Poseidon2PreimageAir;
        let layout = AirLayout::from_air::<Val>(&air);
        let constraints = get_symbolic_constraints::<Val, _>(&air, layout);
        assert_eq!(
            constraints.len(),
            TOTAL_ROUNDS * STATE_WIDTH + DIGEST_ELEMS + CAPACITY
        );
        let degree = constraints
            .iter()
            .map(SymbolicExpr::degree_multiple)
            .max()
            .unwrap();
        assert_eq!(degree, 7);
        assert_eq!(layout.main_width, HASH_COLS);
    }

    #[test]
    fn boundary_and_random_states_match_upstream() {
        let p_minus_1 = Val::new(Goldilocks::ORDER_U64 - 1);
        let mut state = 0x9e37_79b9_7f4a_7c15_u64;
        for _ in 0..10_000 {
            let input: [Val; STATE_WIDTH] = core::array::from_fn(|_| {
                state = state
                    .wrapping_mul(6364136223846793005)
                    .wrapping_add(1442695040888963407);
                let raw = match state % 16 {
                    0 => 0,
                    1 => Goldilocks::ORDER_U64 - 1,
                    2 => 1,
                    _ => state % Goldilocks::ORDER_U64,
                };
                if raw != 0 && raw != 1 && raw != Goldilocks::ORDER_U64 - 1 {
                    // Include the boundary values at a deterministic frequency.
                    let _ = &p_minus_1;
                }
                Val::new(raw)
            });
            let states = permutation_states(&input);
            let mut direct = input;
            hash::permute(&mut direct);
            assert_eq!(states[TOTAL_ROUNDS], direct);
        }
    }
}
