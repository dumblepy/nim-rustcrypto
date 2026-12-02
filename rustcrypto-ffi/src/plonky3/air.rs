//! Poseidon2 permutation constraints shared by every registered AIR.
//!
//! The AIR lays out the whole permutation in one row: column block 0 is the
//! input state, block `r+1` is the state after round `r` (30 rounds total).
//! This keeps every constraint local (no per-round selectors or periodic
//! columns) and makes the trace shape independent of witness values.

use p3_air::{Air, AirBuilder, BaseAir, WindowAccess};
use p3_field::{Algebra, Field, PrimeCharacteristicRing, PrimeField64};
use p3_goldilocks::{
    GOLDILOCKS_POSEIDON2_RC_12_EXTERNAL_FINAL, GOLDILOCKS_POSEIDON2_RC_12_EXTERNAL_INITIAL,
    GOLDILOCKS_POSEIDON2_RC_12_INTERNAL, GenericPoseidon2LinearLayersGoldilocks, Goldilocks,
};
use p3_matrix::Matrix;
use p3_matrix::dense::RowMajorMatrix;
use p3_poseidon2::GenericPoseidon2LinearLayers;

use super::config::Val;
use super::profile::*;

fn rc_external<F: PrimeCharacteristicRing>(values: &[Goldilocks; STATE_WIDTH]) -> [F; STATE_WIDTH] {
    core::array::from_fn(|i| F::from_u64(values[i].as_canonical_u64()))
}

/// Multiplicative S-box `x -> x^7` over an arbitrary algebra.
///
/// The exponent is the profile's Goldilocks Poseidon2 parameter. The power is
/// computed with the upstream `PrimeCharacteristicRing::exp_u64` public API,
/// which works for both `Goldilocks` and `p3_air::SymbolicExpression`. The
/// native path still uses the upstream `Poseidon2Goldilocks` permutation, and
/// tests compare both paths.
fn sbox7<E: Algebra<F> + Clone, F: PrimeCharacteristicRing>(value: &mut E) {
    *value = value.exp_u64(7);
}

/// The external linear layer is the upstream Goldilocks Poseidon2 MDS light
/// permutation; the internal layer is the upstream diagonal-plus-sum matrix.
fn external_linear<E: PrimeCharacteristicRing>(state: &mut [E; STATE_WIDTH]) {
    GenericPoseidon2LinearLayersGoldilocks::external_linear_layer(state);
}

fn internal_linear<E: PrimeCharacteristicRing>(state: &mut [E; STATE_WIDTH]) {
    GenericPoseidon2LinearLayersGoldilocks::internal_linear_layer(state);
}

fn external_round<E: Algebra<F> + Clone, F: PrimeCharacteristicRing>(
    state: &mut [E; STATE_WIDTH],
    rc: &[F; STATE_WIDTH],
) {
    for i in 0..STATE_WIDTH {
        state[i] = state[i].clone() + rc[i].clone();
        sbox7(&mut state[i]);
    }
    external_linear(state);
}

fn internal_round<E: Algebra<F> + Clone, F: PrimeCharacteristicRing>(
    state: &mut [E; STATE_WIDTH],
    rc: F,
) {
    state[0] = state[0].clone() + rc;
    sbox7(&mut state[0]);
    internal_linear(state);
}

/// Apply the full profile permutation in place. Shared by AIR evaluation and
/// native witness generation.
pub fn permute_state<F>(state: &mut [F; STATE_WIDTH])
where
    F: Algebra<F> + Clone,
{
    // Poseidon2 applies one external linear layer before the first round.
    external_linear(state);
    for rc in GOLDILOCKS_POSEIDON2_RC_12_EXTERNAL_INITIAL.iter() {
        external_round(state, &rc_external::<F>(rc));
    }
    for rc in GOLDILOCKS_POSEIDON2_RC_12_INTERNAL.iter() {
        internal_round(state, F::from_u64(rc.as_canonical_u64()));
    }
    for rc in GOLDILOCKS_POSEIDON2_RC_12_EXTERNAL_FINAL.iter() {
        external_round(state, &rc_external::<F>(rc));
    }
}

/// Apply one round of the profile permutation. `round` indexes the 30 rounds
/// in execution order.
pub fn apply_round<F>(state: &mut [F; STATE_WIDTH], round: usize)
where
    F: Algebra<F> + Clone,
{
    if round == 0 {
        external_linear(state);
    }
    if round < 4 {
        external_round(
            state,
            &rc_external::<F>(&GOLDILOCKS_POSEIDON2_RC_12_EXTERNAL_INITIAL[round]),
        );
    } else if round < 4 + INTERNAL_ROUNDS {
        internal_round(
            state,
            F::from_u64(GOLDILOCKS_POSEIDON2_RC_12_INTERNAL[round - 4].as_canonical_u64()),
        );
    } else {
        external_round(
            state,
            &rc_external::<F>(
                &GOLDILOCKS_POSEIDON2_RC_12_EXTERNAL_FINAL[round - 4 - INTERNAL_ROUNDS],
            ),
        );
    }
}

/// Record every intermediate state of the permutation, starting with `input`.
pub fn permutation_states(input: &[Val; STATE_WIDTH]) -> [[Val; STATE_WIDTH]; HASH_STATES] {
    let mut out = [[Val::new(0); STATE_WIDTH]; HASH_STATES];
    out[0] = *input;
    for r in 0..TOTAL_ROUNDS {
        let mut state = out[r];
        apply_round(&mut state, r);
        out[r + 1] = state;
    }
    out
}

/// Hash-core constraints: for each round, recompute the round from block `r`
/// and assert it equals block `r+1`.
pub fn eval_hash_core<AB: AirBuilder>(builder: &mut AB, local: &[AB::Var])
where
    AB::F: Field,
{
    for r in 0..TOTAL_ROUNDS {
        let mut state: [AB::Expr; STATE_WIDTH] =
            core::array::from_fn(|i| local[r * STATE_WIDTH + i].into());
        apply_round::<AB::Expr>(&mut state, r);
        for i in 0..STATE_WIDTH {
            builder.assert_eq(state[i].clone(), local[(r + 1) * STATE_WIDTH + i]);
        }
    }
}

/// Writes one hash row into `trace` at `row` and returns the digest.
pub fn write_hash_row(
    trace: &mut RowMajorMatrix<Val>,
    row: usize,
    domain: u64,
    input: &[Val; RATE],
) -> [Val; DIGEST_ELEMS] {
    write_hash_row_at(trace, row, 0, domain, input)
}

/// Writes one hash row at a column offset and returns the digest.
pub fn write_hash_row_at(
    trace: &mut RowMajorMatrix<Val>,
    row: usize,
    column_offset: usize,
    domain: u64,
    input: &[Val; RATE],
) -> [Val; DIGEST_ELEMS] {
    let mut initial = [Val::new(0); STATE_WIDTH];
    initial[..RATE].copy_from_slice(input);
    initial[RATE] = Val::new(domain);
    let states = permutation_states(&initial);
    let width = trace.width();
    for (s, state) in states.iter().enumerate() {
        for (i, value) in state.iter().enumerate() {
            trace.values[row * width + column_offset + s * STATE_WIDTH + i] = *value;
        }
    }
    let mut digest = [Val::new(0); DIGEST_ELEMS];
    digest.copy_from_slice(&states[TOTAL_ROUNDS][..DIGEST_ELEMS]);
    digest
}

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
    use crate::plonky3::hash;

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

    /// The AIR route must agree with the upstream native permutation for
    /// adversarial boundary values and a large deterministic sample.
    #[test]
    fn air_trace_matches_upstream_for_boundary_and_random_states() {
        let p_minus_1 = Val::new(Goldilocks::ORDER_U64 - 1);
        let boundary: [[Val; STATE_WIDTH]; 4] = [
            [Val::ZERO; STATE_WIDTH],
            [Val::ONE; STATE_WIDTH],
            [p_minus_1; STATE_WIDTH],
            {
                let mut mixed = [Val::ZERO; STATE_WIDTH];
                for (i, value) in mixed.iter_mut().enumerate() {
                    *value = if i % 2 == 0 { Val::ZERO } else { p_minus_1 };
                }
                mixed
            },
        ];
        for input in boundary {
            let states = permutation_states(&input);
            let mut direct = input;
            hash::permute(&mut direct);
            assert_eq!(states[TOTAL_ROUNDS], direct);
        }

        let mut state = 0x9e37_79b9_7f4a_7c15_u64;
        let mut boundary_hits = 0usize;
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
                if raw == 0 || raw == 1 || raw == Goldilocks::ORDER_U64 - 1 {
                    boundary_hits += 1;
                }
                Val::new(raw)
            });
            let states = permutation_states(&input);
            let mut direct = input;
            hash::permute(&mut direct);
            assert_eq!(states[TOTAL_ROUNDS], direct);
        }
        assert!(boundary_hits > 1_000, "boundary sampling must be frequent");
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
}
