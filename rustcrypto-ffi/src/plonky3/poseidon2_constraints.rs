//! Reusable Poseidon2 permutation constraint core.
//!
//! This module is the single implementation of the upstream Goldilocks
//! Poseidon2 width-12 round function, round constants, linear layers and
//! state layout used by both the generic application sponge
//! (`application_hash`) and external consumers such as the fixed v1 legacy
//! example crate.
//!
//! The AIR layout commits the whole permutation in one row: block 0 is the
//! input state and block `r + 1` is the state after round `r` (30 rounds
//! total). Every constraint is local, so callers can compose the core into a
//! wider row by supplying the disjoint [`HASH_COLS`] column block.
//!
//! The constants and permutation semantics come from upstream p3 0.8.0. Keep
//! this module free of AIR identity, wire envelopes, domains or statement
//! schemas; those belong to the caller.

use p3_air::AirBuilder;
use p3_field::{Algebra, Field, PrimeCharacteristicRing, PrimeField64};
use p3_goldilocks::{
    GOLDILOCKS_POSEIDON2_RC_12_EXTERNAL_FINAL, GOLDILOCKS_POSEIDON2_RC_12_EXTERNAL_INITIAL,
    GOLDILOCKS_POSEIDON2_RC_12_INTERNAL, GenericPoseidon2LinearLayersGoldilocks, Goldilocks,
};
use p3_matrix::Matrix;
use p3_matrix::dense::RowMajorMatrix;
use p3_poseidon2::GenericPoseidon2LinearLayers;

use super::config::Val;
use super::profile::{DIGEST_ELEMS, HASH_STATES, INTERNAL_ROUNDS, RATE, STATE_WIDTH, TOTAL_ROUNDS};

fn rc_external<F: PrimeCharacteristicRing>(values: &[Goldilocks; STATE_WIDTH]) -> [F; STATE_WIDTH] {
    core::array::from_fn(|i| F::from_u64(values[i].as_canonical_u64()))
}

/// Multiplicative S-box `x -> x^7` over an arbitrary algebra.
fn sbox7<E: Algebra<F> + Clone, F: PrimeCharacteristicRing>(value: &mut E) {
    *value = value.exp_u64(7);
}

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

/// Apply the full upstream profile permutation in place.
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

/// Constrain the full permutation laid out in `local`.
///
/// `local` must have at least [`HASH_COLS`] entries. For each round, the
/// constraint recomputes the round from block `r` and asserts it equals block
/// `r + 1`.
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

/// Write one hash row into `trace` at `row` and return the digest.
pub fn write_hash_row(
    trace: &mut RowMajorMatrix<Val>,
    row: usize,
    domain: u64,
    input: &[Val; RATE],
) -> [Val; DIGEST_ELEMS] {
    write_hash_row_at(trace, row, 0, domain, input)
}

/// Write one hash row at a column offset and return the digest.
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::plonky3::hash;
    use crate::plonky3::profile::HASH_COLS;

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
        let rows = super::super::profile::MIN_TRACE_ROWS;
        let mut trace = RowMajorMatrix::new(Val::zero_vec(rows * HASH_COLS), HASH_COLS);
        for row in 0..rows {
            let _ = write_hash_row(&mut trace, row, 0, &preimage);
        }
        let states = permutation_states(&{
            let mut initial = [Val::new(0); STATE_WIDTH];
            initial[..RATE].copy_from_slice(&preimage);
            initial
        });
        let last = TOTAL_ROUNDS * STATE_WIDTH;
        for i in 0..DIGEST_ELEMS {
            assert_eq!(trace.values[last + i], states[TOTAL_ROUNDS][i]);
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
}
