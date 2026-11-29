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
    GOLDILOCKS_POSEIDON2_RC_12_INTERNAL, Goldilocks, MATRIX_DIAG_12_GOLDILOCKS,
};
use p3_matrix::Matrix;
use p3_matrix::dense::RowMajorMatrix;

use super::config::Val;
use super::profile::*;

fn rc_external<F: PrimeCharacteristicRing>(values: &[Goldilocks; STATE_WIDTH]) -> [F; STATE_WIDTH] {
    core::array::from_fn(|i| F::from_u64(values[i].as_canonical_u64()))
}

fn mat4<E: Algebra<F> + Clone, F: PrimeCharacteristicRing>(x: &mut [E; 4]) {
    let t01 = x[0].clone() + x[1].clone();
    let t23 = x[2].clone() + x[3].clone();
    let t0123 = t01.clone() + t23.clone();
    let t01123 = t0123.clone() + x[1].clone();
    let t01233 = t0123 + x[3].clone();
    // The order matters: x[0] and x[2] are overwritten after x[1] and x[3].
    x[3] = t01233.clone() + x[0].double();
    x[1] = t01123.clone() + x[2].double();
    x[0] = t01123 + t01;
    x[2] = t01233 + t23;
}

fn external_linear<E: Algebra<F> + Clone, F: PrimeCharacteristicRing>(
    state: &mut [E; STATE_WIDTH],
) {
    for chunk in state.chunks_exact_mut(4) {
        let mut block: [E; 4] = core::array::from_fn(|i| chunk[i].clone());
        mat4(&mut block);
        for (dst, src) in chunk.iter_mut().zip(block.iter()) {
            *dst = src.clone();
        }
    }
    let sums: [E; 4] = core::array::from_fn(|k| {
        state
            .iter()
            .skip(k)
            .step_by(4)
            .map(|v| v.clone())
            .fold(E::ZERO, |a, b| a + b)
    });
    for (i, value) in state.iter_mut().enumerate() {
        *value = value.clone() + sums[i % 4].clone();
    }
}

fn internal_linear<E: Algebra<F> + Clone, F: PrimeCharacteristicRing>(
    state: &mut [E; STATE_WIDTH],
) {
    let sum = state.iter().map(|v| v.clone()).fold(E::ZERO, |a, b| a + b);
    for (i, value) in state.iter_mut().enumerate() {
        let diag = E::from(F::from_u64(MATRIX_DIAG_12_GOLDILOCKS[i].as_canonical_u64()));
        *value = value.clone() * diag + sum.clone();
    }
}

fn sbox7<E: Algebra<F> + Clone, F: PrimeCharacteristicRing>(value: &mut E) {
    let x2 = value.clone() * value.clone();
    let x4 = x2.clone() * x2.clone();
    *value = x4 * x2 * value.clone();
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
}
