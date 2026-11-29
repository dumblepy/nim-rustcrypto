//! Fixed-length secret Poseidon2 hash-chain AIR.
//!
//! Row `r` for `r < CHAIN_LEN` absorbs one rate block under the dedicated
//! `CHAIN_DOMAIN` capacity tag. Row 0's rate block is the private initial
//! state; every later active row's rate block is the previous digest followed
//! by four zeros. The chain length is a compile-time periodic column, so a
//! prover cannot choose a shorter chain, and the last active digest is bound
//! to the four public values.
//!
//! Padding rows are still valid hashes under the same fixed domain and keep
//! the same chaining relation, so the trace is not a free witness extension.

use std::borrow::Cow;

use p3_air::{Air, AirBuilder, BaseAir, WindowAccess};
use p3_field::{Field, PrimeCharacteristicRing};
use p3_matrix::dense::RowMajorMatrix;

use super::air::{eval_hash_core, write_hash_row_at};
use super::config::Val;
use super::profile::*;

/// Number of Poseidon2 permutations in the chain.
pub const CHAIN_LEN: usize = 8;
/// Capacity domain tag for the secret hash chain. Kept local so the fixed
/// profile constants (and therefore the existing wire format) do not change.
pub const CHAIN_DOMAIN: u64 = 6;
/// One full permutation per row, exactly like the preimage AIR.
pub const CHAIN_WIDTH: usize = HASH_COLS;

/// Periodic columns: `active` is 1 for the first [`CHAIN_LEN`] rows,
/// `last_active` is 1 only at row `CHAIN_LEN - 1`. Both have period
/// [`PADDED_TRACE_ROWS`], the only accepted trace height for this AIR.
pub fn chain_periodic<F: Field>() -> Cow<'static, [Vec<F>]> {
    let mut active = vec![F::ZERO; PADDED_TRACE_ROWS];
    let mut last_active = vec![F::ZERO; PADDED_TRACE_ROWS];
    for value in active.iter_mut().take(CHAIN_LEN) {
        *value = F::ONE;
    }
    last_active[CHAIN_LEN - 1] = F::ONE;
    Cow::Owned(vec![active, last_active])
}

/// Fixed-length secret hash chain with a public final digest.
#[derive(Clone, Copy, Debug, Default)]
pub struct ChainAir;

impl<F: Field> BaseAir<F> for ChainAir {
    fn width(&self) -> usize {
        CHAIN_WIDTH
    }

    fn num_public_values(&self) -> usize {
        DIGEST_ELEMS
    }

    fn num_periodic_columns(&self) -> usize {
        2
    }

    fn periodic_columns(&self) -> Cow<'_, [Vec<F>]>
    where
        F: Clone,
    {
        chain_periodic()
    }

    fn main_next_row_columns(&self) -> Vec<usize> {
        // The transition reads the whole next-row input rate block, including
        // the four forced-zero tail columns.
        (0..RATE).collect()
    }
}

impl<AB: AirBuilder> Air<AB> for ChainAir
where
    AB::F: Field,
{
    fn eval(&self, builder: &mut AB) {
        let local: [AB::Var; CHAIN_WIDTH] = {
            let main = builder.main();
            let slice = main.current_slice();
            core::array::from_fn(|i| slice[i])
        };
        let next: [AB::Var; CHAIN_WIDTH] = {
            let main = builder.main();
            let slice = main.next_slice();
            core::array::from_fn(|i| slice[i])
        };
        let periodic: [AB::Expr; 2] = {
            let values = builder.periodic_values();
            [values[0].into(), values[1].into()]
        };
        let public = builder.public_values().to_vec();

        // Every row, padding included, is a real Poseidon2 permutation.
        eval_hash_core(builder, &local);

        // The domain is fixed for every row, padding included, so a padding
        // row cannot be repurposed as a different compression.
        builder.assert_eq(local[RATE], AB::F::from_u64(CHAIN_DOMAIN));
        for i in 1..CAPACITY {
            builder.assert_eq(local[RATE + i], AB::F::ZERO);
        }

        // Active rows feed the previous digest into the next row's rate block
        // and zero the rest. `active` is a public periodic column, so the
        // chain length is not a witness choice.
        let final_base = TOTAL_ROUNDS * STATE_WIDTH;
        let is_transition = builder.is_transition();
        let gate = periodic[0].clone() * is_transition;
        let mut transition = builder.when(gate);
        for i in 0..DIGEST_ELEMS {
            transition.assert_eq(next[i], local[final_base + i]);
        }
        for i in DIGEST_ELEMS..RATE {
            transition.assert_eq(next[i], AB::F::ZERO);
        }

        // Bind the digest of the last active row to the public values.
        let mut last = builder.when(periodic[1].clone());
        for i in 0..DIGEST_ELEMS {
            last.assert_eq(local[final_base + i], public[i]);
        }
    }
}

/// Witness for the fixed-length chain: only the initial rate block is private.
pub struct ChainWitness {
    pub initial: [Val; RATE],
}

/// Builds the fixed [`PADDED_TRACE_ROWS`]-row trace. Every row, including
/// padding, absorbs the previous digest followed by four zeros under
/// [`CHAIN_DOMAIN`], so the hash core and transition constraints hold
/// throughout the committed trace.
pub fn chain_trace(w: &ChainWitness) -> RowMajorMatrix<Val> {
    let rows = PADDED_TRACE_ROWS;
    let mut trace = RowMajorMatrix::new(Val::zero_vec(rows * CHAIN_WIDTH), CHAIN_WIDTH);
    let mut input = w.initial;
    for row in 0..rows {
        let digest = write_hash_row_at(&mut trace, row, 0, CHAIN_DOMAIN, &input);
        let mut next_input = [Val::new(0); RATE];
        next_input[..DIGEST_ELEMS].copy_from_slice(&digest);
        input = next_input;
    }
    trace
}

/// Repeated compression for the fixed chain length: the public digest.
pub fn chain_public(w: &ChainWitness) -> [Val; DIGEST_ELEMS] {
    let mut input = w.initial;
    let mut digest = [Val::new(0); DIGEST_ELEMS];
    for _ in 0..CHAIN_LEN {
        digest = super::hash::compress(CHAIN_DOMAIN, &input);
        let mut next_input = [Val::new(0); RATE];
        next_input[..DIGEST_ELEMS].copy_from_slice(&digest);
        input = next_input;
    }
    digest
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::plonky3::config::config_with_seed;
    use crate::plonky3::hash;
    use p3_matrix::Matrix;
    use p3_uni_stark::{prove, verify};

    fn sample_witness(seed: u64) -> ChainWitness {
        ChainWitness {
            initial: core::array::from_fn(|i| Val::new(seed.wrapping_add(i as u64 + 1))),
        }
    }

    fn repeated_digest(initial: &[Val; RATE]) -> [Val; DIGEST_ELEMS] {
        let mut input = *initial;
        let mut digest = [Val::new(0); DIGEST_ELEMS];
        for _ in 0..CHAIN_LEN {
            digest = hash::compress(CHAIN_DOMAIN, &input);
            let mut next_input = [Val::new(0); RATE];
            next_input[..DIGEST_ELEMS].copy_from_slice(&digest);
            input = next_input;
        }
        digest
    }

    #[test]
    fn trace_digest_matches_repeated_compress() {
        let witness = sample_witness(10);
        let trace = chain_trace(&witness);
        assert_eq!(trace.height(), PADDED_TRACE_ROWS);
        assert_eq!(trace.width(), CHAIN_WIDTH);

        let expected = repeated_digest(&witness.initial);
        let public = chain_public(&witness);
        assert_eq!(public, expected);

        let final_base = TOTAL_ROUNDS * STATE_WIDTH;
        let last_active = CHAIN_LEN - 1;
        for i in 0..DIGEST_ELEMS {
            assert_eq!(
                trace.values[last_active * CHAIN_WIDTH + final_base + i],
                expected[i]
            );
        }
    }

    #[test]
    fn every_row_uses_the_fixed_chain_domain() {
        let witness = sample_witness(11);
        let trace = chain_trace(&witness);
        for row in 0..trace.height() {
            let base = row * CHAIN_WIDTH;
            assert_eq!(trace.values[base + RATE], Val::new(CHAIN_DOMAIN));
            for i in 1..CAPACITY {
                assert_eq!(trace.values[base + RATE + i], Val::new(0));
            }
        }
    }

    #[test]
    fn chain_proof_roundtrip() {
        let witness = sample_witness(21);
        let public = chain_public(&witness);
        let cfg = config_with_seed(5);
        let trace = chain_trace(&witness);
        let proof = prove(&cfg, &ChainAir, trace, &public).expect("prove");
        verify(&cfg, &ChainAir, &proof, &public).expect("verify");
    }

    #[test]
    fn wrong_public_digest_is_rejected() {
        let witness = sample_witness(31);
        let public = chain_public(&witness);
        let cfg = config_with_seed(6);
        let trace = chain_trace(&witness);
        let proof = prove(&cfg, &ChainAir, trace, &public).expect("prove");

        let mut wrong = public;
        wrong[0] = wrong[0] + Val::new(1);
        assert!(verify(&cfg, &ChainAir, &proof, &wrong).is_err());
        // The honest public values still verify, so the rejection is caused by
        // the mismatch rather than a malformed proof.
        verify(&cfg, &ChainAir, &proof, &public).expect("verify");
    }
}
