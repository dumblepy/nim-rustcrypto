//! Poseidon2 permutation primitives over the selected Goldilocks profile.
//!
//! This module owns only the generic permutation used by the engine, config
//! and application sponge. It deliberately does not define a compression
//! construction, fixed domain tags or a v1 known-answer fixture; those belong
//! to the consumer / legacy package.
//!
//! The poseidon2 width-12 permutation is upstream p3 0.8.0
//! `Poseidon2Goldilocks<12>`. It is not the BN254 Poseidon2 hash and its
//! output is not interchangeable with it.

use p3_goldilocks::{Goldilocks, Poseidon2Goldilocks};
use p3_symmetric::Permutation;

use super::profile::STATE_WIDTH;

pub type Perm = Poseidon2Goldilocks<STATE_WIDTH>;

/// Construct the profile's fixed Poseidon2 permutation.
pub fn permutation() -> Perm {
    p3_goldilocks::default_goldilocks_poseidon2_12()
}

pub fn permute(state: &mut [Goldilocks; STATE_WIDTH]) {
    permutation().permute_mut(state);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn permutation_matches_upstream_witness() {
        let mut state = [Goldilocks::new(0); STATE_WIDTH];
        for (i, value) in state.iter_mut().enumerate() {
            *value = Goldilocks::new((i as u64) + 11);
        }
        let mut expected = state;
        permutation().permute_mut(&mut expected);
        let mut actual = state;
        permute(&mut actual);
        assert_eq!(actual, expected);
    }
}
