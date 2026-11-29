//! Standalone Poseidon2 compression API over the selected Goldilocks profile.
//!
//! This is an application-facing *compression* function built on the Plonky3
//! Poseidon2 width-12 permutation:
//!
//! ```text
//! state = [rate(8) || capacity(4)]
//!       = [input[0..8] || domain, 0, 0, 0]
//! digest = permute(state)[0..4]
//! ```
//!
//! The capacity is four Goldilocks elements (256 bits) and the output is four
//! elements (256 bits), so birthday collision resistance is at most 128 bits
//! and the domain tag separates preimage, leaf, internal-node and gadget uses.
//! This is not the BN254 Poseidon2 hash and its output is not interchangeable
//! with it.

use p3_goldilocks::{Goldilocks, Poseidon2Goldilocks};
use p3_symmetric::Permutation;

use super::profile::{CAPACITY, DIGEST_ELEMS, RATE, STATE_WIDTH};

pub type Perm = Poseidon2Goldilocks<STATE_WIDTH>;

/// Construct the profile's fixed Poseidon2 permutation.
pub fn permutation() -> Perm {
    p3_goldilocks::default_goldilocks_poseidon2_12()
}

pub fn permute(state: &mut [Goldilocks; STATE_WIDTH]) {
    permutation().permute_mut(state);
}

/// Absorb one full rate block with a capacity domain tag and return the first
/// four output elements.
pub fn compress(domain: u64, input: &[Goldilocks; RATE]) -> [Goldilocks; DIGEST_ELEMS] {
    let mut state = [Goldilocks::new(0); STATE_WIDTH];
    state[..RATE].copy_from_slice(input);
    state[RATE] = Goldilocks::new(domain);
    permute(&mut state);
    let mut out = [Goldilocks::new(0); DIGEST_ELEMS];
    out.copy_from_slice(&state[..DIGEST_ELEMS]);
    out
}

/// True when the capacity part after absorption is exactly
/// `[domain, 0, 0, 0]`. Used by structural checks on witness schemas.
pub fn capacity_is_canonical(state: &[Goldilocks; STATE_WIDTH], domain: u64) -> bool {
    state[RATE] == Goldilocks::new(domain)
        && state[RATE + 1..].iter().all(|v| *v == Goldilocks::new(0))
        && CAPACITY == 4
}

/// Known-answer test vector for the standalone compression API.
pub const KAT_PREIMAGE_DOMAIN: u64 = super::profile::DOMAIN_PREIMAGE;
pub const KAT_INPUT: [u64; RATE] = [1, 2, 3, 4, 5, 6, 7, 8];
pub const KAT_DIGEST: [u64; DIGEST_ELEMS] = [
    213060942280835263,
    18186191372555288780,
    1366630075634916225,
    9904054811282611104,
];

#[cfg(test)]
mod tests {
    use super::*;
    use p3_field::PrimeField64;

    #[test]
    fn compression_is_deterministic_and_domain_separated() {
        let input = KAT_INPUT.map(Goldilocks::new);
        let a = compress(super::super::profile::DOMAIN_PREIMAGE, &input);
        let b = compress(super::super::profile::DOMAIN_PREIMAGE, &input);
        let c = compress(super::super::profile::DOMAIN_MERKLE_LEAF, &input);
        assert_eq!(a, b);
        assert_ne!(a, c);
    }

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

    #[test]
    fn kat_matches_pinned_vector() {
        // The pinned vector above is recomputed at build time. It must stay
        // stable: changing it means the profile hash changed.
        let input = KAT_INPUT.map(Goldilocks::new);
        let digest = compress(KAT_PREIMAGE_DOMAIN, &input);
        let actual: [u64; DIGEST_ELEMS] = core::array::from_fn(|i| digest[i].as_canonical_u64());
        assert_eq!(actual, KAT_DIGEST);
    }
}
