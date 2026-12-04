//! Fixed v1 Poseidon2 compression API over the selected Goldilocks profile.
//!
//! This is the v1 capacity-tag construction, preserved only by the legacy
//! compatibility package:
//!
//! ```text
//! state = [rate(8) || capacity(4)]
//!       = [input[0..8] || domain, 0, 0, 0]
//! digest = permute(state)[0..4]
//! ```
//!
//! It is not the application Pad10Sponge construction in
//! `rust_crypto_ffi::plonky3::application_hash`, and its digests are not
//! interchangeable with application r1.

use p3_goldilocks::Goldilocks;

use super::profile::{CAPACITY, DIGEST_ELEMS, RATE, STATE_WIDTH};

pub use rust_crypto_ffi::plonky3::hash::{Perm, permutation, permute};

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

/// Known-answer test vector for the standalone v1 compression API.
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
    use p3_symmetric::Permutation;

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
        let input = KAT_INPUT.map(Goldilocks::new);
        let digest = compress(KAT_PREIMAGE_DOMAIN, &input);
        let actual: [u64; DIGEST_ELEMS] = core::array::from_fn(|i| digest[i].as_canonical_u64());
        assert_eq!(actual, KAT_DIGEST);
    }
}
