//! Field-native keyed-sponge PRF over the Goldilocks Plonky3 profile.
//!
//! This is the exact construction specified for the P1 / Goldilocks workstream:
//! the published keyed sponge with a secret capacity lane instantiated with the
//! pinned upstream `Poseidon2Goldilocks<12>` permutation
//! (`p3-goldilocks 0.8.0`, `default_goldilocks_poseidon2_12`). It is not a new
//! permutation, does not change round constants or rounds, and is not the
//! unkeyed application sponge.
//!
//! ```text
//! prf(key, domain, context):
//!   state = [0; 12]
//!   state[RATE] = key + PRF_CAPACITY_TAG
//!   absorb one Pad10 block (PRF_DOMAIN) with message [domain, context]
//!   state = Poseidon2<12>(state)
//!   return state[0..4]
//! ```
//!
//! The two message fields occupy the first two rate lanes; the Pad10 sentinel
//! `PRF_DOMAIN + 1` occupies lane 2 and the remaining rate lanes are zero. The
//! capacity lane `RATE` (lane 8) carries the secret `key + tag`; lanes 9..12
//! carry zero. The domain is public and the key/context are caller-witnessed
//! field values.
//!
//! # Security scope
//!
//! The PRF assumption is the published keyed-sponge mode with a secret capacity
//! in the ideal-permutation model, together with the pinned Poseidon2
//! permutation assumption. This module does not inherit the Merkle-hash
//! collision or preimage claims as a PRF proof. It is experimental: it has not
//! been independently audited and is not a production or strict-128-bit claim.
//! A four-element Goldilocks digest is 256 bits; the generic bound is not
//! asserted beyond the published construction.

use p3_air::AirBuilder;
use p3_field::PrimeCharacteristicRing;

use super::application_hash::{Digest, SpongeBlock};
use super::config::Val;
use super::profile::{
    DIGEST_BYTES, DIGEST_ELEMS, RATE, STATE_WIDTH, decode_field_elem, encode_digest,
};

/// Fixed public application domain for the PRF sponge padding.
///
/// This is the ASCII bytes `PRF1` interpreted as a big-endian `u32`. It is a
/// normal application domain, distinct from the existing example domains
/// (`42`, `0x1020`) and from the ordered Merkle compressor, whose increment is
/// `p - 1`.
pub const PRF_DOMAIN: u32 = 0x5052_4631;

/// Fixed non-zero capacity tag mixed into the secret key.
///
/// The bytes are the first eight bytes of `RCG-GOLDILOCKS-PRF-CAP/v1`,
/// interpreted little-endian. The tag separates the keyed capacity lane from
/// the all-zero unkeyed sponge initial state.
pub const PRF_CAPACITY_TAG: Val = Val::new(u64::from_le_bytes(*b"RCG-GOLD"));

/// Number of message fields absorbed by one PRF block: `[domain, context]`.
pub const PRF_MESSAGE_LEN: usize = 2;

/// Canonical initial state for the keyed sponge.
///
/// Only the first capacity lane is keyed. The remaining capacity lanes stay
/// zero, exactly as in the unkeyed profile's initial state.
pub fn prf_initial_state(key: Val) -> [Val; STATE_WIDTH] {
    let mut state = [Val::ZERO; STATE_WIDTH];
    state[RATE] = key + PRF_CAPACITY_TAG;
    state
}

/// Native field PRF: `Poseidon2<12>` keyed sponge, digest lanes `0..4`.
///
/// The construction is deterministic in `(key, domain, context)`.
pub fn prf_native(key: Val, domain: Val, context: Val) -> Digest {
    let mut row = [Val::ZERO; super::profile::HASH_COLS];
    write_prf_row(&mut row, key, domain, context).expect("fixed PRF row width")
}

/// Canonical little-endian byte transport for the PRF.
///
/// Each input is exactly one canonical Goldilocks element (8 bytes LE). The
/// output is `DIGEST_BYTES` canonical LE elements. Partial or non-canonical
/// inputs are rejected.
pub fn prf_bytes(key: [u8; 8], domain: [u8; 8], context: [u8; 8]) -> Option<[u8; DIGEST_BYTES]> {
    let key = decode_field_elem(&key)?;
    let domain = decode_field_elem(&domain)?;
    let context = decode_field_elem(&context)?;
    Some(encode_digest(&prf_native(key, domain, context)))
}

/// Write one PRF block into `row` and return the digest.
///
/// `row` must be exactly [`SpongeBlock::width`] columns. Shape failure leaves
/// the slice unchanged.
pub fn write_prf_row(row: &mut [Val], key: Val, domain: Val, context: Val) -> Option<Digest> {
    if row.len() != SpongeBlock::width() {
        return None;
    }
    SpongeBlock::write_block(
        row,
        0,
        PRF_MESSAGE_LEN,
        PRF_DOMAIN,
        &prf_initial_state(key),
        &[domain, context],
    )
}

/// Constrain one PRF block and return its digest columns.
///
/// The initial capacity expression is `key + PRF_CAPACITY_TAG`; the rate lanes
/// start at zero. The message expressions are `[domain, context]` and the
/// upstream Pad10 absorption, permutation rounds and capacity lane are all
/// constrained by [`SpongeBlock::eval_block`]. The returned columns address the
/// digest limbs of this row and can be bound to public values or another
/// constrained gadget.
pub fn eval_prf<AB: AirBuilder<F = Val>>(
    builder: &mut AB,
    row: &[AB::Var],
    key: AB::Expr,
    domain: AB::Expr,
    context: AB::Expr,
) -> [AB::Var; DIGEST_ELEMS] {
    let mut initial: [AB::Expr; STATE_WIDTH] = core::array::from_fn(|_| AB::Expr::ZERO);
    initial[RATE] = key + PRF_CAPACITY_TAG;
    let message = [domain, context];
    let _ = SpongeBlock::eval_block(
        builder,
        row,
        0,
        PRF_MESSAGE_LEN,
        PRF_DOMAIN,
        &initial,
        &message,
    );
    core::array::from_fn(|i| row[SpongeBlock::digest_offset() + i])
}

/// High-level key policy: reject a zero key and a key whose keyed capacity would
/// become zero (`key == -PRF_CAPACITY_TAG`). Both would make the secret
/// capacity public or collide with the unkeyed initial state.
///
/// The circuit accepts any canonical key; this is a caller/API policy.
pub fn prf_key_is_acceptable(key: Val) -> bool {
    key != Val::ZERO && key + PRF_CAPACITY_TAG != Val::ZERO
}

/// Alias of [`prf_key_is_acceptable`] for callers that prefer a validation
/// verb. Returns `true` when the key is acceptable.
pub fn validate_prf_key(key: Val) -> bool {
    prf_key_is_acceptable(key)
}

#[cfg(test)]
mod tests {
    use p3_field::PrimeField64;

    use super::*;

    #[test]
    fn tag_is_not_the_unkeyed_initial_state() {
        assert_ne!(PRF_CAPACITY_TAG, Val::ZERO);
        assert_eq!(
            PRF_CAPACITY_TAG.as_canonical_u64(),
            u64::from_le_bytes(*b"RCG-GOLD")
        );
    }

    #[test]
    fn key_policy_rejects_zero_and_negative_tag() {
        assert!(!prf_key_is_acceptable(Val::ZERO));
        assert!(!validate_prf_key(-PRF_CAPACITY_TAG));
        assert!(prf_key_is_acceptable(Val::ONE));
        assert!(validate_prf_key(Val::new(0x1234_5678)));
    }

    #[test]
    fn row_shape_is_enforced_without_mutation() {
        let mut short = [Val::new(7); SpongeBlock::width() - 1];
        assert!(write_prf_row(&mut short, Val::ONE, Val::new(2), Val::new(3)).is_none());
        assert_eq!(short, [Val::new(7); SpongeBlock::width() - 1]);
    }
}
