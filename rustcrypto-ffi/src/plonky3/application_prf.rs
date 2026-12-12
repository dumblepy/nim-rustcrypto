//! Field-native keyed-sponge PRF over the Goldilocks Plonky3 profile.
//!
//! This is the exact construction specified for the P1 / Goldilocks workstream:
//! the published keyed sponge with a secret capacity instantiated with the
//! pinned upstream `Poseidon2Goldilocks<12>` permutation
//! (`p3-goldilocks 0.8.0`, `default_goldilocks_poseidon2_12`). It is not a new
//! permutation, does not change round constants or rounds, and is not the
//! unkeyed application sponge.
//!
//! Profile revision 2 uses a typed three-element key. The previous revision 1
//! used a single Goldilocks element (`~64-bit`), which cannot represent the
//! documented `>= 128-bit` key entropy. Revision 2 has no compatibility shim,
//! no automatic conversion and no fallback: the one-element API was removed
//! from the public surface.
//!
//! ```text
//! prf(key: PrfKey, domain, context):
//!   state = [0; 12]
//!   state[8]  = key[0] + TAG[0]
//!   state[9]  = key[1] + TAG[1]
//!   state[10] = key[2] + TAG[2]
//!   state[11] = 0
//!   absorb one Pad10 block (PRF_DOMAIN) with message [domain, context]
//!   state = Poseidon2<12>(state)
//!   return state[0..4]
//! ```
//!
//! The two message fields occupy the first two rate lanes; the Pad10 sentinel
//! `PRF_DOMAIN + 1` occupies lane 2 and the remaining rate lanes are zero. The
//! capacity lanes 8, 9 and 10 carry the three secret key limbs plus their
//! distinct tags; lane 11 stays zero. The capacity size is unchanged at four
//! lanes. The domain is public and the key/context are caller-witnessed field
//! values.
//!
//! # Security scope
//!
//! The PRF assumption is the published keyed-sponge mode with a secret capacity
//! in the ideal-permutation model, together with the pinned Poseidon2
//! permutation assumption. The three limbs are sampled uniformly from the
//! canonical Goldilocks range, i.e. `log2(p) ~= 64` bits each, so the key carries
//! about 192 bits of entropy (well above 128). This module does not inherit the
//! Merkle-hash collision or preimage claims as a PRF proof. It is experimental:
//! it has not been independently audited and is not a production or
//! strict-128-bit claim. A four-element Goldilocks digest is 256 bits; the
//! generic bound is not asserted beyond the published construction.

use p3_air::AirBuilder;
use p3_field::{PrimeCharacteristicRing, PrimeField64};

use super::application_hash::{Digest, SpongeBlock};
use super::config::Val;
use super::profile::{
    DIGEST_BYTES, DIGEST_ELEMS, RATE, STATE_WIDTH, decode_field_elem, encode_digest,
    encode_field_elem,
};

/// Exact PRF profile revision. Revision 2 replaces the single-element key of
/// revision 1 and has no interoperability with it.
pub const PRF_REVISION: u32 = 2;

/// Number of Goldilocks elements in a [`PrfKey`].
pub const PRF_KEY_ELEMS: usize = 3;

/// Fixed public application domain for the PRF sponge padding.
///
/// This is the ASCII bytes `PRF2` interpreted as a big-endian `u32`. It is a
/// normal application domain, distinct from the revision 1 domain
/// `0x5052_4631` (`"PRF1"`), from the existing example domains (`42`, `0x1020`)
/// and from the ordered Merkle compressor, whose increment is `p - 1`.
pub const PRF_DOMAIN: u32 = 0x5052_4632;

/// ASCII profile tag used to derive the capacity tags.
///
/// 25 bytes; the three 8-byte chunks at offsets 0, 8 and 16 are interpreted
/// little-endian as the fixed capacity tags. The trailing byte is not used.
pub const PRF_CAPACITY_TAG_ASCII: &[u8] = b"RCG-GOLDILOCKS-PRF-CAP/v2";

const fn ascii_chunk(offset: usize) -> [u8; 8] {
    let mut out = [0u8; 8];
    let mut index = 0;
    while index < 8 {
        out[index] = PRF_CAPACITY_TAG_ASCII[offset + index];
        index += 1;
    }
    out
}

const fn capacity_tag(offset: usize) -> Val {
    Val::new(u64::from_le_bytes(ascii_chunk(offset)))
}

/// Fixed non-zero capacity tags mixed into each secret key limb.
///
/// The three tags are the little-endian `u64` interpretations of the 8-byte
/// chunks at offsets 0, 8 and 16 of [`PRF_CAPACITY_TAG_ASCII`]. They are
/// pairwise distinct and separate every keyed capacity lane from the all-zero
/// unkeyed sponge initial state.
pub const PRF_CAPACITY_TAGS: [Val; PRF_KEY_ELEMS] =
    [capacity_tag(0), capacity_tag(8), capacity_tag(16)];

/// Number of message fields absorbed by one PRF block: `[domain, context]`.
pub const PRF_MESSAGE_LEN: usize = 2;

/// Maximum rejection-sampling attempts per key limb in [`PrfKey::generate_with`].
const MAX_LIMB_ATTEMPTS: usize = 1024;

/// Typed three-element PRF key (about 192 bits of entropy when sampled
/// uniformly).
///
/// Each limb is a canonical Goldilocks field element. The type is intentionally
/// not interchangeable with the old single-element key: there are no `From`,
/// `Into` or conversion helpers from a single `Val`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PrfKey {
    limbs: [Val; PRF_KEY_ELEMS],
}

impl PrfKey {
    /// Construct a key from already-validated field elements.
    pub const fn from_limbs(limbs: [Val; PRF_KEY_ELEMS]) -> Self {
        Self { limbs }
    }

    /// Borrow the key limbs.
    pub fn limbs(&self) -> &[Val; PRF_KEY_ELEMS] {
        &self.limbs
    }

    /// Decode exactly 24 bytes as three canonical little-endian Goldilocks
    /// elements. Any non-canonical limb (value `>= p`) rejects the whole key.
    pub fn from_canonical_bytes(bytes: [u8; 24]) -> Option<Self> {
        let mut limbs = [Val::ZERO; PRF_KEY_ELEMS];
        for (limb, chunk) in limbs.iter_mut().zip(bytes.chunks_exact(8)) {
            *limb = decode_field_elem(chunk)?;
        }
        Some(Self { limbs })
    }

    /// Encode the key as 24 canonical little-endian bytes.
    pub fn to_canonical_bytes(&self) -> [u8; 24] {
        let mut out = [0u8; 24];
        for (chunk, limb) in out.chunks_exact_mut(8).zip(self.limbs.iter()) {
            chunk.copy_from_slice(&encode_field_elem(*limb));
        }
        out
    }

    /// Generate a key by rejection sampling.
    ///
    /// `fill` must fill an 8-byte buffer and return `true`, or return `false`
    /// to abort. Each sample is interpreted little-endian and accepted only
    /// when it is below the Goldilocks modulus. Each limb allows at most 1024
    /// samples; exceeding that bound returns `None`.
    pub fn generate_with<F: FnMut(&mut [u8]) -> bool>(mut fill: F) -> Option<Self> {
        let mut limbs = [Val::ZERO; PRF_KEY_ELEMS];
        for limb in &mut limbs {
            let mut accepted = None;
            for _ in 0..MAX_LIMB_ATTEMPTS {
                let mut bytes = [0u8; 8];
                if !fill(&mut bytes) {
                    return None;
                }
                let raw = u64::from_le_bytes(bytes);
                if raw < Val::ORDER_U64 {
                    accepted = Some(Val::new(raw));
                    break;
                }
            }
            *limb = accepted?;
        }
        Some(Self { limbs })
    }

    /// Generate a key from the operating-system CSPRNG through `rand10`.
    ///
    /// Native only. On `wasm32`, callers must use [`PrfKey::generate_with`]
    /// with WebCrypto or `getrandom`, so this function is not compiled there.
    #[cfg(all(feature = "rand10", not(target_arch = "wasm32")))]
    pub fn generate() -> Self {
        use rand10::Rng;

        let mut rng = rand10::rng();
        Self::generate_with(|bytes| {
            rng.fill_bytes(bytes);
            true
        })
        .expect("OS CSPRNG must fill a key buffer")
    }
}

/// Canonical initial state for the keyed sponge.
///
/// Lanes 8, 9 and 10 are `key[i] + PRF_CAPACITY_TAGS[i]`; lane 11 stays zero.
/// The four-lane capacity size is unchanged from the unkeyed profile.
pub fn prf_initial_state(key: &PrfKey) -> [Val; STATE_WIDTH] {
    let mut state = [Val::ZERO; STATE_WIDTH];
    for (lane, (limb, tag)) in key
        .limbs
        .iter()
        .zip(PRF_CAPACITY_TAGS.iter())
        .enumerate()
    {
        state[RATE + lane] = *limb + *tag;
    }
    state
}

/// Native field PRF: `Poseidon2<12>` keyed sponge, digest lanes `0..4`.
///
/// The construction is deterministic in `(key, domain, context)`.
pub fn prf_native(key: &PrfKey, domain: Val, context: Val) -> Digest {
    let mut row = [Val::ZERO; super::profile::HASH_COLS];
    write_prf_row(&mut row, key, domain, context).expect("fixed PRF row width")
}

/// Canonical little-endian byte transport for the PRF.
///
/// The key is exactly 24 bytes (three canonical Goldilocks elements); `domain`
/// and `context` are exactly one canonical element each. The output is
/// `DIGEST_BYTES` canonical LE elements. Partial or non-canonical inputs are
/// rejected.
pub fn prf_bytes(
    key: &[u8; 24],
    domain: [u8; 8],
    context: [u8; 8],
) -> Option<[u8; DIGEST_BYTES]> {
    let key = PrfKey::from_canonical_bytes(*key)?;
    let domain = decode_field_elem(&domain)?;
    let context = decode_field_elem(&context)?;
    Some(encode_digest(&prf_native(&key, domain, context)))
}

/// Write one PRF block into `row` and return the digest.
///
/// `row` must be exactly [`SpongeBlock::width`] columns. Shape failure leaves
/// the slice unchanged.
pub fn write_prf_row(
    row: &mut [Val],
    key: &PrfKey,
    domain: Val,
    context: Val,
) -> Option<Digest> {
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
/// The initial capacity expressions are `key[i] + PRF_CAPACITY_TAGS[i]` for
/// lanes 8, 9 and 10; lane 11 is zero. The rate lanes start at zero, the message
/// expressions are `[domain, context]` and the upstream Pad10 absorption,
/// permutation rounds and capacity lanes are all constrained by
/// [`SpongeBlock::eval_block`]. The returned columns address the digest limbs of
/// this row and can be bound to public values or another constrained gadget.
pub fn eval_prf<AB: AirBuilder<F = Val>>(
    builder: &mut AB,
    row: &[AB::Var],
    key: [AB::Expr; PRF_KEY_ELEMS],
    domain: AB::Expr,
    context: AB::Expr,
) -> [AB::Var; DIGEST_ELEMS] {
    let mut initial: [AB::Expr; STATE_WIDTH] = core::array::from_fn(|_| AB::Expr::ZERO);
    for (lane, (limb, tag)) in key.into_iter().zip(PRF_CAPACITY_TAGS.iter()).enumerate() {
        initial[RATE + lane] = limb + *tag;
    }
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

/// High-level key policy.
///
/// Rejects an all-zero key (no secret entropy) and any key whose keyed capacity
/// lane would become zero (`key[i] == -PRF_CAPACITY_TAGS[i]`), which would make
/// that lane public. The circuit accepts any canonical key; this is a
/// caller/API policy.
pub fn prf_key_is_acceptable(key: &PrfKey) -> bool {
    if key.limbs.iter().all(|limb| *limb == Val::ZERO) {
        return false;
    }
    key.limbs
        .iter()
        .zip(PRF_CAPACITY_TAGS.iter())
        .all(|(limb, tag)| *limb + *tag != Val::ZERO)
}

/// Alias of [`prf_key_is_acceptable`] for callers that prefer a validation
/// verb. Returns `true` when the key is acceptable.
pub fn validate_prf_key(key: &PrfKey) -> bool {
    prf_key_is_acceptable(key)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn profile_revision_and_tags_are_fixed_and_distinct() {
        assert_eq!(PRF_REVISION, 2);
        assert_eq!(PRF_KEY_ELEMS, 3);
        assert_eq!(PRF_DOMAIN, 0x5052_4632);
        assert_eq!(PRF_MESSAGE_LEN, 2);
        assert_eq!(PRF_CAPACITY_TAG_ASCII.len(), 25);
        assert_eq!(PRF_CAPACITY_TAGS.len(), PRF_KEY_ELEMS);

        assert_eq!(
            PRF_CAPACITY_TAGS[0].as_canonical_u64(),
            u64::from_le_bytes(*b"RCG-GOLD")
        );
        assert_eq!(
            PRF_CAPACITY_TAGS[1].as_canonical_u64(),
            u64::from_le_bytes(*b"ILOCKS-P")
        );
        assert_eq!(
            PRF_CAPACITY_TAGS[2].as_canonical_u64(),
            u64::from_le_bytes(*b"RF-CAP/v")
        );
        assert_ne!(PRF_CAPACITY_TAGS[0], PRF_CAPACITY_TAGS[1]);
        assert_ne!(PRF_CAPACITY_TAGS[1], PRF_CAPACITY_TAGS[2]);
        assert_ne!(PRF_CAPACITY_TAGS[0], PRF_CAPACITY_TAGS[2]);
        for tag in PRF_CAPACITY_TAGS {
            assert_ne!(tag, Val::ZERO);
        }
    }

    #[test]
    fn initial_state_keys_only_the_three_capacity_lanes() {
        let key = PrfKey::from_limbs([Val::new(1), Val::new(2), Val::new(3)]);
        let state = prf_initial_state(&key);
        for lane in 0..RATE {
            assert_eq!(state[lane], Val::ZERO);
        }
        assert_eq!(state[RATE], Val::new(1) + PRF_CAPACITY_TAGS[0]);
        assert_eq!(state[RATE + 1], Val::new(2) + PRF_CAPACITY_TAGS[1]);
        assert_eq!(state[RATE + 2], Val::new(3) + PRF_CAPACITY_TAGS[2]);
        assert_eq!(state[RATE + 3], Val::ZERO);
    }

    #[test]
    fn canonical_bytes_round_trip_and_reject_noncanonical() {
        let key = PrfKey::from_limbs([Val::new(7), Val::new(0x1234), Val::ZERO]);
        let bytes = key.to_canonical_bytes();
        assert_eq!(PrfKey::from_canonical_bytes(bytes), Some(key));

        let mut bad = bytes;
        bad[8..16].copy_from_slice(&Val::ORDER_U64.to_le_bytes());
        assert_eq!(PrfKey::from_canonical_bytes(bad), None);
    }

    #[test]
    fn generate_with_retries_out_of_range_and_rejects_fill_failure() {
        let script = [
            Val::ORDER_U64,
            Val::ORDER_U64 + 5,
            5,
            6,
            Val::ORDER_U64,
            7,
        ];
        let mut index = 0;
        let key = PrfKey::generate_with(|bytes| {
            let value = script[index];
            index += 1;
            bytes.copy_from_slice(&value.to_le_bytes());
            true
        })
        .expect("in-range samples after rejection");
        assert_eq!(
            key,
            PrfKey::from_limbs([Val::new(5), Val::new(6), Val::new(7)])
        );
        // Rejection consumed one extra sample for limb 0 and one for limb 2.
        assert_eq!(index, 6);

        assert_eq!(PrfKey::generate_with(|_| false), None);

        let mut attempts = 0;
        assert_eq!(
            PrfKey::generate_with(|bytes| {
                attempts += 1;
                bytes.copy_from_slice(&Val::ORDER_U64.to_le_bytes());
                true
            }),
            None
        );
        assert_eq!(attempts, MAX_LIMB_ATTEMPTS);
    }

    #[cfg(all(feature = "rand10", not(target_arch = "wasm32")))]
    #[test]
    fn generate_uses_the_os_csprng_natively() {
        let key = PrfKey::generate();
        for limb in key.limbs() {
            assert!(limb.as_canonical_u64() < Val::ORDER_U64);
        }
        assert!(prf_key_is_acceptable(&key));
    }

    #[test]
    fn key_policy_rejects_zero_and_capacity_collisions() {
        assert!(!prf_key_is_acceptable(&PrfKey::from_limbs([
            Val::ZERO,
            Val::ZERO,
            Val::ZERO
        ])));
        assert!(!validate_prf_key(&PrfKey::from_limbs([
            Val::ZERO,
            Val::ZERO,
            Val::ZERO
        ])));

        for lane in 0..PRF_KEY_ELEMS {
            let mut limbs = [Val::ZERO; PRF_KEY_ELEMS];
            limbs[lane] = -PRF_CAPACITY_TAGS[lane];
            // Make the key non-zero in another lane so only the capacity
            // collision can be the reason for rejection.
            if lane == 0 {
                limbs[1] = Val::ONE;
            }
            assert!(!prf_key_is_acceptable(&PrfKey::from_limbs(limbs)));
        }

        assert!(prf_key_is_acceptable(&PrfKey::from_limbs([
            Val::ONE,
            Val::ZERO,
            Val::ZERO
        ])));
        assert!(validate_prf_key(&PrfKey::from_limbs([
            Val::new(0x1234_5678),
            Val::ZERO,
            Val::ZERO
        ])));
    }

    #[test]
    fn row_shape_is_enforced_without_mutation() {
        let key = PrfKey::from_limbs([Val::ONE, Val::ZERO, Val::ZERO]);
        let mut short = [Val::new(7); SpongeBlock::width() - 1];
        assert!(write_prf_row(&mut short, &key, Val::new(2), Val::new(3)).is_none());
        assert_eq!(short, [Val::new(7); SpongeBlock::width() - 1]);
    }
}
