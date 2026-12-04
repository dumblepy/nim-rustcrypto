//! Generic Plonky3 profile constants and canonical encoding helpers.
//!
//! Everything a verifier accepts is derived from these compile-time constants.
//! A proof never selects its own field, hash, FRI parameters, AIR layout or
//! proof-size budget.
//!
//! This module deliberately contains no AIR identity, revision, wire magic,
//! fixed statement shape or v1 domain tag. Application identity lives in
//! [`super::descriptor`], and external/legacy consumers own their AIR IDs,
//! witness/public schemas and envelope magics.

use p3_field::PrimeField64;
use p3_goldilocks::Goldilocks;

/// Goldilocks modulus is `2^64 - 2^32 + 1`.
pub const FIELD_BITS: usize = 64;
/// The challenge field is the degree-5 binomial extension, i.e. a 320-bit
/// field. Its two-adicity is 33.
pub const CHALLENGE_DEGREE: usize = 5;
pub const CHALLENGE_FIELD_BITS: usize = FIELD_BITS * CHALLENGE_DEGREE;

/// Poseidon2 over Goldilocks, width 12: rate 8, capacity 4.
pub const STATE_WIDTH: usize = 12;
pub const RATE: usize = 8;
pub const CAPACITY: usize = 4;
/// Application digest: 4 Goldilocks elements = 256 bits.
pub const DIGEST_ELEMS: usize = 4;
pub const DIGEST_BYTES: usize = DIGEST_ELEMS * 8;

pub const EXTERNAL_ROUNDS: usize = 8;
pub const INTERNAL_ROUNDS: usize = 22;
pub const TOTAL_ROUNDS: usize = EXTERNAL_ROUNDS + INTERNAL_ROUNDS;

/// Hash-core columns: one state before the permutation, then one state after
/// each of the 30 rounds.
pub const HASH_STATES: usize = TOTAL_ROUNDS + 1;
pub const HASH_COLS: usize = HASH_STATES * STATE_WIDTH;

/// FRI blowup is 2^5 = 32. Together with 48 queries and 16 bits of query
/// grinding the upstream proven report targets the 128-bit commitment
/// collision cap for registered application AIRs (checked by
/// `security::proven_security_bits` in tests). There is no margin above 128.
pub const FRI_LOG_BLOWUP: usize = 5;
pub const FRI_LOG_FINAL_POLY_LEN: usize = 0;
pub const FRI_MAX_LOG_ARITY: usize = 1;
pub const FRI_NUM_QUERIES: usize = 48;
pub const FRI_BATCH_PROOF_OF_WORK_BITS: usize = 16;
pub const FRI_COMMIT_PROOF_OF_WORK_BITS: usize = 0;
pub const FRI_QUERY_PROOF_OF_WORK_BITS: usize = 16;
pub const OOD_PROOF_OF_WORK_BITS: usize = 16;
/// Hiding FRI random codewords. Must be at least the challenge dimension (5).
pub const HIDING_RANDOM_CODEWORDS: usize = CHALLENGE_DEGREE;
/// Per-leaf salt elements for the hiding Merkle MMCS. 4 * 64 = 256 bits.
pub const HIDING_SALT_ELEMS: usize = 4;
/// Merkle cap height for the PCS commitments (1 root).
pub const MMCS_CAP_HEIGHT: usize = 0;

/// Minimum base trace height accepted by the generic engine and descriptor
/// validation. The hiding PCS requires
/// `N >= 2 * (num_queries + challenge_dimension * opening_points)`, i.e. at
/// least 74 rows here; 128 leaves room for application statements.
pub const MIN_TRACE_ROWS: usize = 128;
/// Upper bound for the base trace height. Larger traces are rejected before
/// allocation so an untrusted witness cannot force an unbounded proof attempt.
pub const MAX_TRACE_ROWS: usize = 1 << 14;

/// Hard proof envelope cap. 1 MiB is the initial ICP transport candidate from
/// the branch rule, not a claim that 1 MiB of ingress is free.
pub const MAX_PROOF_BYTES: usize = 1 << 20;
/// Maximum witness bytes accepted by the generic C ABI.
pub const MAX_WITNESS_BYTES: usize = 1 << 16;

/// Canonical Goldilocks element encoding: little-endian `u64`, reduced value
/// strictly below the modulus. Non-canonical encodings are rejected rather
/// than silently reduced.
pub fn decode_field_elem(bytes: &[u8]) -> Option<Goldilocks> {
    let raw = u64::from_le_bytes(bytes.get(..8)?.try_into().ok()?);
    // Goldilocks is not a Montgomery representation at the wire level, so the
    // canonical check is against the prime modulus.
    if raw >= Goldilocks::ORDER_U64 {
        return None;
    }
    Some(Goldilocks::new(raw))
}

pub fn encode_field_elem(value: Goldilocks) -> [u8; 8] {
    value.as_canonical_u64().to_le_bytes()
}

/// Decodes exactly `DIGEST_ELEMS` canonical Goldilocks elements.
pub fn decode_digest(bytes: &[u8]) -> Option<[Goldilocks; DIGEST_ELEMS]> {
    if bytes.len() != DIGEST_BYTES {
        return None;
    }
    let mut out = [Goldilocks::new(0); DIGEST_ELEMS];
    for (i, chunk) in bytes.chunks_exact(8).enumerate() {
        out[i] = decode_field_elem(chunk)?;
    }
    Some(out)
}

pub fn encode_digest(values: &[Goldilocks; DIGEST_ELEMS]) -> [u8; DIGEST_BYTES] {
    let mut out = [0u8; DIGEST_BYTES];
    for (i, value) in values.iter().enumerate() {
        out[i * 8..(i + 1) * 8].copy_from_slice(&encode_field_elem(*value));
    }
    out
}
