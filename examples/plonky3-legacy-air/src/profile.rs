//! Fixed v1 Plonky3 identity, shape, wire and domain constants.
//!
//! This is the compatibility profile formerly gated behind the library's
//! `plonky3-legacy` feature. It is owned by this independent package and is
//! not part of the generic `rustcrypto-ffi` public surface.
//!
//! Generic crypto configuration (field, challenge degree, Poseidon2 shape,
//! FRI/hiding parameters and canonical field/digest encoding) is re-exported
//! from the library so the two packages cannot drift on primitive constants.

use p3_goldilocks::Goldilocks;

pub use rust_crypto_ffi::plonky3::profile::{
    CAPACITY, CHALLENGE_DEGREE, CHALLENGE_FIELD_BITS, DIGEST_BYTES, DIGEST_ELEMS, EXTERNAL_ROUNDS,
    FIELD_BITS, FRI_BATCH_PROOF_OF_WORK_BITS, FRI_COMMIT_PROOF_OF_WORK_BITS, FRI_LOG_BLOWUP,
    FRI_LOG_FINAL_POLY_LEN, FRI_MAX_LOG_ARITY, FRI_NUM_QUERIES, FRI_QUERY_PROOF_OF_WORK_BITS,
    HASH_COLS, HASH_STATES, HIDING_RANDOM_CODEWORDS, HIDING_SALT_ELEMS, INTERNAL_ROUNDS,
    MAX_PROOF_BYTES, MAX_TRACE_ROWS, MAX_WITNESS_BYTES, MMCS_CAP_HEIGHT, OOD_PROOF_OF_WORK_BITS,
    RATE, STATE_WIDTH, TOTAL_ROUNDS, decode_digest, decode_field_elem, encode_digest,
    encode_field_elem,
};

/// Fixed v1 binary Merkle statement depth.
pub const MERKLE_DEPTH: usize = 32;

/// Wire/envelope profile id. Bumping this invalidates every stored proof.
pub const PROFILE_ID: u32 = 0x5033_0001;
/// Profile revision. Bumped for any parameter or AIR layout change.
pub const PROFILE_REVISION: u32 = 1;

/// AIR registry ids. Unknown ids are rejected before any decoding.
pub const AIR_POSEIDON2_PREIMAGE: u32 = 1;
pub const AIR_MERKLE_PATH1: u32 = 2;
pub const AIR_MERKLE_PATH2: u32 = 3;
pub const AIR_COMPOSITE: u32 = 4;
pub const AIR_U128_GADGET: u32 = 5;
pub const AIR_U64_ADD: u32 = 6;
pub const AIR_U80_ADD: u32 = 7;
pub const AIR_HASH_CHAIN: u32 = 8;
pub const AIR_U64_SUB: u32 = 9;

/// The fixed v1 trace is padded to a power of two at least this large. The
/// hiding PCS requires `N >= 2 * (num_queries + challenge_dimension *
/// opening_points)`, i.e. at least 74 rows here; 128 leaves room for the
/// registered statements.
pub const PADDED_TRACE_ROWS: usize = 128;
/// The v1 proof's committed degree bits: base trace 2^7, doubled by hiding FRI.
pub const COMMITTED_DEGREE_BITS: usize = 8;

/// Maximum public-value bytes accepted by the v1 C ABI (4 field elements).
pub const MAX_PUBLIC_VALUE_BYTES: usize = DIGEST_BYTES;
/// Maximum v1 public envelope: 26-byte header plus the largest AIR's 8 elements.
pub const MAX_PUBLIC_ENVELOPE_BYTES: usize = 26 + 8 * 8;

/// Domain separation tags placed in the capacity part of the Poseidon2 state.
pub const DOMAIN_PREIMAGE: u64 = 1;
pub const DOMAIN_MERKLE_LEAF: u64 = 2;
pub const DOMAIN_MERKLE_INTERNAL: u64 = 3;
pub const DOMAIN_GADGET: u64 = 4;
pub const DOMAIN_PADDING: u64 = 5;

/// P3 PRF envelope magic.
pub const PROOF_MAGIC: [u8; 8] = *b"RCP3PRF1";
/// P3 public/expected-value envelope magic.
pub const PUBLIC_MAGIC: [u8; 8] = *b"RCP3PUB1";
/// P3 approved-artifact envelope magic (reserved for preprocessing).
pub const ARTIFACT_MAGIC: [u8; 8] = *b"RCP3ART1";
/// Current envelope version.
pub const ENVELOPE_VERSION: u16 = 1;

/// Decodes exactly `STATE_WIDTH` canonical field elements, used for the
/// preimage witness and for a gadget's fixed witness schema.
pub fn decode_state(bytes: &[u8]) -> Option<[Goldilocks; STATE_WIDTH]> {
    if bytes.len() != STATE_WIDTH * 8 {
        return None;
    }
    let mut out = [Goldilocks::new(0); STATE_WIDTH];
    for (i, chunk) in bytes.chunks_exact(8).enumerate() {
        out[i] = decode_field_elem(chunk)?;
    }
    Some(out)
}

pub fn encode_state(state: &[Goldilocks; STATE_WIDTH]) -> [u8; STATE_WIDTH * 8] {
    let mut out = [0u8; STATE_WIDTH * 8];
    for (i, value) in state.iter().enumerate() {
        out[i * 8..(i + 1) * 8].copy_from_slice(&encode_field_elem(*value));
    }
    out
}

/// Decodes a 32-byte canonical Merkle digest (4 Goldilocks elements).
pub fn decode_merkle_digest(bytes: &[u8]) -> Option<[Goldilocks; DIGEST_ELEMS]> {
    decode_digest(bytes)
}

/// Internal node hash: `H(left || right)` with a capacity domain tag.
pub fn merkle_internal(
    left: &[Goldilocks; DIGEST_ELEMS],
    right: &[Goldilocks; DIGEST_ELEMS],
) -> [Goldilocks; DIGEST_ELEMS] {
    let mut input = [Goldilocks::new(0); RATE];
    input[..DIGEST_ELEMS].copy_from_slice(left);
    input[DIGEST_ELEMS..].copy_from_slice(right);
    super::hash::compress(DOMAIN_MERKLE_INTERNAL, &input)
}

/// Leaf hash: `H(leaf || 0^4)` with a distinct capacity domain tag.
pub fn merkle_leaf(leaf: &[Goldilocks; DIGEST_ELEMS]) -> [Goldilocks; DIGEST_ELEMS] {
    let mut input = [Goldilocks::new(0); RATE];
    input[..DIGEST_ELEMS].copy_from_slice(leaf);
    super::hash::compress(DOMAIN_MERKLE_LEAF, &input)
}

/// Preimage compression: `H(preimage || 0^4)` with a capacity domain tag.
pub fn preimage_digest(preimage: &[Goldilocks; RATE]) -> [Goldilocks; DIGEST_ELEMS] {
    super::hash::compress(DOMAIN_PREIMAGE, preimage)
}
