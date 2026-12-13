//! Plonky3 transparent STARK profile and generic AIR framework.
//!
//! This module is gated behind the `plonky3` Cargo feature. It exposes a
//! deliberately small, fixed crypto profile: Goldilocks base field, quintic
//! binomial extension challenge field, Poseidon2 width 12, and the Plonky3
//! hiding FRI PCS.
//!
//! The normal build contains only the generic AIR framework: the typed
//! engine, descriptor application frontend, bounded body codec, reusable
//! gadgets, the shared Poseidon2 constraint core and the profile constants.
//! Fixed v1 AIRs, their registry, envelopes, fixtures and C ABI are owned by
//! the independent `examples/plonky3-legacy-air` package and are not
//! compiled or published here.
//!
//! The profile is **experimental**. It has not been independently audited and
//! must not be enabled for mainnet asset custody.

pub mod application;
pub mod application_ffi;
pub mod application_hash;
pub mod application_merkle;
pub mod application_prf;
pub mod application_uint;
pub mod codec;
pub mod config;
pub mod descriptor;
pub mod engine;
pub mod error;
pub mod hash;
pub mod poseidon2_constraints;
pub mod profile;
pub mod security;

// Explicit generic re-exports. Fixed v1 identities, AIR IDs, wire magics and
// domains are intentionally absent from the library surface.
pub use application_prf::{
    PRF_CAPACITY_TAG_ASCII, PRF_CAPACITY_TAGS, PRF_CONTEXT_ELEMS, PRF_DOMAIN, PRF_KEY_ELEMS,
    PRF_MESSAGE_LEN, PRF_MULTI_DOMAIN, PRF_MULTI_MESSAGE_LEN, PRF_MULTI_PROFILE,
    PRF_MULTI_REVISION, PRF_REVISION, PrfKey, PrfKeyError, eval_prf, eval_prf_multi, prf_bytes,
    prf_bytes_multi, prf_initial_state, prf_key_is_acceptable, prf_native, prf_native_multi,
    validate_prf_key, write_prf_row, write_prf_row_multi,
};
pub use profile::{
    CAPACITY, CHALLENGE_DEGREE, CHALLENGE_FIELD_BITS, DIGEST_BYTES, DIGEST_ELEMS, EXTERNAL_ROUNDS,
    FIELD_BITS, FRI_BATCH_PROOF_OF_WORK_BITS, FRI_COMMIT_PROOF_OF_WORK_BITS, FRI_LOG_BLOWUP,
    FRI_LOG_FINAL_POLY_LEN, FRI_MAX_LOG_ARITY, FRI_NUM_QUERIES, FRI_QUERY_PROOF_OF_WORK_BITS,
    HASH_COLS, HASH_STATES, HIDING_RANDOM_CODEWORDS, HIDING_SALT_ELEMS, INTERNAL_ROUNDS,
    MAX_PROOF_BYTES, MAX_TRACE_ROWS, MAX_WITNESS_BYTES, MIN_TRACE_ROWS, MMCS_CAP_HEIGHT,
    OOD_PROOF_OF_WORK_BITS, RATE, STATE_WIDTH, TOTAL_ROUNDS, decode_digest, decode_field_elem,
    encode_digest, encode_field_elem,
};
