//! `zakura`: an independent transparent ZKP namespace backed by
//! Zakura Common's Halo2/Pasta implementation.
//!
//! This module is opt-in (`--features zakura`) and does not change any
//! existing algorithm, ABI, archive, or wire format.  It exposes:
//!
//! - reviewed compile-time profiles ([`profile`]),
//! - canonical big-endian `Fp`/proof/instance codecs ([`codec`]),
//! - small built-in circuits ([`circuits`]),
//! - deterministic prepare, prove and pinned verify with bounded in-process
//!   key handles ([`registry`]),
//! - the `rustcrypto_zakura_*` C ABI ([`ffi`]).
//!
//! Trust boundaries: prepared handles bind the trusted built-in/compile-time
//! external descriptor (id/version/origin/digest/shape/k) together with the
//! pinned canonical `params_digest` and unchanged v1 `vk_digest`.  Public
//! params artifacts are validated against the pinned deterministic
//! `Params::new(k)` digests (k=8..15); cache sizes count serialized body bytes
//! only (count 4, 16 MiB) and are not an RSS/PK/VK/Arc bound.  The handle table
//! bounds live+pending to 64 with RAII reservations before keygen, and costly
//! params/keygen work admits `MAX_CONCURRENT_KEYGEN` operations (default 1).
//! Secret witness copies use RAII zeroization in prover builds; OS entropy
//! failure returns `RandomFailed` (no fallback) and verify-only needs none.
//!
//! Upstream `zakura-halo2-proofs` 4.0.0 has no public VK/PK serialization, so
//! the first integration keeps prepared keys in bounded handles instead of
//! inventing a non-upstream key format.  See `docs/adr/ADR-0105-zakura.md`.

pub mod circuits;
pub mod codec;
pub mod external;
pub mod ffi;
pub mod gadget_circuits;
pub mod profile;
pub mod range_lookup;
pub mod registry;

use core::ffi::c_int;

/// Zakura-namespace error categories, mapped to the existing RustCrypto status
/// codes so Nim/Rust callers see one consistent integer ABI.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ZakuraError {
    /// Bad handle.
    InvalidHandle,
    /// Unknown built-in circuit id.
    UnknownCircuit,
    /// Registered external circuit ids are not enabled in this build.
    UnsupportedCircuit,
    /// Unsupported profile id.
    UnsupportedProfile,
    /// Wrong profile/circuit/version/k binding.
    VersionMismatch,
    /// Structurally invalid length.
    InvalidLength,
    /// Noncanonical or out-of-range field element.
    InvalidFieldElement,
    /// Malformed proof envelope.
    InvalidProofFormat,
    /// Wrong instance shape or count.
    InvalidPublicInputCount,
    /// Resource limit exceeded.
    ResourceLimit,
    /// Invalid `k`, parameter or handle argument.
    InvalidParameter,
    /// Circuit keygen failed.
    InvalidCircuitData,
    /// Witness decode or proving failed.
    InvalidWitness,
    /// OS entropy failed.
    RandomFailed,
    /// Pinned VK digest mismatch.
    VerifyingKeyMismatch,
    /// Capability not compiled into this profile (for example `prove` in a
    /// verifier-only build).
    UnsupportedCapability,
    /// Internal lock/state failure.
    InternalError,
}

impl ZakuraError {
    /// Maps to the frozen RustCrypto C status codes.
    pub fn status(self) -> c_int {
        match self {
            Self::InvalidHandle => crate::RUSTCRYPTO_ERR_INVALID_PARAMETER,
            Self::UnknownCircuit => crate::RUSTCRYPTO_ERR_INVALID_CIRCUIT_DATA,
            Self::UnsupportedCircuit => crate::RUSTCRYPTO_ERR_UNSUPPORTED_PROFILE,
            Self::UnsupportedProfile => crate::RUSTCRYPTO_ERR_UNSUPPORTED_PROFILE,
            Self::VersionMismatch => crate::RUSTCRYPTO_ERR_VERSION_MISMATCH,
            Self::InvalidLength => crate::RUSTCRYPTO_ERR_INVALID_LENGTH,
            Self::InvalidFieldElement => crate::RUSTCRYPTO_ERR_INVALID_FIELD_ELEMENT,
            Self::InvalidProofFormat => crate::RUSTCRYPTO_ERR_INVALID_PROOF_FORMAT,
            Self::InvalidPublicInputCount => crate::RUSTCRYPTO_ERR_INVALID_PUBLIC_INPUT_COUNT,
            Self::ResourceLimit => crate::RUSTCRYPTO_ERR_RESOURCE_LIMIT,
            Self::InvalidParameter => crate::RUSTCRYPTO_ERR_INVALID_PARAMETER,
            Self::InvalidCircuitData => crate::RUSTCRYPTO_ERR_INVALID_CIRCUIT_DATA,
            Self::InvalidWitness => crate::RUSTCRYPTO_ERR_INVALID_WITNESS,
            Self::RandomFailed => crate::RUSTCRYPTO_ERR_RANDOM_FAILED,
            Self::VerifyingKeyMismatch => crate::RUSTCRYPTO_ERR_INVALID_VERIFYING_KEY,
            Self::UnsupportedCapability => crate::RUSTCRYPTO_ERR_UNSUPPORTED_PROFILE,
            Self::InternalError => crate::RUSTCRYPTO_ERR_PANIC,
        }
    }
}

pub use codec::{
    CODEC_VERSION, INSTANCES_MAGIC, PARAMS_ARTIFACT_MAGIC, PARAMS_MAGIC, PK_DIGEST_MAGIC,
    PROOF_MAGIC, VK_DIGEST_MAGIC, params_artifact_body_len,
};
pub use external::{
    ApprovedCircuit, ExternalCircuitProfile, encode_external_instances, prepare_external,
    prove_external,
};
pub use profile::{
    CIRCUIT_CUBIC, CIRCUIT_MERKLE_MEMBERSHIP, CIRCUIT_POSEIDON_PREIMAGE, CIRCUIT_RANGE_U64,
    CIRCUIT_RANGE_U128, CIRCUIT_VALUE_CONSERVATION, CircuitDescriptor, CircuitOrigin,
    EXTERNAL_CIRCUIT_ID_BASE, MAX_K, MAX_PARAMS_ARTIFACT_LEN, MAX_PROOF_LEN, MAX_WITNESS_LEN,
    MIN_K, PARAMS_ARTIFACT_DERIVATION_REVISION, PARAMS_ARTIFACT_FORMAT_VERSION,
    PARAMS_ARTIFACT_HEADER_LEN, PARAMS_ARTIFACT_UPSTREAM_ENCODING_VERSION, PROFILE_VESTA_IPA,
    canonical_params_digest,
};
pub use registry::{
    DigestKind, MAX_CONCURRENT_KEYGEN, MAX_HANDLES, MAX_PARAMS_CACHE, MAX_PARAMS_CACHE_BYTES,
    ParamsCacheStats,
    PreparedKeys, digest_for_handle, encode_builtin_instances, load_params_artifact,
    params_artifact, params_cache_stats, params_digest, prepare, prepare_zero_checks, prepared,
    prove, release, validate_instances, validate_params_artifact, validate_proof,
    validate_vk_pinned, verify, verify_pinned,
};
