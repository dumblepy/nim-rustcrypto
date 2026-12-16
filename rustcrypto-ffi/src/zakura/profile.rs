//! Reviewed, compile-time profiles for the Zakura/Pasta transparent ZKP
//! namespace.
//!
//! A profile is the single source of truth for the wire shape that the C ABI
//! accepts:
//!
//! - profile id (curve / PCS / transcript family),
//! - circuit id and application-owned circuit version,
//! - accepted `k` range,
//! - public-instance column layout (one length per column),
//! - witness encoding length and schema revision.
//!
//! Nothing here is read from the network.  A caller can select only ids that
//! are registered in this module, and an id/version mismatch is rejected
//! before witness or proof bytes are decoded.

/// Zakura Vesta/IPA profile (`Fp` base field, Blake2b transcript, IPA PCS).
///
/// The profile intentionally does not reuse any `RCH2IP*` magic or BN254
/// field/encoding.  The scaffold is a new namespace so that BN254 and Pasta
/// values can never be mixed accidentally.
pub const PROFILE_VESTA_IPA: u32 = 1;

/// First circuit id reserved for application-registered external circuits.
///
/// Built-in ids stay below this value so an external adapter can never shadow a
/// built-in circuit.
pub const EXTERNAL_CIRCUIT_ID_BASE: u32 = 0x1_0000;

/// Built-in cubic circuit (`out = x^3 + x + 5`).
pub const CIRCUIT_CUBIC: u32 = 1;
/// Built-in private Poseidon preimage circuit.
pub const CIRCUIT_POSEIDON_PREIMAGE: u32 = 2;
/// Built-in u64 range/amount circuit.
pub const CIRCUIT_RANGE_U64: u32 = 3;
/// Built-in 2-in/2-out value-conservation circuit with domain binding.
pub const CIRCUIT_VALUE_CONSERVATION: u32 = 4;
/// Built-in fixed depth-32 Poseidon Merkle membership circuit.
pub const CIRCUIT_MERKLE_MEMBERSHIP: u32 = 5;
/// Built-in u128 range/amount circuit.
pub const CIRCUIT_RANGE_U128: u32 = 6;
/// Built-in conditional-select circuit.
pub const CIRCUIT_CONDITIONAL_SELECT: u32 = 7;
/// Built-in equality/non-zero circuit.
pub const CIRCUIT_EQUALITY_NONZERO: u32 = 8;
/// Built-in note-commitment circuit.
pub const CIRCUIT_NOTE_COMMITMENT: u32 = 9;
/// Built-in nullifier circuit.
pub const CIRCUIT_NULLIFIER: u32 = 10;
/// Built-in arbitrary-depth Merkle membership circuit.
pub const CIRCUIT_ARBITRARY_DEPTH_MERKLE: u32 = 11;
/// Built-in u128 2-in/2-out conservation circuit with a domain-bound
/// Poseidon statement commitment (circuit id 12, version 1).
pub const CIRCUIT_U128_CONSERVATION: u32 = 12;

/// Lower/upper bound used by the built-in profiles.  `k` above 15 is rejected
/// by the wrapper even though upstream can go higher; bounded artifacts keep
/// memory and cold-start costs reviewable.
pub const MIN_K: u32 = 8;
pub const MAX_K: u32 = 15;

/// Maximum accepted witness length (1 MiB).
pub const MAX_WITNESS_LEN: usize = 1024 * 1024;
/// Maximum accepted proof length (1 MiB).
pub const MAX_PROOF_LEN: usize = 1024 * 1024;
/// Maximum number of public-instance columns.
pub const MAX_INSTANCE_COLUMNS: usize = 8;
/// Maximum number of public-instance values across all columns.
pub const MAX_INSTANCE_VALUES: usize = 4096;
/// Canonical external field encoding size (big-endian `Fp`).
pub const FIELD_LEN: usize = 32;
/// Witness length for [`CIRCUIT_U128_CONSERVATION`]:
/// four little-endian u128 values (4 * 16 bytes) followed by a canonical
/// 32-byte big-endian `Fp` domain value.
pub const U128_CONSERVATION_WITNESS_LEN: usize = 4 * 16 + FIELD_LEN;
/// SHA-256 digest length used for pinned artifact identities.
pub const DIGEST_LEN: usize = 32;

/// Public params artifact format version.
pub const PARAMS_ARTIFACT_FORMAT_VERSION: u32 = 1;
/// Deterministic `Params::new(k)` derivation revision.
pub const PARAMS_ARTIFACT_DERIVATION_REVISION: u32 = 1;
/// Upstream `Params::write` encoding version.
pub const PARAMS_ARTIFACT_UPSTREAM_ENCODING_VERSION: u32 = 1;

/// Pinned SHA-256 `params_digest` values for the deterministic upstream
/// `Params::new(k)` generator (`k = MIN_K..=MAX_K`, derivation revision 1,
/// upstream encoding version 1).
///
/// These constants are the wrapper's trust anchor for public params artifacts:
/// an artifact whose body hashes to anything else is rejected even when its
/// inner SHA-256 header is self-consistent.  They were generated once with the
/// pinned `zakura-halo2-proofs` 4.0.0 `Params::new(k)` and are independently
/// mirrored in `tests/fixtures/zakura/params_digests.txt`.  Updating this table
/// requires bumping the derivation/encoding revision and reviewing the new
/// fixture provenance; never adopt a caller-supplied artifact digest as the
/// canonical value.
pub const CANONICAL_PARAMS_DIGESTS: [(u32, [u8; DIGEST_LEN]); 8] = [
    (
        8,
        [
            0xd8, 0xf7, 0xf2, 0x9d, 0x5d, 0x81, 0xa0, 0x19, 0x5c, 0xbb, 0xb7, 0x2a, 0xc4, 0x0c,
            0xad, 0x4b, 0xdd, 0x4e, 0x2a, 0x50, 0x1d, 0x94, 0x66, 0x35, 0xd2, 0xe9, 0x86, 0x60,
            0x3c, 0x67, 0x6f, 0x64,
        ],
    ),
    (
        9,
        [
            0x6b, 0xb9, 0x78, 0x30, 0x22, 0x85, 0xe9, 0x28, 0x49, 0xd2, 0x1d, 0x11, 0xa8, 0x7f,
            0xca, 0xd8, 0x0e, 0xd5, 0x4c, 0x70, 0xb7, 0xcf, 0xec, 0x5c, 0x07, 0x1e, 0xff, 0xd1,
            0x80, 0xae, 0xeb, 0xbf,
        ],
    ),
    (
        10,
        [
            0xa7, 0x61, 0x5f, 0x17, 0x12, 0x00, 0xa7, 0x8c, 0x26, 0xb0, 0x0f, 0x33, 0xb7, 0xa0,
            0xa1, 0xe4, 0x4a, 0xe9, 0x26, 0x1d, 0x83, 0xdc, 0xae, 0xb5, 0x0c, 0x7d, 0x24, 0x74,
            0x9d, 0xaa, 0xf6, 0x4d,
        ],
    ),
    (
        11,
        [
            0x4f, 0xe9, 0x36, 0x2e, 0x86, 0x47, 0x4b, 0xea, 0xbc, 0x68, 0x1d, 0xfa, 0xfb, 0x75,
            0x2b, 0x40, 0xe1, 0x74, 0x5a, 0x05, 0x34, 0x25, 0x1d, 0x0b, 0xcb, 0x34, 0x9c, 0x33,
            0x41, 0x3d, 0xea, 0xca,
        ],
    ),
    (
        12,
        [
            0x79, 0x12, 0x73, 0x82, 0x8d, 0x65, 0xb7, 0xf4, 0x6a, 0xc4, 0xc6, 0xc2, 0x75, 0x24,
            0x4c, 0x9a, 0x0b, 0xc2, 0x26, 0x65, 0x65, 0x57, 0x61, 0xe9, 0xd0, 0xf4, 0xbb, 0xb2,
            0xa7, 0x87, 0x40, 0x69,
        ],
    ),
    (
        13,
        [
            0xec, 0x92, 0xd2, 0x6d, 0x07, 0x3a, 0xac, 0x44, 0x9e, 0x3d, 0x75, 0x99, 0x2d, 0x89,
            0xdc, 0x9b, 0x02, 0x95, 0x02, 0x0d, 0x7b, 0xb6, 0x07, 0x56, 0x42, 0xde, 0x9c, 0x78,
            0x31, 0x5a, 0x78, 0xa2,
        ],
    ),
    (
        14,
        [
            0x25, 0x2d, 0x5b, 0xeb, 0x23, 0x33, 0x29, 0x7f, 0x0c, 0x50, 0x4c, 0x7e, 0x69, 0x5a,
            0x4f, 0x1f, 0x65, 0xd8, 0x38, 0x51, 0x5d, 0x4a, 0x08, 0xa5, 0x90, 0x2c, 0x75, 0x81,
            0x65, 0x39, 0x52, 0xf5,
        ],
    ),
    (
        15,
        [
            0x5e, 0xf9, 0xc8, 0xa5, 0x21, 0xf7, 0x31, 0xc5, 0x33, 0x65, 0x18, 0x80, 0x01, 0x4a,
            0x2f, 0xd6, 0xd0, 0xd9, 0x96, 0xbd, 0xd2, 0xfb, 0x82, 0x18, 0x04, 0x09, 0x2f, 0xa8,
            0x51, 0x14, 0xee, 0xee,
        ],
    ),
];

/// Returns the pinned canonical generator digest for `k`, if in range.
pub fn canonical_params_digest(k: u32) -> Option<[u8; DIGEST_LEN]> {
    if !(MIN_K..=MAX_K).contains(&k) {
        return None;
    }
    CANONICAL_PARAMS_DIGESTS
        .iter()
        .find_map(|(candidate_k, digest)| (*candidate_k == k).then_some(*digest))
}

/// Public params artifact header length:
/// magic (8) + 6 u32 BE fields (24) + sha256(body) (32).
pub const PARAMS_ARTIFACT_HEADER_LEN: usize = 64;
/// Maximum encoded public params artifact length (`k = MAX_K`).
pub const MAX_PARAMS_ARTIFACT_LEN: usize =
    PARAMS_ARTIFACT_HEADER_LEN + 4 + (((1usize << MAX_K) * 2) + 2) * FIELD_LEN;

use super::gadget_circuits::{
    ARBITRARY_DEPTH_MERKLE_PROFILE, CONDITIONAL_SELECT_PROFILE, EQUALITY_NONZERO_PROFILE,
    NOTE_COMMITMENT_PROFILE, NULLIFIER_PROFILE,
};

/// Whether a prepared circuit is one of the reviewed built-ins or a
/// compile-time external adapter.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CircuitOrigin {
    /// Reviewed built-in circuit id (`< EXTERNAL_CIRCUIT_ID_BASE`).
    BuiltIn,
    /// Compile-time external circuit adapter (`>= EXTERNAL_CIRCUIT_ID_BASE`).
    External,
}

/// Trusted descriptor identity carried by every prepared handle.
///
/// Built-in descriptors have `circuit_digest = None`.  External descriptors
/// copy the id, version, digest and shape exclusively from the compile-time
/// `ApprovedCircuit::PROFILE`; nothing is ever taken from a proof, witness or
/// caller-supplied envelope.  `name` is intentionally excluded from the
/// descriptor because it is diagnostic only.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CircuitDescriptor {
    /// Built-in or external origin.
    pub origin: CircuitOrigin,
    /// Reviewed circuit id.
    pub circuit_id: u32,
    /// Application-owned circuit version.
    pub circuit_version: u32,
    /// External compile-time digest binding (`None` for built-in circuits).
    pub circuit_digest: Option<[u8; DIGEST_LEN]>,
    /// Minimum accepted `k`.
    pub min_k: u32,
    /// Maximum accepted `k`.
    pub max_k: u32,
    /// Public-instance column layout.
    pub instance_columns: &'static [usize],
    /// Exact witness encoding length.
    pub witness_len: usize,
}

/// Static description of one approved circuit.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CircuitProfile {
    /// Reviewed circuit id.
    pub circuit_id: u32,
    /// Application-owned circuit version.
    pub circuit_version: u32,
    /// Short human-readable name (not part of the wire format).
    pub name: &'static str,
    /// Minimum accepted `k`.
    pub min_k: u32,
    /// Maximum accepted `k`.
    pub max_k: u32,
    /// Number of public-instance values in each column.
    pub instance_columns: &'static [usize],
    /// Exact witness encoding length.
    pub witness_len: usize,
}

impl CircuitProfile {
    /// Creates a const-friendly built-in profile.
    pub const fn new(
        circuit_id: u32,
        circuit_version: u32,
        name: &'static str,
        min_k: u32,
        max_k: u32,
        instance_columns: &'static [usize],
        witness_len: usize,
    ) -> Self {
        Self {
            circuit_id,
            circuit_version,
            name,
            min_k,
            max_k,
            instance_columns,
            witness_len,
        }
    }

    /// Validates a requested `k` against this profile and the global bound.
    pub fn validate_k(&self, k: u32) -> Result<(), crate::zakura::ZakuraError> {
        if k < self.min_k || k > self.max_k || k < MIN_K || k > MAX_K {
            return Err(crate::zakura::ZakuraError::InvalidParameter);
        }
        Ok(())
    }

    /// Total number of public-instance values.
    pub fn instance_value_count(&self) -> usize {
        self.instance_columns.iter().sum()
    }

    /// Builds the trusted descriptor identity for a built-in profile.
    pub const fn builtin_descriptor(&'static self) -> CircuitDescriptor {
        CircuitDescriptor {
            origin: CircuitOrigin::BuiltIn,
            circuit_id: self.circuit_id,
            circuit_version: self.circuit_version,
            circuit_digest: None,
            min_k: self.min_k,
            max_k: self.max_k,
            instance_columns: self.instance_columns,
            witness_len: self.witness_len,
        }
    }
}

/// Built-in cubic circuit profile.  Witness: one canonical BE `Fp`.
pub static CUBIC_PROFILE: CircuitProfile =
    CircuitProfile::new(CIRCUIT_CUBIC, 1, "cubic", MIN_K, MAX_K, &[1], FIELD_LEN);

/// Built-in Poseidon preimage profile.  Witness: two canonical BE `Fp`.
pub static POSEIDON_PREIMAGE_PROFILE: CircuitProfile = CircuitProfile::new(
    CIRCUIT_POSEIDON_PREIMAGE,
    1,
    "poseidon-preimage",
    MIN_K,
    MAX_K,
    &[1],
    2 * FIELD_LEN,
);

/// Built-in u64 range/amount profile.  Witness: one little-endian u64.
pub static RANGE_U64_PROFILE: CircuitProfile =
    CircuitProfile::new(CIRCUIT_RANGE_U64, 1, "range-u64", MIN_K, MAX_K, &[1], 8);

/// Built-in value-conservation profile.
///
/// Witness: four little-endian u64 values (`in0`, `in1`, `out0`, `out1`).
/// Public: `total_out` and a `domain_tag` field.  The circuit enforces u64
/// ranges and `in0 + in1 == out0 + out1 == total_out`, which is the
/// value-conservation core needed by shielded UTXO style applications.  The
/// domain tag is part of the statement but application-specific note
/// semantics (owner, nullifier, Merkle path) are intentionally not part of
/// this library.
pub static VALUE_CONSERVATION_PROFILE: CircuitProfile = CircuitProfile::new(
    CIRCUIT_VALUE_CONSERVATION,
    1,
    "value-conservation-2x2",
    9,
    MAX_K,
    &[2],
    4 * 8,
);

/// Built-in u128 range/amount profile.  Witness: one little-endian u128.
pub static RANGE_U128_PROFILE: CircuitProfile =
    CircuitProfile::new(CIRCUIT_RANGE_U128, 1, "range-u128", 9, MAX_K, &[1], 16);

/// Built-in depth-32 Poseidon Merkle membership profile.
///
/// Witness: `leaf[32] || sibling[32][32] || direction[32]` where each
/// direction byte is `0` (current is left) or `1` (current is right).
/// Public: one root field.
pub static MERKLE_MEMBERSHIP_PROFILE: CircuitProfile = CircuitProfile::new(
    CIRCUIT_MERKLE_MEMBERSHIP,
    1,
    "merkle-membership-32",
    11,
    MAX_K,
    &[1],
    FIELD_LEN + 32 * FIELD_LEN + 32,
);

/// Built-in u128 2-in/2-out conservation with explicit domain-bound statement
/// commitment (id 12, version 1).
///
/// Witness (96 bytes): `in0 || in1 || out0 || out1` as little-endian u128
/// values (16 bytes each) followed by the 32-byte canonical big-endian `Fp`
/// domain.
/// Public instances (one column, four values):
/// `[total_in, total_out, domain, statement_commitment]`.
///
/// Constraints:
/// - each of the four amounts and both totals is boolean-decomposed over 128
///   bits (the totals are constrained equal to the 128-bit recomposition), so
///   sums `>= 2^128` (u128 overflow) are rejected in-circuit;
/// - `total_in == in0 + in1`, `total_out == out0 + out1` and
///   `total_in == total_out` as field equations;
/// - the domain witness is constrained to public instance 2;
/// - `statement_commitment` is the chained approved Pasta Poseidon
///   `ConstantLength<2>` hash
///   `h0 = P(DOMAIN_TAG, domain)`,
///   `h1 = P(h0, total_in)`, `h2 = P(h1, total_out)`,
///   `h3 = P(h2, in0)`, `h4 = P(h3, in1)`,
///   `h5 = P(h4, out0)`, `h6 = P(h5, out1)`,
///   where `DOMAIN_TAG` is `u128::from_be_bytes(b"RCZP-U128-CONSV1")` as an
///   `Fp` element.  Public instance 3 must equal `h6`, binding the domain to
///   the hidden statement values through the approved hash contract.  This
///   generalizes the circuit-4 warning: circuit 4's `domain_tag` remains
///   unconstrained and is not a statement commitment; circuit 12 callers must
///   independently supply/verify all four public instances.
pub static U128_CONSERVATION_PROFILE: CircuitProfile = CircuitProfile::new(
    CIRCUIT_U128_CONSERVATION,
    1,
    "u128-conservation-2x2-domain",
    11,
    MAX_K,
    &[4],
    U128_CONSERVATION_WITNESS_LEN,
);

/// Looks up a built-in circuit profile by id.
pub fn profile_for(circuit_id: u32) -> Option<&'static CircuitProfile> {
    match circuit_id {
        CIRCUIT_CUBIC => Some(&CUBIC_PROFILE),
        CIRCUIT_POSEIDON_PREIMAGE => Some(&POSEIDON_PREIMAGE_PROFILE),
        CIRCUIT_RANGE_U64 => Some(&RANGE_U64_PROFILE),
        CIRCUIT_VALUE_CONSERVATION => Some(&VALUE_CONSERVATION_PROFILE),
        CIRCUIT_MERKLE_MEMBERSHIP => Some(&MERKLE_MEMBERSHIP_PROFILE),
        CIRCUIT_RANGE_U128 => Some(&RANGE_U128_PROFILE),
        CIRCUIT_CONDITIONAL_SELECT => Some(&CONDITIONAL_SELECT_PROFILE),
        CIRCUIT_EQUALITY_NONZERO => Some(&EQUALITY_NONZERO_PROFILE),
        CIRCUIT_NOTE_COMMITMENT => Some(&NOTE_COMMITMENT_PROFILE),
        CIRCUIT_NULLIFIER => Some(&NULLIFIER_PROFILE),
        CIRCUIT_ARBITRARY_DEPTH_MERKLE => Some(&ARBITRARY_DEPTH_MERKLE_PROFILE),
        CIRCUIT_U128_CONSERVATION => Some(&U128_CONSERVATION_PROFILE),
        _ => None,
    }
}

/// Returns every registered built-in profile (used by info/introspection
/// entry points and tests).
pub fn builtin_profiles() -> &'static [&'static CircuitProfile] {
    static PROFILES: [&CircuitProfile; 12] = [
        &CUBIC_PROFILE,
        &POSEIDON_PREIMAGE_PROFILE,
        &RANGE_U64_PROFILE,
        &VALUE_CONSERVATION_PROFILE,
        &MERKLE_MEMBERSHIP_PROFILE,
        &RANGE_U128_PROFILE,
        &CONDITIONAL_SELECT_PROFILE,
        &EQUALITY_NONZERO_PROFILE,
        &NOTE_COMMITMENT_PROFILE,
        &NULLIFIER_PROFILE,
        &ARBITRARY_DEPTH_MERKLE_PROFILE,
        &U128_CONSERVATION_PROFILE,
    ];
    &PROFILES
}
