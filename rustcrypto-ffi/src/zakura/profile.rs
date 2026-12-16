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
/// SHA-256 digest length used for pinned artifact identities.
pub const DIGEST_LEN: usize = 32;

/// Public params artifact format version.
pub const PARAMS_ARTIFACT_FORMAT_VERSION: u32 = 1;
/// Deterministic `Params::new(k)` derivation revision.
pub const PARAMS_ARTIFACT_DERIVATION_REVISION: u32 = 1;
/// Upstream `Params::write` encoding version.
pub const PARAMS_ARTIFACT_UPSTREAM_ENCODING_VERSION: u32 = 1;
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
        _ => None,
    }
}

/// Returns every registered built-in profile (used by info/introspection
/// entry points and tests).
pub fn builtin_profiles() -> &'static [&'static CircuitProfile] {
    static PROFILES: [&CircuitProfile; 11] = [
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
    ];
    &PROFILES
}
