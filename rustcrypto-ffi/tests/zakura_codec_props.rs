//! Deterministic property / fuzz-ish tests for the opt-in Zakura wire codec.
//!
//! Scope: only the public `rust_crypto_ffi::zakura::{codec, profile}` surface.
//! The test deliberately does not import `halo2_proofs`: canonical 32-byte
//! big-endian `Fp` values are built from small integers, which are always below
//! the Pasta modulus, and round-tripped through `encode_field`/`decode_field`.
//!
//! The PRNG is a fixed-seed xorshift64 so any failure reproduces exactly and no
//! fuzzing dependency is added. The loops assert the two properties that matter
//! for a network-facing decoder:
//!
//! 1. arbitrary bytes never panic `parse_proof` / `parse_instances`;
//! 2. every accepted envelope satisfies the documented structural bounds
//!    (codec version 1, profile 1, instance value/column limits).
//!
//! Deterministic corpus parameters (no secret witness is included):
//! - random bytes: seed `0x2A6F_5E1D_9C83_47B1`, 20,000 iterations, len 0..=512;
//! - structured mutations: seed `0xC0FF_EE00_1234_5678`, 4,000 iterations;
//! - structured envelope corpus: seed `0x7A61_6B75_7261_3132`, 2,000 iterations,
//!   plus exhaustive truncation and header boundary cases;
//! - params artifact corpus: canonical public k=8 `Params::new(8)` artifact,
//!   header/body mutation with and without SHA-256 recomputation.

#![cfg(feature = "zakura")]

use rust_crypto_ffi::zakura::ZakuraError;
use rust_crypto_ffi::zakura::codec::{
    self, CODEC_VERSION, EnvelopeHeader, INSTANCES_MAGIC, PARAMS_ARTIFACT_MAGIC, PARAMS_MAGIC,
    PROOF_MAGIC,
};
use rust_crypto_ffi::zakura::profile::{
    FIELD_LEN, MAX_INSTANCE_COLUMNS, MAX_INSTANCE_VALUES, MAX_K, MAX_PROOF_LEN, MIN_K,
    PARAMS_ARTIFACT_HEADER_LEN, PROFILE_VESTA_IPA, profile_for,
};
use rust_crypto_ffi::zakura::registry;

const MAX_RANDOM_LEN: usize = 512;
const RANDOM_ITERATIONS: usize = 20_000;
const MUTATION_ITERATIONS: usize = 4_000;
const STRUCTURED_SEED: u64 = 0x7A61_6B75_7261_3132;
const STRUCTURED_ITERATIONS: usize = 2_000;
const PARAMS_K: u32 = 8;

/// Pasta `Fp` modulus (big-endian):
/// `0x40000000000000000000000000000000224698fc094cf91b992d30ed00000001`.
const FP_MODULUS: [u8; FIELD_LEN] = [
    0x40, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x22, 0x46, 0x98, 0xfc, 0x09, 0x4c, 0xf9, 0x1b, 0x99, 0x2d, 0x30, 0xed, 0x00, 0x00, 0x00, 0x01,
];
const FP_MODULUS_MINUS_ONE: [u8; FIELD_LEN] = [
    0x40, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x22, 0x46, 0x98, 0xfc, 0x09, 0x4c, 0xf9, 0x1b, 0x99, 0x2d, 0x30, 0xed, 0x00, 0x00, 0x00, 0x00,
];

/// Fixed-seed xorshift64. Zero is not a valid state.
struct XorShift64(u64);

impl XorShift64 {
    fn new(seed: u64) -> Self {
        assert_ne!(seed, 0, "xorshift64 seed must be non-zero");
        Self(seed)
    }

    fn next_u64(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        self.0 = x;
        x
    }

    fn below(&mut self, bound: usize) -> usize {
        assert!(bound > 0, "bound must be non-zero");
        (self.next_u64() % bound as u64) as usize
    }

    fn byte(&mut self) -> u8 {
        (self.next_u64() >> 32) as u8
    }
}

/// Canonical big-endian encoding of a small integer.
///
/// `u64::MAX` is far below the Pasta `Fp` modulus, so every value produced here
/// decodes as a canonical field element. This keeps the test independent of the
/// `Fp` type (which integration tests cannot import without adding a dependency).
fn canonical_u64(value: u64) -> [u8; FIELD_LEN] {
    let mut out = [0u8; FIELD_LEN];
    out[FIELD_LEN - 8..].copy_from_slice(&value.to_be_bytes());
    out
}

fn header() -> EnvelopeHeader {
    EnvelopeHeader::new(PROFILE_VESTA_IPA, 1, 1, 8).expect("built-in profile header")
}

fn build_instances(header: &EnvelopeHeader, columns: &[Vec<[u8; FIELD_LEN]>]) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(INSTANCES_MAGIC);
    out.extend_from_slice(&header.to_bytes());
    codec::put_u32(&mut out, columns.len() as u32);
    for column in columns {
        codec::put_u32(&mut out, column.len() as u32);
        for value in column {
            out.extend_from_slice(value);
        }
    }
    out
}

fn put_u32_at(bytes: &mut [u8], offset: usize, value: u32) {
    bytes[offset..offset + 4].copy_from_slice(&value.to_be_bytes());
}

fn build_params_artifact() -> (Vec<u8>, [u8; 32]) {
    let artifact = registry::params_artifact(PARAMS_K).expect("canonical k=8 params artifact");
    let digest = registry::params_digest(PARAMS_K).expect("canonical k=8 params digest");
    assert_eq!(
        registry::validate_params_artifact(&artifact).expect("valid artifact"),
        digest
    );
    assert_eq!(
        artifact.len(),
        PARAMS_ARTIFACT_HEADER_LEN + codec::params_artifact_body_len(PARAMS_K).unwrap()
    );
    (artifact, digest)
}

fn rewrite_params_body_and_hashes(artifact: &mut [u8], body: &[u8]) {
    let header_len = PARAMS_ARTIFACT_HEADER_LEN;
    assert_eq!(artifact.len(), header_len + body.len());
    artifact[header_len..].copy_from_slice(body);
    let body_hash = codec::sha256(body);
    artifact[32..64].copy_from_slice(&body_hash);
}

fn self_params_digest(k: u32, body: &[u8]) -> [u8; 32] {
    let mut input = Vec::with_capacity(PARAMS_MAGIC.len() + 4 + body.len());
    input.extend_from_slice(PARAMS_MAGIC);
    codec::put_u32(&mut input, k);
    input.extend_from_slice(body);
    codec::sha256(&input)
}

fn assert_proof_bounds(envelope: &codec::ProofEnvelope<'_>) {
    assert_eq!(
        envelope.header.version, CODEC_VERSION,
        "accepted proof has a non-current codec version"
    );
    assert_eq!(
        envelope.header.profile, PROFILE_VESTA_IPA,
        "accepted proof has an unsupported profile"
    );
    assert!(
        envelope.proof.len() <= MAX_PROOF_LEN,
        "accepted proof exceeds MAX_PROOF_LEN"
    );
}

fn assert_instances_bounds(envelope: &codec::InstancesEnvelope) {
    assert_eq!(
        envelope.header.version, CODEC_VERSION,
        "accepted instances have a non-current codec version"
    );
    assert_eq!(
        envelope.header.profile, PROFILE_VESTA_IPA,
        "accepted instances have an unsupported profile"
    );
    assert!(
        envelope.columns.len() <= MAX_INSTANCE_COLUMNS,
        "accepted instances exceed MAX_INSTANCE_COLUMNS"
    );
    let total: usize = envelope.columns.iter().map(Vec::len).sum();
    assert!(
        total <= MAX_INSTANCE_VALUES,
        "accepted instances exceed MAX_INSTANCE_VALUES"
    );
}

#[test]
fn random_bytes_never_panic_and_accepted_headers_are_consistent() {
    let mut rng = XorShift64::new(0x2A6F_5E1D_9C83_47B1);
    for _ in 0..RANDOM_ITERATIONS {
        let len = rng.below(MAX_RANDOM_LEN + 1); // 0..=512
        let mut bytes = vec![0u8; len];
        for byte in &mut bytes {
            *byte = rng.byte();
        }

        if let Ok(envelope) = codec::parse_proof(&bytes) {
            assert_proof_bounds(&envelope);
        }
        if let Ok(envelope) = codec::parse_instances(&bytes) {
            assert_instances_bounds(&envelope);
        }
    }
}

#[test]
fn canonical_field_helpers_and_digest_eq() {
    // Small integers round-trip through the canonical codec.
    for value in [0u64, 1, 2, 3, 42, u32::MAX as u64, u64::MAX] {
        let bytes = canonical_u64(value);
        let decoded = codec::decode_field(&bytes).expect("small integers are canonical");
        assert_eq!(codec::encode_field(decoded), bytes);
    }

    // Non-canonical and wrong-length inputs are rejected, never panic.
    assert_eq!(
        codec::decode_field(&[0xff; FIELD_LEN]),
        Err(ZakuraError::InvalidFieldElement)
    );
    assert_eq!(
        codec::decode_field(&[0u8; FIELD_LEN - 1]),
        Err(ZakuraError::InvalidLength)
    );
    assert_eq!(
        codec::decode_field(&[0u8; FIELD_LEN + 1]),
        Err(ZakuraError::InvalidLength)
    );

    // digest_eq compares exactly DIGEST_LEN (32) bytes and rejects other lengths.
    let mut left = [0u8; 32];
    let mut right = left;
    assert!(codec::digest_eq(&left, &right));
    right[31] ^= 0x01;
    assert!(!codec::digest_eq(&left, &right));
    assert!(!codec::digest_eq(&left, &[]));
    assert!(!codec::digest_eq(&left, &[0u8; 31]));
    assert!(!codec::digest_eq(&left, &[0u8; 33]));
    left[0] = 1;
    assert!(!codec::digest_eq(&left, &right));
}

#[test]
fn valid_envelopes_stay_within_bounds_under_mutation() {
    let header = header();

    // Valid proof envelope.
    let proof_payload: Vec<u8> = (0..64u8).collect();
    let valid_proof = codec::encode_proof(&header, &proof_payload).expect("encode proof");
    assert_proof_bounds(&codec::parse_proof(&valid_proof).expect("valid proof parses"));

    // Valid instance envelope with canonical values 0..16.
    let mut columns = Vec::new();
    for column_index in 0..4usize {
        let mut column = Vec::new();
        for row_index in 0..4usize {
            column.push(canonical_u64((column_index * 4 + row_index) as u64));
        }
        columns.push(column);
    }
    let valid_instances = build_instances(&header, &columns);
    let parsed = codec::parse_instances(&valid_instances).expect("valid instances parse");
    assert_instances_bounds(&parsed);
    assert_eq!(parsed.columns.iter().map(Vec::len).sum::<usize>(), 16);

    // An all-0xff field element is above the Pasta modulus and must be rejected.
    let mut noncanonical = build_instances(&header, &[vec![[0u8; FIELD_LEN]]]);
    let value_start = noncanonical.len() - FIELD_LEN;
    noncanonical[value_start..].fill(0xff);
    assert_eq!(
        codec::parse_instances(&noncanonical),
        Err(ZakuraError::InvalidFieldElement)
    );

    // Truncation, extension and 1..=8 byte flips must never panic, and any
    // accepted result must still satisfy the structural bounds.
    let mut rng = XorShift64::new(0xC0FF_EE00_1234_5678);
    for _ in 0..MUTATION_ITERATIONS {
        let (original, is_instances) = if rng.below(2) == 0 {
            (&valid_proof, false)
        } else {
            (&valid_instances, true)
        };
        let mut mutated = original.clone();

        match rng.below(3) {
            0 => {
                let mutations = 1 + rng.below(8); // 1..=8
                for _ in 0..mutations {
                    if mutated.is_empty() {
                        break;
                    }
                    let index = rng.below(mutated.len());
                    let delta = rng.byte() | 1; // never a no-op
                    mutated[index] ^= delta;
                }
            }
            1 => {
                let cut = rng.below(mutated.len() + 1);
                mutated.truncate(cut);
            }
            _ => {
                let extra = rng.below(9); // 0..=8
                for _ in 0..extra {
                    mutated.push(rng.byte());
                }
            }
        }

        if is_instances {
            if let Ok(envelope) = codec::parse_instances(&mutated) {
                assert_instances_bounds(&envelope);
            }
        } else if let Ok(envelope) = codec::parse_proof(&mutated) {
            assert_proof_bounds(&envelope);
        }

        // Cross-parsing both envelope kinds must also remain total.
        let _ = codec::parse_proof(&mutated);
        let _ = codec::parse_instances(&mutated);
    }
}

#[test]
fn truncated_envelopes_are_rejected_at_every_boundary() {
    let header = header();
    let proof = codec::encode_proof(&header, &[1, 2, 3, 4]).expect("encode proof");
    for cut in 0..proof.len() {
        assert!(
            codec::parse_proof(&proof[..cut]).is_err(),
            "short proof prefix {cut} was accepted"
        );
    }

    let instances = build_instances(&header, &[vec![canonical_u64(7)]]);
    for cut in 0..instances.len() {
        assert!(
            codec::parse_instances(&instances[..cut]).is_err(),
            "short instances prefix {cut} was accepted"
        );
    }

    // Magic constants are part of the structural contract.
    let mut bad_magic = proof.clone();
    bad_magic[0] ^= 0x01;
    assert_eq!(
        codec::parse_proof(&bad_magic),
        Err(ZakuraError::InvalidProofFormat)
    );

    let mut bad_version = proof.clone();
    bad_version[8..12].copy_from_slice(&2u32.to_be_bytes());
    assert_eq!(
        codec::parse_proof(&bad_version),
        Err(ZakuraError::VersionMismatch)
    );

    assert_eq!(&proof[..8], PROOF_MAGIC);
    assert_eq!(&instances[..8], INSTANCES_MAGIC);
}

#[test]
fn structured_proof_and_instances_boundary_corpus() {
    let header = header();
    let proof = codec::encode_proof(&header, &[1, 2, 3, 4]).expect("encode proof");

    // Every truncation boundary, including each 4-byte header field, is rejected.
    for cut in 0..proof.len() {
        assert_eq!(
            codec::parse_proof(&proof[..cut]),
            Err(ZakuraError::InvalidLength),
            "proof truncation cut={cut}"
        );
    }

    let mut trailing = proof.clone();
    trailing.push(0);
    assert_eq!(
        codec::parse_proof(&trailing),
        Err(ZakuraError::InvalidProofFormat)
    );
    let mut bad_magic = proof.clone();
    bad_magic[0] ^= 1;
    assert_eq!(
        codec::parse_proof(&bad_magic),
        Err(ZakuraError::InvalidProofFormat)
    );

    for (offset, value, expected) in [
        (8usize, 2u32, ZakuraError::VersionMismatch),
        (12, 2, ZakuraError::UnsupportedProfile),
        (24, 0, ZakuraError::InvalidParameter),
        (24, MIN_K - 1, ZakuraError::InvalidParameter),
        (24, MAX_K + 1, ZakuraError::InvalidParameter),
        (24, u32::MAX, ZakuraError::InvalidParameter),
        (28, MAX_PROOF_LEN as u32 + 1, ZakuraError::ResourceLimit),
        (28, u32::MAX, ZakuraError::ResourceLimit),
    ] {
        let mut mutated = proof.clone();
        put_u32_at(&mut mutated, offset, value);
        assert_eq!(
            codec::parse_proof(&mutated),
            Err(expected),
            "proof offset={offset} value={value}"
        );
    }

    // Exact EOF vs declared-length mismatch.
    let mut declared_short = proof.clone();
    put_u32_at(&mut declared_short, 28, 3);
    assert_eq!(
        codec::parse_proof(&declared_short),
        Err(ZakuraError::InvalidProofFormat)
    );
    let mut declared_long = proof.clone();
    put_u32_at(&mut declared_long, 28, 5);
    assert_eq!(
        codec::parse_proof(&declared_long),
        Err(ZakuraError::InvalidLength)
    );

    let instances = build_instances(
        &header,
        &[vec![canonical_u64(1), canonical_u64(2)], vec![canonical_u64(3)]],
    );
    let parsed = codec::parse_instances(&instances).expect("valid instances parse");
    assert_instances_bounds(&parsed);
    assert_eq!(parsed.columns.len(), 2);
    for cut in 0..instances.len() {
        assert_eq!(
            codec::parse_instances(&instances[..cut]),
            Err(ZakuraError::InvalidLength),
            "instances truncation cut={cut}"
        );
    }
    let mut trailing_instances = instances.clone();
    trailing_instances.push(0);
    assert_eq!(
        codec::parse_instances(&trailing_instances),
        Err(ZakuraError::InvalidPublicInputCount)
    );
    let mut bad_magic_instances = instances.clone();
    bad_magic_instances[0] ^= 1;
    assert_eq!(
        codec::parse_instances(&bad_magic_instances),
        Err(ZakuraError::InvalidPublicInputCount)
    );
    for (offset, value, expected) in [
        (8usize, 2u32, ZakuraError::VersionMismatch),
        (12, 2, ZakuraError::UnsupportedProfile),
        (24, 0, ZakuraError::InvalidParameter),
        (24, MIN_K - 1, ZakuraError::InvalidParameter),
        (24, MAX_K + 1, ZakuraError::InvalidParameter),
        (24, u32::MAX, ZakuraError::InvalidParameter),
        (
            28,
            MAX_INSTANCE_COLUMNS as u32 + 1,
            ZakuraError::InvalidPublicInputCount,
        ),
        (28, u32::MAX, ZakuraError::InvalidPublicInputCount),
        (
            32,
            MAX_INSTANCE_VALUES as u32 + 1,
            ZakuraError::InvalidPublicInputCount,
        ),
        (32, u32::MAX, ZakuraError::InvalidPublicInputCount),
    ] {
        let mut mutated = instances.clone();
        put_u32_at(&mut mutated, offset, value);
        assert_eq!(
            codec::parse_instances(&mutated),
            Err(expected),
            "instances offset={offset} value={value}"
        );
    }

    // Nested per-column counts that sum above MAX_INSTANCE_VALUES are rejected.
    let mut nested_total = Vec::new();
    nested_total.extend_from_slice(INSTANCES_MAGIC);
    nested_total.extend_from_slice(&header.to_bytes());
    codec::put_u32(&mut nested_total, 2);
    codec::put_u32(&mut nested_total, MAX_INSTANCE_VALUES as u32);
    let zero_field = canonical_u64(0);
    for _ in 0..MAX_INSTANCE_VALUES {
        nested_total.extend_from_slice(&zero_field);
    }
    codec::put_u32(&mut nested_total, 1);
    assert_eq!(
        codec::parse_instances(&nested_total),
        Err(ZakuraError::InvalidPublicInputCount)
    );

    // Noncanonical field encodings: p-1 is canonical, p and 0xff are rejected.
    let p_minus_one = codec::decode_field(&FP_MODULUS_MINUS_ONE).expect("p-1 is canonical");
    assert_eq!(codec::encode_field(p_minus_one), FP_MODULUS_MINUS_ONE);
    assert_eq!(
        codec::decode_field(&FP_MODULUS),
        Err(ZakuraError::InvalidFieldElement)
    );
    assert_eq!(
        codec::decode_field(&[0xff; FIELD_LEN]),
        Err(ZakuraError::InvalidFieldElement)
    );
    let noncanonical_modulus = build_instances(&header, &[vec![FP_MODULUS]]);
    assert_eq!(
        codec::parse_instances(&noncanonical_modulus),
        Err(ZakuraError::InvalidFieldElement)
    );
    let noncanonical_ff = build_instances(&header, &[vec![[0xff; FIELD_LEN]]]);
    assert_eq!(
        codec::parse_instances(&noncanonical_ff),
        Err(ZakuraError::InvalidFieldElement)
    );

    // Registry-level header and shape checks for instances.
    let cubic_instances = build_instances(&header, &[vec![canonical_u64(3)]]);
    assert_eq!(registry::validate_instances(&cubic_instances), Ok(()));

    let mut bad_circuit = cubic_instances.clone();
    put_u32_at(&mut bad_circuit, 16, 0);
    assert_eq!(
        registry::validate_instances(&bad_circuit),
        Err(ZakuraError::UnknownCircuit)
    );
    put_u32_at(&mut bad_circuit, 16, 0x1_0000);
    assert_eq!(
        registry::validate_instances(&bad_circuit),
        Err(ZakuraError::UnknownCircuit)
    );
    let mut bad_circuit_version = cubic_instances.clone();
    put_u32_at(&mut bad_circuit_version, 20, 2);
    assert_eq!(
        registry::validate_instances(&bad_circuit_version),
        Err(ZakuraError::VersionMismatch)
    );
    let mut below_profile_k = cubic_instances.clone();
    put_u32_at(&mut below_profile_k, 16, 4); // value-conservation requires k >= 9
    assert_eq!(
        registry::validate_instances(&below_profile_k),
        Err(ZakuraError::InvalidParameter)
    );
    let wrong_shape = build_instances(&header, &[vec![canonical_u64(3), canonical_u64(4)]]);
    assert_eq!(
        registry::validate_instances(&wrong_shape),
        Err(ZakuraError::InvalidPublicInputCount)
    );
    assert_eq!(profile_for(1).unwrap().instance_columns, &[1]);
}

#[test]
fn structured_params_artifact_corpus() {
    let (artifact, canonical_digest) = build_params_artifact();
    let body_len = codec::params_artifact_body_len(PARAMS_K).unwrap();
    assert_eq!(&artifact[..8], PARAMS_ARTIFACT_MAGIC);

    // Every truncation boundary is rejected with InvalidCircuitData.
    for cut in 0..artifact.len() {
        assert_eq!(
            registry::validate_params_artifact(&artifact[..cut]),
            Err(ZakuraError::InvalidCircuitData),
            "params artifact truncation cut={cut}"
        );
    }

    let mut trailing = artifact.clone();
    trailing.push(0);
    assert_eq!(
        registry::validate_params_artifact(&trailing),
        Err(ZakuraError::InvalidCircuitData)
    );
    let mut oversize = artifact.clone();
    oversize.resize(
        rust_crypto_ffi::zakura::MAX_PARAMS_ARTIFACT_LEN + 1,
        0,
    );
    assert_eq!(
        registry::validate_params_artifact(&oversize),
        Err(ZakuraError::InvalidCircuitData)
    );

    let mut bad_magic = artifact.clone();
    bad_magic[0] ^= 1;
    assert_eq!(
        registry::validate_params_artifact(&bad_magic),
        Err(ZakuraError::InvalidCircuitData)
    );
    for (offset, value) in [
        (8usize, 2u32),
        (12, 2),
        (16, 2),
        (20, 2),
        (24, MIN_K - 1),
        (24, MAX_K + 1),
        (24, u32::MAX),
        (24, PARAMS_K + 1),
        (28, body_len as u32 + 1),
        (28, 0),
        (28, u32::MAX),
    ] {
        let mut mutated = artifact.clone();
        put_u32_at(&mut mutated, offset, value);
        let expected = if offset == 24 && (value < MIN_K || value > MAX_K) {
            ZakuraError::InvalidParameter
        } else {
            ZakuraError::InvalidCircuitData
        };
        assert_eq!(
            registry::validate_params_artifact(&mutated),
            Err(expected),
            "params offset={offset} value={value}"
        );
    }

    let mut bad_hash = artifact.clone();
    bad_hash[32] ^= 1;
    assert_eq!(
        registry::validate_params_artifact(&bad_hash),
        Err(ZakuraError::InvalidCircuitData)
    );

    // Body mutation with stale hash.
    let mut stale_body = artifact.clone();
    stale_body[PARAMS_ARTIFACT_HEADER_LEN + 4] ^= 0xff;
    assert_eq!(
        registry::validate_params_artifact(&stale_body),
        Err(ZakuraError::InvalidCircuitData)
    );

    // Body mutation with recomputed inner and self digests: still rejected by
    // the pinned canonical generator digest before curve decoding.
    let mut body = artifact[PARAMS_ARTIFACT_HEADER_LEN..].to_vec();
    for byte in &mut body[4..4 + FIELD_LEN] {
        *byte = 0xff;
    }
    let mut rehashed = artifact.clone();
    rewrite_params_body_and_hashes(&mut rehashed, &body);
    let self_digest = self_params_digest(PARAMS_K, &body);
    assert_ne!(self_digest, canonical_digest);
    assert_eq!(
        registry::validate_params_artifact(&rehashed),
        Err(ZakuraError::InvalidCircuitData)
    );
    assert_eq!(
        registry::load_params_artifact(&rehashed, &canonical_digest),
        Err(ZakuraError::InvalidCircuitData)
    );
    assert_eq!(
        registry::load_params_artifact(&rehashed, &self_digest),
        Err(ZakuraError::InvalidCircuitData)
    );

    // Embedded body k mismatch with valid recomputed hashes.
    let mut body_k = artifact[PARAMS_ARTIFACT_HEADER_LEN..].to_vec();
    body_k[..4].copy_from_slice(&(PARAMS_K + 1).to_le_bytes());
    let mut embedded_k = artifact.clone();
    rewrite_params_body_and_hashes(&mut embedded_k, &body_k);
    let embedded_self = self_params_digest(PARAMS_K, &body_k);
    assert_eq!(
        registry::validate_params_artifact(&embedded_k),
        Err(ZakuraError::InvalidCircuitData)
    );
    assert_eq!(
        registry::load_params_artifact(&embedded_k, &embedded_self),
        Err(ZakuraError::InvalidCircuitData)
    );

    // The canonical artifact remains usable after the negative corpus.
    assert_eq!(
        registry::load_params_artifact(&artifact, &canonical_digest),
        Ok(canonical_digest)
    );
}

#[test]
fn bounded_structured_mutation_corpus() {
    let mut rng = XorShift64::new(STRUCTURED_SEED);
    let header = header();
    let proof_payload: Vec<u8> = (0..48u8).collect();
    let valid_proof = codec::encode_proof(&header, &proof_payload).expect("encode proof");
    let valid_instances = build_instances(
        &header,
        &[vec![canonical_u64(1), canonical_u64(2)], vec![canonical_u64(3)]],
    );
    let (valid_artifact, _) = build_params_artifact();
    let boundary_values = [
        0u32,
        1,
        MIN_K,
        MIN_K - 1,
        MAX_K,
        MAX_K + 1,
        u32::MAX,
        0x8000_0000,
    ];
    let proof_offsets = [8usize, 12, 16, 20, 24, 28];
    let instances_offsets = [8usize, 12, 16, 20, 24, 28, 32];
    let artifact_offsets = [8usize, 12, 16, 20, 24, 28];
    let artifact_values = [0u32, 2, 7, 9, 16, u32::MAX];

    for _ in 0..STRUCTURED_ITERATIONS {
        match rng.below(3) {
            0 => {
                let mut mutated = valid_proof.clone();
                match rng.below(5) {
                    0 => {
                        let index = rng.below(mutated.len());
                        mutated[index] ^= rng.byte() | 1;
                    }
                    1 => {
                        let offset = proof_offsets[rng.below(proof_offsets.len())];
                        let value = boundary_values[rng.below(boundary_values.len())];
                        put_u32_at(&mut mutated, offset, value);
                    }
                    2 => {
                        let cut = rng.below(mutated.len());
                        mutated.truncate(cut);
                        assert!(
                            codec::parse_proof(&mutated).is_err(),
                            "truncated proof accepted"
                        );
                    }
                    3 => {
                        let extra = 1 + rng.below(8);
                        for _ in 0..extra {
                            mutated.push(rng.byte());
                        }
                    }
                    _ => {
                        let offset = 32 + rng.below(proof_payload.len() - FIELD_LEN);
                        mutated[offset..offset + FIELD_LEN].fill(0xff);
                    }
                }
                if let Ok(envelope) = codec::parse_proof(&mutated) {
                    assert_proof_bounds(&envelope);
                } else {
                    let _ = codec::parse_instances(&mutated);
                }
            }
            1 => {
                let mut mutated = valid_instances.clone();
                match rng.below(5) {
                    0 => {
                        let index = rng.below(mutated.len());
                        mutated[index] ^= rng.byte() | 1;
                    }
                    1 => {
                        let offset = instances_offsets[rng.below(instances_offsets.len())];
                        let value = boundary_values[rng.below(boundary_values.len())];
                        put_u32_at(&mut mutated, offset, value);
                    }
                    2 => {
                        let cut = rng.below(mutated.len());
                        mutated.truncate(cut);
                        assert!(
                            codec::parse_instances(&mutated).is_err(),
                            "truncated instances accepted"
                        );
                    }
                    3 => {
                        let extra = 1 + rng.below(8);
                        for _ in 0..extra {
                            mutated.push(rng.byte());
                        }
                    }
                    _ => {
                        let field_offset = 36 + rng.below(3) * FIELD_LEN;
                        if field_offset + FIELD_LEN <= mutated.len() {
                            if rng.below(2) == 0 {
                                mutated[field_offset..field_offset + FIELD_LEN]
                                    .copy_from_slice(&FP_MODULUS);
                            } else {
                                mutated[field_offset..field_offset + FIELD_LEN].fill(0xff);
                            }
                        } else {
                            let index = rng.below(mutated.len());
                            mutated[index] ^= rng.byte() | 1;
                        }
                    }
                }
                if let Ok(envelope) = codec::parse_instances(&mutated) {
                    assert_instances_bounds(&envelope);
                } else {
                    let _ = codec::parse_proof(&mutated);
                }
            }
            _ => {
                let mut mutated = valid_artifact.clone();
                match rng.below(4) {
                    0 => {
                        let index = rng.below(mutated.len());
                        mutated[index] ^= rng.byte() | 1;
                    }
                    1 => {
                        let offset = artifact_offsets[rng.below(artifact_offsets.len())];
                        let value = artifact_values[rng.below(artifact_values.len())];
                        put_u32_at(&mut mutated, offset, value);
                    }
                    2 => {
                        let cut = rng.below(mutated.len());
                        mutated.truncate(cut);
                    }
                    _ => {
                        let extra = 1 + rng.below(8);
                        for _ in 0..extra {
                            mutated.push(rng.byte());
                        }
                    }
                }
                assert_ne!(mutated, valid_artifact, "mutation must not be a no-op");
                assert!(
                    registry::validate_params_artifact(&mutated).is_err(),
                    "mutated params artifact was accepted"
                );
            }
        }
    }
}
