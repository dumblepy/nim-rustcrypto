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
//! Run with:
//!
//! ```text
//! cargo test --locked --no-default-features --features zakura \
//!   --test zakura_codec_props
//! ```

#![cfg(feature = "zakura")]

use rust_crypto_ffi::zakura::ZakuraError;
use rust_crypto_ffi::zakura::codec::{
    self, CODEC_VERSION, EnvelopeHeader, INSTANCES_MAGIC, PROOF_MAGIC,
};
use rust_crypto_ffi::zakura::profile::{
    FIELD_LEN, MAX_INSTANCE_COLUMNS, MAX_INSTANCE_VALUES, MAX_PROOF_LEN, PROFILE_VESTA_IPA,
};

const MAX_RANDOM_LEN: usize = 512;
const RANDOM_ITERATIONS: usize = 20_000;
const MUTATION_ITERATIONS: usize = 4_000;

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
