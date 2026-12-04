//! Deterministic property/fuzz tests for the canonical envelopes and the C ABI.
//!
//! Everything here is seed-reproducible: there is no external RNG, no new
//! dependency, and every input is derived from a fixture plus a small xorshift
//! generator. The goal is fail-closed behaviour, not probabilistic coverage:
//! malformed envelopes must return an error (or, for payload mutations, fail
//! verification) and must never panic across the FFI boundary.
#![cfg(not(feature = "plonky3-verify-only"))]

use std::sync::OnceLock;

use super::codec::CodecError;
use super::legacy_codec;
use super::profile::*;
use super::registry::{self, P3Error, PREIMAGE_SPEC};
use super::{ffi, fixtures};
use crate::{
    RUSTCRYPTO_ERR_INVALID_LENGTH, RUSTCRYPTO_ERR_INVALID_PARAMETER,
    RUSTCRYPTO_ERR_NULL_INPUT_WITH_DATA, RUSTCRYPTO_OK,
};

/// Fixed envelope header: magic(8) + version(2) + profile(4) + air(4) +
/// revision(4) + payload length(4).
const HEADER_LEN: usize = 26;
/// Number of deterministic payload positions mutated per proof.
const PAYLOAD_SAMPLES: usize = 256;
/// Total size of every random blob (header included).
const RANDOM_BLOB_LEN: usize = 10_000;
/// Number of random blobs. Kept small so the bincode attempts stay cheap.
const RANDOM_BLOBS: usize = 16;
/// Longest truncated prefix that is exercised.
const MAX_TRUNCATION: usize = 512;

static PREIMAGE_PROOF: OnceLock<Vec<u8>> = OnceLock::new();

/// Prove the preimage fixture once; every test shares the same bytes.
fn preimage_proof() -> &'static Vec<u8> {
    PREIMAGE_PROOF.get_or_init(|| {
        let (witness, public) = fixtures::preimage_fixture();
        registry::prove_with_seed(
            AIR_POSEIDON2_PREIMAGE,
            PROFILE_REVISION,
            &witness,
            &public,
            0x5EED_0053_0000_0001,
        )
        .expect("preimage fixture must prove")
    })
}

/// Minimal xorshift64* style PRNG. Deterministic and dependency-free.
struct XorShift64 {
    state: u64,
}

impl XorShift64 {
    fn new(seed: u64) -> Self {
        Self {
            state: if seed == 0 {
                0x9E37_79B9_7F4A_7C15
            } else {
                seed
            },
        }
    }

    fn next_u64(&mut self) -> u64 {
        let mut x = self.state;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        self.state = x;
        x
    }

    fn fill(&mut self, out: &mut [u8]) {
        for chunk in out.chunks_mut(8) {
            let word = self.next_u64().to_le_bytes();
            let len = chunk.len();
            chunk.copy_from_slice(&word[..len]);
        }
    }
}

fn set_header_u32(bytes: &mut [u8], offset: usize, value: u32) {
    bytes[offset..offset + 4].copy_from_slice(&value.to_le_bytes());
}

fn expect_codec_err<T>(result: Result<T, CodecError>, expected: CodecError, context: &str) {
    match result {
        Ok(_) => panic!("{context}: expected {expected:?}, got Ok"),
        Err(err) => assert_eq!(err, expected, "{context}"),
    }
}

fn expect_p3_err<T>(result: Result<T, P3Error>, expected: P3Error, context: &str) {
    match result {
        Ok(_) => panic!("{context}: expected {expected:?}, got Ok"),
        Err(err) => assert_eq!(err, expected, "{context}"),
    }
}

fn assert_status(actual: core::ffi::c_int, expected: core::ffi::c_int, context: &str) {
    assert_ne!(
        actual,
        crate::RUSTCRYPTO_ERR_PANIC,
        "{context}: panic guard hit"
    );
    assert_eq!(actual, expected, "{context}");
}

/// Every single-bit header flip must be rejected by both the codec and the
/// registry validator, with the error class matching the mutated field.
#[test]
fn proof_header_byte_flips_are_rejected_without_panic() {
    let proof = preimage_proof();
    assert!(proof.len() > HEADER_LEN, "proof must carry a body");

    for index in 0..HEADER_LEN {
        let mut bad = proof.clone();
        bad[index] ^= 1;

        let decoded = legacy_codec::decode_proof(&bad, PREIMAGE_SPEC);
        let validated =
            registry::validate_proof_bytes(AIR_POSEIDON2_PREIMAGE, PROFILE_REVISION, &bad);
        assert!(
            validated.is_err(),
            "header byte {index} flip validated successfully"
        );

        let context = format!("header byte {index} flip");
        match index {
            0..=7 => expect_codec_err(decoded, CodecError::BadMagic, &context),
            8..=9 => expect_codec_err(decoded, CodecError::BadVersion, &context),
            10..=13 => expect_codec_err(decoded, CodecError::BadProfile, &context),
            14..=17 => expect_codec_err(decoded, CodecError::BadAir, &context),
            18..=21 => expect_codec_err(decoded, CodecError::BadRevision, &context),
            // A lone length flip is either shorter (trailing bytes), longer
            // (too short) or above the cap; all are structural errors.
            _ => assert!(decoded.is_err(), "{context} decoded successfully"),
        }
    }
}

/// Payload mutations may still decode successfully, but then they must fail
/// cryptographic verification. None of them may panic.
#[test]
fn proof_payload_byte_flips_never_panic_and_never_verify() {
    let proof = preimage_proof();
    let (_, public) = fixtures::preimage_fixture();
    let payload_len = proof.len() - HEADER_LEN;
    let mut rng = XorShift64::new(0x9E37_79B9_7F4A_7C15 ^ 0x5052_4F4F_4650_4159);

    let mut decoded_ok = 0usize;
    for _ in 0..PAYLOAD_SAMPLES {
        let offset = (rng.next_u64() % payload_len as u64) as usize;
        let mut bad = proof.clone();
        bad[HEADER_LEN + offset] ^= 1;

        match legacy_codec::decode_proof(&bad, PREIMAGE_SPEC) {
            Ok(_) => {
                decoded_ok += 1;
                let verified =
                    registry::verify_proof(AIR_POSEIDON2_PREIMAGE, PROFILE_REVISION, &bad, &public);
                assert!(
                    verified.is_err(),
                    "payload byte {offset} mutation still verified"
                );
            }
            Err(_) => {}
        }
    }
    assert!(
        decoded_ok > 0,
        "no sampled payload mutation reached the verifier"
    );
}

/// Every byte of a public envelope, including the header, can be mutated
/// without panicking. Header mutations are structural errors; payload
/// mutations either stay canonical or become non-canonical, but never trap.
#[test]
fn public_envelope_byte_flips_never_panic() {
    let (_, public) = fixtures::preimage_fixture();
    let mut canonical_payload_mutations = 0usize;

    for index in 0..public.len() {
        let mut bad = public.clone();
        bad[index] ^= 1;
        let decoded = legacy_codec::decode_public(PREIMAGE_SPEC, &bad);
        let validated =
            registry::validate_public_bytes(AIR_POSEIDON2_PREIMAGE, PROFILE_REVISION, &bad);

        if index < HEADER_LEN {
            assert!(
                decoded.is_err(),
                "public header byte {index} flip decoded successfully"
            );
            assert!(
                validated.is_err(),
                "public header byte {index} flip validated successfully"
            );
        } else {
            match decoded {
                Ok(values) => {
                    assert_eq!(values.len(), PREIMAGE_SPEC.public_values);
                    assert!(validated.is_ok());
                    canonical_payload_mutations += 1;
                }
                Err(_) => {}
            }
        }
    }
    assert!(
        canonical_payload_mutations > 0,
        "payload flips must exercise the canonical decoder"
    );
}

/// Truncations of every length up to 512 bytes are rejected without panicking,
/// and trailing bytes are always rejected.
#[test]
fn truncated_prefixes_and_trailing_bytes_are_rejected_without_panic() {
    let proof = preimage_proof();
    let limit = MAX_TRUNCATION.min(proof.len());

    for len in 0..limit {
        let prefix = &proof[..len];
        assert!(
            legacy_codec::decode_proof(prefix, PREIMAGE_SPEC).is_err(),
            "truncated prefix of {len} bytes decoded"
        );
        assert!(
            registry::validate_proof_bytes(AIR_POSEIDON2_PREIMAGE, PROFILE_REVISION, prefix)
                .is_err(),
            "truncated prefix of {len} bytes validated"
        );
    }

    // The full envelope is the only accepted length.
    registry::validate_proof_bytes(AIR_POSEIDON2_PREIMAGE, PROFILE_REVISION, proof)
        .expect("unmodified proof must validate");

    for extra in 1..=8 {
        let mut bad = proof.clone();
        bad.resize(bad.len() + extra, 0xAA);
        expect_codec_err(
            legacy_codec::decode_proof(&bad, PREIMAGE_SPEC),
            CodecError::TrailingBytes,
            &format!("{extra} trailing bytes"),
        );
        assert!(
            registry::validate_proof_bytes(AIR_POSEIDON2_PREIMAGE, PROFILE_REVISION, &bad).is_err(),
            "{extra} trailing bytes validated"
        );
    }
}

/// Declared lengths above `MAX_PROOF_BYTES` must be rejected from the header
/// alone, before any body slice or allocation is considered.
#[test]
fn huge_declared_lengths_are_rejected_before_allocation() {
    let proof = preimage_proof();

    for declared in [
        u32::MAX,
        u32::MAX - 1,
        0x8000_0000,
        1 << 30,
        MAX_PROOF_BYTES as u32 + 1,
    ] {
        let mut bad = proof.clone();
        set_header_u32(&mut bad, 22, declared);
        expect_codec_err(
            legacy_codec::decode_proof(&bad, PREIMAGE_SPEC),
            CodecError::LengthTooLarge,
            &format!("declared length {declared}"),
        );
        assert!(
            registry::validate_proof_bytes(AIR_POSEIDON2_PREIMAGE, PROFILE_REVISION, &bad).is_err()
        );
    }

    // Exactly the cap: accepted by the header check, but the buffer is short.
    let mut bad = proof.clone();
    set_header_u32(&mut bad, 22, MAX_PROOF_BYTES as u32);
    expect_codec_err(
        legacy_codec::decode_proof(&bad, PREIMAGE_SPEC),
        CodecError::TooShort,
        "declared length at cap",
    );

    // Declared zero with a non-empty body is a trailing-bytes error.
    let mut bad = proof.clone();
    set_header_u32(&mut bad, 22, 0);
    expect_codec_err(
        legacy_codec::decode_proof(&bad, PREIMAGE_SPEC),
        CodecError::TrailingBytes,
        "declared length zero",
    );

    // A slightly larger-than-actual declaration is too short, not an OOM.
    let mut bad = proof.clone();
    let declared = (proof.len() - HEADER_LEN + 100) as u32;
    set_header_u32(&mut bad, 22, declared);
    expect_codec_err(
        legacy_codec::decode_proof(&bad, PREIMAGE_SPEC),
        CodecError::TooShort,
        "declared length above buffer",
    );
}

/// Goldilocks values `>= p` must never be accepted, and `p - 1` must remain
/// valid. This checks every public slot, not just the first one.
#[test]
fn non_canonical_public_field_encodings_are_rejected() {
    let (_, public) = fixtures::preimage_fixture();
    // p = 2^64 - 2^32 + 1.
    let modulus = 0xFFFF_FFFF_0000_0001u64;

    for raw in [modulus, modulus + 1, u64::MAX] {
        for slot in 0..PREIMAGE_SPEC.public_values {
            let mut bad = public.clone();
            let start = HEADER_LEN + slot * 8;
            bad[start..start + 8].copy_from_slice(&raw.to_le_bytes());
            let context = format!("raw {raw:#x} in public slot {slot}");
            expect_codec_err(
                legacy_codec::decode_public(PREIMAGE_SPEC, &bad),
                CodecError::BadFieldElement,
                &context,
            );
            expect_p3_err(
                registry::validate_public_bytes(AIR_POSEIDON2_PREIMAGE, PROFILE_REVISION, &bad),
                P3Error::InvalidFieldElement,
                &context,
            );
        }
    }

    // p - 1 is canonical and must be accepted.
    let mut good = public.clone();
    good[HEADER_LEN..HEADER_LEN + 8].copy_from_slice(&(modulus - 1).to_le_bytes());
    let values = legacy_codec::decode_public(PREIMAGE_SPEC, &good).expect("p - 1 is canonical");
    assert_eq!(values.len(), PREIMAGE_SPEC.public_values);
    registry::validate_public_bytes(AIR_POSEIDON2_PREIMAGE, PROFILE_REVISION, &good)
        .expect("p - 1 must validate");
}

/// The header binds profile, AIR and revision. Mutating any of them (or
/// presenting a valid envelope for a different AIR/revision) is rejected.
#[test]
fn cross_profile_air_and_revision_headers_are_rejected() {
    let proof = preimage_proof();

    for profile in [0u32, PROFILE_ID ^ 1, PROFILE_ID.wrapping_add(1), u32::MAX] {
        let mut bad = proof.clone();
        set_header_u32(&mut bad, 10, profile);
        expect_codec_err(
            legacy_codec::decode_proof(&bad, PREIMAGE_SPEC),
            CodecError::BadProfile,
            &format!("profile {profile:#x}"),
        );
        assert!(
            registry::validate_proof_bytes(AIR_POSEIDON2_PREIMAGE, PROFILE_REVISION, &bad).is_err()
        );
    }

    for air in [
        0u32,
        AIR_MERKLE_PATH1,
        AIR_MERKLE_PATH2,
        AIR_U128_GADGET,
        AIR_COMPOSITE,
        6,
        u32::MAX,
    ] {
        let mut bad = proof.clone();
        set_header_u32(&mut bad, 14, air);
        expect_codec_err(
            legacy_codec::decode_proof(&bad, PREIMAGE_SPEC),
            CodecError::BadAir,
            &format!("AIR {air}"),
        );
        assert!(
            registry::validate_proof_bytes(AIR_POSEIDON2_PREIMAGE, PROFILE_REVISION, &bad).is_err()
        );
    }

    for revision in [0u32, PROFILE_REVISION + 1, u32::MAX] {
        let mut bad = proof.clone();
        set_header_u32(&mut bad, 18, revision);
        expect_codec_err(
            legacy_codec::decode_proof(&bad, PREIMAGE_SPEC),
            CodecError::BadRevision,
            &format!("revision {revision}"),
        );
        assert!(
            registry::validate_proof_bytes(AIR_POSEIDON2_PREIMAGE, PROFILE_REVISION, &bad).is_err()
        );
    }

    // An untouched envelope is bound to its own AIR and revision.
    assert!(legacy_codec::decode_proof(proof, registry::COMPOSITE_SPEC).is_err());
    assert!(
        registry::validate_proof_bytes(AIR_U128_GADGET, PROFILE_REVISION, proof).is_err(),
        "preimage proof must not validate as the u128 AIR"
    );
    assert!(
        registry::validate_proof_bytes(AIR_POSEIDON2_PREIMAGE, PROFILE_REVISION + 1, proof)
            .is_err(),
        "preimage proof must not validate under a different revision"
    );

    // The public envelope carries and binds the same fields.
    let (_, public) = fixtures::preimage_fixture();
    for (offset, value, expected, context) in [
        (
            10usize,
            PROFILE_ID ^ 1,
            CodecError::BadProfile,
            "public profile",
        ),
        (14, AIR_U128_GADGET, CodecError::BadAir, "public AIR"),
        (
            18,
            PROFILE_REVISION + 1,
            CodecError::BadRevision,
            "public revision",
        ),
    ] {
        let mut bad = public.clone();
        set_header_u32(&mut bad, offset, value);
        expect_codec_err(
            legacy_codec::decode_public(PREIMAGE_SPEC, &bad),
            expected,
            context,
        );
        assert!(
            registry::validate_public_bytes(AIR_POSEIDON2_PREIMAGE, PROFILE_REVISION, &bad)
                .is_err()
        );
    }
}

/// Null/short/oversized inputs at the C ABI boundary return documented status
/// codes and never reach the panic guard.
#[test]
fn c_abi_boundary_conditions_return_status_codes() {
    let proof = preimage_proof();
    let (_, public) = fixtures::preimage_fixture();
    let null = core::ptr::null::<u8>();

    unsafe {
        assert_status(
            ffi::rustcrypto_plonky3_verify(
                PROFILE_ID,
                AIR_POSEIDON2_PREIMAGE,
                PROFILE_REVISION,
                null,
                16,
                public.as_ptr(),
                public.len(),
            ),
            RUSTCRYPTO_ERR_NULL_INPUT_WITH_DATA,
            "verify: null proof with length",
        );
        assert_status(
            ffi::rustcrypto_plonky3_verify(
                PROFILE_ID,
                AIR_POSEIDON2_PREIMAGE,
                PROFILE_REVISION,
                proof.as_ptr(),
                proof.len(),
                null,
                16,
            ),
            RUSTCRYPTO_ERR_NULL_INPUT_WITH_DATA,
            "verify: null expected with length",
        );
        assert_status(
            ffi::rustcrypto_plonky3_verify(
                PROFILE_ID,
                AIR_POSEIDON2_PREIMAGE,
                PROFILE_REVISION,
                null,
                0,
                null,
                0,
            ),
            RUSTCRYPTO_ERR_INVALID_LENGTH,
            "verify: zero lengths",
        );
        assert_status(
            ffi::rustcrypto_plonky3_verify(
                0,
                AIR_POSEIDON2_PREIMAGE,
                PROFILE_REVISION,
                proof.as_ptr(),
                proof.len(),
                public.as_ptr(),
                public.len(),
            ),
            RUSTCRYPTO_ERR_INVALID_PARAMETER,
            "verify: unknown profile",
        );
        assert_status(
            ffi::rustcrypto_plonky3_verify(
                PROFILE_ID,
                0,
                PROFILE_REVISION,
                proof.as_ptr(),
                proof.len(),
                public.as_ptr(),
                public.len(),
            ),
            RUSTCRYPTO_ERR_INVALID_PARAMETER,
            "verify: unknown AIR",
        );
        assert_status(
            ffi::rustcrypto_plonky3_verify(
                PROFILE_ID,
                AIR_POSEIDON2_PREIMAGE,
                PROFILE_REVISION + 1,
                proof.as_ptr(),
                proof.len(),
                public.as_ptr(),
                public.len(),
            ),
            RUSTCRYPTO_ERR_INVALID_PARAMETER,
            "verify: unknown revision",
        );
        assert_status(
            ffi::rustcrypto_plonky3_verify(
                PROFILE_ID,
                AIR_POSEIDON2_PREIMAGE,
                PROFILE_REVISION,
                proof.as_ptr(),
                proof.len(),
                public.as_ptr(),
                public.len(),
            ),
            RUSTCRYPTO_OK,
            "verify: valid proof",
        );

        assert_status(
            ffi::rustcrypto_plonky3_proof_validate(
                PROFILE_ID,
                AIR_POSEIDON2_PREIMAGE,
                PROFILE_REVISION,
                null,
                0,
            ),
            RUSTCRYPTO_ERR_INVALID_LENGTH,
            "proof_validate: zero length",
        );
        let one = [0u8; 1];
        assert_status(
            ffi::rustcrypto_plonky3_proof_validate(
                PROFILE_ID,
                AIR_POSEIDON2_PREIMAGE,
                PROFILE_REVISION,
                one.as_ptr(),
                1,
            ),
            RUSTCRYPTO_ERR_INVALID_LENGTH,
            "proof_validate: one byte",
        );
        assert_status(
            ffi::rustcrypto_plonky3_proof_validate(
                PROFILE_ID,
                AIR_POSEIDON2_PREIMAGE,
                PROFILE_REVISION,
                null,
                MAX_PROOF_BYTES + 1,
            ),
            RUSTCRYPTO_ERR_NULL_INPUT_WITH_DATA,
            "proof_validate: above the proof cap",
        );
        assert_status(
            ffi::rustcrypto_plonky3_proof_validate(
                PROFILE_ID,
                AIR_POSEIDON2_PREIMAGE,
                PROFILE_REVISION,
                proof.as_ptr(),
                proof.len(),
            ),
            RUSTCRYPTO_OK,
            "proof_validate: valid proof",
        );

        assert_status(
            ffi::rustcrypto_plonky3_public_values_validate(
                PROFILE_ID,
                AIR_POSEIDON2_PREIMAGE,
                PROFILE_REVISION,
                null,
                4,
            ),
            RUSTCRYPTO_ERR_NULL_INPUT_WITH_DATA,
            "public_values_validate: null with length",
        );
        assert_status(
            ffi::rustcrypto_plonky3_public_values_validate(
                PROFILE_ID,
                AIR_POSEIDON2_PREIMAGE,
                PROFILE_REVISION,
                null,
                MAX_PUBLIC_ENVELOPE_BYTES + 1,
            ),
            RUSTCRYPTO_ERR_NULL_INPUT_WITH_DATA,
            "public_values_validate: above the public cap",
        );
        assert_status(
            ffi::rustcrypto_plonky3_public_values_validate(
                PROFILE_ID,
                AIR_POSEIDON2_PREIMAGE,
                PROFILE_REVISION,
                public.as_ptr(),
                public.len(),
            ),
            RUSTCRYPTO_OK,
            "public_values_validate: valid envelope",
        );

        assert_status(
            ffi::rustcrypto_plonky3_public_values_validate(
                0,
                AIR_POSEIDON2_PREIMAGE,
                PROFILE_REVISION,
                public.as_ptr(),
                public.len(),
            ),
            RUSTCRYPTO_ERR_INVALID_PARAMETER,
            "public_values_validate: unknown profile",
        );
        assert_status(
            ffi::rustcrypto_plonky3_proof_validate(
                PROFILE_ID,
                0,
                PROFILE_REVISION,
                proof.as_ptr(),
                proof.len(),
            ),
            RUSTCRYPTO_ERR_INVALID_PARAMETER,
            "proof_validate: unknown AIR",
        );
    }
}

/// 10,000-byte blobs with a valid header but random bodies must always fail
/// structural validation. The blob size is fixed so the bincode attempts are
/// bounded.
#[test]
fn random_bodies_with_valid_headers_are_rejected_without_panic() {
    let mut rng = XorShift64::new(0xA11C_E5EE_D0BA_D00D);
    let body_len = RANDOM_BLOB_LEN - HEADER_LEN;

    for case in 0..RANDOM_BLOBS {
        let mut blob = Vec::with_capacity(RANDOM_BLOB_LEN);
        blob.extend_from_slice(&PROOF_MAGIC);
        blob.extend_from_slice(&ENVELOPE_VERSION.to_le_bytes());
        blob.extend_from_slice(&PROFILE_ID.to_le_bytes());
        blob.extend_from_slice(&AIR_POSEIDON2_PREIMAGE.to_le_bytes());
        blob.extend_from_slice(&PROFILE_REVISION.to_le_bytes());
        blob.extend_from_slice(&(body_len as u32).to_le_bytes());
        assert_eq!(blob.len(), HEADER_LEN);
        blob.resize(RANDOM_BLOB_LEN, 0);
        rng.fill(&mut blob[HEADER_LEN..]);
        assert_eq!(blob.len(), RANDOM_BLOB_LEN);

        assert!(
            legacy_codec::decode_proof(&blob, PREIMAGE_SPEC).is_err(),
            "random body {case} decoded"
        );
        assert!(
            registry::validate_proof_bytes(AIR_POSEIDON2_PREIMAGE, PROFILE_REVISION, &blob)
                .is_err(),
            "random body {case} validated"
        );
    }
}

/// The structural validator accepts the untouched envelope and rejects a
/// single-bit body mutation (the first Merkle cap root count).
#[test]
fn structural_validator_accepts_valid_proof_and_rejects_body_mutation() {
    let proof = preimage_proof();
    registry::validate_proof_bytes(AIR_POSEIDON2_PREIMAGE, PROFILE_REVISION, proof)
        .expect("unmodified proof must validate");

    let mut bad = proof.clone();
    // Byte 26 is the first byte of the trace commitment length prefix (one
    // Merkle cap root -> 0 disables the cap and must be rejected).
    bad[HEADER_LEN] ^= 1;
    assert!(
        registry::validate_proof_bytes(AIR_POSEIDON2_PREIMAGE, PROFILE_REVISION, &bad).is_err(),
        "one-bit body mutation validated"
    );
    match legacy_codec::decode_proof(&bad, PREIMAGE_SPEC) {
        Err(CodecError::DecodeFailed | CodecError::BadProofShape) => {}
        Err(other) => panic!("unexpected body-mutation error: {other:?}"),
        Ok(_) => panic!("one-bit body mutation decoded"),
    }
}

/// The largest registered public envelope is still one fixed-size envelope and
/// must validate under the composite AIR.
#[test]
fn composite_public_envelope_fits_and_validates() {
    assert!(
        MAX_PUBLIC_ENVELOPE_BYTES >= 90,
        "the composite public envelope must fit 26 + 8 * 8 bytes"
    );

    let (_witness, public) = fixtures::composite_fixture();
    assert!(public.len() <= MAX_PUBLIC_ENVELOPE_BYTES);
    assert_eq!(
        public.len(),
        HEADER_LEN + registry::COMPOSITE_SPEC.public_values * 8
    );
    registry::validate_public_bytes(AIR_COMPOSITE, PROFILE_REVISION, &public)
        .expect("composite public envelope must validate");
    let values = legacy_codec::decode_public(registry::COMPOSITE_SPEC, &public)
        .expect("composite public envelope must decode");
    assert_eq!(values.len(), registry::COMPOSITE_SPEC.public_values);
}
