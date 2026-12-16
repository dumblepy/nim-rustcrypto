//! Raw C ABI hardening tests for the opt-in Zakura namespace.
//!
//! These tests call the exported `rustcrypto_zakura_*` functions directly with
//! valid test-owned buffers, NULL pointers and bounded lengths.  They never
//! dereference arbitrary invalid addresses.  All fixed seeds/counts for the
//! codec corpus live in `tests/zakura_codec_props.rs`; this file checks the raw
//! buffer, size-query, output/canary, status and false-vs-error contracts.
//!
//! Panic guard regression lives in `src/zakura/ffi.rs` unit tests because the
//! test-only params panic injection is `cfg(test)` and never exported.

#![cfg(feature = "zakura")]

use core::ptr;
use rust_crypto_ffi::zakura::codec::{self, EnvelopeHeader};
use rust_crypto_ffi::zakura::ffi;
use rust_crypto_ffi::zakura::profile::{
    CIRCUIT_CUBIC, CIRCUIT_POSEIDON_PREIMAGE, FIELD_LEN, MAX_INSTANCE_VALUES, MAX_K,
    MAX_PARAMS_ARTIFACT_LEN, MAX_PROOF_LEN, MIN_K, PARAMS_ARTIFACT_HEADER_LEN, PROFILE_VESTA_IPA,
};
use rust_crypto_ffi::zakura::registry;
use rust_crypto_ffi::{
    RUSTCRYPTO_ERR_INVALID_CIRCUIT_DATA, RUSTCRYPTO_ERR_INVALID_FIELD_ELEMENT,
    RUSTCRYPTO_ERR_INVALID_LENGTH, RUSTCRYPTO_ERR_INVALID_PARAMETER,
    RUSTCRYPTO_ERR_INVALID_PROOF_FORMAT, RUSTCRYPTO_ERR_INVALID_PUBLIC_INPUT_COUNT,
    RUSTCRYPTO_ERR_INVALID_VERIFYING_KEY, RUSTCRYPTO_ERR_INVALID_WITNESS,
    RUSTCRYPTO_ERR_NULL_INPUT_WITH_DATA, RUSTCRYPTO_ERR_NULL_OUTPUT,
    RUSTCRYPTO_ERR_OUTPUT_TOO_SHORT, RUSTCRYPTO_ERR_RESOURCE_LIMIT,
    RUSTCRYPTO_ERR_UNSUPPORTED_PROFILE, RUSTCRYPTO_ERR_VERIFICATION_FAILED,
    RUSTCRYPTO_ERR_VERSION_MISMATCH, RUSTCRYPTO_OK,
};

const CANARY: u8 = 0xA5;
const PARAMS_K: u32 = 8;

/// Pasta `Fp` modulus (big-endian), above which encodings are noncanonical.
const FP_MODULUS: [u8; FIELD_LEN] = [
    0x40, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x22, 0x46, 0x98, 0xfc, 0x09, 0x4c, 0xf9, 0x1b, 0x99, 0x2d, 0x30, 0xed, 0x00, 0x00, 0x00, 0x01,
];

fn header() -> EnvelopeHeader {
    EnvelopeHeader::new(PROFILE_VESTA_IPA, CIRCUIT_CUBIC, 1, PARAMS_K).expect("cubic header")
}

fn canonical_u64(value: u64) -> [u8; FIELD_LEN] {
    let mut out = [0u8; FIELD_LEN];
    out[FIELD_LEN - 8..].copy_from_slice(&value.to_be_bytes());
    out
}

fn valid_instances() -> Vec<u8> {
    let value = codec::decode_field(&canonical_u64(3)).expect("canonical value");
    codec::encode_instances(&header(), &[vec![value]]).expect("encode cubic instances")
}

fn syntax_valid_proof() -> Vec<u8> {
    // Header is valid for the cubic k=8 handle; the opaque transcript is not a
    // real proof, so verification must return false (status 8), not an error.
    codec::encode_proof(&header(), &[0x11; 16]).expect("encode proof envelope")
}

fn put_u32_at(bytes: &mut [u8], offset: usize, value: u32) {
    bytes[offset..offset + 4].copy_from_slice(&value.to_be_bytes());
}

fn assert_canary(bytes: &[u8], label: &str) {
    assert!(
        bytes.iter().all(|byte| *byte == CANARY),
        "{label} buffer modified"
    );
}

#[test]
fn raw_input_null_zero_and_length_contracts() {
    let empty: [u8; 0] = [];

    // Zero length is accepted as an empty input even with a NULL pointer, then
    // rejected by the decoder (truncated envelope), not NULL_INPUT_WITH_DATA.
    assert_eq!(
        ffi::rustcrypto_zakura_proof_validate(ptr::null(), 0),
        RUSTCRYPTO_ERR_INVALID_LENGTH
    );
    assert_eq!(
        ffi::rustcrypto_zakura_proof_validate(empty.as_ptr(), 0),
        RUSTCRYPTO_ERR_INVALID_LENGTH
    );
    assert_eq!(
        ffi::rustcrypto_zakura_proof_validate(ptr::null(), 1),
        RUSTCRYPTO_ERR_NULL_INPUT_WITH_DATA
    );
    assert_eq!(
        ffi::rustcrypto_zakura_proof_validate(ptr::null(), MAX_PROOF_LEN + 64 + 1),
        RUSTCRYPTO_ERR_INVALID_LENGTH
    );
    assert_eq!(
        ffi::rustcrypto_zakura_proof_validate(ptr::null(), usize::MAX),
        RUSTCRYPTO_ERR_INVALID_LENGTH
    );

    let mut proof = syntax_valid_proof();
    assert_eq!(
        ffi::rustcrypto_zakura_proof_validate(proof.as_ptr(), proof.len()),
        RUSTCRYPTO_OK
    );
    assert_eq!(
        ffi::rustcrypto_zakura_proof_validate(proof.as_ptr(), proof.len() - 1),
        RUSTCRYPTO_ERR_INVALID_LENGTH
    );
    let mut trailing = proof.clone();
    trailing.push(0);
    assert_eq!(
        ffi::rustcrypto_zakura_proof_validate(trailing.as_ptr(), trailing.len()),
        RUSTCRYPTO_ERR_INVALID_PROOF_FORMAT
    );
    let mut bad = proof.clone();
    bad[0] ^= 1;
    assert_eq!(
        ffi::rustcrypto_zakura_proof_validate(bad.as_ptr(), bad.len()),
        RUSTCRYPTO_ERR_INVALID_PROOF_FORMAT
    );
    put_u32_at(&mut proof, 8, 2);
    assert_eq!(
        ffi::rustcrypto_zakura_proof_validate(proof.as_ptr(), proof.len()),
        RUSTCRYPTO_ERR_VERSION_MISMATCH
    );
    let mut proof = syntax_valid_proof();
    put_u32_at(&mut proof, 12, 2);
    assert_eq!(
        ffi::rustcrypto_zakura_proof_validate(proof.as_ptr(), proof.len()),
        RUSTCRYPTO_ERR_UNSUPPORTED_PROFILE
    );
    let mut proof = syntax_valid_proof();
    put_u32_at(&mut proof, 24, 0);
    assert_eq!(
        ffi::rustcrypto_zakura_proof_validate(proof.as_ptr(), proof.len()),
        RUSTCRYPTO_ERR_INVALID_PARAMETER
    );
    let mut proof = syntax_valid_proof();
    put_u32_at(&mut proof, 28, MAX_PROOF_LEN as u32 + 1);
    assert_eq!(
        ffi::rustcrypto_zakura_proof_validate(proof.as_ptr(), proof.len()),
        RUSTCRYPTO_ERR_RESOURCE_LIMIT
    );
    let mut proof = syntax_valid_proof();
    put_u32_at(&mut proof, 28, u32::MAX);
    assert_eq!(
        ffi::rustcrypto_zakura_proof_validate(proof.as_ptr(), proof.len()),
        RUSTCRYPTO_ERR_RESOURCE_LIMIT
    );

    // Instances use the same input convention with its own decoder statuses.
    assert_eq!(
        ffi::rustcrypto_zakura_instances_validate(ptr::null(), 0),
        RUSTCRYPTO_ERR_INVALID_LENGTH
    );
    assert_eq!(
        ffi::rustcrypto_zakura_instances_validate(empty.as_ptr(), 0),
        RUSTCRYPTO_ERR_INVALID_LENGTH
    );
    assert_eq!(
        ffi::rustcrypto_zakura_instances_validate(ptr::null(), 1),
        RUSTCRYPTO_ERR_NULL_INPUT_WITH_DATA
    );
    assert_eq!(
        ffi::rustcrypto_zakura_instances_validate(ptr::null(), MAX_INSTANCE_VALUES * FIELD_LEN + 64 + 1),
        RUSTCRYPTO_ERR_INVALID_LENGTH
    );

    let instances = valid_instances();
    assert_eq!(
        ffi::rustcrypto_zakura_instances_validate(instances.as_ptr(), instances.len()),
        RUSTCRYPTO_OK
    );
    let mut trailing = instances.clone();
    trailing.push(0);
    assert_eq!(
        ffi::rustcrypto_zakura_instances_validate(trailing.as_ptr(), trailing.len()),
        RUSTCRYPTO_ERR_INVALID_PUBLIC_INPUT_COUNT
    );
    let mut bad = instances.clone();
    bad[0] ^= 1;
    assert_eq!(
        ffi::rustcrypto_zakura_instances_validate(bad.as_ptr(), bad.len()),
        RUSTCRYPTO_ERR_INVALID_PUBLIC_INPUT_COUNT
    );
    let mut bad_version = instances.clone();
    put_u32_at(&mut bad_version, 8, 2);
    assert_eq!(
        ffi::rustcrypto_zakura_instances_validate(bad_version.as_ptr(), bad_version.len()),
        RUSTCRYPTO_ERR_VERSION_MISMATCH
    );
    let mut bad_k = instances.clone();
    put_u32_at(&mut bad_k, 24, MAX_K + 1);
    assert_eq!(
        ffi::rustcrypto_zakura_instances_validate(bad_k.as_ptr(), bad_k.len()),
        RUSTCRYPTO_ERR_INVALID_PARAMETER
    );
    let mut bad_circuit = instances.clone();
    put_u32_at(&mut bad_circuit, 16, 0);
    assert_eq!(
        ffi::rustcrypto_zakura_instances_validate(bad_circuit.as_ptr(), bad_circuit.len()),
        RUSTCRYPTO_ERR_INVALID_CIRCUIT_DATA
    );
    let mut bad_count = instances.clone();
    put_u32_at(&mut bad_count, 28, u32::MAX);
    assert_eq!(
        ffi::rustcrypto_zakura_instances_validate(bad_count.as_ptr(), bad_count.len()),
        RUSTCRYPTO_ERR_INVALID_PUBLIC_INPUT_COUNT
    );
    let mut noncanonical = instances;
    let value_start = noncanonical.len() - FIELD_LEN;
    noncanonical[value_start..].copy_from_slice(&FP_MODULUS);
    assert_eq!(
        ffi::rustcrypto_zakura_instances_validate(noncanonical.as_ptr(), noncanonical.len()),
        RUSTCRYPTO_ERR_INVALID_FIELD_ELEMENT
    );
}

#[test]
fn raw_encode_instances_output_contracts_and_helpers() {
    let value = canonical_u64(3);
    let mut len = usize::MAX;
    assert_eq!(
        ffi::rustcrypto_zakura_encode_instances(
            CIRCUIT_CUBIC,
            1,
            PARAMS_K,
            value.as_ptr(),
            value.len(),
            ptr::null_mut(),
            0,
            &mut len,
        ),
        RUSTCRYPTO_ERR_NULL_OUTPUT
    );
    let required = len;
    assert!(required > 32);

    // NULL output with a non-zero capacity is still a size query.
    let mut len_query = 0usize;
    assert_eq!(
        ffi::rustcrypto_zakura_encode_instances(
            CIRCUIT_CUBIC,
            1,
            PARAMS_K,
            value.as_ptr(),
            value.len(),
            ptr::null_mut(),
            usize::MAX,
            &mut len_query,
        ),
        RUSTCRYPTO_ERR_NULL_OUTPUT
    );
    assert_eq!(len_query, required);

    let mut untouched = vec![CANARY; required + 8];
    assert_eq!(
        ffi::rustcrypto_zakura_encode_instances(
            CIRCUIT_CUBIC,
            1,
            PARAMS_K,
            value.as_ptr(),
            value.len(),
            untouched.as_mut_ptr(),
            untouched.len(),
            ptr::null_mut(),
        ),
        RUSTCRYPTO_ERR_NULL_OUTPUT
    );
    assert_canary(&untouched, "out_len=NULL output");

    let mut short = vec![CANARY; required - 1];
    let mut short_len = usize::MAX;
    assert_eq!(
        ffi::rustcrypto_zakura_encode_instances(
            CIRCUIT_CUBIC,
            1,
            PARAMS_K,
            value.as_ptr(),
            value.len(),
            short.as_mut_ptr(),
            short.len(),
            &mut short_len,
        ),
        RUSTCRYPTO_ERR_OUTPUT_TOO_SHORT
    );
    assert_eq!(short_len, required);
    assert_canary(&short, "short output");

    let mut zero_cap = vec![CANARY; 8];
    let mut zero_len = usize::MAX;
    assert_eq!(
        ffi::rustcrypto_zakura_encode_instances(
            CIRCUIT_CUBIC,
            1,
            PARAMS_K,
            value.as_ptr(),
            value.len(),
            zero_cap.as_mut_ptr(),
            0,
            &mut zero_len,
        ),
        RUSTCRYPTO_ERR_OUTPUT_TOO_SHORT
    );
    assert_eq!(zero_len, required);
    assert_canary(&zero_cap, "zero capacity output");

    let mut out = vec![CANARY; required + 8];
    let mut written = 0usize;
    assert_eq!(
        ffi::rustcrypto_zakura_encode_instances(
            CIRCUIT_CUBIC,
            1,
            PARAMS_K,
            value.as_ptr(),
            value.len(),
            out.as_mut_ptr(),
            required,
            &mut written,
        ),
        RUSTCRYPTO_OK
    );
    assert_eq!(written, required);
    let expected = {
        let fp = codec::decode_field(&value).expect("canonical value");
        codec::encode_instances(&header(), &[vec![fp]]).expect("encode expected")
    };
    assert_eq!(&out[..required], expected.as_slice());
    assert_canary(&out[required..], "exact-cap tail");

    // Error paths must not modify output buffers or out_len.
    for (circuit, version, k, input, expected_status) in [
        (
            0x1_0000u32,
            1u32,
            PARAMS_K,
            value.as_slice(),
            RUSTCRYPTO_ERR_INVALID_CIRCUIT_DATA,
        ),
        (
            CIRCUIT_CUBIC,
            2,
            PARAMS_K,
            value.as_slice(),
            RUSTCRYPTO_ERR_VERSION_MISMATCH,
        ),
        (
            CIRCUIT_CUBIC,
            1,
            MIN_K - 1,
            value.as_slice(),
            RUSTCRYPTO_ERR_INVALID_PARAMETER,
        ),
        (
            CIRCUIT_CUBIC,
            1,
            PARAMS_K,
            &value[..FIELD_LEN - 1],
            RUSTCRYPTO_ERR_INVALID_WITNESS,
        ),
    ] {
        let mut err_out = vec![CANARY; required + 8];
        let mut err_len = usize::MAX;
        assert_eq!(
            ffi::rustcrypto_zakura_encode_instances(
                circuit,
                version,
                k,
                input.as_ptr(),
                input.len(),
                err_out.as_mut_ptr(),
                err_out.len(),
                &mut err_len,
            ),
            expected_status
        );
        assert_eq!(err_len, usize::MAX);
        assert_canary(&err_out, "encode error output");
    }
    assert_eq!(
        ffi::rustcrypto_zakura_encode_instances(
            CIRCUIT_CUBIC,
            1,
            PARAMS_K,
            ptr::null(),
            FIELD_LEN,
            ptr::null_mut(),
            0,
            &mut len,
        ),
        RUSTCRYPTO_ERR_NULL_INPUT_WITH_DATA
    );
    let mut err_out = vec![CANARY; required + 8];
    let mut err_len = usize::MAX;
    assert_eq!(
        ffi::rustcrypto_zakura_encode_instances(
            CIRCUIT_CUBIC,
            1,
            PARAMS_K,
            FP_MODULUS.as_ptr(),
            FIELD_LEN,
            err_out.as_mut_ptr(),
            err_out.len(),
            &mut err_len,
        ),
        RUSTCRYPTO_ERR_INVALID_FIELD_ELEMENT
    );
    assert_eq!(err_len, usize::MAX);
    assert_canary(&err_out, "noncanonical encode output");

    // Single-field helpers.
    let mut reencoded = vec![CANARY; FIELD_LEN + 4];
    assert_eq!(
        ffi::rustcrypto_zakura_field_reencode(
            value.as_ptr(),
            value.len(),
            reencoded.as_mut_ptr(),
            FIELD_LEN,
        ),
        RUSTCRYPTO_OK
    );
    assert_eq!(&reencoded[..FIELD_LEN], value.as_slice());
    assert_canary(&reencoded[FIELD_LEN..], "reencode tail");

    let mut helper_out = vec![CANARY; FIELD_LEN + 4];
    assert_eq!(
        ffi::rustcrypto_zakura_field_reencode(
            ptr::null(),
            FIELD_LEN,
            helper_out.as_mut_ptr(),
            FIELD_LEN,
        ),
        RUSTCRYPTO_ERR_NULL_INPUT_WITH_DATA
    );
    assert_canary(&helper_out, "reencode null input");
    assert_eq!(
        ffi::rustcrypto_zakura_field_reencode(
            ptr::null(),
            0,
            helper_out.as_mut_ptr(),
            FIELD_LEN,
        ),
        RUSTCRYPTO_ERR_INVALID_LENGTH
    );
    assert_eq!(
        ffi::rustcrypto_zakura_field_reencode(
            value.as_ptr(),
            value.len(),
            helper_out.as_mut_ptr(),
            FIELD_LEN - 1,
        ),
        RUSTCRYPTO_ERR_INVALID_LENGTH
    );
    assert_eq!(
        ffi::rustcrypto_zakura_field_reencode(
            value.as_ptr(),
            value.len(),
            ptr::null_mut(),
            FIELD_LEN,
        ),
        RUSTCRYPTO_ERR_NULL_OUTPUT
    );
    assert_canary(&helper_out, "reencode short cap");
    assert_eq!(
        ffi::rustcrypto_zakura_field_reencode(
            FP_MODULUS.as_ptr(),
            FIELD_LEN,
            helper_out.as_mut_ptr(),
            FIELD_LEN,
        ),
        RUSTCRYPTO_ERR_INVALID_FIELD_ELEMENT
    );
    assert_canary(&helper_out, "reencode noncanonical");

    let mut cubic_out = vec![CANARY; FIELD_LEN + 4];
    assert_eq!(
        ffi::rustcrypto_zakura_cubic_output(value.as_ptr(), value.len(), cubic_out.as_mut_ptr()),
        RUSTCRYPTO_OK
    );
    assert_canary(&cubic_out[FIELD_LEN..], "cubic tail");
    assert_eq!(
        ffi::rustcrypto_zakura_cubic_output(ptr::null(), FIELD_LEN, cubic_out.as_mut_ptr()),
        RUSTCRYPTO_ERR_NULL_INPUT_WITH_DATA
    );
    assert_eq!(
        ffi::rustcrypto_zakura_cubic_output(value.as_ptr(), FIELD_LEN - 1, cubic_out.as_mut_ptr()),
        RUSTCRYPTO_ERR_INVALID_LENGTH
    );
    assert_eq!(
        ffi::rustcrypto_zakura_cubic_output(
            FP_MODULUS.as_ptr(),
            FIELD_LEN,
            cubic_out.as_mut_ptr()
        ),
        RUSTCRYPTO_ERR_INVALID_FIELD_ELEMENT
    );
    cubic_out.fill(CANARY);
    assert_eq!(
        ffi::rustcrypto_zakura_cubic_output(FP_MODULUS.as_ptr(), FIELD_LEN, cubic_out.as_mut_ptr()),
        RUSTCRYPTO_ERR_INVALID_FIELD_ELEMENT
    );
    assert_canary(&cubic_out, "cubic error output");
    assert_eq!(
        ffi::rustcrypto_zakura_cubic_output(value.as_ptr(), value.len(), ptr::null_mut()),
        RUSTCRYPTO_ERR_NULL_OUTPUT
    );

    let mut u64_out = 0xDEAD_BEEF_CAFE_BABEu64;
    assert_eq!(
        ffi::rustcrypto_zakura_field_to_u64(value.as_ptr(), value.len(), ptr::null_mut()),
        RUSTCRYPTO_ERR_NULL_OUTPUT
    );
    assert_eq!(
        ffi::rustcrypto_zakura_field_to_u64(ptr::null(), FIELD_LEN, &mut u64_out),
        RUSTCRYPTO_ERR_NULL_INPUT_WITH_DATA
    );
    assert_eq!(
        ffi::rustcrypto_zakura_field_to_u64(value.as_ptr(), FIELD_LEN - 1, &mut u64_out),
        RUSTCRYPTO_ERR_INVALID_LENGTH
    );
    assert_eq!(
        ffi::rustcrypto_zakura_field_to_u64(FP_MODULUS.as_ptr(), FIELD_LEN, &mut u64_out),
        RUSTCRYPTO_ERR_INVALID_FIELD_ELEMENT
    );
    assert_eq!(u64_out, 0xDEAD_BEEF_CAFE_BABEu64);
    assert_eq!(
        ffi::rustcrypto_zakura_field_to_u64(value.as_ptr(), value.len(), &mut u64_out),
        RUSTCRYPTO_OK
    );
    assert_eq!(u64_out, 3);

    let mut u64_field = vec![CANARY; FIELD_LEN + 4];
    assert_eq!(
        ffi::rustcrypto_zakura_u64_to_field(42, u64_field.as_mut_ptr()),
        RUSTCRYPTO_OK
    );
    assert_eq!(&u64_field[..FIELD_LEN], &canonical_u64(42));
    assert_canary(&u64_field[FIELD_LEN..], "u64_to_field tail");
    assert_eq!(
        ffi::rustcrypto_zakura_u64_to_field(42, ptr::null_mut()),
        RUSTCRYPTO_ERR_NULL_OUTPUT
    );

    let mut u128_field = vec![CANARY; FIELD_LEN + 4];
    let mut u128_input = [0u8; 16];
    u128_input[..8].copy_from_slice(&42u64.to_le_bytes());
    assert_eq!(
        ffi::rustcrypto_zakura_u128_to_field(
            u128_input.as_ptr(),
            u128_input.len(),
            u128_field.as_mut_ptr(),
        ),
        RUSTCRYPTO_OK
    );
    assert_eq!(&u128_field[..FIELD_LEN], &canonical_u64(42));
    assert_canary(&u128_field[FIELD_LEN..], "u128_to_field tail");
    assert_eq!(
        ffi::rustcrypto_zakura_u128_to_field(
            u128_input.as_ptr(),
            u128_input.len(),
            ptr::null_mut(),
        ),
        RUSTCRYPTO_ERR_NULL_OUTPUT
    );
    assert_eq!(
        ffi::rustcrypto_zakura_u128_to_field(
            ptr::null(),
            u128_input.len(),
            u128_field.as_mut_ptr(),
        ),
        RUSTCRYPTO_ERR_NULL_INPUT_WITH_DATA
    );
    assert_eq!(
        ffi::rustcrypto_zakura_u128_to_field(
            u128_input.as_ptr(),
            u128_input.len() - 1,
            u128_field.as_mut_ptr(),
        ),
        RUSTCRYPTO_ERR_INVALID_LENGTH
    );
}

#[test]
fn raw_params_artifact_output_and_validation_contracts() {
    let mut len = usize::MAX;
    assert_eq!(
        ffi::rustcrypto_zakura_params_artifact(PARAMS_K, ptr::null_mut(), 0, &mut len),
        RUSTCRYPTO_ERR_NULL_OUTPUT
    );
    let required = len;
    assert!(required > PARAMS_ARTIFACT_HEADER_LEN);

    let mut bad_k_out = vec![CANARY; 4];
    let mut bad_k_len = usize::MAX;
    assert_eq!(
        ffi::rustcrypto_zakura_params_artifact(
            MIN_K - 1,
            bad_k_out.as_mut_ptr(),
            bad_k_out.len(),
            &mut bad_k_len,
        ),
        RUSTCRYPTO_ERR_INVALID_PARAMETER
    );
    assert_eq!(bad_k_len, usize::MAX);
    assert_canary(&bad_k_out, "bad k artifact output");

    let mut untouched = vec![CANARY; required + 8];
    assert_eq!(
        ffi::rustcrypto_zakura_params_artifact(
            PARAMS_K,
            untouched.as_mut_ptr(),
            untouched.len(),
            ptr::null_mut(),
        ),
        RUSTCRYPTO_ERR_NULL_OUTPUT
    );
    assert_canary(&untouched, "artifact out_len=NULL output");

    let mut short = vec![CANARY; required - 1];
    let mut short_len = usize::MAX;
    assert_eq!(
        ffi::rustcrypto_zakura_params_artifact(
            PARAMS_K,
            short.as_mut_ptr(),
            short.len(),
            &mut short_len,
        ),
        RUSTCRYPTO_ERR_OUTPUT_TOO_SHORT
    );
    assert_eq!(short_len, required);
    assert_canary(&short, "artifact short output");

    let mut artifact = vec![CANARY; required + 8];
    let mut written = 0usize;
    assert_eq!(
        ffi::rustcrypto_zakura_params_artifact(
            PARAMS_K,
            artifact.as_mut_ptr(),
            required,
            &mut written,
        ),
        RUSTCRYPTO_OK
    );
    assert_eq!(written, required);
    let expected_artifact = registry::params_artifact(PARAMS_K).expect("registry artifact");
    assert_eq!(&artifact[..required], expected_artifact.as_slice());
    assert_canary(&artifact[required..], "artifact exact-cap tail");
    artifact.truncate(required);
    let canonical_digest = registry::params_digest(PARAMS_K).expect("registry digest");

    // Validate output/sizing contracts.
    let mut digest_len = usize::MAX;
    assert_eq!(
        ffi::rustcrypto_zakura_params_artifact_validate(
            artifact.as_ptr(),
            artifact.len(),
            ptr::null_mut(),
            0,
            &mut digest_len,
        ),
        RUSTCRYPTO_ERR_NULL_OUTPUT
    );
    assert_eq!(digest_len, 32);

    let mut untouched_digest = vec![CANARY; 40];
    assert_eq!(
        ffi::rustcrypto_zakura_params_artifact_validate(
            artifact.as_ptr(),
            artifact.len(),
            untouched_digest.as_mut_ptr(),
            untouched_digest.len(),
            ptr::null_mut(),
        ),
        RUSTCRYPTO_ERR_NULL_OUTPUT
    );
    assert_canary(&untouched_digest, "validate out_len=NULL output");

    let mut short_digest = vec![CANARY; 31];
    let mut validate_len = usize::MAX;
    assert_eq!(
        ffi::rustcrypto_zakura_params_artifact_validate(
            artifact.as_ptr(),
            artifact.len(),
            short_digest.as_mut_ptr(),
            short_digest.len(),
            &mut validate_len,
        ),
        RUSTCRYPTO_ERR_OUTPUT_TOO_SHORT
    );
    assert_eq!(validate_len, 32);
    assert_canary(&short_digest, "validate short output");

    let mut digest = vec![CANARY; 36];
    let mut validate_len = 0usize;
    assert_eq!(
        ffi::rustcrypto_zakura_params_artifact_validate(
            artifact.as_ptr(),
            artifact.len(),
            digest.as_mut_ptr(),
            32,
            &mut validate_len,
        ),
        RUSTCRYPTO_OK
    );
    assert_eq!(validate_len, 32);
    assert_eq!(&digest[..32], &canonical_digest[..]);
    assert_canary(&digest[32..], "validate tail");

    assert_eq!(
        ffi::rustcrypto_zakura_params_artifact_validate(
            ptr::null(),
            1,
            ptr::null_mut(),
            0,
            &mut validate_len,
        ),
        RUSTCRYPTO_ERR_NULL_INPUT_WITH_DATA
    );
    assert_eq!(
        ffi::rustcrypto_zakura_params_artifact_validate(
            ptr::null(),
            MAX_PARAMS_ARTIFACT_LEN + 1,
            ptr::null_mut(),
            0,
            &mut validate_len,
        ),
        RUSTCRYPTO_ERR_INVALID_LENGTH
    );
    assert_eq!(
        ffi::rustcrypto_zakura_params_artifact_validate(
            ptr::null(),
            0,
            digest.as_mut_ptr(),
            32,
            &mut validate_len,
        ),
        RUSTCRYPTO_ERR_INVALID_CIRCUIT_DATA
    );

    let mut bad_magic = artifact.clone();
    bad_magic[0] ^= 1;
    assert_eq!(
        ffi::rustcrypto_zakura_params_artifact_validate(
            bad_magic.as_ptr(),
            bad_magic.len(),
            digest.as_mut_ptr(),
            32,
            &mut validate_len,
        ),
        RUSTCRYPTO_ERR_INVALID_CIRCUIT_DATA
    );
    let mut bad_k = artifact.clone();
    put_u32_at(&mut bad_k, 24, MAX_K + 1);
    assert_eq!(
        ffi::rustcrypto_zakura_params_artifact_validate(
            bad_k.as_ptr(),
            bad_k.len(),
            digest.as_mut_ptr(),
            32,
            &mut validate_len,
        ),
        RUSTCRYPTO_ERR_INVALID_PARAMETER
    );
    let mut bad_hash = artifact.clone();
    bad_hash[32] ^= 1;
    assert_eq!(
        ffi::rustcrypto_zakura_params_artifact_validate(
            bad_hash.as_ptr(),
            bad_hash.len(),
            digest.as_mut_ptr(),
            32,
            &mut validate_len,
        ),
        RUSTCRYPTO_ERR_INVALID_CIRCUIT_DATA
    );
    let mut trailing = artifact.clone();
    trailing.push(0);
    assert_eq!(
        ffi::rustcrypto_zakura_params_artifact_validate(
            trailing.as_ptr(),
            trailing.len(),
            digest.as_mut_ptr(),
            32,
            &mut validate_len,
        ),
        RUSTCRYPTO_ERR_INVALID_CIRCUIT_DATA
    );

    // Load path contracts.
    assert_eq!(
        ffi::rustcrypto_zakura_params_artifact_load(
            artifact.as_ptr(),
            artifact.len(),
            ptr::null(),
            31,
        ),
        RUSTCRYPTO_ERR_INVALID_LENGTH
    );
    assert_eq!(
        ffi::rustcrypto_zakura_params_artifact_load(
            artifact.as_ptr(),
            artifact.len(),
            ptr::null(),
            33,
        ),
        RUSTCRYPTO_ERR_INVALID_LENGTH
    );
    assert_eq!(
        ffi::rustcrypto_zakura_params_artifact_load(
            artifact.as_ptr(),
            artifact.len(),
            ptr::null(),
            32,
        ),
        RUSTCRYPTO_ERR_NULL_INPUT_WITH_DATA
    );
    assert_eq!(
        ffi::rustcrypto_zakura_params_artifact_load(
            ptr::null(),
            1,
            canonical_digest.as_ptr(),
            canonical_digest.len(),
        ),
        RUSTCRYPTO_ERR_NULL_INPUT_WITH_DATA
    );
    assert_eq!(
        ffi::rustcrypto_zakura_params_artifact_load(
            ptr::null(),
            MAX_PARAMS_ARTIFACT_LEN + 1,
            canonical_digest.as_ptr(),
            canonical_digest.len(),
        ),
        RUSTCRYPTO_ERR_INVALID_LENGTH
    );
    let mut wrong_digest = canonical_digest;
    wrong_digest[0] ^= 1;
    assert_eq!(
        ffi::rustcrypto_zakura_params_artifact_load(
            artifact.as_ptr(),
            artifact.len(),
            wrong_digest.as_ptr(),
            wrong_digest.len(),
        ),
        RUSTCRYPTO_ERR_INVALID_PARAMETER
    );
    assert_eq!(
        ffi::rustcrypto_zakura_params_artifact_load(
            bad_magic.as_ptr(),
            bad_magic.len(),
            canonical_digest.as_ptr(),
            canonical_digest.len(),
        ),
        RUSTCRYPTO_ERR_INVALID_CIRCUIT_DATA
    );
    assert_eq!(
        ffi::rustcrypto_zakura_params_artifact_load(
            artifact.as_ptr(),
            artifact.len(),
            canonical_digest.as_ptr(),
            canonical_digest.len(),
        ),
        RUSTCRYPTO_OK
    );
}

#[test]
fn raw_handle_verify_and_verify_bool_contracts() {
    assert_eq!(
        ffi::rustcrypto_zakura_profile_info(ptr::null_mut()),
        RUSTCRYPTO_ERR_NULL_OUTPUT
    );
    assert_eq!(
        ffi::rustcrypto_zakura_circuit_info(0x1_0000, ptr::null_mut()),
        RUSTCRYPTO_ERR_NULL_OUTPUT
    );
    let mut circuit = ffi::ZakuraCircuitInfo {
        circuit_id: 0,
        circuit_version: 0,
        min_k: 0,
        max_k: 0,
        witness_len: 0,
        instance_columns: 0,
        instance_values: 0,
    };
    assert_eq!(
        ffi::rustcrypto_zakura_circuit_info(0x1_0000, &mut circuit),
        RUSTCRYPTO_ERR_INVALID_CIRCUIT_DATA
    );
    assert_eq!(
        ffi::rustcrypto_zakura_circuit_info_at(u32::MAX, &mut circuit),
        RUSTCRYPTO_ERR_INVALID_CIRCUIT_DATA
    );
    assert_eq!(
        ffi::rustcrypto_zakura_circuit_info_at(0, ptr::null_mut()),
        RUSTCRYPTO_ERR_NULL_OUTPUT
    );
    assert_eq!(
        ffi::rustcrypto_zakura_prepare(CIRCUIT_CUBIC, 1, PARAMS_K, ptr::null_mut()),
        RUSTCRYPTO_ERR_NULL_OUTPUT
    );

    let mut handle = 0u64;
    assert_eq!(
        ffi::rustcrypto_zakura_prepare(CIRCUIT_CUBIC, 1, PARAMS_K, &mut handle),
        RUSTCRYPTO_OK
    );
    assert_ne!(handle, 0);

    let mut digest = vec![CANARY; 36];
    let mut digest_len = 0usize;
    assert_eq!(
        ffi::rustcrypto_zakura_handle_digest(
            handle,
            3,
            digest.as_mut_ptr(),
            32,
            &mut digest_len,
        ),
        RUSTCRYPTO_ERR_INVALID_PARAMETER
    );
    assert_canary(&digest, "invalid digest kind output");
    assert_eq!(
        ffi::rustcrypto_zakura_handle_digest(handle, 1, digest.as_mut_ptr(), 32, ptr::null_mut()),
        RUSTCRYPTO_ERR_NULL_OUTPUT
    );
    assert_canary(&digest, "handle_digest out_len=NULL output");
    let mut short_digest = vec![CANARY; 31];
    let mut short_len = usize::MAX;
    assert_eq!(
        ffi::rustcrypto_zakura_handle_digest(
            handle,
            1,
            short_digest.as_mut_ptr(),
            short_digest.len(),
            &mut short_len,
        ),
        RUSTCRYPTO_ERR_OUTPUT_TOO_SHORT
    );
    assert_eq!(short_len, 32);
    assert_canary(&short_digest, "handle_digest short output");
    assert_eq!(
        ffi::rustcrypto_zakura_handle_digest(
            handle,
            1,
            digest.as_mut_ptr(),
            32,
            &mut digest_len,
        ),
        RUSTCRYPTO_OK
    );
    assert_eq!(digest_len, 32);
    assert_canary(&digest[32..], "handle_digest tail");
    let vk_digest = digest[..32].to_vec();

    assert_eq!(
        ffi::rustcrypto_zakura_vk_validate_pinned(
            handle,
            vk_digest.as_ptr(),
            vk_digest.len(),
        ),
        RUSTCRYPTO_OK
    );
    assert_eq!(
        ffi::rustcrypto_zakura_vk_validate_pinned(handle, vk_digest.as_ptr(), 31),
        RUSTCRYPTO_ERR_INVALID_LENGTH
    );
    assert_eq!(
        ffi::rustcrypto_zakura_vk_validate_pinned(handle, ptr::null(), 32),
        RUSTCRYPTO_ERR_NULL_INPUT_WITH_DATA
    );
    let mut wrong_digest = vk_digest.clone();
    wrong_digest[0] ^= 1;
    assert_eq!(
        ffi::rustcrypto_zakura_vk_validate_pinned(
            handle,
            wrong_digest.as_ptr(),
            wrong_digest.len(),
        ),
        RUSTCRYPTO_ERR_INVALID_VERIFYING_KEY
    );

    let proof = syntax_valid_proof();
    let instances = valid_instances();
    assert_eq!(
        ffi::rustcrypto_zakura_verify(
            handle,
            proof.as_ptr(),
            proof.len(),
            instances.as_ptr(),
            instances.len(),
        ),
        RUSTCRYPTO_ERR_VERIFICATION_FAILED
    );
    assert_eq!(
        ffi::rustcrypto_zakura_verify_bool(
            handle,
            proof.as_ptr(),
            proof.len(),
            instances.as_ptr(),
            instances.len(),
        ),
        0
    );

    let mut malformed_proof = proof.clone();
    malformed_proof[0] ^= 1;
    assert_eq!(
        ffi::rustcrypto_zakura_verify(
            handle,
            malformed_proof.as_ptr(),
            malformed_proof.len(),
            instances.as_ptr(),
            instances.len(),
        ),
        RUSTCRYPTO_ERR_INVALID_PROOF_FORMAT
    );
    assert_eq!(
        ffi::rustcrypto_zakura_verify_bool(
            handle,
            malformed_proof.as_ptr(),
            malformed_proof.len(),
            instances.as_ptr(),
            instances.len(),
        ),
        -RUSTCRYPTO_ERR_INVALID_PROOF_FORMAT
    );

    let mut malformed_instances = instances.clone();
    malformed_instances[0] ^= 1;
    assert_eq!(
        ffi::rustcrypto_zakura_verify(
            handle,
            proof.as_ptr(),
            proof.len(),
            malformed_instances.as_ptr(),
            malformed_instances.len(),
        ),
        RUSTCRYPTO_ERR_INVALID_PUBLIC_INPUT_COUNT
    );
    let mut noncanonical_instances = instances.clone();
    let value_start = noncanonical_instances.len() - FIELD_LEN;
    noncanonical_instances[value_start..].copy_from_slice(&FP_MODULUS);
    assert_eq!(
        ffi::rustcrypto_zakura_verify(
            handle,
            proof.as_ptr(),
            proof.len(),
            noncanonical_instances.as_ptr(),
            noncanonical_instances.len(),
        ),
        RUSTCRYPTO_ERR_INVALID_FIELD_ELEMENT
    );
    let mut wrong_instances_version = instances.clone();
    put_u32_at(&mut wrong_instances_version, 8, 2);
    assert_eq!(
        ffi::rustcrypto_zakura_verify(
            handle,
            proof.as_ptr(),
            proof.len(),
            wrong_instances_version.as_ptr(),
            wrong_instances_version.len(),
        ),
        RUSTCRYPTO_ERR_VERSION_MISMATCH
    );
    let mut wrong_instances_shape = codec::encode_instances(
        &header(),
        &[vec![
            codec::decode_field(&canonical_u64(1)).unwrap(),
            codec::decode_field(&canonical_u64(2)).unwrap(),
        ]],
    )
    .unwrap();
    assert_eq!(
        ffi::rustcrypto_zakura_verify(
            handle,
            proof.as_ptr(),
            proof.len(),
            wrong_instances_shape.as_ptr(),
            wrong_instances_shape.len(),
        ),
        RUSTCRYPTO_ERR_INVALID_PUBLIC_INPUT_COUNT
    );
    put_u32_at(&mut wrong_instances_shape, 24, MIN_K + 1);
    assert_eq!(
        ffi::rustcrypto_zakura_verify(
            handle,
            proof.as_ptr(),
            proof.len(),
            wrong_instances_shape.as_ptr(),
            wrong_instances_shape.len(),
        ),
        RUSTCRYPTO_ERR_VERSION_MISMATCH
    );

    for (offset, value) in [(16usize, CIRCUIT_POSEIDON_PREIMAGE), (20, 2)] {
        let mut mismatched_proof = proof.clone();
        put_u32_at(&mut mismatched_proof, offset, value);
        assert_eq!(
            ffi::rustcrypto_zakura_verify(
                handle,
                mismatched_proof.as_ptr(),
                mismatched_proof.len(),
                instances.as_ptr(),
                instances.len(),
            ),
            RUSTCRYPTO_ERR_VERSION_MISMATCH
        );
    }
    let mut wrong_k_proof = proof.clone();
    put_u32_at(&mut wrong_k_proof, 24, MIN_K + 1);
    assert_eq!(
        ffi::rustcrypto_zakura_verify(
            handle,
            wrong_k_proof.as_ptr(),
            wrong_k_proof.len(),
            instances.as_ptr(),
            instances.len(),
        ),
        RUSTCRYPTO_ERR_VERSION_MISMATCH
    );

    assert_eq!(
        ffi::rustcrypto_zakura_verify(
            handle,
            ptr::null(),
            1,
            instances.as_ptr(),
            instances.len(),
        ),
        RUSTCRYPTO_ERR_NULL_INPUT_WITH_DATA
    );
    assert_eq!(
        ffi::rustcrypto_zakura_verify(
            handle,
            proof.as_ptr(),
            MAX_PROOF_LEN + 65,
            instances.as_ptr(),
            instances.len(),
        ),
        RUSTCRYPTO_ERR_INVALID_LENGTH
    );
    assert_eq!(
        ffi::rustcrypto_zakura_verify(
            handle,
            proof.as_ptr(),
            proof.len(),
            ptr::null(),
            1,
        ),
        RUSTCRYPTO_ERR_NULL_INPUT_WITH_DATA
    );
    assert_eq!(
        ffi::rustcrypto_zakura_verify(
            handle,
            proof.as_ptr(),
            proof.len(),
            instances.as_ptr(),
            MAX_INSTANCE_VALUES * FIELD_LEN + 65,
        ),
        RUSTCRYPTO_ERR_INVALID_LENGTH
    );
    assert_eq!(
        ffi::rustcrypto_zakura_verify(
            0,
            proof.as_ptr(),
            proof.len(),
            instances.as_ptr(),
            instances.len(),
        ),
        RUSTCRYPTO_ERR_INVALID_PARAMETER
    );
    assert_eq!(
        ffi::rustcrypto_zakura_verify_bool(
            0,
            proof.as_ptr(),
            proof.len(),
            instances.as_ptr(),
            instances.len(),
        ),
        -RUSTCRYPTO_ERR_INVALID_PARAMETER
    );

    assert_eq!(
        ffi::rustcrypto_zakura_verify_pinned(
            handle,
            wrong_digest.as_ptr(),
            wrong_digest.len(),
            proof.as_ptr(),
            proof.len(),
            instances.as_ptr(),
            instances.len(),
        ),
        RUSTCRYPTO_ERR_INVALID_VERIFYING_KEY
    );
    assert_eq!(
        ffi::rustcrypto_zakura_verify_pinned(
            handle,
            vk_digest.as_ptr(),
            31,
            proof.as_ptr(),
            proof.len(),
            instances.as_ptr(),
            instances.len(),
        ),
        RUSTCRYPTO_ERR_INVALID_LENGTH
    );
    assert_eq!(
        ffi::rustcrypto_zakura_verify_pinned(
            handle,
            ptr::null(),
            32,
            proof.as_ptr(),
            proof.len(),
            instances.as_ptr(),
            instances.len(),
        ),
        RUSTCRYPTO_ERR_NULL_INPUT_WITH_DATA
    );
    assert_eq!(
        ffi::rustcrypto_zakura_verify_pinned(
            handle,
            vk_digest.as_ptr(),
            vk_digest.len(),
            proof.as_ptr(),
            proof.len(),
            instances.as_ptr(),
            instances.len(),
        ),
        RUSTCRYPTO_ERR_VERIFICATION_FAILED
    );

    assert_eq!(ffi::rustcrypto_zakura_release(handle), RUSTCRYPTO_OK);
    assert_eq!(
        ffi::rustcrypto_zakura_release(handle),
        RUSTCRYPTO_ERR_INVALID_PARAMETER
    );
    assert_eq!(
        ffi::rustcrypto_zakura_verify(
            handle,
            proof.as_ptr(),
            proof.len(),
            instances.as_ptr(),
            instances.len(),
        ),
        RUSTCRYPTO_ERR_INVALID_PARAMETER
    );
    assert_eq!(
        ffi::rustcrypto_zakura_prepare_zero_checks(handle),
        RUSTCRYPTO_ERR_INVALID_PARAMETER
    );
}

#[test]
fn raw_digest_output_contracts() {
    let mut len = usize::MAX;
    assert_eq!(
        ffi::rustcrypto_zakura_params_digest(PARAMS_K, ptr::null_mut(), 0, &mut len),
        RUSTCRYPTO_ERR_NULL_OUTPUT
    );
    let required = len;
    assert_eq!(required, 32);

    let mut out = vec![CANARY; required + 4];
    assert_eq!(
        ffi::rustcrypto_zakura_params_digest(
            PARAMS_K,
            out.as_mut_ptr(),
            required,
            ptr::null_mut(),
        ),
        RUSTCRYPTO_ERR_NULL_OUTPUT
    );
    assert_canary(&out, "params_digest out_len=NULL output");

    let mut short_len = usize::MAX;
    assert_eq!(
        ffi::rustcrypto_zakura_params_digest(
            PARAMS_K,
            out.as_mut_ptr(),
            required - 1,
            &mut short_len,
        ),
        RUSTCRYPTO_ERR_OUTPUT_TOO_SHORT
    );
    assert_eq!(short_len, required);
    assert_canary(&out, "params_digest short output");

    let mut written = 0usize;
    assert_eq!(
        ffi::rustcrypto_zakura_params_digest(
            PARAMS_K,
            out.as_mut_ptr(),
            required,
            &mut written,
        ),
        RUSTCRYPTO_OK
    );
    assert_eq!(written, required);
    let expected_digest = registry::params_digest(PARAMS_K).unwrap();
    assert_eq!(&out[..required], &expected_digest[..]);
    assert_canary(&out[required..], "params_digest tail");

    let mut err_out = vec![CANARY; required + 4];
    let mut err_len = usize::MAX;
    assert_eq!(
        ffi::rustcrypto_zakura_params_digest(
            MAX_K + 1,
            err_out.as_mut_ptr(),
            err_out.len(),
            &mut err_len,
        ),
        RUSTCRYPTO_ERR_INVALID_PARAMETER
    );
    assert_eq!(err_len, usize::MAX);
    assert_canary(&err_out, "params_digest error output");
}

#[cfg(not(feature = "zakura-verify-only"))]
#[test]
fn raw_prove_sizing_and_error_output_contracts() {
    use rust_crypto_ffi::zakura::profile::MAX_WITNESS_LEN;

    let mut handle = 0u64;
    assert_eq!(
        ffi::rustcrypto_zakura_prepare(CIRCUIT_CUBIC, 1, PARAMS_K, &mut handle),
        RUSTCRYPTO_OK
    );
    let witness = canonical_u64(3);
    let instances = valid_instances();

    assert_eq!(
        ffi::rustcrypto_zakura_prove(
            handle,
            ptr::null(),
            1,
            ptr::null(),
            1,
            ptr::null_mut(),
            0,
            ptr::null_mut(),
        ),
        RUSTCRYPTO_ERR_NULL_OUTPUT
    );

    let mut query_len = 0usize;
    assert_eq!(
        ffi::rustcrypto_zakura_prove(
            handle,
            ptr::null(),
            1,
            ptr::null(),
            1,
            ptr::null_mut(),
            0,
            &mut query_len,
        ),
        RUSTCRYPTO_ERR_NULL_OUTPUT
    );
    assert_eq!(query_len, MAX_PROOF_LEN + 64);

    let mut out = vec![CANARY; 64];
    let mut out_len = usize::MAX;
    assert_eq!(
        ffi::rustcrypto_zakura_prove(
            handle,
            ptr::null(),
            1,
            instances.as_ptr(),
            instances.len(),
            out.as_mut_ptr(),
            out.len(),
            &mut out_len,
        ),
        RUSTCRYPTO_ERR_NULL_INPUT_WITH_DATA
    );
    assert_eq!(out_len, usize::MAX);
    assert_canary(&out, "prove witness null output");

    assert_eq!(
        ffi::rustcrypto_zakura_prove(
            handle,
            witness.as_ptr(),
            witness.len(),
            ptr::null(),
            1,
            out.as_mut_ptr(),
            out.len(),
            &mut out_len,
        ),
        RUSTCRYPTO_ERR_NULL_INPUT_WITH_DATA
    );
    assert_eq!(
        ffi::rustcrypto_zakura_prove(
            handle,
            witness.as_ptr(),
            MAX_WITNESS_LEN + 1,
            instances.as_ptr(),
            instances.len(),
            out.as_mut_ptr(),
            out.len(),
            &mut out_len,
        ),
        RUSTCRYPTO_ERR_INVALID_LENGTH
    );
    assert_eq!(
        ffi::rustcrypto_zakura_prove(
            handle,
            witness.as_ptr(),
            witness.len(),
            instances.as_ptr(),
            MAX_INSTANCE_VALUES * FIELD_LEN + 65,
            out.as_mut_ptr(),
            out.len(),
            &mut out_len,
        ),
        RUSTCRYPTO_ERR_INVALID_LENGTH
    );
    assert_eq!(
        ffi::rustcrypto_zakura_prove(
            0,
            witness.as_ptr(),
            witness.len(),
            instances.as_ptr(),
            instances.len(),
            out.as_mut_ptr(),
            out.len(),
            &mut out_len,
        ),
        RUSTCRYPTO_ERR_INVALID_PARAMETER
    );
    assert_eq!(out_len, usize::MAX);
    assert_canary(&out, "prove error output");
    assert_eq!(ffi::rustcrypto_zakura_release(handle), RUSTCRYPTO_OK);
}

#[cfg(feature = "zakura-verify-only")]
#[test]
fn raw_prove_verify_only_rejection_contract() {
    let mut handle = 0u64;
    assert_eq!(
        ffi::rustcrypto_zakura_prepare(CIRCUIT_CUBIC, 1, PARAMS_K, &mut handle),
        RUSTCRYPTO_OK
    );
    let witness = canonical_u64(3);
    let instances = valid_instances();
    let mut out = vec![CANARY; 64];
    let mut out_len = usize::MAX;
    assert_eq!(
        ffi::rustcrypto_zakura_prove(
            handle,
            witness.as_ptr(),
            witness.len(),
            instances.as_ptr(),
            instances.len(),
            out.as_mut_ptr(),
            out.len(),
            &mut out_len,
        ),
        RUSTCRYPTO_ERR_UNSUPPORTED_PROFILE
    );
    assert_eq!(out_len, usize::MAX);
    assert_canary(&out, "verify-only prove output");
    assert_eq!(ffi::rustcrypto_zakura_release(handle), RUSTCRYPTO_OK);
}
