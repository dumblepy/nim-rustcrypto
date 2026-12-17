//! Verify-only profile contract for the two consumer-owned Pasta/IPA
//! migration circuits (`0x2_1001` v1 single and `0x2_1002` v2 multi).
//!
//! Runs only with `--features verify-only`.  Covers pinned fixture
//! verification through the real C ABI roots, prepared-key prepare/verify/
//! release lifecycle, wrong public/VK/params pins, revision/header and
//! malformed artifact rejection, and the two unconditional `*_prove` ABI
//! stubs (status 27 with no output/length writes, no witness processing, and
//! no entropy path).

#![cfg(feature = "verify-only")]

use std::path::PathBuf;

use halo2_proofs::pasta::Fp;
use rust_crypto_ffi::zakura::ZakuraError;
use rust_crypto_ffi::zakura::codec::{EnvelopeHeader, encode_field, encode_instances};
use rust_crypto_ffi::zakura::external::prove_external;
use rust_crypto_ffi::zakura::profile::{
    MAX_INSTANCE_VALUES, MAX_PROOF_LEN, PROFILE_VESTA_IPA,
};
use rust_crypto_ffi::zakura::registry::{self, DigestKind};
use rust_crypto_ffi::zakura::CircuitOrigin;
use rust_crypto_ffi::{
    RUSTCRYPTO_ERR_INVALID_FIELD_ELEMENT, RUSTCRYPTO_ERR_INVALID_LENGTH,
    RUSTCRYPTO_ERR_INVALID_PARAMETER, RUSTCRYPTO_ERR_INVALID_PROOF_FORMAT,
    RUSTCRYPTO_ERR_INVALID_PUBLIC_INPUT_COUNT, RUSTCRYPTO_ERR_INVALID_VERIFYING_KEY,
    RUSTCRYPTO_ERR_RESOURCE_LIMIT, RUSTCRYPTO_ERR_UNSUPPORTED_PROFILE,
    RUSTCRYPTO_ERR_VERIFICATION_FAILED, RUSTCRYPTO_ERR_VERSION_MISMATCH, RUSTCRYPTO_OK,
};

use halo2_kzg_migration::ffi::{
    zakura_halo2_kzg_multi_instances, zakura_halo2_kzg_multi_prepare,
    zakura_halo2_kzg_multi_prove, zakura_halo2_kzg_multi_verify,
    zakura_halo2_kzg_multi_verify_pinned, zakura_halo2_kzg_single_instances,
    zakura_halo2_kzg_single_prepare, zakura_halo2_kzg_single_prove,
    zakura_halo2_kzg_single_verify, zakura_halo2_kzg_single_verify_pinned,
};
use halo2_kzg_migration::multi::{CIRCUIT_ID as MULTI_ID, MultiInstanceCircuit};
use halo2_kzg_migration::single::SingleInstanceCircuit;

const SINGLE_K: u32 = 8;
const MULTI_K: u32 = 10;
const CIRCUIT_VERSION_OFFSET: usize = 20;
const COLUMN_COUNT_OFFSET: usize = 28;
const PROOF_LEN_OFFSET: usize = 28;

fn fixture_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../tests/fixtures/halo2_kzg_migration")
}

fn read_fixture(relative: &str) -> Vec<u8> {
    std::fs::read(fixture_dir().join(relative))
        .unwrap_or_else(|error| panic!("read fixture {relative}: {error}"))
}

fn decode_digest(relative: &str) -> Vec<u8> {
    let text = std::fs::read_to_string(fixture_dir().join(relative)).expect("read digest");
    let hex = text.trim();
    assert_eq!(hex.len(), 64);
    let bytes = hex.as_bytes();
    let mut out = Vec::with_capacity(32);
    for pair in bytes.chunks_exact(2) {
        let high = (pair[0] as char).to_digit(16).expect("hex high") as u8;
        let low = (pair[1] as char).to_digit(16).expect("hex low") as u8;
        out.push((high << 4) | low);
    }
    out
}

fn with_u32_be(bytes: &[u8], offset: usize, value: u32) -> Vec<u8> {
    let mut out = bytes.to_vec();
    out[offset..offset + 4].copy_from_slice(&value.to_be_bytes());
    out
}

fn flipped(bytes: &[u8], offset: usize) -> Vec<u8> {
    let mut out = bytes.to_vec();
    out[offset] ^= 1;
    out
}

fn expect_failed(status: core::ffi::c_int, allowed: &[core::ffi::c_int], label: &str) {
    assert!(
        allowed.contains(&status),
        "{label}: unexpected status {status}, allowed {allowed:?}"
    );
}

#[test]
fn verify_only_pinned_fixtures_and_prepare_release_lifecycle() {
    let single_proof = read_fixture("single_v1.proof");
    let single_instances = read_fixture("single_v1.instances");
    let single_vk = decode_digest("single_v1.vk_digest");
    let single_params = decode_digest("single_v1.params_digest");
    let multi_proof = read_fixture("multi_v2.proof");
    let multi_instances = read_fixture("multi_v2.instances");
    let multi_vk = decode_digest("multi_v2.vk_digest");
    let multi_params = decode_digest("multi_v2.params_digest");

    // C ABI instances roots remain available in verify-only and re-encode the
    // fixture public values canonically.
    let single_values = encode_field(Fp::from(42));
    let mut single_instances_len = 0usize;
    assert_eq!(
        zakura_halo2_kzg_single_instances(
            SINGLE_K,
            single_values.as_ptr(),
            single_values.len(),
            core::ptr::null_mut(),
            0,
            &mut single_instances_len,
        ),
        rust_crypto_ffi::RUSTCRYPTO_ERR_NULL_OUTPUT
    );
    assert_eq!(single_instances_len, 68);
    let mut encoded_single = vec![0u8; single_instances_len];
    assert_eq!(
        zakura_halo2_kzg_single_instances(
            SINGLE_K,
            single_values.as_ptr(),
            single_values.len(),
            encoded_single.as_mut_ptr(),
            encoded_single.len(),
            &mut single_instances_len,
        ),
        RUSTCRYPTO_OK
    );
    encoded_single.truncate(single_instances_len);
    assert_eq!(encoded_single, single_instances);

    let mut multi_values = Vec::new();
    for value in [1u64, 2, 2, 4] {
        multi_values.extend_from_slice(&encode_field(Fp::from(value)));
    }
    let mut multi_instances_len = 0usize;
    assert_eq!(
        zakura_halo2_kzg_multi_instances(
            MULTI_K,
            multi_values.as_ptr(),
            multi_values.len(),
            core::ptr::null_mut(),
            0,
            &mut multi_instances_len,
        ),
        rust_crypto_ffi::RUSTCRYPTO_ERR_NULL_OUTPUT
    );
    assert_eq!(multi_instances_len, 168);
    let mut encoded_multi = vec![0u8; multi_instances_len];
    assert_eq!(
        zakura_halo2_kzg_multi_instances(
            MULTI_K,
            multi_values.as_ptr(),
            multi_values.len(),
            encoded_multi.as_mut_ptr(),
            encoded_multi.len(),
            &mut multi_instances_len,
        ),
        RUSTCRYPTO_OK
    );
    encoded_multi.truncate(multi_instances_len);
    assert_eq!(encoded_multi, multi_instances);

    // Single v1: prepare -> verify -> verifyPinned -> release -> stale rejects.
    let mut single_handle = 0u64;
    assert_eq!(
        zakura_halo2_kzg_single_prepare(SINGLE_K, &mut single_handle),
        RUSTCRYPTO_OK
    );
    assert_ne!(single_handle, 0);
    {
        let prepared = registry::prepared(single_handle).expect("prepared single handle");
        assert_eq!(prepared.circuit_id(), 0x2_1001);
        assert_eq!(prepared.circuit_version(), 1);
        assert_eq!(prepared.k(), SINGLE_K);
        assert_eq!(prepared.origin(), CircuitOrigin::External);
        assert_eq!(
            prepared.params_digest().as_slice(),
            single_params.as_slice()
        );
        assert_eq!(prepared.vk_digest().as_slice(), single_vk.as_slice());
    }
    assert_eq!(
        registry::digest_for_handle(single_handle, DigestKind::Params)
            .unwrap()
            .as_slice(),
        single_params.as_slice()
    );
    assert_eq!(
        registry::digest_for_handle(single_handle, DigestKind::VerifyingKey)
            .unwrap()
            .as_slice(),
        single_vk.as_slice()
    );
    assert_eq!(
        zakura_halo2_kzg_single_verify(
            single_handle,
            single_proof.as_ptr(),
            single_proof.len(),
            single_instances.as_ptr(),
            single_instances.len(),
        ),
        RUSTCRYPTO_OK
    );
    assert_eq!(
        zakura_halo2_kzg_single_verify_pinned(
            single_handle,
            single_vk.as_ptr(),
            single_vk.len(),
            single_proof.as_ptr(),
            single_proof.len(),
            single_instances.as_ptr(),
            single_instances.len(),
        ),
        RUSTCRYPTO_OK
    );
    assert_eq!(
        rust_crypto_ffi::zakura::ffi::rustcrypto_zakura_release(single_handle),
        RUSTCRYPTO_OK
    );
    assert!(matches!(
        registry::prepared(single_handle),
        Err(ZakuraError::InvalidHandle)
    ));
    assert_eq!(
        registry::digest_for_handle(single_handle, DigestKind::VerifyingKey),
        Err(ZakuraError::InvalidHandle)
    );
    assert_eq!(
        zakura_halo2_kzg_single_verify(
            single_handle,
            single_proof.as_ptr(),
            single_proof.len(),
            single_instances.as_ptr(),
            single_instances.len(),
        ),
        RUSTCRYPTO_ERR_INVALID_PARAMETER
    );
    assert_eq!(
        zakura_halo2_kzg_single_verify_pinned(
            single_handle,
            single_vk.as_ptr(),
            single_vk.len(),
            single_proof.as_ptr(),
            single_proof.len(),
            single_instances.as_ptr(),
            single_instances.len(),
        ),
        RUSTCRYPTO_ERR_INVALID_PARAMETER
    );
    assert_eq!(
        rust_crypto_ffi::zakura::ffi::rustcrypto_zakura_release(single_handle),
        RUSTCRYPTO_ERR_INVALID_PARAMETER
    );
    assert_eq!(
        rust_crypto_ffi::zakura::ffi::rustcrypto_zakura_release(0),
        RUSTCRYPTO_ERR_INVALID_PARAMETER
    );

    // Multi v2 same lifecycle.
    let mut multi_handle = 0u64;
    assert_eq!(
        zakura_halo2_kzg_multi_prepare(MULTI_K, &mut multi_handle),
        RUSTCRYPTO_OK
    );
    assert_ne!(multi_handle, 0);
    {
        let prepared = registry::prepared(multi_handle).expect("prepared multi handle");
        assert_eq!(prepared.circuit_id(), 0x2_1002);
        assert_eq!(prepared.circuit_version(), 2);
        assert_eq!(prepared.k(), MULTI_K);
        assert_eq!(prepared.origin(), CircuitOrigin::External);
        assert_eq!(
            prepared.params_digest().as_slice(),
            multi_params.as_slice()
        );
        assert_eq!(prepared.vk_digest().as_slice(), multi_vk.as_slice());
    }
    assert_eq!(
        zakura_halo2_kzg_multi_verify(
            multi_handle,
            multi_proof.as_ptr(),
            multi_proof.len(),
            multi_instances.as_ptr(),
            multi_instances.len(),
        ),
        RUSTCRYPTO_OK
    );
    assert_eq!(
        zakura_halo2_kzg_multi_verify_pinned(
            multi_handle,
            multi_vk.as_ptr(),
            multi_vk.len(),
            multi_proof.as_ptr(),
            multi_proof.len(),
            multi_instances.as_ptr(),
            multi_instances.len(),
        ),
        RUSTCRYPTO_OK
    );
    assert_eq!(
        rust_crypto_ffi::zakura::ffi::rustcrypto_zakura_release(multi_handle),
        RUSTCRYPTO_OK
    );
    assert_eq!(
        zakura_halo2_kzg_multi_verify(
            multi_handle,
            multi_proof.as_ptr(),
            multi_proof.len(),
            multi_instances.as_ptr(),
            multi_instances.len(),
        ),
        RUSTCRYPTO_ERR_INVALID_PARAMETER
    );
    assert_eq!(
        rust_crypto_ffi::zakura::ffi::rustcrypto_zakura_release(multi_handle),
        RUSTCRYPTO_ERR_INVALID_PARAMETER
    );
}

#[test]
fn verify_only_negative_rejections_do_not_crash() {
    let single_proof = read_fixture("single_v1.proof");
    let single_instances = read_fixture("single_v1.instances");
    let single_vk = decode_digest("single_v1.vk_digest");
    let single_params = decode_digest("single_v1.params_digest");
    let multi_proof = read_fixture("multi_v2.proof");
    let multi_instances = read_fixture("multi_v2.instances");
    let multi_vk = decode_digest("multi_v2.vk_digest");
    let multi_params = decode_digest("multi_v2.params_digest");

    let mut single_handle = 0u64;
    assert_eq!(
        zakura_halo2_kzg_single_prepare(SINGLE_K, &mut single_handle),
        RUSTCRYPTO_OK
    );
    let mut multi_handle = 0u64;
    assert_eq!(
        zakura_halo2_kzg_multi_prepare(MULTI_K, &mut multi_handle),
        RUSTCRYPTO_OK
    );

    // Wrong public value.
    let wrong_public = flipped(&single_instances, single_instances.len() - 1);
    assert_eq!(
        zakura_halo2_kzg_single_verify(
            single_handle,
            single_proof.as_ptr(),
            single_proof.len(),
            wrong_public.as_ptr(),
            wrong_public.len(),
        ),
        RUSTCRYPTO_ERR_VERIFICATION_FAILED
    );
    assert_eq!(
        zakura_halo2_kzg_single_verify_pinned(
            single_handle,
            single_vk.as_ptr(),
            single_vk.len(),
            single_proof.as_ptr(),
            single_proof.len(),
            wrong_public.as_ptr(),
            wrong_public.len(),
        ),
        RUSTCRYPTO_ERR_VERIFICATION_FAILED
    );

    // Wrong VK pin / wrong pin length / null pin with data.
    let wrong_vk = flipped(&single_vk, 0);
    assert_eq!(
        zakura_halo2_kzg_single_verify_pinned(
            single_handle,
            wrong_vk.as_ptr(),
            wrong_vk.len(),
            single_proof.as_ptr(),
            single_proof.len(),
            single_instances.as_ptr(),
            single_instances.len(),
        ),
        RUSTCRYPTO_ERR_INVALID_VERIFYING_KEY
    );
    assert_eq!(
        zakura_halo2_kzg_single_verify_pinned(
            single_handle,
            single_vk.as_ptr(),
            single_vk.len() - 1,
            single_proof.as_ptr(),
            single_proof.len(),
            single_instances.as_ptr(),
            single_instances.len(),
        ),
        RUSTCRYPTO_ERR_INVALID_LENGTH
    );
    assert_eq!(
        zakura_halo2_kzg_single_verify_pinned(
            single_handle,
            core::ptr::null(),
            single_vk.len(),
            single_proof.as_ptr(),
            single_proof.len(),
            single_instances.as_ptr(),
            single_instances.len(),
        ),
        rust_crypto_ffi::RUSTCRYPTO_ERR_NULL_INPUT_WITH_DATA
    );

    // Wrong params pin and tampered params artifact are rejected by the
    // independent pinned params-artifact path.
    for (k, expected_params) in [(SINGLE_K, &single_params), (MULTI_K, &multi_params)] {
        let artifact = registry::params_artifact(k).expect("params artifact");
        assert_eq!(
            registry::validate_params_artifact(&artifact)
                .expect("validate params")
                .as_slice(),
            expected_params.as_slice()
        );
        assert_eq!(
            registry::load_params_artifact(&artifact, expected_params)
                .expect("load pinned")
                .as_slice(),
            expected_params.as_slice()
        );
        let wrong_pin = flipped(expected_params, 0);
        assert_eq!(
            registry::load_params_artifact(&artifact, &wrong_pin),
            Err(ZakuraError::InvalidParameter)
        );
        let tampered = flipped(&artifact, artifact.len() - 1);
        assert_eq!(
            registry::validate_params_artifact(&tampered),
            Err(ZakuraError::InvalidCircuitData)
        );
        assert_eq!(
            registry::load_params_artifact(&tampered, expected_params),
            Err(ZakuraError::InvalidCircuitData)
        );
    }

    // Tampered/truncated/trailing/oversized proof.
    let tampered = flipped(&single_proof, single_proof.len() / 2);
    expect_failed(
        zakura_halo2_kzg_single_verify(
            single_handle,
            tampered.as_ptr(),
            tampered.len(),
            single_instances.as_ptr(),
            single_instances.len(),
        ),
        &[
            RUSTCRYPTO_ERR_VERIFICATION_FAILED,
            RUSTCRYPTO_ERR_INVALID_PROOF_FORMAT,
        ],
        "single tampered proof",
    );
    expect_failed(
        zakura_halo2_kzg_single_verify(
            single_handle,
            single_proof.as_ptr(),
            single_proof.len() - 1,
            single_instances.as_ptr(),
            single_instances.len(),
        ),
        &[
            RUSTCRYPTO_ERR_VERIFICATION_FAILED,
            RUSTCRYPTO_ERR_INVALID_PROOF_FORMAT,
            RUSTCRYPTO_ERR_INVALID_LENGTH,
        ],
        "single truncated proof",
    );
    let mut trailing_proof = single_proof.clone();
    trailing_proof.push(0);
    assert_eq!(
        zakura_halo2_kzg_single_verify(
            single_handle,
            trailing_proof.as_ptr(),
            trailing_proof.len(),
            single_instances.as_ptr(),
            single_instances.len(),
        ),
        RUSTCRYPTO_ERR_INVALID_PROOF_FORMAT
    );
    let oversized_proof = with_u32_be(&single_proof, PROOF_LEN_OFFSET, MAX_PROOF_LEN as u32 + 1);
    assert_eq!(
        zakura_halo2_kzg_single_verify(
            single_handle,
            oversized_proof.as_ptr(),
            oversized_proof.len(),
            single_instances.as_ptr(),
            single_instances.len(),
        ),
        RUSTCRYPTO_ERR_RESOURCE_LIMIT
    );

    // Profile/codec/version/k/header mutations.
    let wrong_profile = with_u32_be(&single_proof, 12, 2);
    expect_failed(
        zakura_halo2_kzg_single_verify(
            single_handle,
            wrong_profile.as_ptr(),
            wrong_profile.len(),
            single_instances.as_ptr(),
            single_instances.len(),
        ),
        &[RUSTCRYPTO_ERR_UNSUPPORTED_PROFILE],
        "single wrong profile",
    );
    let wrong_codec = with_u32_be(&single_proof, 8, 2);
    expect_failed(
        zakura_halo2_kzg_single_verify(
            single_handle,
            wrong_codec.as_ptr(),
            wrong_codec.len(),
            single_instances.as_ptr(),
            single_instances.len(),
        ),
        &[RUSTCRYPTO_ERR_VERSION_MISMATCH],
        "single wrong codec version",
    );
    let wrong_circuit = with_u32_be(&single_proof, 16, 0x2_1002);
    assert_eq!(
        zakura_halo2_kzg_single_verify(
            single_handle,
            wrong_circuit.as_ptr(),
            wrong_circuit.len(),
            single_instances.as_ptr(),
            single_instances.len(),
        ),
        RUSTCRYPTO_ERR_VERSION_MISMATCH
    );
    let wrong_k = with_u32_be(&single_proof, 24, 9);
    assert_eq!(
        zakura_halo2_kzg_single_verify(
            single_handle,
            wrong_k.as_ptr(),
            wrong_k.len(),
            single_instances.as_ptr(),
            single_instances.len(),
        ),
        RUSTCRYPTO_ERR_VERSION_MISMATCH
    );

    // Encoded instance shape/order/swap/count mutations.
    let wrong_instances_profile = with_u32_be(&single_instances, 12, 2);
    assert_eq!(
        zakura_halo2_kzg_single_verify(
            single_handle,
            single_proof.as_ptr(),
            single_proof.len(),
            wrong_instances_profile.as_ptr(),
            wrong_instances_profile.len(),
        ),
        RUSTCRYPTO_ERR_UNSUPPORTED_PROFILE
    );
    let wrong_instances_version = with_u32_be(&single_instances, 8, 2);
    assert_eq!(
        zakura_halo2_kzg_single_verify(
            single_handle,
            single_proof.as_ptr(),
            single_proof.len(),
            wrong_instances_version.as_ptr(),
            wrong_instances_version.len(),
        ),
        RUSTCRYPTO_ERR_VERSION_MISMATCH
    );
    let wrong_instances_circuit = with_u32_be(&single_instances, 16, 0x2_1002);
    assert_eq!(
        zakura_halo2_kzg_single_verify(
            single_handle,
            single_proof.as_ptr(),
            single_proof.len(),
            wrong_instances_circuit.as_ptr(),
            wrong_instances_circuit.len(),
        ),
        RUSTCRYPTO_ERR_VERSION_MISMATCH
    );
    let wrong_column_count = with_u32_be(&single_instances, COLUMN_COUNT_OFFSET, 2);
    expect_failed(
        zakura_halo2_kzg_single_verify(
            single_handle,
            single_proof.as_ptr(),
            single_proof.len(),
            wrong_column_count.as_ptr(),
            wrong_column_count.len(),
        ),
        &[
            RUSTCRYPTO_ERR_INVALID_LENGTH,
            RUSTCRYPTO_ERR_INVALID_PUBLIC_INPUT_COUNT,
            RUSTCRYPTO_ERR_INVALID_FIELD_ELEMENT,
        ],
        "single column count mutation",
    );
    expect_failed(
        zakura_halo2_kzg_single_verify(
            single_handle,
            single_proof.as_ptr(),
            single_proof.len(),
            single_instances.as_ptr(),
            single_instances.len() - 1,
        ),
        &[
            RUSTCRYPTO_ERR_INVALID_LENGTH,
            RUSTCRYPTO_ERR_INVALID_PUBLIC_INPUT_COUNT,
        ],
        "single truncated instances",
    );
    let mut trailing_instances = single_instances.clone();
    trailing_instances.push(0);
    assert_eq!(
        zakura_halo2_kzg_single_verify(
            single_handle,
            single_proof.as_ptr(),
            single_proof.len(),
            trailing_instances.as_ptr(),
            trailing_instances.len(),
        ),
        RUSTCRYPTO_ERR_INVALID_PUBLIC_INPUT_COUNT
    );
    let mut noncanonical_instances = single_instances.clone();
    let tail = noncanonical_instances.len() - 32;
    noncanonical_instances[tail..].fill(0xff);
    assert_eq!(
        zakura_halo2_kzg_single_verify(
            single_handle,
            single_proof.as_ptr(),
            single_proof.len(),
            noncanonical_instances.as_ptr(),
            noncanonical_instances.len(),
        ),
        RUSTCRYPTO_ERR_INVALID_FIELD_ELEMENT
    );

    // Multi history v1 / mutated revision headers are rejected by v2 handle.
    let history_proof = read_fixture("history/multi_v1.proof");
    let history_instances = read_fixture("history/multi_v1.instances");
    for (label, proof, instances) in [
        ("history v1 proof", history_proof.as_slice(), multi_instances.as_slice()),
        ("history v1 instances", multi_proof.as_slice(), history_instances.as_slice()),
        ("history v1 both", history_proof.as_slice(), history_instances.as_slice()),
    ] {
        assert_eq!(
            zakura_halo2_kzg_multi_verify(
                multi_handle,
                proof.as_ptr(),
                proof.len(),
                instances.as_ptr(),
                instances.len(),
            ),
            RUSTCRYPTO_ERR_VERSION_MISMATCH,
            "{label}"
        );
    }
    let old_version_proof = with_u32_be(&multi_proof, CIRCUIT_VERSION_OFFSET, 1);
    let old_version_instances = with_u32_be(&multi_instances, CIRCUIT_VERSION_OFFSET, 1);
    let zero_version_proof = with_u32_be(&multi_proof, CIRCUIT_VERSION_OFFSET, 0);
    assert_eq!(
        zakura_halo2_kzg_multi_verify(
            multi_handle,
            old_version_proof.as_ptr(),
            old_version_proof.len(),
            multi_instances.as_ptr(),
            multi_instances.len(),
        ),
        RUSTCRYPTO_ERR_VERSION_MISMATCH
    );
    assert_eq!(
        zakura_halo2_kzg_multi_verify(
            multi_handle,
            multi_proof.as_ptr(),
            multi_proof.len(),
            old_version_instances.as_ptr(),
            old_version_instances.len(),
        ),
        RUSTCRYPTO_ERR_VERSION_MISMATCH
    );
    assert_eq!(
        zakura_halo2_kzg_multi_verify(
            multi_handle,
            zero_version_proof.as_ptr(),
            zero_version_proof.len(),
            multi_instances.as_ptr(),
            multi_instances.len(),
        ),
        RUSTCRYPTO_ERR_VERSION_MISMATCH
    );

    // Multi wrong public, column swap, within-column order, wrong shape.
    let wrong_multi_public = flipped(&multi_instances, multi_instances.len() - 1);
    assert_eq!(
        zakura_halo2_kzg_multi_verify(
            multi_handle,
            multi_proof.as_ptr(),
            multi_proof.len(),
            wrong_multi_public.as_ptr(),
            wrong_multi_public.len(),
        ),
        RUSTCRYPTO_ERR_VERIFICATION_FAILED
    );
    let header = EnvelopeHeader::new(PROFILE_VESTA_IPA, MULTI_ID, 2, MULTI_K).unwrap();
    let swapped = encode_instances(
        &header,
        &[
            vec![Fp::from(2), Fp::from(4)],
            vec![Fp::from(1), Fp::from(2)],
        ],
    )
    .unwrap();
    assert_eq!(
        zakura_halo2_kzg_multi_verify(
            multi_handle,
            multi_proof.as_ptr(),
            multi_proof.len(),
            swapped.as_ptr(),
            swapped.len(),
        ),
        RUSTCRYPTO_ERR_VERIFICATION_FAILED
    );
    let reordered = encode_instances(
        &header,
        &[
            vec![Fp::from(2), Fp::from(1)],
            vec![Fp::from(2), Fp::from(4)],
        ],
    )
    .unwrap();
    assert_eq!(
        zakura_halo2_kzg_multi_verify(
            multi_handle,
            multi_proof.as_ptr(),
            multi_proof.len(),
            reordered.as_ptr(),
            reordered.len(),
        ),
        RUSTCRYPTO_ERR_VERIFICATION_FAILED
    );
    let wrong_shape = encode_instances(
        &header,
        &[
            vec![Fp::from(1), Fp::from(2)],
            vec![Fp::from(2), Fp::from(4), Fp::from(6)],
        ],
    )
    .unwrap();
    assert!(
        matches!(
            zakura_halo2_kzg_multi_verify(
                multi_handle,
                multi_proof.as_ptr(),
                multi_proof.len(),
                wrong_shape.as_ptr(),
                wrong_shape.len(),
            ),
            RUSTCRYPTO_ERR_INVALID_PUBLIC_INPUT_COUNT
                | RUSTCRYPTO_ERR_INVALID_LENGTH
                | RUSTCRYPTO_ERR_INVALID_FIELD_ELEMENT
        ),
        "multi canonical wrong shape must be rejected"
    );
    let wrong_multi_cols = with_u32_be(&multi_instances, COLUMN_COUNT_OFFSET, 1);
    expect_failed(
        zakura_halo2_kzg_multi_verify(
            multi_handle,
            multi_proof.as_ptr(),
            multi_proof.len(),
            wrong_multi_cols.as_ptr(),
            wrong_multi_cols.len(),
        ),
        &[
            RUSTCRYPTO_ERR_INVALID_LENGTH,
            RUSTCRYPTO_ERR_INVALID_PUBLIC_INPUT_COUNT,
            RUSTCRYPTO_ERR_INVALID_FIELD_ELEMENT,
        ],
        "multi column count mutation",
    );

    // Wrong multi VK pin and oversized instances.
    let wrong_multi_vk = flipped(&multi_vk, 31);
    assert_eq!(
        zakura_halo2_kzg_multi_verify_pinned(
            multi_handle,
            wrong_multi_vk.as_ptr(),
            wrong_multi_vk.len(),
            multi_proof.as_ptr(),
            multi_proof.len(),
            multi_instances.as_ptr(),
            multi_instances.len(),
        ),
        RUSTCRYPTO_ERR_INVALID_VERIFYING_KEY
    );
    let oversized_instances = vec![0u8; MAX_INSTANCE_VALUES * 32 + 1024];
    assert_eq!(
        zakura_halo2_kzg_multi_verify(
            multi_handle,
            multi_proof.as_ptr(),
            multi_proof.len(),
            oversized_instances.as_ptr(),
            oversized_instances.len(),
        ),
        RUSTCRYPTO_ERR_INVALID_LENGTH
    );

    // Sanity: honest fixtures still pass after all negative calls.
    assert_eq!(
        zakura_halo2_kzg_single_verify(
            single_handle,
            single_proof.as_ptr(),
            single_proof.len(),
            single_instances.as_ptr(),
            single_instances.len(),
        ),
        RUSTCRYPTO_OK
    );
    assert_eq!(
        zakura_halo2_kzg_multi_verify(
            multi_handle,
            multi_proof.as_ptr(),
            multi_proof.len(),
            multi_instances.as_ptr(),
            multi_instances.len(),
        ),
        RUSTCRYPTO_OK
    );

    assert_eq!(
        rust_crypto_ffi::zakura::ffi::rustcrypto_zakura_release(single_handle),
        RUSTCRYPTO_OK
    );
    assert_eq!(
        rust_crypto_ffi::zakura::ffi::rustcrypto_zakura_release(multi_handle),
        RUSTCRYPTO_OK
    );
}

#[test]
fn verify_only_prove_roots_are_side_effect_free_unsupported_stubs() {
    let single_proof = read_fixture("single_v1.proof");
    let single_instances = read_fixture("single_v1.instances");
    let multi_proof = read_fixture("multi_v2.proof");
    let multi_instances = read_fixture("multi_v2.instances");
    let single_witness = encode_field(Fp::from(42)).to_vec();
    let multi_witness = encode_field(Fp::from(1)).to_vec();

    let mut single_handle = 0u64;
    assert_eq!(
        zakura_halo2_kzg_single_prepare(SINGLE_K, &mut single_handle),
        RUSTCRYPTO_OK
    );
    let mut multi_handle = 0u64;
    assert_eq!(
        zakura_halo2_kzg_multi_prepare(MULTI_K, &mut multi_handle),
        RUSTCRYPTO_OK
    );

    // Typed Rust API also reports UnsupportedCapability in verify-only.
    assert_eq!(
        prove_external::<SingleInstanceCircuit>(
            single_handle,
            &single_witness,
            &single_instances
        ),
        Err(ZakuraError::UnsupportedCapability)
    );
    assert_eq!(
        prove_external::<MultiInstanceCircuit>(
            multi_handle,
            &multi_witness,
            &multi_instances
        ),
        Err(ZakuraError::UnsupportedCapability)
    );

    let sentinel_len = 0x5A5A_5A5Ausize;

    // Single raw prove stub: valid, malformed, nil inputs, and null output all
    // return 27 and leave output buffer/length untouched.
    let mut output = [0xA5u8; 64];
    let mut len = sentinel_len;
    assert_eq!(
        zakura_halo2_kzg_single_prove(
            single_handle,
            single_witness.as_ptr(),
            single_witness.len(),
            single_instances.as_ptr(),
            single_instances.len(),
            output.as_mut_ptr(),
            output.len(),
            &mut len,
        ),
        RUSTCRYPTO_ERR_UNSUPPORTED_PROFILE
    );
    assert_eq!(len, sentinel_len);
    assert!(output.iter().all(|byte| *byte == 0xA5));

    let mut nil_len = sentinel_len;
    assert_eq!(
        zakura_halo2_kzg_single_prove(
            single_handle,
            core::ptr::null(),
            0,
            core::ptr::null(),
            0,
            output.as_mut_ptr(),
            output.len(),
            &mut nil_len,
        ),
        RUSTCRYPTO_ERR_UNSUPPORTED_PROFILE
    );
    assert_eq!(nil_len, sentinel_len);
    assert!(output.iter().all(|byte| *byte == 0xA5));

    let mut null_output_len = sentinel_len;
    assert_eq!(
        zakura_halo2_kzg_single_prove(
            single_handle,
            single_witness.as_ptr(),
            single_witness.len(),
            single_instances.as_ptr(),
            single_instances.len(),
            core::ptr::null_mut(),
            0,
            &mut null_output_len,
        ),
        RUSTCRYPTO_ERR_UNSUPPORTED_PROFILE
    );
    assert_eq!(null_output_len, sentinel_len);

    let malformed_witness = vec![0xffu8; 32];
    let mut malformed_len = sentinel_len;
    assert_eq!(
        zakura_halo2_kzg_single_prove(
            single_handle,
            malformed_witness.as_ptr(),
            malformed_witness.len(),
            single_proof.as_ptr(),
            single_proof.len(),
            output.as_mut_ptr(),
            output.len(),
            &mut malformed_len,
        ),
        RUSTCRYPTO_ERR_UNSUPPORTED_PROFILE
    );
    assert_eq!(malformed_len, sentinel_len);
    assert!(output.iter().all(|byte| *byte == 0xA5));

    // Multi raw prove stub same contract.
    let mut output = [0xA5u8; 64];
    let mut len = sentinel_len;
    assert_eq!(
        zakura_halo2_kzg_multi_prove(
            multi_handle,
            multi_witness.as_ptr(),
            multi_witness.len(),
            multi_instances.as_ptr(),
            multi_instances.len(),
            output.as_mut_ptr(),
            output.len(),
            &mut len,
        ),
        RUSTCRYPTO_ERR_UNSUPPORTED_PROFILE
    );
    assert_eq!(len, sentinel_len);
    assert!(output.iter().all(|byte| *byte == 0xA5));

    let mut null_output_len = sentinel_len;
    assert_eq!(
        zakura_halo2_kzg_multi_prove(
            multi_handle,
            multi_witness.as_ptr(),
            multi_witness.len(),
            multi_instances.as_ptr(),
            multi_instances.len(),
            core::ptr::null_mut(),
            0,
            &mut null_output_len,
        ),
        RUSTCRYPTO_ERR_UNSUPPORTED_PROFILE
    );
    assert_eq!(null_output_len, sentinel_len);

    let mut malformed_len = sentinel_len;
    assert_eq!(
        zakura_halo2_kzg_multi_prove(
            multi_handle,
            malformed_witness.as_ptr(),
            malformed_witness.len(),
            multi_proof.as_ptr(),
            multi_proof.len(),
            output.as_mut_ptr(),
            output.len(),
            &mut malformed_len,
        ),
        RUSTCRYPTO_ERR_UNSUPPORTED_PROFILE
    );
    assert_eq!(malformed_len, sentinel_len);
    assert!(output.iter().all(|byte| *byte == 0xA5));

    // Stub ignores handle too: stale handles still return 27, never panic or
    // accidentally fall into prover code.
    assert_eq!(
        rust_crypto_ffi::zakura::ffi::rustcrypto_zakura_release(single_handle),
        RUSTCRYPTO_OK
    );
    assert_eq!(
        rust_crypto_ffi::zakura::ffi::rustcrypto_zakura_release(multi_handle),
        RUSTCRYPTO_OK
    );
    let mut stale_len = sentinel_len;
    assert_eq!(
        zakura_halo2_kzg_single_prove(
            single_handle,
            single_witness.as_ptr(),
            single_witness.len(),
            single_instances.as_ptr(),
            single_instances.len(),
            output.as_mut_ptr(),
            output.len(),
            &mut stale_len,
        ),
        RUSTCRYPTO_ERR_UNSUPPORTED_PROFILE
    );
    assert_eq!(stale_len, sentinel_len);
    assert_eq!(
        zakura_halo2_kzg_multi_prove(
            multi_handle,
            multi_witness.as_ptr(),
            multi_witness.len(),
            multi_instances.as_ptr(),
            multi_instances.len(),
            output.as_mut_ptr(),
            output.len(),
            &mut stale_len,
        ),
        RUSTCRYPTO_ERR_UNSUPPORTED_PROFILE
    );
    assert_eq!(stale_len, sentinel_len);
}
