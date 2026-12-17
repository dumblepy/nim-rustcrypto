//! Verify-only profile contract for the three migrated circuits
//! (`0x2_2001` add, `0x2_2002` mul_add, `0x2_2003` u128 conservation).
//!
//! Runs only with `--features verify-only`. Covers pinned fixture verification
//! through the real C ABI roots, prepare/verify/release lifecycle, wrong
//! public/VK pins and k bounds, and the three unconditional `*_prove` ABI
//! stubs (status 27 with no output/length writes).
#![cfg(feature = "verify-only")]

use std::path::PathBuf;

use halo2_proofs::pasta::Fp;
use rust_crypto_ffi::zakura::ZakuraError;
use rust_crypto_ffi::zakura::codec::encode_field;
use rust_crypto_ffi::zakura::external::{prove_external};
use rust_crypto_ffi::zakura::profile::MAX_PROOF_LEN;
use rust_crypto_ffi::zakura::registry;
use rust_crypto_ffi::zakura::CircuitOrigin;
use rust_crypto_ffi::{
    RUSTCRYPTO_ERR_INVALID_FIELD_ELEMENT, RUSTCRYPTO_ERR_INVALID_LENGTH,
    RUSTCRYPTO_ERR_INVALID_PARAMETER, RUSTCRYPTO_ERR_INVALID_VERIFYING_KEY,
    RUSTCRYPTO_ERR_NULL_OUTPUT, RUSTCRYPTO_ERR_OUTPUT_TOO_SHORT,
    RUSTCRYPTO_ERR_UNSUPPORTED_PROFILE, RUSTCRYPTO_ERR_VERIFICATION_FAILED, RUSTCRYPTO_OK,
};

use plonk_bn254_migration::add::AddCircuit;
use plonk_bn254_migration::ffi::{
    zakura_plonk_bn254_add_instances, zakura_plonk_bn254_add_prepare,
    zakura_plonk_bn254_add_prove, zakura_plonk_bn254_add_verify,
    zakura_plonk_bn254_add_verify_pinned, zakura_plonk_bn254_mul_add_instances,
    zakura_plonk_bn254_mul_add_prepare, zakura_plonk_bn254_mul_add_prove,
    zakura_plonk_bn254_mul_add_verify, zakura_plonk_bn254_mul_add_verify_pinned,
    zakura_plonk_bn254_u128_instances, zakura_plonk_bn254_u128_prepare,
    zakura_plonk_bn254_u128_prove, zakura_plonk_bn254_u128_verify,
    zakura_plonk_bn254_u128_verify_pinned,
};
use plonk_bn254_migration::mul_add::MulAddCircuit;
use plonk_bn254_migration::u128_conservation::U128ConservationCircuit;

type PrepareRoot = extern "C" fn(u32, *mut u64) -> core::ffi::c_int;
type ProveRoot = extern "C" fn(
    u64,
    *const u8,
    usize,
    *const u8,
    usize,
    *mut u8,
    usize,
    *mut usize,
) -> core::ffi::c_int;
type VerifyRoot = extern "C" fn(u64, *const u8, usize, *const u8, usize) -> core::ffi::c_int;
type VerifyPinnedRoot = extern "C" fn(
    u64,
    *const u8,
    usize,
    *const u8,
    usize,
    *const u8,
    usize,
) -> core::ffi::c_int;
type InstancesRoot =
    extern "C" fn(u32, *const u8, usize, *mut u8, usize, *mut usize) -> core::ffi::c_int;

fn fixture_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../tests/fixtures/plonk_bn254_migration")
}

fn read_fixture(relative: &str) -> Vec<u8> {
    std::fs::read(fixture_dir().join(relative))
        .unwrap_or_else(|error| panic!("read fixture {relative}: {error}"))
}

fn decode_digest(relative: &str) -> Vec<u8> {
    let text = std::fs::read_to_string(fixture_dir().join(relative)).expect("read digest");
    let hex = text.trim();
    assert_eq!(hex.len(), 64);
    let mut out = Vec::with_capacity(32);
    for pair in hex.as_bytes().chunks_exact(2) {
        let high = (pair[0] as char).to_digit(16).expect("hex high") as u8;
        let low = (pair[1] as char).to_digit(16).expect("hex low") as u8;
        out.push((high << 4) | low);
    }
    out
}

fn flipped(bytes: &[u8], offset: usize) -> Vec<u8> {
    let mut out = bytes.to_vec();
    out[offset] ^= 1;
    out
}

#[allow(clippy::too_many_arguments)]
fn check_circuit_verifier(
    label: &str,
    prepare: PrepareRoot,
    verify: VerifyRoot,
    verify_pinned: VerifyPinnedRoot,
    instances_root: InstancesRoot,
    k: u32,
    min_k: u32,
    max_k: u32,
    expected_id: u32,
    expected_version: u32,
    packed_values: &[u8],
    expected_instances_len: usize,
    stem: &str,
) {
    let proof = read_fixture(&format!("{stem}.proof"));
    let instances = read_fixture(&format!("{stem}.instances"));
    let vk_digest = decode_digest(&format!("{stem}.vk_digest"));
    let params_digest = decode_digest(&format!("{stem}.params_digest"));

    // C ABI instances root re-encodes fixture public values canonically.
    let mut instances_len = 0usize;
    assert_eq!(
        instances_root(
            k,
            packed_values.as_ptr(),
            packed_values.len(),
            core::ptr::null_mut(),
            0,
            &mut instances_len,
        ),
        RUSTCRYPTO_ERR_NULL_OUTPUT
    );
    assert_eq!(instances_len, expected_instances_len);
    let mut encoded = vec![0u8; instances_len];
    assert_eq!(
        instances_root(
            k,
            packed_values.as_ptr(),
            packed_values.len(),
            encoded.as_mut_ptr(),
            encoded.len(),
            &mut instances_len,
        ),
        RUSTCRYPTO_OK
    );
    encoded.truncate(instances_len);
    assert_eq!(encoded, instances, "{label}: instances fixture mismatch");

    let mut short = vec![0u8; encoded.len() - 1];
    assert_eq!(
        instances_root(
            k,
            packed_values.as_ptr(),
            packed_values.len(),
            short.as_mut_ptr(),
            short.len(),
            &mut instances_len,
        ),
        RUSTCRYPTO_ERR_OUTPUT_TOO_SHORT
    );
    assert_eq!(
        instances_root(
            k,
            packed_values.as_ptr(),
            packed_values.len() - 1,
            short.as_mut_ptr(),
            short.len(),
            &mut instances_len,
        ),
        RUSTCRYPTO_ERR_INVALID_LENGTH
    );
    let noncanonical = vec![0xffu8; packed_values.len()];
    assert_eq!(
        instances_root(
            k,
            noncanonical.as_ptr(),
            noncanonical.len(),
            short.as_mut_ptr(),
            short.len(),
            &mut instances_len,
        ),
        RUSTCRYPTO_ERR_INVALID_FIELD_ELEMENT
    );
    assert_eq!(
        instances_root(
            min_k - 1,
            packed_values.as_ptr(),
            packed_values.len(),
            short.as_mut_ptr(),
            short.len(),
            &mut instances_len,
        ),
        RUSTCRYPTO_ERR_INVALID_PARAMETER
    );

    // Prepare lifecycle and metadata.
    assert_eq!(
        prepare(k, core::ptr::null_mut()),
        RUSTCRYPTO_ERR_NULL_OUTPUT
    );
    let mut rejected = 0u64;
    assert_eq!(
        prepare(min_k - 1, &mut rejected),
        RUSTCRYPTO_ERR_INVALID_PARAMETER
    );
    assert_eq!(
        prepare(max_k + 1, &mut rejected),
        RUSTCRYPTO_ERR_INVALID_PARAMETER
    );
    let mut handle = 0u64;
    assert_eq!(prepare(k, &mut handle), RUSTCRYPTO_OK);
    assert_ne!(handle, 0);
    {
        let prepared = registry::prepared(handle).expect("prepared handle");
        assert_eq!(prepared.circuit_id(), expected_id);
        assert_eq!(prepared.circuit_version(), expected_version);
        assert_eq!(prepared.k(), k);
        assert_eq!(prepared.origin(), CircuitOrigin::External);
        assert_eq!(prepared.vk_digest().as_slice(), vk_digest.as_slice());
        assert_eq!(prepared.params_digest().as_slice(), params_digest.as_slice());
    }

    assert_eq!(
        verify(
            handle,
            proof.as_ptr(),
            proof.len(),
            instances.as_ptr(),
            instances.len(),
        ),
        RUSTCRYPTO_OK,
        "{label}: fixture verification"
    );
    assert_eq!(
        verify_pinned(
            handle,
            vk_digest.as_ptr(),
            vk_digest.len(),
            proof.as_ptr(),
            proof.len(),
            instances.as_ptr(),
            instances.len(),
        ),
        RUSTCRYPTO_OK,
        "{label}: pinned fixture verification"
    );

    let wrong_vk = flipped(&vk_digest, 0);
    assert_eq!(
        verify_pinned(
            handle,
            wrong_vk.as_ptr(),
            wrong_vk.len(),
            proof.as_ptr(),
            proof.len(),
            instances.as_ptr(),
            instances.len(),
        ),
        RUSTCRYPTO_ERR_INVALID_VERIFYING_KEY
    );
    assert_eq!(
        verify_pinned(
            handle,
            vk_digest.as_ptr(),
            vk_digest.len() - 1,
            proof.as_ptr(),
            proof.len(),
            instances.as_ptr(),
            instances.len(),
        ),
        RUSTCRYPTO_ERR_INVALID_LENGTH
    );

    let wrong_public = flipped(&instances, instances.len() - 1);
    assert_eq!(
        verify(
            handle,
            proof.as_ptr(),
            proof.len(),
            wrong_public.as_ptr(),
            wrong_public.len(),
        ),
        RUSTCRYPTO_ERR_VERIFICATION_FAILED,
        "{label}: wrong public value"
    );
    let mut tampered = proof.clone();
    let middle = tampered.len() / 2;
    tampered[middle] ^= 1;
    assert!(matches!(
        verify(
            handle,
            tampered.as_ptr(),
            tampered.len(),
            instances.as_ptr(),
            instances.len(),
        ),
        RUSTCRYPTO_ERR_VERIFICATION_FAILED | rust_crypto_ffi::RUSTCRYPTO_ERR_INVALID_PROOF_FORMAT
    ));
    let mut trailing = proof.clone();
    trailing.push(0);
    assert_eq!(
        verify(
            handle,
            trailing.as_ptr(),
            trailing.len(),
            instances.as_ptr(),
            instances.len(),
        ),
        rust_crypto_ffi::RUSTCRYPTO_ERR_INVALID_PROOF_FORMAT
    );

    assert_eq!(
        rust_crypto_ffi::zakura::ffi::rustcrypto_zakura_release(handle),
        RUSTCRYPTO_OK
    );
    assert_eq!(
        verify(
            handle,
            proof.as_ptr(),
            proof.len(),
            instances.as_ptr(),
            instances.len(),
        ),
        RUSTCRYPTO_ERR_INVALID_PARAMETER
    );
    assert_eq!(
        rust_crypto_ffi::zakura::ffi::rustcrypto_zakura_release(handle),
        RUSTCRYPTO_ERR_INVALID_PARAMETER
    );
}

#[test]
fn verify_only_fixtures_prepare_verify_and_release_lifecycle() {
    let add_values = encode_field(Fp::from(8u64)).to_vec();
    check_circuit_verifier(
        "add",
        zakura_plonk_bn254_add_prepare,
        zakura_plonk_bn254_add_verify,
        zakura_plonk_bn254_add_verify_pinned,
        zakura_plonk_bn254_add_instances,
        8,
        8,
        10,
        0x2_2001,
        1,
        &add_values,
        68,
        "add_v1",
    );

    let mul_add_values = encode_field(Fp::from(18u64)).to_vec();
    check_circuit_verifier(
        "mul_add",
        zakura_plonk_bn254_mul_add_prepare,
        zakura_plonk_bn254_mul_add_verify,
        zakura_plonk_bn254_mul_add_verify_pinned,
        zakura_plonk_bn254_mul_add_instances,
        8,
        8,
        10,
        0x2_2002,
        1,
        &mul_add_values,
        68,
        "mul_add_v1",
    );

    let u128_values = [
        encode_field(Fp::from(18u64)),
        encode_field(Fp::from(18u64)),
    ]
    .concat();
    check_circuit_verifier(
        "u128",
        zakura_plonk_bn254_u128_prepare,
        zakura_plonk_bn254_u128_verify,
        zakura_plonk_bn254_u128_verify_pinned,
        zakura_plonk_bn254_u128_instances,
        9,
        9,
        11,
        0x2_2003,
        1,
        &u128_values,
        100,
        "u128_conservation_v1",
    );
}

#[allow(clippy::too_many_arguments)]
fn check_prove_stub(
    label: &str,
    prepare: PrepareRoot,
    prove_root: ProveRoot,
    k: u32,
    witness: &[u8],
    instances: &[u8],
) {
    let mut handle = 0u64;
    assert_eq!(prepare(k, &mut handle), RUSTCRYPTO_OK);
    let sentinel_len = 0x5A5A_5A5Ausize;
    let mut output = [0xA5u8; 64];
    let mut len = sentinel_len;
    assert_eq!(
        prove_root(
            handle,
            witness.as_ptr(),
            witness.len(),
            instances.as_ptr(),
            instances.len(),
            output.as_mut_ptr(),
            output.len(),
            &mut len,
        ),
        RUSTCRYPTO_ERR_UNSUPPORTED_PROFILE,
        "{label}: valid stub call"
    );
    assert_eq!(len, sentinel_len);
    assert!(output.iter().all(|byte| *byte == 0xA5));

    let mut null_len = sentinel_len;
    assert_eq!(
        prove_root(
            handle,
            core::ptr::null(),
            0,
            core::ptr::null(),
            0,
            output.as_mut_ptr(),
            output.len(),
            &mut null_len,
        ),
        RUSTCRYPTO_ERR_UNSUPPORTED_PROFILE
    );
    assert_eq!(null_len, sentinel_len);
    assert!(output.iter().all(|byte| *byte == 0xA5));

    let mut null_output_len = sentinel_len;
    assert_eq!(
        prove_root(
            handle,
            witness.as_ptr(),
            witness.len(),
            instances.as_ptr(),
            instances.len(),
            core::ptr::null_mut(),
            0,
            &mut null_output_len,
        ),
        RUSTCRYPTO_ERR_UNSUPPORTED_PROFILE
    );
    assert_eq!(null_output_len, sentinel_len);

    let malformed = vec![0xffu8; 64];
    let mut malformed_len = sentinel_len;
    assert_eq!(
        prove_root(
            handle,
            malformed.as_ptr(),
            malformed.len(),
            instances.as_ptr(),
            instances.len(),
            output.as_mut_ptr(),
            output.len(),
            &mut malformed_len,
        ),
        RUSTCRYPTO_ERR_UNSUPPORTED_PROFILE
    );
    assert_eq!(malformed_len, sentinel_len);
    assert!(output.iter().all(|byte| *byte == 0xA5));

    // Null proof_len is also a stub call returning 27.
    assert_eq!(
        prove_root(
            handle,
            witness.as_ptr(),
            witness.len(),
            instances.as_ptr(),
            instances.len(),
            output.as_mut_ptr(),
            output.len(),
            core::ptr::null_mut(),
        ),
        RUSTCRYPTO_ERR_UNSUPPORTED_PROFILE
    );

    assert_eq!(
        rust_crypto_ffi::zakura::ffi::rustcrypto_zakura_release(handle),
        RUSTCRYPTO_OK
    );
    let mut stale_len = sentinel_len;
    assert_eq!(
        prove_root(
            handle,
            witness.as_ptr(),
            witness.len(),
            instances.as_ptr(),
            instances.len(),
            output.as_mut_ptr(),
            output.len(),
            &mut stale_len,
        ),
        RUSTCRYPTO_ERR_UNSUPPORTED_PROFILE
    );
    assert_eq!(stale_len, sentinel_len);
    assert!(output.iter().all(|byte| *byte == 0xA5));
}

#[test]
fn verify_only_prove_roots_are_status_27_stubs() {
    let add_proof = read_fixture("add_v1.proof");
    let add_instances = read_fixture("add_v1.instances");
    let mul_proof = read_fixture("mul_add_v1.proof");
    let mul_instances = read_fixture("mul_add_v1.instances");
    let u128_proof = read_fixture("u128_conservation_v1.proof");
    let u128_instances = read_fixture("u128_conservation_v1.instances");

    let add_witness = [
        encode_field(Fp::from(3u64)),
        encode_field(Fp::from(5u64)),
    ]
    .concat();
    let mul_witness = add_witness.clone();
    let mut u128_witness = Vec::new();
    for value in [7u128, 11, 5, 13] {
        u128_witness.extend_from_slice(&value.to_le_bytes());
    }

    check_prove_stub(
        "add",
        zakura_plonk_bn254_add_prepare,
        zakura_plonk_bn254_add_prove,
        8,
        &add_witness,
        &add_instances,
    );
    check_prove_stub(
        "mul_add",
        zakura_plonk_bn254_mul_add_prepare,
        zakura_plonk_bn254_mul_add_prove,
        8,
        &mul_witness,
        &mul_instances,
    );
    check_prove_stub(
        "u128",
        zakura_plonk_bn254_u128_prepare,
        zakura_plonk_bn254_u128_prove,
        9,
        &u128_witness,
        &u128_instances,
    );

    // Typed API also reports UnsupportedCapability in verify-only builds.
    let mut add_handle = 0u64;
    assert_eq!(
        zakura_plonk_bn254_add_prepare(8, &mut add_handle),
        RUSTCRYPTO_OK
    );
    let mut mul_handle = 0u64;
    assert_eq!(
        zakura_plonk_bn254_mul_add_prepare(8, &mut mul_handle),
        RUSTCRYPTO_OK
    );
    let mut u128_handle = 0u64;
    assert_eq!(
        zakura_plonk_bn254_u128_prepare(9, &mut u128_handle),
        RUSTCRYPTO_OK
    );
    assert_eq!(
        prove_external::<AddCircuit>(add_handle, &add_witness, &add_instances),
        Err(ZakuraError::UnsupportedCapability)
    );
    assert_eq!(
        prove_external::<MulAddCircuit>(mul_handle, &mul_witness, &mul_instances),
        Err(ZakuraError::UnsupportedCapability)
    );
    assert_eq!(
        prove_external::<U128ConservationCircuit>(u128_handle, &u128_witness, &u128_instances),
        Err(ZakuraError::UnsupportedCapability)
    );

    // Fixture proof buffers stay available to verifier roots and are not
    // treated as prover artifacts.
    assert!(add_proof.starts_with(b"RCZKURPF"));
    assert!(mul_proof.starts_with(b"RCZKURPF"));
    assert!(u128_proof.starts_with(b"RCZKURPF"));
    assert_eq!(
        MAX_PROOF_LEN,
        1024 * 1024,
        "status-27 stub never reports a sizing prefix"
    );

    assert_eq!(
        rust_crypto_ffi::zakura::ffi::rustcrypto_zakura_release(add_handle),
        RUSTCRYPTO_OK
    );
    assert_eq!(
        rust_crypto_ffi::zakura::ffi::rustcrypto_zakura_release(mul_handle),
        RUSTCRYPTO_OK
    );
    assert_eq!(
        rust_crypto_ffi::zakura::ffi::rustcrypto_zakura_release(u128_handle),
        RUSTCRYPTO_OK
    );
}

#[test]
fn verify_only_cross_circuit_handle_isolation() {
    let add_proof = read_fixture("add_v1.proof");
    let add_instances = read_fixture("add_v1.instances");
    let mul_instances = read_fixture("mul_add_v1.instances");
    let mut add_handle = 0u64;
    assert_eq!(
        zakura_plonk_bn254_add_prepare(8, &mut add_handle),
        RUSTCRYPTO_OK
    );
    assert_eq!(
        zakura_plonk_bn254_mul_add_verify(
            add_handle,
            add_proof.as_ptr(),
            add_proof.len(),
            mul_instances.as_ptr(),
            mul_instances.len(),
        ),
        rust_crypto_ffi::RUSTCRYPTO_ERR_VERSION_MISMATCH
    );
    assert_eq!(
        zakura_plonk_bn254_mul_add_verify(
            add_handle,
            add_proof.as_ptr(),
            add_proof.len(),
            add_instances.as_ptr(),
            add_instances.len(),
        ),
        rust_crypto_ffi::RUSTCRYPTO_ERR_VERSION_MISMATCH
    );
    assert_eq!(
        rust_crypto_ffi::zakura::ffi::rustcrypto_zakura_release(add_handle),
        RUSTCRYPTO_OK
    );
}
