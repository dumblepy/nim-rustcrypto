//! C ABI integration tests for the experimental revision-2 (`RCCIRB2`) prover.
//!
//! These tests drive only the additive C ABI roots
//! `rustcrypto_groth16_bls12381_v2_setup` and
//! `rustcrypto_groth16_bls12381_v2_prove`, then verify the resulting proof and
//! verifying key through the existing revision-1 verifier
//! `rustcrypto_groth16_bls12381_verify`. They do not change revision-1
//! semantics and add no Nim/FFI/WASM integration claim.
//!
//! The default suite is Poseidon-only to keep runtime bounded. The full
//! 7,584-constraint Merkle32 roundtrip is available behind `#[ignore]`.

#![cfg(feature = "groth16-bls12381-hash")]

use ark_bls12_381::Fr;
use rust_crypto_ffi::groth16_bls12381::{
    PROOF_HEADER_LEN, PROOF_V1_LEN, VK_MAX_LEN, rustcrypto_groth16_bls12381_verify,
};
use rust_crypto_ffi::groth16_bls12381_hash::{MERKLE_DEPTH, native_merkle_root32, native_poseidon};
use rust_crypto_ffi::groth16_bls12381_prover_v2::{
    encode_inputs_v2, rustcrypto_groth16_bls12381_v2_prove, rustcrypto_groth16_bls12381_v2_setup,
};
use rust_crypto_ffi::groth16_circuit_v2::{
    CircuitV2, FR_LEN, MAX_CIRCUIT_BYTES, MAX_INPUTS, MAX_KEY_BYTES, WireV2,
};
use rust_crypto_ffi::{
    RUSTCRYPTO_ERR_INVALID_CIRCUIT_DATA, RUSTCRYPTO_ERR_INVALID_CURVE_POINT,
    RUSTCRYPTO_ERR_NULL_INPUT_WITH_DATA, RUSTCRYPTO_ERR_NULL_OUTPUT,
    RUSTCRYPTO_ERR_OUTPUT_TOO_SHORT, RUSTCRYPTO_ERR_RANDOM_FAILED,
    RUSTCRYPTO_ERR_UNSUPPORTED_PROFILE, RUSTCRYPTO_ERR_VERIFICATION_FAILED,
    RUSTCRYPTO_ERR_VERSION_MISMATCH, RUSTCRYPTO_OK,
};
use std::ptr;
use std::sync::OnceLock;

const PK_V2_MAGIC: &[u8; 8] = b"RCG16B2K";
const VK_MAGIC: &[u8; 8] = b"RCG16B1V";

unsafe extern "C" fn test_random(output: *mut u8, length: usize) -> i32 {
    if output.is_null() || length != 32 {
        return 1;
    }
    unsafe {
        ptr::copy_nonoverlapping([0x5au8; 32].as_ptr(), output, 32);
    }
    0
}

fn poseidon_circuit() -> CircuitV2 {
    let mut circuit = CircuitV2::new(1, 2).unwrap();
    let output = circuit
        .poseidon([circuit.private(0).unwrap(), circuit.private(1).unwrap()])
        .unwrap();
    circuit.equal(output, circuit.public(0).unwrap()).unwrap();
    circuit
}

struct Fixture {
    circuit: CircuitV2,
    circuit_bytes: Vec<u8>,
    key: Vec<u8>,
    vk: Vec<u8>,
    public: Vec<u8>,
    witness: Vec<u8>,
    proof: Vec<u8>,
}

fn fixture() -> &'static Fixture {
    static FIXTURE: OnceLock<Fixture> = OnceLock::new();
    FIXTURE.get_or_init(|| {
        let circuit = poseidon_circuit();
        let circuit_bytes = circuit.to_bytes();

        let mut key = vec![0u8; MAX_KEY_BYTES];
        let mut vk = vec![0u8; VK_MAX_LEN];
        let mut key_len = 0usize;
        let mut vk_len = 0usize;
        let status = rustcrypto_groth16_bls12381_v2_setup(
            circuit_bytes.as_ptr(),
            circuit_bytes.len(),
            Some(test_random),
            key.as_mut_ptr(),
            key.len(),
            &mut key_len,
            vk.as_mut_ptr(),
            vk.len(),
            &mut vk_len,
        );
        assert_eq!(status, RUSTCRYPTO_OK);
        key.truncate(key_len);
        vk.truncate(vk_len);

        let left = Fr::from(1u64);
        let right = Fr::from(2u64);
        let public = encode_inputs_v2(&[native_poseidon([left, right])]);
        let witness = encode_inputs_v2(&[left, right]);
        let mut proof = vec![0u8; PROOF_V1_LEN];
        let status = rustcrypto_groth16_bls12381_v2_prove(
            circuit_bytes.as_ptr(),
            circuit_bytes.len(),
            key.as_ptr(),
            key.len(),
            public.as_ptr(),
            public.len(),
            witness.as_ptr(),
            witness.len(),
            Some(test_random),
            proof.as_mut_ptr(),
            proof.len(),
        );
        assert_eq!(status, RUSTCRYPTO_OK);

        Fixture {
            circuit,
            circuit_bytes,
            key,
            vk,
            public,
            witness,
            proof,
        }
    })
}

fn prove_with_key(fixture: &Fixture, circuit: &[u8], key: &[u8]) -> i32 {
    let mut proof = vec![0u8; PROOF_V1_LEN];
    rustcrypto_groth16_bls12381_v2_prove(
        circuit.as_ptr(),
        circuit.len(),
        key.as_ptr(),
        key.len(),
        fixture.public.as_ptr(),
        fixture.public.len(),
        fixture.witness.as_ptr(),
        fixture.witness.len(),
        Some(test_random),
        proof.as_mut_ptr(),
        proof.len(),
    )
}

fn verify(fixture: &Fixture, proof: &[u8], public: &[u8]) -> i32 {
    rustcrypto_groth16_bls12381_verify(
        fixture.vk.as_ptr(),
        fixture.vk.len(),
        proof.as_ptr(),
        proof.len(),
        public.as_ptr(),
        public.len(),
        1,
    )
}

#[test]
fn v2_setup_prove_and_existing_verifier_accept_cross_abi() {
    let fixture = fixture();
    assert_eq!(&fixture.key[..8], PK_V2_MAGIC);
    assert_eq!(&fixture.vk[..8], VK_MAGIC);
    assert_eq!(fixture.proof.len(), PROOF_V1_LEN);
    assert_eq!(
        verify(fixture, &fixture.proof, &fixture.public),
        RUSTCRYPTO_OK,
        "the revision-1 verifier must accept a revision-2 proof/VK pair"
    );
    assert_eq!(
        verify(fixture, &fixture.proof, &fixture.public),
        rustcrypto_groth16_bls12381_verify(
            fixture.vk.as_ptr(),
            fixture.vk.len(),
            fixture.proof.as_ptr(),
            fixture.proof.len(),
            fixture.public.as_ptr(),
            fixture.public.len(),
            1,
        )
    );
}

#[test]
fn v2_setup_reports_required_lengths_before_short_buffer_error() {
    let fixture = fixture();
    let mut key_len = 0usize;
    let mut vk_len = 0usize;
    let status = rustcrypto_groth16_bls12381_v2_setup(
        fixture.circuit_bytes.as_ptr(),
        fixture.circuit_bytes.len(),
        Some(test_random),
        ptr::null_mut(),
        0,
        &mut key_len,
        ptr::null_mut(),
        0,
        &mut vk_len,
    );
    assert_eq!(status, RUSTCRYPTO_ERR_OUTPUT_TOO_SHORT);
    assert_eq!(key_len, fixture.key.len());
    assert_eq!(vk_len, fixture.vk.len());
}

#[test]
fn v2_setup_validates_pointers_lengths_and_entropy() {
    let fixture = fixture();
    let circuit = fixture.circuit_bytes.as_ptr();
    let circuit_len = fixture.circuit_bytes.len();
    let mut key_len = 0usize;
    let mut vk_len = 0usize;

    assert_eq!(
        rustcrypto_groth16_bls12381_v2_setup(
            circuit,
            circuit_len,
            Some(test_random),
            ptr::null_mut(),
            0,
            ptr::null_mut(),
            ptr::null_mut(),
            0,
            &mut vk_len,
        ),
        RUSTCRYPTO_ERR_NULL_OUTPUT
    );
    assert_eq!(
        rustcrypto_groth16_bls12381_v2_setup(
            circuit,
            circuit_len,
            Some(test_random),
            ptr::null_mut(),
            0,
            &mut key_len,
            ptr::null_mut(),
            0,
            ptr::null_mut(),
        ),
        RUSTCRYPTO_ERR_NULL_OUTPUT
    );
    assert_eq!(
        rustcrypto_groth16_bls12381_v2_setup(
            ptr::null(),
            1,
            Some(test_random),
            ptr::null_mut(),
            0,
            &mut key_len,
            ptr::null_mut(),
            0,
            &mut vk_len,
        ),
        RUSTCRYPTO_ERR_NULL_INPUT_WITH_DATA
    );
    assert_eq!(
        rustcrypto_groth16_bls12381_v2_setup(
            circuit,
            MAX_CIRCUIT_BYTES + 1,
            Some(test_random),
            ptr::null_mut(),
            0,
            &mut key_len,
            ptr::null_mut(),
            0,
            &mut vk_len,
        ),
        RUSTCRYPTO_ERR_INVALID_CIRCUIT_DATA
    );

    // A missing entropy callback fails before any setup work or length write.
    key_len = 0;
    vk_len = 0;
    assert_eq!(
        rustcrypto_groth16_bls12381_v2_setup(
            circuit,
            circuit_len,
            None,
            ptr::null_mut(),
            0,
            &mut key_len,
            ptr::null_mut(),
            0,
            &mut vk_len,
        ),
        RUSTCRYPTO_ERR_RANDOM_FAILED
    );
    assert_eq!((key_len, vk_len), (0, 0));
}

#[test]
fn v2_prove_rejects_short_null_and_oversized_buffers() {
    let fixture = fixture();
    let circuit = fixture.circuit_bytes.as_ptr();
    let circuit_len = fixture.circuit_bytes.len();
    let key = fixture.key.as_ptr();
    let key_len = fixture.key.len();
    let public = fixture.public.as_ptr();
    let public_len = fixture.public.len();
    let witness = fixture.witness.as_ptr();
    let witness_len = fixture.witness.len();

    let mut short = vec![0u8; PROOF_V1_LEN - 1];
    assert_eq!(
        rustcrypto_groth16_bls12381_v2_prove(
            circuit,
            circuit_len,
            key,
            key_len,
            public,
            public_len,
            witness,
            witness_len,
            Some(test_random),
            short.as_mut_ptr(),
            short.len(),
        ),
        RUSTCRYPTO_ERR_OUTPUT_TOO_SHORT
    );

    let mut output = vec![0u8; PROOF_V1_LEN];
    assert_eq!(
        rustcrypto_groth16_bls12381_v2_prove(
            circuit,
            circuit_len,
            key,
            key_len,
            public,
            public_len,
            witness,
            witness_len,
            Some(test_random),
            ptr::null_mut(),
            output.len(),
        ),
        RUSTCRYPTO_ERR_NULL_OUTPUT
    );
    assert_eq!(
        rustcrypto_groth16_bls12381_v2_prove(
            circuit,
            circuit_len,
            key,
            key_len,
            public,
            public_len,
            witness,
            witness_len,
            Some(test_random),
            output.as_mut_ptr(),
            0,
        ),
        RUSTCRYPTO_ERR_OUTPUT_TOO_SHORT
    );

    assert_eq!(
        rustcrypto_groth16_bls12381_v2_prove(
            ptr::null(),
            1,
            key,
            key_len,
            public,
            public_len,
            witness,
            witness_len,
            Some(test_random),
            output.as_mut_ptr(),
            output.len(),
        ),
        RUSTCRYPTO_ERR_NULL_INPUT_WITH_DATA
    );
    assert_eq!(
        rustcrypto_groth16_bls12381_v2_prove(
            circuit,
            MAX_CIRCUIT_BYTES + 1,
            key,
            key_len,
            public,
            public_len,
            witness,
            witness_len,
            Some(test_random),
            output.as_mut_ptr(),
            output.len(),
        ),
        RUSTCRYPTO_ERR_INVALID_CIRCUIT_DATA
    );
    assert_eq!(
        rustcrypto_groth16_bls12381_v2_prove(
            circuit,
            circuit_len,
            key,
            key_len,
            ptr::null(),
            FR_LEN,
            witness,
            witness_len,
            Some(test_random),
            output.as_mut_ptr(),
            output.len(),
        ),
        RUSTCRYPTO_ERR_NULL_INPUT_WITH_DATA
    );
    assert_eq!(
        rustcrypto_groth16_bls12381_v2_prove(
            circuit,
            circuit_len,
            key,
            key_len,
            public,
            public_len,
            ptr::null(),
            FR_LEN,
            Some(test_random),
            output.as_mut_ptr(),
            output.len(),
        ),
        RUSTCRYPTO_ERR_NULL_INPUT_WITH_DATA
    );
    assert_eq!(
        rustcrypto_groth16_bls12381_v2_prove(
            circuit,
            circuit_len,
            key,
            key_len,
            public,
            MAX_INPUTS * FR_LEN + 1,
            witness,
            witness_len,
            Some(test_random),
            output.as_mut_ptr(),
            output.len(),
        ),
        RUSTCRYPTO_ERR_INVALID_CIRCUIT_DATA
    );

    // Missing entropy must fail closed before proving.
    assert_eq!(
        rustcrypto_groth16_bls12381_v2_prove(
            circuit,
            circuit_len,
            key,
            key_len,
            public,
            public_len,
            witness,
            witness_len,
            None,
            output.as_mut_ptr(),
            output.len(),
        ),
        RUSTCRYPTO_ERR_RANDOM_FAILED
    );
}

#[test]
fn v2_rejects_wrong_key_circuit_tampered_proof_and_wrong_public_input() {
    let fixture = fixture();

    // A different circuit definition cannot reuse the original key.
    let mut other_circuit = fixture.circuit.clone();
    other_circuit
        .equal(
            other_circuit.public(0).unwrap(),
            other_circuit.public(0).unwrap(),
        )
        .unwrap();
    let other_bytes = other_circuit.to_bytes();
    assert_eq!(
        prove_with_key(fixture, &other_bytes, &fixture.key),
        RUSTCRYPTO_ERR_VERSION_MISMATCH
    );

    // Wrong key codec/profile/revision/digest and wrong magic fail closed.
    let mut wrong = fixture.key.clone();
    wrong[8..12].copy_from_slice(&2u32.to_be_bytes());
    assert_eq!(
        prove_with_key(fixture, &fixture.circuit_bytes, &wrong),
        RUSTCRYPTO_ERR_VERSION_MISMATCH
    );

    let mut wrong = fixture.key.clone();
    wrong[12..16].copy_from_slice(&2u32.to_be_bytes());
    assert_eq!(
        prove_with_key(fixture, &fixture.circuit_bytes, &wrong),
        RUSTCRYPTO_ERR_UNSUPPORTED_PROFILE
    );

    let mut wrong = fixture.key.clone();
    wrong[16..20].copy_from_slice(&2u32.to_be_bytes());
    assert_eq!(
        prove_with_key(fixture, &fixture.circuit_bytes, &wrong),
        RUSTCRYPTO_ERR_UNSUPPORTED_PROFILE
    );

    let mut wrong = fixture.key.clone();
    wrong[20] ^= 1;
    assert_eq!(
        prove_with_key(fixture, &fixture.circuit_bytes, &wrong),
        RUSTCRYPTO_ERR_VERSION_MISMATCH
    );

    let mut wrong = fixture.key.clone();
    wrong[0] ^= 1;
    assert_eq!(
        prove_with_key(fixture, &fixture.circuit_bytes, &wrong),
        RUSTCRYPTO_ERR_INVALID_CIRCUIT_DATA
    );

    // Tampered proof body: either checked point decoding or the pairing check
    // must reject it.
    let mut tampered = fixture.proof.clone();
    tampered[PROOF_HEADER_LEN] ^= 1;
    assert!(matches!(
        verify(fixture, &tampered, &fixture.public),
        RUSTCRYPTO_ERR_INVALID_CURVE_POINT | RUSTCRYPTO_ERR_VERIFICATION_FAILED
    ));

    // Wrong public input against an honest proof.
    let wrong_public =
        encode_inputs_v2(&[native_poseidon([Fr::from(1u64), Fr::from(2u64)]) + Fr::from(1u64)]);
    assert_eq!(
        verify(fixture, &fixture.proof, &wrong_public),
        RUSTCRYPTO_ERR_VERIFICATION_FAILED
    );
}

#[test]
#[ignore = "7,584-constraint Merkle32 setup is too slow for the default FFI suite"]
fn v2_merkle32_roundtrip_through_c_abi() {
    let mut circuit = CircuitV2::new(1, 65).unwrap();
    let leaf = circuit.private(0).unwrap();
    let siblings: Vec<WireV2> = (1..33).map(|i| circuit.private(i).unwrap()).collect();
    let directions: Vec<WireV2> = (33..65).map(|i| circuit.private(i).unwrap()).collect();
    let root = circuit.merkle_root32(leaf, &siblings, &directions).unwrap();
    circuit.equal(root, circuit.public(0).unwrap()).unwrap();
    let circuit_bytes = circuit.to_bytes();

    let leaf = Fr::from(7u64);
    let sibling_values: [Fr; MERKLE_DEPTH] = core::array::from_fn(|i| Fr::from(100 + i as u64));
    let direction_bits: [bool; MERKLE_DEPTH] = core::array::from_fn(|i| i % 3 == 0);
    let root = native_merkle_root32(leaf, &sibling_values, &direction_bits);

    let mut witness = Vec::with_capacity(1 + MERKLE_DEPTH + MERKLE_DEPTH);
    witness.push(leaf);
    witness.extend_from_slice(&sibling_values);
    witness.extend(
        direction_bits
            .iter()
            .map(|bit| if *bit { Fr::from(1u64) } else { Fr::from(0u64) }),
    );
    let public = encode_inputs_v2(&[root]);
    let witness = encode_inputs_v2(&witness);

    let mut key = vec![0u8; MAX_KEY_BYTES];
    let mut vk = vec![0u8; VK_MAX_LEN];
    let mut key_len = 0usize;
    let mut vk_len = 0usize;
    assert_eq!(
        rustcrypto_groth16_bls12381_v2_setup(
            circuit_bytes.as_ptr(),
            circuit_bytes.len(),
            Some(test_random),
            key.as_mut_ptr(),
            key.len(),
            &mut key_len,
            vk.as_mut_ptr(),
            vk.len(),
            &mut vk_len,
        ),
        RUSTCRYPTO_OK
    );
    key.truncate(key_len);
    vk.truncate(vk_len);

    let mut proof = vec![0u8; PROOF_V1_LEN];
    assert_eq!(
        rustcrypto_groth16_bls12381_v2_prove(
            circuit_bytes.as_ptr(),
            circuit_bytes.len(),
            key.as_ptr(),
            key.len(),
            public.as_ptr(),
            public.len(),
            witness.as_ptr(),
            witness.len(),
            Some(test_random),
            proof.as_mut_ptr(),
            proof.len(),
        ),
        RUSTCRYPTO_OK
    );
    assert_eq!(
        rustcrypto_groth16_bls12381_verify(
            vk.as_ptr(),
            vk.len(),
            proof.as_ptr(),
            proof.len(),
            public.as_ptr(),
            public.len(),
            1,
        ),
        RUSTCRYPTO_OK
    );
}
