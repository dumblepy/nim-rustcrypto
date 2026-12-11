//! T09 fixed-byte rejection tests for deleted Groth16/BLS12-381 revision 1.
//!
//! This file deliberately never uses a revision-1 circuit, proving key,
//! verifying key or proof as a positive input. The committed legacy snarkjs
//! fixture (`tests/fixtures/groth16_bls12381_snarkjs_v1.hex`) is decoded only
//! to assert that every canonical v2 entry point fails closed. No v1 envelope
//! is re-labelled, converted or accepted after a magic rewrite.
//!
//! A dedicated `groth16_bls12381_rccirb1_legacy.hex` fixture does not currently
//! exist; the minimal `RCCIRB1\0` circuit bytes are therefore embedded below as
//! fixed constants.

#![cfg(feature = "groth16-bls12381-prover")]

use rust_crypto_ffi::groth16_bls12381::{
    rustcrypto_groth16_bls12381_proof_validate, rustcrypto_groth16_bls12381_verify,
    rustcrypto_groth16_bls12381_vk_validate,
};
use rust_crypto_ffi::groth16_bls12381_prover::prove;
use rust_crypto_ffi::groth16_circuit::{Circuit, HASH_PROFILE_AUX, PRF_ARGC};
use rust_crypto_ffi::{
    RUSTCRYPTO_ERR_INVALID_CIRCUIT_DATA, RUSTCRYPTO_ERR_INVALID_PROOF_FORMAT,
    RUSTCRYPTO_ERR_INVALID_VERIFYING_KEY, RUSTCRYPTO_ERR_UNSUPPORTED_PROFILE,
};

fn header(public: u32, private: u32, ops: u32) -> Vec<u8> {
    let mut bytes = b"RCCIRB2\0".to_vec();
    bytes.extend_from_slice(&public.to_be_bytes());
    bytes.extend_from_slice(&private.to_be_bytes());
    bytes.extend_from_slice(&ops.to_be_bytes());
    bytes
}

fn fixture_value(text: &str, name: &str) -> Vec<u8> {
    let hex = text
        .lines()
        .find_map(|line| {
            line.split_once('=')
                .filter(|(key, _)| *key == name)
                .map(|(_, value)| value.trim())
        })
        .unwrap_or_else(|| panic!("fixture entry {name} is missing"));
    assert_eq!(hex.len() % 2, 0, "fixture entry {name} must be whole bytes");
    let mut out = Vec::with_capacity(hex.len() / 2);
    for pair in hex.as_bytes().chunks_exact(2) {
        let digit = |byte: u8| (byte as char).to_digit(16).unwrap() as u8;
        out.push((digit(pair[0]) << 4) | digit(pair[1]));
    }
    out
}

fn validate_vk(bytes: &[u8]) -> i32 {
    rustcrypto_groth16_bls12381_vk_validate(bytes.as_ptr(), bytes.len())
}

fn validate_proof(bytes: &[u8]) -> i32 {
    rustcrypto_groth16_bls12381_proof_validate(bytes.as_ptr(), bytes.len())
}

fn verify(vk: &[u8], proof: &[u8], inputs: &[u8], input_count: usize) -> i32 {
    rustcrypto_groth16_bls12381_verify(
        vk.as_ptr(),
        vk.len(),
        proof.as_ptr(),
        proof.len(),
        inputs.as_ptr(),
        inputs.len(),
        input_count,
    )
}

#[test]
fn rejects_legacy_snarkjs_v1_vk_and_proof_fixed_bytes() {
    // Converted from snarkjs/circom on bls12381. The committed envelopes still
    // carry the deleted `RCG16B1V` / `RCG16B1P` magics.
    let fixture = include_str!("../../tests/fixtures/groth16_bls12381_snarkjs_v1.hex");
    let vk = fixture_value(fixture, "VK");
    let proof = fixture_value(fixture, "PROOF");
    let inputs = fixture_value(fixture, "INPUTS");

    assert_eq!(validate_vk(&vk), RUSTCRYPTO_ERR_INVALID_VERIFYING_KEY);
    assert_eq!(validate_proof(&proof), RUSTCRYPTO_ERR_INVALID_PROOF_FORMAT);
    assert_eq!(
        verify(&vk, &proof, &inputs, 1),
        RUSTCRYPTO_ERR_INVALID_VERIFYING_KEY
    );
}

#[test]
fn rejects_minimal_rccirb1_circuit_bytes() {
    // `tests/fixtures/groth16_bls12381_v1.hex` is regenerated with v2 envelopes
    // by the fixture owner, so it is not a revision-1 rejection input. The
    // deleted `RCCIRB1\0` container is embedded as fixed bytes instead.
    let mut minimal = b"RCCIRB1\0".to_vec();
    minimal.extend_from_slice(&1u32.to_be_bytes());
    minimal.extend_from_slice(&0u32.to_be_bytes());
    minimal.extend_from_slice(&0u32.to_be_bytes());
    assert_eq!(
        Circuit::from_bytes(&minimal),
        Err(RUSTCRYPTO_ERR_INVALID_CIRCUIT_DATA)
    );

    // A v2-shaped header with the deleted magic is still rejected.
    let mut old_hash_free = b"RCCIRB1\0".to_vec();
    old_hash_free.extend_from_slice(&1u32.to_be_bytes());
    old_hash_free.extend_from_slice(&1u32.to_be_bytes());
    old_hash_free.extend_from_slice(&2u32.to_be_bytes());
    old_hash_free.extend_from_slice(&[2, 0]);
    old_hash_free.extend_from_slice(&2u16.to_be_bytes());
    old_hash_free.extend_from_slice(&0u32.to_be_bytes());
    old_hash_free.extend_from_slice(&1u32.to_be_bytes());
    assert_eq!(
        Circuit::from_bytes(&old_hash_free),
        Err(RUSTCRYPTO_ERR_INVALID_CIRCUIT_DATA)
    );
}

#[test]
fn rejects_deleted_revision1_proving_key_magic() {
    // A valid v2 circuit and statement are supplied, but the old proving-key
    // magic is rejected by `load_key` before any setup or proving work.
    let mut circuit = Circuit::new(1, 1).unwrap();
    let secret = circuit.private(0).unwrap();
    let square = circuit.mul(secret, secret).unwrap();
    circuit.equal(square, circuit.public(0).unwrap()).unwrap();

    let mut old_key = b"RCG16B1K".to_vec();
    old_key.extend_from_slice(&[0u8; 96]);
    assert_eq!(
        prove(&circuit, &old_key, &[], &[], &mut deterministic_rng()),
        Err(RUSTCRYPTO_ERR_INVALID_CIRCUIT_DATA)
    );

    // The old proof envelope is also not accepted by the canonical verifier.
    let mut old_proof = b"RCG16B1P".to_vec();
    old_proof.extend_from_slice(&[0u8; 268]);
    assert_eq!(validate_proof(&old_proof), RUSTCRYPTO_ERR_INVALID_PROOF_FORMAT);
}

#[test]
fn rejects_legacy_bn254_circuit_container() {
    let mut legacy = b"RCCIR01\0".to_vec();
    legacy.extend_from_slice(&1u32.to_be_bytes());
    legacy.extend_from_slice(&1u32.to_be_bytes());
    legacy.extend_from_slice(&0u32.to_be_bytes());
    assert_eq!(
        Circuit::from_bytes(&legacy),
        Err(RUSTCRYPTO_ERR_INVALID_CIRCUIT_DATA)
    );
}

#[test]
fn rejects_prf_tag9_wrong_arity_and_profile_and_unknown_tags() {
    assert_eq!(PRF_ARGC, 3);

    // tag 9 with the wrong argc: 0, 2, 4 and u16::MAX.
    for argc in [0u16, 2, 4, u16::MAX] {
        let mut bytes = header(1, 3, 1);
        bytes.extend_from_slice(&[9, HASH_PROFILE_AUX]);
        bytes.extend_from_slice(&argc.to_be_bytes());
        for index in 0..argc {
            bytes.extend_from_slice(&(index as u32).to_be_bytes());
        }
        assert_eq!(
            Circuit::from_bytes(&bytes),
            Err(RUSTCRYPTO_ERR_INVALID_CIRCUIT_DATA),
            "tag 9 argc {argc} must be rejected"
        );
    }

    // tag 9 with the correct argc but an unregistered profile selector.
    for aux in [0u8, 2, 0xff] {
        let mut bytes = header(1, 3, 1);
        bytes.extend_from_slice(&[9, aux]);
        bytes.extend_from_slice(&(PRF_ARGC as u16).to_be_bytes());
        for index in 0..PRF_ARGC {
            bytes.extend_from_slice(&(index as u32).to_be_bytes());
        }
        assert_eq!(
            Circuit::from_bytes(&bytes),
            Err(RUSTCRYPTO_ERR_UNSUPPORTED_PROFILE),
            "tag 9 aux {aux} must be an unsupported profile"
        );
    }

    // Unknown future tags 10 and 11 are still invalid data.
    for tag in [10u8, 11] {
        let mut bytes = header(1, 1, 1);
        bytes.extend_from_slice(&[tag, 0, 0, 0]);
        assert_eq!(
            Circuit::from_bytes(&bytes),
            Err(RUSTCRYPTO_ERR_INVALID_CIRCUIT_DATA),
            "unknown tag {tag} must be rejected"
        );
    }

    // A complete canonical tag-9 operation is still accepted, so the
    // rejections above are specific to arity/aux.
    let mut valid = header(1, 3, 1);
    valid.extend_from_slice(&[9, HASH_PROFILE_AUX]);
    valid.extend_from_slice(&(PRF_ARGC as u16).to_be_bytes());
    for index in 0..PRF_ARGC {
        valid.extend_from_slice(&(index as u32).to_be_bytes());
    }
    assert!(Circuit::from_bytes(&valid).is_ok());
}

fn deterministic_rng() -> impl rand_core::RngCore + rand_core::CryptoRng {
    use ark_std::rand::SeedableRng;
    ark_std::rand::rngs::StdRng::seed_from_u64(0x09)
}
