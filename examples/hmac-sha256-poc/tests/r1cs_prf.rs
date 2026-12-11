//! R1CS satisfaction tests over `ConstraintSystem<ark_bls12_381::Fr>`.
//!
//! These tests use the real `ark_crypto_primitives` `Sha256Gadget`; they do not
//! replace the gadget with a host-only SHA-256 precheck. They stop at
//! satisfaction: no Groth16 setup/prove/verify is performed.

use ark_bls12_381::Fr;
use ark_crypto_primitives::crh::sha256::constraints::DigestVar;
use ark_r1cs_std::{R1CSVar, eq::EqGadget, uint8::UInt8};
use ark_relations::r1cs::ConstraintSystem;
use hmac_sha256_poc::{HmacSha256Prf, PrfDigest, SecretKey, r1cs};

const DOMAIN_A: [u8; 32] = [0x42; 32];
const DOMAIN_B: [u8; 32] = [0x43; 32];
const CONTEXT_A: &[u8; 16] = b"r1cs-context-001";
const CONTEXT_B: &[u8; 16] = b"r1cs-context-002";

fn key(seed: u8) -> SecretKey {
    SecretKey::from_bytes([seed; 32]).expect("non-zero test key")
}

fn hex_to_digest(hex: &str) -> PrfDigest {
    assert_eq!(hex.len(), 64, "test vector must be 32 bytes");
    let mut bytes = [0u8; 32];
    for (i, chunk) in hex.as_bytes().chunks_exact(2).enumerate() {
        let text = core::str::from_utf8(chunk).expect("ASCII hex");
        bytes[i] = u8::from_str_radix(text, 16).expect("valid hex");
    }
    PrfDigest::from_bytes(bytes)
}

fn expected_var(digest: &PrfDigest) -> DigestVar<Fr> {
    DigestVar(UInt8::constant_vec(digest.as_bytes()))
}

#[test]
fn rfc4231_case2_is_satisfied_on_bls12_381_fr() {
    let cs = ConstraintSystem::<Fr>::new_ref();
    let digest =
        r1cs::hmac_sha256_constrained(cs.clone(), b"Jefe", b"what do ya want for nothing?")
            .unwrap();
    let expected =
        hex_to_digest("5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843");

    digest.enforce_equal(&expected_var(&expected)).unwrap();

    assert!(cs.is_satisfied().unwrap());
    assert_eq!(digest.value().unwrap(), *expected.as_bytes());
    println!(
        "rfc4231_case2 constraints={} witnesses={}",
        cs.num_constraints(),
        cs.num_witness_variables()
    );
}

#[test]
fn rfc4231_case2_wrong_digest_is_unsatisfied() {
    let cs = ConstraintSystem::<Fr>::new_ref();
    let digest =
        r1cs::hmac_sha256_constrained(cs.clone(), b"Jefe", b"what do ya want for nothing?")
            .unwrap();

    let mut wrong =
        *hex_to_digest("5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843")
            .as_bytes();
    wrong[0] ^= 0x01;

    digest
        .enforce_equal(&DigestVar(UInt8::constant_vec(&wrong)))
        .unwrap();

    assert!(!cs.is_satisfied().unwrap());
}

#[test]
fn profile_digest_matches_native_and_is_satisfied() {
    let secret = key(0x11);
    let expected = HmacSha256Prf::evaluate(&secret, &DOMAIN_A, CONTEXT_A).unwrap();

    let cs = ConstraintSystem::<Fr>::new_ref();
    let digest =
        r1cs::profile_digest_constrained::<16>(cs.clone(), &secret, &DOMAIN_A, CONTEXT_A).unwrap();
    digest.enforce_equal(&expected_var(&expected)).unwrap();

    assert!(cs.is_satisfied().unwrap());
    assert_eq!(digest.value().unwrap(), *expected.as_bytes());
    println!(
        "profile_digest constraints={} witnesses={}",
        cs.num_constraints(),
        cs.num_witness_variables()
    );
}

#[test]
fn profile_wrong_domain_is_unsatisfied() {
    let secret = key(0x22);
    let expected = HmacSha256Prf::evaluate(&secret, &DOMAIN_A, CONTEXT_A).unwrap();

    let cs = ConstraintSystem::<Fr>::new_ref();
    let wrong_domain_digest =
        r1cs::profile_digest_constrained::<16>(cs.clone(), &secret, &DOMAIN_B, CONTEXT_A).unwrap();
    wrong_domain_digest
        .enforce_equal(&expected_var(&expected))
        .unwrap();

    assert!(!cs.is_satisfied().unwrap());
}

#[test]
fn profile_wrong_context_is_unsatisfied() {
    let secret = key(0x33);
    let expected = HmacSha256Prf::evaluate(&secret, &DOMAIN_A, CONTEXT_A).unwrap();

    let cs = ConstraintSystem::<Fr>::new_ref();
    let wrong_context_digest =
        r1cs::profile_digest_constrained::<16>(cs.clone(), &secret, &DOMAIN_A, CONTEXT_B).unwrap();
    wrong_context_digest
        .enforce_equal(&expected_var(&expected))
        .unwrap();

    assert!(!cs.is_satisfied().unwrap());
}

#[test]
fn profile_wrong_key_is_unsatisfied() {
    let expected_key = key(0x44);
    let other_key = key(0x45);
    let expected = HmacSha256Prf::evaluate(&expected_key, &DOMAIN_A, CONTEXT_A).unwrap();

    let cs = ConstraintSystem::<Fr>::new_ref();
    let wrong_key_digest =
        r1cs::profile_digest_constrained::<16>(cs.clone(), &other_key, &DOMAIN_A, CONTEXT_A)
            .unwrap();
    wrong_key_digest
        .enforce_equal(&expected_var(&expected))
        .unwrap();

    assert!(!cs.is_satisfied().unwrap());
}

#[test]
fn constrained_hmac_rejects_oversized_key() {
    let cs = ConstraintSystem::<Fr>::new_ref();
    let error = r1cs::hmac_sha256_constrained(cs, &[0xaa; 65], b"message").unwrap_err();
    assert!(matches!(
        error,
        ark_relations::r1cs::SynthesisError::Unsatisfiable
    ));
}
