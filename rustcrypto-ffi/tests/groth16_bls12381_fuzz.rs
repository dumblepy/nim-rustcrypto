//! Deterministic robustness/fuzz regression for the experimental `RCCIRB2`
//! profile: circuit parser, canonical field codec, PRF circuit structure,
//! proving with randomized private witnesses, and the resource caps.
//!
//! # Corpus, not coverage-guided fuzzing
//!
//! `cargo fuzz`/libFuzzer is not assumed to be installed in this repository's
//! CI, so the corpus is a **deterministic xorshift64 corpus with a fixed seed**.
//! It is reproducible byte-for-byte and needs no external dependency. It is not
//! coverage-guided; see `docs/engineering/h3-fuzz-robustness.md` for the exact
//! numbers, seed, and the explicit non-claims. A dedicated `cargo fuzz` target is
//! deliberately not added (CI reproducibility and dependency footprint).
//!
//! Invariants checked here:
//!
//! * the canonical parser only returns `Ok`/`Err` and never panics;
//! * non-canonical 32-byte field encodings are never accepted;
//! * the C ABI roots never panic, never accept random input, and never
//!   dereference a null pointer unless the corresponding length is zero;
//! * structural mutations of a valid PRF circuit are rejected;
//! * proving randomized canonical PRF witnesses is panic-free (reject or a
//!   proof that verifies);
//! * the 32,768 constraint cap still admits exactly 138 PRF operations and the
//!   T10 composite estimates/measures below the cap.
//!
//! This is a self-test, not an independent audit and not a production approval.

#![cfg(feature = "groth16-bls12381-prover")]

use ark_bls12_381::Fr;
use ark_ff::{BigInteger, PrimeField};
use ark_std::rand::SeedableRng;
use rust_crypto_ffi::groth16_bls12381::{
    PROOF_LEN, VK_FIXED_LEN, VK_MAX_LEN, rustcrypto_groth16_bls12381_proof_validate,
    rustcrypto_groth16_bls12381_verify, rustcrypto_groth16_bls12381_vk_validate,
};
use rust_crypto_ffi::groth16_bls12381_hash::{
    MERKLE_DEPTH, native_merkle_root32, native_prf,
};
use rust_crypto_ffi::groth16_bls12381_prover::{
    circuit_constraint_count, encode_inputs, field_bytes, parse_field, prove, setup, verify,
};
use rust_crypto_ffi::groth16_circuit::{
    Circuit, MAX_CONSTRAINTS, MAX_INPUTS, MAX_NODES, MERKLE_ARGC, PRF_ARGC, PRF_CONSTRAINTS, Wire,
};
use rust_crypto_ffi::{
    RUSTCRYPTO_ERR_INVALID_CIRCUIT_DATA, RUSTCRYPTO_ERR_INVALID_FIELD_ELEMENT,
    RUSTCRYPTO_ERR_INVALID_LENGTH, RUSTCRYPTO_ERR_INVALID_PROOF_FORMAT,
    RUSTCRYPTO_ERR_INVALID_VERIFYING_KEY, RUSTCRYPTO_ERR_NULL_INPUT_WITH_DATA,
    RUSTCRYPTO_ERR_PANIC, RUSTCRYPTO_OK,
};

/// Fixed seed for the deterministic corpus. Changing it changes the corpus,
/// so update the recorded numbers in the engineering note together with it.
const SEED: u64 = 0x9e37_79b9_7f4a_7c15;
/// Random circuit inputs per run.
const CIRCUIT_CORPUS: usize = 10_000;
/// Random field inputs per run.
const FIELD_CORPUS: usize = 10_000;
/// Random C ABI inputs per function per run.
const ABI_CORPUS: usize = 2_000;
/// Randomized proving samples. Proving is expensive; 20 is enough to exercise
/// the witness path without making the default suite slow.
const PROVE_SAMPLES: usize = 20;

/// Minimal deterministic xorshift64* PRNG (no external dependency).
struct XorShift64 {
    state: u64,
}

impl XorShift64 {
    fn new(seed: u64) -> Self {
        assert_ne!(seed, 0, "xorshift64 state must be non-zero");
        Self { state: seed }
    }

    fn next_u64(&mut self) -> u64 {
        let mut x = self.state;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        self.state = x;
        x
    }

    fn below(&mut self, bound: usize) -> usize {
        // `bound` is small in this test; the modulo bias is irrelevant for a
        // deterministic robustness corpus and is deliberately not corrected.
        (self.next_u64() % bound as u64) as usize
    }

    fn bytes(&mut self, len: usize) -> Vec<u8> {
        let mut out = Vec::with_capacity(len);
        while out.len() < len {
            out.extend_from_slice(&self.next_u64().to_be_bytes());
        }
        out.truncate(len);
        out
    }
}

fn modulus_be() -> [u8; 32] {
    let bytes = Fr::MODULUS.to_bytes_be();
    let mut out = [0u8; 32];
    out[32 - bytes.len()..].copy_from_slice(&bytes);
    out
}

/// Canonical big-endian `Fr` requires `value < modulus` bytewise.
fn is_canonical_be(bytes: &[u8; 32]) -> bool {
    *bytes < modulus_be()
}

/// Minimal valid H3 PRF statement used as the mutation baseline.
fn prf_circuit() -> Circuit {
    let mut circuit = Circuit::new(1, 3).unwrap();
    let domain = circuit.private(0).unwrap();
    let key = circuit.private(1).unwrap();
    let context = circuit.private(2).unwrap();
    let digest = circuit.prf(domain, key, context).unwrap();
    circuit.equal(digest, circuit.public(0).unwrap()).unwrap();
    circuit
}

#[test]
fn circuit_from_bytes_random_inputs_do_not_panic() {
    let mut rng = XorShift64::new(SEED);
    let mut accepted = 0usize;

    for _ in 0..CIRCUIT_CORPUS {
        let len = rng.below(1025); // 0..=1024
        let input = rng.bytes(len);
        match Circuit::from_bytes(&input) {
            Ok(_) => accepted += 1,
            Err(status) => {
                assert_ne!(
                    status, RUSTCRYPTO_ERR_PANIC,
                    "parser must not signal a panic for {len} random bytes"
                );
            }
        }
    }

    let rejected = CIRCUIT_CORPUS - accepted;
    assert!(
        rejected * 10 >= CIRCUIT_CORPUS * 9,
        "random bytes must be rejected in the vast majority of cases \
         (accepted {accepted}, rejected {rejected})"
    );
    eprintln!(
        "fuzz[circuit] seed={SEED:#x} total={CIRCUIT_CORPUS} accepted={accepted} rejected={rejected}"
    );
}

#[test]
fn field_parser_never_accepts_non_canonical_encodings() {
    let mut rng = XorShift64::new(SEED ^ 0x51);
    let mut canonical_accepted = 0usize;
    let mut non_canonical_rejected = 0usize;
    let mut wrong_length_rejected = 0usize;

    for i in 0..FIELD_CORPUS {
        if i % 3 == 0 {
            // Deliberately non-32-byte inputs (31/33/0/64/1 are all invalid).
            let len = [0usize, 1, 31, 33, 64][rng.below(5)];
            let input = rng.bytes(len);
            assert_eq!(
                parse_field(&input),
                Err(RUSTCRYPTO_ERR_INVALID_LENGTH),
                "length {len} must be rejected"
            );
            wrong_length_rejected += 1;
            continue;
        }

        let mut input = [0u8; 32];
        input.copy_from_slice(&rng.bytes(32));
        match parse_field(&input) {
            Ok(value) => {
                assert!(
                    is_canonical_be(&input),
                    "parser accepted a non-canonical value: {input:02x?}"
                );
                assert_eq!(field_bytes(&value), input, "canonical round-trip");
                canonical_accepted += 1;
            }
            Err(status) => {
                assert_eq!(status, RUSTCRYPTO_ERR_INVALID_FIELD_ELEMENT);
                assert!(
                    !is_canonical_be(&input),
                    "parser rejected a canonical value: {input:02x?}"
                );
                non_canonical_rejected += 1;
            }
        }
    }

    // Fixed edge cases: p, p+1, all-ones and a short/long encoding.
    let modulus = modulus_be();
    assert_eq!(
        parse_field(&modulus),
        Err(RUSTCRYPTO_ERR_INVALID_FIELD_ELEMENT)
    );
    let mut modulus_plus_one = modulus;
    for byte in modulus_plus_one.iter_mut().rev() {
        let (next, carry) = byte.overflowing_add(1);
        *byte = next;
        if !carry {
            break;
        }
    }
    assert_eq!(
        parse_field(&modulus_plus_one),
        Err(RUSTCRYPTO_ERR_INVALID_FIELD_ELEMENT)
    );
    assert_eq!(
        parse_field(&[0xff; 32]),
        Err(RUSTCRYPTO_ERR_INVALID_FIELD_ELEMENT)
    );
    assert_eq!(
        parse_field(&modulus[..31]),
        Err(RUSTCRYPTO_ERR_INVALID_LENGTH)
    );

    assert_eq!(
        canonical_accepted + non_canonical_rejected + wrong_length_rejected,
        FIELD_CORPUS
    );
    assert!(non_canonical_rejected > 0, "random 32-byte corpus must hit p");
    eprintln!(
        "fuzz[field] seed={:#x} total={FIELD_CORPUS} canonical={canonical_accepted} \
         non_canonical_rejected={non_canonical_rejected} \
         wrong_length_rejected={wrong_length_rejected}",
        SEED ^ 0x51
    );
}

#[test]
fn c_abi_random_and_boundary_inputs_fail_closed() {
    let mut rng = XorShift64::new(SEED ^ 0xa5);
    let mut rejected = 0usize;
    let mut panics = 0usize;

    for _ in 0..ABI_CORPUS {
        let proof_len = rng.below(301);
        let vk_len = rng.below(401);
        let inputs_len = rng.below(129);
        let input_count = rng.below(8);
        let proof_bytes = rng.bytes(proof_len);
        let vk_bytes = rng.bytes(vk_len);
        let inputs = rng.bytes(inputs_len);

        for status in [
            rustcrypto_groth16_bls12381_proof_validate(
                proof_bytes.as_ptr(),
                proof_bytes.len(),
            ),
            rustcrypto_groth16_bls12381_vk_validate(vk_bytes.as_ptr(), vk_bytes.len()),
            rustcrypto_groth16_bls12381_verify(
                vk_bytes.as_ptr(),
                vk_bytes.len(),
                proof_bytes.as_ptr(),
                proof_bytes.len(),
                inputs.as_ptr(),
                inputs.len(),
                input_count,
            ),
        ] {
            assert_ne!(
                status, RUSTCRYPTO_OK,
                "random C ABI input must never be accepted"
            );
            if status == RUSTCRYPTO_ERR_PANIC {
                panics += 1;
            } else {
                rejected += 1;
            }
        }
    }
    assert_eq!(rejected, ABI_CORPUS * 3);
    assert_eq!(panics, 0, "the C ABI boundary must contain every panic");
    eprintln!(
        "fuzz[abi] seed={:#x} calls={} accepted=0 panic={panics} rejected={rejected}",
        SEED ^ 0xa5,
        ABI_CORPUS * 3
    );

    // Explicit null / short / oversized contract. Null pointers are only
    // allowed with length zero; the length checks below run before any slice
    // construction, so a null or oversized length never causes a read.
    let empty: [u8; 0] = [];
    let small = [0u8; 32];
    assert_eq!(
        rustcrypto_groth16_bls12381_proof_validate(empty.as_ptr(), 0),
        RUSTCRYPTO_ERR_INVALID_PROOF_FORMAT
    );
    assert_eq!(
        rustcrypto_groth16_bls12381_proof_validate(core::ptr::null(), 0),
        RUSTCRYPTO_ERR_INVALID_PROOF_FORMAT
    );
    // The fixed proof length is checked before the pointer, so a one-byte
    // null proof is a format error rather than a null-input error. It is
    // still rejected and never dereferenced.
    assert_eq!(
        rustcrypto_groth16_bls12381_proof_validate(core::ptr::null(), 1),
        RUSTCRYPTO_ERR_INVALID_PROOF_FORMAT
    );
    assert_eq!(
        rustcrypto_groth16_bls12381_proof_validate(small.as_ptr(), PROOF_LEN - 1),
        RUSTCRYPTO_ERR_INVALID_PROOF_FORMAT
    );
    assert_eq!(
        rustcrypto_groth16_bls12381_proof_validate(small.as_ptr(), PROOF_LEN + 1),
        RUSTCRYPTO_ERR_INVALID_PROOF_FORMAT
    );

    assert_eq!(
        rustcrypto_groth16_bls12381_vk_validate(core::ptr::null(), 0),
        RUSTCRYPTO_ERR_INVALID_VERIFYING_KEY
    );
    assert_eq!(
        rustcrypto_groth16_bls12381_vk_validate(core::ptr::null(), 1),
        RUSTCRYPTO_ERR_NULL_INPUT_WITH_DATA
    );
    assert_eq!(
        rustcrypto_groth16_bls12381_vk_validate(small.as_ptr(), VK_FIXED_LEN - 1),
        RUSTCRYPTO_ERR_INVALID_VERIFYING_KEY
    );
    assert_eq!(
        rustcrypto_groth16_bls12381_vk_validate(small.as_ptr(), VK_MAX_LEN + 1),
        RUSTCRYPTO_ERR_INVALID_VERIFYING_KEY
    );

    assert_eq!(
        rustcrypto_groth16_bls12381_verify(
            core::ptr::null(),
            0,
            core::ptr::null(),
            0,
            core::ptr::null(),
            0,
            0,
        ),
        RUSTCRYPTO_ERR_INVALID_VERIFYING_KEY
    );
    assert_eq!(
        rustcrypto_groth16_bls12381_verify(
            core::ptr::null(),
            1,
            core::ptr::null(),
            0,
            core::ptr::null(),
            0,
            0,
        ),
        RUSTCRYPTO_ERR_NULL_INPUT_WITH_DATA
    );
    assert_eq!(
        rustcrypto_groth16_bls12381_verify(
            small.as_ptr(),
            VK_MAX_LEN + 1,
            small.as_ptr(),
            PROOF_LEN,
            small.as_ptr(),
            32,
            1,
        ),
        RUSTCRYPTO_ERR_INVALID_VERIFYING_KEY
    );
    // A null proof with a non-zero declared length is rejected before the
    // proof body is touched.
    assert_eq!(
        rustcrypto_groth16_bls12381_verify(
            small.as_ptr(),
            small.len(),
            core::ptr::null(),
            PROOF_LEN,
            small.as_ptr(),
            32,
            1,
        ),
        RUSTCRYPTO_ERR_NULL_INPUT_WITH_DATA
    );
    // Null inputs are only allowed when the count (and therefore length) is 0.
    assert_eq!(
        rustcrypto_groth16_bls12381_verify(
            small.as_ptr(),
            small.len(),
            small.as_ptr(),
            PROOF_LEN,
            core::ptr::null(),
            32,
            1,
        ),
        RUSTCRYPTO_ERR_NULL_INPUT_WITH_DATA
    );
    assert_eq!(
        rustcrypto_groth16_bls12381_verify(
            small.as_ptr(),
            small.len(),
            small.as_ptr(),
            PROOF_LEN,
            core::ptr::null(),
            0,
            0,
        ),
        RUSTCRYPTO_ERR_INVALID_VERIFYING_KEY
    );
}

#[test]
fn prf_circuit_structural_mutations_are_rejected() {
    let valid = prf_circuit().to_bytes();
    assert!(
        Circuit::from_bytes(&valid).is_ok(),
        "mutation baseline must parse"
    );
    // public(1) + private(3) => the first result wire is 4.
    let mut rejected = 0usize;
    let mut check = |bytes: &[u8], label: &str| {
        assert!(
            Circuit::from_bytes(bytes).is_err(),
            "mutation {label} must be rejected"
        );
        rejected += 1;
    };

    // Every proper prefix, including the full length minus one byte.
    for len in 0..valid.len() {
        check(&valid[..len], &format!("truncate_{len}"));
    }

    let mut trailing = valid.clone();
    trailing.push(0);
    check(&trailing, "trailing_byte");

    for (offset, value, label) in [
        (8usize, 0u32, "public_count_zero"),
        (12, (MAX_INPUTS + 1) as u32, "private_count_over_max"),
        (16, 1u32, "ops_count_short"),
        (16, 3u32, "ops_count_long"),
        (16, (MAX_NODES + 1) as u32, "ops_count_over_max"),
    ] {
        let mut bytes = valid.clone();
        bytes[offset..offset + 4].copy_from_slice(&value.to_be_bytes());
        check(&bytes, label);
    }

    // Valid PRF op starts at byte 20: tag, aux, argc (u16), args (u32 x3).
    for (offset, value, label) in [
        (20usize, 10u8, "tag_9_to_10"),
        (21, 0u8, "aux_1_to_0"),
        (21, 2u8, "aux_1_to_2"),
    ] {
        let mut bytes = valid.clone();
        bytes[offset] = value;
        check(&bytes, label);
    }
    for (argc, label) in [(2u16, "argc_3_to_2"), (4, "argc_3_to_4")] {
        let mut bytes = valid.clone();
        bytes[22..24].copy_from_slice(&argc.to_be_bytes());
        check(&bytes, label);
    }

    // Forward reference: argument 0 (`domain`) points at the result wire of
    // this operation (index 4), which does not exist yet while it is parsed.
    for target in [4u32, u32::MAX] {
        let mut bytes = valid.clone();
        bytes[24..28].copy_from_slice(&target.to_be_bytes());
        check(&bytes, &format!("forward_reference_{target}"));
    }

    // The tag-0 constant payload is canonical field data. A valid constant is
    // accepted; flipping it to the all-ones non-canonical encoding is not.
    let mut constant_circuit = Circuit::new(1, 0).unwrap();
    constant_circuit
        .constant(field_bytes(&Fr::from(1u64)))
        .unwrap();
    let constant_bytes = constant_circuit.to_bytes();
    assert!(Circuit::from_bytes(&constant_bytes).is_ok());
    let mut bad_constant = constant_bytes.clone();
    let end = bad_constant.len();
    bad_constant[end - 32..].copy_from_slice(&[0xff; 32]);
    check(&bad_constant, "non_canonical_constant");

    assert_eq!(PRF_ARGC, 3);
    eprintln!(
        "fuzz[mutations] baseline_bytes={} mutations={rejected} rejected={rejected}",
        valid.len()
    );
}

#[test]
fn prf_random_private_witnesses_prove_without_panicking() {
    let circuit = prf_circuit();
    let domain = Fr::from(2u64);
    let key = Fr::from(1u64);
    let context = Fr::from(3u64);
    let output = native_prf(key, domain, context);
    let public = encode_inputs(&[output]);
    let honest_private = encode_inputs(&[domain, key, context]);

    let mut setup_rng = ark_std::rand::rngs::StdRng::seed_from_u64(0x6416);
    let (pk, vk) = setup(&circuit, &mut setup_rng).unwrap();
    let mut prove_rng = ark_std::rand::rngs::StdRng::seed_from_u64(0x6417);

    // A full honest Groth16 proof costs tens of seconds in an unoptimized
    // debug test and is already covered by `groth16_bls12381_prover.rs` and
    // `groth16_bls12381_ffi.rs`. This corpus therefore stops at the rejected
    // synthesis path; if a random witness ever produced a proof we still verify
    // it below. `honest_private` is retained as the canonical witness reference.
    assert_eq!(
        parse_field(&honest_private[..32]),
        Ok(domain),
        "honest witness encoding must stay canonical"
    );

    let mut rng = XorShift64::new(SEED ^ 0x77);
    let mut valid = 0usize;
    let mut rejected = 0usize;
    for sample in 0..PROVE_SAMPLES {
        let mut private = Vec::with_capacity(3 * 32);
        for _ in 0..3 {
            let mut raw = [0u8; 32];
            raw.copy_from_slice(&rng.bytes(32));
            let value = Fr::from_be_bytes_mod_order(&raw);
            let encoded = field_bytes(&value);
            assert_eq!(
                parse_field(&encoded),
                Ok(value),
                "generated witness sample {sample} must be canonical"
            );
            private.extend_from_slice(&encoded);
        }
        match prove(&circuit, &pk, &public, &private, &mut prove_rng) {
            Ok(proof) => {
                assert_eq!(proof.len(), PROOF_LEN);
                assert_eq!(
                    verify(&circuit, &vk, &proof, &public),
                    RUSTCRYPTO_OK,
                    "a proof returned for sample {sample} must verify"
                );
                valid += 1;
            }
            Err(_) => rejected += 1,
        }
    }

    assert_eq!(valid + rejected, PROVE_SAMPLES);
    assert_eq!(rejected, PROVE_SAMPLES, "random PRF witnesses must not satisfy the honest output");
    eprintln!(
        "fuzz[prove] seed={:#x} samples={PROVE_SAMPLES} rejected={rejected} valid={valid}",
        SEED ^ 0x77
    );
}

#[test]
fn prf_and_t10_resource_caps_hold() {
    // 138 PRF ops fit the 32,768 cap; the 139th must be rejected.
    let mut capped = Circuit::new(1, 3).unwrap();
    let domain = capped.private(0).unwrap();
    let key = capped.private(1).unwrap();
    let context = capped.private(2).unwrap();
    let mut accepted = 0usize;
    loop {
        match capped.prf(domain, key, context) {
            Ok(_) => accepted += 1,
            Err(status) => {
                assert_eq!(status, RUSTCRYPTO_ERR_INVALID_CIRCUIT_DATA);
                break;
            }
        }
    }
    assert_eq!(accepted, MAX_CONSTRAINTS / PRF_CONSTRAINTS);
    assert_eq!(accepted, 138);
    assert_eq!(capped.estimated_constraints(), accepted * PRF_CONSTRAINTS);
    assert!(capped.estimated_constraints() <= MAX_CONSTRAINTS);

    let (estimated, actual) = t10_constraint_counts();
    assert!(estimated <= MAX_CONSTRAINTS);
    assert!(actual <= MAX_CONSTRAINTS);
    assert_eq!(actual, 21_212);

    eprintln!(
        "fuzz[resource] prf_accepted={accepted} prf_139th=rejected \
         t10_estimated={estimated} t10_actual={actual} cap={MAX_CONSTRAINTS}"
    );
}

/// Rebuilds the T10 composite from the fixture generator and returns
/// `(estimated, actual)` constraints. No proof/key material is produced.
fn t10_constraint_counts() -> (usize, usize) {
    let fr = Fr::from;
    let mut circuit = Circuit::new(5, 140).unwrap();

    let leaf0 = circuit.private(0).unwrap();
    let siblings0: Vec<Wire> = (1..33).map(|i| circuit.private(i).unwrap()).collect();
    let directions0: Vec<Wire> = (33..65).map(|i| circuit.private(i).unwrap()).collect();
    let leaf1 = circuit.private(65).unwrap();
    let siblings1: Vec<Wire> = (66..98).map(|i| circuit.private(i).unwrap()).collect();
    let directions1: Vec<Wire> = (98..130).map(|i| circuit.private(i).unwrap()).collect();

    let prf0_domain = circuit.private(130).unwrap();
    let prf0_key = circuit.private(131).unwrap();
    let prf0_context = circuit.private(132).unwrap();
    let prf1_domain = circuit.private(133).unwrap();
    let prf1_key = circuit.private(134).unwrap();
    let prf1_context = circuit.private(135).unwrap();
    let a0 = circuit.private(136).unwrap();
    let a1 = circuit.private(137).unwrap();
    let b0 = circuit.private(138).unwrap();
    let b1 = circuit.private(139).unwrap();

    let root0 = circuit
        .merkle_root32(leaf0, &siblings0, &directions0)
        .unwrap();
    circuit.equal(root0, circuit.public(0).unwrap()).unwrap();
    let root1 = circuit
        .merkle_root32(leaf1, &siblings1, &directions1)
        .unwrap();
    circuit.equal(root1, circuit.public(1).unwrap()).unwrap();

    let prf0 = circuit.prf(prf0_domain, prf0_key, prf0_context).unwrap();
    circuit.equal(prf0, circuit.public(2).unwrap()).unwrap();
    let prf1 = circuit.prf(prf1_domain, prf1_key, prf1_context).unwrap();
    circuit.equal(prf1, circuit.public(3).unwrap()).unwrap();

    let input_sum = circuit.bounded_sum(&[a0, a1], 128).unwrap();
    let output_sum = circuit.bounded_sum(&[b0, b1], 128).unwrap();
    circuit.equal(input_sum, circuit.public(4).unwrap()).unwrap();
    circuit.equal(output_sum, circuit.public(4).unwrap()).unwrap();

    let leaf0_value = fr(7);
    let siblings0_values: [Fr; MERKLE_DEPTH] = core::array::from_fn(|i| fr(100 + i as u64));
    let directions0_bits: [bool; MERKLE_DEPTH] = core::array::from_fn(|i| i % 3 == 0);
    let leaf1_value = fr(9);
    let siblings1_values: [Fr; MERKLE_DEPTH] = core::array::from_fn(|i| fr(200 + i as u64));
    let directions1_bits: [bool; MERKLE_DEPTH] = core::array::from_fn(|i| i % 2 == 0);

    let root0_value = native_merkle_root32(leaf0_value, &siblings0_values, &directions0_bits);
    let root1_value = native_merkle_root32(leaf1_value, &siblings1_values, &directions1_bits);
    let prf0_values = (fr(0x2222), fr(0x1111), fr(0x3333));
    let prf1_values = (fr(0x5555), fr(0x4444), fr(0x6666));
    let prf0_output = native_prf(prf0_values.1, prf0_values.0, prf0_values.2);
    let prf1_output = native_prf(prf1_values.1, prf1_values.0, prf1_values.2);
    let amounts = [fr(1000), fr(2000), fr(1500), fr(1500)];
    let total = fr(3000);

    let public_values = [root0_value, root1_value, prf0_output, prf1_output, total];
    let mut witness_values = Vec::with_capacity(140);
    for (leaf, siblings, bits) in [
        (leaf0_value, siblings0_values, directions0_bits),
        (leaf1_value, siblings1_values, directions1_bits),
    ] {
        witness_values.push(leaf);
        witness_values.extend_from_slice(&siblings);
        witness_values.extend(bits.iter().map(|bit| if *bit { fr(1) } else { fr(0) }));
    }
    witness_values.extend([prf0_values.0, prf0_values.1, prf0_values.2]);
    witness_values.extend([prf1_values.0, prf1_values.1, prf1_values.2]);
    witness_values.extend_from_slice(&amounts);

    let public: Vec<u8> = public_values
        .iter()
        .flat_map(field_bytes)
        .collect();
    let witness: Vec<u8> = witness_values
        .iter()
        .flat_map(field_bytes)
        .collect();

    let estimated = circuit.estimated_constraints();
    let actual = circuit_constraint_count(&circuit, &public, &witness).unwrap();
    (estimated, actual)
}

// Keep the Merkle argument layout assertion close to the mutation baseline so
// a future IR arity change does not silently weaken this corpus.
#[test]
fn prf_baseline_layout_is_stable() {
    assert_eq!(MERKLE_ARGC, 65);
    assert_eq!(MERKLE_DEPTH, 32);
}
