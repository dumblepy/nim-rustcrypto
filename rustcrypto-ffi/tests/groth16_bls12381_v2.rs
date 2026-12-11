//! Integration tests for the experimental revision-2 (`RCCIRB2`) layer.
//!
//! These tests exercise the new circuit IR, the typed builder, the pinned
//! Neptune / Filecoin Poseidon and fixed-depth-32 Merkle opcodes, and the
//! Rust-only `setup_v2`/`prove_v2`/`verify_v2` flow. They add no C ABI symbol
//! and do not change revision-1 semantics.
//!
//! Expected hash/root values come from the independent native Neptune helper in
//! `groth16_bls12381_hash`; they are never injected into the gadget witness.

#![cfg(feature = "groth16-bls12381-hash")]

use ark_bls12_381::Fr;
use ark_relations::r1cs::{ConstraintSynthesizer, ConstraintSystem, SynthesisMode};
use ark_std::rand::SeedableRng;
use rand_core::{CryptoRng, RngCore};
use rust_crypto_ffi::groth16_bls12381::{PROOF_HEADER_LEN, PROOF_V1_LEN};
use rust_crypto_ffi::groth16_bls12381_hash::{MERKLE_DEPTH, native_merkle_root32, native_poseidon};
use rust_crypto_ffi::groth16_bls12381_prover_v2::{
    AssignedV2, encode_inputs_v2, field_bytes_v2, parse_field_v2, prove_v2, setup_v2, verify_v2,
};
use rust_crypto_ffi::groth16_circuit_v2::{
    CIRCUIT_MAGIC, CircuitV2, HASH_PROFILE_AUX, MAX_NODES, MERKLE_ARGC,
    MERKLE_DEPTH as IR_MERKLE_DEPTH, MERKLE32_CONSTRAINTS, POSEIDON_CONSTRAINTS, WireV2,
};
use rust_crypto_ffi::{
    RUSTCRYPTO_ERR_INVALID_CIRCUIT_DATA, RUSTCRYPTO_ERR_INVALID_CURVE_POINT,
    RUSTCRYPTO_ERR_INVALID_FIELD_ELEMENT, RUSTCRYPTO_ERR_INVALID_VERIFYING_KEY,
    RUSTCRYPTO_ERR_INVALID_WITNESS, RUSTCRYPTO_ERR_UNSUPPORTED_PROFILE,
    RUSTCRYPTO_ERR_VERIFICATION_FAILED, RUSTCRYPTO_ERR_VERSION_MISMATCH, RUSTCRYPTO_OK,
};

fn rng(seed: u64) -> impl RngCore + CryptoRng {
    ark_std::rand::rngs::StdRng::seed_from_u64(seed)
}

fn fr(value: u64) -> Fr {
    Fr::from(value)
}

fn inputs(values: &[Fr]) -> Vec<u8> {
    encode_inputs_v2(values)
}

fn poseidon_circuit() -> CircuitV2 {
    let mut circuit = CircuitV2::new(1, 2).unwrap();
    let output = circuit
        .poseidon([circuit.private(0).unwrap(), circuit.private(1).unwrap()])
        .unwrap();
    circuit.equal(output, circuit.public(0).unwrap()).unwrap();
    circuit
}

fn merkle_circuit() -> CircuitV2 {
    let mut circuit = CircuitV2::new(1, 65).unwrap();
    let leaf = circuit.private(0).unwrap();
    let siblings: Vec<WireV2> = (1..33).map(|i| circuit.private(i).unwrap()).collect();
    let directions: Vec<WireV2> = (33..65).map(|i| circuit.private(i).unwrap()).collect();
    let root = circuit.merkle_root32(leaf, &siblings, &directions).unwrap();
    circuit.equal(root, circuit.public(0).unwrap()).unwrap();
    circuit
}

fn merkle_private(
    leaf: Fr,
    siblings: &[Fr; MERKLE_DEPTH],
    directions: &[bool; MERKLE_DEPTH],
) -> Vec<u8> {
    let mut values = Vec::with_capacity(1 + MERKLE_DEPTH + MERKLE_DEPTH);
    values.push(leaf);
    values.extend_from_slice(siblings);
    values.extend(
        directions
            .iter()
            .map(|direction| if *direction { fr(1) } else { fr(0) }),
    );
    inputs(&values)
}

fn header(public: u32, private: u32, ops: u32) -> Vec<u8> {
    let mut bytes = CIRCUIT_MAGIC.to_vec();
    bytes.extend_from_slice(&public.to_be_bytes());
    bytes.extend_from_slice(&private.to_be_bytes());
    bytes.extend_from_slice(&ops.to_be_bytes());
    bytes
}

#[test]
fn poseidon_v2_roundtrip_digest_and_negative_paths() {
    let circuit = poseidon_circuit();

    // Deterministic canonical bytes and digest.
    let bytes = circuit.to_bytes();
    let decoded = CircuitV2::from_bytes(&bytes).unwrap();
    assert_eq!(decoded, circuit);
    assert_eq!(decoded.to_bytes(), bytes);
    assert_eq!(decoded.digest(), circuit.digest());
    assert_eq!(circuit.digest(), circuit.clone().digest());
    assert_eq!(&bytes[..8], CIRCUIT_MAGIC);

    let left = fr(1);
    let right = fr(2);
    let output = native_poseidon([left, right]);
    let public = inputs(&[output]);
    let private = inputs(&[left, right]);

    let (pk, vk) = setup_v2(&circuit, &mut rng(101)).unwrap();
    let proof = prove_v2(&circuit, &pk, &public, &private, &mut rng(102)).unwrap();
    assert_eq!(proof.len(), PROOF_V1_LEN);
    assert_eq!(verify_v2(&circuit, &vk, &proof, &public), RUSTCRYPTO_OK);

    // Wrong expected output: both a wrong public input to verification and a
    // wrong public statement during proving must fail closed.
    let wrong_output = inputs(&[output + fr(1)]);
    assert_eq!(
        verify_v2(&circuit, &vk, &proof, &wrong_output),
        RUSTCRYPTO_ERR_VERIFICATION_FAILED
    );
    assert_eq!(
        prove_v2(&circuit, &pk, &wrong_output, &private, &mut rng(103)),
        Err(RUSTCRYPTO_ERR_VERIFICATION_FAILED)
    );

    // Wrong private input for the same public expected output.
    assert_eq!(
        prove_v2(
            &circuit,
            &pk,
            &public,
            &inputs(&[fr(3), right]),
            &mut rng(104)
        ),
        Err(RUSTCRYPTO_ERR_VERIFICATION_FAILED)
    );

    // Tampered proof envelope.
    let mut tampered = proof.clone();
    tampered[PROOF_HEADER_LEN] ^= 1;
    assert!(matches!(
        verify_v2(&circuit, &vk, &tampered, &public),
        RUSTCRYPTO_ERR_INVALID_CURVE_POINT | RUSTCRYPTO_ERR_VERIFICATION_FAILED
    ));

    // A verifying key from a different setup is rejected by the VK digest.
    let (_, other_vk) = setup_v2(&circuit, &mut rng(105)).unwrap();
    assert_eq!(
        verify_v2(&circuit, &other_vk, &proof, &public),
        RUSTCRYPTO_ERR_INVALID_VERIFYING_KEY
    );

    // A different circuit changes the digest, so neither proving nor
    // verification may reuse the original key.
    let mut other_circuit = circuit.clone();
    other_circuit
        .equal(
            other_circuit.public(0).unwrap(),
            other_circuit.public(0).unwrap(),
        )
        .unwrap();
    assert_eq!(
        prove_v2(&other_circuit, &pk, &public, &private, &mut rng(106)),
        Err(RUSTCRYPTO_ERR_VERSION_MISMATCH)
    );
    assert_eq!(
        verify_v2(&other_circuit, &vk, &proof, &public),
        RUSTCRYPTO_ERR_VERSION_MISMATCH
    );

    // Corrupting the proving-key digest binds the rejection to the key.
    let mut bad_pk = pk.clone();
    bad_pk[20] ^= 1; // first digest byte (after magic/codec/profile/revision)
    assert_eq!(
        prove_v2(&circuit, &bad_pk, &public, &private, &mut rng(107)),
        Err(RUSTCRYPTO_ERR_VERSION_MISMATCH)
    );
}

#[test]
fn v2_records_gadget_constraint_counts_and_proof_sizes() {
    assert_eq!(POSEIDON_CONSTRAINTS, 234);
    assert_eq!(MERKLE32_CONSTRAINTS, 7584);
    assert_eq!(IR_MERKLE_DEPTH, MERKLE_DEPTH);
    assert_eq!(MERKLE_ARGC, 65);
    assert_eq!(PROOF_V1_LEN, 276);

    // Poseidon-only circuit: no public binding op, so the count is exactly the
    // measured gadget cost.
    let mut poseidon = CircuitV2::new(1, 2).unwrap();
    poseidon
        .poseidon([poseidon.private(0).unwrap(), poseidon.private(1).unwrap()])
        .unwrap();
    let cs = ConstraintSystem::<Fr>::new_ref();
    cs.set_mode(SynthesisMode::Setup);
    AssignedV2::new(&poseidon, vec![], vec![])
        .generate_constraints(cs.clone())
        .unwrap();
    assert_eq!(cs.num_constraints(), POSEIDON_CONSTRAINTS);

    // Merkle-only circuit: 32 levels * (234 Poseidon + 2 select) + 32
    // in-circuit booleanity constraints = 7584.
    let mut merkle = CircuitV2::new(1, 65).unwrap();
    let leaf = merkle.private(0).unwrap();
    let siblings: Vec<WireV2> = (1..33).map(|i| merkle.private(i).unwrap()).collect();
    let directions: Vec<WireV2> = (33..65).map(|i| merkle.private(i).unwrap()).collect();
    merkle.merkle_root32(leaf, &siblings, &directions).unwrap();
    let cs = ConstraintSystem::<Fr>::new_ref();
    cs.set_mode(SynthesisMode::Setup);
    AssignedV2::new(&merkle, vec![], vec![])
        .generate_constraints(cs.clone())
        .unwrap();
    assert_eq!(cs.num_constraints(), MERKLE32_CONSTRAINTS);
}

#[test]
fn merkle32_v2_all_left_all_right_mixed_and_negative_paths() {
    let circuit = merkle_circuit();
    let leaf = fr(7);
    let siblings: [Fr; MERKLE_DEPTH] = core::array::from_fn(|i| fr(100 + i as u64));
    let (pk, vk) = setup_v2(&circuit, &mut rng(201)).unwrap();

    let all_left = [false; MERKLE_DEPTH];
    let all_right = [true; MERKLE_DEPTH];
    let mixed: [bool; MERKLE_DEPTH] = core::array::from_fn(|i| i % 3 == 0);

    let mut honest_proof = Vec::new();
    let mut honest_public = Vec::new();
    for (label, directions) in [
        ("all_left", all_left),
        ("all_right", all_right),
        ("mixed", mixed),
    ] {
        let root = native_merkle_root32(leaf, &siblings, &directions);
        let public = inputs(&[root]);
        let private = merkle_private(leaf, &siblings, &directions);
        let proof = prove_v2(&circuit, &pk, &public, &private, &mut rng(202)).unwrap();
        assert_eq!(proof.len(), PROOF_V1_LEN, "proof size for {label}");
        assert_eq!(
            verify_v2(&circuit, &vk, &proof, &public),
            RUSTCRYPTO_OK,
            "honest Merkle proof must verify for {label}"
        );
        if label == "mixed" {
            honest_proof = proof;
            honest_public = public;
        }
    }

    let honest_root = native_merkle_root32(leaf, &siblings, &mixed);

    // Wrong sibling.
    let mut wrong_siblings = siblings;
    wrong_siblings[17] += fr(1);
    let wrong_sibling_root = native_merkle_root32(leaf, &wrong_siblings, &mixed);
    assert_ne!(wrong_sibling_root, honest_root);
    assert_eq!(
        prove_v2(
            &circuit,
            &pk,
            &inputs(&[honest_root]),
            &merkle_private(leaf, &wrong_siblings, &mixed),
            &mut rng(203),
        ),
        Err(RUSTCRYPTO_ERR_VERIFICATION_FAILED)
    );

    // Wrong direction.
    let mut flipped = mixed;
    flipped[5] = !flipped[5];
    assert_ne!(native_merkle_root32(leaf, &siblings, &flipped), honest_root);
    assert_eq!(
        prove_v2(
            &circuit,
            &pk,
            &inputs(&[honest_root]),
            &merkle_private(leaf, &siblings, &flipped),
            &mut rng(204),
        ),
        Err(RUSTCRYPTO_ERR_VERIFICATION_FAILED)
    );

    // Wrong public root, both during proving and against an honest proof.
    let wrong_root = honest_root + fr(1);
    assert_eq!(
        prove_v2(
            &circuit,
            &pk,
            &inputs(&[wrong_root]),
            &merkle_private(leaf, &siblings, &mixed),
            &mut rng(205),
        ),
        Err(RUSTCRYPTO_ERR_VERIFICATION_FAILED)
    );
    assert_eq!(
        verify_v2(&circuit, &vk, &honest_proof, &inputs(&[wrong_root])),
        RUSTCRYPTO_ERR_VERIFICATION_FAILED
    );

    // Non-boolean direction (2) fails witness assignment, in addition to the
    // in-circuit `(1 - d) * d = 0` booleanity constraint.
    let mut bad_direction_values = Vec::with_capacity(1 + MERKLE_DEPTH + MERKLE_DEPTH);
    bad_direction_values.push(leaf);
    bad_direction_values.extend_from_slice(&siblings);
    bad_direction_values.extend((0..MERKLE_DEPTH).map(|i| {
        if i == 1 {
            fr(2)
        } else if mixed[i] {
            fr(1)
        } else {
            fr(0)
        }
    }));
    assert_eq!(
        prove_v2(
            &circuit,
            &pk,
            &inputs(&[honest_root]),
            &inputs(&bad_direction_values),
            &mut rng(206),
        ),
        Err(RUSTCRYPTO_ERR_INVALID_WITNESS)
    );

    // Tampered proof envelope.
    let mut tampered = honest_proof;
    tampered[PROOF_HEADER_LEN] ^= 1;
    assert!(matches!(
        verify_v2(&circuit, &vk, &tampered, &honest_public),
        RUSTCRYPTO_ERR_INVALID_CURVE_POINT | RUSTCRYPTO_ERR_VERIFICATION_FAILED
    ));
}

#[test]
fn v2_resource_caps_reject_too_many_merkle_ops() {
    let mut circuit = CircuitV2::new(1, 65).unwrap();
    let leaf = circuit.private(0).unwrap();
    let siblings: Vec<WireV2> = (1..33).map(|i| circuit.private(i).unwrap()).collect();
    let directions: Vec<WireV2> = (33..65).map(|i| circuit.private(i).unwrap()).collect();

    for _ in 0..4 {
        circuit.merkle_root32(leaf, &siblings, &directions).unwrap();
    }
    assert_eq!(circuit.estimated_constraints(), 4 * MERKLE32_CONSTRAINTS);
    assert_eq!(
        circuit.merkle_root32(leaf, &siblings, &directions),
        Err(RUSTCRYPTO_ERR_INVALID_CIRCUIT_DATA)
    );

    // Operation-count cap is enforced by the parser before allocation.
    let too_many_ops = header(1, 0, (MAX_NODES + 1) as u32);
    assert_eq!(
        CircuitV2::from_bytes(&too_many_ops),
        Err(RUSTCRYPTO_ERR_INVALID_CIRCUIT_DATA)
    );
}

#[test]
fn v2_parser_rejects_malformed_encodings() {
    // Wrong arity for tag 7 (argc must be 2).
    let mut wrong_arity = header(1, 1, 1);
    wrong_arity.extend_from_slice(&[7, HASH_PROFILE_AUX]);
    wrong_arity.extend_from_slice(&3u16.to_be_bytes());
    for index in 0..3u32 {
        wrong_arity.extend_from_slice(&index.to_be_bytes());
    }
    assert_eq!(
        CircuitV2::from_bytes(&wrong_arity),
        Err(RUSTCRYPTO_ERR_INVALID_CIRCUIT_DATA)
    );

    // Unknown tag.
    let mut unknown = header(1, 1, 1);
    unknown.extend_from_slice(&[9, 0, 0, 0]);
    assert_eq!(
        CircuitV2::from_bytes(&unknown),
        Err(RUSTCRYPTO_ERR_INVALID_CIRCUIT_DATA)
    );

    // Invalid/duplicate hash profile selector for tag 7.
    let mut wrong_profile = header(1, 1, 1);
    wrong_profile.extend_from_slice(&[7, HASH_PROFILE_AUX + 1]);
    wrong_profile.extend_from_slice(&2u16.to_be_bytes());
    wrong_profile.extend_from_slice(&0u32.to_be_bytes());
    wrong_profile.extend_from_slice(&1u32.to_be_bytes());
    assert_eq!(
        CircuitV2::from_bytes(&wrong_profile),
        Err(RUSTCRYPTO_ERR_UNSUPPORTED_PROFILE)
    );

    // Forward reference: with public=1, private=1 the first result slot is 2.
    let mut forward = header(1, 1, 1);
    forward.extend_from_slice(&[1, 0]);
    forward.extend_from_slice(&2u16.to_be_bytes());
    forward.extend_from_slice(&0u32.to_be_bytes());
    forward.extend_from_slice(&2u32.to_be_bytes());
    assert_eq!(
        CircuitV2::from_bytes(&forward),
        Err(RUSTCRYPTO_ERR_INVALID_CIRCUIT_DATA)
    );

    // Non-canonical constant.
    let mut constant = header(1, 0, 1);
    constant.extend_from_slice(&[0, 0]);
    constant.extend_from_slice(&0u16.to_be_bytes());
    constant.extend_from_slice(&[0xff; 32]);
    assert_eq!(
        CircuitV2::from_bytes(&constant),
        Err(RUSTCRYPTO_ERR_INVALID_FIELD_ELEMENT)
    );

    // Trailing bytes.
    let mut trailing = CircuitV2::new(1, 0).unwrap().to_bytes();
    trailing.push(0);
    assert_eq!(
        CircuitV2::from_bytes(&trailing),
        Err(RUSTCRYPTO_ERR_INVALID_CIRCUIT_DATA)
    );

    // Revision-1 magic is never accepted by the revision-2 parser.
    let mut revision1 = b"RCCIRB1\0".to_vec();
    revision1.extend_from_slice(&1u32.to_be_bytes());
    revision1.extend_from_slice(&0u32.to_be_bytes());
    revision1.extend_from_slice(&0u32.to_be_bytes());
    assert_eq!(
        CircuitV2::from_bytes(&revision1),
        Err(RUSTCRYPTO_ERR_INVALID_CIRCUIT_DATA)
    );
}

#[test]
fn v2_field_encoding_matches_canonical_big_endian() {
    let value = fr(0x1234_5678_9abc_def0);
    let bytes = field_bytes_v2(&value);
    let mut expected = [0u8; 32];
    expected[24..].copy_from_slice(&0x1234_5678_9abc_def0u64.to_be_bytes());
    assert_eq!(bytes, expected);
    assert_eq!(parse_field_v2(&bytes).unwrap(), value);
    assert_eq!(parse_field_v2(&[0xff; 32]), Err(RUSTCRYPTO_ERR_INVALID_FIELD_ELEMENT));
}

#[test]
fn arithmetic_only_v2_bounded_sum_proves_and_rejects_overflow() {
    let mut circuit = CircuitV2::new(1, 2).unwrap();
    let a = circuit.private(0).unwrap();
    let b = circuit.private(1).unwrap();
    let sum = circuit.bounded_sum(&[a, b], 8).unwrap();
    circuit.equal(sum, circuit.public(0).unwrap()).unwrap();
    let (pk, vk) = setup_v2(&circuit, &mut rng(301)).unwrap();
    let public = inputs(&[fr(255)]);
    let witness = inputs(&[fr(200), fr(55)]);
    let proof = prove_v2(&circuit, &pk, &public, &witness, &mut rng(302)).unwrap();
    assert_eq!(verify_v2(&circuit, &vk, &proof, &public), RUSTCRYPTO_OK);
    assert_eq!(
        prove_v2(&circuit, &pk, &inputs(&[fr(256)]), &inputs(&[fr(200), fr(56)]), &mut rng(303)),
        Err(RUSTCRYPTO_ERR_INVALID_WITNESS)
    );
    assert_eq!(
        prove_v2(&circuit, &pk, &inputs(&[fr(256)]), &inputs(&[fr(256), fr(0)]), &mut rng(304)),
        Err(RUSTCRYPTO_ERR_INVALID_WITNESS)
    );
}
