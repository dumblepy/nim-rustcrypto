//! Integration tests for the canonical experimental `RCCIRB2` prover.
//!
//! These tests exercise the canonical circuit IR, the typed builder, the pinned
//! Neptune / Filecoin Poseidon and fixed-depth-32 Merkle opcodes, and the
//! `setup`/`prove`/`verify` flow. Deleted revision-1 bytes are rejection inputs.
//!
//! Expected hash/root values come from the independent native Neptune helper in
//! `groth16_bls12381_hash`; they are never injected into the gadget witness.

#![cfg(feature = "groth16-bls12381-prover")]

use ark_bls12_381::Fr;
use ark_ff::{BigInteger, PrimeField};
use ark_relations::r1cs::{ConstraintSynthesizer, ConstraintSystem, SynthesisMode};
use ark_std::rand::SeedableRng;
use rand_core::{CryptoRng, RngCore};
use rust_crypto_ffi::groth16_bls12381::{PROOF_HEADER_LEN, PROOF_LEN};
use rust_crypto_ffi::groth16_bls12381_hash::{
    MERKLE_DEPTH, PrfKeyPolicyError, cap_tag, native_merkle_root32, native_poseidon, native_prf,
    validate_prf_key,
};
use rust_crypto_ffi::groth16_bls12381_prover::{
    Assigned, circuit_constraint_count, encode_inputs, field_bytes, parse_field, prepare, prove,
    prove_prepared, setup, verify,
};
use rust_crypto_ffi::groth16_circuit::{
    CIRCUIT_MAGIC, Circuit, HASH_PROFILE_AUX, MAX_CIRCUIT_BYTES, MAX_CONSTRAINTS, MAX_INPUTS,
    MAX_NODES, MERKLE_ARGC, MERKLE_DEPTH as IR_MERKLE_DEPTH, MERKLE32_CONSTRAINTS,
    POSEIDON_CONSTRAINTS, PRF_ARGC, PRF_CONSTRAINTS, Wire,
};
use rust_crypto_ffi::{
    RUSTCRYPTO_ERR_INVALID_CIRCUIT_DATA, RUSTCRYPTO_ERR_INVALID_CURVE_POINT,
    RUSTCRYPTO_ERR_INVALID_FIELD_ELEMENT, RUSTCRYPTO_ERR_INVALID_LENGTH,
    RUSTCRYPTO_ERR_INVALID_PROOF_FORMAT, RUSTCRYPTO_ERR_INVALID_VERIFYING_KEY,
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
    encode_inputs(values)
}

fn poseidon_circuit() -> Circuit {
    let mut circuit = Circuit::new(1, 2).unwrap();
    let output = circuit
        .poseidon([circuit.private(0).unwrap(), circuit.private(1).unwrap()])
        .unwrap();
    circuit.equal(output, circuit.public(0).unwrap()).unwrap();
    circuit
}

fn merkle_circuit() -> Circuit {
    let mut circuit = Circuit::new(1, 65).unwrap();
    let leaf = circuit.private(0).unwrap();
    let siblings: Vec<Wire> = (1..33).map(|i| circuit.private(i).unwrap()).collect();
    let directions: Vec<Wire> = (33..65).map(|i| circuit.private(i).unwrap()).collect();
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

/// Canonical 32-byte big-endian encoding of the BLS12-381 `Fr` modulus.
fn modulus_be() -> [u8; 32] {
    let bytes = Fr::MODULUS.to_bytes_be();
    let mut out = [0u8; 32];
    out[32 - bytes.len()..].copy_from_slice(&bytes);
    out
}

fn increment_be(mut bytes: [u8; 32]) -> [u8; 32] {
    for byte in bytes.iter_mut().rev() {
        let (next, carry) = byte.overflowing_add(1);
        *byte = next;
        if !carry {
            return bytes;
        }
    }
    bytes
}

#[test]
fn poseidon_canonical_roundtrip_digest_and_negative_paths() {
    let circuit = poseidon_circuit();

    // Deterministic canonical bytes and digest.
    let bytes = circuit.to_bytes();
    let decoded = Circuit::from_bytes(&bytes).unwrap();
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

    let (pk, vk) = setup(&circuit, &mut rng(101)).unwrap();
    let proof = prove(&circuit, &pk, &public, &private, &mut rng(102)).unwrap();
    assert_eq!(proof.len(), PROOF_LEN);
    assert_eq!(verify(&circuit, &vk, &proof, &public), RUSTCRYPTO_OK);

    // Wrong expected output: both a wrong public input to verification and a
    // wrong public statement during proving must fail closed.
    let wrong_output = inputs(&[output + fr(1)]);
    assert_eq!(
        verify(&circuit, &vk, &proof, &wrong_output),
        RUSTCRYPTO_ERR_VERIFICATION_FAILED
    );
    assert_eq!(
        prove(&circuit, &pk, &wrong_output, &private, &mut rng(103)),
        Err(RUSTCRYPTO_ERR_VERIFICATION_FAILED)
    );

    // Wrong private input for the same public expected output.
    assert_eq!(
        prove(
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
        verify(&circuit, &vk, &tampered, &public),
        RUSTCRYPTO_ERR_INVALID_CURVE_POINT | RUSTCRYPTO_ERR_VERIFICATION_FAILED
    ));

    // A verifying key from a different setup is rejected by the VK digest.
    let (_, other_vk) = setup(&circuit, &mut rng(105)).unwrap();
    assert_eq!(
        verify(&circuit, &other_vk, &proof, &public),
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
        prove(&other_circuit, &pk, &public, &private, &mut rng(106)),
        Err(RUSTCRYPTO_ERR_VERSION_MISMATCH)
    );
    assert_eq!(
        verify(&other_circuit, &vk, &proof, &public),
        RUSTCRYPTO_ERR_VERSION_MISMATCH
    );

    // Corrupting the proving-key digest binds the rejection to the key.
    let mut bad_pk = pk.clone();
    bad_pk[20] ^= 1; // first digest byte (after magic/codec/profile/revision)
    assert_eq!(
        prove(&circuit, &bad_pk, &public, &private, &mut rng(107)),
        Err(RUSTCRYPTO_ERR_VERSION_MISMATCH)
    );
}

#[test]
fn canonical_records_gadget_constraint_counts_and_proof_sizes() {
    assert_eq!(POSEIDON_CONSTRAINTS, 234);
    assert_eq!(MERKLE32_CONSTRAINTS, 7584);
    assert_eq!(IR_MERKLE_DEPTH, MERKLE_DEPTH);
    assert_eq!(MERKLE_ARGC, 65);
    assert_eq!(PROOF_LEN, 276);

    // Poseidon-only circuit: no public binding op, so the count is exactly the
    // measured gadget cost.
    let mut poseidon = Circuit::new(1, 2).unwrap();
    poseidon
        .poseidon([poseidon.private(0).unwrap(), poseidon.private(1).unwrap()])
        .unwrap();
    let cs = ConstraintSystem::<Fr>::new_ref();
    cs.set_mode(SynthesisMode::Setup);
    Assigned::new(&poseidon, vec![], vec![])
        .generate_constraints(cs.clone())
        .unwrap();
    assert_eq!(cs.num_constraints(), POSEIDON_CONSTRAINTS);

    // Merkle-only circuit: 32 levels * (234 Poseidon + 2 select) + 32
    // in-circuit booleanity constraints = 7584.
    let mut merkle = Circuit::new(1, 65).unwrap();
    let leaf = merkle.private(0).unwrap();
    let siblings: Vec<Wire> = (1..33).map(|i| merkle.private(i).unwrap()).collect();
    let directions: Vec<Wire> = (33..65).map(|i| merkle.private(i).unwrap()).collect();
    merkle.merkle_root32(leaf, &siblings, &directions).unwrap();
    let cs = ConstraintSystem::<Fr>::new_ref();
    cs.set_mode(SynthesisMode::Setup);
    Assigned::new(&merkle, vec![], vec![])
        .generate_constraints(cs.clone())
        .unwrap();
    assert_eq!(cs.num_constraints(), MERKLE32_CONSTRAINTS);
}

#[test]
fn merkle32_canonical_all_left_all_right_mixed_and_negative_paths() {
    let circuit = merkle_circuit();
    let leaf = fr(7);
    let siblings: [Fr; MERKLE_DEPTH] = core::array::from_fn(|i| fr(100 + i as u64));
    let (pk, vk) = setup(&circuit, &mut rng(201)).unwrap();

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
        let proof = prove(&circuit, &pk, &public, &private, &mut rng(202)).unwrap();
        assert_eq!(proof.len(), PROOF_LEN, "proof size for {label}");
        assert_eq!(
            verify(&circuit, &vk, &proof, &public),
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
        prove(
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
        prove(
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
        prove(
            &circuit,
            &pk,
            &inputs(&[wrong_root]),
            &merkle_private(leaf, &siblings, &mixed),
            &mut rng(205),
        ),
        Err(RUSTCRYPTO_ERR_VERIFICATION_FAILED)
    );
    assert_eq!(
        verify(&circuit, &vk, &honest_proof, &inputs(&[wrong_root])),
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
        prove(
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
        verify(&circuit, &vk, &tampered, &honest_public),
        RUSTCRYPTO_ERR_INVALID_CURVE_POINT | RUSTCRYPTO_ERR_VERIFICATION_FAILED
    ));
}

#[test]
fn canonical_resource_caps_reject_too_many_merkle_ops() {
    let mut circuit = Circuit::new(1, 65).unwrap();
    let leaf = circuit.private(0).unwrap();
    let siblings: Vec<Wire> = (1..33).map(|i| circuit.private(i).unwrap()).collect();
    let directions: Vec<Wire> = (33..65).map(|i| circuit.private(i).unwrap()).collect();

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
        Circuit::from_bytes(&too_many_ops),
        Err(RUSTCRYPTO_ERR_INVALID_CIRCUIT_DATA)
    );
}

#[test]
fn canonical_parser_rejects_malformed_encodings() {
    // Wrong arity for tag 7 (argc must be 2).
    let mut wrong_arity = header(1, 1, 1);
    wrong_arity.extend_from_slice(&[7, HASH_PROFILE_AUX]);
    wrong_arity.extend_from_slice(&3u16.to_be_bytes());
    for index in 0..3u32 {
        wrong_arity.extend_from_slice(&index.to_be_bytes());
    }
    assert_eq!(
        Circuit::from_bytes(&wrong_arity),
        Err(RUSTCRYPTO_ERR_INVALID_CIRCUIT_DATA)
    );

    // Wrong arity/aux for tag 9 (PRF).
    for (argc, aux) in [(2u16, HASH_PROFILE_AUX), (4, HASH_PROFILE_AUX), (3, 0)] {
        let mut wrong_prf = header(1, 3, 1);
        wrong_prf.extend_from_slice(&[9, aux]);
        wrong_prf.extend_from_slice(&argc.to_be_bytes());
        for index in 0..argc {
            wrong_prf.extend_from_slice(&(index as u32).to_be_bytes());
        }
        let expected = if aux == HASH_PROFILE_AUX {
            RUSTCRYPTO_ERR_INVALID_CIRCUIT_DATA
        } else {
            RUSTCRYPTO_ERR_UNSUPPORTED_PROFILE
        };
        assert_eq!(Circuit::from_bytes(&wrong_prf), Err(expected));
    }

    // Unknown tags 10+ are invalid data.
    for tag in [10u8, 11] {
        let mut unknown = header(1, 1, 1);
        unknown.extend_from_slice(&[tag, 0, 0, 0]);
        assert_eq!(
            Circuit::from_bytes(&unknown),
            Err(RUSTCRYPTO_ERR_INVALID_CIRCUIT_DATA)
        );
    }

    // Invalid/duplicate hash profile selector for tag 7.
    let mut wrong_profile = header(1, 1, 1);
    wrong_profile.extend_from_slice(&[7, HASH_PROFILE_AUX + 1]);
    wrong_profile.extend_from_slice(&2u16.to_be_bytes());
    wrong_profile.extend_from_slice(&0u32.to_be_bytes());
    wrong_profile.extend_from_slice(&1u32.to_be_bytes());
    assert_eq!(
        Circuit::from_bytes(&wrong_profile),
        Err(RUSTCRYPTO_ERR_UNSUPPORTED_PROFILE)
    );

    // Forward reference: with public=1, private=1 the first result slot is 2.
    let mut forward = header(1, 1, 1);
    forward.extend_from_slice(&[1, 0]);
    forward.extend_from_slice(&2u16.to_be_bytes());
    forward.extend_from_slice(&0u32.to_be_bytes());
    forward.extend_from_slice(&2u32.to_be_bytes());
    assert_eq!(
        Circuit::from_bytes(&forward),
        Err(RUSTCRYPTO_ERR_INVALID_CIRCUIT_DATA)
    );

    // Non-canonical constant.
    let mut constant = header(1, 0, 1);
    constant.extend_from_slice(&[0, 0]);
    constant.extend_from_slice(&0u16.to_be_bytes());
    constant.extend_from_slice(&[0xff; 32]);
    assert_eq!(
        Circuit::from_bytes(&constant),
        Err(RUSTCRYPTO_ERR_INVALID_FIELD_ELEMENT)
    );

    // Trailing bytes.
    let mut trailing = Circuit::new(1, 0).unwrap().to_bytes();
    trailing.push(0);
    assert_eq!(
        Circuit::from_bytes(&trailing),
        Err(RUSTCRYPTO_ERR_INVALID_CIRCUIT_DATA)
    );

    // Revision-1 magic is never accepted by the revision-2 parser.
    let mut revision1 = b"RCCIRB1\0".to_vec();
    revision1.extend_from_slice(&1u32.to_be_bytes());
    revision1.extend_from_slice(&0u32.to_be_bytes());
    revision1.extend_from_slice(&0u32.to_be_bytes());
    assert_eq!(
        Circuit::from_bytes(&revision1),
        Err(RUSTCRYPTO_ERR_INVALID_CIRCUIT_DATA)
    );
}

#[test]
fn canonical_field_encoding_matches_canonical_big_endian() {
    let value = fr(0x1234_5678_9abc_def0);
    let bytes = field_bytes(&value);
    let mut expected = [0u8; 32];
    expected[24..].copy_from_slice(&0x1234_5678_9abc_def0u64.to_be_bytes());
    assert_eq!(bytes, expected);
    assert_eq!(parse_field(&bytes).unwrap(), value);
    assert_eq!(
        parse_field(&[0xff; 32]),
        Err(RUSTCRYPTO_ERR_INVALID_FIELD_ELEMENT)
    );
}

#[test]
fn arithmetic_only_canonical_bounded_sum_proves_and_rejects_overflow() {
    let mut circuit = Circuit::new(1, 2).unwrap();
    let a = circuit.private(0).unwrap();
    let b = circuit.private(1).unwrap();
    let sum = circuit.bounded_sum(&[a, b], 8).unwrap();
    circuit.equal(sum, circuit.public(0).unwrap()).unwrap();
    let (pk, vk) = setup(&circuit, &mut rng(301)).unwrap();
    let public = inputs(&[fr(255)]);
    let witness = inputs(&[fr(200), fr(55)]);
    let proof = prove(&circuit, &pk, &public, &witness, &mut rng(302)).unwrap();
    assert_eq!(verify(&circuit, &vk, &proof, &public), RUSTCRYPTO_OK);
    assert_eq!(
        prove(
            &circuit,
            &pk,
            &inputs(&[fr(256)]),
            &inputs(&[fr(200), fr(56)]),
            &mut rng(303)
        ),
        Err(RUSTCRYPTO_ERR_VERIFICATION_FAILED)
    );
    assert_eq!(
        prove(
            &circuit,
            &pk,
            &inputs(&[fr(256)]),
            &inputs(&[fr(256), fr(0)]),
            &mut rng(304)
        ),
        Err(RUSTCRYPTO_ERR_VERIFICATION_FAILED)
    );
}

#[test]
fn rejects_revision1_circuit_key_vk_and_proof_bytes() {
    // Deleted revision-1 circuit bytes are never parsed as RCCIRB2.
    let mut revision1_circuit = b"RCCIRB1\0".to_vec();
    revision1_circuit.extend_from_slice(&1u32.to_be_bytes());
    revision1_circuit.extend_from_slice(&0u32.to_be_bytes());
    revision1_circuit.extend_from_slice(&0u32.to_be_bytes());
    assert_eq!(
        Circuit::from_bytes(&revision1_circuit),
        Err(RUSTCRYPTO_ERR_INVALID_CIRCUIT_DATA)
    );

    let circuit = poseidon_circuit();
    let left = fr(1);
    let right = fr(2);
    let public = inputs(&[native_poseidon([left, right])]);
    let private = inputs(&[left, right]);
    let (pk, vk) = setup(&circuit, &mut rng(401)).unwrap();
    let proof = prove(&circuit, &pk, &public, &private, &mut rng(402)).unwrap();

    // Deleted revision-1 proving-key magic.
    let mut revision1_pk = pk.clone();
    revision1_pk[..8].copy_from_slice(b"RCG16B1K");
    assert_eq!(
        prove(&circuit, &revision1_pk, &public, &private, &mut rng(403)),
        Err(RUSTCRYPTO_ERR_INVALID_CIRCUIT_DATA)
    );

    // Deleted revision-1 verifying-key magic.
    let mut revision1_vk = vk.clone();
    revision1_vk[..8].copy_from_slice(b"RCG16B1V");
    assert_eq!(
        verify(&circuit, &revision1_vk, &proof, &public),
        RUSTCRYPTO_ERR_INVALID_VERIFYING_KEY
    );

    // Deleted revision-1 proof magic.
    let mut revision1_proof = proof.clone();
    revision1_proof[..8].copy_from_slice(b"RCG16B1P");
    assert_eq!(
        verify(&circuit, &vk, &revision1_proof, &public),
        RUSTCRYPTO_ERR_INVALID_PROOF_FORMAT
    );
}

/// T02: canonical field decoding, wrong-endian images, arity and truncation.
#[test]
fn t02_parser_rejects_noncanonical_field_wrong_endian_and_arity() {
    let modulus = modulus_be();
    for (label, value) in [("p", modulus), ("p+1", increment_be(modulus))] {
        let mut constant = header(1, 0, 1);
        constant.extend_from_slice(&[0, 0]);
        constant.extend_from_slice(&0u16.to_be_bytes());
        constant.extend_from_slice(&value);
        assert_eq!(
            Circuit::from_bytes(&constant),
            Err(RUSTCRYPTO_ERR_INVALID_FIELD_ELEMENT),
            "non-canonical constant {label} must be rejected"
        );
    }

    // `p-2` is a canonical big-endian value ending in 0xff; its little-endian
    // image starts with 0xff and is therefore >= p. The decoder is big-endian
    // only, so the wrong-endian image fails closed instead of being byte-swapped
    // or silently reduced.
    let canonical = -Fr::from(2u64);
    let big_endian = field_bytes(&canonical);
    assert_eq!(parse_field(&big_endian), Ok(canonical));
    let mut little_endian = big_endian;
    little_endian.reverse();
    assert_eq!(
        parse_field(&little_endian),
        Err(RUSTCRYPTO_ERR_INVALID_FIELD_ELEMENT),
        "a wrong-endian image must not be accepted"
    );

    // Wrong widths are a length error, not a silent truncation/padding.
    assert_eq!(
        parse_field(&big_endian[..31]),
        Err(RUSTCRYPTO_ERR_INVALID_LENGTH)
    );
    let mut too_long = big_endian.to_vec();
    too_long.push(0);
    assert_eq!(parse_field(&too_long), Err(RUSTCRYPTO_ERR_INVALID_LENGTH));

    // Arity 0 and oversized arity for every fixed-arity opcode.
    for (tag, argc) in [
        (1u8, 0u16),
        (2, 0),
        (3, 0),
        (5, 0),
        (5, 2),
        (6, 0),
        (6, u16::MAX),
        (7, 0),
        (7, u16::MAX),
        (8, 0),
        (8, u16::MAX),
        (9, 0),
        (9, 2),
        (9, 4),
        (9, u16::MAX),
    ] {
        let mut bytes = header(1, 2, 1);
        bytes.extend_from_slice(&[tag, 0]);
        bytes.extend_from_slice(&argc.to_be_bytes());
        assert_eq!(
            Circuit::from_bytes(&bytes),
            Err(RUSTCRYPTO_ERR_INVALID_CIRCUIT_DATA),
            "tag {tag} argc {argc} must be rejected before argument decoding"
        );
    }

    // Truncated header/operation bodies.
    assert_eq!(
        Circuit::from_bytes(&header(1, 0, 1)),
        Err(RUSTCRYPTO_ERR_INVALID_CIRCUIT_DATA)
    );
    let mut truncated_args = header(1, 1, 1);
    truncated_args.extend_from_slice(&[1, 0]);
    truncated_args.extend_from_slice(&2u16.to_be_bytes());
    truncated_args.extend_from_slice(&0u16.to_be_bytes());
    assert_eq!(
        Circuit::from_bytes(&truncated_args),
        Err(RUSTCRYPTO_ERR_INVALID_CIRCUIT_DATA)
    );
}

/// T03: changed witness, fake output and mutated intermediate statement.
#[test]
fn t03_changed_witness_fake_output_and_intermediate_mutation_are_rejected() {
    // public0 = (a + b) * c, public1 = a + b.
    let mut circuit = Circuit::new(2, 3).unwrap();
    let a = circuit.private(0).unwrap();
    let b = circuit.private(1).unwrap();
    let c = circuit.private(2).unwrap();
    let sum = circuit.add(a, b).unwrap();
    let product = circuit.mul(sum, c).unwrap();
    circuit.equal(product, circuit.public(0).unwrap()).unwrap();
    circuit.equal(sum, circuit.public(1).unwrap()).unwrap();

    let (pk, vk) = setup(&circuit, &mut rng(501)).unwrap();
    let public = inputs(&[fr(10), fr(5)]);
    let witness = inputs(&[fr(2), fr(3), fr(2)]);
    let proof = prove(&circuit, &pk, &public, &witness, &mut rng(502)).unwrap();
    assert_eq!(verify(&circuit, &vk, &proof, &public), RUSTCRYPTO_OK);

    // Changed secret for the same public statement.
    assert_eq!(
        prove(
            &circuit,
            &pk,
            &public,
            &inputs(&[fr(3), fr(3), fr(2)]),
            &mut rng(503)
        ),
        Err(RUSTCRYPTO_ERR_VERIFICATION_FAILED)
    );

    // Fake output: the prover must refuse to build a proof for it.
    let fake_output = inputs(&[fr(11), fr(5)]);
    assert_eq!(
        prove(&circuit, &pk, &fake_output, &witness, &mut rng(504)),
        Err(RUSTCRYPTO_ERR_VERIFICATION_FAILED)
    );
    assert_eq!(
        verify(&circuit, &vk, &proof, &fake_output),
        RUSTCRYPTO_ERR_VERIFICATION_FAILED
    );

    // Mutating the public intermediate (the constrained sum) is rejected.
    let fake_intermediate = inputs(&[fr(10), fr(6)]);
    assert_eq!(
        prove(&circuit, &pk, &fake_intermediate, &witness, &mut rng(505)),
        Err(RUSTCRYPTO_ERR_VERIFICATION_FAILED)
    );
    assert_eq!(
        verify(&circuit, &vk, &proof, &fake_intermediate),
        RUSTCRYPTO_ERR_VERIFICATION_FAILED
    );
}

/// T05/T06: fixed depth 32, direction/array mismatches and forward references.
#[test]
fn t05_t06_merkle_depth_array_mismatch_and_forward_reference_are_rejected() {
    let mut circuit = Circuit::new(1, 65).unwrap();
    let leaf = circuit.private(0).unwrap();
    let siblings: Vec<Wire> = (1..33).map(|i| circuit.private(i).unwrap()).collect();
    let directions: Vec<Wire> = (33..65).map(|i| circuit.private(i).unwrap()).collect();

    // Depth 0 and 31/33 over the fixed depth-32 builder API.
    assert_eq!(
        circuit.merkle_root32(leaf, &[], &directions),
        Err(RUSTCRYPTO_ERR_INVALID_CIRCUIT_DATA)
    );
    assert_eq!(
        circuit.merkle_root32(leaf, &siblings[..31], &directions),
        Err(RUSTCRYPTO_ERR_INVALID_CIRCUIT_DATA)
    );
    let siblings33 = vec![siblings[0]; 33];
    assert_eq!(
        circuit.merkle_root32(leaf, &siblings33, &directions),
        Err(RUSTCRYPTO_ERR_INVALID_CIRCUIT_DATA)
    );
    assert_eq!(
        circuit.merkle_root32(leaf, &siblings, &directions[..31]),
        Err(RUSTCRYPTO_ERR_INVALID_CIRCUIT_DATA)
    );
    let directions33 = vec![directions[0]; 33];
    assert_eq!(
        circuit.merkle_root32(leaf, &siblings, &directions33),
        Err(RUSTCRYPTO_ERR_INVALID_CIRCUIT_DATA)
    );

    // The decoder rejects merkle32 arity 0/64/66 before any witness work.
    for argc in [0u16, 64, 66] {
        let mut bytes = header(1, 65, 1);
        bytes.extend_from_slice(&[8, HASH_PROFILE_AUX]);
        bytes.extend_from_slice(&argc.to_be_bytes());
        for _ in 0..argc {
            bytes.extend_from_slice(&0u32.to_be_bytes());
        }
        assert_eq!(
            Circuit::from_bytes(&bytes),
            Err(RUSTCRYPTO_ERR_INVALID_CIRCUIT_DATA),
            "merkle32 argc {argc} must be rejected"
        );
    }

    // With public=1 and private=65 the first result slot is 66. A merkle
    // argument referencing 66 is a forward reference.
    let mut forward = header(1, 65, 1);
    forward.extend_from_slice(&[8, HASH_PROFILE_AUX]);
    forward.extend_from_slice(&(MERKLE_ARGC as u16).to_be_bytes());
    for index in 0..MERKLE_ARGC {
        let wire = if index == MERKLE_ARGC - 1 { 66u32 } else { 0 };
        forward.extend_from_slice(&wire.to_be_bytes());
    }
    assert_eq!(
        Circuit::from_bytes(&forward),
        Err(RUSTCRYPTO_ERR_INVALID_CIRCUIT_DATA)
    );

    // Direction `p-1` is not canonical 0/1 and must fail witness assignment
    // before a proof can be produced.
    let merkle = merkle_circuit();
    let mut witness = vec![fr(7)];
    witness.extend((0..MERKLE_DEPTH).map(|i| fr(100 + i as u64)));
    witness.extend(core::iter::repeat_n(fr(0), MERKLE_DEPTH));
    witness[1 + MERKLE_DEPTH] = -Fr::from(1u64);
    let cs = ConstraintSystem::<Fr>::new_ref();
    assert!(
        Assigned::new(&merkle, vec![fr(0)], witness)
            .generate_constraints(cs)
            .is_err(),
        "direction p-1 must be rejected by the canonical Boolean assignment"
    );
}

/// T11: exact resource-cap boundaries and malformed byte strings.
#[test]
fn t11_resource_cap_boundaries_are_fail_closed() {
    // Exactly MAX_NODES constant operations parse and stay under the byte cap.
    let mut bytes = header(1, 0, MAX_NODES as u32);
    for index in 0..MAX_NODES {
        bytes.extend_from_slice(&[0, 0]);
        bytes.extend_from_slice(&0u16.to_be_bytes());
        bytes.extend_from_slice(&field_bytes(&fr(index as u64)));
    }
    assert!(bytes.len() <= MAX_CIRCUIT_BYTES);
    let parsed = Circuit::from_bytes(&bytes).unwrap();
    assert_eq!(parsed.estimated_constraints(), MAX_NODES);

    // One more operation than MAX_NODES is rejected from the header.
    assert_eq!(
        Circuit::from_bytes(&header(1, 0, (MAX_NODES + 1) as u32)),
        Err(RUSTCRYPTO_ERR_INVALID_CIRCUIT_DATA)
    );

    // Exactly MAX_CONSTRAINTS is accepted; the next 2-constraint op is not.
    let mut circuit = Circuit::new(1, 2).unwrap();
    let a = circuit.private(0).unwrap();
    let b = circuit.private(1).unwrap();
    for _ in 0..42 {
        circuit.range(a, 8).unwrap();
    }
    assert_eq!(circuit.estimated_constraints(), 42 * 768);
    while circuit.estimated_constraints() < MAX_CONSTRAINTS {
        circuit.add(a, b).unwrap();
    }
    assert_eq!(circuit.estimated_constraints(), MAX_CONSTRAINTS);
    assert_eq!(circuit.add(a, b), Err(RUSTCRYPTO_ERR_INVALID_CIRCUIT_DATA));

    // Input-count boundaries.
    assert!(Circuit::new(MAX_INPUTS, MAX_INPUTS).is_ok());
    assert_eq!(
        Circuit::new(MAX_INPUTS + 1, 0),
        Err(RUSTCRYPTO_ERR_INVALID_CIRCUIT_DATA)
    );
    assert_eq!(Circuit::new(0, 0), Err(RUSTCRYPTO_ERR_INVALID_CIRCUIT_DATA));

    // MAX_CIRCUIT_BYTES is a hard byte cap; truncation/trailing bytes fail.
    assert_eq!(
        Circuit::from_bytes(&vec![0u8; MAX_CIRCUIT_BYTES + 1]),
        Err(RUSTCRYPTO_ERR_INVALID_CIRCUIT_DATA)
    );
    let valid = Circuit::new(1, 0).unwrap().to_bytes();
    let mut truncated = valid.clone();
    truncated.pop();
    assert_eq!(
        Circuit::from_bytes(&truncated),
        Err(RUSTCRYPTO_ERR_INVALID_CIRCUIT_DATA)
    );
    let mut trailing = valid;
    trailing.push(0);
    assert_eq!(
        Circuit::from_bytes(&trailing),
        Err(RUSTCRYPTO_ERR_INVALID_CIRCUIT_DATA)
    );
}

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
fn prf_canonical_roundtrip_and_mutations_are_rejected() {
    let circuit = prf_circuit();
    let domain = fr(2);
    let key = fr(1);
    let context = fr(3);
    let output = native_prf(key, domain, context);
    let public = inputs(&[output]);
    // Private wire order is domain, key, context.
    let private = inputs(&[domain, key, context]);

    let (pk, vk) = setup(&circuit, &mut rng(601)).unwrap();
    let proof = prove(&circuit, &pk, &public, &private, &mut rng(602)).unwrap();
    assert_eq!(proof.len(), PROOF_LEN);
    assert_eq!(verify(&circuit, &vk, &proof, &public), RUSTCRYPTO_OK);

    // Wrong public PRF output.
    let wrong_output = inputs(&[output + fr(1)]);
    assert_eq!(
        verify(&circuit, &vk, &proof, &wrong_output),
        RUSTCRYPTO_ERR_VERIFICATION_FAILED
    );
    assert_eq!(
        prove(&circuit, &pk, &wrong_output, &private, &mut rng(603)),
        Err(RUSTCRYPTO_ERR_VERIFICATION_FAILED)
    );

    // Wrong key / domain / context for the honest public digest.
    for (label, private) in [
        ("key", inputs(&[domain, key + fr(1), context])),
        ("domain", inputs(&[domain + fr(1), key, context])),
        ("context", inputs(&[domain, key, context + fr(1)])),
    ] {
        assert_eq!(
            prove(&circuit, &pk, &public, &private, &mut rng(604)),
            Err(RUSTCRYPTO_ERR_VERIFICATION_FAILED),
            "changed PRF {label} must be rejected"
        );
    }

    // The high-level key policy rejects the two degenerate capacity keys while
    // the canonical circuit still accepts them.
    assert_eq!(validate_prf_key(&fr(0)), Err(PrfKeyPolicyError::Zero));
    assert_eq!(
        validate_prf_key(&-cap_tag()),
        Err(PrfKeyPolicyError::EqualsNegativeCapacityTag)
    );
    assert_eq!(validate_prf_key(&key), Ok(()));
}

#[test]
fn prf_rejects_non_canonical_key_encoding() {
    let circuit = prf_circuit();
    let domain = fr(2);
    let context = fr(3);
    // Domain is canonical, the key image is `p` (non-canonical big-endian), and
    // the context is canonical. Decoding must fail before any proof work.
    let mut private = inputs(&[domain]);
    private.extend_from_slice(&modulus_be());
    private.extend_from_slice(&inputs(&[context]));
    let (pk, _) = setup(&circuit, &mut rng(605)).unwrap();
    assert_eq!(
        prove(
            &circuit,
            &pk,
            &inputs(&[native_prf(fr(1), domain, context)]),
            &private,
            &mut rng(606)
        ),
        Err(RUSTCRYPTO_ERR_INVALID_FIELD_ELEMENT)
    );
}

/// Fast evidence check for the public constraint counter: a PRF-only statement
/// must report the same count as a direct witnessed synthesis, and the count
/// must be the frozen 237 PRF gadget cost. This deliberately does not build or
/// prove T10.
#[test]
fn prf_constraint_count_helper_matches_num_constraints() {
    let mut circuit = Circuit::new(1, 3).unwrap();
    let domain_wire = circuit.private(0).unwrap();
    let key_wire = circuit.private(1).unwrap();
    let context_wire = circuit.private(2).unwrap();
    circuit.prf(domain_wire, key_wire, context_wire).unwrap();

    let domain = fr(2);
    let key = fr(1);
    let context = fr(3);
    let output = native_prf(key, domain, context);
    let public = inputs(&[output]);
    let private = inputs(&[domain, key, context]);

    let counted = circuit_constraint_count(&circuit, &public, &private).unwrap();
    assert_eq!(counted, PRF_CONSTRAINTS);
    assert_eq!(counted, 237);
    assert!(counted <= MAX_CONSTRAINTS);

    let cs = ConstraintSystem::<Fr>::new_ref();
    Assigned::new(&circuit, vec![output], vec![domain, key, context])
        .generate_constraints(cs.clone())
        .unwrap();
    assert_eq!(counted, cs.num_constraints());

    // Length/canonical validation is reused from the proving path.
    assert_eq!(
        circuit_constraint_count(&circuit, &public[..31], &private),
        Err(RUSTCRYPTO_ERR_INVALID_LENGTH)
    );
}

/// Fast evidence check for the bench `prf` case: the domain is a circuit
/// constant, key/context are private, and the PRF output is bound to one public
/// input. The builder estimate is 240 (constant 1 + PRF 237 + equal 2); the
/// measured synthesis is frozen here. This deliberately does not build or prove
/// T10.
#[test]
fn prf_constant_circuit_constraint_count_matches_estimate() {
    let domain_value = fr(0x2222);
    let key_value = fr(0x1111);
    let context_value = fr(0x3333);

    let mut circuit = Circuit::new(1, 2).unwrap();
    let domain = circuit.constant(field_bytes(&domain_value)).unwrap();
    let key = circuit.private(0).unwrap();
    let context = circuit.private(1).unwrap();
    let digest = circuit.prf(domain, key, context).unwrap();
    let without_equal = circuit.clone();
    circuit.equal(digest, circuit.public(0).unwrap()).unwrap();

    let output = native_prf(key_value, domain_value, context_value);
    let public = inputs(&[output]);
    let private = inputs(&[key_value, context_value]);

    let estimated = circuit.estimated_constraints();
    assert_eq!(estimated, 240);

    // Measured breakdown: constant op = 0, constant-domain PRF = 234,
    // public `equal` binding = 1, total = 235.
    let mut constant_only = Circuit::new(1, 2).unwrap();
    constant_only.constant(field_bytes(&domain_value)).unwrap();
    assert_eq!(
        circuit_constraint_count(&constant_only, &public, &private).unwrap(),
        0
    );
    let prf_only = circuit_constraint_count(&without_equal, &public, &private).unwrap();
    assert_eq!(prf_only, 234);

    let actual = circuit_constraint_count(&circuit, &public, &private).unwrap();
    assert_eq!(actual, 235);
    assert_eq!(actual - prf_only, 1);
    assert!(actual <= MAX_CONSTRAINTS);
    assert!(actual <= estimated);

    let cs = ConstraintSystem::<Fr>::new_ref();
    Assigned::new(&circuit, vec![output], vec![key_value, context_value])
        .generate_constraints(cs.clone())
        .unwrap();
    assert_eq!(actual, cs.num_constraints());
}

/// `< 2^128` bounds check used only by the tests to describe the intended
/// u128 domain of the range gadget.
fn fits_u128(value: Fr) -> bool {
    value.into_bigint().to_bits_le()[128..]
        .iter()
        .all(|bit| !bit)
}

/// Circuit with one `bounded_sum` of two 128-bit summands bound to a public
/// total. Small enough to exercise both the R1CS assignment and real
/// `setup`/`prove`/`verify`.
fn bounded_sum_128_circuit() -> Circuit {
    let mut circuit = Circuit::new(1, 2).unwrap();
    let a = circuit.private(0).unwrap();
    let b = circuit.private(1).unwrap();
    let sum = circuit.bounded_sum(&[a, b], 128).unwrap();
    circuit.equal(sum, circuit.public(0).unwrap()).unwrap();
    circuit
}

fn assigned_satisfied(circuit: &Circuit, public: &[Fr], private: &[Fr]) -> bool {
    let cs = ConstraintSystem::<Fr>::new_ref();
    Assigned::new(circuit, public.to_vec(), private.to_vec())
        .generate_constraints(cs.clone())
        .expect("assignment must synthesize");
    cs.is_satisfied().unwrap()
}

/// T-A03: the `bounded_sum` range gadget is checked independently of the field
/// conservation equation. Both summands stay inside u128, the field sum is
/// equal to the public total, but only the running-sum range (equivalently the
/// u128 final carry) is violated.
#[test]
fn t_a03_bounded_sum_u128_range_and_conservation_boundaries() {
    let circuit = bounded_sum_128_circuit();
    let zero = Fr::from(0u64);
    let max = Fr::from(u128::MAX);
    let half = Fr::from(1u128 << 127);
    let two_128 = half + half;
    assert_eq!(two_128, Fr::from(1u128 << 127) * Fr::from(2u64));
    assert!(!fits_u128(two_128));
    assert!(fits_u128(max));

    // Normal values and boundaries: 0, u128::MAX, and the last two pairs whose
    // exact sum is still u128::MAX.
    let normal = [
        ("zero", zero, zero, zero),
        ("max_plus_zero", max, zero, max),
        ("zero_plus_max", zero, max, max),
        ("max_minus_one_plus_one", max - Fr::from(1u64), Fr::from(1u64), max),
    ];
    for (label, a, b, total) in normal {
        assert!(
            assigned_satisfied(&circuit, &[total], &[a, b]),
            "in-range boundary case {label} must satisfy the real R1CS"
        );
    }

    // Exact u128 overflow: 2^127 + 2^127 = 2^128. Both summands are valid
    // u128 values and the public total is the same field element, so the
    // conservation `equal` holds; only the range check on the running sum
    // rejects this assignment.
    assert!(!assigned_satisfied(&circuit, &[two_128], &[half, half]));

    // Summand-only range violation with every running sum in range: 1 + (-1)
    // = 0. The first summand and both running sums pass the 128-bit check, so
    // removing the per-summand range would accept this assignment; the real
    // R1CS must not.
    let minus_one = -Fr::from(1u64);
    assert!(fits_u128(Fr::from(1u64)));
    assert!(!fits_u128(minus_one));
    assert_eq!(Fr::from(1u64) + minus_one, zero);
    assert!(!assigned_satisfied(
        &circuit,
        &[zero],
        &[Fr::from(1u64), minus_one]
    ));

    // Conservation-only failure: both summands and the sum are in range, but
    // the public total is one larger than the field sum.
    assert!(!assigned_satisfied(
        &circuit,
        &[max + Fr::from(1u64)],
        &[Fr::from(3u64), Fr::from(4u64)]
    ));

    // Real proof: the u128::MAX boundary is accepted, while the range-only,
    // summand-only and conservation-only witnesses are rejected by `prove`.
    let (pk, vk) = setup(&circuit, &mut rng(351)).unwrap();
    let public = inputs(&[max]);
    let witness = inputs(&[max, zero]);
    let proof = prove(&circuit, &pk, &public, &witness, &mut rng(352)).unwrap();
    assert_eq!(verify(&circuit, &vk, &proof, &public), RUSTCRYPTO_OK);

    for (label, public_value, values) in [
        ("sum range (2^127 + 2^127)", two_128, [half, half]),
        (
            "summand range (1 + -1)",
            zero,
            [Fr::from(1u64), minus_one],
        ),
        (
            "conservation only",
            max + Fr::from(1u64),
            [Fr::from(3u64), Fr::from(4u64)],
        ),
    ] {
        assert_eq!(
            prove(
                &circuit,
                &pk,
                &inputs(&[public_value]),
                &inputs(&values),
                &mut rng(353)
            ),
            Err(RUSTCRYPTO_ERR_VERIFICATION_FAILED),
            "real prove accepted the {label} negative"
        );
    }
}

/// Measured constraint count of T10: 2 Merkle32 (2 * 7584), 2 PRF (2 * 237),
/// 2 bounded_sum(2 x u128) and six `equal` bindings. The conservative builder
/// estimate is 21808; measured synthesis is 21212 (the range gadget is cheaper
/// than its conservative 768-per-range estimate).
fn t10_fixture() -> (Circuit, Vec<Fr>, Vec<Fr>) {
    t10_fixture_with_bounded_sum(true)
}

/// Same T10 statement with a switch that replaces the two 128-bit
/// `bounded_sum` operations by plain field additions. Used only to show that a
/// conservation-consistent overflow is accepted once the range checks are
/// removed, so the rejection of the real circuit is attributable to the range
/// gadget and not to a Merkle/PRF/public-total mismatch.
fn t10_fixture_with_bounded_sum(bounded: bool) -> (Circuit, Vec<Fr>, Vec<Fr>) {
    let mut circuit = Circuit::new(5, 140).unwrap();

    // Private slots: two 65-wire Merkle paths, two 3-wire PRFs, four u128
    // amounts.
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

    let input_sum = if bounded {
        circuit.bounded_sum(&[a0, a1], 128).unwrap()
    } else {
        circuit.add(a0, a1).unwrap()
    };
    let output_sum = if bounded {
        circuit.bounded_sum(&[b0, b1], 128).unwrap()
    } else {
        circuit.add(b0, b1).unwrap()
    };
    circuit
        .equal(input_sum, circuit.public(4).unwrap())
        .unwrap();
    circuit
        .equal(output_sum, circuit.public(4).unwrap())
        .unwrap();

    // Witness values in private slot order.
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

    let public = vec![root0_value, root1_value, prf0_output, prf1_output, total];

    let mut witness = Vec::with_capacity(140);
    for (leaf, siblings, bits) in [
        (leaf0_value, siblings0_values, directions0_bits),
        (leaf1_value, siblings1_values, directions1_bits),
    ] {
        witness.push(leaf);
        witness.extend_from_slice(&siblings);
        witness.extend(bits.iter().map(|bit| if *bit { fr(1) } else { fr(0) }));
    }
    witness.extend([prf0_values.0, prf0_values.1, prf0_values.2]);
    witness.extend([prf1_values.0, prf1_values.1, prf1_values.2]);
    witness.extend_from_slice(&amounts);

    (circuit, public, witness)
}

#[test]
fn t10_two_merkle_two_prf_u128_conservation_single_proof() {
    let (circuit, public, witness) = t10_fixture();
    assert_eq!(PRF_ARGC, 3);
    assert_eq!(PRF_CONSTRAINTS, 237);
    assert_eq!(circuit.estimated_constraints(), 21808);
    assert!(circuit.estimated_constraints() <= MAX_CONSTRAINTS);

    let cs = ConstraintSystem::<Fr>::new_ref();
    cs.set_mode(SynthesisMode::Setup);
    Assigned::new(&circuit, vec![], vec![])
        .generate_constraints(cs.clone())
        .unwrap();
    let actual = cs.num_constraints();
    println!("T10 actual constraints: {actual}");
    assert!(actual <= MAX_CONSTRAINTS);
    // Frozen measured value (update deliberately if synthesis changes).
    assert_eq!(actual, 21212);

    let (pk, vk) = setup(&circuit, &mut rng(701)).unwrap();
    let public_bytes = inputs(&public);
    let witness_bytes = inputs(&witness);
    let proof = prove(&circuit, &pk, &public_bytes, &witness_bytes, &mut rng(702)).unwrap();
    assert_eq!(proof.len(), PROOF_LEN);
    assert_eq!(
        verify(&circuit, &vk, &proof, &public_bytes),
        RUSTCRYPTO_OK,
        "honest T10 proof must verify"
    );

    // Root mutation (public and witness).
    let mut wrong_root = public.clone();
    wrong_root[0] += fr(1);
    assert_eq!(
        verify(&circuit, &vk, &proof, &inputs(&wrong_root)),
        RUSTCRYPTO_ERR_VERIFICATION_FAILED
    );
    assert_eq!(
        prove(
            &circuit,
            &pk,
            &inputs(&wrong_root),
            &witness_bytes,
            &mut rng(703)
        ),
        Err(RUSTCRYPTO_ERR_VERIFICATION_FAILED)
    );

    // PRF output mutation.
    let mut wrong_prf = public.clone();
    wrong_prf[2] += fr(1);
    assert_eq!(
        verify(&circuit, &vk, &proof, &inputs(&wrong_prf)),
        RUSTCRYPTO_ERR_VERIFICATION_FAILED
    );

    // Key / domain / context mutation (private-vector indices, not wire slots).
    for (label, index, delta) in [
        ("key", 131usize, 1u64),
        ("domain", 130, 1),
        ("context", 132, 1),
    ] {
        let mut mutated = witness.clone();
        mutated[index] += fr(delta);
        assert_eq!(
            prove(
                &circuit,
                &pk,
                &public_bytes,
                &inputs(&mutated),
                &mut rng(704)
            ),
            Err(RUSTCRYPTO_ERR_VERIFICATION_FAILED),
            "mutated PRF {label} must be rejected"
        );
    }

    // Amount mutation that breaks conservation.
    let mut wrong_amount = witness.clone();
    wrong_amount[136] += fr(1);
    assert_eq!(
        prove(
            &circuit,
            &pk,
            &public_bytes,
            &inputs(&wrong_amount),
            &mut rng(705)
        ),
        Err(RUSTCRYPTO_ERR_VERIFICATION_FAILED)
    );

    // u128 overflow with the original public total: each summand is < 2^128
    // but the sum is 2^128. Because the public total is still 3000, this input
    // also breaks the field conservation equality, so it is not a range-only
    // negative. T-A03 below keeps the equality consistent.
    let mut overflow = witness.clone();
    overflow[136] = Fr::from(1u128 << 127);
    overflow[137] = Fr::from(1u128 << 127);
    assert_eq!(
        prove(
            &circuit,
            &pk,
            &public_bytes,
            &inputs(&overflow),
            &mut rng(706)
        ),
        Err(RUSTCRYPTO_ERR_VERIFICATION_FAILED)
    );

    // T-A03: conservation-consistent u128 overflow. Both summands are inside
    // u128, both field sums are 2^128, and the public total is the same field
    // element. The Merkle paths and PRFs are untouched, so only the range
    // check on the two running sums can reject the real circuit.
    let half = Fr::from(1u128 << 127);
    let total_2_128 = half + half;
    let mut consistent_overflow = witness.clone();
    for slot in 136..=139 {
        consistent_overflow[slot] = half;
    }
    let mut overflow_public = public.clone();
    overflow_public[4] = total_2_128;
    assert_eq!(
        consistent_overflow[136] + consistent_overflow[137],
        overflow_public[4]
    );
    assert_eq!(
        consistent_overflow[138] + consistent_overflow[139],
        overflow_public[4]
    );

    let cs = ConstraintSystem::<Fr>::new_ref();
    Assigned::new(
        &circuit,
        overflow_public.clone(),
        consistent_overflow.clone(),
    )
    .generate_constraints(cs.clone())
    .unwrap();
    assert!(
        !cs.is_satisfied().unwrap(),
        "2^127 + 2^127 must violate the u128 sum-range constraints"
    );
    assert_eq!(
        prove(
            &circuit,
            &pk,
            &inputs(&overflow_public),
            &inputs(&consistent_overflow),
            &mut rng(708)
        ),
        Err(RUSTCRYPTO_ERR_VERIFICATION_FAILED)
    );

    // The same statement with the two `bounded_sum` operations replaced by
    // plain field additions satisfies the R1CS. Together with the rejection
    // above, this isolates the missing/failed range gadget: the conservation
    // equality, both Merkle roots and both PRF outputs are consistent.
    let (unbounded_circuit, _, _) = t10_fixture_with_bounded_sum(false);
    let cs = ConstraintSystem::<Fr>::new_ref();
    Assigned::new(
        &unbounded_circuit,
        overflow_public.clone(),
        consistent_overflow.clone(),
    )
    .generate_constraints(cs.clone())
    .unwrap();
    assert!(
        cs.is_satisfied().unwrap(),
        "the conservation-only T10 variant must accept 2^127 + 2^127"
    );

    // T-A03: per-summand range failure with every running sum in range.
    // Using 1 + (-1) = 0 keeps the first summand, both running sums and the
    // conservation equality valid; only the range check on the second summand
    // rejects.
    let minus_one = -Fr::from(1u64);
    let mut summand_range = witness.clone();
    summand_range[136] = Fr::from(1u64);
    summand_range[137] = minus_one;
    summand_range[138] = Fr::from(0u64);
    summand_range[139] = Fr::from(0u64);
    let mut summand_public = public.clone();
    summand_public[4] = Fr::from(0u64);
    assert_eq!(
        summand_range[136] + summand_range[137],
        summand_public[4]
    );
    assert_eq!(
        summand_range[138] + summand_range[139],
        summand_public[4]
    );
    assert_eq!(
        prove(
            &circuit,
            &pk,
            &inputs(&summand_public),
            &inputs(&summand_range),
            &mut rng(709)
        ),
        Err(RUSTCRYPTO_ERR_VERIFICATION_FAILED)
    );
    let cs = ConstraintSystem::<Fr>::new_ref();
    Assigned::new(&unbounded_circuit, summand_public, summand_range)
        .generate_constraints(cs.clone())
        .unwrap();
    assert!(
        cs.is_satisfied().unwrap(),
        "the no-range T10 variant must accept the in-range field sum"
    );

    // T-A03: normal boundary amounts, including 0 and u128::MAX, must satisfy
    // the real R1CS; one u128::MAX statement is also proved and verified.
    for (a0, a1, b0, b1, total) in [
        (0u128, 0u128, 0u128, 0u128, 0u128),
        (u128::MAX, 0, u128::MAX, 0, u128::MAX),
        (0, u128::MAX, 0, u128::MAX, u128::MAX),
    ] {
        let mut boundary = witness.clone();
        boundary[136] = Fr::from(a0);
        boundary[137] = Fr::from(a1);
        boundary[138] = Fr::from(b0);
        boundary[139] = Fr::from(b1);
        let mut boundary_public = public.clone();
        boundary_public[4] = Fr::from(total);
        let cs = ConstraintSystem::<Fr>::new_ref();
        Assigned::new(&circuit, boundary_public, boundary.clone())
            .generate_constraints(cs.clone())
            .unwrap();
        assert!(
            cs.is_satisfied().unwrap(),
            "u128 boundary {a0}+{a1} = {total} must satisfy the real R1CS"
        );
    }
    let mut max_boundary = witness.clone();
    max_boundary[136] = Fr::from(u128::MAX);
    max_boundary[137] = Fr::from(0u64);
    max_boundary[138] = Fr::from(u128::MAX);
    max_boundary[139] = Fr::from(0u64);
    let mut max_public = public.clone();
    max_public[4] = Fr::from(u128::MAX);
    let max_proof = prove(
        &circuit,
        &pk,
        &inputs(&max_public),
        &inputs(&max_boundary),
        &mut rng(710),
    )
    .unwrap();
    assert_eq!(
        verify(&circuit, &vk, &max_proof, &inputs(&max_public)),
        RUSTCRYPTO_OK,
        "the u128::MAX boundary proof must verify"
    );

    // T-A04: inspect the real R1CS assignment produced by `Assigned` and
    // mutate only the direction/sibling input cells. A non-boolean direction
    // (2 and p-1) must make the live booleanity constraints unsatisfied for
    // both paths; a sibling mutation must break the Merkle/root binding.
    let cs = ConstraintSystem::<Fr>::new_ref();
    Assigned::new(&circuit, public.clone(), witness.clone())
        .generate_constraints(cs.clone())
        .unwrap();
    assert!(cs.is_satisfied().unwrap(), "honest T10 R1CS must be satisfied");
    for (slot, label) in [(33usize, "path 0 direction"), (98, "path 1 direction")] {
        let original = cs.borrow().unwrap().witness_assignment[slot];
        cs.borrow_mut().unwrap().witness_assignment[slot] = Fr::from(2u64);
        assert!(
            !cs.is_satisfied().unwrap(),
            "{label} = 2 must violate the real boolean constraints"
        );
        cs.borrow_mut().unwrap().witness_assignment[slot] = -Fr::from(1u64);
        assert!(
            !cs.is_satisfied().unwrap(),
            "{label} = p-1 must violate the real boolean constraints"
        );
        cs.borrow_mut().unwrap().witness_assignment[slot] = original;
    }
    for (slot, label) in [
        (1usize, "path 0 sibling 0"),
        (32, "path 0 sibling 31"),
        (66, "path 1 sibling 0"),
        (97, "path 1 sibling 31"),
    ] {
        let original = cs.borrow().unwrap().witness_assignment[slot];
        cs.borrow_mut().unwrap().witness_assignment[slot] += Fr::from(1u64);
        assert!(
            !cs.is_satisfied().unwrap(),
            "{label} mutation must break the Merkle/root binding"
        );
        cs.borrow_mut().unwrap().witness_assignment[slot] = original;
    }
    assert!(
        cs.is_satisfied().unwrap(),
        "restoring the original T10 assignment must be satisfied again"
    );

    // Swap: public roots in the other order and swapped PRF domain/key args.
    let mut swapped_roots = public.clone();
    swapped_roots.swap(0, 1);
    assert_eq!(
        verify(&circuit, &vk, &proof, &inputs(&swapped_roots)),
        RUSTCRYPTO_ERR_VERIFICATION_FAILED
    );
    let mut swapped_args = witness.clone();
    swapped_args.swap(130, 131); // domain <-> key of PRF 0
    assert_eq!(
        prove(
            &circuit,
            &pk,
            &public_bytes,
            &inputs(&swapped_args),
            &mut rng(707)
        ),
        Err(RUSTCRYPTO_ERR_VERIFICATION_FAILED)
    );
}

/// Rust-only prepared-key cache (ADR-0120): `prepare` performs the same checked
/// `RCG16B2K` validation as `prove`, `prove_prepared` is byte-identical to
/// `prove` for the same seed and key, and a different circuit is rejected
/// before any witness work. This exercises the cache without reviving the
/// deleted revision-1 C ABI/handle.
#[test]
fn prepared_key_roundtrip_matches_prove_and_binds_circuit() {
    let circuit = poseidon_circuit();
    let left = fr(1);
    let right = fr(2);
    let public = inputs(&[native_poseidon([left, right])]);
    let private = inputs(&[left, right]);
    let (pk, vk) = setup(&circuit, &mut rng(801)).unwrap();

    let prepared = prepare(&circuit, &pk).unwrap();
    assert_eq!(prepared.prepared_circuit_digest(), circuit.digest());
    // Deterministic cache identity for identical envelope bytes.
    let again = prepare(&circuit, &pk).unwrap();
    assert_eq!(prepared.prepared_pk_digest(), again.prepared_pk_digest());
    assert_eq!(
        prepared.prepared_circuit_digest(),
        again.prepared_circuit_digest()
    );

    let canonical = prove(&circuit, &pk, &public, &private, &mut rng(802)).unwrap();
    let cached = prove_prepared(&circuit, &prepared, &public, &private, &mut rng(802)).unwrap();
    assert_eq!(canonical.len(), PROOF_LEN);
    assert_eq!(cached, canonical);
    assert_eq!(verify(&circuit, &vk, &cached, &public), RUSTCRYPTO_OK);

    // Wrong circuit: the cached key is bound to the original digest.
    let mut other = circuit.clone();
    other
        .equal(other.public(0).unwrap(), other.public(0).unwrap())
        .unwrap();
    assert_eq!(
        prove_prepared(&other, &prepared, &public, &private, &mut rng(803)),
        Err(RUSTCRYPTO_ERR_VERSION_MISMATCH)
    );

    // `prepare` reports the same fail-closed statuses as `prove`.
    let mut wrong_magic = pk.clone();
    wrong_magic[..8].copy_from_slice(b"RCG16B1K");
    assert_eq!(
        prepare(&circuit, &wrong_magic).err(),
        Some(RUSTCRYPTO_ERR_INVALID_CIRCUIT_DATA)
    );
    let mut wrong_version = pk.clone();
    wrong_version[8..12].copy_from_slice(&1u32.to_be_bytes());
    assert_eq!(
        prepare(&circuit, &wrong_version).err(),
        Some(RUSTCRYPTO_ERR_VERSION_MISMATCH)
    );
    let mut wrong_profile = pk.clone();
    wrong_profile[12..16].copy_from_slice(&2u32.to_be_bytes());
    assert_eq!(
        prepare(&circuit, &wrong_profile).err(),
        Some(RUSTCRYPTO_ERR_UNSUPPORTED_PROFILE)
    );
    let mut wrong_revision = pk.clone();
    wrong_revision[16..20].copy_from_slice(&2u32.to_be_bytes());
    assert_eq!(
        prepare(&circuit, &wrong_revision).err(),
        Some(RUSTCRYPTO_ERR_UNSUPPORTED_PROFILE)
    );
    let mut wrong_digest = pk.clone();
    wrong_digest[20] ^= 1;
    assert_eq!(
        prepare(&circuit, &wrong_digest).err(),
        Some(RUSTCRYPTO_ERR_VERSION_MISMATCH)
    );
    assert_eq!(
        prepare(&circuit, &pk[..pk.len() - 1]).err(),
        Some(RUSTCRYPTO_ERR_INVALID_CIRCUIT_DATA)
    );
}

/// The allocation-only synthesis optimization must not change the constraint
/// system. The PRF bench circuit stays at 235 actual constraints and the T10
/// composite at 21,212, exactly the frozen values. This deliberately counts
/// constraints instead of running the 30-minute T10 proving test.
#[test]
fn synthesis_allocation_keeps_prf_and_t10_constraint_counts() {
    // PRF bench circuit: constant domain + PRF + one public binding.
    let domain_value = fr(0x2222);
    let key_value = fr(0x1111);
    let context_value = fr(0x3333);
    let mut circuit = Circuit::new(1, 2).unwrap();
    let domain = circuit.constant(field_bytes(&domain_value)).unwrap();
    let key = circuit.private(0).unwrap();
    let context = circuit.private(1).unwrap();
    let digest = circuit.prf(domain, key, context).unwrap();
    circuit.equal(digest, circuit.public(0).unwrap()).unwrap();
    let output = native_prf(key_value, domain_value, context_value);
    let public = inputs(&[output]);
    let private = inputs(&[key_value, context_value]);
    assert_eq!(
        circuit_constraint_count(&circuit, &public, &private).unwrap(),
        235
    );
    assert!(235 <= MAX_CONSTRAINTS);

    // T10 composite: count-only, no setup/prove.
    let (circuit, public, witness) = t10_fixture();
    assert_eq!(circuit.estimated_constraints(), 21808);
    let actual = circuit_constraint_count(&circuit, &inputs(&public), &inputs(&witness)).unwrap();
    assert_eq!(actual, 21212);
    assert!(actual <= MAX_CONSTRAINTS);
}
