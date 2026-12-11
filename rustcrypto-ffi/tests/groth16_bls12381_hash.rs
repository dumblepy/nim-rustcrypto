//! Integration tests for the experimental H1/H2 BLS12-381 hash gadget core.
//!
//! These tests cover the selected Neptune / Filecoin Poseidon profile
//! (BLS12-381 `Fr`, `t = 3`, `R_F = 8`, `R_P = 55`, `alpha = 5`, domain tag
//! `3`) and the fixed-depth-32 Merkle path built on top of it.
//!
//! The gadget is always compared against the independent Neptune native hash;
//! no expected value is injected into the witness. Wrong outputs, wrong inputs,
//! wrong siblings, wrong directions and wrong roots are bound with
//! `enforce_equal` and must make the R1CS unsatisfied.

#![cfg(feature = "groth16-bls12381-prover")]

use ark_bls12_381::Fr;
use ark_ff::{BigInteger, PrimeField as _};
use ark_r1cs_std::{
    R1CSVar,
    alloc::AllocVar,
    boolean::Boolean,
    eq::EqGadget,
    fields::{FieldVar, fp::FpVar},
};
use ark_relations::r1cs::{ConstraintSystem, ConstraintSystemRef};
use rust_crypto_ffi::groth16_bls12381_hash::{
    MERKLE_DEPTH, ROUND_CONSTANT_COUNT, fr_to_scalar, merkle_root32_var, native_merkle_root32,
    native_poseidon, poseidon_hash_var, scalar_to_fr,
};

// Nominal permutation cost is 8 full rounds * 3 lanes * 3 mul constraints
// (72) + 55 partial rounds * 3 (165) = 237. The first full round's lane 0 is
// the constant domain tag, which arkworks folds at synthesis time and therefore
// saves 3 constraints: 234 for witness inputs.
const POSEIDON_CONSTRAINTS: usize = 234;
const MERKLE_SELECT_CONSTRAINTS_PER_LEVEL: usize = 2;
// Each `Boolean::new_witness` direction also adds one booleanity constraint.
const MERKLE_DIRECTION_CONSTRAINTS: usize = MERKLE_DEPTH;

fn witness(cs: ConstraintSystemRef<Fr>, value: Fr) -> FpVar<Fr> {
    FpVar::new_witness(cs, || Ok(value)).expect("witness allocation must succeed")
}

fn public_input(cs: ConstraintSystemRef<Fr>, value: Fr) -> FpVar<Fr> {
    FpVar::new_input(cs, || Ok(value)).expect("public input allocation must succeed")
}

fn fr_from_hex_le(hex: &str) -> Fr {
    assert_eq!(hex.len(), 64, "canonical Fr hex must be 32 bytes");
    let mut bytes = [0u8; 32];
    for (index, byte) in bytes.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&hex[index * 2..index * 2 + 2], 16)
            .expect("test vector must be valid hex");
    }
    Fr::from_le_bytes_mod_order(&bytes)
}

fn hex_le_fr(value: &Fr) -> String {
    value
        .into_bigint()
        .to_bytes_le()
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect()
}

/// Gadget hash for a pair of field elements plus the live constraint system.
fn poseidon_gadget(left: Fr, right: Fr) -> (FpVar<Fr>, ConstraintSystemRef<Fr>) {
    let cs = ConstraintSystem::<Fr>::new_ref();
    let a = witness(cs.clone(), left);
    let b = witness(cs.clone(), right);
    let out = poseidon_hash_var(cs.clone(), [a, b]).expect("hash synthesis must succeed");
    (out, cs)
}

#[test]
fn poseidon_gadget_matches_native_neptune() {
    // Inputs and canonical LE output from the H0d independent-reference KAT
    // (`docs/engineering/h0d-independent-kat.md`).
    let minus_one = -Fr::from(1u64);
    let cases = [
        (
            "zeros",
            Fr::from(0u64),
            Fr::from(0u64),
            "d413460e7f14e58b413d1defe188d36fb761afe5c6a733db6c6f1931130bfe48",
        ),
        (
            "one_two",
            Fr::from(1u64),
            Fr::from(2u64),
            "bea95f3e83d91793d896586e724ec069769d6a43afcbab7b4d1f7f6506816f6d",
        ),
        (
            "p_minus_one_zero",
            minus_one,
            Fr::from(0u64),
            "0470012f90d18108293517b041d28065a350326d5fdc3eabde35c20d59672f55",
        ),
        (
            "random_looking_fixed",
            fr_from_hex_le("8f1a3c5e7294b6d80f21436587a9cbed112233445566778899aabbccddee0102"),
            fr_from_hex_le("00112233445566778899aabbccddeefffedcba98765432100f1e2d3c4b5a6902"),
            "fbedd3398d311f1c81870e930c1830b42f29755aa76cef1e956365f60d45af01",
        ),
    ];

    for (label, left, right, expected_hex_le) in cases {
        let native = native_poseidon([left, right]);
        assert_eq!(
            hex_le_fr(&native),
            expected_hex_le,
            "native Neptune output drifted from the H0d KAT for {label}"
        );

        let (out, cs) = poseidon_gadget(left, right);
        assert_eq!(
            out.value().expect("gadget output must have a value"),
            native,
            "gadget != native Neptune for {label}"
        );
        assert!(cs.is_satisfied().unwrap(), "gadget unsatisfied for {label}");
        assert_eq!(
            cs.num_constraints(),
            POSEIDON_CONSTRAINTS,
            "unexpected Poseidon constraint count for {label}"
        );
    }
}

#[test]
fn poseidon_gadget_rejects_wrong_output_and_wrong_input() {
    let left = Fr::from(1u64);
    let right = Fr::from(2u64);
    let native = native_poseidon([left, right]);

    // Wrong expected output: the gadget itself is correct, but the binding to
    // the wrong public value must fail.
    let (out, cs) = poseidon_gadget(left, right);
    let wrong_output = public_input(cs.clone(), native + Fr::from(1u64));
    out.enforce_equal(&wrong_output).unwrap();
    assert!(
        !cs.is_satisfied().unwrap(),
        "wrong expected output must make the R1CS unsatisfied"
    );

    // Wrong input: witness the wrong preimage, but bind the output to the
    // native hash of the intended preimage.
    let cs = ConstraintSystem::<Fr>::new_ref();
    let wrong_left = witness(cs.clone(), Fr::from(3u64));
    let wrong_right = witness(cs.clone(), right);
    let out = poseidon_hash_var(cs.clone(), [wrong_left, wrong_right]).unwrap();
    let expected = public_input(cs.clone(), native);
    out.enforce_equal(&expected).unwrap();
    assert!(
        !cs.is_satisfied().unwrap(),
        "wrong input must make the R1CS unsatisfied"
    );
}

fn merkle_fixture(directions: [bool; MERKLE_DEPTH]) -> (Fr, [Fr; MERKLE_DEPTH], Fr) {
    let leaf = Fr::from(7u64);
    let siblings = core::array::from_fn(|i| Fr::from(100 + i as u64));
    let root = native_merkle_root32(leaf, &siblings, &directions);
    (leaf, siblings, root)
}

fn merkle_gadget(
    leaf_value: Fr,
    sibling_values: &[Fr; MERKLE_DEPTH],
    directions: &[bool; MERKLE_DEPTH],
) -> (FpVar<Fr>, ConstraintSystemRef<Fr>) {
    let cs = ConstraintSystem::<Fr>::new_ref();
    let leaf = witness(cs.clone(), leaf_value);
    let siblings = core::array::from_fn(|i| witness(cs.clone(), sibling_values[i]));
    let direction_bits: [Boolean<Fr>; MERKLE_DEPTH] = core::array::from_fn(|i| {
        Boolean::new_witness(cs.clone(), || Ok(directions[i])).expect("Boolean allocation")
    });
    let root =
        merkle_root32_var(leaf, &siblings, &direction_bits).expect("Merkle synthesis must succeed");
    (root, cs)
}

#[test]
fn merkle32_gadget_matches_native_for_all_left_all_right_and_mixed() {
    let all_left = [false; MERKLE_DEPTH];
    let all_right = [true; MERKLE_DEPTH];
    let mixed: [bool; MERKLE_DEPTH] = core::array::from_fn(|i| i % 3 == 0);

    for (label, directions) in [
        ("all_left", all_left),
        ("all_right", all_right),
        ("mixed", mixed),
    ] {
        let (leaf, siblings, expected_root) = merkle_fixture(directions);
        let (root, cs) = merkle_gadget(leaf, &siblings, &directions);

        assert_eq!(
            root.value().unwrap(),
            expected_root,
            "gadget root != native root for {label}"
        );
        assert!(cs.is_satisfied().unwrap(), "Merkle gadget unsatisfied");
        assert_eq!(
            cs.num_constraints(),
            MERKLE_DEPTH * (POSEIDON_CONSTRAINTS + MERKLE_SELECT_CONSTRAINTS_PER_LEVEL)
                + MERKLE_DIRECTION_CONSTRAINTS,
            "unexpected Merkle32 constraint count for {label}"
        );
    }
}

#[test]
fn merkle32_gadget_rejects_wrong_sibling_direction_and_root() {
    let directions: [bool; MERKLE_DEPTH] = core::array::from_fn(|i| i % 2 == 0);
    let (leaf, siblings, expected_root) = merkle_fixture(directions);

    // Wrong sibling: keep the proof path but bind to the root of a different
    // sibling set.
    let mut wrong_siblings = siblings;
    wrong_siblings[17] += Fr::from(1u64);
    let wrong_sibling_root = native_merkle_root32(leaf, &wrong_siblings, &directions);
    assert_ne!(
        wrong_sibling_root, expected_root,
        "the negative test needs distinct roots"
    );
    let (root, cs) = merkle_gadget(leaf, &siblings, &directions);
    let expected = public_input(cs.clone(), wrong_sibling_root);
    root.enforce_equal(&expected).unwrap();
    assert!(
        !cs.is_satisfied().unwrap(),
        "wrong sibling must make the R1CS unsatisfied"
    );

    // Wrong direction: the gadget uses the real directions, but the expected
    // root is computed with one direction flipped.
    let mut flipped = directions;
    flipped[5] = !flipped[5];
    assert_ne!(
        native_merkle_root32(leaf, &siblings, &flipped),
        expected_root,
        "the negative test needs distinct roots"
    );
    let (root, cs) = merkle_gadget(leaf, &siblings, &directions);
    let expected = public_input(cs.clone(), native_merkle_root32(leaf, &siblings, &flipped));
    root.enforce_equal(&expected).unwrap();
    assert!(
        !cs.is_satisfied().unwrap(),
        "wrong direction must make the R1CS unsatisfied"
    );

    // Wrong root: a trivially different public root is rejected.
    let (root, cs) = merkle_gadget(leaf, &siblings, &directions);
    let expected = public_input(cs.clone(), expected_root + Fr::from(1u64));
    root.enforce_equal(&expected).unwrap();
    assert!(
        !cs.is_satisfied().unwrap(),
        "wrong root must make the R1CS unsatisfied"
    );
}

#[test]
fn non_boolean_direction_is_rejected_by_boolean_constraints() {
    // `merkle_root32_var` only accepts `Boolean<Fr>`, so a bare `FpVar` cannot
    // be supplied without an explicit conversion. `Boolean::new_witness`
    // performs the booleanity check `(1 - d) * d = 0`; this test exercises that
    // exact FpVar constraint with a non-boolean value.
    let cs = ConstraintSystem::<Fr>::new_ref();
    let bad_direction = witness(cs.clone(), Fr::from(2u64));
    let one = FpVar::constant(Fr::from(1u64));
    let zero = FpVar::zero();
    (&bad_direction * (&bad_direction - &one))
        .enforce_equal(&zero)
        .unwrap();
    assert!(
        !cs.is_satisfied().unwrap(),
        "direction value 2 must violate (1 - d) * d = 0"
    );

    // A Boolean-allocated direction is forced to 0/1; binding it to a witness
    // holding 2 must fail as well.
    let cs = ConstraintSystem::<Fr>::new_ref();
    let direction = Boolean::new_witness(cs.clone(), || Ok(false)).unwrap();
    let direction_field = FpVar::from(direction);
    let bad_value = witness(cs.clone(), Fr::from(2u64));
    direction_field.enforce_equal(&bad_value).unwrap();
    assert!(
        !cs.is_satisfied().unwrap(),
        "a Boolean direction cannot be bound to 2"
    );
}

#[test]
fn canonical_conversion_boundaries() {
    let modulus_le: [u8; 32] = Fr::MODULUS
        .to_bytes_le()
        .try_into()
        .expect("BLS12-381 Fr modulus is 32 bytes");

    // 0, 1 and p-1 roundtrip through the arkworks <-> blstrs bridge.
    for value in [Fr::from(0u64), Fr::from(1u64), -Fr::from(1u64)] {
        let scalar = fr_to_scalar(&value).expect("canonical Fr must convert to Scalar");
        assert_eq!(scalar_to_fr(&scalar), value);
    }

    // p is not canonical: the canonical decoder used by `fr_to_scalar` rejects
    // it instead of reducing it to zero.
    assert_eq!(
        Option::<blstrs::Scalar>::from(blstrs::Scalar::from_bytes_le(&modulus_le)),
        None,
        "p must be rejected by the canonical Scalar decoder"
    );

    // The profile constants are the pinned Neptune count.
    assert_eq!(ROUND_CONSTANT_COUNT, 189);
}
