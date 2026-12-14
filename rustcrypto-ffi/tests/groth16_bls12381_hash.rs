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
use ark_relations::r1cs::{ConstraintSynthesizer, ConstraintSystem, ConstraintSystemRef};
use rust_crypto_ffi::groth16_bls12381_hash::{
    MERKLE_DEPTH, PRF_ARITY, PRF_CONSTRAINTS, PROFILE, PrfKeyPolicyError, ROUND_CONSTANT_COUNT,
    cap_tag, fr_to_scalar, merkle_root32_var, native_merkle_root32, native_poseidon, native_prf,
    poseidon_hash_var, prf_key_is_acceptable, prf_keyed_sponge_var, scalar_to_fr, validate_prf_key,
};
use rust_crypto_ffi::groth16_bls12381_prover::Assigned;
use rust_crypto_ffi::groth16_circuit::{Circuit, Wire};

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

/// T-A04: real `Assigned::generate_constraints` path for the boolean direction
/// slots. The unbound circuit is used for the booleanity-only mutation so a
/// changed direction cannot also fail the public-root equality and mask which
/// constraint rejected it.
#[test]
fn t_a04_real_assigned_direction_booleanity_is_enforced() {
    let all_left = [false; MERKLE_DEPTH];
    let all_right = [true; MERKLE_DEPTH];
    let mixed: [bool; MERKLE_DEPTH] = core::array::from_fn(|i| i % 3 == 0);

    for (label, directions) in [
        ("all_left", all_left),
        ("all_right", all_right),
        ("mixed", mixed),
    ] {
        let leaf = Fr::from(7u64);
        let siblings: [Fr; MERKLE_DEPTH] = core::array::from_fn(|i| Fr::from(100 + i as u64));
        let root = native_merkle_root32(leaf, &siblings, &directions);
        let mut private = Vec::with_capacity(65);
        private.push(leaf);
        private.extend_from_slice(&siblings);
        private.extend(
            directions
                .iter()
                .map(|bit| if *bit { Fr::from(1u64) } else { Fr::from(0u64) }),
        );

        // Valid 0/1 directions satisfy the real assignment including the root
        // binding.
        let circuit = input_direction_merkle_circuit(true);
        let cs = ConstraintSystem::<Fr>::new_ref();
        Assigned::new(&circuit, vec![root], private.clone())
            .generate_constraints(cs.clone())
            .unwrap();
        assert!(
            cs.is_satisfied().unwrap(),
            "valid {label} directions must satisfy the real R1CS"
        );

        // With the root binding removed, changing direction slot 0 to 2 or p-1
        // leaves every Merkle/Poseidon equation satisfiable but must violate
        // the booleanity constraint allocated by the real `Assigned` path.
        let unbound = input_direction_merkle_circuit(false);
        let cs = ConstraintSystem::<Fr>::new_ref();
        Assigned::new(&unbound, vec![root], private.clone())
            .generate_constraints(cs.clone())
            .unwrap();
        assert!(cs.is_satisfied().unwrap());
        let original = cs.borrow().unwrap().witness_assignment[33];
        for bad in [Fr::from(2u64), -Fr::from(1u64)] {
            cs.borrow_mut().unwrap().witness_assignment[33] = bad;
            assert!(
                !cs.is_satisfied().unwrap(),
                "{label} direction slot 0 = {bad:?} must violate the real booleanity constraint"
            );
        }
        cs.borrow_mut().unwrap().witness_assignment[33] = original;
        assert!(cs.is_satisfied().unwrap());

        // Sibling and root mutations on the bound circuit.
        let cs = ConstraintSystem::<Fr>::new_ref();
        Assigned::new(&circuit, vec![root], private.clone())
            .generate_constraints(cs.clone())
            .unwrap();
        let original_sibling = cs.borrow().unwrap().witness_assignment[1];
        cs.borrow_mut().unwrap().witness_assignment[1] += Fr::from(1u64);
        assert!(
            !cs.is_satisfied().unwrap(),
            "{label} sibling mutation must break the Merkle root binding"
        );
        cs.borrow_mut().unwrap().witness_assignment[1] = original_sibling;
        let cs = ConstraintSystem::<Fr>::new_ref();
        Assigned::new(&circuit, vec![root + Fr::from(1u64)], private.clone())
            .generate_constraints(cs.clone())
            .unwrap();
        assert!(
            !cs.is_satisfied().unwrap(),
            "{label} public root mutation must break the equality binding"
        );
    }

    // Normal synthesis still rejects a non-boolean input first (assignment
    // error). This is recorded as a precondition, not as constraint-level
    // soundness evidence; the controlled assignment mutation above is the
    // actual booleanity check.
    let circuit = input_direction_merkle_circuit(true);
    let leaf = Fr::from(7u64);
    let siblings: [Fr; MERKLE_DEPTH] = core::array::from_fn(|i| Fr::from(100 + i as u64));
    let mut private = vec![leaf];
    private.extend_from_slice(&siblings);
    private.extend(core::iter::repeat(Fr::from(0u64)).take(MERKLE_DEPTH));
    private[33] = Fr::from(2u64);
    let cs = ConstraintSystem::<Fr>::new_ref();
    assert!(
        Assigned::new(&circuit, vec![leaf], private)
            .generate_constraints(cs)
            .is_err(),
        "non-boolean input direction is an assignment error before constraint checking"
    );
}

/// T-A04: a direction produced by an earlier operation goes through
/// `field_to_boolean`, which allocates a Boolean witness and binds it to the
/// field wire with `enforce_equal`. Both the booleanity and the wire binding are
/// inspected through the real `Assigned` synthesis.
#[test]
fn t_a04_computed_direction_wire_binding_is_enforced() {
    let leaf = Fr::from(7u64);
    let siblings: [Fr; MERKLE_DEPTH] = core::array::from_fn(|i| Fr::from(100 + i as u64));
    let selectors = [false; MERKLE_DEPTH];
    let root = native_merkle_root32(leaf, &siblings, &selectors);

    let mut private = Vec::with_capacity(65);
    private.push(leaf);
    private.extend_from_slice(&siblings);
    private.extend(
        selectors
            .iter()
            .map(|bit| if *bit { Fr::from(1u64) } else { Fr::from(0u64) }),
    );

    let circuit = computed_direction_merkle_circuit(true);
    let cs = ConstraintSystem::<Fr>::new_ref();
    Assigned::new(&circuit, vec![root], private.clone())
        .generate_constraints(cs.clone())
        .unwrap();
    assert!(
        cs.is_satisfied().unwrap(),
        "computed 0/1 directions must satisfy the real R1CS"
    );

    // The first 65 witness variables are the private inputs (leaf, 32
    // siblings, 32 selector-derived direction wires). `field_to_boolean`
    // allocates the 32 Boolean direction witnesses at 65..=96.
    assert!(
        cs.num_witness_variables() > 65 + 32,
        "the Boolean direction witnesses must follow the inputs"
    );

    // The selector-derived field direction wire for level 0 is input 33; the
    // Boolean lane is witness 65. Both start at 0. Changing only the field wire
    // leaves the Merkle/Poseidon path and public root untouched, so the
    // `enforce_equal(field_wire, boolean)` binding is the only relation that
    // can fail.
    let original_field = cs.borrow().unwrap().witness_assignment[33];
    assert_eq!(original_field, Fr::from(0u64));
    cs.borrow_mut().unwrap().witness_assignment[33] = Fr::from(1u64);
    assert!(
        !cs.is_satisfied().unwrap(),
        "the Boolean direction witness must be equality-bound to the field wire"
    );

    // A non-boolean field direction wire (p-1) cannot be hidden by the
    // unchanged Boolean lane: the equality binding must reject it.
    cs.borrow_mut().unwrap().witness_assignment[33] = -Fr::from(1u64);
    assert!(
        !cs.is_satisfied().unwrap(),
        "p-1 on the field direction wire must violate the field/Boolean binding"
    );
    cs.borrow_mut().unwrap().witness_assignment[33] = original_field;
    assert!(cs.is_satisfied().unwrap());
}

fn input_direction_merkle_circuit(bound: bool) -> Circuit {
    let mut circuit = Circuit::new(1, 65).unwrap();
    let leaf = circuit.private(0).unwrap();
    let siblings: Vec<Wire> = (1..33).map(|i| circuit.private(i).unwrap()).collect();
    let directions: Vec<Wire> = (33..65).map(|i| circuit.private(i).unwrap()).collect();
    let root = circuit
        .merkle_root32(leaf, &siblings, &directions)
        .unwrap();
    if bound {
        circuit.equal(root, circuit.public(0).unwrap()).unwrap();
    }
    circuit
}

fn computed_direction_merkle_circuit(bound: bool) -> Circuit {
    let mut circuit = Circuit::new(1, 65).unwrap();
    let leaf = circuit.private(0).unwrap();
    let siblings: Vec<Wire> = (1..33).map(|i| circuit.private(i).unwrap()).collect();
    let selectors: Vec<Wire> = (33..65).map(|i| circuit.private(i).unwrap()).collect();
    let mut canonical = [0u8; 32];
    canonical[31] = 1;
    let one = circuit.constant(canonical).unwrap();
    // `mul` keeps the direction as a computed field wire without materializing
    // an extra select witness, so the `field_to_boolean` Boolean witnesses are
    // allocated immediately after the 65 inputs.
    let directions: Vec<Wire> = selectors
        .into_iter()
        .map(|selector| circuit.mul(selector, one).unwrap())
        .collect();
    let root = circuit
        .merkle_root32(leaf, &siblings, &directions)
        .unwrap();
    if bound {
        circuit.equal(root, circuit.public(0).unwrap()).unwrap();
    }
    circuit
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

fn prf_gadget(
    domain: Fr,
    key: Fr,
    context: Fr,
) -> (FpVar<Fr>, ConstraintSystemRef<Fr>) {
    let cs = ConstraintSystem::<Fr>::new_ref();
    let domain = witness(cs.clone(), domain);
    let key = witness(cs.clone(), key);
    let context = witness(cs.clone(), context);
    let out = prf_keyed_sponge_var(domain, key, context).expect("PRF synthesis must succeed");
    (out, cs)
}

/// Self-generated regression vectors pinned from the native reference. They are
/// not an independent third-party KAT (Gate D remains) but freeze the exact
/// keyed-sponge construction.
fn prf_kat_cases() -> [(&'static str, Fr, Fr, Fr, &'static str); 7] {
    let minus_one = -Fr::from(1u64);
    let minus_two = -Fr::from(2u64);
    [
        (
            "zero_key_and_inputs",
            Fr::from(0u64),
            Fr::from(0u64),
            Fr::from(0u64),
            "b8c2f12ba6b6c256538388a3b76ee501cfdfb7d40c056cfb6a9f17a06005762d",
        ),
        (
            "one_key",
            Fr::from(1u64),
            Fr::from(0u64),
            Fr::from(0u64),
            "6616ff270d9c22704e5fca3af967b3f225dc57571d6c5b6681030a980e2fc85d",
        ),
        (
            "p_minus_one_key",
            minus_one,
            Fr::from(0u64),
            Fr::from(0u64),
            "efa66050077c75535ef109a85a662e2c31c8b49df7c0ca508db5c71cadc21c67",
        ),
        (
            "small_key_domain_context",
            Fr::from(1u64),
            Fr::from(2u64),
            Fr::from(3u64),
            "48905a30ddc0baee75acc73102661d18b2c6d62f44dac27206621e2ccad78550",
        ),
        (
            "negative_key_domain_context",
            minus_one,
            Fr::from(1u64),
            minus_two,
            "0ea8593ee16e209bf18d43bd9b93e26fe4c5a8e5ddde46e5692e5c4f1faf3300",
        ),
        (
            "fixed_random_looking",
            fr_from_hex_le("8f1a3c5e7294b6d80f21436587a9cbed112233445566778899aabbccddee0102"),
            fr_from_hex_le("00112233445566778899aabbccddeefffedcba98765432100f1e2d3c4b5a6902"),
            fr_from_hex_le("00112233445566778899aabbccddeefffedcba98765432100f1e2d3c4b5a6903"),
            "21b38cf0dd48a69dca7f343707f602476ae25b93355d0dd07aacc87270000a68",
        ),
        (
            "negative_capacity_tag_key",
            -cap_tag(),
            Fr::from(1u64),
            Fr::from(2u64),
            "9b8e8ddbe7d89a4017f40702af53d243f8463a4c833582c6477d688af5f50601",
        ),
    ]
}

/// T07: deterministic keyed-sponge KAT plus native/R1CS equality.
#[test]
fn prf_gadget_matches_native_kat_and_constraints() {
    assert_eq!(PRF_ARITY, 3);
    assert_eq!(PRF_CONSTRAINTS, 237);
    assert_eq!(PROFILE, "RCCIRB2/H3/Poseidon-keyed-sponge/v1");

    for (label, key, domain, context, expected) in prf_kat_cases() {
        let native = native_prf(key, domain, context);
        assert_eq!(
            hex_le_fr(&native),
            expected,
            "native PRF drifted from the pinned vector for {label}"
        );

        let (out, cs) = prf_gadget(domain, key, context);
        assert_eq!(out.value().unwrap(), native, "gadget != native for {label}");
        assert!(cs.is_satisfied().unwrap(), "gadget unsatisfied for {label}");
        assert_eq!(
            cs.num_constraints(),
            PRF_CONSTRAINTS,
            "unexpected PRF constraint count for {label}"
        );
        assert!(cs.num_constraints() <= 237);
    }
}

/// T08: domain/key/context/output mutation and unbound-digest rejection.
#[test]
fn prf_gadget_rejects_key_domain_context_and_output_mutation() {
    let key = Fr::from(1u64);
    let domain = Fr::from(2u64);
    let context = Fr::from(3u64);
    let expected_output = native_prf(key, domain, context);
    assert_ne!(expected_output, native_prf(key + Fr::from(1u64), domain, context));
    assert_ne!(expected_output, native_prf(key, domain + Fr::from(1u64), context));
    assert_ne!(expected_output, native_prf(key, domain, context + Fr::from(1u64)));

    // Each mutated argument is a constrained wire; binding the derived digest
    // to the honest public output must be unsatisfied.
    for (label, (out, cs)) in [
        ("key", prf_gadget(domain, key + Fr::from(1u64), context)),
        ("domain", prf_gadget(domain + Fr::from(1u64), key, context)),
        ("context", prf_gadget(domain, key, context + Fr::from(1u64))),
    ] {
        let expected = public_input(cs.clone(), expected_output);
        out.enforce_equal(&expected).unwrap();
        assert!(
            !cs.is_satisfied().unwrap(),
            "mutated PRF {label} must make the R1CS unsatisfied"
        );
    }

    // Output mutation: the honest gadget cannot be bound to a different digest.
    let (out, cs) = prf_gadget(domain, key, context);
    let wrong = public_input(cs.clone(), expected_output + Fr::from(1u64));
    out.enforce_equal(&wrong).unwrap();
    assert!(!cs.is_satisfied().unwrap(), "wrong output must be rejected");

    // Determinism: the same statement yields the same constrained value.
    let (again, _) = prf_gadget(domain, key, context);
    assert_eq!(again.value().unwrap(), expected_output);
}

/// The zero / `-CAP_TAG` rejection is a high-level key policy, not a circuit
/// restriction: canonical keys are accepted by the gadget.
#[test]
fn prf_key_policy_is_caller_side() {
    assert_eq!(validate_prf_key(&Fr::from(0u64)), Err(PrfKeyPolicyError::Zero));
    assert_eq!(
        validate_prf_key(&-cap_tag()),
        Err(PrfKeyPolicyError::EqualsNegativeCapacityTag)
    );
    assert!(prf_key_is_acceptable(&Fr::from(1u64)));
    assert!(!prf_key_is_acceptable(&Fr::from(0u64)));
    assert!(!prf_key_is_acceptable(&-cap_tag()));

    for key in [Fr::from(0u64), -cap_tag()] {
        let (out, cs) = prf_gadget(Fr::from(7u64), key, Fr::from(9u64));
        assert_eq!(
            out.value().unwrap(),
            native_prf(key, Fr::from(7u64), Fr::from(9u64))
        );
        assert!(cs.is_satisfied().unwrap());
        assert_eq!(cs.num_constraints(), PRF_CONSTRAINTS);
    }
}
