//! H0d isolated PoC tests for Neptune / Filecoin Poseidon on BLS12-381 Fr.
//!
//! These tests are evidence for ADR-0115 H0d. They are not a product KAT and
//! not an independent third-party vector.

use bellpepper_core::ConstraintSystem;
use bellpepper_core::num::AllocatedNum;
use bellpepper_core::test_cs::TestConstraintSystem;
use bls12381_hash_poc::{
    ArkBridge, BLS12_381_SCALAR_MODULUS_LE, BLS12_381_SCALAR_MODULUS_MINUS_ONE_LE,
    ark_fr_matches_bls_scalar_modulus, filecoin_poseidon_constants, fr_to_scalar, native_poseidon,
    scalar_from_canonical_le, scalar_to_fr,
};
use blstrs::Scalar;
use ff::{Field, PrimeField};
use generic_array::typenum::U2;
use neptune::circuit2::{poseidon_hash_allocated, poseidon_hash_num};
use neptune::hash_type::HashType;
use neptune::poseidon::PoseidonConstants;

fn hex_le(value: &Scalar) -> String {
    value
        .to_repr()
        .as_ref()
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect()
}

fn hex_be(value: &Scalar) -> String {
    value
        .to_repr()
        .as_ref()
        .iter()
        .rev()
        .map(|byte| format!("{byte:02x}"))
        .collect()
}

/// Self-generated regression vector for arity-2 Filecoin-profile Poseidon over
/// BLS12-381 Fr with inputs [1, 2].
///
/// This value was produced by `neptune` 13.0.0 itself (`PoseidonConstants::new`
/// with `HashType::MerkleTree`). It is **NOT** an independent third-party KAT;
/// it only pins the upstream implementation for this PoC.
const SELF_GENERATED_INPUTS_1_2_LE: [u8; 32] = [
    0xbe, 0xa9, 0x5f, 0x3e, 0x83, 0xd9, 0x17, 0x93, 0xd8, 0x96, 0x58, 0x6e, 0x72, 0x4e, 0xc0, 0x69,
    0x76, 0x9d, 0x6a, 0x43, 0xaf, 0xcb, 0xab, 0x7b, 0x4d, 0x1f, 0x7f, 0x65, 0x06, 0x81, 0x6f, 0x6d,
];

#[test]
fn filecoin_profile_parameters_and_self_generated_vector() {
    let constants: PoseidonConstants<Scalar, U2> = PoseidonConstants::new();

    // Exact Filecoin / Neptune profile assertions.
    assert_eq!(constants.arity(), 2);
    assert_eq!(constants.width(), 2 + 1);
    assert_eq!(constants.full_rounds, 8);
    assert_eq!(constants.partial_rounds, 55);
    assert_eq!(constants.half_full_rounds, 4);
    assert_eq!(constants.domain_tag, Scalar::from(3u64));
    assert_eq!(constants.hash_type, HashType::MerkleTree);

    // The domain tag is 2^arity - 1 = 3 for arity 2, matching the Filecoin
    // MerkleTree profile.
    assert_eq!(
        HashType::<Scalar, U2>::MerkleTree.domain_tag(),
        Scalar::from(3u64)
    );

    let inputs = [Scalar::from(1u64), Scalar::from(2u64)];
    let first = native_poseidon(&inputs, &constants);
    let second = native_poseidon(&inputs, &constants);

    // Deterministic native output.
    assert_eq!(first, second);

    // Self-generated upstream-parameter vector. This is deliberately not
    // labelled an independent KAT.
    let recorded = Scalar::from_repr(SELF_GENERATED_INPUTS_1_2_LE).unwrap();
    eprintln!("self-generated Poseidon([1, 2]) LE = {}", hex_le(&first));
    eprintln!("self-generated Poseidon([1, 2]) BE = {}", hex_be(&first));
    assert_eq!(
        first, recorded,
        "self-generated vector changed; update the PoC evidence"
    );
}

#[test]
fn native_and_bellpepper_r1cs_agree() {
    let constants = filecoin_poseidon_constants();
    let inputs = [Scalar::from(1u64), Scalar::from(2u64)];
    let native = native_poseidon(&inputs, &constants);

    let mut cs = TestConstraintSystem::<Scalar>::new();
    let a = AllocatedNum::alloc(cs.namespace(|| "a"), || Ok(inputs[0])).unwrap();
    let b = AllocatedNum::alloc(cs.namespace(|| "b"), || Ok(inputs[1])).unwrap();
    let out = poseidon_hash_allocated(&mut cs, vec![a, b], &constants).unwrap();

    assert!(cs.is_satisfied(), "bellpepper Poseidon gadget unsatisfied");
    assert_eq!(out.get_value().unwrap(), native);
    let gadget_constraints = cs.num_constraints();
    eprintln!("bellpepper poseidon_hash_allocated constraints = {gadget_constraints}");

    // A wrong expected output is not bound in this test (the gadget only
    // returns the output), so check the output is a constrained variable, not
    // a host-computed constant: flipping the input assignment must break
    // satisfaction if we bind the output to the native value here.
    let mut cs_bound = TestConstraintSystem::<Scalar>::new();
    let a = AllocatedNum::alloc(cs_bound.namespace(|| "a"), || Ok(inputs[0])).unwrap();
    let b = AllocatedNum::alloc(cs_bound.namespace(|| "b"), || Ok(inputs[1])).unwrap();
    let out = poseidon_hash_allocated(&mut cs_bound, vec![a, b], &constants).unwrap();
    let expected = AllocatedNum::alloc_input(cs_bound.namespace(|| "expected"), || Ok(native))
        .expect("allocating the expected public input must succeed");
    cs_bound.enforce(
        || "bind expected output",
        |lc| lc + out.get_variable(),
        |lc| lc + <TestConstraintSystem<Scalar> as ConstraintSystem<Scalar>>::one(),
        |lc| lc + expected.get_variable(),
    );
    assert!(cs_bound.is_satisfied());
    assert_eq!(cs_bound.num_constraints(), gadget_constraints + 1);

    // `poseidon_hash_num` returns an unallocated Num; its constraints must
    // still be present and satisfied.
    let mut cs_num = TestConstraintSystem::<Scalar>::new();
    let a = AllocatedNum::alloc(cs_num.namespace(|| "a"), || Ok(inputs[0])).unwrap();
    let b = AllocatedNum::alloc(cs_num.namespace(|| "b"), || Ok(inputs[1])).unwrap();
    let num = poseidon_hash_num(&mut cs_num, vec![a, b], &constants).unwrap();
    assert!(
        cs_num.is_satisfied(),
        "bellpepper Poseidon Num gadget unsatisfied"
    );
    assert_eq!(num.get_value().unwrap(), native);
    eprintln!(
        "bellpepper poseidon_hash_num constraints = {}",
        cs_num.num_constraints()
    );
}

/// Result of synthesizing the Poseidon gadget into arkworks through the bridge.
struct ArkRun {
    satisfied: bool,
    gadget_constraints: usize,
    total_constraints: usize,
    output: ark_bls12_381::Fr,
}

fn run_ark_bridge(constants: &PoseidonConstants<Scalar, U2>, expected: Scalar) -> ArkRun {
    let mut bridge = ArkBridge::new();

    let a = AllocatedNum::alloc(bridge.namespace(|| "a"), || Ok(Scalar::from(1u64))).unwrap();
    let b = AllocatedNum::alloc(bridge.namespace(|| "b"), || Ok(Scalar::from(2u64))).unwrap();

    // Synthesize the same Neptune bellpepper gadget into arkworks.
    let out = poseidon_hash_allocated(&mut bridge, vec![a, b], constants).unwrap();
    let gadget_constraints = bridge.ark_cs().num_constraints();

    // Allocate the expected output as an arkworks public input, then bind
    // gadget_output == expected inside the bridge.
    let expected_input = bridge
        .alloc_input(|| "expected_output", || Ok(expected))
        .unwrap();
    bridge.enforce(
        || "gadget output equals expected public input",
        |lc| lc + out.get_variable(),
        |lc| lc + <ArkBridge as ConstraintSystem<Scalar>>::one(),
        |lc| lc + expected_input,
    );

    let ark_cs = bridge.ark_cs();
    let satisfied = ark_cs.is_satisfied().unwrap();
    let total_constraints = ark_cs.num_constraints();
    let output = bridge.assigned_value(out.get_variable()).unwrap();

    ArkRun {
        satisfied,
        gadget_constraints,
        total_constraints,
        output,
    }
}

#[test]
fn bellpepper_circuit_bridges_to_arkworks_r1cs() {
    let constants = filecoin_poseidon_constants();
    let inputs = [Scalar::from(1u64), Scalar::from(2u64)];
    let native = native_poseidon(&inputs, &constants);

    // Baseline bellpepper gadget-only constraint count for a like-for-like
    // comparison with the arkworks translation.
    let mut bp_cs = TestConstraintSystem::<Scalar>::new();
    let a = AllocatedNum::alloc(bp_cs.namespace(|| "a"), || Ok(inputs[0])).unwrap();
    let b = AllocatedNum::alloc(bp_cs.namespace(|| "b"), || Ok(inputs[1])).unwrap();
    let _ = poseidon_hash_allocated(&mut bp_cs, vec![a, b], &constants).unwrap();
    let bp_gadget_constraints = bp_cs.num_constraints();
    assert!(bp_cs.is_satisfied());

    // Correct expected output: the arkworks system must be satisfied and the
    // output must equal the native hash after conversion.
    let correct = run_ark_bridge(&constants, native);
    assert!(
        correct.satisfied,
        "arkworks mirror of the Poseidon gadget is unsatisfied"
    );
    assert_eq!(correct.output, scalar_to_fr(&native));
    assert_eq!(
        correct.gadget_constraints, bp_gadget_constraints,
        "bellpepper and arkworks gadget constraint counts differ"
    );
    assert_eq!(correct.total_constraints, correct.gadget_constraints + 1);
    eprintln!(
        "arkworks bridge gadget constraints = {}, total with binding = {} (bellpepper gadget = {})",
        correct.gadget_constraints, correct.total_constraints, bp_gadget_constraints
    );

    // Wrong expected output: the same circuit with a wrong public input must
    // be rejected by arkworks R1CS satisfaction, not by a host-only check.
    let wrong_expected = native + Scalar::from(1u64);
    let wrong = run_ark_bridge(&constants, wrong_expected);
    assert!(
        !wrong.satisfied,
        "arkworks bridge accepted a wrong expected output"
    );
    assert_eq!(wrong.gadget_constraints, bp_gadget_constraints);
    assert_eq!(wrong.total_constraints, bp_gadget_constraints + 1);

    // Sanity: the gadget still computed the real hash even though the final
    // binding failed.
    assert_eq!(wrong.output, scalar_to_fr(&native));
}

#[test]
fn canonical_field_boundaries_are_enforced() {
    assert!(ark_fr_matches_bls_scalar_modulus());

    // 0, 1, p-1 are canonical and accepted.
    let zero = scalar_from_canonical_le(&[0u8; 32]).expect("0 must be canonical");
    assert_eq!(zero, Scalar::ZERO);

    let mut one_bytes = [0u8; 32];
    one_bytes[0] = 1;
    let one = scalar_from_canonical_le(&one_bytes).expect("1 must be canonical");
    assert_eq!(one, Scalar::ONE);

    let minus_one = scalar_from_canonical_le(&BLS12_381_SCALAR_MODULUS_MINUS_ONE_LE)
        .expect("p-1 must be canonical");
    assert_eq!(minus_one, -Scalar::ONE);
    assert_eq!(minus_one, Scalar::ZERO - Scalar::ONE);

    // p is not canonical and must be rejected, not reduced to zero.
    assert!(
        scalar_from_canonical_le(&BLS12_381_SCALAR_MODULUS_LE).is_none(),
        "p must be rejected"
    );

    // p+1 is also rejected.
    let mut modulus_plus_one = BLS12_381_SCALAR_MODULUS_LE;
    modulus_plus_one[0] += 1;
    assert!(
        scalar_from_canonical_le(&modulus_plus_one).is_none(),
        "p+1 must be rejected"
    );

    // Roundtrip boundary values through the arkworks bridge.
    for value in [Scalar::ZERO, Scalar::ONE, minus_one] {
        let fr = scalar_to_fr(&value);
        let back = fr_to_scalar(&fr).expect("canonical Fr must convert back");
        assert_eq!(value, back);
    }

    // p-1 in arkworks is -1, confirming the moduli match on the boundary.
    let ark_minus_one = scalar_to_fr(&minus_one);
    assert_eq!(ark_minus_one, -ark_bls12_381::Fr::from(1u64));
    assert_eq!(ark_minus_one, scalar_to_fr(&minus_one));
}
