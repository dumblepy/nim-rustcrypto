//! Tests for the field-native Pasta keyed-sponge PRF.
//!
//! The KATs below are **self-generated regression vectors** from the independent
//! native reference in `src/prf.rs`; they are *not* third-party KATs.  The
//! circuit is checked against that reference with the upstream `MockProver`.

use halo2_proofs::arithmetic::Field;
use halo2_proofs::dev::{CircuitGates, MockProver};
use halo2_proofs::pasta::Fp;
use halo2_proofs::pasta::group::ff::PrimeField;
use rust_crypto_ffi::zakura::codec::encode_field;
use zakura_external_circuit::prf::{
    CAPACITY_TAG, CAPACITY_TAG_ASCII, PrfCircuit, PrfKeyError, RATE, capacity_for_key, prf_native,
    prf_native_checked, validate_key,
};

/// Enough rows for the input region plus 64 Poseidon rounds.
const K: u32 = 8;

const KEY_A: Fp = Fp::from_raw([
    0x0123_4567_89ab_cdef,
    0xfedc_ba98_7654_3210,
    0x0f1e_2d3c_4b5a_6978,
    0x0011_2233_4455_6677,
]);

const DOMAIN_A: Fp = Fp::from_raw([
    0x9e37_79b9_7f4a_7c15,
    0xbf58_476d_1ce4_e5b9,
    0x94d0_49bb_1331_11eb,
    0x0000_0000_0000_0001,
]);

const CONTEXT_A: Fp = Fp::from_raw([
    0xdead_beef_cafe_babe,
    0x0000_0000_0000_0000,
    0x1111_2222_3333_4444,
    0x0000_0000_0000_0002,
]);

const DOMAIN_B: Fp = Fp::from_raw([
    0x5555_5555_5555_5555,
    0xaaaa_aaaa_aaaa_aaaa,
    0x0f0f_0f0f_0f0f_0f0f,
    0x0000_0000_0000_0003,
]);

const CONTEXT_B: Fp = Fp::from_raw([
    0x1234_5678_9abc_def0,
    0x0fed_cba9_8765_4321,
    0x0000_0000_0000_0000,
    0x0000_0000_0000_0004,
]);

/// Seven regression cases: edge keys (`0`, `1`, `p - 1`), fixed
/// random-looking values, and domain/context variations.
fn kat_cases() -> [(Fp, Fp, Fp); 7] {
    [
        (Fp::ZERO, Fp::ZERO, Fp::ZERO),
        (Fp::ONE, Fp::ZERO, Fp::ZERO),
        (-Fp::ONE, Fp::from(7), Fp::from(9)),
        (KEY_A, DOMAIN_A, CONTEXT_A),
        (KEY_A, DOMAIN_B, CONTEXT_A),
        (KEY_A, DOMAIN_A, CONTEXT_B),
        (-Fp::from(2), DOMAIN_B, CONTEXT_B),
    ]
}

/// Fixed hex regression vectors (canonical big-endian `Fp`, 32 bytes).
const KAT_EXPECTED: [&str; 7] = [
    // (0, 0, 0)
    "07bcdd4fe3336c6475454413bc89ffc9fdd4151d07bb35ed204b15196d41a678",
    // (1, 0, 0)
    "1c2451e564244a6cc1f8af8a1c590ca6fbc91dc2095552dac3e537d6c4c6ec52",
    // (p - 1, 7, 9)
    "0857f34bf5467b3b2b14b5a5143d38709e9f377f3b8a11d60704fa262c13af82",
    // (KEY_A, DOMAIN_A, CONTEXT_A)
    "19b72220ca6742c2e30534d7b23d198f8b1d8e4e68ed7bec574b59ee96d4bbf5",
    // (KEY_A, DOMAIN_B, CONTEXT_A) -- domain change
    "2bc8eb7afe1d0f157e1ded8c0f66db4d4472ffb1b28c02e779377c9ef9602cd6",
    // (KEY_A, DOMAIN_A, CONTEXT_B) -- context change
    "06966f4d90e71001023bc9ce5977e0c95a59ee75f6e9c637e614532dee85110f",
    // (p - 2, DOMAIN_B, CONTEXT_B)
    "04fc9790605f57372821fe8348b44ec97abeeaf080436f1a5d4e898efd1dec79",
];

fn hex(value: Fp) -> String {
    encode_field(value)
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect()
}

#[test]
fn capacity_tag_matches_ascii_derivation() {
    let mut bytes = [0u8; 32];
    bytes[..CAPACITY_TAG_ASCII.len()].copy_from_slice(CAPACITY_TAG_ASCII);
    let derived = Fp::from_repr(bytes).expect("the 20-byte tag is canonical");
    assert_eq!(derived, CAPACITY_TAG);
    assert_ne!(CAPACITY_TAG, Fp::ZERO);
}

#[test]
fn native_kat_matches_fixed_hex_regression_vectors() {
    for (index, ((key, domain, context), expected)) in
        kat_cases().into_iter().zip(KAT_EXPECTED).enumerate()
    {
        let output = prf_native(key, domain, context);
        assert_eq!(
            hex(output),
            expected,
            "KAT case {index} (self-generated regression vector) drifted"
        );
    }
}

#[test]
fn checked_helper_matches_native_for_valid_keys() {
    for (key, domain, context) in kat_cases().into_iter().skip(1) {
        assert_eq!(
            prf_native_checked(key, domain, context).expect("valid key"),
            prf_native(key, domain, context)
        );
    }
}

#[test]
fn key_policy_rejects_public_capacity_and_merkle_collision() {
    assert_eq!(validate_key(Fp::ZERO), Err(PrfKeyError::ZeroKey));
    assert_eq!(
        validate_key(-CAPACITY_TAG),
        Err(PrfKeyError::CapacityBecomesZero)
    );

    let merkle_capacity =
        <halo2_gadgets::poseidon::primitives::ConstantLength<2> as halo2_gadgets::poseidon::primitives::Domain<
            Fp,
            RATE,
        >>::initial_capacity_element();
    let collision_key = merkle_capacity - CAPACITY_TAG;
    assert_eq!(
        validate_key(collision_key),
        Err(PrfKeyError::MerkleDomainCapacityCollision)
    );

    assert_eq!(capacity_for_key(-CAPACITY_TAG), Fp::ZERO);
    assert_eq!(capacity_for_key(collision_key), merkle_capacity);
    assert!(validate_key(Fp::ONE).is_ok());
    assert_eq!(
        prf_native_checked(Fp::ZERO, DOMAIN_A, CONTEXT_A),
        Err(PrfKeyError::ZeroKey)
    );
}

#[test]
fn circuit_matches_native_reference() {
    for (key, domain, context) in kat_cases() {
        let expected = prf_native(key, domain, context);
        let circuit = PrfCircuit::new(key, domain, context);
        let prover = MockProver::run(K, &circuit, vec![vec![expected]]).expect("mock prover");
        assert_eq!(
            prover.verify(),
            Ok(()),
            "native/circuit mismatch for {key:?}, {domain:?}, {context:?}"
        );
    }
}

#[test]
fn wrong_key_domain_and_context_are_rejected_in_circuit() {
    let (key, domain, context) = kat_cases()[3];
    let expected = prf_native(key, domain, context);

    let wrong_key = PrfCircuit {
        key: halo2_proofs::circuit::Value::known(key + Fp::ONE),
        ..PrfCircuit::new(key, domain, context)
    };
    let prover = MockProver::run(K, &wrong_key, vec![vec![expected]]).expect("mock prover");
    assert!(prover.verify().is_err(), "wrong key must be rejected");

    let wrong_domain = PrfCircuit {
        domain: halo2_proofs::circuit::Value::known(domain + Fp::ONE),
        ..PrfCircuit::new(key, domain, context)
    };
    let prover = MockProver::run(K, &wrong_domain, vec![vec![expected]]).expect("mock prover");
    assert!(prover.verify().is_err(), "wrong domain must be rejected");

    let wrong_context = PrfCircuit {
        context: halo2_proofs::circuit::Value::known(context + Fp::ONE),
        ..PrfCircuit::new(key, domain, context)
    };
    let prover = MockProver::run(K, &wrong_context, vec![vec![expected]]).expect("mock prover");
    assert!(prover.verify().is_err(), "wrong context must be rejected");
}

#[test]
fn wrong_output_and_instance_are_rejected_in_circuit() {
    let (key, domain, context) = kat_cases()[3];
    let expected = prf_native(key, domain, context);

    let wrong_expected = PrfCircuit::with_expected(key, domain, context, expected + Fp::ONE);
    let prover =
        MockProver::run(K, &wrong_expected, vec![vec![expected + Fp::ONE]]).expect("mock prover");
    assert!(
        prover.verify().is_err(),
        "wrong expected/variant output must be rejected"
    );

    let circuit = PrfCircuit::new(key, domain, context);
    let prover = MockProver::run(K, &circuit, vec![vec![expected + Fp::ONE]]).expect("mock prover");
    assert!(
        prover.verify().is_err(),
        "wrong public instance must be rejected"
    );
}

#[test]
fn records_constraint_metadata() {
    let text = CircuitGates::collect::<Fp, PrfCircuit>().to_string();
    let parse = |prefix: &str| {
        text.lines()
            .find_map(|line| line.strip_prefix(prefix))
            .and_then(|value| value.trim().parse::<usize>().ok())
            .unwrap_or(0)
    };
    let constraints = parse("Total custom constraint polynomials: ");
    let gates = parse("Total gates: ");
    assert!(constraints > 0, "constraint metadata must be populated");
    assert!(gates > 0, "gate metadata must be populated");
    eprintln!("PrfCircuit: k={K} custom_constraints={constraints} gates={gates}");
}

/// Regenerates the fixed regression vectors.  Run with:
/// `cargo test --locked --test prf -- --ignored --nocapture dump_native_kat`
#[test]
#[ignore = "manual helper to regenerate the self-generated regression vectors"]
fn dump_native_kat() {
    for (key, domain, context) in kat_cases() {
        eprintln!("{}", hex(prf_native(key, domain, context)));
    }
}
