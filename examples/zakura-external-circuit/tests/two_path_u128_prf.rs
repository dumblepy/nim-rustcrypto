//! MockProver, native-reference and end-to-end tests for the combined
//! two-path Merkle32 / u128 / PRF×2 external circuit.
//!
//! The honest statement and its proof are prepared once and shared by the
//! read-only negative tests.  Witness-level negative cases use the upstream
//! `MockProver`, so they exercise the in-circuit constraints without paying for
//! a keygen/proof per case.  All values are derived from the independent native
//! `prf_native` reference; no expected output is copied from the circuit.

use std::sync::OnceLock;

use halo2_gadgets::poseidon::primitives::{ConstantLength, Domain};
use halo2_proofs::arithmetic::Field;
use halo2_proofs::dev::{CircuitGates, MockProver};
use halo2_proofs::pasta::Fp;
use halo2_proofs::pasta::group::ff::PrimeField;
use rust_crypto_ffi::zakura::ZakuraError;
use rust_crypto_ffi::zakura::circuits::merkle_root;
use rust_crypto_ffi::zakura::codec::encode_field;
use rust_crypto_ffi::zakura::external::{
    ApprovedCircuit, encode_external_instances, prepare_external, prove_external,
};
use rust_crypto_ffi::zakura::profile::FIELD_LEN;
use rust_crypto_ffi::zakura::registry;
use zakura_external_circuit::prf::{CAPACITY_TAG, prf_native};
use zakura_external_circuit::two_path_u128::WITNESS_LEN as BASE_WITNESS_LEN;
use zakura_external_circuit::two_path_u128_prf::{
    CARRY_LEN, CIRCUIT_DIGEST, CIRCUIT_ID, KEY_LEN, LIMBS, MERKLE_DEPTH, MIN_K, PRF_DOMAIN,
    PRF_DOMAIN_ASCII, POSEIDON_RATE, TwoPathU128PrfCircuit, WITNESS_LEN,
    decode_two_path_u128_prf, fp_from_u128,
};

const K: u32 = MIN_K;

const KEY0: Fp = Fp::from_raw([
    0x0123_4567_89ab_cdef,
    0xfedc_ba98_7654_3210,
    0x0f1e_2d3c_4b5a_6978,
    0x0011_2233_4455_6677,
]);

const KEY1: Fp = Fp::from_raw([
    0x8899_aabb_ccdd_eeff,
    0x1020_3040_5060_7080,
    0x90a0_b0c0_d0e0_f001,
    0x0022_4466_88aa_cc01,
]);

#[derive(Clone, Copy)]
struct Statement {
    leaves: [Fp; 2],
    siblings: [[Fp; MERKLE_DEPTH]; 2],
    directions: [[Fp; MERKLE_DEPTH]; 2],
    amounts: [u128; 4],
    fee: u128,
    carries: [[u8; LIMBS]; 2],
    keys: [Fp; 2],
    root: Fp,
    total_in: u128,
    total_out: u128,
    prf0: Fp,
    prf1: Fp,
}

fn limb(value: u128, index: usize) -> u128 {
    (value >> (16 * index)) & 0xffff
}

fn sum_carries(a: u128, b: u128) -> [u8; LIMBS] {
    let mut carry = 0u128;
    let mut out = [0u8; LIMBS];
    for (index, byte) in out.iter_mut().enumerate() {
        let t = limb(a, index) + limb(b, index) + carry;
        *byte = (t >> 16) as u8;
        carry = t >> 16;
    }
    out
}

fn sum3_carries(a: u128, b: u128, c: u128) -> [u8; LIMBS] {
    let mut carry = 0u128;
    let mut out = [0u8; LIMBS];
    for (index, byte) in out.iter_mut().enumerate() {
        let t = limb(a, index) + limb(b, index) + limb(c, index) + carry;
        *byte = (t >> 16) as u8;
        carry = t >> 16;
    }
    out
}

fn bool_directions(directions: &[Fp; MERKLE_DEPTH]) -> [bool; MERKLE_DEPTH] {
    core::array::from_fn(|level| directions[level] == Fp::ONE)
}

fn honest_statement() -> Statement {
    let leaf0 = Fp::from(11);
    let leaf1 = Fp::from(22);

    let mut siblings = [[Fp::ZERO; MERKLE_DEPTH]; 2];
    // The two leaves are siblings at level 0; levels 1..32 are shared.
    siblings[0][0] = leaf1;
    siblings[1][0] = leaf0;
    for level in 1..MERKLE_DEPTH {
        let sibling = Fp::from(1000 + level as u64);
        siblings[0][level] = sibling;
        siblings[1][level] = sibling;
    }

    let mut bool_dirs = [[false; MERKLE_DEPTH]; 2];
    bool_dirs[0][0] = false;
    bool_dirs[1][0] = true;
    for level in 1..MERKLE_DEPTH {
        let direction = level % 2 == 0;
        bool_dirs[0][level] = direction;
        bool_dirs[1][level] = direction;
    }

    let root0 = merkle_root(leaf0, &siblings[0], &bool_dirs[0]);
    let root1 = merkle_root(leaf1, &siblings[1], &bool_dirs[1]);
    assert_eq!(root0, root1, "honest statement must share one root");

    let mut directions = [[Fp::ZERO; MERKLE_DEPTH]; 2];
    for path in 0..2 {
        for level in 0..MERKLE_DEPTH {
            directions[path][level] = if bool_dirs[path][level] {
                Fp::ONE
            } else {
                Fp::ZERO
            };
        }
    }

    let amounts = [1_000u128, 2_500, 1_200, 1_800];
    let fee = 500u128;
    let total_in = amounts[0] + amounts[1];
    let total_out = amounts[2] + amounts[3];
    assert_eq!(total_in, total_out + fee);

    let keys = [KEY0, KEY1];
    let prf0 = prf_native(keys[0], PRF_DOMAIN, leaf0);
    let prf1 = prf_native(keys[1], PRF_DOMAIN, leaf1);
    assert_ne!(prf0, prf1, "independent keys/leaves must not collide");

    Statement {
        leaves: [leaf0, leaf1],
        siblings,
        directions,
        amounts,
        fee,
        carries: [
            sum_carries(amounts[0], amounts[1]),
            sum3_carries(amounts[2], amounts[3], fee),
        ],
        keys,
        root: root0,
        total_in,
        total_out,
        prf0,
        prf1,
    }
}

fn key_repr(key: Fp) -> [u8; FIELD_LEN] {
    let repr = key.to_repr();
    let mut out = [0u8; FIELD_LEN];
    out.copy_from_slice(repr.as_ref());
    out
}

fn encode_witness(statement: &Statement) -> Vec<u8> {
    let mut witness = Vec::with_capacity(WITNESS_LEN);
    for path in 0..2 {
        witness.extend_from_slice(&encode_field(statement.leaves[path]));
        for level in 0..MERKLE_DEPTH {
            witness.extend_from_slice(&encode_field(statement.siblings[path][level]));
        }
        for level in 0..MERKLE_DEPTH {
            witness.push(u8::from(statement.directions[path][level] == Fp::ONE));
        }
    }
    for amount in statement.amounts {
        witness.extend_from_slice(&amount.to_le_bytes());
    }
    for carry in statement.carries[0] {
        witness.push(carry);
    }
    for carry in statement.carries[1] {
        witness.push(carry);
    }
    for key in statement.keys {
        witness.extend_from_slice(&key_repr(key));
    }
    assert_eq!(witness.len(), WITNESS_LEN);
    witness
}

fn instances(
    root: Fp,
    total_in: u128,
    total_out: u128,
    fee: u128,
    prf0: Fp,
    prf1: Fp,
) -> Vec<u8> {
    encode_external_instances::<TwoPathU128PrfCircuit>(
        K,
        &[vec![
            root,
            fp_from_u128(total_in),
            fp_from_u128(total_out),
            fp_from_u128(fee),
            prf0,
            prf1,
        ]],
    )
    .expect("encode instances")
}

fn mock_instances(statement: &Statement) -> Vec<Vec<Fp>> {
    vec![vec![
        statement.root,
        fp_from_u128(statement.total_in),
        fp_from_u128(statement.total_out),
        fp_from_u128(statement.fee),
        statement.prf0,
        statement.prf1,
    ]]
}

fn honest_circuit() -> (Statement, TwoPathU128PrfCircuit) {
    let statement = honest_statement();
    let witness = encode_witness(&statement);
    let circuit = decode_two_path_u128_prf(&witness).expect("decode honest witness");
    (statement, circuit)
}

fn assert_mock_rejects(statement: &Statement, circuit: &TwoPathU128PrfCircuit, label: &str) {
    let prover = MockProver::run(K, circuit, mock_instances(statement)).expect("mock prover");
    assert!(
        prover.verify().is_err(),
        "{label} must not satisfy the circuit"
    );
}

struct Fixture {
    handle: u64,
    proof: Vec<u8>,
    instances: Vec<u8>,
    statement: Statement,
}

static FIXTURE: OnceLock<Fixture> = OnceLock::new();

fn fixture() -> &'static Fixture {
    FIXTURE.get_or_init(|| {
        let statement = honest_statement();
        let witness = encode_witness(&statement);
        let instance_blob = instances(
            statement.root,
            statement.total_in,
            statement.total_out,
            statement.fee,
            statement.prf0,
            statement.prf1,
        );
        let handle = prepare_external::<TwoPathU128PrfCircuit>(K).expect("prepare");
        let proof = prove_external::<TwoPathU128PrfCircuit>(handle, &witness, &instance_blob)
            .expect("prove");
        assert!(
            registry::verify(handle, &proof, &instance_blob).expect("verify"),
            "honest proof must verify"
        );
        Fixture {
            handle,
            proof,
            instances: instance_blob,
            statement,
        }
    })
}

#[test]
fn profile_is_new_and_has_six_instances() {
    let profile = TwoPathU128PrfCircuit::PROFILE;
    assert_eq!(profile.circuit_id, CIRCUIT_ID);
    assert_eq!(profile.circuit_id, 0x2_0003);
    assert!(profile.circuit_id >= 0x1_0000);
    assert_eq!(profile.circuit_version, 1);
    assert_eq!(profile.min_k, MIN_K);
    assert_eq!(profile.max_k, 15);
    assert_eq!(profile.instance_columns, &[6]);
    assert_eq!(profile.total_instance_values(), 6);
    assert_eq!(profile.witness_len, WITNESS_LEN);
    assert_eq!(WITNESS_LEN, BASE_WITNESS_LEN + 2 * KEY_LEN);
    assert_eq!(profile.circuit_digest, CIRCUIT_DIGEST);
    assert_ne!(
        CIRCUIT_DIGEST,
        zakura_external_circuit::two_path_u128::CIRCUIT_DIGEST
    );
    assert!(profile.validate_binding(K).is_ok());
    assert!(profile.validate_binding(MIN_K - 1).is_err());
}

#[test]
fn prf_domain_matches_ascii_derivation_and_is_separated() {
    let mut bytes = [0u8; FIELD_LEN];
    bytes[..PRF_DOMAIN_ASCII.len()].copy_from_slice(PRF_DOMAIN_ASCII);
    let derived = Fp::from_repr(bytes).expect("the domain is canonical");
    assert_eq!(derived, PRF_DOMAIN);
    assert_ne!(PRF_DOMAIN, CAPACITY_TAG);

    let merkle_capacity =
        <ConstantLength<2> as Domain<Fp, POSEIDON_RATE>>::initial_capacity_element();
    assert_ne!(PRF_DOMAIN, merkle_capacity);
}

#[test]
fn honest_statement_satisfies_constraints_and_matches_native_prf() {
    let (statement, circuit) = honest_circuit();
    assert_eq!(
        statement.prf0,
        prf_native(statement.keys[0], PRF_DOMAIN, statement.leaves[0])
    );
    assert_eq!(
        statement.prf1,
        prf_native(statement.keys[1], PRF_DOMAIN, statement.leaves[1])
    );
    let prover = MockProver::run(K, &circuit, mock_instances(&statement)).expect("mock prover");
    assert_eq!(prover.verify(), Ok(()));
}

#[test]
fn honest_prepare_prove_verify_roundtrip() {
    let fixture = fixture();
    assert!(
        registry::verify(fixture.handle, &fixture.proof, &fixture.instances)
            .expect("verify honest proof")
    );
}

#[test]
fn each_public_instance_mutation_is_rejected() {
    let fixture = fixture();
    let s = &fixture.statement;

    let cases = [
        (
            "root",
            instances(
                s.root + Fp::ONE,
                s.total_in,
                s.total_out,
                s.fee,
                s.prf0,
                s.prf1,
            ),
        ),
        (
            "total_in",
            instances(
                s.root,
                s.total_in + 1,
                s.total_out,
                s.fee,
                s.prf0,
                s.prf1,
            ),
        ),
        (
            "total_out",
            instances(
                s.root,
                s.total_in,
                s.total_out + 1,
                s.fee,
                s.prf0,
                s.prf1,
            ),
        ),
        (
            "fee",
            instances(
                s.root,
                s.total_in,
                s.total_out,
                s.fee + 1,
                s.prf0,
                s.prf1,
            ),
        ),
        (
            "prf0",
            instances(
                s.root,
                s.total_in,
                s.total_out,
                s.fee,
                s.prf0 + Fp::ONE,
                s.prf1,
            ),
        ),
        (
            "prf1",
            instances(
                s.root,
                s.total_in,
                s.total_out,
                s.fee,
                s.prf0,
                s.prf1 + Fp::ONE,
            ),
        ),
    ];

    for (label, wrong) in cases {
        assert!(
            !registry::verify(fixture.handle, &fixture.proof, &wrong)
                .expect("verify wrong instance"),
            "wrong {label} must not verify"
        );
    }
}

#[test]
fn wrong_key_is_rejected() {
    let (statement, _) = honest_circuit();
    let keys_start = BASE_WITNESS_LEN;

    for (index, label) in [(0usize, "key0"), (1usize, "key1")] {
        let mut witness = encode_witness(&statement);
        let changed = statement.keys[index] + Fp::ONE;
        let start = keys_start + index * KEY_LEN;
        witness[start..start + KEY_LEN].copy_from_slice(&key_repr(changed));
        let circuit = decode_two_path_u128_prf(&witness).expect("decode changed key");
        assert_mock_rejects(&statement, &circuit, label);
    }
}

#[test]
fn wrong_domain_output_is_rejected() {
    // The domain is a fixed public constant, so the observable negative case is
    // a public PRF output computed under a different domain.  The unchanged
    // witness must not satisfy the instance constraint.
    let (mut statement, circuit) = honest_circuit();
    statement.prf0 = prf_native(
        statement.keys[0],
        PRF_DOMAIN + Fp::ONE,
        statement.leaves[0],
    );
    assert_mock_rejects(&statement, &circuit, "wrong PRF domain output");
}

#[test]
fn leaf_context_mutation_is_rejected_even_with_recomputed_root_or_prf() {
    let (mut statement, _) = honest_circuit();

    // Change the leaf and recompute the PRF output, but keep the old root: the
    // Merkle path binding must fail.
    let mut witness = encode_witness(&statement);
    let new_leaf = Fp::from(999);
    witness[..FIELD_LEN].copy_from_slice(&encode_field(new_leaf));
    let mut recomputed_prf = statement;
    recomputed_prf.leaves[0] = new_leaf;
    recomputed_prf.prf0 = prf_native(recomputed_prf.keys[0], PRF_DOMAIN, new_leaf);
    let circuit = decode_two_path_u128_prf(&witness).expect("decode changed leaf");
    assert_mock_rejects(&recomputed_prf, &circuit, "changed leaf / old root");

    // Change the leaf and recompute the root, but keep the old PRF output: the
    // leaf-to-PRF context binding must fail.
    statement.leaves[0] = new_leaf;
    statement.root = merkle_root(
        new_leaf,
        &statement.siblings[0],
        &bool_directions(&statement.directions[0]),
    );
    let mut witness = encode_witness(&statement);
    witness[..FIELD_LEN].copy_from_slice(&encode_field(new_leaf));
    let circuit = decode_two_path_u128_prf(&witness).expect("decode recomputed root");
    assert_mock_rejects(&statement, &circuit, "changed leaf / old PRF context");
}

#[test]
fn merkle_sibling_and_direction_mutation_are_rejected() {
    let (statement, _) = honest_circuit();

    let mut witness = encode_witness(&statement);
    // Path 0, sibling level 1 (after the leaf and the level-0 sibling).
    let sibling1_start = FIELD_LEN + FIELD_LEN;
    witness[sibling1_start..sibling1_start + FIELD_LEN]
        .copy_from_slice(&encode_field(Fp::from(777_777)));
    let circuit = decode_two_path_u128_prf(&witness).expect("decode changed sibling");
    assert_mock_rejects(&statement, &circuit, "changed sibling");

    let mut witness = encode_witness(&statement);
    // Path 0 directions start after leaf and 32 siblings.
    let direction_start = FIELD_LEN + MERKLE_DEPTH * FIELD_LEN;
    witness[direction_start] ^= 1;
    let circuit = decode_two_path_u128_prf(&witness).expect("decode flipped direction");
    assert_mock_rejects(&statement, &circuit, "flipped direction");

    let mut witness = encode_witness(&statement);
    witness[direction_start] = 2;
    assert_eq!(
        decode_two_path_u128_prf(&witness).unwrap_err(),
        ZakuraError::InvalidWitness
    );
}

#[test]
fn amount_and_carry_mutation_are_rejected() {
    let (statement, _) = honest_circuit();

    let mut changed = statement;
    changed.amounts[0] += 1;
    let circuit =
        decode_two_path_u128_prf(&encode_witness(&changed)).expect("decode changed amount");
    assert_mock_rejects(&statement, &circuit, "changed amount");

    let mut witness = encode_witness(&statement);
    let carries_start = BASE_WITNESS_LEN - CARRY_LEN;
    witness[carries_start] = 1;
    let circuit = decode_two_path_u128_prf(&witness).expect("decode changed carry");
    assert_mock_rejects(&statement, &circuit, "changed carry");
}

#[test]
fn amount_overflow_and_underflow_are_rejected_in_circuit() {
    let (statement, _) = honest_circuit();

    let mut overflow = statement;
    overflow.amounts = [u128::MAX, 1, 0, 0];
    overflow.fee = 0;
    overflow.carries = [
        sum_carries(overflow.amounts[0], overflow.amounts[1]),
        sum3_carries(0, 0, 0),
    ];
    overflow.total_in = overflow.amounts[0].wrapping_add(overflow.amounts[1]);
    overflow.total_out = 0;
    overflow.carries[0][LIMBS - 1] = 1; // overflow carry
    let circuit = decode_two_path_u128_prf(&encode_witness(&overflow)).expect("decode overflow");
    assert_mock_rejects(&statement, &circuit, "u128 overflow");

    let mut underflow = statement;
    underflow.amounts = [0, 0, 1, 0];
    underflow.fee = 0;
    underflow.carries = [sum_carries(0, 0), sum3_carries(1, 0, 0)];
    underflow.total_in = 0;
    underflow.total_out = 1;
    let circuit =
        decode_two_path_u128_prf(&encode_witness(&underflow)).expect("decode underflow");
    assert_mock_rejects(&statement, &circuit, "u128 underflow");
}

#[test]
fn malformed_witness_lengths_and_noncanonical_keys_are_rejected() {
    let (statement, _) = honest_circuit();
    let honest = encode_witness(&statement);

    assert_eq!(
        decode_two_path_u128_prf(&honest[..WITNESS_LEN - 1]).unwrap_err(),
        ZakuraError::InvalidLength
    );
    let mut long = honest.clone();
    long.push(0);
    assert_eq!(
        decode_two_path_u128_prf(&long).unwrap_err(),
        ZakuraError::InvalidLength
    );
    assert_eq!(
        decode_two_path_u128_prf(&vec![0u8; BASE_WITNESS_LEN]).unwrap_err(),
        ZakuraError::InvalidLength
    );

    for index in 0..2 {
        let mut witness = honest.clone();
        let start = BASE_WITNESS_LEN + index * KEY_LEN;
        witness[start..start + KEY_LEN].fill(0xff);
        assert_eq!(
            decode_two_path_u128_prf(&witness).unwrap_err(),
            ZakuraError::InvalidFieldElement,
            "non-canonical key {index} must be rejected"
        );
        assert_eq!(
            TwoPathU128PrfCircuit::from_witness(&witness).unwrap_err(),
            ZakuraError::InvalidFieldElement
        );
    }
}

#[test]
fn tampered_proof_and_stale_handle_are_rejected() {
    let fixture = fixture();
    let mut tampered = fixture.proof.clone();
    let last = tampered.len() - 1;
    tampered[last] ^= 1;
    assert!(matches!(
        registry::verify(fixture.handle, &tampered, &fixture.instances),
        Ok(false) | Err(_)
    ));

    let handle = prepare_external::<TwoPathU128PrfCircuit>(K).expect("prepare stale handle");
    registry::release(handle).expect("release");
    assert_eq!(
        registry::verify(handle, &fixture.proof, &fixture.instances),
        Err(ZakuraError::InvalidHandle)
    );
    assert_eq!(
        prove_external::<TwoPathU128PrfCircuit>(
            handle,
            &encode_witness(&fixture.statement),
            &fixture.instances
        ),
        Err(ZakuraError::InvalidHandle)
    );
}

#[test]
fn records_constraint_metadata() {
    let text = CircuitGates::collect::<Fp, TwoPathU128PrfCircuit>().to_string();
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
    eprintln!(
        "TwoPathU128PrfCircuit: k={K} custom_constraints={constraints} gates={gates}"
    );
}
