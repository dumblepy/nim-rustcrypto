//! End-to-end and negative tests for the two-path Merkle32 / u128 external
//! circuit.
//!
//! The honest statement and its proof are prepared once and shared by the
//! read-only negative tests.  The amount/direction negative cases use the
//! upstream `MockProver`, so they exercise the in-circuit constraints without
//! paying for a keygen/proof per case.

use std::sync::OnceLock;

use halo2_proofs::arithmetic::Field;
use halo2_proofs::circuit::Value;
use halo2_proofs::dev::MockProver;
use halo2_proofs::pasta::Fp;
use rust_crypto_ffi::zakura::ZakuraError;
use rust_crypto_ffi::zakura::circuits::merkle_root;
use rust_crypto_ffi::zakura::codec::encode_field;
use rust_crypto_ffi::zakura::external::{
    ApprovedCircuit, encode_external_instances, prepare_external, prove_external,
};
use rust_crypto_ffi::zakura::registry;
use zakura_external_circuit::two_path_u128::{
    LIMBS, MERKLE_DEPTH, MIN_K, TwoPathU128Circuit, WITNESS_LEN, decode_two_path_u128, fp_from_u128,
};

const K: u32 = MIN_K;

struct Statement {
    leaves: [Fp; 2],
    siblings: [[Fp; MERKLE_DEPTH]; 2],
    directions: [[Fp; MERKLE_DEPTH]; 2],
    amounts: [u128; 4],
    fee: u128,
    carries: [[u8; LIMBS]; 2],
    root: Fp,
    total_in: u128,
    total_out: u128,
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

    let mut bool_directions = [[false; MERKLE_DEPTH]; 2];
    bool_directions[0][0] = false;
    bool_directions[1][0] = true;
    for level in 1..MERKLE_DEPTH {
        let direction = level % 2 == 0;
        bool_directions[0][level] = direction;
        bool_directions[1][level] = direction;
    }

    let root0 = merkle_root(leaf0, &siblings[0], &bool_directions[0]);
    let root1 = merkle_root(leaf1, &siblings[1], &bool_directions[1]);
    assert_eq!(root0, root1, "honest statement must share one root");

    let mut directions = [[Fp::ZERO; MERKLE_DEPTH]; 2];
    for path in 0..2 {
        for level in 0..MERKLE_DEPTH {
            directions[path][level] = if bool_directions[path][level] {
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
        root: root0,
        total_in,
        total_out,
    }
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
    assert_eq!(witness.len(), WITNESS_LEN);
    witness
}

fn instances(root: Fp, total_in: u128, total_out: u128, fee: u128) -> Vec<u8> {
    encode_external_instances::<TwoPathU128Circuit>(
        K,
        &[vec![
            root,
            fp_from_u128(total_in),
            fp_from_u128(total_out),
            fp_from_u128(fee),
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
    ]]
}

fn honest_circuit() -> (Statement, TwoPathU128Circuit) {
    let statement = honest_statement();
    let witness = encode_witness(&statement);
    let circuit = decode_two_path_u128(&witness).expect("decode honest witness");
    (statement, circuit)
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
        );
        let handle = prepare_external::<TwoPathU128Circuit>(K).expect("prepare");
        let proof =
            prove_external::<TwoPathU128Circuit>(handle, &witness, &instance_blob).expect("prove");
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
fn profile_is_external_and_has_four_instances() {
    let profile = TwoPathU128Circuit::PROFILE;
    assert_eq!(
        profile.circuit_id,
        zakura_external_circuit::two_path_u128::CIRCUIT_ID
    );
    assert!(profile.circuit_id >= 0x1_0000);
    assert_eq!(profile.circuit_version, 1);
    assert_eq!(profile.min_k, MIN_K);
    assert_eq!(profile.max_k, 15);
    assert_eq!(profile.instance_columns, &[4]);
    assert_eq!(profile.total_instance_values(), 4);
    assert_eq!(profile.witness_len, WITNESS_LEN);
    assert!(profile.validate_binding(K).is_ok());
    assert!(profile.validate_binding(MIN_K - 1).is_err());

    assert_eq!(
        TwoPathU128Circuit::from_witness(&vec![0u8; WITNESS_LEN - 1]).unwrap_err(),
        ZakuraError::InvalidLength
    );
    let mut noncanonical = encode_witness(&honest_statement());
    noncanonical[0] = 0xff;
    assert_eq!(
        TwoPathU128Circuit::from_witness(&noncanonical).unwrap_err(),
        ZakuraError::InvalidFieldElement
    );
}

#[test]
fn honest_statement_satisfies_constraints() {
    let (statement, circuit) = honest_circuit();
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
fn wrong_root_is_rejected() {
    let fixture = fixture();
    let statement = &fixture.statement;
    let wrong = instances(
        statement.root + Fp::ONE,
        statement.total_in,
        statement.total_out,
        statement.fee,
    );
    assert!(!registry::verify(fixture.handle, &fixture.proof, &wrong).expect("verify wrong root"));
}

#[test]
fn wrong_total_and_fee_are_rejected() {
    let fixture = fixture();
    let statement = &fixture.statement;

    let wrong_total_in = instances(
        statement.root,
        statement.total_in + 1,
        statement.total_out,
        statement.fee,
    );
    assert!(
        !registry::verify(fixture.handle, &fixture.proof, &wrong_total_in)
            .expect("verify wrong total_in")
    );

    let wrong_total_out = instances(
        statement.root,
        statement.total_in,
        statement.total_out + 1,
        statement.fee,
    );
    assert!(
        !registry::verify(fixture.handle, &fixture.proof, &wrong_total_out)
            .expect("verify wrong total_out")
    );

    let wrong_fee = instances(
        statement.root,
        statement.total_in,
        statement.total_out,
        statement.fee + 1,
    );
    assert!(
        !registry::verify(fixture.handle, &fixture.proof, &wrong_fee).expect("verify wrong fee")
    );
}

#[test]
fn amount_overflow_is_rejected_in_circuit() {
    let mut statement = honest_statement();
    statement.amounts = [u128::MAX, 1, 0, 0];
    statement.fee = 0;
    statement.carries = [
        sum_carries(statement.amounts[0], statement.amounts[1]),
        sum3_carries(0, 0, 0),
    ];
    statement.total_in = statement.amounts[0].wrapping_add(statement.amounts[1]);
    statement.total_out = 0;
    statement.carries[0][LIMBS - 1] = 1; // overflow carry

    let circuit = decode_two_path_u128(&encode_witness(&statement)).expect("decode overflow");
    let prover = MockProver::run(K, &circuit, mock_instances(&statement)).expect("mock prover");
    assert!(
        prover.verify().is_err(),
        "u128 sum overflow must not satisfy the circuit"
    );
}

#[test]
fn amount_underflow_is_rejected_in_circuit() {
    let mut statement = honest_statement();
    statement.amounts = [0, 0, 1, 0];
    statement.fee = 0;
    statement.carries = [sum_carries(0, 0), sum3_carries(1, 0, 0)];
    statement.total_in = 0;
    statement.total_out = 1;

    let circuit = decode_two_path_u128(&encode_witness(&statement)).expect("decode underflow");
    let prover = MockProver::run(K, &circuit, mock_instances(&statement)).expect("mock prover");
    assert!(
        prover.verify().is_err(),
        "out + fee above in must not satisfy the circuit"
    );
}

#[test]
fn non_boolean_direction_is_rejected() {
    let mut witness = encode_witness(&honest_statement());
    // Path 0 directions start after leaf and 32 siblings.
    let direction_start = 32 + MERKLE_DEPTH * 32;
    witness[direction_start] = 2;
    assert!(matches!(
        decode_two_path_u128(&witness),
        Err(ZakuraError::InvalidWitness)
    ));

    let (statement, circuit) = honest_circuit();
    let mut directions = statement.directions;
    directions[0][0] = Fp::from(2);
    let circuit = TwoPathU128Circuit {
        directions: Value::known(directions),
        ..circuit
    };
    let prover = MockProver::run(K, &circuit, mock_instances(&statement)).expect("mock prover");
    assert!(
        prover.verify().is_err(),
        "direction = 2 must violate the boolean gate"
    );
}

#[test]
fn tampered_proof_is_rejected() {
    let fixture = fixture();
    let mut tampered = fixture.proof.clone();
    let last = tampered.len() - 1;
    tampered[last] ^= 1;
    assert!(matches!(
        registry::verify(fixture.handle, &tampered, &fixture.instances),
        Ok(false) | Err(_)
    ));
}

#[test]
fn stale_handle_is_rejected() {
    let fixture = fixture();
    let handle = prepare_external::<TwoPathU128Circuit>(K).expect("prepare stale handle");
    registry::release(handle).expect("release");
    assert_eq!(
        registry::verify(handle, &fixture.proof, &fixture.instances),
        Err(ZakuraError::InvalidHandle)
    );
    assert_eq!(
        prove_external::<TwoPathU128Circuit>(
            handle,
            &encode_witness(&fixture.statement),
            &fixture.instances
        ),
        Err(ZakuraError::InvalidHandle)
    );
}
