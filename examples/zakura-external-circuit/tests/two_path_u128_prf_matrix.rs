//! R04 real-proof matrix for the P2 `TwoPathU128PrfCircuit`.
//!
//! This suite complements `tests/two_path_u128_prf.rs` (R03). The R03 file
//! checks most witness negatives with `MockProver`; this file deliberately
//! drives every negative statement through the real
//! `prepare_external` / `prove_external` / `registry::verify` path, so each
//! rejection is evidence from a real keygen/setup/prove/verify run rather than
//! a mock-only check.
//!
//! One deterministic honest proof is shared by the read-only negative cases.
//! Native PRF outputs are recomputed with the independent `prf_native` reference
//! and are the only source of the expected `prf0`/`prf1` instances.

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
use rust_crypto_ffi::zakura::registry::{self, DigestKind};
use zakura_external_circuit::prf::{CAPACITY_TAG, prf_native};
use zakura_external_circuit::two_path_u128::{TwoPathU128Circuit, WITNESS_LEN as BASE_WITNESS_LEN};
use zakura_external_circuit::two_path_u128_prf::{
    CARRY_LEN, CIRCUIT_DIGEST, CIRCUIT_ID, KEY_LEN, LIMBS, MERKLE_DEPTH, MIN_K, PRF_DOMAIN,
    TwoPathU128PrfCircuit, WITNESS_LEN, decode_two_path_u128_prf, fp_from_u128,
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

fn instances(statement: &Statement) -> Vec<u8> {
    instances_at(K, statement)
}

fn instances_at(k: u32, statement: &Statement) -> Vec<u8> {
    encode_external_instances::<TwoPathU128PrfCircuit>(
        k,
        &[vec![
            statement.root,
            fp_from_u128(statement.total_in),
            fp_from_u128(statement.total_out),
            fp_from_u128(statement.fee),
            statement.prf0,
            statement.prf1,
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

fn circuit_for(statement: &Statement) -> TwoPathU128PrfCircuit {
    TwoPathU128PrfCircuit::new(
        statement.leaves,
        statement.siblings,
        statement.directions,
        statement.amounts,
        statement.carries,
        statement.keys,
    )
}

fn mock_failure(circuit: &TwoPathU128PrfCircuit, instances: Vec<Vec<Fp>>) -> (String, usize) {
    let prover = MockProver::run(K, circuit, instances).expect("mock prover");
    let failures = prover
        .verify()
        .expect_err("statement must not satisfy");
    (format!("{failures:?}"), failures.len())
}

struct Fixture {
    handle: u64,
    proof: Vec<u8>,
    instances: Vec<u8>,
    witness: Vec<u8>,
    statement: Statement,
}

static FIXTURE: OnceLock<Fixture> = OnceLock::new();

fn fixture() -> &'static Fixture {
    FIXTURE.get_or_init(|| {
        let statement = honest_statement();
        let witness = encode_witness(&statement);
        let instance_blob = instances(&statement);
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
            witness,
            statement,
        }
    })
}

/// Builds a statement with a changed leaf 0 that keeps a single shared root by
/// updating the level-0 sibling of path 1. `recompute_prf` selects whether the
/// old or the new PRF context output is used.
fn change_leaf0(statement: &Statement, new_leaf: Fp, recompute_prf: bool) -> Statement {
    let mut changed = *statement;
    changed.leaves[0] = new_leaf;
    changed.siblings[1][0] = new_leaf;
    changed.root = merkle_root(
        changed.leaves[0],
        &changed.siblings[0],
        &bool_directions(&changed.directions[0]),
    );
    assert_eq!(
        changed.root,
        merkle_root(
            changed.leaves[1],
            &changed.siblings[1],
            &bool_directions(&changed.directions[1]),
        ),
        "changed leaf must still reach the same public root"
    );
    if recompute_prf {
        changed.prf0 = prf_native(changed.keys[0], PRF_DOMAIN, new_leaf);
    }
    changed
}

fn constraint_metadata() -> (usize, usize) {
    let text = CircuitGates::collect::<Fp, TwoPathU128PrfCircuit>().to_string();
    let parse = |prefix: &str| {
        text.lines()
            .find_map(|line| line.strip_prefix(prefix))
            .and_then(|value| value.trim().parse::<usize>().ok())
            .unwrap_or(0)
    };
    (
        parse("Total custom constraint polynomials: "),
        parse("Total gates: "),
    )
}

/// Drives one negative statement through the real prover and verifier.
///
/// halo2 `create_proof` may still emit a proof for an unsatisfied witness; the
/// real verifier is therefore the second half of the rejection. Either a
/// proving error or `Ok(false)` from `registry::verify` is required.
fn assert_real_rejection(handle: u64, witness: &[u8], instances: &[u8], label: &str) {
    match prove_external::<TwoPathU128PrfCircuit>(handle, witness, instances) {
        Err(_) => {}
        Ok(proof) => {
            let accepted = registry::verify(handle, &proof, instances)
                .unwrap_or_else(|error| panic!("{label}: verify errored: {error:?}"));
            assert!(
                !accepted,
                "{label}: an invalid statement was accepted by real verification"
            );
        }
    }
}

#[test]
fn honest_real_setup_prove_verify_and_native_equality() {
    let fixture = fixture();
    registry::validate_proof(&fixture.proof).expect("canonical proof envelope");
    assert!(
        registry::verify(fixture.handle, &fixture.proof, &fixture.instances)
            .expect("honest verify")
    );

    let vk_digest =
        registry::digest_for_handle(fixture.handle, DigestKind::VerifyingKey).expect("vk digest");
    assert!(
        registry::verify_pinned(
            fixture.handle,
            &vk_digest,
            &fixture.proof,
            &fixture.instances
        )
        .expect("pinned verify")
    );
    registry::validate_vk_pinned(fixture.handle, &vk_digest).expect("vk pin");

    // The public PRF outputs are the independent native reference and the real
    // proof verifies against them, so the in-circuit output equals native.
    assert_eq!(
        fixture.statement.prf0,
        prf_native(
            fixture.statement.keys[0],
            PRF_DOMAIN,
            fixture.statement.leaves[0]
        )
    );
    assert_eq!(
        fixture.statement.prf1,
        prf_native(
            fixture.statement.keys[1],
            PRF_DOMAIN,
            fixture.statement.leaves[1]
        )
    );
    assert_ne!(fixture.statement.prf0, fixture.statement.prf1);

    let profile = TwoPathU128PrfCircuit::PROFILE;
    let (constraints, gates) = constraint_metadata();
    assert_eq!(K, 14);
    assert_eq!(profile.circuit_id, CIRCUIT_ID);
    assert_eq!(profile.circuit_id, 0x2_0003);
    assert_eq!(profile.circuit_version, 1);
    assert_eq!(profile.total_instance_values(), 6);
    assert_eq!(WITNESS_LEN, 2320);
    assert_eq!(WITNESS_LEN, BASE_WITNESS_LEN + 2 * KEY_LEN);
    assert_eq!(CARRY_LEN, 2 * LIMBS);
    assert!(constraints > 0);
    assert!(gates > 0);
    assert_eq!(CIRCUIT_DIGEST, [0x9e; 32]);

    eprintln!(
        "P2 matrix honest: k={K} proof_bytes={} public_bytes={} public_values={} \
         witness_bytes={WITNESS_LEN} custom_constraints={constraints} gates={gates} \
         circuit_id=0x{:x} circuit_digest={:02x?}",
        fixture.proof.len(),
        fixture.instances.len(),
        profile.total_instance_values(),
        profile.circuit_id,
        CIRCUIT_DIGEST
    );
}

#[test]
fn every_public_instance_mutation_is_rejected_by_real_verification() {
    let fixture = fixture();
    let s = &fixture.statement;

    let mutations = [
        (
            "root",
            Statement {
                root: s.root + Fp::ONE,
                ..*s
            },
        ),
        (
            "total_in",
            Statement {
                total_in: s.total_in + 1,
                ..*s
            },
        ),
        (
            "total_out",
            Statement {
                total_out: s.total_out + 1,
                ..*s
            },
        ),
        (
            "fee",
            Statement {
                fee: s.fee + 1,
                ..*s
            },
        ),
        (
            "prf0",
            Statement {
                prf0: s.prf0 + Fp::ONE,
                ..*s
            },
        ),
        (
            "prf1",
            Statement {
                prf1: s.prf1 + Fp::ONE,
                ..*s
            },
        ),
    ];
    for (label, statement) in mutations {
        let wrong = instances(&statement);
        assert!(
            !registry::verify(fixture.handle, &fixture.proof, &wrong).expect("verify wrong"),
            "wrong {label} must not verify"
        );
    }

    // Swapping the two PRF outputs must not verify either.
    let swapped = Statement {
        prf0: s.prf1,
        prf1: s.prf0,
        ..*s
    };
    assert!(
        !registry::verify(fixture.handle, &fixture.proof, &instances(&swapped))
            .expect("verify swapped prf")
    );

    // Wrong public bytes: truncation and an extra byte are structural errors.
    assert!(
        registry::verify(
            fixture.handle,
            &fixture.proof,
            &fixture.instances[..fixture.instances.len() - 1]
        )
        .is_err()
    );
    let mut long = fixture.instances.clone();
    long.push(0);
    assert!(registry::verify(fixture.handle, &fixture.proof, &long).is_err());
}

#[test]
fn wrong_key_and_noncanonical_key_are_rejected_by_real_proving() {
    let fixture = fixture();

    for (index, label) in [(0usize, "key0"), (1usize, "key1")] {
        let mut witness = fixture.witness.clone();
        let changed = fixture.statement.keys[index] + Fp::ONE;
        let start = BASE_WITNESS_LEN + index * KEY_LEN;
        witness[start..start + KEY_LEN].copy_from_slice(&key_repr(changed));
        assert_real_rejection(
            fixture.handle,
            &witness,
            &fixture.instances,
            &format!("{label} mutation"),
        );
    }

    // Non-canonical key bytes are rejected by the witness decoder before the
    // prover is invoked.
    for index in 0..2 {
        let mut witness = fixture.witness.clone();
        let start = BASE_WITNESS_LEN + index * KEY_LEN;
        witness[start..start + KEY_LEN].fill(0xff);
        assert_eq!(
            prove_external::<TwoPathU128PrfCircuit>(fixture.handle, &witness, &fixture.instances),
            Err(ZakuraError::InvalidFieldElement)
        );
        assert_eq!(
            decode_two_path_u128_prf(&witness).unwrap_err(),
            ZakuraError::InvalidFieldElement
        );
    }
}

#[test]
fn wrong_domain_and_context_mutations_are_rejected_by_real_proving() {
    let fixture = fixture();
    let s = &fixture.statement;

    // The domain is a fixed public constant. The observable negative case is a
    // public PRF output produced under a different domain: the unchanged
    // witness must not satisfy the real instance.
    let wrong_domain = Statement {
        prf0: prf_native(s.keys[0], PRF_DOMAIN + Fp::ONE, s.leaves[0]),
        ..*s
    };
    assert!(
        !registry::verify(fixture.handle, &fixture.proof, &instances(&wrong_domain))
            .expect("verify wrong-domain prf")
    );

    // Leaf 0 changed and the shared root recomputed, but the old PRF output is
    // kept: the in-circuit leaf/context binding must reject it.
    let stale_prf = change_leaf0(s, Fp::from(999), false);
    let stale_prf_witness = encode_witness(&stale_prf);
    assert_real_rejection(
        fixture.handle,
        &stale_prf_witness,
        &instances(&stale_prf),
        "changed leaf with a stale PRF context",
    );

    // Leaf 0 changed and the PRF recomputed, but the old public root is kept:
    // the Merkle path binding must reject it.
    let new_prf_old_root = Statement {
        root: s.root,
        ..change_leaf0(s, Fp::from(999), true)
    };
    let new_prf_witness = encode_witness(&change_leaf0(s, Fp::from(999), true));
    assert_real_rejection(
        fixture.handle,
        &new_prf_witness,
        &instances(&new_prf_old_root),
        "changed leaf with an old public root",
    );

    // Swap the two leaves without updating the paths.
    let mut witness = fixture.witness.clone();
    let leaf0 = fixture.witness[..FIELD_LEN].to_vec();
    let leaf1_start = FIELD_LEN + MERKLE_DEPTH * FIELD_LEN + MERKLE_DEPTH;
    let leaf1 = fixture.witness[leaf1_start..leaf1_start + FIELD_LEN].to_vec();
    witness[..FIELD_LEN].copy_from_slice(&leaf1);
    witness[leaf1_start..leaf1_start + FIELD_LEN].copy_from_slice(&leaf0);
    assert_real_rejection(
        fixture.handle,
        &witness,
        &fixture.instances,
        "swapped leaves",
    );
}

#[test]
fn merkle_amount_carry_overflow_and_underflow_are_rejected_by_real_proving() {
    let fixture = fixture();
    let s = &fixture.statement;

    // Path 0, sibling level 1 (after the leaf and level-0 sibling).
    let mut witness = fixture.witness.clone();
    let sibling1_start = FIELD_LEN + FIELD_LEN;
    witness[sibling1_start..sibling1_start + FIELD_LEN]
        .copy_from_slice(&encode_field(Fp::from(777_777)));
    assert_real_rejection(
        fixture.handle,
        &witness,
        &fixture.instances,
        "changed sibling",
    );

    // Path 0 direction flip (and a non-boolean direction byte).
    let direction_start = FIELD_LEN + MERKLE_DEPTH * FIELD_LEN;
    let mut witness = fixture.witness.clone();
    witness[direction_start] ^= 1;
    assert_real_rejection(
        fixture.handle,
        &witness,
        &fixture.instances,
        "flipped direction",
    );
    let mut malformed = fixture.witness.clone();
    malformed[direction_start] = 2;
    assert_eq!(
        prove_external::<TwoPathU128PrfCircuit>(fixture.handle, &malformed, &fixture.instances),
        Err(ZakuraError::InvalidWitness)
    );

    // Amount and carry mutations.
    let mut witness = fixture.witness.clone();
    let amounts_start = 2 * (FIELD_LEN + MERKLE_DEPTH * FIELD_LEN + MERKLE_DEPTH);
    let mut amount = u128::from_le_bytes(
        witness[amounts_start..amounts_start + 16]
            .try_into()
            .unwrap(),
    );
    amount += 1;
    witness[amounts_start..amounts_start + 16].copy_from_slice(&amount.to_le_bytes());
    assert_real_rejection(
        fixture.handle,
        &witness,
        &fixture.instances,
        "changed amount",
    );

    let mut witness = fixture.witness.clone();
    let carries_start = BASE_WITNESS_LEN - CARRY_LEN;
    witness[carries_start] ^= 1;
    assert_real_rejection(
        fixture.handle,
        &witness,
        &fixture.instances,
        "changed carry",
    );

    // u128 overflow: `in0 + in1` needs a 9th limb. The instances match the
    // wrapping total and the leaves/keys are unchanged, so only the final carry
    // can reject this statement.
    let overflow = Statement {
        amounts: [u128::MAX, 1, 0, 0],
        fee: 0,
        carries: [sum_carries(u128::MAX, 1), sum3_carries(0, 0, 0)],
        total_in: 0,
        total_out: 0,
        ..*s
    };
    assert_eq!(overflow.carries[0][LIMBS - 1], 1);
    assert_real_rejection(
        fixture.handle,
        &encode_witness(&overflow),
        &instances(&overflow),
        "u128 overflow",
    );

    // u128 underflow: `total_out + fee` cannot equal `total_in`.
    let underflow = Statement {
        amounts: [0, 0, 1, 0],
        fee: 0,
        carries: [sum_carries(0, 0), sum3_carries(1, 0, 0)],
        total_in: 0,
        total_out: 1,
        ..*s
    };
    assert_real_rejection(
        fixture.handle,
        &encode_witness(&underflow),
        &instances(&underflow),
        "u128 underflow",
    );
}

#[test]
fn tampered_proof_wrong_vk_handle_and_descriptor_are_rejected() {
    let fixture = fixture();

    for position in [fixture.proof.len() - 1, fixture.proof.len() / 2, 10] {
        let mut tampered = fixture.proof.clone();
        tampered[position] ^= 1;
        assert!(
            matches!(
                registry::verify(fixture.handle, &tampered, &fixture.instances),
                Ok(false) | Err(_)
            ),
            "tampered proof byte {position} was accepted"
        );
    }

    // Wrong pinned VK digest.
    let vk_digest =
        registry::digest_for_handle(fixture.handle, DigestKind::VerifyingKey).expect("vk digest");
    let mut wrong_digest = vk_digest;
    wrong_digest[0] ^= 1;
    assert_eq!(
        registry::verify_pinned(
            fixture.handle,
            &wrong_digest,
            &fixture.proof,
            &fixture.instances
        ),
        Err(ZakuraError::VerifyingKeyMismatch)
    );

    // A handle prepared for a different external circuit must not be usable.
    let other_handle = prepare_external::<TwoPathU128Circuit>(K).expect("other circuit");
    assert_eq!(
        registry::verify(other_handle, &fixture.proof, &fixture.instances),
        Err(ZakuraError::VersionMismatch)
    );
    assert_eq!(
        prove_external::<TwoPathU128PrfCircuit>(other_handle, &fixture.witness, &fixture.instances),
        Err(ZakuraError::VersionMismatch)
    );
    registry::release(other_handle).expect("release other");
    assert_eq!(
        registry::verify(other_handle, &fixture.proof, &fixture.instances),
        Err(ZakuraError::InvalidHandle)
    );

    // A released handle is stale for both prove and verify.
    let stale = prepare_external::<TwoPathU128PrfCircuit>(K).expect("stale handle");
    registry::release(stale).expect("release stale");
    assert_eq!(
        registry::verify(stale, &fixture.proof, &fixture.instances),
        Err(ZakuraError::InvalidHandle)
    );
    assert_eq!(
        prove_external::<TwoPathU128PrfCircuit>(stale, &fixture.witness, &fixture.instances),
        Err(ZakuraError::InvalidHandle)
    );

    // Wrong `k` and wrong circuit id in the instance envelope.
    assert_eq!(
        registry::verify(
            fixture.handle,
            &fixture.proof,
            &instances_at(K + 1, &fixture.statement)
        ),
        Err(ZakuraError::VersionMismatch)
    );
    let other_circuit_instances = encode_external_instances::<TwoPathU128Circuit>(
        K,
        &[vec![
            fixture.statement.root,
            fp_from_u128(fixture.statement.total_in),
            fp_from_u128(fixture.statement.total_out),
            fp_from_u128(fixture.statement.fee),
        ]],
    )
    .expect("other circuit instances");
    assert_eq!(
        registry::verify(fixture.handle, &fixture.proof, &other_circuit_instances),
        Err(ZakuraError::VersionMismatch)
    );
}

/// T-A06: a wrong public instance must be rejected when the honest witness is
/// fed to the *prover*, not only when a fixed proof is verified against a
/// different instance. `create_proof` may emit a proof for an unsatisfied
/// statement, so `Err` or `Ok(false)` from real verification is required.
/// Removing either `constrain_instance(root*)` or `constrain_instance(prf0)`
/// makes the corresponding case prove and verify successfully.
#[test]
fn t_a06_wrong_instance_is_rejected_by_real_proving() {
    let fixture = fixture();
    let s = &fixture.statement;

    let wrong_root = Statement {
        root: s.root + Fp::ONE,
        ..*s
    };
    assert_real_rejection(
        fixture.handle,
        &fixture.witness,
        &instances(&wrong_root),
        "honest witness with a wrong root instance",
    );

    let wrong_prf0 = Statement {
        prf0: s.prf0 + Fp::ONE,
        ..*s
    };
    assert_real_rejection(
        fixture.handle,
        &fixture.witness,
        &instances(&wrong_prf0),
        "honest witness with a wrong prf0 instance",
    );
}

/// T-A04: the decoder rejects non-boolean direction bytes, so this test
/// constructs `TwoPathU128PrfCircuit::new` directly (bypassing the decoder) and
/// checks the real Merkle gate. The fixture makes the level-0 sibling equal to
/// the current leaf for both paths, so a direction of `2` / `p-1` leaves the
/// left/right select equations and the shared root consistent and only the
/// boolean gate can reject it.
#[test]
fn t_a04_non_boolean_direction_is_rejected_by_the_real_merkle_gate() {
    let statement = direction_isolated_statement();
    let prover = MockProver::run(
        K,
        &circuit_for(&statement),
        mock_instances(&statement),
    )
    .expect("honest mock prover");
    assert_eq!(prover.verify(), Ok(()), "honest 0/1 directions must pass");

    for (path, level) in [(0usize, 0usize), (1, 0)] {
        for bad in [Fp::from(2u64), -Fp::ONE] {
            let mut changed = statement;
            changed.directions[path][level] = bad;
            let prover = MockProver::run(
                K,
                &circuit_for(&changed),
                mock_instances(&changed),
            )
            .expect("mock prover");
            let failures = prover.verify().expect_err("non-boolean direction must fail");
            assert_eq!(
                failures.len(),
                1,
                "path {path} level {level} direction {bad:?} must violate only the boolean gate: {failures:?}"
            );
            assert!(
                format!("{failures:?}").contains("two-path merkle ordered pair"),
                "path {path} level {level} direction {bad:?} was not rejected by the real Merkle gate: {failures:?}"
            );
        }
    }

    // The typed witness decoder still rejects a raw non-boolean byte before
    // synthesis; that remains a separate fail-closed layer.
    let mut witness = encode_witness(&statement);
    let direction_start = FIELD_LEN + MERKLE_DEPTH * FIELD_LEN;
    witness[direction_start] = 2;
    assert_eq!(
        decode_two_path_u128_prf(&witness).unwrap_err(),
        ZakuraError::InvalidWitness
    );
}

fn direction_isolated_statement() -> Statement {
    let mut statement = honest_statement();
    let leaf = Fp::from(11u64);
    statement.leaves = [leaf, leaf];
    statement.siblings[0][0] = leaf;
    statement.siblings[1][0] = leaf;
    statement.root = merkle_root(
        statement.leaves[0],
        &statement.siblings[0],
        &bool_directions(&statement.directions[0]),
    );
    assert_eq!(
        statement.root,
        merkle_root(
            statement.leaves[1],
            &statement.siblings[1],
            &bool_directions(&statement.directions[1]),
        ),
        "the isolated direction fixture must still share one root"
    );
    statement.prf0 = prf_native(statement.keys[0], PRF_DOMAIN, statement.leaves[0]);
    statement.prf1 = prf_native(statement.keys[1], PRF_DOMAIN, statement.leaves[1]);
    statement
}

/// T-A03: isolate the P2 final carry, conservation and u128 amount-binding
/// cells with `MockProver`. The wrapping fixture keeps leaves, siblings, keys
/// and PRF instances unchanged, so none of these negatives can be attributed to
/// a Merkle or PRF mismatch.
#[test]
fn t_a03_wrapping_carry_conservation_and_fee_range_are_independent() {
    let statement = honest_statement();
    let prover = MockProver::run(
        K,
        &circuit_for(&statement),
        mock_instances(&statement),
    )
    .expect("honest mock prover");
    assert_eq!(prover.verify(), Ok(()), "honest statement must pass");

    // Normal u128 boundaries: zero and u128::MAX (both operand orders).
    for (amounts, total) in [
        ([0u128, 0, 0, 0], 0u128),
        ([u128::MAX, 0, u128::MAX, 0], u128::MAX),
        ([0, u128::MAX, 0, u128::MAX], u128::MAX),
    ] {
        let boundary = Statement {
            amounts,
            fee: 0,
            carries: [
                sum_carries(amounts[0], amounts[1]),
                sum3_carries(amounts[2], amounts[3], 0),
            ],
            total_in: total,
            total_out: total,
            ..statement
        };
        let prover = MockProver::run(
            K,
            &circuit_for(&boundary),
            mock_instances(&boundary),
        )
        .expect("boundary mock prover");
        assert_eq!(
            prover.verify(),
            Ok(()),
            "u128 boundary {amounts:?} must satisfy the P2 circuit"
        );
    }

    // Exact u128 overflow of `in0 + in1`: all limb equations and the wrapping
    // result are consistent with the public totals; only the final carry is
    // non-zero.
    let overflow = Statement {
        amounts: [u128::MAX, 1, 0, 0],
        fee: 0,
        carries: [sum_carries(u128::MAX, 1), sum3_carries(0, 0, 0)],
        total_in: 0,
        total_out: 0,
        ..statement
    };
    assert_eq!(overflow.carries[0][LIMBS - 1], 1);
    let (failure, count) = mock_failure(&circuit_for(&overflow), mock_instances(&overflow));
    assert_eq!(
        count, 1,
        "the wrapping fixture must violate only the final-carry gate: {failure}"
    );
    assert!(
        failure.contains("final carries vanish"),
        "the wrapping fixture must be rejected by the final-carry gate: {failure}"
    );

    // Conservation only: the in/out results differ while both carry chains and
    // the public total bindings are internally consistent.
    let underflow = Statement {
        amounts: [0, 0, 1, 0],
        fee: 0,
        carries: [sum_carries(0, 0), sum3_carries(1, 0, 0)],
        total_in: 0,
        total_out: 1,
        ..statement
    };
    let (failure, count) = mock_failure(&circuit_for(&underflow), mock_instances(&underflow));
    assert_eq!(
        count, 1,
        "the underflow fixture must violate only the conservation gate: {failure}"
    );
    assert!(
        failure.contains("value conservation limbs"),
        "the underflow fixture must be rejected by the conservation gate: {failure}"
    );

    // u128 amount binding for the public `fee`: a fee with bits above 128 is
    // not equal to the weighted sum of its eight 16-bit limbs. Everything else
    // is made consistent (fee-low limbs zero, in == out == 3000) so only the
    // binding gate fires.
    let fee_zero = Statement {
        amounts: [1000, 2000, 1200, 1800],
        fee: 0,
        carries: [sum_carries(1000, 2000), sum3_carries(1200, 1800, 0)],
        total_in: 3000,
        total_out: 3000,
        ..statement
    };
    let too_wide_fee = Fp::from_raw([0, 0, 0, 1]); // 2^192
    assert_ne!(too_wide_fee, fp_from_u128(3000));
    let mut instances = mock_instances(&fee_zero);
    instances[0][3] = too_wide_fee;
    let (failure, count) = mock_failure(&circuit_for(&fee_zero), instances);
    assert_eq!(
        count, 1,
        "the wide fee must violate only the u128 amount binding gate: {failure}"
    );
    assert!(
        failure.contains("u128 amount binding"),
        "a fee >= 2^128 must be rejected by the amount binding gate: {failure}"
    );
}

#[test]
fn profile_domain_and_capacity_tags_are_pinned() {
    assert_eq!(CIRCUIT_ID, 0x2_0003);
    assert_ne!(
        CIRCUIT_DIGEST,
        zakura_external_circuit::two_path_u128::CIRCUIT_DIGEST
    );
    assert_ne!(PRF_DOMAIN, CAPACITY_TAG);
    let merkle_capacity = <ConstantLength<2> as Domain<Fp, 2>>::initial_capacity_element();
    assert_ne!(PRF_DOMAIN, merkle_capacity);
    assert_eq!(MIN_K, 14);
}
