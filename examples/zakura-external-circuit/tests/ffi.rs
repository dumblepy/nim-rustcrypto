//! Direct C ABI tests for the consumer-owned `zakura_external_prf_*` roots.
//!
//! The fixture is rebuilt here with the same construction as
//! `tests/two_path_u128_prf_matrix.rs`: the public PRF outputs come from the
//! independent native reference, never from the circuit.  Every call below
//! goes through the exported `extern "C"` symbols, so these tests exercise the
//! producer/consumer boundary (caller-owned buffers, status codes and the
//! prepared-key handle table) rather than the typed Rust API.

use halo2_proofs::arithmetic::Field;
use halo2_proofs::pasta::Fp;
use halo2_proofs::pasta::group::ff::PrimeField;
use rust_crypto_ffi::zakura::ZakuraError;
use rust_crypto_ffi::zakura::circuits::merkle_root;
use rust_crypto_ffi::zakura::codec::encode_field;
use rust_crypto_ffi::zakura::external::{
    ApprovedCircuit, encode_external_instances, prepare_external,
};
use rust_crypto_ffi::zakura::profile::FIELD_LEN;
use rust_crypto_ffi::zakura::registry::{self, DigestKind};
use rust_crypto_ffi::{
    RUSTCRYPTO_ERR_INVALID_FIELD_ELEMENT, RUSTCRYPTO_ERR_INVALID_LENGTH,
    RUSTCRYPTO_ERR_INVALID_PROOF_FORMAT, RUSTCRYPTO_ERR_INVALID_VERIFYING_KEY,
    RUSTCRYPTO_ERR_NULL_OUTPUT, RUSTCRYPTO_ERR_OUTPUT_TOO_SHORT,
    RUSTCRYPTO_ERR_VERIFICATION_FAILED, RUSTCRYPTO_ERR_VERSION_MISMATCH, RUSTCRYPTO_OK,
};
use zakura_external_circuit::ffi::{
    zakura_external_prf_instances, zakura_external_prf_prepare, zakura_external_prf_prove,
    zakura_external_prf_unit_instances, zakura_external_prf_unit_prepare,
    zakura_external_prf_unit_prove, zakura_external_prf_unit_verify,
    zakura_external_prf_unit_verify_pinned, zakura_external_prf_verify,
    zakura_external_prf_verify_pinned,
};
use zakura_external_circuit::prf::{PrfCircuit, WITNESS_LEN as PRF_WITNESS_LEN, prf_native};
use zakura_external_circuit::two_path_u128::TwoPathU128Circuit;
use zakura_external_circuit::two_path_u128_prf::{
    KEY_LEN, LIMBS, MERKLE_DEPTH, MIN_K, PRF_DOMAIN, TwoPathU128PrfCircuit, WITNESS_LEN,
    fp_from_u128,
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
    assert_eq!(root0, root1);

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

fn instance_values(statement: &Statement) -> Vec<u8> {
    let mut values = Vec::with_capacity(6 * FIELD_LEN);
    values.extend_from_slice(&encode_field(statement.root));
    values.extend_from_slice(&encode_field(fp_from_u128(statement.total_in)));
    values.extend_from_slice(&encode_field(fp_from_u128(statement.total_out)));
    values.extend_from_slice(&encode_field(fp_from_u128(statement.fee)));
    values.extend_from_slice(&encode_field(statement.prf0));
    values.extend_from_slice(&encode_field(statement.prf1));
    values
}

/// Encodes the instances envelope through the exported C ABI.
fn encode_instances_ffi(values: &[u8]) -> Vec<u8> {
    let mut len = 0usize;
    assert_eq!(
        zakura_external_prf_instances(
            K,
            values.as_ptr(),
            values.len(),
            core::ptr::null_mut(),
            0,
            &mut len,
        ),
        RUSTCRYPTO_ERR_NULL_OUTPUT
    );
    let mut blob = vec![0u8; len];
    assert_eq!(
        zakura_external_prf_instances(
            K,
            values.as_ptr(),
            values.len(),
            blob.as_mut_ptr(),
            blob.len(),
            &mut len,
        ),
        RUSTCRYPTO_OK
    );
    blob.truncate(len);
    blob
}

fn prove_ffi(handle: u64, witness: &[u8], instances: &[u8]) -> Vec<u8> {
    let mut len = 0usize;
    assert_eq!(
        zakura_external_prf_prove(
            handle,
            witness.as_ptr(),
            witness.len(),
            instances.as_ptr(),
            instances.len(),
            core::ptr::null_mut(),
            0,
            &mut len,
        ),
        RUSTCRYPTO_ERR_NULL_OUTPUT
    );
    let mut proof = vec![0u8; len];
    assert_eq!(
        zakura_external_prf_prove(
            handle,
            witness.as_ptr(),
            witness.len(),
            instances.as_ptr(),
            instances.len(),
            proof.as_mut_ptr(),
            proof.len(),
            &mut len,
        ),
        RUSTCRYPTO_OK
    );
    proof.truncate(len);
    proof
}

#[test]
fn c_abi_roundtrip_and_caller_buffers() {
    let statement = honest_statement();
    let witness = encode_witness(&statement);
    let values = instance_values(&statement);

    // `prepare` requires a non-null handle output.
    assert_eq!(
        zakura_external_prf_prepare(K, core::ptr::null_mut()),
        rust_crypto_ffi::RUSTCRYPTO_ERR_NULL_OUTPUT
    );
    let mut handle = 0u64;
    assert_eq!(zakura_external_prf_prepare(K, &mut handle), RUSTCRYPTO_OK);
    assert_ne!(handle, 0);

    // Wrong `k` is rejected by the profile before keygen.
    let mut rejected_handle = 0u64;
    assert_ne!(
        zakura_external_prf_prepare(MIN_K - 1, &mut rejected_handle),
        RUSTCRYPTO_OK
    );

    // Sizing probe then encoding, with a too-small caller buffer.
    let instances = encode_instances_ffi(&values);
    let mut len = 0usize;
    assert_eq!(
        zakura_external_prf_instances(
            K,
            values.as_ptr(),
            values.len(),
            core::ptr::null_mut(),
            0,
            &mut len,
        ),
        RUSTCRYPTO_ERR_NULL_OUTPUT
    );
    assert_eq!(len, instances.len());
    let mut short = vec![0u8; len - 1];
    assert_eq!(
        zakura_external_prf_instances(
            K,
            values.as_ptr(),
            values.len(),
            short.as_mut_ptr(),
            short.len(),
            &mut len,
        ),
        RUSTCRYPTO_ERR_OUTPUT_TOO_SHORT
    );
    assert_eq!(
        zakura_external_prf_instances(
            K,
            values.as_ptr(),
            values.len() - 1,
            short.as_mut_ptr(),
            short.len(),
            &mut len,
        ),
        RUSTCRYPTO_ERR_INVALID_LENGTH
    );

    // Null proof output reports the fixed sizing bound without proving.
    let mut proof_len = 0usize;
    assert_eq!(
        zakura_external_prf_prove(
            handle,
            witness.as_ptr(),
            witness.len(),
            instances.as_ptr(),
            instances.len(),
            core::ptr::null_mut(),
            0,
            &mut proof_len,
        ),
        RUSTCRYPTO_ERR_NULL_OUTPUT
    );
    assert_eq!(proof_len, rust_crypto_ffi::zakura::MAX_PROOF_LEN + 64);

    let proof = prove_ffi(handle, &witness, &instances);
    assert!(!proof.is_empty());

    assert_eq!(
        zakura_external_prf_verify(
            handle,
            proof.as_ptr(),
            proof.len(),
            instances.as_ptr(),
            instances.len(),
        ),
        RUSTCRYPTO_OK
    );

    let vk_digest =
        registry::digest_for_handle(handle, DigestKind::VerifyingKey).expect("vk digest");
    assert_eq!(
        zakura_external_prf_verify_pinned(
            handle,
            vk_digest.as_ptr(),
            vk_digest.len(),
            proof.as_ptr(),
            proof.len(),
            instances.as_ptr(),
            instances.len(),
        ),
        RUSTCRYPTO_OK
    );

    // Wrong witness length is rejected before the prover.
    let mut scratch = proof.clone();
    assert_eq!(
        zakura_external_prf_prove(
            handle,
            witness.as_ptr(),
            witness.len() - 1,
            instances.as_ptr(),
            instances.len(),
            scratch.as_mut_ptr(),
            scratch.len(),
            &mut proof_len,
        ),
        RUSTCRYPTO_ERR_INVALID_LENGTH
    );

    registry::release(handle).expect("release");
    assert_eq!(
        zakura_external_prf_verify(
            handle,
            proof.as_ptr(),
            proof.len(),
            instances.as_ptr(),
            instances.len(),
        ),
        rust_crypto_ffi::RUSTCRYPTO_ERR_INVALID_PARAMETER
    );

    eprintln!(
        "P2 C ABI fixture: k={K} witness_bytes={} public_bytes={} proof_bytes={}",
        witness.len(),
        instances.len(),
        proof.len()
    );
}

#[test]
fn c_abi_negative_wrong_public_proof_vk_and_circuit() {
    let statement = honest_statement();
    let witness = encode_witness(&statement);
    let instances = encode_instances_ffi(&instance_values(&statement));

    let mut handle = 0u64;
    assert_eq!(zakura_external_prf_prepare(K, &mut handle), RUSTCRYPTO_OK);
    let mut proof = prove_ffi(handle, &witness, &instances);

    // Wrong public input: flip the last byte of the canonical instances blob
    // (the low byte of `prf1`).
    let mut wrong_public = instances.clone();
    let last = wrong_public.len() - 1;
    wrong_public[last] ^= 1;
    assert_eq!(
        zakura_external_prf_verify(
            handle,
            proof.as_ptr(),
            proof.len(),
            wrong_public.as_ptr(),
            wrong_public.len(),
        ),
        RUSTCRYPTO_ERR_VERIFICATION_FAILED
    );

    // Tampered proof.
    let mut tampered = proof.clone();
    let middle = tampered.len() / 2;
    tampered[middle] ^= 1;
    assert!(matches!(
        zakura_external_prf_verify(
            handle,
            tampered.as_ptr(),
            tampered.len(),
            instances.as_ptr(),
            instances.len(),
        ),
        RUSTCRYPTO_ERR_VERIFICATION_FAILED | RUSTCRYPTO_ERR_INVALID_PROOF_FORMAT
    ));

    // Truncated proof / instances are structural errors, not `false`.
    assert!(matches!(
        zakura_external_prf_verify(
            handle,
            proof.as_ptr(),
            proof.len() - 1,
            instances.as_ptr(),
            instances.len(),
        ),
        rust_crypto_ffi::RUSTCRYPTO_ERR_INVALID_PROOF_FORMAT
            | RUSTCRYPTO_ERR_VERIFICATION_FAILED
            | RUSTCRYPTO_ERR_INVALID_LENGTH
    ));
    assert!(matches!(
        zakura_external_prf_verify(
            handle,
            proof.as_ptr(),
            proof.len(),
            instances.as_ptr(),
            instances.len() - 1,
        ),
        rust_crypto_ffi::RUSTCRYPTO_ERR_INVALID_PROOF_FORMAT
            | RUSTCRYPTO_ERR_VERIFICATION_FAILED
            | RUSTCRYPTO_ERR_INVALID_LENGTH
    ));

    // Wrong pinned VK digest.
    let vk_digest =
        registry::digest_for_handle(handle, DigestKind::VerifyingKey).expect("vk digest");
    let mut wrong_digest = vk_digest;
    wrong_digest[0] ^= 1;
    assert_eq!(
        zakura_external_prf_verify_pinned(
            handle,
            wrong_digest.as_ptr(),
            wrong_digest.len(),
            proof.as_ptr(),
            proof.len(),
            instances.as_ptr(),
            instances.len(),
        ),
        RUSTCRYPTO_ERR_INVALID_VERIFYING_KEY
    );
    // Wrong digest length.
    assert_eq!(
        zakura_external_prf_verify_pinned(
            handle,
            vk_digest.as_ptr(),
            vk_digest.len() - 1,
            proof.as_ptr(),
            proof.len(),
            instances.as_ptr(),
            instances.len(),
        ),
        RUSTCRYPTO_ERR_INVALID_LENGTH
    );

    // A handle prepared for the other external circuit must be rejected.
    let other_handle = prepare_external::<TwoPathU128Circuit>(K).expect("other circuit prepare");
    assert_eq!(
        zakura_external_prf_verify(
            other_handle,
            proof.as_ptr(),
            proof.len(),
            instances.as_ptr(),
            instances.len(),
        ),
        RUSTCRYPTO_ERR_VERSION_MISMATCH
    );
    assert_eq!(
        zakura_external_prf_prove(
            other_handle,
            witness.as_ptr(),
            witness.len(),
            instances.as_ptr(),
            instances.len(),
            proof.as_mut_ptr(),
            proof.len(),
            &mut 0usize,
        ),
        RUSTCRYPTO_ERR_VERSION_MISMATCH
    );
    registry::release(other_handle).expect("release other");

    // Unknown handle.
    assert_eq!(
        zakura_external_prf_verify(
            u64::MAX,
            proof.as_ptr(),
            proof.len(),
            instances.as_ptr(),
            instances.len(),
        ),
        rust_crypto_ffi::RUSTCRYPTO_ERR_INVALID_PARAMETER
    );

    registry::release(handle).expect("release");
    // Double release is an error for the consumer and stays fail-closed.
    assert_eq!(registry::release(handle), Err(ZakuraError::InvalidHandle));
}

#[test]
fn profile_pin_matches_the_ffi_circuit() {
    let profile = TwoPathU128PrfCircuit::PROFILE;
    assert_eq!(profile.circuit_id, 0x2_0003);
    assert_eq!(profile.circuit_version, 1);
    assert_eq!(profile.total_instance_values(), 6);
    assert_eq!(profile.witness_len, WITNESS_LEN);
    assert_eq!(WITNESS_LEN, 2320);
    assert_eq!(KEY_LEN, FIELD_LEN);
    assert_eq!(profile.validate_binding(K), Ok(()));

    // A direct typed encode is byte-identical to the C ABI encode.
    let statement = honest_statement();
    let typed = encode_external_instances::<TwoPathU128PrfCircuit>(
        K,
        &[vec![
            statement.root,
            fp_from_u128(statement.total_in),
            fp_from_u128(statement.total_out),
            fp_from_u128(statement.fee),
            statement.prf0,
            statement.prf1,
        ]],
    )
    .expect("typed instances");
    assert_eq!(typed, encode_instances_ffi(&instance_values(&statement)));
}

// ---------------------------------------------------------------------------
// `0x2_0004` (single field-native PRF, k=8)
// ---------------------------------------------------------------------------

const PRF_UNIT_K: u32 = 8;

const PRF_UNIT_KEY: Fp = Fp::from_raw([
    0x0123_4567_89ab_cdef,
    0xfedc_ba98_7654_3210,
    0x0f1e_2d3c_4b5a_6978,
    0x0011_2233_4455_6677,
]);

const PRF_UNIT_DOMAIN: Fp = Fp::from_raw([
    0x9e37_79b9_7f4a_7c15,
    0xbf58_476d_1ce4_e5b9,
    0x94d0_49bb_1331_11eb,
    0x0000_0000_0000_0001,
]);

const PRF_UNIT_CONTEXT: Fp = Fp::from_raw([
    0xdead_beef_cafe_babe,
    0x0000_0000_0000_0000,
    0x1111_2222_3333_4444,
    0x0000_0000_0000_0002,
]);

fn prf_unit_witness(key: Fp, domain: Fp, context: Fp) -> Vec<u8> {
    let mut witness = Vec::with_capacity(PRF_WITNESS_LEN);
    witness.extend_from_slice(&encode_field(key));
    witness.extend_from_slice(&encode_field(domain));
    witness.extend_from_slice(&encode_field(context));
    assert_eq!(witness.len(), PRF_WITNESS_LEN);
    witness
}

fn prf_unit_instance_value(expected: Fp) -> Vec<u8> {
    encode_field(expected).to_vec()
}

fn encode_prf_unit_instances_ffi(value: &[u8]) -> Vec<u8> {
    let mut len = 0usize;
    assert_eq!(
        zakura_external_prf_unit_instances(
            PRF_UNIT_K,
            value.as_ptr(),
            value.len(),
            core::ptr::null_mut(),
            0,
            &mut len,
        ),
        RUSTCRYPTO_ERR_NULL_OUTPUT
    );
    let mut blob = vec![0u8; len];
    assert_eq!(
        zakura_external_prf_unit_instances(
            PRF_UNIT_K,
            value.as_ptr(),
            value.len(),
            blob.as_mut_ptr(),
            blob.len(),
            &mut len,
        ),
        RUSTCRYPTO_OK
    );
    blob.truncate(len);
    blob
}

fn prove_prf_unit_ffi(handle: u64, witness: &[u8], instances: &[u8]) -> Vec<u8> {
    let mut len = 0usize;
    assert_eq!(
        zakura_external_prf_unit_prove(
            handle,
            witness.as_ptr(),
            witness.len(),
            instances.as_ptr(),
            instances.len(),
            core::ptr::null_mut(),
            0,
            &mut len,
        ),
        RUSTCRYPTO_ERR_NULL_OUTPUT
    );
    assert_eq!(len, rust_crypto_ffi::zakura::MAX_PROOF_LEN + 64);
    let mut proof = vec![0u8; len];
    assert_eq!(
        zakura_external_prf_unit_prove(
            handle,
            witness.as_ptr(),
            witness.len(),
            instances.as_ptr(),
            instances.len(),
            proof.as_mut_ptr(),
            proof.len(),
            &mut len,
        ),
        RUSTCRYPTO_OK
    );
    proof.truncate(len);
    proof
}

#[test]
fn c_abi_prf_unit_roundtrip_and_caller_buffers() {
    let witness = prf_unit_witness(PRF_UNIT_KEY, PRF_UNIT_DOMAIN, PRF_UNIT_CONTEXT);
    let expected = prf_native(PRF_UNIT_KEY, PRF_UNIT_DOMAIN, PRF_UNIT_CONTEXT);
    let value = prf_unit_instance_value(expected);
    let instances = encode_prf_unit_instances_ffi(&value);
    assert_eq!(
        instances,
        encode_external_instances::<PrfCircuit>(PRF_UNIT_K, &[vec![expected]])
            .expect("typed instances")
    );

    assert_eq!(
        zakura_external_prf_unit_prepare(PRF_UNIT_K, core::ptr::null_mut()),
        RUSTCRYPTO_ERR_NULL_OUTPUT
    );
    let mut handle = 0u64;
    assert_eq!(
        zakura_external_prf_unit_prepare(PRF_UNIT_K, &mut handle),
        RUSTCRYPTO_OK
    );
    assert_ne!(handle, 0);

    // Wrong k is rejected by the pinned `MIN_K = MAX_K = 8` profile before
    // keygen.
    let mut rejected = 0u64;
    assert_ne!(
        zakura_external_prf_unit_prepare(14, &mut rejected),
        RUSTCRYPTO_OK
    );
    assert_ne!(
        zakura_external_prf_unit_prepare(PRF_UNIT_K - 1, &mut rejected),
        RUSTCRYPTO_OK
    );

    let mut len = 0usize;
    let mut short = vec![0u8; instances.len() - 1];
    assert_eq!(
        zakura_external_prf_unit_instances(
            PRF_UNIT_K,
            value.as_ptr(),
            value.len(),
            short.as_mut_ptr(),
            short.len(),
            &mut len,
        ),
        RUSTCRYPTO_ERR_OUTPUT_TOO_SHORT
    );
    assert_eq!(
        zakura_external_prf_unit_instances(
            PRF_UNIT_K,
            value.as_ptr(),
            value.len() - 1,
            short.as_mut_ptr(),
            short.len(),
            &mut len,
        ),
        RUSTCRYPTO_ERR_INVALID_LENGTH
    );

    let proof = prove_prf_unit_ffi(handle, &witness, &instances);
    assert!(!proof.is_empty());
    assert_eq!(
        zakura_external_prf_unit_verify(
            handle,
            proof.as_ptr(),
            proof.len(),
            instances.as_ptr(),
            instances.len(),
        ),
        RUSTCRYPTO_OK
    );

    let vk_digest =
        registry::digest_for_handle(handle, DigestKind::VerifyingKey).expect("vk digest");
    assert_eq!(
        zakura_external_prf_unit_verify_pinned(
            handle,
            vk_digest.as_ptr(),
            vk_digest.len(),
            proof.as_ptr(),
            proof.len(),
            instances.as_ptr(),
            instances.len(),
        ),
        RUSTCRYPTO_OK
    );

    // Wrong witness length is rejected before proving.
    let mut scratch = proof.clone();
    assert_eq!(
        zakura_external_prf_unit_prove(
            handle,
            witness.as_ptr(),
            witness.len() - 1,
            instances.as_ptr(),
            instances.len(),
            scratch.as_mut_ptr(),
            scratch.len(),
            &mut len,
        ),
        RUSTCRYPTO_ERR_INVALID_LENGTH
    );

    registry::release(handle).expect("release");
    assert_eq!(
        zakura_external_prf_unit_verify(
            handle,
            proof.as_ptr(),
            proof.len(),
            instances.as_ptr(),
            instances.len(),
        ),
        rust_crypto_ffi::RUSTCRYPTO_ERR_INVALID_PARAMETER
    );

    eprintln!(
        "P2 0x2_0004 C ABI fixture: k={PRF_UNIT_K} witness_bytes={} public_bytes={} \
         proof_bytes={} vk_digest={:02x?}",
        witness.len(),
        instances.len(),
        proof.len(),
        vk_digest
    );
}

#[test]
fn c_abi_prf_unit_negative_matrix_and_profile_isolation() {
    let witness = prf_unit_witness(PRF_UNIT_KEY, PRF_UNIT_DOMAIN, PRF_UNIT_CONTEXT);
    let expected = prf_native(PRF_UNIT_KEY, PRF_UNIT_DOMAIN, PRF_UNIT_CONTEXT);
    let instances = encode_prf_unit_instances_ffi(&prf_unit_instance_value(expected));

    let mut handle = 0u64;
    assert_eq!(
        zakura_external_prf_unit_prepare(PRF_UNIT_K, &mut handle),
        RUSTCRYPTO_OK
    );
    let proof = prove_prf_unit_ffi(handle, &witness, &instances);

    // Wrong public instance.
    let mut wrong_public = instances.clone();
    let last = wrong_public.len() - 1;
    wrong_public[last] ^= 1;
    assert_eq!(
        zakura_external_prf_unit_verify(
            handle,
            proof.as_ptr(),
            proof.len(),
            wrong_public.as_ptr(),
            wrong_public.len(),
        ),
        RUSTCRYPTO_ERR_VERIFICATION_FAILED
    );

    // Tampered proof / truncated public are rejected.
    let mut tampered = proof.clone();
    let middle = tampered.len() / 2;
    tampered[middle] ^= 1;
    assert!(matches!(
        zakura_external_prf_unit_verify(
            handle,
            tampered.as_ptr(),
            tampered.len(),
            instances.as_ptr(),
            instances.len(),
        ),
        RUSTCRYPTO_ERR_VERIFICATION_FAILED | RUSTCRYPTO_ERR_INVALID_PROOF_FORMAT
    ));
    assert!(matches!(
        zakura_external_prf_unit_verify(
            handle,
            proof.as_ptr(),
            proof.len(),
            instances.as_ptr(),
            instances.len() - 1,
        ),
        RUSTCRYPTO_ERR_VERIFICATION_FAILED
            | RUSTCRYPTO_ERR_INVALID_PROOF_FORMAT
            | RUSTCRYPTO_ERR_INVALID_LENGTH
    ));

    // Wrong pinned VK digest / length.
    let vk_digest =
        registry::digest_for_handle(handle, DigestKind::VerifyingKey).expect("vk digest");
    let mut wrong_digest = vk_digest;
    wrong_digest[0] ^= 1;
    assert_eq!(
        zakura_external_prf_unit_verify_pinned(
            handle,
            wrong_digest.as_ptr(),
            wrong_digest.len(),
            proof.as_ptr(),
            proof.len(),
            instances.as_ptr(),
            instances.len(),
        ),
        RUSTCRYPTO_ERR_INVALID_VERIFYING_KEY
    );
    assert_eq!(
        zakura_external_prf_unit_verify_pinned(
            handle,
            vk_digest.as_ptr(),
            vk_digest.len() - 1,
            proof.as_ptr(),
            proof.len(),
            instances.as_ptr(),
            instances.len(),
        ),
        RUSTCRYPTO_ERR_INVALID_LENGTH
    );

    // A composite `0x2_0003` handle cannot verify a `0x2_0004` proof.
    let mut composite_handle = 0u64;
    assert_eq!(
        zakura_external_prf_prepare(K, &mut composite_handle),
        RUSTCRYPTO_OK
    );
    assert_eq!(
        zakura_external_prf_unit_verify(
            composite_handle,
            proof.as_ptr(),
            proof.len(),
            instances.as_ptr(),
            instances.len(),
        ),
        RUSTCRYPTO_ERR_VERSION_MISMATCH
    );
    // ... and the composite roots reject the single-PRF handle.
    assert_eq!(
        zakura_external_prf_verify(
            handle,
            proof.as_ptr(),
            proof.len(),
            instances.as_ptr(),
            instances.len(),
        ),
        RUSTCRYPTO_ERR_VERSION_MISMATCH
    );
    registry::release(composite_handle).expect("release composite");

    // Non-canonical witness field (`>= p`) is rejected at the byte boundary.
    let mut noncanonical = witness.clone();
    noncanonical[..FIELD_LEN].fill(0xff);
    let mut scratch = proof.clone();
    assert_eq!(
        zakura_external_prf_unit_prove(
            handle,
            noncanonical.as_ptr(),
            noncanonical.len(),
            instances.as_ptr(),
            instances.len(),
            scratch.as_mut_ptr(),
            scratch.len(),
            &mut 0usize,
        ),
        RUSTCRYPTO_ERR_INVALID_FIELD_ELEMENT
    );

    // Unknown handle.
    assert_eq!(
        zakura_external_prf_unit_verify(
            u64::MAX,
            proof.as_ptr(),
            proof.len(),
            instances.as_ptr(),
            instances.len(),
        ),
        rust_crypto_ffi::RUSTCRYPTO_ERR_INVALID_PARAMETER
    );

    registry::release(handle).expect("release");
    assert_eq!(registry::release(handle), Err(ZakuraError::InvalidHandle));

    let profile = PrfCircuit::PROFILE;
    assert_eq!(profile.circuit_id, 0x2_0004);
    assert_eq!(profile.circuit_version, 1);
    assert_eq!(profile.total_instance_values(), 1);
    assert_eq!(profile.witness_len, PRF_WITNESS_LEN);
    assert_eq!(PRF_WITNESS_LEN, 96);
    assert_eq!(profile.validate_binding(PRF_UNIT_K), Ok(()));
    assert!(profile.validate_binding(14).is_err());
}
