//! End-to-end roundtrip and negative statement checks for the three migrated
//! Pasta/Vesta Fp Zakura IPA circuits (`0x2_2001`, `0x2_2002`, `0x2_2003`).
#![cfg(not(feature = "verify-only"))]

use halo2_proofs::pasta::Fp;
use rust_crypto_ffi::zakura::codec::encode_field;
use rust_crypto_ffi::zakura::external::{
    ApprovedCircuit, encode_external_instances, prepare_external, prove_external,
};
use rust_crypto_ffi::zakura::registry::{self, DigestKind};
use rust_crypto_ffi::zakura::{CircuitOrigin, ZakuraError};
use rust_crypto_ffi::{
    RUSTCRYPTO_ERR_INVALID_LENGTH, RUSTCRYPTO_ERR_INVALID_PARAMETER,
    RUSTCRYPTO_ERR_INVALID_PROOF_FORMAT, RUSTCRYPTO_ERR_INVALID_VERIFYING_KEY,
    RUSTCRYPTO_ERR_NULL_OUTPUT, RUSTCRYPTO_ERR_OUTPUT_TOO_SHORT,
    RUSTCRYPTO_ERR_VERIFICATION_FAILED, RUSTCRYPTO_OK,
};

use plonk_bn254_migration::add::AddCircuit;
use plonk_bn254_migration::ffi::{
    zakura_plonk_bn254_add_instances, zakura_plonk_bn254_add_prepare,
    zakura_plonk_bn254_add_prove, zakura_plonk_bn254_add_verify,
    zakura_plonk_bn254_add_verify_pinned, zakura_plonk_bn254_mul_add_instances,
    zakura_plonk_bn254_mul_add_prepare, zakura_plonk_bn254_mul_add_prove,
    zakura_plonk_bn254_mul_add_verify, zakura_plonk_bn254_mul_add_verify_pinned,
    zakura_plonk_bn254_u128_instances, zakura_plonk_bn254_u128_prepare,
    zakura_plonk_bn254_u128_prove, zakura_plonk_bn254_u128_verify,
    zakura_plonk_bn254_u128_verify_pinned,
};
use plonk_bn254_migration::mul_add::MulAddCircuit;
use plonk_bn254_migration::u128_conservation::U128ConservationCircuit;

fn witness_two(a: Fp, b: Fp) -> Vec<u8> {
    [encode_field(a), encode_field(b)].concat()
}

fn witness_u128(values: [u128; 4]) -> Vec<u8> {
    let mut out = Vec::with_capacity(64);
    for value in values {
        out.extend_from_slice(&value.to_le_bytes());
    }
    out
}

#[allow(clippy::too_many_arguments)]
fn exercise<C: ApprovedCircuit>(
    _label: &str,
    k: u32,
    min_k: u32,
    max_k: u32,
    next_k: u32,
    witness: &[u8],
    honest_columns: &[Vec<Fp>],
    wrong_columns: &[Vec<Fp>],
    wrong_witness: &[u8],
    noncanonical: Option<&[u8]>,
) where
    C::Config: Send,
{
    let profile = C::PROFILE;
    assert_eq!(profile.validate_binding(k), Ok(()));

    assert_eq!(
        prepare_external::<C>(min_k - 1),
        Err(ZakuraError::InvalidParameter)
    );
    assert_eq!(
        prepare_external::<C>(max_k + 1),
        Err(ZakuraError::InvalidParameter)
    );
    assert_eq!(
        encode_external_instances::<C>(min_k - 1, honest_columns),
        Err(ZakuraError::InvalidParameter)
    );
    assert_eq!(
        encode_external_instances::<C>(max_k + 1, honest_columns),
        Err(ZakuraError::InvalidParameter)
    );

    let handle = prepare_external::<C>(k).expect("prepare external circuit");
    {
        let prepared = registry::prepared(handle).expect("prepared handle");
        assert_eq!(prepared.circuit_id(), profile.circuit_id);
        assert_eq!(prepared.circuit_version(), profile.circuit_version);
        assert_eq!(prepared.k(), k);
        assert_eq!(prepared.origin(), CircuitOrigin::External);
        assert_eq!(prepared.circuit_digest(), Some(profile.circuit_digest));
    }

    let instances =
        encode_external_instances::<C>(k, honest_columns).expect("encode honest instances");
    assert!(instances.starts_with(b"RCZKURIN"));
    let proof = prove_external::<C>(handle, witness, &instances).expect("prove honest witness");
    assert!(proof.starts_with(b"RCZKURPF"));
    assert!(registry::verify(handle, &proof, &instances).expect("verify honest proof"));

    let vk_digest =
        registry::digest_for_handle(handle, DigestKind::VerifyingKey).expect("vk digest");
    let params_digest =
        registry::digest_for_handle(handle, DigestKind::Params).expect("params digest");
    assert_eq!(params_digest.len(), 32);
    assert!(registry::validate_vk_pinned(handle, &vk_digest).is_ok());
    assert!(
        registry::verify_pinned(handle, &vk_digest, &proof, &instances)
            .expect("verify pinned honest proof")
    );
    let mut wrong_digest = vk_digest;
    wrong_digest[0] ^= 1;
    assert_eq!(
        registry::verify_pinned(handle, &wrong_digest, &proof, &instances),
        Err(ZakuraError::VerifyingKeyMismatch)
    );

    // Wrong public values.
    let wrong_instances =
        encode_external_instances::<C>(k, wrong_columns).expect("encode wrong instances");
    assert_eq!(registry::verify(handle, &proof, &wrong_instances), Ok(false));

    // Wrong public identity/profile headers on the instance envelope.
    let mut wrong_circuit = instances.clone();
    wrong_circuit[16..20].copy_from_slice(&(profile.circuit_id + 1).to_be_bytes());
    assert_eq!(
        registry::verify(handle, &proof, &wrong_circuit),
        Err(ZakuraError::VersionMismatch)
    );
    let mut wrong_version = instances.clone();
    wrong_version[20..24].copy_from_slice(&(profile.circuit_version + 1).to_be_bytes());
    assert_eq!(
        registry::verify(handle, &proof, &wrong_version),
        Err(ZakuraError::VersionMismatch)
    );

    // Wrong private witness: either proving fails or the proof does not verify.
    match prove_external::<C>(handle, wrong_witness, &instances) {
        Err(_) => {}
        Ok(bad_proof) => assert_eq!(
            registry::verify(handle, &bad_proof, &instances),
            Ok(false),
            "wrong witness proof must not verify"
        ),
    }

    // Tampered proof is never accepted as valid.
    let mut tampered = proof.clone();
    let middle = tampered.len() / 2;
    tampered[middle] ^= 1;
    match registry::verify(handle, &tampered, &instances) {
        Ok(false) | Err(_) => {}
        Ok(true) => panic!("tampered proof must not verify"),
    }

    // In-range k differing from the prepared handle is a profile mismatch.
    let instances_next =
        encode_external_instances::<C>(next_k, honest_columns).expect("encode next-k instances");
    assert_eq!(
        prove_external::<C>(handle, witness, &instances_next),
        Err(ZakuraError::VersionMismatch)
    );
    assert_eq!(
        registry::verify(handle, &proof, &instances_next),
        Err(ZakuraError::VersionMismatch)
    );

    // Wrong witness length / non-zero trailing witness byte rejected.
    assert_eq!(
        prove_external::<C>(handle, &witness[..witness.len() - 1], &instances),
        Err(ZakuraError::InvalidLength)
    );
    let mut trailing = witness.to_vec();
    trailing.push(0x7f);
    assert_eq!(
        prove_external::<C>(handle, &trailing, &instances),
        Err(ZakuraError::InvalidLength)
    );
    assert_eq!(
        C::from_witness(&[]).err(),
        Some(ZakuraError::InvalidLength)
    );
    assert_eq!(
        C::from_witness(&trailing).err(),
        Some(ZakuraError::InvalidLength)
    );
    assert!(C::from_witness(witness).is_ok());

    if let Some(bad) = noncanonical {
        assert_eq!(
            C::from_witness(bad).err(),
            Some(ZakuraError::InvalidFieldElement)
        );
        assert_eq!(
            prove_external::<C>(handle, bad, &instances),
            Err(ZakuraError::InvalidFieldElement)
        );
    }

    // Lifecycle: release invalidates the handle and double release errors.
    registry::release(handle).expect("release handle");
    assert_eq!(
        registry::verify(handle, &proof, &instances),
        Err(ZakuraError::InvalidHandle)
    );
    assert_eq!(
        registry::verify_pinned(handle, &vk_digest, &proof, &instances),
        Err(ZakuraError::InvalidHandle)
    );
    assert_eq!(registry::release(handle), Err(ZakuraError::InvalidHandle));
}

#[test]
fn add_roundtrip_and_negatives() {
    let witness = witness_two(Fp::from(3u64), Fp::from(5u64));
    let noncanonical = [0xffu8; 64];
    exercise::<AddCircuit>(
        "add",
        8,
        8,
        10,
        9,
        &witness,
        &[vec![Fp::from(8u64)]],
        &[vec![Fp::from(9u64)]],
        &witness_two(Fp::from(3u64), Fp::from(6u64)),
        Some(&noncanonical),
    );
    let mut second_noncanonical = witness.clone();
    second_noncanonical[32..].fill(0xff);
    assert_eq!(
        AddCircuit::from_witness(&second_noncanonical).err(),
        Some(ZakuraError::InvalidFieldElement)
    );
}

#[test]
fn mul_add_roundtrip_and_negatives() {
    let witness = witness_two(Fp::from(3u64), Fp::from(5u64));
    let noncanonical = [0xffu8; 64];
    exercise::<MulAddCircuit>(
        "mul_add",
        8,
        8,
        10,
        9,
        &witness,
        &[vec![Fp::from(18u64)]],
        &[vec![Fp::from(19u64)]],
        &witness_two(Fp::from(4u64), Fp::from(5u64)),
        Some(&noncanonical),
    );
    let mut second_noncanonical = witness.clone();
    second_noncanonical[32..].fill(0xff);
    assert_eq!(
        MulAddCircuit::from_witness(&second_noncanonical).err(),
        Some(ZakuraError::InvalidFieldElement)
    );
}

#[test]
fn u128_conservation_roundtrip_and_negatives() {
    let witness = witness_u128([7, 11, 5, 13]);
    exercise::<U128ConservationCircuit>(
        "u128",
        9,
        9,
        11,
        10,
        &witness,
        &[vec![Fp::from(18u64), Fp::from(18u64)]],
        &[vec![Fp::from(18u64), Fp::from(19u64)]],
        &witness_u128([7, 12, 5, 13]),
        None,
    );
}

type PrepareRoot = extern "C" fn(u32, *mut u64) -> core::ffi::c_int;
type ProveRoot = extern "C" fn(
    u64,
    *const u8,
    usize,
    *const u8,
    usize,
    *mut u8,
    usize,
    *mut usize,
) -> core::ffi::c_int;
type VerifyRoot = extern "C" fn(u64, *const u8, usize, *const u8, usize) -> core::ffi::c_int;
type VerifyPinnedRoot = extern "C" fn(
    u64,
    *const u8,
    usize,
    *const u8,
    usize,
    *const u8,
    usize,
) -> core::ffi::c_int;
type InstancesRoot =
    extern "C" fn(u32, *const u8, usize, *mut u8, usize, *mut usize) -> core::ffi::c_int;

#[allow(clippy::too_many_arguments)]
fn ffi_roundtrip(
    prepare: PrepareRoot,
    prove_root: ProveRoot,
    verify: VerifyRoot,
    verify_pinned: VerifyPinnedRoot,
    instances_root: InstancesRoot,
    k: u32,
    witness: &[u8],
    values: &[u8],
    wrong_values: &[u8],
    expected_instances_len: usize,
) {
    assert_eq!(
        prepare(k, core::ptr::null_mut()),
        RUSTCRYPTO_ERR_NULL_OUTPUT
    );
    let mut rejected = 0u64;
    assert_eq!(
        prepare(k - 1, &mut rejected),
        RUSTCRYPTO_ERR_INVALID_PARAMETER
    );
    let mut handle = 0u64;
    assert_eq!(prepare(k, &mut handle), RUSTCRYPTO_OK);
    assert_ne!(handle, 0);

    let mut instances_len = 0usize;
    assert_eq!(
        instances_root(
            k,
            values.as_ptr(),
            values.len(),
            core::ptr::null_mut(),
            0,
            &mut instances_len,
        ),
        RUSTCRYPTO_ERR_NULL_OUTPUT
    );
    assert_eq!(instances_len, expected_instances_len);
    let mut instances = vec![0u8; instances_len];
    assert_eq!(
        instances_root(
            k,
            values.as_ptr(),
            values.len(),
            instances.as_mut_ptr(),
            instances.len(),
            &mut instances_len,
        ),
        RUSTCRYPTO_OK
    );
    instances.truncate(instances_len);
    assert!(instances.starts_with(b"RCZKURIN"));
    let mut short = vec![0u8; instances.len() - 1];
    assert_eq!(
        instances_root(
            k,
            values.as_ptr(),
            values.len(),
            short.as_mut_ptr(),
            short.len(),
            &mut instances_len,
        ),
        RUSTCRYPTO_ERR_OUTPUT_TOO_SHORT
    );
    assert_eq!(
        instances_root(
            k,
            values.as_ptr(),
            values.len() - 1,
            short.as_mut_ptr(),
            short.len(),
            &mut instances_len,
        ),
        RUSTCRYPTO_ERR_INVALID_LENGTH
    );

    let mut wrong_instances_len = 0usize;
    assert_eq!(
        instances_root(
            k,
            wrong_values.as_ptr(),
            wrong_values.len(),
            core::ptr::null_mut(),
            0,
            &mut wrong_instances_len,
        ),
        RUSTCRYPTO_ERR_NULL_OUTPUT
    );
    let mut wrong_instances = vec![0u8; wrong_instances_len];
    assert_eq!(
        instances_root(
            k,
            wrong_values.as_ptr(),
            wrong_values.len(),
            wrong_instances.as_mut_ptr(),
            wrong_instances.len(),
            &mut wrong_instances_len,
        ),
        RUSTCRYPTO_OK
    );

    let mut proof_len = 0usize;
    assert_eq!(
        prove_root(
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
    assert!(proof_len > 0);
    let mut proof = vec![0u8; proof_len];
    assert_eq!(
        prove_root(
            handle,
            witness.as_ptr(),
            witness.len(),
            instances.as_ptr(),
            instances.len(),
            proof.as_mut_ptr(),
            proof.len(),
            &mut proof_len,
        ),
        RUSTCRYPTO_OK
    );
    proof.truncate(proof_len);
    assert!(proof.starts_with(b"RCZKURPF"));

    assert_eq!(
        verify(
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
        verify_pinned(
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
    let mut wrong_digest = vk_digest;
    wrong_digest[0] ^= 1;
    assert_eq!(
        verify_pinned(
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
        verify(
            handle,
            proof.as_ptr(),
            proof.len(),
            wrong_instances.as_ptr(),
            wrong_instances.len(),
        ),
        RUSTCRYPTO_ERR_VERIFICATION_FAILED
    );
    let mut tampered = proof.clone();
    let middle = tampered.len() / 2;
    tampered[middle] ^= 1;
    assert!(matches!(
        verify(
            handle,
            tampered.as_ptr(),
            tampered.len(),
            instances.as_ptr(),
            instances.len(),
        ),
        RUSTCRYPTO_ERR_VERIFICATION_FAILED | RUSTCRYPTO_ERR_INVALID_PROOF_FORMAT
    ));
    assert_eq!(
        prove_root(
            handle,
            witness.as_ptr(),
            witness.len() - 1,
            instances.as_ptr(),
            instances.len(),
            proof.as_mut_ptr(),
            proof.len(),
            &mut proof_len,
        ),
        RUSTCRYPTO_ERR_INVALID_LENGTH
    );

    assert_eq!(
        rust_crypto_ffi::zakura::ffi::rustcrypto_zakura_release(handle),
        RUSTCRYPTO_OK
    );
    assert_eq!(
        verify(
            handle,
            proof.as_ptr(),
            proof.len(),
            instances.as_ptr(),
            instances.len(),
        ),
        RUSTCRYPTO_ERR_INVALID_PARAMETER
    );
}

#[test]
fn c_abi_roots_roundtrip_all_three_circuits() {
    let add_values = encode_field(Fp::from(8u64));
    let mul_add_values = encode_field(Fp::from(18u64));
    let u128_values = [
        encode_field(Fp::from(18u64)),
        encode_field(Fp::from(18u64)),
    ]
    .concat();
    let wrong_u128_values = [
        encode_field(Fp::from(18u64)),
        encode_field(Fp::from(19u64)),
    ]
    .concat();

    ffi_roundtrip(
        zakura_plonk_bn254_add_prepare,
        zakura_plonk_bn254_add_prove,
        zakura_plonk_bn254_add_verify,
        zakura_plonk_bn254_add_verify_pinned,
        zakura_plonk_bn254_add_instances,
        8,
        &witness_two(Fp::from(3u64), Fp::from(5u64)),
        &add_values,
        &encode_field(Fp::from(9u64)),
        68,
    );
    ffi_roundtrip(
        zakura_plonk_bn254_mul_add_prepare,
        zakura_plonk_bn254_mul_add_prove,
        zakura_plonk_bn254_mul_add_verify,
        zakura_plonk_bn254_mul_add_verify_pinned,
        zakura_plonk_bn254_mul_add_instances,
        8,
        &witness_two(Fp::from(3u64), Fp::from(5u64)),
        &mul_add_values,
        &encode_field(Fp::from(19u64)),
        68,
    );
    ffi_roundtrip(
        zakura_plonk_bn254_u128_prepare,
        zakura_plonk_bn254_u128_prove,
        zakura_plonk_bn254_u128_verify,
        zakura_plonk_bn254_u128_verify_pinned,
        zakura_plonk_bn254_u128_instances,
        9,
        &witness_u128([7, 11, 5, 13]),
        &u128_values,
        &wrong_u128_values,
        100,
    );
}
