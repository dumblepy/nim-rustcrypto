//! Direct C ABI root contract tests for `zakura_halo2_kzg_single_*` and
//! `zakura_halo2_kzg_multi_*`.
#![cfg(not(feature = "verify-only"))]

use halo2_proofs::pasta::Fp;
use rust_crypto_ffi::zakura::MAX_PROOF_LEN;
use rust_crypto_ffi::zakura::codec::encode_field;
use rust_crypto_ffi::zakura::registry::{self, DigestKind};
use rust_crypto_ffi::zakura::profile::MAX_INSTANCE_VALUES;
use rust_crypto_ffi::{
    RUSTCRYPTO_ERR_INVALID_FIELD_ELEMENT, RUSTCRYPTO_ERR_INVALID_LENGTH,
    RUSTCRYPTO_ERR_INVALID_PARAMETER, RUSTCRYPTO_ERR_INVALID_PROOF_FORMAT,
    RUSTCRYPTO_ERR_INVALID_VERIFYING_KEY, RUSTCRYPTO_ERR_NULL_INPUT_WITH_DATA,
    RUSTCRYPTO_ERR_NULL_OUTPUT, RUSTCRYPTO_ERR_OUTPUT_TOO_SHORT, RUSTCRYPTO_ERR_VERIFICATION_FAILED,
    RUSTCRYPTO_ERR_VERSION_MISMATCH, RUSTCRYPTO_OK,
};

use halo2_kzg_migration::ffi::{
    zakura_halo2_kzg_multi_instances, zakura_halo2_kzg_multi_prepare,
    zakura_halo2_kzg_multi_prove, zakura_halo2_kzg_multi_verify,
    zakura_halo2_kzg_multi_verify_pinned, zakura_halo2_kzg_single_instances,
    zakura_halo2_kzg_single_prepare, zakura_halo2_kzg_single_prove,
    zakura_halo2_kzg_single_verify, zakura_halo2_kzg_single_verify_pinned,
};

fn single_values() -> Vec<u8> {
    encode_field(Fp::from(42)).to_vec()
}

fn multi_values() -> Vec<u8> {
    let mut out = Vec::new();
    for value in [1u64, 2, 2, 4] {
        out.extend_from_slice(&encode_field(Fp::from(value)));
    }
    out
}

fn encode_instances_ffi(
    root: extern "C" fn(
        u32,
        *const u8,
        usize,
        *mut u8,
        usize,
        *mut usize,
    ) -> core::ffi::c_int,
    k: u32,
    values: &[u8],
) -> Vec<u8> {
    let mut len = 0usize;
    assert_eq!(
        root(k, values.as_ptr(), values.len(), core::ptr::null_mut(), 0, &mut len),
        RUSTCRYPTO_ERR_NULL_OUTPUT
    );
    let mut blob = vec![0u8; len];
    assert_eq!(
        root(
            k,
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

#[test]
fn c_abi_single_root_contract() {
    let k = 8u32;
    let values = single_values();
    let witness = values.clone();

    assert_eq!(
        zakura_halo2_kzg_single_prepare(k, core::ptr::null_mut()),
        RUSTCRYPTO_ERR_NULL_OUTPUT
    );
    let mut rejected = 0u64;
    assert_eq!(
        zakura_halo2_kzg_single_prepare(7, &mut rejected),
        RUSTCRYPTO_ERR_INVALID_PARAMETER
    );
    assert_eq!(
        zakura_halo2_kzg_single_prepare(11, &mut rejected),
        RUSTCRYPTO_ERR_INVALID_PARAMETER
    );
    let mut handle = 0u64;
    assert_eq!(
        zakura_halo2_kzg_single_prepare(k, &mut handle),
        RUSTCRYPTO_OK
    );
    assert_ne!(handle, 0);

    // Instances sizing/encoding contract.
    let mut len = 0usize;
    assert_eq!(
        zakura_halo2_kzg_single_instances(
            k,
            values.as_ptr(),
            values.len(),
            core::ptr::null_mut(),
            0,
            &mut len,
        ),
        RUSTCRYPTO_ERR_NULL_OUTPUT
    );
    assert_eq!(len, 68);
    let instances = encode_instances_ffi(zakura_halo2_kzg_single_instances, k, &values);
    assert_eq!(instances.len(), len);
    assert_eq!(&instances[..8], b"RCZKURIN");

    let mut short = vec![0u8; instances.len() - 1];
    assert_eq!(
        zakura_halo2_kzg_single_instances(
            k,
            values.as_ptr(),
            values.len(),
            short.as_mut_ptr(),
            short.len(),
            &mut len,
        ),
        RUSTCRYPTO_ERR_OUTPUT_TOO_SHORT
    );
    assert_eq!(
        zakura_halo2_kzg_single_instances(
            k,
            values.as_ptr(),
            values.len() - 1,
            short.as_mut_ptr(),
            short.len(),
            &mut len,
        ),
        RUSTCRYPTO_ERR_INVALID_LENGTH
    );
    let noncanonical = [0xffu8; 32];
    assert_eq!(
        zakura_halo2_kzg_single_instances(
            k,
            noncanonical.as_ptr(),
            noncanonical.len(),
            short.as_mut_ptr(),
            short.len(),
            &mut len,
        ),
        RUSTCRYPTO_ERR_INVALID_FIELD_ELEMENT
    );

    // Null proof output reports the fixed sizing bound without proving.
    let mut proof_len = 0usize;
    assert_eq!(
        zakura_halo2_kzg_single_prove(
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
    assert_eq!(proof_len, MAX_PROOF_LEN + 64);

    // Wrong witness length rejected before proving.
    let mut proof = vec![0u8; proof_len];
    assert_eq!(
        zakura_halo2_kzg_single_prove(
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
        zakura_halo2_kzg_single_prove(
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
    assert_eq!(&proof[..8], b"RCZKURPF");

    assert_eq!(
        zakura_halo2_kzg_single_verify(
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
        zakura_halo2_kzg_single_verify_pinned(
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
        zakura_halo2_kzg_single_verify_pinned(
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
        zakura_halo2_kzg_single_verify_pinned(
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
    assert_eq!(
        zakura_halo2_kzg_single_verify_pinned(
            handle,
            core::ptr::null(),
            vk_digest.len(),
            proof.as_ptr(),
            proof.len(),
            instances.as_ptr(),
            instances.len(),
        ),
        RUSTCRYPTO_ERR_NULL_INPUT_WITH_DATA
    );

    // Wrong public input.
    let mut wrong_public = instances.clone();
    let last = wrong_public.len() - 1;
    wrong_public[last] ^= 1;
    assert_eq!(
        zakura_halo2_kzg_single_verify(
            handle,
            proof.as_ptr(),
            proof.len(),
            wrong_public.as_ptr(),
            wrong_public.len(),
        ),
        RUSTCRYPTO_ERR_VERIFICATION_FAILED
    );

    // Tampered/truncated/oversized proof and instances.
    let mut tampered = proof.clone();
    let middle = tampered.len() / 2;
    tampered[middle] ^= 1;
    assert!(matches!(
        zakura_halo2_kzg_single_verify(
            handle,
            tampered.as_ptr(),
            tampered.len(),
            instances.as_ptr(),
            instances.len(),
        ),
        RUSTCRYPTO_ERR_VERIFICATION_FAILED | RUSTCRYPTO_ERR_INVALID_PROOF_FORMAT
    ));
    assert!(matches!(
        zakura_halo2_kzg_single_verify(
            handle,
            proof.as_ptr(),
            proof.len() - 1,
            instances.as_ptr(),
            instances.len(),
        ),
        RUSTCRYPTO_ERR_INVALID_LENGTH
            | RUSTCRYPTO_ERR_INVALID_PROOF_FORMAT
            | RUSTCRYPTO_ERR_VERIFICATION_FAILED
    ));
    assert_eq!(
        zakura_halo2_kzg_single_verify(
            handle,
            proof.as_ptr(),
            MAX_PROOF_LEN + 65,
            instances.as_ptr(),
            instances.len(),
        ),
        RUSTCRYPTO_ERR_INVALID_LENGTH
    );
    let oversized_instances = vec![0u8; MAX_INSTANCE_VALUES * 32 + 65];
    assert_eq!(
        zakura_halo2_kzg_single_verify(
            handle,
            proof.as_ptr(),
            proof.len(),
            oversized_instances.as_ptr(),
            oversized_instances.len(),
        ),
        RUSTCRYPTO_ERR_INVALID_LENGTH
    );
    assert_eq!(
        zakura_halo2_kzg_single_verify(
            handle,
            proof.as_ptr(),
            proof.len(),
            instances.as_ptr(),
            instances.len() - 1,
        ),
        RUSTCRYPTO_ERR_INVALID_LENGTH
    );

    registry::release(handle).expect("release single handle");
    assert_eq!(
        zakura_halo2_kzg_single_verify(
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
fn c_abi_multi_root_contract_and_cross_root_isolation() {
    let k = 10u32;
    let values = multi_values();
    let witness = encode_field(Fp::from(1)).to_vec();

    assert_eq!(
        zakura_halo2_kzg_multi_prepare(k, core::ptr::null_mut()),
        RUSTCRYPTO_ERR_NULL_OUTPUT
    );
    let mut rejected = 0u64;
    assert_eq!(
        zakura_halo2_kzg_multi_prepare(9, &mut rejected),
        RUSTCRYPTO_ERR_INVALID_PARAMETER
    );
    assert_eq!(
        zakura_halo2_kzg_multi_prepare(13, &mut rejected),
        RUSTCRYPTO_ERR_INVALID_PARAMETER
    );
    let mut handle = 0u64;
    assert_eq!(
        zakura_halo2_kzg_multi_prepare(k, &mut handle),
        RUSTCRYPTO_OK
    );
    assert_ne!(handle, 0);

    let instances = encode_instances_ffi(zakura_halo2_kzg_multi_instances, k, &values);
    assert_eq!(instances.len(), 168);
    assert_eq!(&instances[..8], b"RCZKURIN");

    let mut proof_len = 0usize;
    assert_eq!(
        zakura_halo2_kzg_multi_prove(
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
    assert_eq!(proof_len, MAX_PROOF_LEN + 64);
    let mut proof = vec![0u8; proof_len];
    assert_eq!(
        zakura_halo2_kzg_multi_prove(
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
    assert_eq!(&proof[..8], b"RCZKURPF");

    assert_eq!(
        zakura_halo2_kzg_multi_verify(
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
        zakura_halo2_kzg_multi_verify_pinned(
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

    // Wrong public value (last scalar low byte).
    let mut wrong_public = instances.clone();
    let last = wrong_public.len() - 1;
    wrong_public[last] ^= 1;
    assert_eq!(
        zakura_halo2_kzg_multi_verify(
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
        zakura_halo2_kzg_multi_verify(
            handle,
            tampered.as_ptr(),
            tampered.len(),
            instances.as_ptr(),
            instances.len(),
        ),
        RUSTCRYPTO_ERR_VERIFICATION_FAILED | RUSTCRYPTO_ERR_INVALID_PROOF_FORMAT
    ));

    // Trailing byte proof envelope.
    let mut trailing = proof.clone();
    trailing.push(0);
    assert_eq!(
        zakura_halo2_kzg_multi_verify(
            handle,
            trailing.as_ptr(),
            trailing.len(),
            instances.as_ptr(),
            instances.len(),
        ),
        RUSTCRYPTO_ERR_INVALID_PROOF_FORMAT
    );

    // Cross-root handle isolation.
    let mut single_handle = 0u64;
    assert_eq!(
        zakura_halo2_kzg_single_prepare(8, &mut single_handle),
        RUSTCRYPTO_OK
    );
    assert_eq!(
        zakura_halo2_kzg_multi_verify(
            single_handle,
            proof.as_ptr(),
            proof.len(),
            instances.as_ptr(),
            instances.len(),
        ),
        RUSTCRYPTO_ERR_VERSION_MISMATCH
    );
    assert_eq!(
        zakura_halo2_kzg_single_verify(
            handle,
            proof.as_ptr(),
            proof.len(),
            instances.as_ptr(),
            instances.len(),
        ),
        RUSTCRYPTO_ERR_VERSION_MISMATCH
    );

    registry::release(single_handle).unwrap();
    registry::release(handle).unwrap();
    assert_eq!(
        zakura_halo2_kzg_multi_verify(
            handle,
            proof.as_ptr(),
            proof.len(),
            instances.as_ptr(),
            instances.len(),
        ),
        RUSTCRYPTO_ERR_INVALID_PARAMETER
    );
}
