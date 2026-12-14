//! End-to-end test of the experimental Pasta / Zakura external circuit.
//!
//! Everything here goes through public crate APIs: no library source is touched
//! and no private adapter state is inspected.

use halo2_proofs::pasta::Fp;
use rust_crypto_ffi::zakura::ZakuraError;
use rust_crypto_ffi::zakura::codec::encode_field;
use rust_crypto_ffi::zakura::external::{
    ApprovedCircuit, encode_external_instances, prepare_external, prove_external,
};
use rust_crypto_ffi::zakura::registry;
use zakura_external_circuit::SquareCircuit;

/// Smallest `k` accepted by the example profile.
const K: u32 = 8;

fn witness(x: Fp) -> Vec<u8> {
    encode_field(x).to_vec()
}

fn instances(y: Fp) -> Vec<u8> {
    encode_external_instances::<SquareCircuit>(K, &[vec![y]]).expect("encode instances")
}

#[test]
fn prepare_prove_verify_roundtrip_and_negative_paths() {
    let handle = prepare_external::<SquareCircuit>(K).expect("prepare");

    let x = Fp::from(21);
    let y = x * x;
    let instance_blob = instances(y);
    let witness_blob = witness(x);

    let proof =
        prove_external::<SquareCircuit>(handle, &witness_blob, &instance_blob).expect("prove");
    assert!(
        registry::verify(handle, &proof, &instance_blob).expect("verify"),
        "valid proof must verify against the public output"
    );

    // Wrong public output.
    let wrong_instance = instances(y + Fp::from(1));
    assert!(
        !registry::verify(handle, &proof, &wrong_instance).expect("verify wrong instance"),
        "proof must not verify against a different public output"
    );

    // Wrong witness length is rejected before decoding.
    assert_eq!(
        prove_external::<SquareCircuit>(handle, &witness_blob[..31], &instance_blob),
        Err(ZakuraError::InvalidLength)
    );

    // Non-canonical private witness encoding is rejected while proving.
    let mut noncanonical = witness(Fp::from(2));
    noncanonical[0] = 0xff;
    assert_eq!(
        prove_external::<SquareCircuit>(handle, &noncanonical, &instance_blob),
        Err(ZakuraError::InvalidFieldElement)
    );

    // Wrong private witness: `x + 1` does not satisfy `y = x^2` for the
    // committed public output.  Upstream 4.0.0 `create_proof` does not run a
    // satisfaction check, so the mismatch surfaces at verification time.
    let wrong_x = x + Fp::from(1);
    match prove_external::<SquareCircuit>(handle, &witness(wrong_x), &instance_blob) {
        Err(_) => {}
        Ok(wrong_witness_proof) => assert!(
            !registry::verify(handle, &wrong_witness_proof, &instance_blob)
                .expect("verify wrong witness"),
            "proof from a witness that violates the relation must not verify"
        ),
    }

    // Tampered proof bytes are rejected (either as a format error or as a
    // failed verification).
    let mut tampered = proof.clone();
    let last = tampered.len() - 1;
    tampered[last] ^= 1;
    assert!(matches!(
        registry::verify(handle, &tampered, &instance_blob),
        Ok(false) | Err(_)
    ));

    // Release and reject the stale handle.
    registry::release(handle).expect("release");
    assert_eq!(
        registry::verify(handle, &proof, &instance_blob),
        Err(ZakuraError::InvalidHandle)
    );
    assert_eq!(
        prove_external::<SquareCircuit>(handle, &witness_blob, &instance_blob),
        Err(ZakuraError::InvalidHandle)
    );
}

#[test]
fn from_witness_rejects_wrong_length_and_noncanonical_values() {
    assert_eq!(
        SquareCircuit::from_witness(&[0u8; 31]).unwrap_err(),
        ZakuraError::InvalidLength
    );
    assert_eq!(
        SquareCircuit::from_witness(&[0u8; 33]).unwrap_err(),
        ZakuraError::InvalidLength
    );
    assert_eq!(
        SquareCircuit::from_witness(&[0xff; 32]).unwrap_err(),
        ZakuraError::InvalidFieldElement
    );
    assert!(SquareCircuit::from_witness(&witness(Fp::from(9))).is_ok());
}
