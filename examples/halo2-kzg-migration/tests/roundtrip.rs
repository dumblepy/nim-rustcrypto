//! End-to-end single/multi prepare/prove/verify/verifyPinned roundtrips and
//! negative statement checks through public crate/core APIs.
#![cfg(not(feature = "verify-only"))]

use halo2_proofs::pasta::Fp;
use rust_crypto_ffi::zakura::ZakuraError;
use rust_crypto_ffi::zakura::codec::encode_field;
use rust_crypto_ffi::zakura::external::{
    ApprovedCircuit, encode_external_instances, prepare_external, prove_external,
};
use rust_crypto_ffi::zakura::registry::{self, DigestKind};

use halo2_kzg_migration::multi::MultiInstanceCircuit;
use halo2_kzg_migration::single::SingleInstanceCircuit;

fn witness(value: Fp) -> Vec<u8> {
    encode_field(value).to_vec()
}

#[test]
fn single_roundtrip_independent_public_inputs_and_negatives() {
    let k = 8;
    let handle = prepare_external::<SingleInstanceCircuit>(k).expect("prepare single");

    let x = Fp::from(42);
    let witness_blob = witness(x);
    // Public instances are supplied independently by the caller.
    let instances = encode_external_instances::<SingleInstanceCircuit>(k, &[vec![Fp::from(42)]])
        .expect("encode single instances");
    let proof =
        prove_external::<SingleInstanceCircuit>(handle, &witness_blob, &instances).expect("prove");
    assert!(registry::verify(handle, &proof, &instances).expect("verify single"));
    assert_eq!(
        instances,
        encode_external_instances::<SingleInstanceCircuit>(k, &[vec![x]]).unwrap()
    );

    // Wrong public value rejected.
    let wrong_public =
        encode_external_instances::<SingleInstanceCircuit>(k, &[vec![Fp::from(43)]]).unwrap();
    assert!(!registry::verify(handle, &proof, &wrong_public).expect("verify wrong public"));

    // Wrong private witness: either proving fails or the resulting proof does
    // not verify against the public instance.
    match prove_external::<SingleInstanceCircuit>(handle, &witness(Fp::from(43)), &instances) {
        Err(_) => {}
        Ok(bad_proof) => assert!(
            !registry::verify(handle, &bad_proof, &instances).expect("verify wrong witness")
        ),
    }

    // Wrong pinned verifying-key digest rejected.
    let vk_digest =
        registry::digest_for_handle(handle, DigestKind::VerifyingKey).expect("vk digest");
    assert!(registry::verify_pinned(handle, &vk_digest, &proof, &instances).unwrap());
    let mut wrong_digest = vk_digest;
    wrong_digest[0] ^= 0x01;
    assert_eq!(
        registry::verify_pinned(handle, &wrong_digest, &proof, &instances),
        Err(ZakuraError::VerifyingKeyMismatch)
    );

    // Wrong k rejected at profile boundaries.
    assert_eq!(
        prepare_external::<SingleInstanceCircuit>(7),
        Err(ZakuraError::InvalidParameter)
    );
    assert_eq!(
        prepare_external::<SingleInstanceCircuit>(11),
        Err(ZakuraError::InvalidParameter)
    );
    assert_eq!(
        encode_external_instances::<SingleInstanceCircuit>(7, &[vec![x]]),
        Err(ZakuraError::InvalidParameter)
    );
    // In-range k that differs from the prepared handle is a binding mismatch.
    let instances_k9 = encode_external_instances::<SingleInstanceCircuit>(9, &[vec![x]]).unwrap();
    assert_eq!(
        prove_external::<SingleInstanceCircuit>(handle, &witness_blob, &instances_k9),
        Err(ZakuraError::VersionMismatch)
    );
    assert_eq!(
        registry::verify(handle, &proof, &instances_k9),
        Err(ZakuraError::VersionMismatch)
    );

    // Wrong witness length/noncanonical scalar rejected.
    assert_eq!(
        prove_external::<SingleInstanceCircuit>(handle, &witness_blob[..31], &instances),
        Err(ZakuraError::InvalidLength)
    );
    assert_eq!(
        prove_external::<SingleInstanceCircuit>(handle, &[0xff; 32], &instances),
        Err(ZakuraError::InvalidFieldElement)
    );

    // Direct from_witness contract.
    assert_eq!(
        SingleInstanceCircuit::from_witness(&[]).unwrap_err(),
        ZakuraError::InvalidLength
    );
    assert_eq!(
        SingleInstanceCircuit::from_witness(&witness_blob[..31]).unwrap_err(),
        ZakuraError::InvalidLength
    );
    assert_eq!(
        SingleInstanceCircuit::from_witness(&[0u8; 33]).unwrap_err(),
        ZakuraError::InvalidLength
    );
    assert_eq!(
        SingleInstanceCircuit::from_witness(&[0xff; 32]).unwrap_err(),
        ZakuraError::InvalidFieldElement
    );
    assert!(SingleInstanceCircuit::from_witness(&witness_blob).is_ok());

    registry::release(handle).expect("release single");
    assert_eq!(
        registry::verify(handle, &proof, &instances),
        Err(ZakuraError::InvalidHandle)
    );
}

#[test]
fn multi_roundtrip_independent_public_inputs_and_negatives() {
    let k = 10;
    let handle = prepare_external::<MultiInstanceCircuit>(k).expect("prepare multi");

    let start = Fp::from(1);
    let witness_blob = witness(start);
    let instances = encode_external_instances::<MultiInstanceCircuit>(
        k,
        &[
            vec![Fp::from(1), Fp::from(2)],
            vec![Fp::from(2), Fp::from(4)],
        ],
    )
    .expect("encode multi instances");
    let proof =
        prove_external::<MultiInstanceCircuit>(handle, &witness_blob, &instances).expect("prove");
    assert!(registry::verify(handle, &proof, &instances).expect("verify multi"));

    // Wrong public values in either column rejected.
    let wrong_col1 = encode_external_instances::<MultiInstanceCircuit>(
        k,
        &[
            vec![Fp::from(1), Fp::from(2)],
            vec![Fp::from(2), Fp::from(5)],
        ],
    )
    .unwrap();
    assert!(!registry::verify(handle, &proof, &wrong_col1).expect("verify wrong public"));
    let wrong_col0 = encode_external_instances::<MultiInstanceCircuit>(
        k,
        &[
            vec![Fp::from(2), Fp::from(3)],
            vec![Fp::from(2), Fp::from(4)],
        ],
    )
    .unwrap();
    assert!(!registry::verify(handle, &proof, &wrong_col0).expect("verify wrong public 0"));

    // Wrong private start: proving fails or the proof does not verify.
    match prove_external::<MultiInstanceCircuit>(handle, &witness(Fp::from(2)), &instances) {
        Err(_) => {}
        Ok(bad_proof) => assert!(
            !registry::verify(handle, &bad_proof, &instances).expect("verify wrong witness")
        ),
    }

    // Wrong pinned VK digest rejected.
    let vk_digest =
        registry::digest_for_handle(handle, DigestKind::VerifyingKey).expect("vk digest");
    assert!(registry::verify_pinned(handle, &vk_digest, &proof, &instances).unwrap());
    let mut wrong_digest = vk_digest;
    wrong_digest[31] ^= 0x80;
    assert_eq!(
        registry::verify_pinned(handle, &wrong_digest, &proof, &instances),
        Err(ZakuraError::VerifyingKeyMismatch)
    );

    // Wrong k rejected.
    assert_eq!(
        prepare_external::<MultiInstanceCircuit>(9),
        Err(ZakuraError::InvalidParameter)
    );
    assert_eq!(
        prepare_external::<MultiInstanceCircuit>(13),
        Err(ZakuraError::InvalidParameter)
    );
    assert_eq!(
        encode_external_instances::<MultiInstanceCircuit>(
            9,
            &[vec![Fp::from(1), Fp::from(2)], vec![Fp::from(2), Fp::from(4)]]
        ),
        Err(ZakuraError::InvalidParameter)
    );
    let instances_k11 = encode_external_instances::<MultiInstanceCircuit>(
        11,
        &[vec![Fp::from(1), Fp::from(2)], vec![Fp::from(2), Fp::from(4)]],
    )
    .unwrap();
    assert_eq!(
        registry::verify(handle, &proof, &instances_k11),
        Err(ZakuraError::VersionMismatch)
    );

    // Wrong witness length/noncanonical scalar rejected.
    assert_eq!(
        prove_external::<MultiInstanceCircuit>(handle, &witness_blob[..31], &instances),
        Err(ZakuraError::InvalidLength)
    );
    assert_eq!(
        prove_external::<MultiInstanceCircuit>(handle, &[0xff; 32], &instances),
        Err(ZakuraError::InvalidFieldElement)
    );

    // Direct from_witness contract.
    assert_eq!(
        MultiInstanceCircuit::from_witness(&[0u8; 31]).unwrap_err(),
        ZakuraError::InvalidLength
    );
    assert_eq!(
        MultiInstanceCircuit::from_witness(&[0u8; 33]).unwrap_err(),
        ZakuraError::InvalidLength
    );
    assert_eq!(
        MultiInstanceCircuit::from_witness(&[0xff; 32]).unwrap_err(),
        ZakuraError::InvalidFieldElement
    );
    assert!(MultiInstanceCircuit::from_witness(&witness_blob).is_ok());

    registry::release(handle).expect("release multi");
    assert_eq!(
        registry::verify(handle, &proof, &instances),
        Err(ZakuraError::InvalidHandle)
    );
}
