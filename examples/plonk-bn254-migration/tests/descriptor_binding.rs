//! Profile constants, digest framing/distinctness, descriptor-conflict and
//! wrong-circuit handle mismatch tests for the three migrated circuits.
#![cfg(not(feature = "verify-only"))]

use halo2_proofs::circuit::{Layouter, SimpleFloorPlanner};
use halo2_proofs::pasta::Fp;
use halo2_proofs::plonk::{Circuit, ConstraintSystem, Error};
use rust_crypto_ffi::zakura::codec::{encode_field, sha256};
use rust_crypto_ffi::zakura::external::{
    ApprovedCircuit, ExternalCircuitProfile, encode_external_instances, prepare_external,
    prove_external,
};
use rust_crypto_ffi::zakura::profile::{DIGEST_LEN, EXTERNAL_CIRCUIT_ID_BASE};
use rust_crypto_ffi::zakura::registry::{self};
use rust_crypto_ffi::zakura::ZakuraError;
use rust_crypto_ffi::RUSTCRYPTO_ERR_VERSION_MISMATCH;

use plonk_bn254_migration::add::{
    AddCircuit, AddConfig, CIRCUIT_DIGEST as ADD_DIGEST, CIRCUIT_ID as ADD_ID,
    CIRCUIT_VERSION as ADD_VERSION, DIGEST_FRAMING as ADD_FRAMING,
    INSTANCE_COLUMNS as ADD_INSTANCE_COLUMNS, MAX_K as ADD_MAX_K, MIN_K as ADD_MIN_K,
    NAME as ADD_NAME, WITNESS_LEN as ADD_WITNESS_LEN,
};
use plonk_bn254_migration::ffi::{
    zakura_plonk_bn254_add_verify, zakura_plonk_bn254_mul_add_verify,
    zakura_plonk_bn254_u128_verify, zakura_plonk_bn254_u128_verify_pinned,
};
use plonk_bn254_migration::mul_add::{
    CIRCUIT_DIGEST as MUL_ADD_DIGEST, CIRCUIT_ID as MUL_ADD_ID,
    CIRCUIT_VERSION as MUL_ADD_VERSION, DIGEST_FRAMING as MUL_ADD_FRAMING,
    INSTANCE_COLUMNS as MUL_ADD_INSTANCE_COLUMNS, MAX_K as MUL_ADD_MAX_K,
    MIN_K as MUL_ADD_MIN_K, MulAddCircuit, NAME as MUL_ADD_NAME,
    WITNESS_LEN as MUL_ADD_WITNESS_LEN,
};
use plonk_bn254_migration::u128_conservation::{
    CIRCUIT_DIGEST as U128_DIGEST, CIRCUIT_ID as U128_ID, CIRCUIT_VERSION as U128_VERSION,
    DIGEST_FRAMING as U128_FRAMING, INSTANCE_COLUMNS as U128_INSTANCE_COLUMNS,
    MAX_K as U128_MAX_K, MIN_K as U128_MIN_K, U128ConservationCircuit,
    NAME as U128_NAME, WITNESS_LEN as U128_WITNESS_LEN,
};

#[test]
fn profile_constants_digests_and_framing() {
    assert_eq!(ADD_ID, 0x2_2001);
    assert_eq!(ADD_VERSION, 1);
    assert_eq!(ADD_NAME, "plonk-bn254-add-ipa-migration");
    assert_eq!(ADD_MIN_K, 8);
    assert_eq!(ADD_MAX_K, 10);
    assert_eq!(ADD_WITNESS_LEN, 64);
    assert_eq!(ADD_INSTANCE_COLUMNS, &[1]);

    assert_eq!(MUL_ADD_ID, 0x2_2002);
    assert_eq!(MUL_ADD_VERSION, 1);
    assert_eq!(MUL_ADD_NAME, "plonk-bn254-muladd-ipa-migration");
    assert_eq!(MUL_ADD_MIN_K, 8);
    assert_eq!(MUL_ADD_MAX_K, 10);
    assert_eq!(MUL_ADD_WITNESS_LEN, 64);
    assert_eq!(MUL_ADD_INSTANCE_COLUMNS, &[1]);

    assert_eq!(U128_ID, 0x2_2003);
    assert_eq!(U128_VERSION, 1);
    assert_eq!(U128_NAME, "plonk-bn254-u128-conservation-ipa-migration");
    assert_eq!(U128_MIN_K, 9);
    assert_eq!(U128_MAX_K, 11);
    assert_eq!(U128_WITNESS_LEN, 64);
    assert_eq!(U128_INSTANCE_COLUMNS, &[2]);

    for id in [ADD_ID, MUL_ADD_ID, U128_ID] {
        assert!(id >= EXTERNAL_CIRCUIT_ID_BASE);
        assert_ne!(id, 0x2_1001);
        assert_ne!(id, 0x2_1002);
    }
    assert_ne!(ADD_ID, MUL_ADD_ID);
    assert_ne!(ADD_ID, U128_ID);
    assert_ne!(MUL_ADD_ID, U128_ID);

    assert!(!ADD_FRAMING.ends_with('\n'));
    assert!(!MUL_ADD_FRAMING.ends_with('\n'));
    assert!(!U128_FRAMING.ends_with('\n'));
    assert_eq!(sha256(ADD_FRAMING.as_bytes()), ADD_DIGEST);
    assert_eq!(sha256(MUL_ADD_FRAMING.as_bytes()), MUL_ADD_DIGEST);
    assert_eq!(sha256(U128_FRAMING.as_bytes()), U128_DIGEST);

    assert_ne!(ADD_DIGEST, MUL_ADD_DIGEST);
    assert_ne!(ADD_DIGEST, U128_DIGEST);
    assert_ne!(MUL_ADD_DIGEST, U128_DIGEST);
    for digest in [ADD_DIGEST, MUL_ADD_DIGEST, U128_DIGEST] {
        assert_ne!(digest, [0u8; DIGEST_LEN]);
        assert_ne!(digest, [0xA1u8; DIGEST_LEN]);
        assert_ne!(digest, [0xB2u8; DIGEST_LEN]);
    }

    let add = AddCircuit::PROFILE;
    assert_eq!(add.circuit_id, ADD_ID);
    assert_eq!(add.circuit_version, ADD_VERSION);
    assert_eq!(add.name, ADD_NAME);
    assert_eq!(add.min_k, ADD_MIN_K);
    assert_eq!(add.max_k, ADD_MAX_K);
    assert_eq!(add.instance_columns, ADD_INSTANCE_COLUMNS);
    assert_eq!(add.witness_len, ADD_WITNESS_LEN);
    assert_eq!(add.circuit_digest, ADD_DIGEST);
    assert_eq!(add.validate_binding(ADD_MIN_K), Ok(()));
    assert_eq!(
        add.validate_binding(ADD_MIN_K - 1),
        Err(ZakuraError::InvalidParameter)
    );
    assert_eq!(
        add.validate_binding(ADD_MAX_K + 1),
        Err(ZakuraError::InvalidParameter)
    );

    let mul_add = MulAddCircuit::PROFILE;
    assert_eq!(mul_add.circuit_id, MUL_ADD_ID);
    assert_eq!(mul_add.circuit_version, MUL_ADD_VERSION);
    assert_eq!(mul_add.name, MUL_ADD_NAME);
    assert_eq!(mul_add.instance_columns, MUL_ADD_INSTANCE_COLUMNS);
    assert_eq!(mul_add.witness_len, MUL_ADD_WITNESS_LEN);
    assert_eq!(mul_add.circuit_digest, MUL_ADD_DIGEST);

    let u128 = U128ConservationCircuit::PROFILE;
    assert_eq!(u128.circuit_id, U128_ID);
    assert_eq!(u128.circuit_version, U128_VERSION);
    assert_eq!(u128.name, U128_NAME);
    assert_eq!(u128.instance_columns, U128_INSTANCE_COLUMNS);
    assert_eq!(u128.witness_len, U128_WITNESS_LEN);
    assert_eq!(u128.circuit_digest, U128_DIGEST);
    assert_eq!(u128.validate_binding(U128_MIN_K), Ok(()));
    assert_eq!(
        u128.validate_binding(U128_MIN_K - 1),
        Err(ZakuraError::InvalidParameter)
    );
    assert_eq!(
        u128.validate_binding(U128_MAX_K + 1),
        Err(ZakuraError::InvalidParameter)
    );
}

#[derive(Clone, Debug, Default)]
struct AltDigestAdd {
    inner: AddCircuit,
}

impl Circuit<Fp> for AltDigestAdd {
    type Config = AddConfig;
    type FloorPlanner = SimpleFloorPlanner;

    fn without_witnesses(&self) -> Self {
        Self {
            inner: AddCircuit::default(),
        }
    }

    fn configure(meta: &mut ConstraintSystem<Fp>) -> Self::Config {
        <AddCircuit as Circuit<Fp>>::configure(meta)
    }

    fn synthesize(
        &self,
        config: Self::Config,
        layouter: impl Layouter<Fp>,
    ) -> Result<(), Error> {
        <AddCircuit as Circuit<Fp>>::synthesize(&self.inner, config, layouter)
    }
}

impl ApprovedCircuit for AltDigestAdd {
    const PROFILE: ExternalCircuitProfile = ExternalCircuitProfile::new(
        ADD_ID,
        ADD_VERSION,
        "alt-digest-add",
        ADD_MIN_K,
        ADD_MAX_K,
        ADD_INSTANCE_COLUMNS,
        ADD_WITNESS_LEN,
        [0x55; DIGEST_LEN],
    );

    fn from_witness(witness: &[u8]) -> Result<Self, ZakuraError> {
        Ok(Self {
            inner: AddCircuit::from_witness(witness)?,
        })
    }
}

#[test]
fn wrong_circuit_handles_and_descriptor_conflicts_are_rejected() {
    let add_witness = [
        encode_field(Fp::from(3u64)),
        encode_field(Fp::from(5u64)),
    ]
    .concat();
    let mul_add_witness = add_witness.clone();
    let mut u128_witness = Vec::new();
    for value in [7u128, 11, 5, 13] {
        u128_witness.extend_from_slice(&value.to_le_bytes());
    }

    let add_handle = prepare_external::<AddCircuit>(8).expect("prepare add");
    let mul_add_handle = prepare_external::<MulAddCircuit>(8).expect("prepare mul_add");
    let u128_handle = prepare_external::<U128ConservationCircuit>(9).expect("prepare u128");

    let add_instances =
        encode_external_instances::<AddCircuit>(8, &[vec![Fp::from(8u64)]]).unwrap();
    let mul_add_instances =
        encode_external_instances::<MulAddCircuit>(8, &[vec![Fp::from(18u64)]]).unwrap();
    let u128_instances = encode_external_instances::<U128ConservationCircuit>(
        9,
        &[vec![Fp::from(18u64), Fp::from(18u64)]],
    )
    .unwrap();

    let add_proof =
        prove_external::<AddCircuit>(add_handle, &add_witness, &add_instances).unwrap();
    let mul_add_proof =
        prove_external::<MulAddCircuit>(mul_add_handle, &mul_add_witness, &mul_add_instances)
            .unwrap();
    let u128_proof = prove_external::<U128ConservationCircuit>(
        u128_handle,
        &u128_witness,
        &u128_instances,
    )
    .unwrap();

    // Typed proving rejects a handle prepared for another circuit.
    assert_eq!(
        prove_external::<MulAddCircuit>(add_handle, &mul_add_witness, &mul_add_instances),
        Err(ZakuraError::VersionMismatch)
    );
    assert_eq!(
        prove_external::<U128ConservationCircuit>(mul_add_handle, &u128_witness, &u128_instances),
        Err(ZakuraError::VersionMismatch)
    );

    // Shared registry verification rejects cross-circuit proof/instances.
    assert_eq!(
        registry::verify(add_handle, &mul_add_proof, &mul_add_instances),
        Err(ZakuraError::VersionMismatch)
    );
    assert_eq!(
        registry::verify(mul_add_handle, &u128_proof, &u128_instances),
        Err(ZakuraError::VersionMismatch)
    );

    // Each C ABI verify root checks its own compile-time descriptor against
    // the handle, so another circuit's handle is rejected even with that
    // circuit's own valid proof.
    assert_eq!(
        zakura_plonk_bn254_mul_add_verify(
            add_handle,
            mul_add_proof.as_ptr(),
            mul_add_proof.len(),
            mul_add_instances.as_ptr(),
            mul_add_instances.len(),
        ),
        RUSTCRYPTO_ERR_VERSION_MISMATCH
    );
    assert_eq!(
        zakura_plonk_bn254_add_verify(
            mul_add_handle,
            add_proof.as_ptr(),
            add_proof.len(),
            add_instances.as_ptr(),
            add_instances.len(),
        ),
        RUSTCRYPTO_ERR_VERSION_MISMATCH
    );
    assert_eq!(
        zakura_plonk_bn254_u128_verify(
            add_handle,
            u128_proof.as_ptr(),
            u128_proof.len(),
            u128_instances.as_ptr(),
            u128_instances.len(),
        ),
        RUSTCRYPTO_ERR_VERSION_MISMATCH
    );
    let add_vk_digest = registry::digest_for_handle(add_handle, registry::DigestKind::VerifyingKey)
        .unwrap();
    assert_eq!(
        zakura_plonk_bn254_u128_verify_pinned(
            add_handle,
            add_vk_digest.as_ptr(),
            add_vk_digest.len(),
            u128_proof.as_ptr(),
            u128_proof.len(),
            u128_instances.as_ptr(),
            u128_instances.len(),
        ),
        RUSTCRYPTO_ERR_VERSION_MISMATCH
    );

    // Same id/version/shape but a different compile-time digest conflicts with
    // the already-registered base profile and is rejected with VersionMismatch.
    assert_eq!(
        prepare_external::<AltDigestAdd>(8),
        Err(ZakuraError::VersionMismatch)
    );
    assert_eq!(
        prove_external::<AltDigestAdd>(add_handle, &add_witness, &add_instances),
        Err(ZakuraError::VersionMismatch)
    );

    registry::release(add_handle).unwrap();
    registry::release(mul_add_handle).unwrap();
    registry::release(u128_handle).unwrap();
}
