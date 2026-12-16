//! T01 descriptor/digest binding regression for test-local external circuits.
//!
//! These circuits use dedicated ids above `0x1_0000` so they never share the
//! example fixture profiles (`0x2_0001..0x2_0004`) or persistent test state.

use halo2_proofs::circuit::{Layouter, SimpleFloorPlanner, Value};
use halo2_proofs::pasta::Fp;
use halo2_proofs::plonk::{Advice, Circuit, Column, ConstraintSystem, Error, Instance, Selector};
use halo2_proofs::poly::Rotation;
use rust_crypto_ffi::zakura::ZakuraError;
use rust_crypto_ffi::zakura::codec::{encode_field, encode_proof, parse_proof};
use rust_crypto_ffi::zakura::external::{
    ApprovedCircuit, ExternalCircuitProfile, encode_external_instances, prepare_external,
    prove_external,
};
use rust_crypto_ffi::zakura::profile::{DIGEST_LEN, FIELD_LEN};
use rust_crypto_ffi::zakura::registry::{self, DigestKind};
use rust_crypto_ffi::{
    RUSTCRYPTO_ERR_INVALID_PARAMETER, RUSTCRYPTO_ERR_INVALID_VERIFYING_KEY,
    RUSTCRYPTO_ERR_VERIFICATION_FAILED, RUSTCRYPTO_ERR_VERSION_MISMATCH, RUSTCRYPTO_OK,
};

const K: u32 = 8;
const WITNESS_LEN: usize = FIELD_LEN;

#[derive(Clone, Debug, Default)]
struct BindingCircuit {
    x: Value<Fp>,
}

#[derive(Clone)]
struct BindingConfig {
    value: Column<Advice>,
    instance: Column<Instance>,
    s_double: Selector,
}

impl Circuit<Fp> for BindingCircuit {
    type Config = BindingConfig;
    type FloorPlanner = SimpleFloorPlanner;

    fn without_witnesses(&self) -> Self {
        Self::default()
    }

    fn configure(meta: &mut ConstraintSystem<Fp>) -> Self::Config {
        let value = meta.advice_column();
        let instance = meta.instance_column();
        meta.enable_equality(value);
        meta.enable_equality(instance);
        let s_double = meta.selector();
        meta.create_gate("double", |meta| {
            let s = meta.query_selector(s_double);
            let current = meta.query_advice(value, Rotation::cur());
            let next = meta.query_advice(value, Rotation::next());
            vec![s * (current.clone() + current - next)]
        });
        Self::Config {
            value,
            instance,
            s_double,
        }
    }

    fn synthesize(
        &self,
        config: Self::Config,
        mut layouter: impl Layouter<Fp>,
    ) -> Result<(), Error> {
        let out_cell = layouter.assign_region(
            || "double",
            |mut region| {
                config.s_double.enable(&mut region, 0)?;
                region.assign_advice(|| "x", config.value, 0, || self.x)?;
                region.assign_advice(
                    || "out",
                    config.value,
                    1,
                    || self.x.map(|value| value + value),
                )
            },
        )?;
        layouter.constrain_instance(out_cell.cell(), config.instance, 0)
    }
}

macro_rules! binding_profile {
    ($name:ident, $id:expr, $digest:expr, $columns:expr) => {
        #[derive(Clone, Debug, Default)]
        struct $name {
            inner: BindingCircuit,
        }

        impl Circuit<Fp> for $name {
            type Config = BindingConfig;
            type FloorPlanner = SimpleFloorPlanner;

            fn without_witnesses(&self) -> Self {
                Self {
                    inner: BindingCircuit::default(),
                }
            }

            fn configure(meta: &mut ConstraintSystem<Fp>) -> Self::Config {
                <BindingCircuit as Circuit<Fp>>::configure(meta)
            }

            fn synthesize(
                &self,
                config: Self::Config,
                layouter: impl Layouter<Fp>,
            ) -> Result<(), Error> {
                <BindingCircuit as Circuit<Fp>>::synthesize(&self.inner, config, layouter)
            }
        }

        impl ApprovedCircuit for $name {
            const PROFILE: ExternalCircuitProfile = ExternalCircuitProfile::new(
                $id,
                1,
                stringify!($name),
                8,
                10,
                $columns,
                WITNESS_LEN,
                $digest,
            );

            fn from_witness(witness: &[u8]) -> Result<Self, ZakuraError> {
                if witness.len() != WITNESS_LEN {
                    return Err(ZakuraError::InvalidLength);
                }
                Ok(Self {
                    inner: BindingCircuit {
                        x: Value::known(rust_crypto_ffi::zakura::codec::decode_field(witness)?),
                    },
                })
            }
        }
    };
}

binding_profile!(BaseCircuit, 0x3_0001, [0x31; DIGEST_LEN], &[1]);
binding_profile!(AltDigestCircuit, 0x3_0001, [0x32; DIGEST_LEN], &[1]);
binding_profile!(AltShapeCircuit, 0x3_0001, [0x31; DIGEST_LEN], &[2]);

binding_profile!(ConflictDigestA, 0x3_0101, [0x41; DIGEST_LEN], &[1]);
binding_profile!(ConflictDigestB, 0x3_0101, [0x42; DIGEST_LEN], &[1]);
binding_profile!(ConflictShapeA, 0x3_0102, [0x43; DIGEST_LEN], &[1]);
binding_profile!(ConflictShapeB, 0x3_0102, [0x43; DIGEST_LEN], &[2]);
binding_profile!(ShadowBuiltinCircuit, 1, [0x44; DIGEST_LEN], &[1]);

rust_crypto_ffi::external_circuit_ffi!(
    BaseCircuit,
    prepare = binding_base_prepare,
    prove = binding_base_prove,
    verify = binding_base_verify,
    verify_pinned = binding_base_verify_pinned,
    instances = binding_base_instances,
);
rust_crypto_ffi::external_circuit_ffi!(
    AltDigestCircuit,
    prepare = binding_alt_digest_prepare,
    prove = binding_alt_digest_prove,
    verify = binding_alt_digest_verify,
    verify_pinned = binding_alt_digest_verify_pinned,
    instances = binding_alt_digest_instances,
);
rust_crypto_ffi::external_circuit_ffi!(
    AltShapeCircuit,
    prepare = binding_alt_shape_prepare,
    prove = binding_alt_shape_prove,
    verify = binding_alt_shape_verify,
    verify_pinned = binding_alt_shape_verify_pinned,
    instances = binding_alt_shape_instances,
);

fn encode_field_bytes(x: Fp) -> Vec<u8> {
    encode_field(x).to_vec()
}

#[test]
fn descriptor_handle_binding_rejects_mismatch_and_allows_same_reprepare() {
    let x = Fp::from(5);
    let witness = encode_field_bytes(x);
    let instances = encode_external_instances::<BaseCircuit>(K, &[vec![x + x]])
        .expect("instances");

    let mut handle = 0u64;
    assert_eq!(binding_base_prepare(K, &mut handle), RUSTCRYPTO_OK);
    assert_ne!(handle, 0);

    let proof = prove_external::<BaseCircuit>(handle, &witness, &instances).expect("prove");
    assert!(registry::verify(handle, &proof, &instances).expect("verify"));
    assert_eq!(
        binding_base_verify(
            handle,
            proof.as_ptr(),
            proof.len(),
            instances.as_ptr(),
            instances.len(),
        ),
        RUSTCRYPTO_OK
    );

    // Same id/version/shape, different compile-time digest: typed prove and
    // C ABI verify/verifyPinned wrappers reject the handle.
    assert_eq!(
        prove_external::<AltDigestCircuit>(handle, &witness, &instances),
        Err(ZakuraError::VersionMismatch)
    );
    assert_eq!(
        binding_alt_digest_verify(
            handle,
            proof.as_ptr(),
            proof.len(),
            instances.as_ptr(),
            instances.len(),
        ),
        RUSTCRYPTO_ERR_VERSION_MISMATCH
    );

    // Same id/version/digest, different descriptor shape: also rejected.
    assert_eq!(
        prove_external::<AltShapeCircuit>(handle, &witness, &instances),
        Err(ZakuraError::VersionMismatch)
    );
    assert_eq!(
        binding_alt_shape_verify(
            handle,
            proof.as_ptr(),
            proof.len(),
            instances.as_ptr(),
            instances.len(),
        ),
        RUSTCRYPTO_ERR_VERSION_MISMATCH
    );

    // Wrong pin on the matching wrapper is rejected; correct pin succeeds.
    let vk_digest =
        registry::digest_for_handle(handle, DigestKind::VerifyingKey).expect("vk digest");
    assert_eq!(
        binding_alt_digest_verify_pinned(
            handle,
            vk_digest.as_ptr(),
            vk_digest.len(),
            proof.as_ptr(),
            proof.len(),
            instances.as_ptr(),
            instances.len(),
        ),
        RUSTCRYPTO_ERR_VERSION_MISMATCH
    );
    let mut wrong_digest = vk_digest;
    wrong_digest[0] ^= 1;
    assert_eq!(
        binding_base_verify_pinned(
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
        binding_base_verify_pinned(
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

    // Re-preparing the identical compile-time descriptor works and now owns a
    // different handle; the proof verifies with the fresh handle while the
    // swapped-descriptor wrapper still rejects it.
    let handle2 = prepare_external::<BaseCircuit>(K).expect("re-prepare");
    assert_ne!(handle, handle2);
    assert_eq!(
        registry::digest_for_handle(handle2, DigestKind::VerifyingKey).unwrap(),
        vk_digest
    );
    assert_eq!(
        binding_base_verify(
            handle2,
            proof.as_ptr(),
            proof.len(),
            instances.as_ptr(),
            instances.len(),
        ),
        RUSTCRYPTO_OK
    );
    assert_eq!(
        binding_alt_digest_verify(
            handle2,
            proof.as_ptr(),
            proof.len(),
            instances.as_ptr(),
            instances.len(),
        ),
        RUSTCRYPTO_ERR_VERSION_MISMATCH
    );

    // Built-in shadow id is rejected before any profile registration/keygen.
    assert_eq!(
        prepare_external::<ShadowBuiltinCircuit>(K),
        Err(ZakuraError::InvalidParameter)
    );
    assert_eq!(
        ShadowBuiltinCircuit::PROFILE.validate_binding(K),
        Err(ZakuraError::InvalidParameter)
    );

    registry::release(handle).expect("release");
    registry::release(handle2).expect("release");
    assert_eq!(
        binding_base_verify(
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
fn external_verify_rejects_internal_transcript_trailing_bytes() {
    let x = Fp::from(6);
    let witness = encode_field_bytes(x);
    let instances = encode_external_instances::<BaseCircuit>(K, &[vec![x + x]])
        .expect("instances");

    let handle = prepare_external::<BaseCircuit>(K).expect("prepare");
    let proof = prove_external::<BaseCircuit>(handle, &witness, &instances).expect("prove");
    let vk_digest =
        registry::digest_for_handle(handle, DigestKind::VerifyingKey).expect("vk digest");

    assert_eq!(registry::validate_proof(&proof), Ok(()));
    assert!(registry::verify(handle, &proof, &instances).expect("verify"));
    assert!(
        registry::verify_pinned(handle, &vk_digest, &proof, &instances).expect("pinned verify")
    );
    assert_eq!(
        binding_base_verify(
            handle,
            proof.as_ptr(),
            proof.len(),
            instances.as_ptr(),
            instances.len(),
        ),
        RUSTCRYPTO_OK
    );
    assert_eq!(
        binding_base_verify_pinned(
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

    let envelope = parse_proof(&proof).expect("proof envelope");
    let mut payload = envelope.proof.to_vec();
    payload.push(0);
    let trailing = encode_proof(&envelope.header, &payload).expect("trailing envelope");
    assert_eq!(trailing.len(), proof.len() + 1);
    let parsed = parse_proof(&trailing).expect("trailing parse");
    assert_eq!(parsed.header, envelope.header);
    assert_eq!(parsed.proof.len(), envelope.proof.len() + 1);
    assert_eq!(registry::validate_proof(&trailing), Ok(()));

    assert!(!registry::verify(handle, &trailing, &instances).expect("reject trailing"));
    assert!(
        !registry::verify_pinned(handle, &vk_digest, &trailing, &instances)
            .expect("pinned reject trailing")
    );
    assert_eq!(
        binding_base_verify(
            handle,
            trailing.as_ptr(),
            trailing.len(),
            instances.as_ptr(),
            instances.len(),
        ),
        RUSTCRYPTO_ERR_VERIFICATION_FAILED
    );
    assert_eq!(
        binding_base_verify_pinned(
            handle,
            vk_digest.as_ptr(),
            vk_digest.len(),
            trailing.as_ptr(),
            trailing.len(),
            instances.as_ptr(),
            instances.len(),
        ),
        RUSTCRYPTO_ERR_VERIFICATION_FAILED
    );

    registry::release(handle).expect("release");
}

#[test]
fn concurrent_and_shape_conflicting_registration_are_rejected() {
    use std::sync::{Arc, Barrier};

    let barrier = Arc::new(Barrier::new(2));
    let (first, second) = std::thread::scope(|scope| {
        let b1 = Arc::clone(&barrier);
        let t1 = scope.spawn(move || {
            b1.wait();
            prepare_external::<ConflictDigestA>(K)
        });
        let b2 = Arc::clone(&barrier);
        let t2 = scope.spawn(move || {
            b2.wait();
            prepare_external::<ConflictDigestB>(K)
        });
        (t1.join().unwrap(), t2.join().unwrap())
    });
    match (first, second) {
        (Ok(handle), Err(ZakuraError::VersionMismatch))
        | (Err(ZakuraError::VersionMismatch), Ok(handle)) => {
            registry::release(handle).expect("release winner");
        }
        other => panic!("unexpected concurrent registration outcome: {other:?}"),
    }

    let handle = prepare_external::<ConflictShapeA>(K).expect("shape A");
    assert_eq!(
        prepare_external::<ConflictShapeB>(K),
        Err(ZakuraError::VersionMismatch)
    );
    // Identical duplicate contract reuses the registered profile.
    let duplicate = prepare_external::<ConflictShapeA>(K).expect("shape A duplicate");
    registry::release(handle).expect("release");
    registry::release(duplicate).expect("release");
}
