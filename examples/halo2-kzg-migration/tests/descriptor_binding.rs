//! Descriptor digest/shape mismatch regression for test-local alternate
//! circuits sharing the single-instance id/version (`0x2_1001`, version 1).
//!
//! The base profile is registered first so the conflicting test-local
//! descriptors are rejected with `VersionMismatch` from both typed and C ABI
//! wrappers.
#![cfg(not(feature = "verify-only"))]

use halo2_proofs::pasta::Fp;
use halo2_proofs::plonk::{Circuit, ConstraintSystem};
use rust_crypto_ffi::zakura::ZakuraError;
use rust_crypto_ffi::zakura::codec::encode_field;
use rust_crypto_ffi::zakura::external::{
    ApprovedCircuit, ExternalCircuitProfile, encode_external_instances, prepare_external,
    prove_external,
};
use rust_crypto_ffi::zakura::profile::DIGEST_LEN;
use rust_crypto_ffi::zakura::registry::{self, DigestKind};
use rust_crypto_ffi::{
    RUSTCRYPTO_ERR_INVALID_VERIFYING_KEY, RUSTCRYPTO_ERR_VERSION_MISMATCH, RUSTCRYPTO_OK,
};

use halo2_kzg_migration::ffi::{
    zakura_halo2_kzg_single_verify, zakura_halo2_kzg_single_verify_pinned,
};
use halo2_kzg_migration::single::{
    CIRCUIT_DIGEST, CIRCUIT_ID, CIRCUIT_VERSION, NAME, SingleConfig, SingleInstanceCircuit,
};

const K: u32 = 8;

#[derive(Clone, Debug, Default)]
struct AltDigestSingle {
    inner: SingleInstanceCircuit,
}

impl Circuit<Fp> for AltDigestSingle {
    type Config = SingleConfig;
    type FloorPlanner = halo2_proofs::circuit::SimpleFloorPlanner;

    fn without_witnesses(&self) -> Self {
        Self {
            inner: SingleInstanceCircuit::default(),
        }
    }

    fn configure(meta: &mut ConstraintSystem<Fp>) -> Self::Config {
        <SingleInstanceCircuit as Circuit<Fp>>::configure(meta)
    }

    fn synthesize(
        &self,
        config: Self::Config,
        layouter: impl halo2_proofs::circuit::Layouter<Fp>,
    ) -> Result<(), halo2_proofs::plonk::Error> {
        <SingleInstanceCircuit as Circuit<Fp>>::synthesize(&self.inner, config, layouter)
    }
}

impl ApprovedCircuit for AltDigestSingle {
    const PROFILE: ExternalCircuitProfile = ExternalCircuitProfile::new(
        CIRCUIT_ID,
        CIRCUIT_VERSION,
        "alt-digest-single",
        8,
        10,
        &[1],
        32,
        [0xA2; DIGEST_LEN],
    );

    fn from_witness(witness: &[u8]) -> Result<Self, ZakuraError> {
        Ok(Self {
            inner: SingleInstanceCircuit::from_witness(witness)?,
        })
    }
}

#[derive(Clone, Debug, Default)]
struct AltShapeSingle {
    inner: SingleInstanceCircuit,
}

impl Circuit<Fp> for AltShapeSingle {
    type Config = SingleConfig;
    type FloorPlanner = halo2_proofs::circuit::SimpleFloorPlanner;

    fn without_witnesses(&self) -> Self {
        Self {
            inner: SingleInstanceCircuit::default(),
        }
    }

    fn configure(meta: &mut ConstraintSystem<Fp>) -> Self::Config {
        <SingleInstanceCircuit as Circuit<Fp>>::configure(meta)
    }

    fn synthesize(
        &self,
        config: Self::Config,
        layouter: impl halo2_proofs::circuit::Layouter<Fp>,
    ) -> Result<(), halo2_proofs::plonk::Error> {
        <SingleInstanceCircuit as Circuit<Fp>>::synthesize(&self.inner, config, layouter)
    }
}

impl ApprovedCircuit for AltShapeSingle {
    const PROFILE: ExternalCircuitProfile = ExternalCircuitProfile::new(
        CIRCUIT_ID,
        CIRCUIT_VERSION,
        "alt-shape-single",
        8,
        10,
        &[2],
        32,
        CIRCUIT_DIGEST,
    );

    fn from_witness(witness: &[u8]) -> Result<Self, ZakuraError> {
        Ok(Self {
            inner: SingleInstanceCircuit::from_witness(witness)?,
        })
    }
}

mod alt_ffi {
    use super::{AltDigestSingle, AltShapeSingle};

    rust_crypto_ffi::external_circuit_ffi!(
        AltDigestSingle,
        prepare = alt_digest_prepare,
        prove = alt_digest_prove,
        verify = alt_digest_verify,
        verify_pinned = alt_digest_verify_pinned,
        instances = alt_digest_instances,
    );
    rust_crypto_ffi::external_circuit_ffi!(
        AltShapeSingle,
        prepare = alt_shape_prepare,
        prove = alt_shape_prove,
        verify = alt_shape_verify,
        verify_pinned = alt_shape_verify_pinned,
        instances = alt_shape_instances,
    );
}

#[test]
fn descriptor_digest_and_shape_mismatch_rejected() {
    let _ = NAME;
    assert_eq!(SingleInstanceCircuit::PROFILE.circuit_id, 0x2_1001);
    assert_eq!(SingleInstanceCircuit::PROFILE.circuit_version, 1);

    let handle = prepare_external::<SingleInstanceCircuit>(K).expect("prepare base");
    let witness = encode_field(Fp::from(42)).to_vec();
    let instances = encode_external_instances::<SingleInstanceCircuit>(K, &[vec![Fp::from(42)]])
        .expect("instances");
    let proof = prove_external::<SingleInstanceCircuit>(handle, &witness, &instances)
        .expect("prove base");
    assert!(registry::verify(handle, &proof, &instances).unwrap());
    let vk_digest =
        registry::digest_for_handle(handle, DigestKind::VerifyingKey).expect("vk digest");

    // Same id/version/shape, different circuit_digest.
    assert_eq!(
        prove_external::<AltDigestSingle>(handle, &witness, &instances),
        Err(ZakuraError::VersionMismatch)
    );
    assert_eq!(
        prepare_external::<AltDigestSingle>(K),
        Err(ZakuraError::VersionMismatch)
    );
    assert_eq!(
        alt_ffi::alt_digest_verify(
            handle,
            proof.as_ptr(),
            proof.len(),
            instances.as_ptr(),
            instances.len(),
        ),
        RUSTCRYPTO_ERR_VERSION_MISMATCH
    );
    assert_eq!(
        alt_ffi::alt_digest_verify_pinned(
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
    let mut scratch = proof.clone();
    let mut scratch_len = 0usize;
    assert_eq!(
        alt_ffi::alt_digest_prove(
            handle,
            witness.as_ptr(),
            witness.len(),
            instances.as_ptr(),
            instances.len(),
            scratch.as_mut_ptr(),
            scratch.len(),
            &mut scratch_len,
        ),
        RUSTCRYPTO_ERR_VERSION_MISMATCH
    );

    // Same id/version/digest, different instance shape.
    assert_eq!(
        prove_external::<AltShapeSingle>(handle, &witness, &instances),
        Err(ZakuraError::VersionMismatch)
    );
    assert_eq!(
        prepare_external::<AltShapeSingle>(K),
        Err(ZakuraError::VersionMismatch)
    );
    assert_eq!(
        alt_ffi::alt_shape_verify(
            handle,
            proof.as_ptr(),
            proof.len(),
            instances.as_ptr(),
            instances.len(),
        ),
        RUSTCRYPTO_ERR_VERSION_MISMATCH
    );
    assert_eq!(
        alt_ffi::alt_shape_verify_pinned(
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

    // Base wrapper still accepts the honest proof; wrong pin is rejected.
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
    let mut wrong_digest = vk_digest;
    wrong_digest[0] ^= 0x01;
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
            vk_digest.len(),
            proof.as_ptr(),
            proof.len(),
            instances.as_ptr(),
            instances.len(),
        ),
        RUSTCRYPTO_OK
    );

    registry::release(handle).unwrap();
}
