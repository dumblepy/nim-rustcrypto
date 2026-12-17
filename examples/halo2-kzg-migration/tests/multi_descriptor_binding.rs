//! Descriptor digest/shape mismatch and versioned-profile registration tests
//! for the multi circuit `0x2_1002` revision 2.
//!
//! - Base profile `(0x2_1002, 2)` is registered first.
//! - Same id/version with a different digest or instance shape is rejected
//!   with `VersionMismatch` through typed and C ABI wrappers.
//! - Version 0 is reserved/rejected; non-zero revisions such as version 1
//!   coexist as distinct `(id, version)` profiles and cross-version handles
//!   remain isolated.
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
    RUSTCRYPTO_ERR_VERSION_MISMATCH, RUSTCRYPTO_OK,
};

use halo2_kzg_migration::ffi::{
    zakura_halo2_kzg_multi_verify, zakura_halo2_kzg_multi_verify_pinned,
};
use halo2_kzg_migration::multi::{
    CIRCUIT_DIGEST, CIRCUIT_ID, CIRCUIT_VERSION, MultiConfig, MultiInstanceCircuit,
};

const K: u32 = 10;

#[derive(Clone, Debug, Default)]
struct AltDigestMulti {
    inner: MultiInstanceCircuit,
}

impl Circuit<Fp> for AltDigestMulti {
    type Config = MultiConfig;
    type FloorPlanner = halo2_proofs::circuit::SimpleFloorPlanner;

    fn without_witnesses(&self) -> Self {
        Self {
            inner: MultiInstanceCircuit::default(),
        }
    }

    fn configure(meta: &mut ConstraintSystem<Fp>) -> Self::Config {
        <MultiInstanceCircuit as Circuit<Fp>>::configure(meta)
    }

    fn synthesize(
        &self,
        config: Self::Config,
        layouter: impl halo2_proofs::circuit::Layouter<Fp>,
    ) -> Result<(), halo2_proofs::plonk::Error> {
        <MultiInstanceCircuit as Circuit<Fp>>::synthesize(&self.inner, config, layouter)
    }
}

impl ApprovedCircuit for AltDigestMulti {
    const PROFILE: ExternalCircuitProfile = ExternalCircuitProfile::new(
        CIRCUIT_ID,
        CIRCUIT_VERSION,
        "alt-digest-multi-v2",
        10,
        12,
        &[2, 2],
        32,
        [0x11; DIGEST_LEN],
    );

    fn from_witness(witness: &[u8]) -> Result<Self, ZakuraError> {
        Ok(Self {
            inner: MultiInstanceCircuit::from_witness(witness)?,
        })
    }
}

#[derive(Clone, Debug, Default)]
struct AltShapeMulti {
    inner: MultiInstanceCircuit,
}

impl Circuit<Fp> for AltShapeMulti {
    type Config = MultiConfig;
    type FloorPlanner = halo2_proofs::circuit::SimpleFloorPlanner;

    fn without_witnesses(&self) -> Self {
        Self {
            inner: MultiInstanceCircuit::default(),
        }
    }

    fn configure(meta: &mut ConstraintSystem<Fp>) -> Self::Config {
        <MultiInstanceCircuit as Circuit<Fp>>::configure(meta)
    }

    fn synthesize(
        &self,
        config: Self::Config,
        layouter: impl halo2_proofs::circuit::Layouter<Fp>,
    ) -> Result<(), halo2_proofs::plonk::Error> {
        <MultiInstanceCircuit as Circuit<Fp>>::synthesize(&self.inner, config, layouter)
    }
}

impl ApprovedCircuit for AltShapeMulti {
    const PROFILE: ExternalCircuitProfile = ExternalCircuitProfile::new(
        CIRCUIT_ID,
        CIRCUIT_VERSION,
        "alt-shape-multi-v2",
        10,
        12,
        &[2, 1],
        32,
        CIRCUIT_DIGEST,
    );

    fn from_witness(witness: &[u8]) -> Result<Self, ZakuraError> {
        Ok(Self {
            inner: MultiInstanceCircuit::from_witness(witness)?,
        })
    }
}

#[derive(Clone, Debug, Default)]
struct AltV1Multi {
    inner: MultiInstanceCircuit,
}

impl Circuit<Fp> for AltV1Multi {
    type Config = MultiConfig;
    type FloorPlanner = halo2_proofs::circuit::SimpleFloorPlanner;

    fn without_witnesses(&self) -> Self {
        Self {
            inner: MultiInstanceCircuit::default(),
        }
    }

    fn configure(meta: &mut ConstraintSystem<Fp>) -> Self::Config {
        <MultiInstanceCircuit as Circuit<Fp>>::configure(meta)
    }

    fn synthesize(
        &self,
        config: Self::Config,
        layouter: impl halo2_proofs::circuit::Layouter<Fp>,
    ) -> Result<(), halo2_proofs::plonk::Error> {
        <MultiInstanceCircuit as Circuit<Fp>>::synthesize(&self.inner, config, layouter)
    }
}

impl ApprovedCircuit for AltV1Multi {
    const PROFILE: ExternalCircuitProfile = ExternalCircuitProfile::new(
        CIRCUIT_ID,
        1,
        "alt-v1-multi-registration",
        10,
        12,
        &[2, 2],
        32,
        [0xB2; DIGEST_LEN],
    );

    fn from_witness(witness: &[u8]) -> Result<Self, ZakuraError> {
        Ok(Self {
            inner: MultiInstanceCircuit::from_witness(witness)?,
        })
    }
}

#[derive(Clone, Debug, Default)]
struct AltZeroVersionMulti {
    inner: MultiInstanceCircuit,
}

impl Circuit<Fp> for AltZeroVersionMulti {
    type Config = MultiConfig;
    type FloorPlanner = halo2_proofs::circuit::SimpleFloorPlanner;

    fn without_witnesses(&self) -> Self {
        Self {
            inner: MultiInstanceCircuit::default(),
        }
    }

    fn configure(meta: &mut ConstraintSystem<Fp>) -> Self::Config {
        <MultiInstanceCircuit as Circuit<Fp>>::configure(meta)
    }

    fn synthesize(
        &self,
        config: Self::Config,
        layouter: impl halo2_proofs::circuit::Layouter<Fp>,
    ) -> Result<(), halo2_proofs::plonk::Error> {
        <MultiInstanceCircuit as Circuit<Fp>>::synthesize(&self.inner, config, layouter)
    }
}

impl ApprovedCircuit for AltZeroVersionMulti {
    const PROFILE: ExternalCircuitProfile = ExternalCircuitProfile::new(
        CIRCUIT_ID,
        0,
        "alt-zero-version-multi",
        10,
        12,
        &[2, 2],
        32,
        CIRCUIT_DIGEST,
    );

    fn from_witness(witness: &[u8]) -> Result<Self, ZakuraError> {
        Ok(Self {
            inner: MultiInstanceCircuit::from_witness(witness)?,
        })
    }
}

mod alt_ffi {
    use super::{AltDigestMulti, AltShapeMulti};

    rust_crypto_ffi::external_circuit_ffi!(
        AltDigestMulti,
        prepare = alt_digest_multi_prepare,
        prove = alt_digest_multi_prove,
        verify = alt_digest_multi_verify,
        verify_pinned = alt_digest_multi_verify_pinned,
        instances = alt_digest_multi_instances,
    );
    rust_crypto_ffi::external_circuit_ffi!(
        AltShapeMulti,
        prepare = alt_shape_multi_prepare,
        prove = alt_shape_multi_prove,
        verify = alt_shape_multi_verify,
        verify_pinned = alt_shape_multi_verify_pinned,
        instances = alt_shape_multi_instances,
    );
}

#[test]
fn multi_v2_descriptor_mismatches_and_version_registration() {
    assert_eq!(MultiInstanceCircuit::PROFILE.circuit_id, 0x2_1002);
    assert_eq!(MultiInstanceCircuit::PROFILE.circuit_version, 2);
    assert_eq!(MultiInstanceCircuit::PROFILE.validate_binding(K), Ok(()));

    // Version 0 is reserved and rejected before registration/key generation.
    assert_eq!(
        AltZeroVersionMulti::PROFILE.validate_binding(K),
        Err(ZakuraError::VersionMismatch)
    );
    assert_eq!(
        prepare_external::<AltZeroVersionMulti>(K),
        Err(ZakuraError::VersionMismatch)
    );

    // Register the base version-2 profile first.
    let handle = prepare_external::<MultiInstanceCircuit>(K).expect("prepare base v2");
    let witness = encode_field(Fp::from(1)).to_vec();
    let instances = encode_external_instances::<MultiInstanceCircuit>(
        K,
        &[
            vec![Fp::from(1), Fp::from(2)],
            vec![Fp::from(2), Fp::from(4)],
        ],
    )
    .expect("instances");
    let proof =
        prove_external::<MultiInstanceCircuit>(handle, &witness, &instances).expect("prove v2");
    assert!(registry::verify(handle, &proof, &instances).unwrap());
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

    // Same id/version/shape, different circuit_digest.
    assert_eq!(
        prove_external::<AltDigestMulti>(handle, &witness, &instances),
        Err(ZakuraError::VersionMismatch)
    );
    assert_eq!(
        prepare_external::<AltDigestMulti>(K),
        Err(ZakuraError::VersionMismatch)
    );
    assert_eq!(
        alt_ffi::alt_digest_multi_verify(
            handle,
            proof.as_ptr(),
            proof.len(),
            instances.as_ptr(),
            instances.len(),
        ),
        RUSTCRYPTO_ERR_VERSION_MISMATCH
    );
    assert_eq!(
        alt_ffi::alt_digest_multi_verify_pinned(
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
        alt_ffi::alt_digest_multi_prove(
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

    // Same id/version/digest, different instance shape ([2,2] vs [2,1]).
    assert_eq!(
        prove_external::<AltShapeMulti>(handle, &witness, &instances),
        Err(ZakuraError::VersionMismatch)
    );
    assert_eq!(
        prepare_external::<AltShapeMulti>(K),
        Err(ZakuraError::VersionMismatch)
    );
    assert_eq!(
        alt_ffi::alt_shape_multi_verify(
            handle,
            proof.as_ptr(),
            proof.len(),
            instances.as_ptr(),
            instances.len(),
        ),
        RUSTCRYPTO_ERR_VERSION_MISMATCH
    );
    assert_eq!(
        alt_ffi::alt_shape_multi_verify_pinned(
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

    // Non-zero revisions are distinct profile identities: version 1 can be
    // registered alongside version 2, and handles are not interchangeable.
    assert_eq!(AltV1Multi::PROFILE.validate_binding(K), Ok(()));
    let v1_handle =
        prepare_external::<AltV1Multi>(K).expect("register version 1 alongside version 2");
    assert_ne!(v1_handle, handle);
    assert_eq!(
        registry::verify(v1_handle, &proof, &instances),
        Err(ZakuraError::VersionMismatch),
        "a version-2 proof must not verify under a version-1 handle"
    );
    registry::release(v1_handle).unwrap();

    // Base wrappers still accept the honest v2 proof; wrong pin rejected.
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
    let mut wrong_digest = vk_digest;
    wrong_digest[0] ^= 0x01;
    let pinned_status = zakura_halo2_kzg_multi_verify_pinned(
        handle,
        wrong_digest.as_ptr(),
        wrong_digest.len(),
        proof.as_ptr(),
        proof.len(),
        instances.as_ptr(),
        instances.len(),
    );
    assert_ne!(pinned_status, RUSTCRYPTO_OK);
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

    registry::release(handle).unwrap();
}
