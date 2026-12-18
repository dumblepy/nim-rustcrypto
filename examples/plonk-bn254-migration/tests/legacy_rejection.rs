//! Legacy genshi PLONK/BN254 fixture rejection by the three new Pasta/IPA
//! profiles (`0x2_2001`, `0x2_2002`, `0x2_2003`).
//!
//! The legacy fixture contains `VK` (1148-byte `RCPLK1` genshi v1 key),
//! `PROOF` (1220-byte genshi proof) and `INPUTS` (32-byte `Fr` public input).
//! It has no PK blob. None of the legacy bytes are converted, reduced, or
//! reinterpreted as new profile artifacts. The test reads an example-owned
//! inert negative vector under `tests/inert_negative/`; it requires no retired
//! module, feature, archive, or script.
#![cfg(not(feature = "verify-only"))]

use std::path::PathBuf;

use halo2_proofs::pasta::Fp;
use rust_crypto_ffi::zakura::ZakuraError;
use rust_crypto_ffi::zakura::codec::{
    INSTANCES_MAGIC, PARAMS_ARTIFACT_MAGIC, PROOF_MAGIC, encode_field, parse_instances,
    parse_proof,
};
use rust_crypto_ffi::zakura::external::{
    ApprovedCircuit, encode_external_instances, prepare_external, prove_external,
};
use rust_crypto_ffi::zakura::registry;
use rust_crypto_ffi::{
    RUSTCRYPTO_ERR_INVALID_LENGTH, RUSTCRYPTO_ERR_INVALID_PROOF_FORMAT,
    RUSTCRYPTO_ERR_INVALID_PUBLIC_INPUT_COUNT,
};

use plonk_bn254_migration::add::AddCircuit;
use plonk_bn254_migration::ffi::{
    zakura_plonk_bn254_add_instances, zakura_plonk_bn254_add_verify,
    zakura_plonk_bn254_mul_add_instances, zakura_plonk_bn254_mul_add_verify,
    zakura_plonk_bn254_u128_instances, zakura_plonk_bn254_u128_verify,
};
use plonk_bn254_migration::mul_add::MulAddCircuit;
use plonk_bn254_migration::u128_conservation::U128ConservationCircuit;

struct LegacyFixture {
    vk: Vec<u8>,
    proof: Vec<u8>,
    inputs: Vec<u8>,
}

fn decode_hex(text: &str) -> Vec<u8> {
    let bytes = text.trim().as_bytes();
    assert_eq!(bytes.len() % 2, 0, "hex length must be even");
    let mut out = Vec::with_capacity(bytes.len() / 2);
    for pair in bytes.chunks_exact(2) {
        let high = (pair[0] as char).to_digit(16).expect("hex high") as u8;
        let low = (pair[1] as char).to_digit(16).expect("hex low") as u8;
        out.push((high << 4) | low);
    }
    out
}

fn read_legacy_fixture() -> LegacyFixture {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("tests/inert_negative/plonk_bn254_v1.hex");
    let text = std::fs::read_to_string(&path)
        .unwrap_or_else(|error| panic!("read legacy fixture {}: {error}", path.display()));
    let mut vk = None;
    let mut proof = None;
    let mut inputs = None;
    for line in text.lines() {
        let Some((key, value)) = line.split_once('=') else {
            continue;
        };
        match key.trim() {
            "VK" => vk = Some(decode_hex(value)),
            "PROOF" => proof = Some(decode_hex(value)),
            "INPUTS" => inputs = Some(decode_hex(value)),
            _ => {}
        }
    }
    LegacyFixture {
        vk: vk.expect("VK in legacy fixture"),
        proof: proof.expect("PROOF in legacy fixture"),
        inputs: inputs.expect("INPUTS in legacy fixture"),
    }
}

type EncodeRoot =
    extern "C" fn(u32, *const u8, usize, *mut u8, usize, *mut usize) -> core::ffi::c_int;
type VerifyRoot = extern "C" fn(u64, *const u8, usize, *const u8, usize) -> core::ffi::c_int;

fn assert_legacy_rejected_by<C: ApprovedCircuit>(
    label: &str,
    k: u32,
    honest_witness: &[u8],
    honest_columns: &[Vec<Fp>],
    encode_root: EncodeRoot,
    verify_root: VerifyRoot,
    legacy: &LegacyFixture,
) where
    C::Config: Send,
{
    let handle = prepare_external::<C>(k)
        .unwrap_or_else(|error| panic!("{label}: prepare new circuit: {error:?}"));
    let new_instances = encode_external_instances::<C>(k, honest_columns)
        .unwrap_or_else(|error| panic!("{label}: encode new instances: {error:?}"));
    let new_proof = prove_external::<C>(handle, honest_witness, &new_instances)
        .unwrap_or_else(|error| panic!("{label}: prove new statement: {error:?}"));
    assert!(
        registry::verify(handle, &new_proof, &new_instances).expect("verify new fixture"),
        "{label}: new honest fixture must verify"
    );

    for (blob_name, blob) in [
        ("VK", legacy.vk.as_slice()),
        ("PROOF", legacy.proof.as_slice()),
        ("INPUTS", legacy.inputs.as_slice()),
    ] {
        assert_eq!(
            C::from_witness(blob).err(),
            Some(ZakuraError::InvalidLength),
            "{label}: legacy {blob_name} must not decode as witness"
        );
        assert_eq!(
            prove_external::<C>(handle, blob, &new_instances),
            Err(ZakuraError::InvalidLength),
            "{label}: legacy {blob_name} must not prove as witness"
        );
    }

    // Raw legacy VK/PROOF bytes are also rejected by the instances encoder
    // (they are not packed canonical public values for any new profile).
    for (blob_name, blob) in [
        ("VK", legacy.vk.as_slice()),
        ("PROOF", legacy.proof.as_slice()),
    ] {
        let mut out_len = 0usize;
        assert_eq!(
            encode_root(
                k,
                blob.as_ptr(),
                blob.len(),
                core::ptr::null_mut(),
                0,
                &mut out_len,
            ),
            RUSTCRYPTO_ERR_INVALID_LENGTH,
            "{label}: legacy {blob_name} must be rejected by instances encoder"
        );
    }

    // Legacy proof/inputs cannot verify against any new prepared handle.
    assert_eq!(
        registry::verify(handle, &legacy.proof, &new_instances),
        Err(ZakuraError::InvalidProofFormat),
        "{label}: legacy proof must not verify with new instances"
    );
    assert_eq!(
        registry::verify(handle, &new_proof, &legacy.proof),
        Err(ZakuraError::InvalidPublicInputCount),
        "{label}: legacy proof bytes must not parse as instances envelope"
    );
    assert!(matches!(
        registry::verify(handle, &legacy.proof, &legacy.proof),
        Err(ZakuraError::InvalidProofFormat) | Err(ZakuraError::InvalidPublicInputCount)
    ));
    assert!(matches!(
        registry::verify(handle, &legacy.proof, &legacy.inputs),
        Err(ZakuraError::InvalidProofFormat)
            | Err(ZakuraError::InvalidPublicInputCount)
            | Err(ZakuraError::InvalidLength)
    ));
    assert!(matches!(
        registry::verify(handle, &new_proof, &legacy.inputs),
        Err(ZakuraError::InvalidPublicInputCount)
            | Err(ZakuraError::InvalidLength)
            | Err(ZakuraError::InvalidFieldElement)
    ));

    // Legacy VK bytes cannot be used as pinned VK material or digest.
    assert_eq!(
        registry::validate_vk_pinned(handle, &legacy.vk),
        Err(ZakuraError::VerifyingKeyMismatch),
        "{label}: legacy VK must not match a pinned VK digest"
    );
    assert_eq!(
        registry::verify_pinned(handle, &legacy.vk, &new_proof, &new_instances),
        Err(ZakuraError::VerifyingKeyMismatch),
        "{label}: legacy VK must not pin a new proof"
    );

    // Raw C ABI verify root matches the typed rejection behavior.
    assert_eq!(
        verify_root(
            handle,
            legacy.proof.as_ptr(),
            legacy.proof.len(),
            new_instances.as_ptr(),
            new_instances.len(),
        ),
        RUSTCRYPTO_ERR_INVALID_PROOF_FORMAT,
        "{label}: C ABI legacy proof rejection"
    );
    assert_eq!(
        verify_root(
            handle,
            new_proof.as_ptr(),
            new_proof.len(),
            legacy.proof.as_ptr(),
            legacy.proof.len(),
        ),
        RUSTCRYPTO_ERR_INVALID_PUBLIC_INPUT_COUNT,
        "{label}: C ABI legacy instances rejection"
    );

    registry::release(handle).expect("release new handle");
}

#[test]
fn legacy_plonk_bn254_fixture_is_rejected_by_all_new_profiles() {
    assert_eq!(PROOF_MAGIC, b"RCZKURPF");
    assert_eq!(INSTANCES_MAGIC, b"RCZKURIN");
    assert_eq!(PARAMS_ARTIFACT_MAGIC, b"RCZKURPS");

    let legacy = read_legacy_fixture();
    assert_eq!(&legacy.vk[..8], b"RCPLK1\0\0");
    assert_eq!(legacy.vk.len(), 1148);
    assert_eq!(legacy.proof.len(), 1220);
    assert_eq!(legacy.inputs.len(), 32);

    // The legacy fixture VK/PROOF/INPUTS bytes are not any new profile
    // envelope (nor are they valid proof/instances/params envelopes).
    for (name, blob) in [
        ("VK", legacy.vk.as_slice()),
        ("PROOF", legacy.proof.as_slice()),
        ("INPUTS", legacy.inputs.as_slice()),
    ] {
        assert!(!blob.starts_with(PROOF_MAGIC), "{name} is not RCZKURPF");
        assert!(!blob.starts_with(INSTANCES_MAGIC), "{name} is not RCZKURIN");
        assert!(
            !blob.starts_with(PARAMS_ARTIFACT_MAGIC),
            "{name} is not RCZKURPS"
        );
        assert_eq!(parse_proof(blob), Err(ZakuraError::InvalidProofFormat));
        assert_eq!(parse_instances(blob), Err(ZakuraError::InvalidPublicInputCount));
        assert_eq!(
            registry::validate_proof(blob),
            Err(ZakuraError::InvalidProofFormat)
        );
        assert_eq!(
            registry::validate_instances(blob),
            Err(ZakuraError::InvalidPublicInputCount)
        );
        assert_eq!(
            registry::validate_params_artifact(blob),
            Err(ZakuraError::InvalidCircuitData)
        );
    }
    // Legacy VK/PROOF bytes are not valid `RCZKURPS` params artifacts either.
    assert_eq!(
        registry::validate_params_artifact(&legacy.vk),
        Err(ZakuraError::InvalidCircuitData)
    );
    assert_eq!(
        registry::validate_params_artifact(&legacy.proof),
        Err(ZakuraError::InvalidCircuitData)
    );

    let add_witness = [
        encode_field(Fp::from(3u64)),
        encode_field(Fp::from(5u64)),
    ]
    .concat();
    assert_legacy_rejected_by::<AddCircuit>(
        "add",
        8,
        &add_witness,
        &[vec![Fp::from(8u64)]],
        zakura_plonk_bn254_add_instances,
        zakura_plonk_bn254_add_verify,
        &legacy,
    );

    let mul_add_witness = add_witness.clone();
    assert_legacy_rejected_by::<MulAddCircuit>(
        "mul_add",
        8,
        &mul_add_witness,
        &[vec![Fp::from(18u64)]],
        zakura_plonk_bn254_mul_add_instances,
        zakura_plonk_bn254_mul_add_verify,
        &legacy,
    );

    let mut u128_witness = Vec::new();
    for value in [7u128, 11, 5, 13] {
        u128_witness.extend_from_slice(&value.to_le_bytes());
    }
    assert_legacy_rejected_by::<U128ConservationCircuit>(
        "u128",
        9,
        &u128_witness,
        &[vec![Fp::from(18u64), Fp::from(18u64)]],
        zakura_plonk_bn254_u128_instances,
        zakura_plonk_bn254_u128_verify,
        &legacy,
    );

    // For U128 the encoder expects two packed public field values (64 bytes);
    // legacy 32-byte INPUTS are rejected as too short.
    let mut out_len = 0usize;
    assert_eq!(
        zakura_plonk_bn254_u128_instances(
            9,
            legacy.inputs.as_ptr(),
            legacy.inputs.len(),
            core::ptr::null_mut(),
            0,
            &mut out_len,
        ),
        RUSTCRYPTO_ERR_INVALID_LENGTH
    );
}
