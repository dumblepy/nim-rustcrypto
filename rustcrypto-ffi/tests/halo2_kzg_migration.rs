#![cfg(feature = "bn254-legacy")]
//! K5 migration regression for the legacy Halo2 KZG/BN254 SHPLONK profile.
//!
//! This test exercises only the public legacy C ABI (`rustcrypto_halo2_kzg_*`)
//! and committed fixtures:
//! - the historical Halo2 KZG/BN254 v1 single- and multi-instance fixtures
//!   must keep verifying so the legacy baseline is not silently broken;
//! - the new Zakura/Pasta IPA wire (`RCZKUR*` envelopes/proofs/instances)
//!   must be rejected in every old slot without panicking;
//! - representative malformed inputs already covered in depth by
//!   `halo2_robustness.rs` remain rejected through the same C ABI.
//!
//! # Cross-profile non-interoperability
//!
//! The legacy Halo2 profile is BN254 + KZG + SHPLONK + Blake2b transcript +
//! bincode `PlonkProtocol` (`RCH2P1`/`RCH2V1`/`RCH2I1`). The new Zakura/Pasta
//! profile is Vesta/Fp + IPA (or FRI for other backends) with its own
//! `RCZKUR*` circuit/version/transcript/params wire. Curve, field, polynomial
//! commitment scheme, transcript, codec, and domain separation are different,
//! so bytes from one profile can never be interpreted as the other. There is
//! no cast/reduce/reinterpretation or silent fallback between the two.
//!
//! Legacy KZG verification is **historical compatibility only** and is never
//! authorization for new assets, spending, or new proofs. Successful legacy
//! verification below only proves that the pinned historical fixture still
//! passes the deprecated verifier; it must not be exposed as the new asset
//! authorization path.

use core::ffi::c_int;
use rust_crypto_ffi::halo2::{
    HALO2_KZG_BN254_PARAMS_V1_LEN, HALO2_KZG_BN254_MAX_PROTOCOL_LEN,
    rustcrypto_halo2_kzg_bn254_instances_validate, rustcrypto_halo2_kzg_bn254_params_validate,
    rustcrypto_halo2_kzg_bn254_verify, rustcrypto_halo2_kzg_bn254_vk_validate,
};
use rust_crypto_ffi::{
    RUSTCRYPTO_ERR_INVALID_LENGTH, RUSTCRYPTO_ERR_INVALID_PROOF_FORMAT,
    RUSTCRYPTO_ERR_INVALID_PUBLIC_INPUT_COUNT, RUSTCRYPTO_ERR_INVALID_VERIFYING_KEY,
    RUSTCRYPTO_ERR_PANIC, RUSTCRYPTO_OK,
};

const SINGLE_FIXTURE: &str = include_str!("../../tests/fixtures/halo2_kzg_bn254_v1.hex");
const MULTI_FIXTURE: &str = include_str!("../../tests/fixtures/halo2_kzg_bn254_multi_v1.hex");

// New Zakura/Pasta IPA wire fixtures. These start with the `RCZKURPF`,
// `RCZKURIN`, and `RCZKURPS` envelope magics respectively and belong to a
// different curve/field/PCS/transcript/codec profile from legacy Halo2 KZG.
const ZAKURA_CUBIC_PROOF: &[u8] = include_bytes!("../../tests/fixtures/zakura/cubic.proof");
const ZAKURA_CUBIC_INSTANCES: &[u8] = include_bytes!("../../tests/fixtures/zakura/cubic.instances");
const ZAKURA_CUBIC_PARAMS: &[u8] =
    include_bytes!("../../tests/fixtures/zakura/cubic.params.artifact");

const ZAKURA_MAGICS: [&[u8; 8]; 3] = [b"RCZKURPF", b"RCZKURIN", b"RCZKURPS"];

struct Fixture {
    params: Vec<u8>,
    vk: Vec<u8>,
    proof: Vec<u8>,
    instances: Vec<u8>,
}

impl Fixture {
    fn load(fixture: &str) -> Self {
        let params = fixture_value(fixture, "PARAMS");
        let vk = fixture_value(fixture, "VK");
        let proof = fixture_value(fixture, "PROOF");
        let instances = fixture_value(fixture, "INSTANCES");
        assert_eq!(params.len(), HALO2_KZG_BN254_PARAMS_V1_LEN);
        assert!(vk.len() > 12);
        assert!(!proof.is_empty());
        assert!(instances.len() >= 12);
        Self {
            params,
            vk,
            proof,
            instances,
        }
    }
}

fn unhex(text: &str) -> Vec<u8> {
    assert!(text.len() % 2 == 0, "odd-length fixture hex value");
    (0..text.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&text[i..i + 2], 16).expect("valid fixture hex value"))
        .collect()
}

fn fixture_value(fixture: &str, name: &str) -> Vec<u8> {
    fixture
        .lines()
        .find_map(|line| line.strip_prefix(&format!("{name}=")))
        .map(unhex)
        .unwrap_or_else(|| panic!("missing fixture value {name}"))
}

/// Call `rustcrypto_halo2_kzg_bn254_verify` through the public C ABI.
fn verify(params: &[u8], vk: &[u8], proof: &[u8], instances: &[u8]) -> c_int {
    rustcrypto_halo2_kzg_bn254_verify(
        params.as_ptr(),
        params.len(),
        vk.as_ptr(),
        vk.len(),
        proof.as_ptr(),
        proof.len(),
        instances.as_ptr(),
        instances.len(),
    )
}

fn params_validate(params: &[u8]) -> c_int {
    rustcrypto_halo2_kzg_bn254_params_validate(params.as_ptr(), params.len())
}

fn vk_validate(vk: &[u8]) -> c_int {
    rustcrypto_halo2_kzg_bn254_vk_validate(vk.as_ptr(), vk.len())
}

fn instances_validate(instances: &[u8]) -> c_int {
    rustcrypto_halo2_kzg_bn254_instances_validate(instances.as_ptr(), instances.len())
}

fn assert_rejected_without_panic(status: c_int, label: &str) {
    assert_ne!(
        status, RUSTCRYPTO_ERR_PANIC,
        "{label}: FFI boundary reported a panic (status {status})"
    );
    assert_ne!(
        status, RUSTCRYPTO_OK,
        "{label}: must never verify/validate as the legacy Halo2 KZG profile"
    );
}

fn assert_legacy_fixture_verifies(name: &str, fixture: &str) {
    let fx = Fixture::load(fixture);
    assert_eq!(
        params_validate(&fx.params),
        RUSTCRYPTO_OK,
        "{name}: legacy params_validate"
    );
    assert_eq!(
        vk_validate(&fx.vk),
        RUSTCRYPTO_OK,
        "{name}: legacy vk_validate"
    );
    assert_eq!(
        instances_validate(&fx.instances),
        RUSTCRYPTO_OK,
        "{name}: legacy instances_validate"
    );
    assert_eq!(
        verify(&fx.params, &fx.vk, &fx.proof, &fx.instances),
        RUSTCRYPTO_OK,
        "{name}: historical legacy fixture must keep verifying"
    );
}

#[test]
fn committed_legacy_kzg_fixtures_still_verify() {
    // Historical compatibility baseline only: these fixtures are not new asset
    // authorization vectors and must not be used by new profiles.
    assert_legacy_fixture_verifies("single-v1", SINGLE_FIXTURE);
    assert_legacy_fixture_verifies("multi-v1", MULTI_FIXTURE);
}

#[test]
fn legacy_kzg_rejects_zakura_pasta_wire_and_rczkur_magics() {
    let fx = Fixture::load(SINGLE_FIXTURE);

    // Direct Zakura/Pasta artifacts in their corresponding slots. The old
    // verifier/validators must never return OK or panic.
    let cases: [(&str, &[u8], &[u8], &[u8], &[u8]); 6] = [
        (
            "Pasta proof in proof slot",
            &fx.params,
            &fx.vk,
            ZAKURA_CUBIC_PROOF,
            &fx.instances,
        ),
        (
            "Pasta instances in instances slot",
            &fx.params,
            &fx.vk,
            &fx.proof,
            ZAKURA_CUBIC_INSTANCES,
        ),
        (
            "Pasta proof + instances in proof/instances slots",
            &fx.params,
            &fx.vk,
            ZAKURA_CUBIC_PROOF,
            ZAKURA_CUBIC_INSTANCES,
        ),
        (
            "Pasta params in params slot",
            ZAKURA_CUBIC_PARAMS,
            &fx.vk,
            &fx.proof,
            &fx.instances,
        ),
        (
            "Pasta params + proof + instances across new slots",
            ZAKURA_CUBIC_PARAMS,
            &fx.vk,
            ZAKURA_CUBIC_PROOF,
            ZAKURA_CUBIC_INSTANCES,
        ),
        (
            "Pasta proof bytes in vk slot",
            &fx.params,
            ZAKURA_CUBIC_PROOF,
            &fx.proof,
            &fx.instances,
        ),
    ];
    for (label, params, vk, proof, instances) in cases {
        let status = verify(params, vk, proof, instances);
        assert_rejected_without_panic(status, label);
    }

    // The old instance validator must reject the new Pasta instances envelope
    // directly (RCZKURIN magic), not reinterpret or reduce its field elements.
    assert_rejected_without_panic(
        instances_validate(ZAKURA_CUBIC_INSTANCES),
        "instances_validate(Zakura Pasta instances)",
    );
    // The old params validator rejects the Pasta params artifact (wrong
    // length and RCZKURPS magic), including a truncation to the old 328-byte
    // length to prove magic/version rejection does not rely on length alone.
    assert_rejected_without_panic(
        params_validate(ZAKURA_CUBIC_PARAMS),
        "params_validate(Zakura Pasta params artifact)",
    );
    assert_rejected_without_panic(
        params_validate(&ZAKURA_CUBIC_PARAMS[..HALO2_KZG_BN254_PARAMS_V1_LEN]),
        "params_validate(truncated Zakura Pasta params to 328 bytes)",
    );
    // The old VK validator rejects every RCZKUR* envelope, including the
    // Pasta proof/instances/params bytes in the VK slot.
    for (label, blob) in [
        ("Pasta proof", ZAKURA_CUBIC_PROOF),
        ("Pasta instances", ZAKURA_CUBIC_INSTANCES),
        ("Pasta params", ZAKURA_CUBIC_PARAMS),
    ] {
        assert_rejected_without_panic(
            vk_validate(blob),
            &format!("vk_validate({label} RCZKUR wire)"),
        );
    }

    // Keep the old fixture lengths valid while replacing the magic with each
    // RCZKUR* magic. This isolates magic/version rejection in params, VK, and
    // instances encoding paths (and in verify) rather than only length gates.
    for magic in ZAKURA_MAGICS {
        let mut params = fx.params.clone();
        params[..8].copy_from_slice(magic);
        assert_rejected_without_panic(
            params_validate(&params),
            &format!("params_validate(magic {:?})", String::from_utf8_lossy(magic)),
        );
        assert_rejected_without_panic(
            verify(&params, &fx.vk, &fx.proof, &fx.instances),
            &format!("verify(params magic {:?})", String::from_utf8_lossy(magic)),
        );

        let mut vk = fx.vk.clone();
        vk[..8].copy_from_slice(magic);
        assert_rejected_without_panic(
            vk_validate(&vk),
            &format!("vk_validate(magic {:?})", String::from_utf8_lossy(magic)),
        );
        assert_rejected_without_panic(
            verify(&fx.params, &vk, &fx.proof, &fx.instances),
            &format!("verify(vk magic {:?})", String::from_utf8_lossy(magic)),
        );

        let mut instances = fx.instances.clone();
        instances[..8].copy_from_slice(magic);
        assert_rejected_without_panic(
            instances_validate(&instances),
            &format!("instances_validate(magic {:?})", String::from_utf8_lossy(magic)),
        );
        assert_rejected_without_panic(
            verify(&fx.params, &fx.vk, &fx.proof, &instances),
            &format!("verify(instances magic {:?})", String::from_utf8_lossy(magic)),
        );
    }
}

fn u32_be(bytes: &[u8], offset: usize) -> u32 {
    u32::from_be_bytes(bytes[offset..offset + 4].try_into().expect("4-byte field"))
}

#[test]
fn legacy_c_abi_negative_cases_remain_fail_closed() {
    let fx = Fixture::load(SINGLE_FIXTURE);

    // Malformed bincode protocol body (valid magic/length header).
    let mut malformed_vk = fx.vk.clone();
    malformed_vk[12..].fill(0xFF);
    assert_rejected_without_panic(
        vk_validate(&malformed_vk),
        "vk_validate(malformed bincode body)",
    );
    assert_rejected_without_panic(
        verify(&fx.params, &malformed_vk, &fx.proof, &fx.instances),
        "verify(malformed bincode body)",
    );

    // Trailing bytes on the historical proof/VK/instances.
    let mut trailing_proof = fx.proof.clone();
    trailing_proof.push(0);
    assert_eq!(
        verify(&fx.params, &fx.vk, &trailing_proof, &fx.instances),
        RUSTCRYPTO_ERR_INVALID_PROOF_FORMAT,
        "trailing proof byte"
    );
    let mut trailing_vk = fx.vk.clone();
    trailing_vk.push(0);
    assert_eq!(
        vk_validate(&trailing_vk),
        RUSTCRYPTO_ERR_INVALID_VERIFYING_KEY,
        "trailing vk byte"
    );
    let mut trailing_instances = fx.instances.clone();
    trailing_instances.push(0);
    assert_eq!(
        verify(&fx.params, &fx.vk, &fx.proof, &trailing_instances),
        RUSTCRYPTO_ERR_INVALID_LENGTH,
        "trailing instances byte"
    );

    // Representative oversize gates without duplicating the 16 MiB fuzz:
    // real oversized params buffer and an oversized protocol length header.
    let oversized_params = vec![0u8; HALO2_KZG_BN254_PARAMS_V1_LEN + 1];
    assert_eq!(
        params_validate(&oversized_params),
        RUSTCRYPTO_ERR_INVALID_LENGTH,
        "oversized params validator"
    );
    assert_eq!(
        verify(&oversized_params, &fx.vk, &fx.proof, &fx.instances),
        RUSTCRYPTO_ERR_INVALID_LENGTH,
        "oversized params verify"
    );
    let mut oversized_vk_header = fx.vk[..12].to_vec();
    oversized_vk_header[8..12]
        .copy_from_slice(&(HALO2_KZG_BN254_MAX_PROTOCOL_LEN as u32 + 1).to_be_bytes());
    assert_rejected_without_panic(
        vk_validate(&oversized_vk_header),
        "oversized protocol_len header",
    );

    // Non-canonical BN254 Fr instance value.
    let mut non_canonical = fx.instances.clone();
    let last_value = non_canonical.len() - 32;
    non_canonical[last_value..].fill(0xFF);
    assert_rejected_without_panic(
        instances_validate(&non_canonical),
        "instances_validate(non-canonical Fr)",
    );
    assert_rejected_without_panic(
        verify(&fx.params, &fx.vk, &fx.proof, &non_canonical),
        "verify(non-canonical Fr)",
    );

    // Multi-instance fixture: swapping the two instance columns keeps a
    // structurally valid encoding but changes the public inputs, so historical
    // verification must fail (never OK, never panic).
    let multi = Fixture::load(MULTI_FIXTURE);
    assert_eq!(&multi.instances[..8], b"RCH2I1\0\0");
    assert_eq!(u32_be(&multi.instances, 8), 2, "expected 2 columns");
    let mut offset = 12;
    let mut payloads = Vec::new();
    for _ in 0..2 {
        let count = u32_be(&multi.instances, offset) as usize;
        let end = offset + 4 + count * 32;
        payloads.push(multi.instances[offset..end].to_vec());
        offset = end;
    }
    assert_eq!(offset, multi.instances.len(), "multi fixture trailing bytes");
    assert_eq!(payloads[0].len(), payloads[1].len());

    let mut swapped_instances = multi.instances[..12].to_vec();
    swapped_instances.extend_from_slice(&payloads[1]);
    swapped_instances.extend_from_slice(&payloads[0]);
    assert_eq!(
        instances_validate(&swapped_instances),
        RUSTCRYPTO_OK,
        "column swap should remain a well-formed instance encoding"
    );
    assert_rejected_without_panic(
        verify(&multi.params, &multi.vk, &multi.proof, &swapped_instances),
        "multi fixture swapped instance columns",
    );

    // Column-shape/shape-length mutation: shrink the first column's value
    // count from 2 to 1 and drop its second 32-byte value so the encoding is
    // self-consistent but column lengths no longer match the pinned protocol.
    let mut shape_instances = multi.instances.clone();
    shape_instances[12..16].copy_from_slice(&1u32.to_be_bytes());
    shape_instances.drain(16 + 32..16 + 64);
    assert_eq!(
        verify(&multi.params, &multi.vk, &multi.proof, &shape_instances),
        RUSTCRYPTO_ERR_INVALID_PUBLIC_INPUT_COUNT,
        "multi fixture column shape length mutation"
    );

    // Explicit old-proof/new-instances non-interoperability check: the
    // historical KZG proof passed with new Pasta instances must never verify.
    assert_rejected_without_panic(
        verify(&fx.params, &fx.vk, &fx.proof, ZAKURA_CUBIC_INSTANCES),
        "old KZG proof with new Pasta instances",
    );
}
