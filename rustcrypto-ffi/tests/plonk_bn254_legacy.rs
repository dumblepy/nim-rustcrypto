#![cfg(feature = "bn254-legacy")]
//! Legacy isolation / hardening tests for the genshi PLONK/BN254 (`RCPLK1`) C ABI.
//!
//! This profile is historical compatibility only:
//! - BN254 + genshi KZG + the fixed `RCPLK1` v1 wire are opt-in behind
//!   `bn254-legacy` and are absent from the default `full` build.
//! - Successful verification of the pinned fixture is legacy compatibility,
//!   never authorization for new assets or proofs.
//! - The legacy verifier must fail closed on malformed, truncated, trailing,
//!   non-canonical, wrong-count, and null-pointer inputs without leaking a panic.
//! - A new PLONKish profile must not accept the legacy `RCPLK1` magic, and the
//!   legacy verifier must not accept the new-profile magic.

use core::ffi::c_int;
use rust_crypto_ffi::{
    BN254_G1_LEN, PLONK_BN254_MAX_PUBLIC_INPUTS, PLONK_BN254_PROOF_V1_MIN_LEN,
    PLONK_BN254_VK_V1_LEN, RUSTCRYPTO_ERR_INVALID_CURVE_POINT,
    RUSTCRYPTO_ERR_INVALID_FIELD_ELEMENT, RUSTCRYPTO_ERR_INVALID_LENGTH,
    RUSTCRYPTO_ERR_INVALID_PROOF_FORMAT, RUSTCRYPTO_ERR_INVALID_PUBLIC_INPUT_COUNT,
    RUSTCRYPTO_ERR_INVALID_VERIFYING_KEY, RUSTCRYPTO_ERR_NULL_INPUT_WITH_DATA,
    RUSTCRYPTO_ERR_PANIC, RUSTCRYPTO_ERR_VERIFICATION_FAILED, RUSTCRYPTO_OK,
};
use std::fs;
use std::path::PathBuf;

// `plonk_bn254` is a private module; declare the three exported C ABI roots
// exactly as a C/Nim consumer links them.
unsafe extern "C" {
    fn rustcrypto_plonk_bn254_verify(
        vk_ptr: *const u8,
        vk_len: usize,
        proof_ptr: *const u8,
        proof_len: usize,
        inputs_ptr: *const u8,
        inputs_len: usize,
        input_count: usize,
    ) -> c_int;
    fn rustcrypto_plonk_bn254_vk_validate(vk_ptr: *const u8, vk_len: usize) -> c_int;
    fn rustcrypto_plonk_bn254_proof_validate(proof_ptr: *const u8, proof_len: usize) -> c_int;
}

const LEGACY_VK_MAGIC: &[u8; 8] = b"RCPLK1\0\0";
// Self-contained stand-in for a new PLONKish profile magic. The real new
// profile is a different scheme/curve/PCS/transcript/codec; this test only
// pins that `RCPLK1` is not silently re-labelled as new-profile input.
const FAKE_NEW_PROFILE_MAGIC: &[u8; 8] = b"RCPLK2\0\0";
const VK_BLOB_LEN: u32 = 880;
const VK_BLOB_LEN_OFFSET: usize = 264;
const PROOF_NUM_T_OFFSET: usize = 320;
const FIXTURE_T_COMMS: usize = 3;

/// BN254 `Fr` modulus in big-endian bytes. Encoding the modulus itself is
/// non-canonical and must be rejected rather than reduced.
const BN254_FR_MODULUS: [u8; 32] = [
    0x30, 0x64, 0x4e, 0x72, 0xe1, 0x31, 0xa0, 0x29, 0xb8, 0x50, 0x45, 0xb6, 0x81, 0x81, 0x58, 0x5d,
    0x28, 0x33, 0xe8, 0x48, 0x79, 0xb9, 0x70, 0x91, 0x43, 0xe1, 0xf5, 0x93, 0xf0, 0x00, 0x00, 0x01,
];

struct Fixture {
    vk: Vec<u8>,
    proof: Vec<u8>,
    inputs: Vec<u8>,
}

impl Fixture {
    fn load() -> Self {
        let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("../tests/fixtures/plonk_bn254_v1.hex");
        let text = fs::read_to_string(&path)
            .unwrap_or_else(|error| panic!("failed to read fixture {}: {error}", path.display()));
        Self {
            vk: fixture_value(&text, "VK"),
            proof: fixture_value(&text, "PROOF"),
            inputs: fixture_value(&text, "INPUTS"),
        }
    }
}

fn fixture_value(text: &str, name: &str) -> Vec<u8> {
    let hex = text
        .lines()
        .find_map(|line| line.strip_prefix(&format!("{name}=")))
        .map(str::trim)
        .unwrap_or_else(|| panic!("fixture entry {name} is missing"));
    assert_eq!(hex.len() % 2, 0, "fixture entry {name} must be whole bytes");
    let mut out = Vec::with_capacity(hex.len() / 2);
    for pair in hex.as_bytes().chunks_exact(2) {
        let high = (pair[0] as char).to_digit(16).expect("hex digit") as u8;
        let low = (pair[1] as char).to_digit(16).expect("hex digit") as u8;
        out.push((high << 4) | low);
    }
    out
}

fn verify_raw(
    vk_ptr: *const u8,
    vk_len: usize,
    proof_ptr: *const u8,
    proof_len: usize,
    inputs_ptr: *const u8,
    inputs_len: usize,
    input_count: usize,
) -> c_int {
    // SAFETY: callers pass valid slices or explicitly test null-pointer
    // contracts; the FFI implementation validates lengths before creating
    // slices and catches panics at the ABI boundary.
    unsafe {
        rustcrypto_plonk_bn254_verify(
            vk_ptr,
            vk_len,
            proof_ptr,
            proof_len,
            inputs_ptr,
            inputs_len,
            input_count,
        )
    }
}

fn verify_slices(vk: &[u8], proof: &[u8], inputs: &[u8], input_count: usize) -> c_int {
    verify_raw(
        vk.as_ptr(),
        vk.len(),
        proof.as_ptr(),
        proof.len(),
        inputs.as_ptr(),
        inputs.len(),
        input_count,
    )
}

fn vk_validate_slice(vk: &[u8]) -> c_int {
    // SAFETY: `vk` is a valid slice for its declared length.
    unsafe { rustcrypto_plonk_bn254_vk_validate(vk.as_ptr(), vk.len()) }
}

fn proof_validate_slice(proof: &[u8]) -> c_int {
    // SAFETY: `proof` is a valid slice for its declared length.
    unsafe { rustcrypto_plonk_bn254_proof_validate(proof.as_ptr(), proof.len()) }
}

fn assert_status(actual: c_int, expected: c_int, label: &str) {
    assert_ne!(
        actual, RUSTCRYPTO_ERR_PANIC,
        "{label}: FFI boundary leaked a panic"
    );
    assert_eq!(actual, expected, "{label}: unexpected status");
}

#[test]
fn fixture_layout_and_feature_gated_public_api() {
    let fx = Fixture::load();

    assert_eq!(PLONK_BN254_VK_V1_LEN, 1148);
    assert_eq!(PLONK_BN254_PROOF_V1_MIN_LEN, 1028);
    assert_eq!(PLONK_BN254_MAX_PUBLIC_INPUTS, 4096);
    assert_eq!(BN254_G1_LEN, 64);

    assert_eq!(fx.vk.len(), PLONK_BN254_VK_V1_LEN);
    assert_eq!(&fx.vk[..8], LEGACY_VK_MAGIC);
    assert_eq!(
        u32::from_be_bytes(
            fx.vk[VK_BLOB_LEN_OFFSET..VK_BLOB_LEN_OFFSET + 4]
                .try_into()
                .expect("vk length field"),
        ),
        VK_BLOB_LEN
    );

    assert_eq!(
        fx.proof.len(),
        PLONK_BN254_PROOF_V1_MIN_LEN + FIXTURE_T_COMMS * BN254_G1_LEN
    );
    assert_eq!(fx.proof.len(), 1220);
    assert_eq!(
        u32::from_le_bytes(
            fx.proof[PROOF_NUM_T_OFFSET..PROOF_NUM_T_OFFSET + 4]
                .try_into()
                .expect("proof num_t_comms field"),
        ) as usize,
        FIXTURE_T_COMMS
    );
    assert_eq!(fx.inputs.len(), 32);

    // The public Rust fixture helper is compiled only under `bn254-legacy`;
    // reaching it here also pins that the public helper encodes the exact
    // canonical big-endian Fr fixture bytes.
    let encoded_inputs =
        rust_crypto_ffi::fixture::encode_plonk_public_inputs(&[genshi_math::Fr::from(8u64)]);
    assert_eq!(encoded_inputs, fx.inputs);
}

#[test]
fn valid_fixture_verifies_and_wrong_public_input_fails_verification() {
    let fx = Fixture::load();

    assert_status(vk_validate_slice(&fx.vk), RUSTCRYPTO_OK, "vk_validate");
    assert_status(
        proof_validate_slice(&fx.proof),
        RUSTCRYPTO_OK,
        "proof_validate",
    );
    assert_status(
        verify_slices(&fx.vk, &fx.proof, &fx.inputs, 1),
        RUSTCRYPTO_OK,
        "fixture verify",
    );

    let mut wrong_input = fx.inputs.clone();
    wrong_input[31] = 0x09;
    assert_status(
        verify_slices(&fx.vk, &fx.proof, &wrong_input, 1),
        RUSTCRYPTO_ERR_VERIFICATION_FAILED,
        "wrong public input (9)",
    );

    let zero_input = vec![0u8; 32];
    assert_status(
        verify_slices(&fx.vk, &fx.proof, &zero_input, 1),
        RUSTCRYPTO_ERR_VERIFICATION_FAILED,
        "wrong public input (0)",
    );
}

#[test]
fn malformed_truncated_and_trailing_encodings_are_rejected() {
    let fx = Fixture::load();

    // Verifying key length / magic / header length failures.
    assert_status(
        vk_validate_slice(&[]),
        RUSTCRYPTO_ERR_INVALID_VERIFYING_KEY,
        "empty vk_validate",
    );
    let truncated_vk = &fx.vk[..fx.vk.len() - 1];
    assert_status(
        vk_validate_slice(truncated_vk),
        RUSTCRYPTO_ERR_INVALID_VERIFYING_KEY,
        "truncated vk_validate",
    );
    let mut trailing_vk = fx.vk.clone();
    trailing_vk.push(0);
    assert_status(
        vk_validate_slice(&trailing_vk),
        RUSTCRYPTO_ERR_INVALID_VERIFYING_KEY,
        "trailing vk_validate",
    );
    let mut bad_magic_vk = fx.vk.clone();
    bad_magic_vk[0] ^= 1;
    assert_status(
        vk_validate_slice(&bad_magic_vk),
        RUSTCRYPTO_ERR_INVALID_VERIFYING_KEY,
        "bad magic vk_validate",
    );
    let mut bad_blob_len_vk = fx.vk.clone();
    bad_blob_len_vk[VK_BLOB_LEN_OFFSET..VK_BLOB_LEN_OFFSET + 4]
        .copy_from_slice(&(VK_BLOB_LEN - 1).to_be_bytes());
    assert_status(
        vk_validate_slice(&bad_blob_len_vk),
        RUSTCRYPTO_ERR_INVALID_VERIFYING_KEY,
        "bad blob length vk_validate",
    );

    for (label, vk) in [
        ("truncated vk verify", truncated_vk),
        ("trailing vk verify", trailing_vk.as_slice()),
        ("bad magic vk verify", bad_magic_vk.as_slice()),
        ("bad blob length vk verify", bad_blob_len_vk.as_slice()),
    ] {
        assert_status(
            verify_slices(vk, &fx.proof, &fx.inputs, 1),
            RUSTCRYPTO_ERR_INVALID_VERIFYING_KEY,
            label,
        );
    }

    // Proof length / count / codec failures.
    assert_status(
        proof_validate_slice(&[]),
        RUSTCRYPTO_ERR_INVALID_PROOF_FORMAT,
        "empty proof_validate",
    );
    let truncated_proof = &fx.proof[..fx.proof.len() - 1];
    assert_status(
        proof_validate_slice(truncated_proof),
        RUSTCRYPTO_ERR_INVALID_PROOF_FORMAT,
        "truncated proof_validate",
    );
    let mut trailing_proof = fx.proof.clone();
    trailing_proof.push(0);
    assert_status(
        proof_validate_slice(&trailing_proof),
        RUSTCRYPTO_ERR_INVALID_PROOF_FORMAT,
        "trailing proof_validate",
    );
    let mut huge_t_comms_proof = fx.proof.clone();
    huge_t_comms_proof[PROOF_NUM_T_OFFSET..PROOF_NUM_T_OFFSET + 4]
        .copy_from_slice(&u32::MAX.to_le_bytes());
    assert_status(
        proof_validate_slice(&huge_t_comms_proof),
        RUSTCRYPTO_ERR_INVALID_PROOF_FORMAT,
        "oversized num_t_comms proof_validate",
    );
    let mut malformed_proof = fx.proof.clone();
    malformed_proof[..32].fill(0xff);
    assert_status(
        proof_validate_slice(&malformed_proof),
        RUSTCRYPTO_ERR_INVALID_PROOF_FORMAT,
        "malformed proof body proof_validate",
    );

    for (label, proof) in [
        ("empty proof verify", &[][..]),
        ("truncated proof verify", truncated_proof),
        ("trailing proof verify", trailing_proof.as_slice()),
        ("oversized num_t_comms proof verify", huge_t_comms_proof.as_slice()),
        ("malformed proof body verify", malformed_proof.as_slice()),
    ] {
        assert_status(
            verify_slices(&fx.vk, proof, &fx.inputs, 1),
            RUSTCRYPTO_ERR_INVALID_PROOF_FORMAT,
            label,
        );
    }

    // A proof shorter than the declared 1028-byte minimum is rejected before
    // any codec parse, and a minimum-length payload declaring 3 commitments is
    // still rejected for its length mismatch.
    assert_status(
        proof_validate_slice(&fx.proof[..PLONK_BN254_PROOF_V1_MIN_LEN]),
        RUSTCRYPTO_ERR_INVALID_PROOF_FORMAT,
        "minimum-length proof with trailing commitments",
    );
}

#[test]
fn noncanonical_field_elements_and_wrong_public_input_counts_are_rejected() {
    let fx = Fixture::load();

    let noncanonical_ones = [0xffu8; 32];
    assert_status(
        verify_slices(&fx.vk, &fx.proof, &noncanonical_ones, 1),
        RUSTCRYPTO_ERR_INVALID_FIELD_ELEMENT,
        "noncanonical all-0xff input",
    );
    assert_status(
        verify_slices(&fx.vk, &fx.proof, &BN254_FR_MODULUS, 1),
        RUSTCRYPTO_ERR_INVALID_FIELD_ELEMENT,
        "input equal to Fr modulus",
    );

    // Zero inputs and two inputs are structurally valid lengths but do not
    // match the verifying key's public-input count.
    assert_status(
        verify_slices(&fx.vk, &fx.proof, &[], 0),
        RUSTCRYPTO_ERR_INVALID_PUBLIC_INPUT_COUNT,
        "zero public inputs",
    );
    let mut two_inputs = fx.inputs.clone();
    two_inputs.extend_from_slice(&fx.inputs);
    assert_status(
        verify_slices(&fx.vk, &fx.proof, &two_inputs, 2),
        RUSTCRYPTO_ERR_INVALID_PUBLIC_INPUT_COUNT,
        "two public inputs",
    );
    assert_status(
        verify_slices(&fx.vk, &fx.proof, &fx.inputs, 4097),
        RUSTCRYPTO_ERR_INVALID_PUBLIC_INPUT_COUNT,
        "over max public inputs",
    );

    // Byte/count length mismatches are reported as invalid length before the
    // verifying-key count check.
    assert_status(
        verify_slices(&fx.vk, &fx.proof, &fx.inputs[..31], 1),
        RUSTCRYPTO_ERR_INVALID_LENGTH,
        "short input buffer",
    );
    assert_status(
        verify_slices(&fx.vk, &fx.proof, &fx.inputs, 2),
        RUSTCRYPTO_ERR_INVALID_LENGTH,
        "count/byte-length mismatch",
    );
}

#[test]
fn null_pointer_contracts_are_total() {
    let fx = Fixture::load();
    use core::ptr;

    assert_status(
        verify_raw(
            ptr::null(),
            fx.vk.len(),
            fx.proof.as_ptr(),
            fx.proof.len(),
            fx.inputs.as_ptr(),
            fx.inputs.len(),
            1,
        ),
        RUSTCRYPTO_ERR_NULL_INPUT_WITH_DATA,
        "verify null vk",
    );
    assert_status(
        verify_raw(
            ptr::null(),
            0,
            fx.proof.as_ptr(),
            fx.proof.len(),
            fx.inputs.as_ptr(),
            fx.inputs.len(),
            1,
        ),
        RUSTCRYPTO_ERR_INVALID_VERIFYING_KEY,
        "verify null vk with zero length",
    );
    assert_status(
        verify_raw(
            fx.vk.as_ptr(),
            fx.vk.len() - 1,
            ptr::null(),
            fx.proof.len(),
            fx.inputs.as_ptr(),
            fx.inputs.len(),
            1,
        ),
        RUSTCRYPTO_ERR_INVALID_VERIFYING_KEY,
        "verify short vk before null proof",
    );
    assert_status(
        verify_raw(
            fx.vk.as_ptr(),
            fx.vk.len(),
            ptr::null(),
            fx.proof.len(),
            fx.inputs.as_ptr(),
            fx.inputs.len(),
            1,
        ),
        RUSTCRYPTO_ERR_NULL_INPUT_WITH_DATA,
        "verify null proof",
    );
    assert_status(
        verify_raw(
            fx.vk.as_ptr(),
            fx.vk.len(),
            ptr::null(),
            0,
            fx.inputs.as_ptr(),
            fx.inputs.len(),
            1,
        ),
        RUSTCRYPTO_ERR_INVALID_PROOF_FORMAT,
        "verify null proof with zero length",
    );
    assert_status(
        verify_raw(
            fx.vk.as_ptr(),
            fx.vk.len(),
            fx.proof.as_ptr(),
            fx.proof.len(),
            ptr::null(),
            fx.inputs.len(),
            1,
        ),
        RUSTCRYPTO_ERR_NULL_INPUT_WITH_DATA,
        "verify null inputs with data",
    );
    assert_status(
        verify_raw(
            fx.vk.as_ptr(),
            fx.vk.len(),
            fx.proof.as_ptr(),
            fx.proof.len(),
            ptr::null(),
            0,
            0,
        ),
        RUSTCRYPTO_ERR_INVALID_PUBLIC_INPUT_COUNT,
        "verify null zero-length inputs still enforces input count",
    );

    // SAFETY: null pointers are paired with non-zero lengths to exercise the
    // explicit null-pointer guards.
    assert_status(
        unsafe { rustcrypto_plonk_bn254_vk_validate(ptr::null(), fx.vk.len()) },
        RUSTCRYPTO_ERR_NULL_INPUT_WITH_DATA,
        "vk_validate null with data",
    );
    assert_status(
        unsafe { rustcrypto_plonk_bn254_vk_validate(ptr::null(), 0) },
        RUSTCRYPTO_ERR_INVALID_VERIFYING_KEY,
        "vk_validate null zero length",
    );
    assert_status(
        unsafe { rustcrypto_plonk_bn254_proof_validate(ptr::null(), fx.proof.len()) },
        RUSTCRYPTO_ERR_NULL_INPUT_WITH_DATA,
        "proof_validate null with data",
    );
    assert_status(
        unsafe { rustcrypto_plonk_bn254_proof_validate(ptr::null(), 0) },
        RUSTCRYPTO_ERR_INVALID_PROOF_FORMAT,
        "proof_validate null zero length",
    );
    assert_status(
        unsafe { rustcrypto_plonk_bn254_proof_validate(ptr::null(), PLONK_BN254_PROOF_V1_MIN_LEN - 1) },
        RUSTCRYPTO_ERR_INVALID_PROOF_FORMAT,
        "proof_validate null below minimum",
    );
}

#[test]
fn bounded_mutations_never_panic_at_the_ffi_boundary() {
    let fx = Fixture::load();
    assert_status(
        verify_slices(&fx.vk, &fx.proof, &fx.inputs, 1),
        RUSTCRYPTO_OK,
        "baseline fixture",
    );

    let steps = [
        (0usize, 1u8),
        (7, 0x80),
        (8, 0x01),
        (135, 0x01),
        (264, 0x7f),
        (267, 0x01),
        (268, 0x01),
        (600, 0x40),
        (1147, 0x01),
    ];
    for (offset, mask) in steps {
        let mut vk = fx.vk.clone();
        vk[offset] ^= mask;
        let vk_status = vk_validate_slice(&vk);
        assert_ne!(vk_status, RUSTCRYPTO_ERR_PANIC, "vk mutation {offset}");
        let status = verify_slices(&vk, &fx.proof, &fx.inputs, 1);
        assert_ne!(status, RUSTCRYPTO_ERR_PANIC, "verify vk mutation {offset}");
    }

    let proof_steps = [
        (0usize, 0x01u8),
        (31, 0x80),
        (63, 0x01),
        (320, 0x04),
        (323, 0x01),
        (1027, 0x01),
        (1219, 0x01),
    ];
    for (offset, mask) in proof_steps {
        let mut proof = fx.proof.clone();
        proof[offset] ^= mask;
        let proof_status = proof_validate_slice(&proof);
        assert_ne!(
            proof_status, RUSTCRYPTO_ERR_PANIC,
            "proof mutation {offset}"
        );
        let status = verify_slices(&fx.vk, &proof, &fx.inputs, 1);
        assert_ne!(
            status, RUSTCRYPTO_ERR_PANIC,
            "verify proof mutation {offset}"
        );
    }

    for byte in [0u8, 1, 0x7f, 0xff] {
        let mut inputs = fx.inputs.clone();
        inputs[31] = byte;
        let status = verify_slices(&fx.vk, &fx.proof, &inputs, 1);
        assert_ne!(status, RUSTCRYPTO_ERR_PANIC, "input mutation {byte:#x}");
    }
}

#[test]
fn rcplk1_is_not_accepted_by_a_fake_new_profile_and_mutated_bytes_are_rejected() {
    let fx = Fixture::load();

    // A new profile must use its own magic/codec and never parse RCPLK1 bytes.
    fn fake_new_profile_vk_accepts(bytes: &[u8]) -> bool {
        bytes.len() == PLONK_BN254_VK_V1_LEN
            && bytes.starts_with(FAKE_NEW_PROFILE_MAGIC)
            && u32::from_be_bytes(
                bytes[VK_BLOB_LEN_OFFSET..VK_BLOB_LEN_OFFSET + 4]
                    .try_into()
                    .expect("vk length field"),
            ) == VK_BLOB_LEN
    }

    assert_eq!(&fx.vk[..8], LEGACY_VK_MAGIC);
    assert!(
        !fake_new_profile_vk_accepts(&fx.vk),
        "RCPLK1 legacy bytes must not be accepted as a new profile"
    );

    // Re-labelling the magic must not cross the boundary in either direction.
    let mut rewritten_vk = fx.vk.clone();
    rewritten_vk[..8].copy_from_slice(FAKE_NEW_PROFILE_MAGIC);
    assert!(fake_new_profile_vk_accepts(&rewritten_vk));
    assert_status(
        vk_validate_slice(&rewritten_vk),
        RUSTCRYPTO_ERR_INVALID_VERIFYING_KEY,
        "new magic rejected by legacy vk_validate",
    );
    assert_status(
        verify_slices(&rewritten_vk, &fx.proof, &fx.inputs, 1),
        RUSTCRYPTO_ERR_INVALID_VERIFYING_KEY,
        "new magic rejected by legacy verify",
    );

    // Mutating a proof point byte must be rejected as malformed (not
    // VERIFICATION_FAILED and never a panic), keeping legacy decoding fail closed.
    let mut tampered_proof = fx.proof.clone();
    tampered_proof[63] ^= 1;
    let tampered_validate = proof_validate_slice(&tampered_proof);
    assert!(
        matches!(
            tampered_validate,
            RUSTCRYPTO_ERR_INVALID_PROOF_FORMAT
                | RUSTCRYPTO_ERR_INVALID_CURVE_POINT
                | RUSTCRYPTO_ERR_INVALID_FIELD_ELEMENT
        ),
        "tampered proof point must be rejected as malformed, got {tampered_validate}"
    );
    let tampered_status = verify_slices(&fx.vk, &tampered_proof, &fx.inputs, 1);
    assert!(
        matches!(
            tampered_status,
            RUSTCRYPTO_ERR_INVALID_PROOF_FORMAT
                | RUSTCRYPTO_ERR_INVALID_CURVE_POINT
                | RUSTCRYPTO_ERR_INVALID_FIELD_ELEMENT
        ),
        "tampered proof point verify must not succeed or report verification-failed, got {tampered_status}"
    );
}

#[test]
fn new_profile_proofs_and_instances_are_rejected_by_legacy_verifier() {
    let fx = Fixture::load();
    let base = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../tests/fixtures/plonk_bn254_migration");
    let new_proof = fs::read(base.join("add_v1.proof"))
        .expect("new profile public proof fixture must exist");
    let new_instances = fs::read(base.join("add_v1.instances"))
        .expect("new profile public instances fixture must exist");
    assert!(&new_proof.starts_with(b"RCZKURPF"));
    assert!(&new_instances.starts_with(b"RCZKURIN"));

    assert_status(
        proof_validate_slice(&new_proof),
        RUSTCRYPTO_ERR_INVALID_PROOF_FORMAT,
        "new profile proof rejected by legacy proof validator",
    );
    assert_status(
        verify_slices(&fx.vk, &new_proof, &fx.inputs, 1),
        RUSTCRYPTO_ERR_INVALID_PROOF_FORMAT,
        "new profile proof rejected by legacy verifier",
    );
    assert_status(
        verify_slices(&fx.vk, &new_instances, &fx.inputs, 1),
        RUSTCRYPTO_ERR_INVALID_PROOF_FORMAT,
        "new profile instances rejected as legacy proof",
    );
    // New profile proof bytes are not canonical BN254 Fr public inputs either.
    assert_status(
        verify_slices(&fx.vk, &fx.proof, &new_proof[..32], 1),
        RUSTCRYPTO_ERR_INVALID_FIELD_ELEMENT,
        "new profile proof prefix rejected as legacy Fr input",
    );
}
