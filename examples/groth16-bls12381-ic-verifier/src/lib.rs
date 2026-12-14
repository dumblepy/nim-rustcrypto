//! Minimal ICP/WASI verify-only adapter for the experimental canonical
//! Groth16/BLS12-381 profile (`RCCIRB2` circuit, `RCG16B2P` proof,
//! `RCG16B2V` verifying key).
//!
//! The verifying key is **not** supplied by the caller. It is pinned at build
//! time from the path in `GROTH16_BLS12381_APPROVED_VK`. That file is the
//! complete `RCG16B2V` envelope. Pinning a file only records the caller's
//! chosen key; it does not prove that the key came from an approved ceremony.
//! The embedder must obtain the VK from an independently reviewed source.
//!
//! Request framing for the `verify` update method:
//!
//! ```text
//! 276-byte RCG16B2P proof || ordered canonical 32-byte big-endian Fr inputs
//! ```
//!
//! The adapter rejects malformed lengths before any curve parsing or pairing
//! work, exposes no prover/setup/keygen/secret-RNG root, and replies with:
//!
//! ```text
//! i32 status LE || u64 verifier instructions LE || u32 memory pages LE
//! ```
//!
//! This crate is experimental. It is not a production approval and carries no
//! audit or ceremony provenance claim.
#[path = "../../../rustcrypto-ffi/src/status.rs"]
mod status;
pub use status::*;
#[path = "../../../rustcrypto-ffi/src/aead_common.rs"]
mod aead_common;
#[path = "../../../rustcrypto-ffi/src/groth16_bls12381.rs"]
mod groth16_bls12381;
#[path = "../../../rustcrypto-ffi/src/groth16_bls12381_codec.rs"]
mod groth16_bls12381_codec;

use core::ffi::c_int;
use groth16_bls12381::MAX_PUBLIC_INPUTS;

/// Complete `RCG16B2V` envelope pinned at build time.
///
/// The build fails closed if the environment variable is absent or the file
/// cannot be read. This is a key-selection pin, not key-provenance evidence.
const APPROVED_VK: &[u8] = include_bytes!(env!("GROTH16_BLS12381_APPROVED_VK"));

/// Exact canonical proof envelope length.
pub const PROOF_LEN: usize = groth16_bls12381::PROOF_LEN;
/// Canonical big-endian `Fr` public-input length.
pub const FR_LEN: usize = groth16_bls12381_codec::FR_LEN;

/// Extra public-input cap for this adapter. The circuit frontend caps public
/// slots at the same value, so a request that cannot describe a supported
/// statement is rejected before decoding.
pub const MAX_ADAPTER_PUBLIC_INPUTS: usize = groth16_bls12381_codec::MAX_INPUTS;

/// Verifies a canonical proof against the build-time pinned VK.
///
/// `proof` must be exactly 276 bytes and `inputs` must be a whole number of
/// canonical 32-byte big-endian `Fr` encodings. Length checks happen before the
/// core verifier is called.
pub fn verify_pinned(proof: &[u8], inputs: &[u8]) -> c_int {
    if proof.len() != PROOF_LEN {
        return RUSTCRYPTO_ERR_INVALID_PROOF_FORMAT;
    }
    if input_count(inputs).is_none() {
        return RUSTCRYPTO_ERR_INVALID_LENGTH;
    }
    let count = inputs.len() / FR_LEN;
    if count > MAX_PUBLIC_INPUTS || count > MAX_ADAPTER_PUBLIC_INPUTS {
        return RUSTCRYPTO_ERR_INVALID_PUBLIC_INPUT_COUNT;
    }
    groth16_bls12381::rustcrypto_groth16_bls12381_verify(
        APPROVED_VK.as_ptr(),
        APPROVED_VK.len(),
        proof.as_ptr(),
        proof.len(),
        inputs.as_ptr(),
        inputs.len(),
        count,
    )
}

fn input_count(inputs: &[u8]) -> Option<usize> {
    if inputs.len() % FR_LEN != 0 {
        return None;
    }
    Some(inputs.len() / FR_LEN)
}

/// Returns the profile id of the pinned verifier implementation.
pub fn profile_id() -> u32 {
    groth16_bls12381::PROFILE_ID
}

/// Returns the wire codec version of the pinned verifier implementation.
pub fn codec_version() -> u32 {
    groth16_bls12381::CODEC_VERSION
}

#[cfg(all(target_arch = "wasm32", target_os = "unknown"))]
#[link(wasm_import_module = "ic0")]
unsafe extern "C" {
    fn msg_arg_data_size() -> i32;
    fn msg_arg_data_copy(dst: i32, offset: i32, size: i32);
    fn msg_reply_data_append(src: i32, size: i32);
    fn msg_reply();
    fn performance_counter(counter: i32) -> i64;
}

#[cfg(all(target_arch = "wasm32", target_os = "unknown"))]
#[unsafe(export_name = "canister_update verify")]
pub extern "C" fn verify() {
    let length = unsafe { msg_arg_data_size() };
    let mut reply = [0u8; 16];
    let mut status = RUSTCRYPTO_ERR_INVALID_LENGTH;
    let mut instructions = 0u64;
    // Parse width and shape before allocating the request buffer. `length` is
    // an i32 from the IC; negative values are treated as malformed.
    let max_len = PROOF_LEN + MAX_ADAPTER_PUBLIC_INPUTS * FR_LEN;
    if length >= PROOF_LEN as i32 && length <= max_len as i32 {
        let length = length as usize;
        let input_len = length - PROOF_LEN;
        let count = input_len / FR_LEN;
        if input_len % FR_LEN != 0 {
            status = RUSTCRYPTO_ERR_INVALID_LENGTH;
        } else if count > MAX_ADAPTER_PUBLIC_INPUTS {
            status = RUSTCRYPTO_ERR_INVALID_PUBLIC_INPUT_COUNT;
        } else {
            let mut input = vec![0u8; length];
            unsafe {
                msg_arg_data_copy(input.as_mut_ptr() as i32, 0, length as i32);
            }
            let start = unsafe { performance_counter(0) };
            status = verify_pinned(&input[..PROOF_LEN], &input[PROOF_LEN..]);
            instructions = (unsafe { performance_counter(0) } - start) as u64;
        }
    }
    reply[..4].copy_from_slice(&status.to_le_bytes());
    reply[4..12].copy_from_slice(&instructions.to_le_bytes());
    reply[12..].copy_from_slice(&(core::arch::wasm32::memory_size(0) as u32).to_le_bytes());
    unsafe {
        msg_reply_data_append(reply.as_ptr() as i32, reply.len() as i32);
        msg_reply();
    }
}
