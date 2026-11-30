//! One-shot digest FFI.
//!
//! The SHA-256 and SHA3/Keccak entry points deliberately live in separate
//! modules. The per-algorithm distribution archive is built from module-level
//! codegen units, so keeping the two families in separate files is what allows
//! `librust_crypto_ffi_sha256.a` to stay free of SHA3/Keccak code.

mod sha256;
mod sha3;

use crate::aead_common;
use digest::Digest;

fn hash_one_shot<D>(input: &[u8], output: &mut [u8]) -> core::ffi::c_int
where
    D: Digest,
{
    let mut hasher = D::new();
    hasher.update(input);
    let digest = hasher.finalize();
    output.copy_from_slice(digest.as_ref());
    crate::RUSTCRYPTO_OK
}

fn hash_impl<D>(
    input: *const u8,
    input_len: usize,
    output: *mut u8,
    output_len: usize,
    digest_len: usize,
) -> core::ffi::c_int
where
    D: Digest,
{
    let input = match aead_common::optional_input(input, input_len) {
        Ok(input) => input,
        Err(err) => return err,
    };

    let output = match aead_common::output_buffer(output, output_len, digest_len) {
        Ok(output) => output,
        Err(err) => return err,
    };

    hash_one_shot::<D>(input, output)
}
