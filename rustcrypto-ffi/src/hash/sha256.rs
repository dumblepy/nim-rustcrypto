use super::hash_impl;
use crate::SHA256_DIGEST_LEN;
use ::sha2::Sha256;
use core::ffi::c_int;
use std::panic::{AssertUnwindSafe, catch_unwind};

pub(crate) fn sha256_impl(
    input: *const u8,
    input_len: usize,
    output: *mut u8,
    output_len: usize,
) -> c_int {
    hash_impl::<Sha256>(input, input_len, output, output_len, SHA256_DIGEST_LEN)
}

#[unsafe(no_mangle)]
pub extern "C" fn rustcrypto_sha256(
    input: *const u8,
    input_len: usize,
    output: *mut u8,
    output_len: usize,
) -> c_int {
    catch_unwind(AssertUnwindSafe(|| {
        sha256_impl(input, input_len, output, output_len)
    }))
    .unwrap_or(crate::RUSTCRYPTO_ERR_PANIC)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        RUSTCRYPTO_ERR_NULL_INPUT_WITH_DATA, RUSTCRYPTO_ERR_OUTPUT_TOO_SHORT, RUSTCRYPTO_OK,
        SHA256_DIGEST_LEN,
    };

    fn digest_hex(bytes: &[u8]) -> String {
        const HEX_DIGITS: &[u8; 16] = b"0123456789abcdef";
        let mut output = String::with_capacity(bytes.len() * 2);
        for &byte in bytes {
            output.push(char::from(HEX_DIGITS[(byte >> 4) as usize]));
            output.push(char::from(HEX_DIGITS[(byte & 0x0f) as usize]));
        }
        output
    }

    #[test]
    fn sha256_abc_matches_known_vector() {
        let input = b"abc";
        let mut output = [0u8; SHA256_DIGEST_LEN];

        let status = rustcrypto_sha256(
            input.as_ptr(),
            input.len(),
            output.as_mut_ptr(),
            output.len(),
        );

        assert_eq!(status, RUSTCRYPTO_OK);
        assert_eq!(
            digest_hex(&output),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
    }

    #[test]
    fn sha256_empty_matches_known_vector() {
        let mut output = [0u8; SHA256_DIGEST_LEN];

        let status = rustcrypto_sha256(core::ptr::null(), 0, output.as_mut_ptr(), output.len());

        assert_eq!(status, RUSTCRYPTO_OK);
        assert_eq!(
            digest_hex(&output),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
    }

    #[test]
    fn sha256_rejects_null_input_with_data() {
        let mut output = [0u8; SHA256_DIGEST_LEN];

        let status = rustcrypto_sha256(core::ptr::null(), 1, output.as_mut_ptr(), output.len());

        assert_eq!(status, RUSTCRYPTO_ERR_NULL_INPUT_WITH_DATA);
    }

    #[test]
    fn sha256_rejects_short_output_buffer() {
        let input = b"abc";
        let mut output = [0u8; SHA256_DIGEST_LEN - 1];

        let status = rustcrypto_sha256(
            input.as_ptr(),
            input.len(),
            output.as_mut_ptr(),
            output.len(),
        );

        assert_eq!(status, RUSTCRYPTO_ERR_OUTPUT_TOO_SHORT);
    }
}
