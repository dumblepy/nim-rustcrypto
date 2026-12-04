//! leanSPHINCS FFI facade.
//!
//! This wraps the pinned upstream `lean_sphincs` crate (leanEthereum/leanVM rev
//! `22bd46aead59bfc675d197624bd05dc44e4f3200`) behind a small C ABI. The scheme
//! is stateless but not unlimited: a key must sign at most `2^LOG_LIFETIME`
//! (`2^30`) messages, and key rotation is the caller's responsibility.
//!
//! The only secret is a 32-byte seed. Signing is deterministic (the upstream
//! randomizer derives from the seed and the message), and the message is exactly
//! 32 bytes: no hashing, domain separation or framing happens here. Callers must
//! hash and domain-separate their own signing roots before calling.
//!
//! The `lean-sphincs` feature keeps this module out of the default build.

use crate::{
    LEAN_SPHINCS_MESSAGE_LEN, LEAN_SPHINCS_PUBLIC_KEY_LEN, LEAN_SPHINCS_SEED_LEN,
    LEAN_SPHINCS_SIGNATURE_LEN, RUSTCRYPTO_ERR_INVALID_MESSAGE_DIGEST,
    RUSTCRYPTO_ERR_INVALID_PUBLIC_KEY_FORMAT, RUSTCRYPTO_ERR_INVALID_SECRET_KEY,
    RUSTCRYPTO_ERR_INVALID_SIGNATURE, RUSTCRYPTO_ERR_RANDOM_FAILED,
    RUSTCRYPTO_ERR_VERIFICATION_FAILED, RUSTCRYPTO_OK, aead_common,
};
use core::ffi::c_int;
use lean_sphincs::{
    LeanSphincsPublicKey, LeanSphincsSignature, PUB_KEY_SIZE, SECRET_KEY_LEN as UPSTREAM_SEED_LEN,
    SIG_SIZE, key_gen, sign as upstream_sign, verify as upstream_verify,
};
use std::panic::{AssertUnwindSafe, catch_unwind};
use zeroize::Zeroize;

// The ABI sizes in `lib.rs` are frozen for Nim; make sure they still describe
// the pinned upstream scheme at compile time.
const _: () = assert!(LEAN_SPHINCS_SEED_LEN == UPSTREAM_SEED_LEN);
const _: () = assert!(LEAN_SPHINCS_PUBLIC_KEY_LEN == PUB_KEY_SIZE);
const _: () = assert!(LEAN_SPHINCS_MESSAGE_LEN == lean_sphincs::MESSAGE_LEN);
const _: () = assert!(LEAN_SPHINCS_SIGNATURE_LEN == SIG_SIZE);
const _: () = assert!(LEAN_SPHINCS_SEED_LEN == 32);
const _: () = assert!(LEAN_SPHINCS_PUBLIC_KEY_LEN == 32);
const _: () = assert!(LEAN_SPHINCS_MESSAGE_LEN == 32);
const _: () = assert!(LEAN_SPHINCS_SIGNATURE_LEN == 7740);

/// Copy a slice into a fixed-size array. The caller has already validated the
/// length with `fixed_input`; the `copy_from_slice` still cannot panic because
/// every call site passes a slice of exactly `N` bytes.
fn array_from_slice<const N: usize>(input: &[u8]) -> [u8; N] {
    let mut output = [0u8; N];
    output.copy_from_slice(input);
    output
}

fn generate_secret_key_impl(output: *mut u8, output_len: usize) -> c_int {
    let output = match aead_common::output_buffer(output, output_len, LEAN_SPHINCS_SEED_LEN) {
        Ok(output) => output,
        Err(err) => return err,
    };

    let mut seed = [0u8; LEAN_SPHINCS_SEED_LEN];
    if getrandom03::fill(&mut seed).is_err() {
        seed.zeroize();
        return RUSTCRYPTO_ERR_RANDOM_FAILED;
    }

    output.copy_from_slice(&seed);
    seed.zeroize();
    RUSTCRYPTO_OK
}

fn secret_key_from_seed_impl(
    seed: *const u8,
    seed_len: usize,
    output: *mut u8,
    output_len: usize,
) -> c_int {
    let seed = match aead_common::fixed_input(
        seed,
        seed_len,
        LEAN_SPHINCS_SEED_LEN,
        RUSTCRYPTO_ERR_INVALID_SECRET_KEY,
    ) {
        Ok(seed) => seed,
        Err(err) => return err,
    };

    let output = match aead_common::output_buffer(output, output_len, LEAN_SPHINCS_SEED_LEN) {
        Ok(output) => output,
        Err(err) => return err,
    };

    output.copy_from_slice(seed);
    RUSTCRYPTO_OK
}

fn public_key_impl(
    secret_key: *const u8,
    secret_key_len: usize,
    output: *mut u8,
    output_len: usize,
) -> c_int {
    let secret_key = match aead_common::fixed_input(
        secret_key,
        secret_key_len,
        LEAN_SPHINCS_SEED_LEN,
        RUSTCRYPTO_ERR_INVALID_SECRET_KEY,
    ) {
        Ok(secret_key) => secret_key,
        Err(err) => return err,
    };

    let output = match aead_common::output_buffer(output, output_len, LEAN_SPHINCS_PUBLIC_KEY_LEN) {
        Ok(output) => output,
        Err(err) => return err,
    };

    let mut seed: [u8; LEAN_SPHINCS_SEED_LEN] = array_from_slice(secret_key);
    let public_key = key_gen(&seed);
    seed.zeroize();
    output.copy_from_slice(&public_key.to_bytes());
    RUSTCRYPTO_OK
}

fn sign_impl(
    message: *const u8,
    message_len: usize,
    secret_key: *const u8,
    secret_key_len: usize,
    output: *mut u8,
    output_len: usize,
) -> c_int {
    let message = match aead_common::fixed_input(
        message,
        message_len,
        LEAN_SPHINCS_MESSAGE_LEN,
        RUSTCRYPTO_ERR_INVALID_MESSAGE_DIGEST,
    ) {
        Ok(message) => message,
        Err(err) => return err,
    };

    let secret_key = match aead_common::fixed_input(
        secret_key,
        secret_key_len,
        LEAN_SPHINCS_SEED_LEN,
        RUSTCRYPTO_ERR_INVALID_SECRET_KEY,
    ) {
        Ok(secret_key) => secret_key,
        Err(err) => return err,
    };

    let output = match aead_common::output_buffer(output, output_len, LEAN_SPHINCS_SIGNATURE_LEN) {
        Ok(output) => output,
        Err(err) => return err,
    };

    let message: [u8; LEAN_SPHINCS_MESSAGE_LEN] = array_from_slice(message);
    let mut seed: [u8; LEAN_SPHINCS_SEED_LEN] = array_from_slice(secret_key);
    let signature = upstream_sign(&seed, &message);
    seed.zeroize();
    output.copy_from_slice(&signature.to_bytes());
    RUSTCRYPTO_OK
}

fn verify_impl(
    message: *const u8,
    message_len: usize,
    public_key: *const u8,
    public_key_len: usize,
    signature: *const u8,
    signature_len: usize,
) -> c_int {
    let message = match aead_common::fixed_input(
        message,
        message_len,
        LEAN_SPHINCS_MESSAGE_LEN,
        RUSTCRYPTO_ERR_INVALID_MESSAGE_DIGEST,
    ) {
        Ok(message) => message,
        Err(err) => return err,
    };

    let public_key = match aead_common::fixed_input(
        public_key,
        public_key_len,
        LEAN_SPHINCS_PUBLIC_KEY_LEN,
        RUSTCRYPTO_ERR_INVALID_PUBLIC_KEY_FORMAT,
    ) {
        Ok(public_key) => public_key,
        Err(err) => return err,
    };

    let signature = match aead_common::fixed_input(
        signature,
        signature_len,
        LEAN_SPHINCS_SIGNATURE_LEN,
        RUSTCRYPTO_ERR_INVALID_SIGNATURE,
    ) {
        Ok(signature) => signature,
        Err(err) => return err,
    };

    let message: [u8; LEAN_SPHINCS_MESSAGE_LEN] = array_from_slice(message);
    let public_key_bytes: [u8; LEAN_SPHINCS_PUBLIC_KEY_LEN] = array_from_slice(public_key);
    let signature_bytes: [u8; LEAN_SPHINCS_SIGNATURE_LEN] = array_from_slice(signature);

    let public_key = LeanSphincsPublicKey::from_bytes(&public_key_bytes);
    let signature = LeanSphincsSignature::from_bytes(&signature_bytes);

    if upstream_verify(&public_key, &message, &signature) {
        RUSTCRYPTO_OK
    } else {
        RUSTCRYPTO_ERR_VERIFICATION_FAILED
    }
}

#[unsafe(no_mangle)]
pub extern "C" fn rustcrypto_lean_sphincs_generate_secret_key(
    output: *mut u8,
    output_len: usize,
) -> c_int {
    catch_unwind(AssertUnwindSafe(|| {
        generate_secret_key_impl(output, output_len)
    }))
    .unwrap_or(crate::RUSTCRYPTO_ERR_PANIC)
}

#[unsafe(no_mangle)]
pub extern "C" fn rustcrypto_lean_sphincs_secret_key_from_seed(
    seed: *const u8,
    seed_len: usize,
    output: *mut u8,
    output_len: usize,
) -> c_int {
    catch_unwind(AssertUnwindSafe(|| {
        secret_key_from_seed_impl(seed, seed_len, output, output_len)
    }))
    .unwrap_or(crate::RUSTCRYPTO_ERR_PANIC)
}

#[unsafe(no_mangle)]
pub extern "C" fn rustcrypto_lean_sphincs_public_key(
    secret_key: *const u8,
    secret_key_len: usize,
    output: *mut u8,
    output_len: usize,
) -> c_int {
    catch_unwind(AssertUnwindSafe(|| {
        public_key_impl(secret_key, secret_key_len, output, output_len)
    }))
    .unwrap_or(crate::RUSTCRYPTO_ERR_PANIC)
}

#[unsafe(no_mangle)]
pub extern "C" fn rustcrypto_lean_sphincs_sign(
    message: *const u8,
    message_len: usize,
    secret_key: *const u8,
    secret_key_len: usize,
    output: *mut u8,
    output_len: usize,
) -> c_int {
    catch_unwind(AssertUnwindSafe(|| {
        sign_impl(
            message,
            message_len,
            secret_key,
            secret_key_len,
            output,
            output_len,
        )
    }))
    .unwrap_or(crate::RUSTCRYPTO_ERR_PANIC)
}

#[unsafe(no_mangle)]
pub extern "C" fn rustcrypto_lean_sphincs_verify(
    message: *const u8,
    message_len: usize,
    public_key: *const u8,
    public_key_len: usize,
    signature: *const u8,
    signature_len: usize,
) -> c_int {
    catch_unwind(AssertUnwindSafe(|| {
        verify_impl(
            message,
            message_len,
            public_key,
            public_key_len,
            signature,
            signature_len,
        )
    }))
    .unwrap_or(crate::RUSTCRYPTO_ERR_PANIC)
}

#[unsafe(no_mangle)]
pub extern "C" fn rustcrypto_lean_sphincs_seed_len() -> usize {
    LEAN_SPHINCS_SEED_LEN
}

#[unsafe(no_mangle)]
pub extern "C" fn rustcrypto_lean_sphincs_public_key_len() -> usize {
    LEAN_SPHINCS_PUBLIC_KEY_LEN
}

#[unsafe(no_mangle)]
pub extern "C" fn rustcrypto_lean_sphincs_message_len() -> usize {
    LEAN_SPHINCS_MESSAGE_LEN
}

#[unsafe(no_mangle)]
pub extern "C" fn rustcrypto_lean_sphincs_signature_len() -> usize {
    LEAN_SPHINCS_SIGNATURE_LEN
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        RUSTCRYPTO_ERR_INVALID_MESSAGE_DIGEST, RUSTCRYPTO_ERR_INVALID_PUBLIC_KEY_FORMAT,
        RUSTCRYPTO_ERR_INVALID_SECRET_KEY, RUSTCRYPTO_ERR_INVALID_SIGNATURE,
        RUSTCRYPTO_ERR_NULL_INPUT_WITH_DATA, RUSTCRYPTO_ERR_NULL_OUTPUT,
        RUSTCRYPTO_ERR_OUTPUT_TOO_SHORT, RUSTCRYPTO_ERR_PANIC, RUSTCRYPTO_ERR_VERIFICATION_FAILED,
        RUSTCRYPTO_OK,
    };

    /// A fixed, non-random test seed. Using a constant makes the key derivation
    /// deterministic so the assertions are meaningful.
    const TEST_SEED: [u8; 32] = [0x42; 32];

    fn test_message() -> [u8; 32] {
        let mut message = [0u8; 32];
        for (index, byte) in message.iter_mut().enumerate() {
            *byte = index as u8;
        }
        message
    }

    fn derive_public_key(seed: &[u8; 32]) -> [u8; 32] {
        let mut public_key = [0u8; LEAN_SPHINCS_PUBLIC_KEY_LEN];
        assert_eq!(
            public_key_impl(
                seed.as_ptr(),
                seed.len(),
                public_key.as_mut_ptr(),
                public_key.len(),
            ),
            RUSTCRYPTO_OK,
        );
        public_key
    }

    fn sign_message(seed: &[u8; 32], message: &[u8; 32]) -> [u8; LEAN_SPHINCS_SIGNATURE_LEN] {
        let mut signature = [0u8; LEAN_SPHINCS_SIGNATURE_LEN];
        assert_eq!(
            sign_impl(
                message.as_ptr(),
                message.len(),
                seed.as_ptr(),
                seed.len(),
                signature.as_mut_ptr(),
                signature.len(),
            ),
            RUSTCRYPTO_OK,
        );
        signature
    }

    fn verify_message(
        message: &[u8; 32],
        public_key: &[u8; 32],
        signature: &[u8; LEAN_SPHINCS_SIGNATURE_LEN],
    ) -> c_int {
        verify_impl(
            message.as_ptr(),
            message.len(),
            public_key.as_ptr(),
            public_key.len(),
            signature.as_ptr(),
            signature.len(),
        )
    }

    #[test]
    fn sizes_match_the_pinned_profile() {
        assert_eq!(rustcrypto_lean_sphincs_seed_len(), 32);
        assert_eq!(rustcrypto_lean_sphincs_public_key_len(), 32);
        assert_eq!(rustcrypto_lean_sphincs_message_len(), 32);
        assert_eq!(rustcrypto_lean_sphincs_signature_len(), 7740);
        assert_eq!(LEAN_SPHINCS_SIGNATURE_LEN, 7740);
        assert_eq!(lean_sphincs::SIG_SIZE, 7740);
        assert_eq!(lean_sphincs::PUB_KEY_SIZE, 32);
        assert_eq!(lean_sphincs::LOG_LIFETIME, 30);
    }

    #[test]
    fn secret_key_from_seed_is_deterministic_and_copies_the_seed() {
        let mut first = [0u8; 32];
        let mut second = [0u8; 32];

        assert_eq!(
            secret_key_from_seed_impl(
                TEST_SEED.as_ptr(),
                TEST_SEED.len(),
                first.as_mut_ptr(),
                first.len(),
            ),
            RUSTCRYPTO_OK,
        );
        assert_eq!(
            secret_key_from_seed_impl(
                TEST_SEED.as_ptr(),
                TEST_SEED.len(),
                second.as_mut_ptr(),
                second.len(),
            ),
            RUSTCRYPTO_OK,
        );

        assert_eq!(first, TEST_SEED);
        assert_eq!(second, TEST_SEED);
        assert_eq!(derive_public_key(&first), derive_public_key(&second));
    }

    #[test]
    fn public_key_is_stable_and_matches_upstream_key_gen() {
        let expected = key_gen(&TEST_SEED).to_bytes();
        let derived = derive_public_key(&TEST_SEED);
        let again = derive_public_key(&TEST_SEED);

        assert_eq!(derived.len(), LEAN_SPHINCS_PUBLIC_KEY_LEN);
        assert_eq!(derived, expected);
        assert_eq!(derived, again);
    }

    #[test]
    fn sign_and_verify_round_trip() {
        let message = test_message();
        let public_key = derive_public_key(&TEST_SEED);
        let signature = sign_message(&TEST_SEED, &message);

        assert_eq!(signature.len(), LEAN_SPHINCS_SIGNATURE_LEN);
        assert_eq!(
            verify_message(&message, &public_key, &signature),
            RUSTCRYPTO_OK
        );
        // Signing is deterministic, so the bytes are reproducible.
        assert_eq!(signature, sign_message(&TEST_SEED, &message));
    }

    #[test]
    fn verify_rejects_wrong_message_wrong_key_and_tampered_signature() {
        let message = test_message();
        let public_key = derive_public_key(&TEST_SEED);
        let signature = sign_message(&TEST_SEED, &message);

        let mut wrong_message = message;
        wrong_message[0] ^= 0x01;
        assert_eq!(
            verify_message(&wrong_message, &public_key, &signature),
            RUSTCRYPTO_ERR_VERIFICATION_FAILED,
        );

        let mut wrong_public_key = public_key;
        wrong_public_key[31] ^= 0x01;
        assert_eq!(
            verify_message(&message, &wrong_public_key, &signature),
            RUSTCRYPTO_ERR_VERIFICATION_FAILED,
        );

        let mut tampered_signature = signature;
        tampered_signature[0] ^= 0x01;
        assert_eq!(
            verify_message(&message, &public_key, &tampered_signature),
            RUSTCRYPTO_ERR_VERIFICATION_FAILED,
        );
    }

    #[test]
    fn verify_accepts_a_signature_produced_by_upstream_directly() {
        let message = test_message();
        let public_key = LeanSphincsPublicKey::from_bytes(&derive_public_key(&TEST_SEED));
        let signature = upstream_sign(&TEST_SEED, &message);

        assert!(upstream_verify(&public_key, &message, &signature));
        assert_eq!(
            verify_message(&message, &public_key.to_bytes(), &signature.to_bytes(),),
            RUSTCRYPTO_OK,
        );
    }

    #[test]
    fn malformed_lengths_and_null_pointers_are_rejected_without_panicking() {
        let message = test_message();
        let public_key = derive_public_key(&TEST_SEED);
        let mut signature = sign_message(&TEST_SEED, &message);
        let mut short = [0u8; 32];

        // generate_secret_key: output validation.
        assert_eq!(
            generate_secret_key_impl(core::ptr::null_mut(), 32),
            RUSTCRYPTO_ERR_NULL_OUTPUT,
        );
        assert_eq!(
            generate_secret_key_impl(short.as_mut_ptr(), short.len() - 1),
            RUSTCRYPTO_ERR_OUTPUT_TOO_SHORT,
        );

        // secret_key_from_seed: exactly 32 bytes, NULL rejected.
        assert_eq!(
            secret_key_from_seed_impl(TEST_SEED.as_ptr(), 31, short.as_mut_ptr(), 32),
            RUSTCRYPTO_ERR_INVALID_SECRET_KEY,
        );
        assert_eq!(
            secret_key_from_seed_impl(core::ptr::null(), 32, short.as_mut_ptr(), 32),
            RUSTCRYPTO_ERR_NULL_INPUT_WITH_DATA,
        );
        assert_eq!(
            secret_key_from_seed_impl(TEST_SEED.as_ptr(), 32, core::ptr::null_mut(), 32),
            RUSTCRYPTO_ERR_NULL_OUTPUT,
        );

        // public_key: secret key length and output checks.
        assert_eq!(
            public_key_impl(TEST_SEED.as_ptr(), 31, short.as_mut_ptr(), 32),
            RUSTCRYPTO_ERR_INVALID_SECRET_KEY,
        );
        assert_eq!(
            public_key_impl(core::ptr::null(), 32, short.as_mut_ptr(), 32),
            RUSTCRYPTO_ERR_NULL_INPUT_WITH_DATA,
        );
        assert_eq!(
            public_key_impl(TEST_SEED.as_ptr(), 32, core::ptr::null_mut(), 32),
            RUSTCRYPTO_ERR_NULL_OUTPUT,
        );

        // sign: message must be exactly 32, plus secret key and output checks.
        assert_eq!(
            sign_impl(
                message.as_ptr(),
                31,
                TEST_SEED.as_ptr(),
                32,
                signature.as_mut_ptr(),
                signature.len(),
            ),
            RUSTCRYPTO_ERR_INVALID_MESSAGE_DIGEST,
        );
        assert_eq!(
            sign_impl(
                core::ptr::null(),
                32,
                TEST_SEED.as_ptr(),
                32,
                short.as_mut_ptr(),
                short.len(),
            ),
            RUSTCRYPTO_ERR_NULL_INPUT_WITH_DATA,
        );
        assert_eq!(
            sign_impl(
                message.as_ptr(),
                32,
                TEST_SEED.as_ptr(),
                31,
                short.as_mut_ptr(),
                short.len(),
            ),
            RUSTCRYPTO_ERR_INVALID_SECRET_KEY,
        );
        assert_eq!(
            sign_impl(
                message.as_ptr(),
                32,
                TEST_SEED.as_ptr(),
                32,
                core::ptr::null_mut(),
                LEAN_SPHINCS_SIGNATURE_LEN,
            ),
            RUSTCRYPTO_ERR_NULL_OUTPUT,
        );
        assert_eq!(
            sign_impl(
                message.as_ptr(),
                32,
                TEST_SEED.as_ptr(),
                32,
                short.as_mut_ptr(),
                short.len(),
            ),
            RUSTCRYPTO_ERR_OUTPUT_TOO_SHORT,
        );

        // verify: each fixed-length input has its own error class.
        assert_eq!(
            verify_impl(
                message.as_ptr(),
                31,
                public_key.as_ptr(),
                32,
                signature.as_ptr(),
                signature.len(),
            ),
            RUSTCRYPTO_ERR_INVALID_MESSAGE_DIGEST,
        );
        assert_eq!(
            verify_impl(
                message.as_ptr(),
                32,
                public_key.as_ptr(),
                31,
                signature.as_ptr(),
                signature.len(),
            ),
            RUSTCRYPTO_ERR_INVALID_PUBLIC_KEY_FORMAT,
        );
        assert_eq!(
            verify_impl(
                message.as_ptr(),
                32,
                public_key.as_ptr(),
                32,
                signature.as_ptr(),
                signature.len() - 1,
            ),
            RUSTCRYPTO_ERR_INVALID_SIGNATURE,
        );
        assert_eq!(
            verify_impl(
                core::ptr::null(),
                32,
                public_key.as_ptr(),
                32,
                signature.as_ptr(),
                signature.len(),
            ),
            RUSTCRYPTO_ERR_NULL_INPUT_WITH_DATA,
        );
    }

    #[test]
    fn exported_entry_points_wrap_panics_as_status_codes() {
        // The extern wrappers must return a status even for obviously bad input
        // rather than unwinding into the caller.
        assert_eq!(
            rustcrypto_lean_sphincs_verify(
                core::ptr::null(),
                32,
                core::ptr::null(),
                32,
                core::ptr::null(),
                7740,
            ),
            RUSTCRYPTO_ERR_NULL_INPUT_WITH_DATA,
        );
        assert_eq!(
            rustcrypto_lean_sphincs_public_key(core::ptr::null(), 32, core::ptr::null_mut(), 32),
            RUSTCRYPTO_ERR_NULL_INPUT_WITH_DATA,
        );
        // A pathological output length is a status, not a panic.
        let mut tiny = [0u8; 1];
        assert_eq!(
            rustcrypto_lean_sphincs_generate_secret_key(tiny.as_mut_ptr(), tiny.len()),
            RUSTCRYPTO_ERR_OUTPUT_TOO_SHORT,
        );
        assert_ne!(RUSTCRYPTO_ERR_PANIC, RUSTCRYPTO_OK);
    }
}
