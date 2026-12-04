//! leanXMSS FFI facade.
//!
//! The upstream crate keeps an expanded secret key (top tree plus a cache of
//! bottom trees). That object is not copyable and must never be exposed to Nim
//! as owned memory, so this module wraps it in an opaque, registry-tracked
//! handle. Durable leaf reservation is *not* implemented here: the Nim high
//! level layer owns the fsync'd state store and calls `sign` with an index it
//! has already reserved.
//!
//! All entry points validate lengths before touching caller buffers, reject
//! destroyed/invalid handles with `RUSTCRYPTO_ERR_INVALID_PARAMETER`, and never
//! let a panic cross the C ABI boundary.

use core::ffi::c_int;
use core::ptr;
use std::collections::HashSet;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::{Mutex, MutexGuard, OnceLock};

use crate::aead_common::{fixed_input, optional_input, output_buffer};
use crate::{
    LEAN_XMSS_LOG_LIFETIME, LEAN_XMSS_MESSAGE_LEN, LEAN_XMSS_PUBLIC_KEY_LEN, LEAN_XMSS_SEED_LEN,
    LEAN_XMSS_SIGNATURE_LEN, RUSTCRYPTO_ERR_INVALID_MESSAGE_DIGEST,
    RUSTCRYPTO_ERR_INVALID_PARAMETER, RUSTCRYPTO_ERR_INVALID_PUBLIC_KEY_FORMAT,
    RUSTCRYPTO_ERR_INVALID_SECRET_KEY, RUSTCRYPTO_ERR_INVALID_SIGNATURE,
    RUSTCRYPTO_ERR_NULL_OUTPUT, RUSTCRYPTO_ERR_OUTPUT_TOO_SHORT, RUSTCRYPTO_ERR_PANIC,
    RUSTCRYPTO_ERR_RANDOM_FAILED, RUSTCRYPTO_ERR_VERIFICATION_FAILED, RUSTCRYPTO_OK,
};

/// Upper bound on an imported tree cache (top tree 4 KiB + bottom trees ~5 KiB
/// each). The upstream default caches 8 bottom trees; 16 MiB leaves plenty of
/// headroom while keeping a hostile length from allocating without bound.
const MAX_CACHE_LEN: usize = 16 * 1024 * 1024;

/// Opaque leanXMSS secret key handle.
///
/// The address is registered in `LIVE_HANDLES`; every operation re-checks it.
/// The expanded key sits behind a mutex so operations on one handle are
/// serialised, while the registry mutex guards the handle's lifetime.
pub struct LeanXmssSecretKeyHandle {
    state: Mutex<Option<lean_xmss::LeanXmssExpandedSecretKey>>,
    seed: [u8; LEAN_XMSS_SEED_LEN],
    public_key: [u8; LEAN_XMSS_PUBLIC_KEY_LEN],
}

impl Drop for LeanXmssSecretKeyHandle {
    fn drop(&mut self) {
        use zeroize::Zeroize;
        self.seed.zeroize();
        let mut state = self
            .state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        *state = None;
    }
}

fn live_handles() -> &'static Mutex<HashSet<usize>> {
    static LIVE_HANDLES: OnceLock<Mutex<HashSet<usize>>> = OnceLock::new();
    LIVE_HANDLES.get_or_init(|| Mutex::new(HashSet::new()))
}

fn registry_guard() -> MutexGuard<'static, HashSet<usize>> {
    live_handles()
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

fn state_guard(
    handle: &LeanXmssSecretKeyHandle,
) -> MutexGuard<'_, Option<lean_xmss::LeanXmssExpandedSecretKey>> {
    handle
        .state
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

/// Runs `body` while the handle is known to be alive.
///
/// The registry guard is held for the whole operation. `destroy` therefore
/// cannot free the handle underneath `body`, and `body` takes the per-handle
/// state mutex before releasing the registry (lock order: registry -> state).
fn with_handle<R>(
    raw: *mut LeanXmssSecretKeyHandle,
    body: impl FnOnce(&LeanXmssSecretKeyHandle) -> Result<R, c_int>,
) -> Result<R, c_int> {
    if raw.is_null() {
        return Err(RUSTCRYPTO_ERR_INVALID_PARAMETER);
    }
    let registry = registry_guard();
    if !registry.contains(&(raw as usize)) {
        return Err(RUSTCRYPTO_ERR_INVALID_PARAMETER);
    }
    // SAFETY: the address is in the live registry, whose guard is held, so the
    // Box was not freed and `destroy` cannot free it until we return.
    body(unsafe { &*raw })
}

fn seed_from(input: *const u8, input_len: usize) -> Result<[u8; LEAN_XMSS_SEED_LEN], c_int> {
    let bytes = fixed_input(
        input,
        input_len,
        LEAN_XMSS_SEED_LEN,
        RUSTCRYPTO_ERR_INVALID_SECRET_KEY,
    )?;
    let array: [u8; LEAN_XMSS_SEED_LEN] = bytes
        .try_into()
        .expect("fixed_input returned the requested length");
    Ok(array)
}

fn message_from(input: *const u8, input_len: usize) -> Result<[u8; LEAN_XMSS_MESSAGE_LEN], c_int> {
    let bytes = fixed_input(
        input,
        input_len,
        LEAN_XMSS_MESSAGE_LEN,
        RUSTCRYPTO_ERR_INVALID_MESSAGE_DIGEST,
    )?;
    let array: [u8; LEAN_XMSS_MESSAGE_LEN] = bytes
        .try_into()
        .expect("fixed_input returned the requested length");
    Ok(array)
}

fn public_key_from(
    input: *const u8,
    input_len: usize,
) -> Result<[u8; LEAN_XMSS_PUBLIC_KEY_LEN], c_int> {
    let bytes = fixed_input(
        input,
        input_len,
        LEAN_XMSS_PUBLIC_KEY_LEN,
        RUSTCRYPTO_ERR_INVALID_PUBLIC_KEY_FORMAT,
    )?;
    let array: [u8; LEAN_XMSS_PUBLIC_KEY_LEN] = bytes
        .try_into()
        .expect("fixed_input returned the requested length");
    Ok(array)
}

fn signature_from(
    input: *const u8,
    input_len: usize,
) -> Result<[u8; LEAN_XMSS_SIGNATURE_LEN], c_int> {
    let bytes = fixed_input(
        input,
        input_len,
        LEAN_XMSS_SIGNATURE_LEN,
        RUSTCRYPTO_ERR_INVALID_SIGNATURE,
    )?;
    let array: [u8; LEAN_XMSS_SIGNATURE_LEN] = bytes
        .try_into()
        .expect("fixed_input returned the requested length");
    Ok(array)
}

fn build_handle(
    seed: [u8; LEAN_XMSS_SEED_LEN],
) -> (LeanXmssSecretKeyHandle, lean_xmss::LeanXmssPublicKey) {
    let (expanded, public_key) = lean_xmss::key_gen(&seed);
    let handle = LeanXmssSecretKeyHandle {
        state: Mutex::new(Some(expanded)),
        seed,
        public_key: public_key.to_bytes(),
    };
    (handle, public_key)
}

fn write_out_handle(
    out: *mut *mut LeanXmssSecretKeyHandle,
    handle: LeanXmssSecretKeyHandle,
) -> c_int {
    if out.is_null() {
        return RUSTCRYPTO_ERR_NULL_OUTPUT;
    }
    let raw = Box::into_raw(Box::new(handle));
    registry_guard().insert(raw as usize);
    // SAFETY: `out` is non-null and caller-owned; the handle is now registered.
    unsafe { *out = raw };
    RUSTCRYPTO_OK
}

fn from_seed_impl(
    seed: *const u8,
    seed_len: usize,
    out: *mut *mut LeanXmssSecretKeyHandle,
) -> c_int {
    if out.is_null() {
        return RUSTCRYPTO_ERR_NULL_OUTPUT;
    }
    let seed = match seed_from(seed, seed_len) {
        Ok(seed) => seed,
        Err(status) => return status,
    };
    // SAFETY: `out` is non-null and caller-owned.
    unsafe { *out = ptr::null_mut() };
    let (handle, _) = build_handle(seed);
    write_out_handle(out, handle)
}

fn from_cache_impl(
    seed: *const u8,
    seed_len: usize,
    public_key: *const u8,
    public_key_len: usize,
    cache: *const u8,
    cache_len: usize,
    out: *mut *mut LeanXmssSecretKeyHandle,
) -> c_int {
    if out.is_null() {
        return RUSTCRYPTO_ERR_NULL_OUTPUT;
    }
    let seed = match seed_from(seed, seed_len) {
        Ok(seed) => seed,
        Err(status) => return status,
    };
    let public_key = match public_key_from(public_key, public_key_len) {
        Ok(public_key) => public_key,
        Err(status) => return status,
    };
    if cache_len > MAX_CACHE_LEN {
        return RUSTCRYPTO_ERR_INVALID_PARAMETER;
    }
    let cache = match optional_input(cache, cache_len) {
        Ok(cache) => cache,
        Err(status) => return status,
    };
    let upstream_public_key = lean_xmss::LeanXmssPublicKey::from_bytes(&public_key);
    let Some(expanded) =
        lean_xmss::LeanXmssExpandedSecretKey::from_cache_bytes(&seed, &upstream_public_key, cache)
    else {
        return RUSTCRYPTO_ERR_INVALID_PARAMETER;
    };
    let handle = LeanXmssSecretKeyHandle {
        state: Mutex::new(Some(expanded)),
        seed,
        public_key,
    };
    write_out_handle(out, handle)
}

fn public_key_impl(handle: *mut LeanXmssSecretKeyHandle, out: *mut u8, out_len: usize) -> c_int {
    let output = match output_buffer(out, out_len, LEAN_XMSS_PUBLIC_KEY_LEN) {
        Ok(output) => output,
        Err(status) => return status,
    };
    with_handle(handle, |handle| {
        output.copy_from_slice(&handle.public_key);
        Ok(RUSTCRYPTO_OK)
    })
    .unwrap_or_else(|status| status)
}

fn sign_impl(
    handle: *mut LeanXmssSecretKeyHandle,
    message: *const u8,
    message_len: usize,
    leaf_index: u32,
    out: *mut u8,
    out_len: usize,
) -> c_int {
    let message = match message_from(message, message_len) {
        Ok(message) => message,
        Err(status) => return status,
    };
    if out.is_null() {
        return RUSTCRYPTO_ERR_NULL_OUTPUT;
    }
    if out_len < LEAN_XMSS_SIGNATURE_LEN {
        return RUSTCRYPTO_ERR_OUTPUT_TOO_SHORT;
    }
    with_handle(handle, |handle| {
        let state = state_guard(handle);
        let Some(expanded) = state.as_ref() else {
            return Err(RUSTCRYPTO_ERR_INVALID_PARAMETER);
        };
        let signature = lean_xmss::sign(expanded, &message, leaf_index);
        let bytes = signature.to_bytes();
        let output = output_buffer(out, out_len, LEAN_XMSS_SIGNATURE_LEN)?;
        output.copy_from_slice(&bytes);
        Ok(RUSTCRYPTO_OK)
    })
    .unwrap_or_else(|status| status)
}

fn cache_to_bytes_impl(
    handle: *mut LeanXmssSecretKeyHandle,
    out: *mut u8,
    out_len: usize,
) -> c_int {
    with_handle(handle, |handle| {
        let state = state_guard(handle);
        let Some(expanded) = state.as_ref() else {
            return Err(RUSTCRYPTO_ERR_INVALID_PARAMETER);
        };
        let bytes = expanded.cache_to_bytes();
        let output = output_buffer(out, out_len, bytes.len())?;
        output.copy_from_slice(&bytes);
        Ok(RUSTCRYPTO_OK)
    })
    .unwrap_or_else(|status| status)
}

/// Sizes of the fixed encodings, and the base-2 logarithm of the lifetime.
#[unsafe(no_mangle)]
pub extern "C" fn rustcrypto_lean_xmss_seed_len() -> usize {
    LEAN_XMSS_SEED_LEN
}

#[unsafe(no_mangle)]
pub extern "C" fn rustcrypto_lean_xmss_public_key_len() -> usize {
    LEAN_XMSS_PUBLIC_KEY_LEN
}

#[unsafe(no_mangle)]
pub extern "C" fn rustcrypto_lean_xmss_message_len() -> usize {
    LEAN_XMSS_MESSAGE_LEN
}

#[unsafe(no_mangle)]
pub extern "C" fn rustcrypto_lean_xmss_signature_len() -> usize {
    LEAN_XMSS_SIGNATURE_LEN
}

#[unsafe(no_mangle)]
pub extern "C" fn rustcrypto_lean_xmss_log_lifetime() -> usize {
    LEAN_XMSS_LOG_LIFETIME
}

#[unsafe(no_mangle)]
pub extern "C" fn rustcrypto_lean_xmss_generate_secret_key(
    out: *mut *mut LeanXmssSecretKeyHandle,
) -> c_int {
    catch_unwind(AssertUnwindSafe(|| {
        if out.is_null() {
            return RUSTCRYPTO_ERR_NULL_OUTPUT;
        }
        // SAFETY: `out` is non-null and caller-owned.
        unsafe { *out = ptr::null_mut() };
        let mut seed = [0u8; LEAN_XMSS_SEED_LEN];
        if getrandom03::fill(&mut seed).is_err() {
            return RUSTCRYPTO_ERR_RANDOM_FAILED;
        }
        let (handle, _) = build_handle(seed);
        write_out_handle(out, handle)
    }))
    .unwrap_or(RUSTCRYPTO_ERR_PANIC)
}

#[unsafe(no_mangle)]
pub extern "C" fn rustcrypto_lean_xmss_secret_key_from_seed(
    seed: *const u8,
    seed_len: usize,
    out: *mut *mut LeanXmssSecretKeyHandle,
) -> c_int {
    catch_unwind(AssertUnwindSafe(|| from_seed_impl(seed, seed_len, out)))
        .unwrap_or(RUSTCRYPTO_ERR_PANIC)
}

#[unsafe(no_mangle)]
pub extern "C" fn rustcrypto_lean_xmss_secret_key_from_cache(
    seed: *const u8,
    seed_len: usize,
    public_key: *const u8,
    public_key_len: usize,
    cache: *const u8,
    cache_len: usize,
    out: *mut *mut LeanXmssSecretKeyHandle,
) -> c_int {
    catch_unwind(AssertUnwindSafe(|| {
        from_cache_impl(
            seed,
            seed_len,
            public_key,
            public_key_len,
            cache,
            cache_len,
            out,
        )
    }))
    .unwrap_or(RUSTCRYPTO_ERR_PANIC)
}

#[unsafe(no_mangle)]
pub extern "C" fn rustcrypto_lean_xmss_secret_key_destroy(handle: *mut LeanXmssSecretKeyHandle) {
    // Destroy is idempotent and must never unwind. The registry guard is held
    // while freeing so no in-flight operation can still be using the Box.
    let _ = catch_unwind(AssertUnwindSafe(|| {
        if handle.is_null() {
            return;
        }
        let mut registry = registry_guard();
        if registry.remove(&(handle as usize)) {
            // SAFETY: the address was live and is now removed from the
            // registry, and the registry guard blocks new operations.
            drop(unsafe { Box::from_raw(handle) });
        }
    }));
}

#[unsafe(no_mangle)]
pub extern "C" fn rustcrypto_lean_xmss_secret_key_to_seed(
    handle: *mut LeanXmssSecretKeyHandle,
    out: *mut u8,
    out_len: usize,
) -> c_int {
    catch_unwind(AssertUnwindSafe(|| {
        let output = match output_buffer(out, out_len, LEAN_XMSS_SEED_LEN) {
            Ok(output) => output,
            Err(status) => return status,
        };
        with_handle(handle, |handle| {
            output.copy_from_slice(&handle.seed);
            Ok(RUSTCRYPTO_OK)
        })
        .unwrap_or_else(|status| status)
    }))
    .unwrap_or(RUSTCRYPTO_ERR_PANIC)
}

#[unsafe(no_mangle)]
pub extern "C" fn rustcrypto_lean_xmss_secret_key_public_key(
    handle: *mut LeanXmssSecretKeyHandle,
    out: *mut u8,
    out_len: usize,
) -> c_int {
    catch_unwind(AssertUnwindSafe(|| public_key_impl(handle, out, out_len)))
        .unwrap_or(RUSTCRYPTO_ERR_PANIC)
}

#[unsafe(no_mangle)]
pub extern "C" fn rustcrypto_lean_xmss_secret_key_cache_size(
    handle: *mut LeanXmssSecretKeyHandle,
    out: *mut usize,
) -> c_int {
    catch_unwind(AssertUnwindSafe(|| {
        if out.is_null() {
            return RUSTCRYPTO_ERR_NULL_OUTPUT;
        }
        with_handle(handle, |handle| {
            let state = state_guard(handle);
            let Some(expanded) = state.as_ref() else {
                return Err(RUSTCRYPTO_ERR_INVALID_PARAMETER);
            };
            let len = expanded.cache_to_bytes().len();
            // SAFETY: `out` is non-null and caller-owned.
            unsafe { *out = len };
            Ok(RUSTCRYPTO_OK)
        })
        .unwrap_or_else(|status| status)
    }))
    .unwrap_or(RUSTCRYPTO_ERR_PANIC)
}

#[unsafe(no_mangle)]
pub extern "C" fn rustcrypto_lean_xmss_secret_key_cache_to_bytes(
    handle: *mut LeanXmssSecretKeyHandle,
    out: *mut u8,
    out_len: usize,
) -> c_int {
    catch_unwind(AssertUnwindSafe(|| {
        cache_to_bytes_impl(handle, out, out_len)
    }))
    .unwrap_or(RUSTCRYPTO_ERR_PANIC)
}

#[unsafe(no_mangle)]
pub extern "C" fn rustcrypto_lean_xmss_secret_key_prepare(
    handle: *mut LeanXmssSecretKeyHandle,
    leaf_index: u32,
) -> c_int {
    catch_unwind(AssertUnwindSafe(|| {
        with_handle(handle, |handle| {
            let state = state_guard(handle);
            let Some(expanded) = state.as_ref() else {
                return Err(RUSTCRYPTO_ERR_INVALID_PARAMETER);
            };
            expanded.prepare(leaf_index);
            Ok(RUSTCRYPTO_OK)
        })
        .unwrap_or_else(|status| status)
    }))
    .unwrap_or(RUSTCRYPTO_ERR_PANIC)
}

#[unsafe(no_mangle)]
pub extern "C" fn rustcrypto_lean_xmss_secret_key_set_bottom_tree_cache_size(
    handle: *mut LeanXmssSecretKeyHandle,
    size: usize,
) -> c_int {
    catch_unwind(AssertUnwindSafe(|| {
        with_handle(handle, |handle| {
            let state = state_guard(handle);
            let Some(expanded) = state.as_ref() else {
                return Err(RUSTCRYPTO_ERR_INVALID_PARAMETER);
            };
            expanded.set_bottom_tree_cache_size(size);
            Ok(RUSTCRYPTO_OK)
        })
        .unwrap_or_else(|status| status)
    }))
    .unwrap_or(RUSTCRYPTO_ERR_PANIC)
}

#[unsafe(no_mangle)]
pub extern "C" fn rustcrypto_lean_xmss_secret_key_sign(
    handle: *mut LeanXmssSecretKeyHandle,
    message: *const u8,
    message_len: usize,
    leaf_index: u32,
    out: *mut u8,
    out_len: usize,
) -> c_int {
    catch_unwind(AssertUnwindSafe(|| {
        sign_impl(handle, message, message_len, leaf_index, out, out_len)
    }))
    .unwrap_or(RUSTCRYPTO_ERR_PANIC)
}

#[unsafe(no_mangle)]
pub extern "C" fn rustcrypto_lean_xmss_verify(
    message: *const u8,
    message_len: usize,
    public_key: *const u8,
    public_key_len: usize,
    signature: *const u8,
    signature_len: usize,
) -> c_int {
    catch_unwind(AssertUnwindSafe(|| {
        let message = match message_from(message, message_len) {
            Ok(message) => message,
            Err(status) => return status,
        };
        let public_key = match public_key_from(public_key, public_key_len) {
            Ok(public_key) => public_key,
            Err(status) => return status,
        };
        let signature = match signature_from(signature, signature_len) {
            Ok(signature) => signature,
            Err(status) => return status,
        };
        let public_key = lean_xmss::LeanXmssPublicKey::from_bytes(&public_key);
        let signature = lean_xmss::LeanXmssSignature::from_bytes(&signature);
        if lean_xmss::verify(&public_key, &message, &signature) {
            RUSTCRYPTO_OK
        } else {
            RUSTCRYPTO_ERR_VERIFICATION_FAILED
        }
    }))
    .unwrap_or(RUSTCRYPTO_ERR_PANIC)
}

#[unsafe(no_mangle)]
pub extern "C" fn rustcrypto_lean_xmss_signature_leaf_index(
    signature: *const u8,
    signature_len: usize,
    out: *mut u32,
) -> c_int {
    catch_unwind(AssertUnwindSafe(|| {
        if out.is_null() {
            return RUSTCRYPTO_ERR_NULL_OUTPUT;
        }
        let signature = match signature_from(signature, signature_len) {
            Ok(signature) => signature,
            Err(status) => return status,
        };
        let bytes: [u8; 4] = signature[..4]
            .try_into()
            .expect("signature has at least four bytes");
        // SAFETY: `out` is non-null and caller-owned.
        unsafe { *out = u32::from_le_bytes(bytes) };
        RUSTCRYPTO_OK
    }))
    .unwrap_or(RUSTCRYPTO_ERR_PANIC)
}

#[cfg(test)]
mod tests {
    //! Building the top/bottom Merkle trees dominates these tests. With an
    //! unoptimised `dev` build the upstream Keccak implementation is roughly
    //! two orders of magnitude slower, so use `cargo test --release` for the
    //! full set; the assertions themselves are profile-independent.

    use super::*;
    use crate::RUSTCRYPTO_ERR_NULL_INPUT_WITH_DATA;

    const SEED_A: [u8; 32] = [0x11; 32];
    const SEED_B: [u8; 32] = [0x22; 32];
    const MESSAGE: [u8; 32] = [0x5a; 32];

    fn handle_from_seed(seed: &[u8; 32]) -> *mut LeanXmssSecretKeyHandle {
        let mut out = ptr::null_mut();
        let status = rustcrypto_lean_xmss_secret_key_from_seed(seed.as_ptr(), seed.len(), &mut out);
        assert_eq!(status, RUSTCRYPTO_OK);
        assert!(!out.is_null());
        out
    }

    fn public_key_bytes(handle: *mut LeanXmssSecretKeyHandle) -> [u8; 32] {
        let mut out = [0u8; 32];
        let status =
            rustcrypto_lean_xmss_secret_key_public_key(handle, out.as_mut_ptr(), out.len());
        assert_eq!(status, RUSTCRYPTO_OK);
        out
    }

    fn seed_bytes(handle: *mut LeanXmssSecretKeyHandle) -> [u8; 32] {
        let mut out = [0u8; 32];
        let status = rustcrypto_lean_xmss_secret_key_to_seed(handle, out.as_mut_ptr(), out.len());
        assert_eq!(status, RUSTCRYPTO_OK);
        out
    }

    fn sign(handle: *mut LeanXmssSecretKeyHandle, leaf_index: u32) -> [u8; 2404] {
        let mut out = [0u8; 2404];
        let status = rustcrypto_lean_xmss_secret_key_sign(
            handle,
            MESSAGE.as_ptr(),
            MESSAGE.len(),
            leaf_index,
            out.as_mut_ptr(),
            out.len(),
        );
        assert_eq!(status, RUSTCRYPTO_OK);
        out
    }

    fn verify(signature: &[u8; 2404], public_key: &[u8; 32], message: &[u8; 32]) -> c_int {
        rustcrypto_lean_xmss_verify(
            message.as_ptr(),
            message.len(),
            public_key.as_ptr(),
            public_key.len(),
            signature.as_ptr(),
            signature.len(),
        )
    }

    #[test]
    fn seed_is_deterministic_and_public_key_is_32_bytes() {
        assert_eq!(rustcrypto_lean_xmss_seed_len(), 32);
        assert_eq!(rustcrypto_lean_xmss_public_key_len(), 32);
        assert_eq!(rustcrypto_lean_xmss_message_len(), 32);
        assert_eq!(rustcrypto_lean_xmss_signature_len(), 2404);
        assert_eq!(rustcrypto_lean_xmss_log_lifetime(), 32);

        let first = handle_from_seed(&SEED_A);
        let second = handle_from_seed(&SEED_A);
        assert_eq!(seed_bytes(first), SEED_A);
        assert_eq!(public_key_bytes(first), public_key_bytes(second));

        // Different seeds produce different public keys with overwhelming
        // probability. This also proves the public key is derived, not copied.
        let other = handle_from_seed(&SEED_B);
        assert_ne!(public_key_bytes(first), public_key_bytes(other));

        // Destroy is idempotent and a destroyed handle is rejected.
        rustcrypto_lean_xmss_secret_key_destroy(first);
        rustcrypto_lean_xmss_secret_key_destroy(first);
        let mut out = [0u8; 32];
        assert_eq!(
            rustcrypto_lean_xmss_secret_key_public_key(first, out.as_mut_ptr(), out.len()),
            RUSTCRYPTO_ERR_INVALID_PARAMETER
        );

        rustcrypto_lean_xmss_secret_key_destroy(second);
        rustcrypto_lean_xmss_secret_key_destroy(other);
    }

    #[test]
    fn sign_verify_cache_and_boundaries() {
        let handle = handle_from_seed(&SEED_A);
        let public_key = public_key_bytes(handle);

        // The first sign in each bottom tree builds that tree; use one index
        // from each representative tree. The 2^32-1 mapping is covered by the
        // leaf-index accessor test instead of paying for a third tree build.
        let indices = [0u32, 1, 65535, 65536];
        let mut signatures = Vec::new();
        for &index in &indices {
            let signature = sign(handle, index);
            assert_eq!(verify(&signature, &public_key, &MESSAGE), RUSTCRYPTO_OK);
            assert_eq!(
                verify(&signature, &public_key, &[0x5b; 32]),
                RUSTCRYPTO_ERR_VERIFICATION_FAILED
            );
            signatures.push(signature);

            let mut leaf = 0u32;
            let status = rustcrypto_lean_xmss_signature_leaf_index(
                signature.as_ptr(),
                signature.len(),
                &mut leaf,
            );
            assert_eq!(status, RUSTCRYPTO_OK);
            assert_eq!(leaf, index);
        }
        // Different leaf indices are different signatures; signing is
        // deterministic for a fixed (message, leaf index).
        assert_ne!(signatures[0], signatures[1]);

        // The FFI signature decodes and verifies with the pinned upstream crate
        // directly (not only through this wrapper).
        let upstream_pk = lean_xmss::LeanXmssPublicKey::from_bytes(&public_key);
        let upstream_sig = lean_xmss::LeanXmssSignature::from_bytes(&signatures[0]);
        assert!(lean_xmss::verify(&upstream_pk, &MESSAGE, &upstream_sig));

        // Wrong key and tampered signature fail verification, not the ABI.
        assert_eq!(
            verify(&signatures[0], &[0xabu8; 32], &MESSAGE),
            RUSTCRYPTO_ERR_VERIFICATION_FAILED
        );
        let mut tampered = signatures[0];
        tampered[4] ^= 1;
        assert_eq!(
            verify(&tampered, &public_key, &MESSAGE),
            RUSTCRYPTO_ERR_VERIFICATION_FAILED
        );

        // Cache round trip: a key loaded from the cache signs identically and
        // needs no tree rebuild. Signing index 0 cached bottom tree 0.
        let mut cache_len = 0usize;
        assert_eq!(
            rustcrypto_lean_xmss_secret_key_cache_size(handle, &mut cache_len),
            RUSTCRYPTO_OK
        );
        assert_eq!(cache_len, 4096 + 2 * 5300);
        let mut cache = vec![0u8; cache_len];
        assert_eq!(
            rustcrypto_lean_xmss_secret_key_cache_to_bytes(handle, cache.as_mut_ptr(), cache.len()),
            RUSTCRYPTO_OK
        );
        // Too-short output is reported before any tree work.
        assert_eq!(
            rustcrypto_lean_xmss_secret_key_cache_to_bytes(
                handle,
                cache.as_mut_ptr(),
                cache.len() - 1
            ),
            RUSTCRYPTO_ERR_OUTPUT_TOO_SHORT
        );

        let mut loaded = ptr::null_mut();
        assert_eq!(
            rustcrypto_lean_xmss_secret_key_from_cache(
                SEED_A.as_ptr(),
                SEED_A.len(),
                public_key.as_ptr(),
                public_key.len(),
                cache.as_ptr(),
                cache.len(),
                &mut loaded,
            ),
            RUSTCRYPTO_OK
        );
        assert!(!loaded.is_null());
        assert_eq!(public_key_bytes(loaded), public_key);

        // Loading preserves the encoded cache exactly. Compare before signing,
        // because signing at leaf 1 moves that bottom tree in the LRU cache.
        let mut loaded_cache_len = 0usize;
        assert_eq!(
            rustcrypto_lean_xmss_secret_key_cache_size(loaded, &mut loaded_cache_len),
            RUSTCRYPTO_OK
        );
        let mut loaded_cache = vec![0u8; loaded_cache_len];
        assert_eq!(
            rustcrypto_lean_xmss_secret_key_cache_to_bytes(
                loaded,
                loaded_cache.as_mut_ptr(),
                loaded_cache.len()
            ),
            RUSTCRYPTO_OK
        );
        assert_eq!(loaded_cache, cache);

        assert_eq!(sign(handle, 1), sign(loaded, 1));

        // A cache from another key, a tampered top tree, or the wrong seed is
        // rejected instead of producing a key with unexpected behaviour.
        let mut wrong_key = public_key;
        wrong_key[0] ^= 1;
        let mut discarded = ptr::null_mut();
        assert_eq!(
            rustcrypto_lean_xmss_secret_key_from_cache(
                SEED_A.as_ptr(),
                SEED_A.len(),
                wrong_key.as_ptr(),
                wrong_key.len(),
                cache.as_ptr(),
                cache.len(),
                &mut discarded,
            ),
            RUSTCRYPTO_ERR_INVALID_PARAMETER
        );
        let mut corrupt_cache = cache.clone();
        corrupt_cache[0] ^= 1;
        assert_eq!(
            rustcrypto_lean_xmss_secret_key_from_cache(
                SEED_A.as_ptr(),
                SEED_A.len(),
                public_key.as_ptr(),
                public_key.len(),
                corrupt_cache.as_ptr(),
                corrupt_cache.len(),
                &mut discarded,
            ),
            RUSTCRYPTO_ERR_INVALID_PARAMETER
        );
        assert_eq!(
            rustcrypto_lean_xmss_secret_key_from_cache(
                SEED_B.as_ptr(),
                SEED_B.len(),
                public_key.as_ptr(),
                public_key.len(),
                cache.as_ptr(),
                cache.len(),
                &mut discarded,
            ),
            RUSTCRYPTO_ERR_INVALID_PARAMETER
        );

        let mut out = [0u8; 2404];
        // Null and short buffers are rejected with the documented status.
        assert_eq!(
            rustcrypto_lean_xmss_secret_key_to_seed(handle, ptr::null_mut(), 32),
            RUSTCRYPTO_ERR_NULL_OUTPUT
        );
        assert_eq!(
            rustcrypto_lean_xmss_secret_key_to_seed(handle, out.as_mut_ptr(), 31),
            RUSTCRYPTO_ERR_OUTPUT_TOO_SHORT
        );
        assert_eq!(
            rustcrypto_lean_xmss_secret_key_sign(handle, ptr::null(), 32, 0, out.as_mut_ptr(), 32),
            RUSTCRYPTO_ERR_NULL_INPUT_WITH_DATA
        );
        assert_eq!(
            rustcrypto_lean_xmss_secret_key_sign(
                handle,
                MESSAGE.as_ptr(),
                31,
                0,
                out.as_mut_ptr(),
                32
            ),
            RUSTCRYPTO_ERR_INVALID_MESSAGE_DIGEST
        );
        assert_eq!(
            rustcrypto_lean_xmss_secret_key_sign(
                handle,
                MESSAGE.as_ptr(),
                MESSAGE.len(),
                0,
                ptr::null_mut(),
                2404
            ),
            RUSTCRYPTO_ERR_NULL_OUTPUT
        );
        assert_eq!(
            rustcrypto_lean_xmss_secret_key_sign(
                handle,
                MESSAGE.as_ptr(),
                MESSAGE.len(),
                0,
                out.as_mut_ptr(),
                2403
            ),
            RUSTCRYPTO_ERR_OUTPUT_TOO_SHORT
        );
        assert_eq!(
            rustcrypto_lean_xmss_verify(
                MESSAGE.as_ptr(),
                MESSAGE.len(),
                public_key.as_ptr(),
                31,
                signatures[0].as_ptr(),
                signatures[0].len(),
            ),
            RUSTCRYPTO_ERR_INVALID_PUBLIC_KEY_FORMAT
        );
        assert_eq!(
            rustcrypto_lean_xmss_verify(
                MESSAGE.as_ptr(),
                MESSAGE.len(),
                public_key.as_ptr(),
                public_key.len(),
                signatures[0].as_ptr(),
                2403,
            ),
            RUSTCRYPTO_ERR_INVALID_SIGNATURE
        );
        let bogus = 1usize as *mut LeanXmssSecretKeyHandle;
        assert_eq!(
            rustcrypto_lean_xmss_secret_key_public_key(bogus, out.as_mut_ptr(), 32),
            RUSTCRYPTO_ERR_INVALID_PARAMETER
        );
        rustcrypto_lean_xmss_secret_key_destroy(ptr::null_mut());
        rustcrypto_lean_xmss_secret_key_destroy(bogus);

        rustcrypto_lean_xmss_secret_key_destroy(handle);
        rustcrypto_lean_xmss_secret_key_destroy(loaded);
    }

    #[test]
    fn leaf_index_encoding_and_cache_bounds() {
        let mut signature = [0u8; 2404];
        signature[..4].copy_from_slice(&0x1234_5678u32.to_le_bytes());
        let mut leaf = 0u32;
        assert_eq!(
            rustcrypto_lean_xmss_signature_leaf_index(
                signature.as_ptr(),
                signature.len(),
                &mut leaf
            ),
            RUSTCRYPTO_OK
        );
        assert_eq!(leaf, 0x1234_5678);

        signature[..4].copy_from_slice(&u32::MAX.to_le_bytes());
        assert_eq!(
            rustcrypto_lean_xmss_signature_leaf_index(
                signature.as_ptr(),
                signature.len(),
                &mut leaf
            ),
            RUSTCRYPTO_OK
        );
        assert_eq!(leaf, u32::MAX);

        assert_eq!(
            rustcrypto_lean_xmss_signature_leaf_index(signature.as_ptr(), 2403, &mut leaf),
            RUSTCRYPTO_ERR_INVALID_SIGNATURE
        );
        assert_eq!(
            rustcrypto_lean_xmss_signature_leaf_index(
                signature.as_ptr(),
                signature.len(),
                ptr::null_mut()
            ),
            RUSTCRYPTO_ERR_NULL_OUTPUT
        );

        let seed = SEED_A;
        let public_key = [0u8; 32];
        let cache = [0u8; 1];
        let mut out = ptr::null_mut();
        // Rejected on length before the cache bytes are read.
        assert_eq!(
            rustcrypto_lean_xmss_secret_key_from_cache(
                seed.as_ptr(),
                seed.len(),
                public_key.as_ptr(),
                public_key.len(),
                cache.as_ptr(),
                MAX_CACHE_LEN + 1,
                &mut out,
            ),
            RUSTCRYPTO_ERR_INVALID_PARAMETER
        );
        assert_eq!(
            rustcrypto_lean_xmss_secret_key_from_cache(
                seed.as_ptr(),
                31,
                public_key.as_ptr(),
                public_key.len(),
                cache.as_ptr(),
                cache.len(),
                &mut out,
            ),
            RUSTCRYPTO_ERR_INVALID_SECRET_KEY
        );
        assert_eq!(
            rustcrypto_lean_xmss_secret_key_from_cache(
                seed.as_ptr(),
                seed.len(),
                public_key.as_ptr(),
                31,
                cache.as_ptr(),
                cache.len(),
                &mut out,
            ),
            RUSTCRYPTO_ERR_INVALID_PUBLIC_KEY_FORMAT
        );
        assert_eq!(
            rustcrypto_lean_xmss_generate_secret_key(ptr::null_mut()),
            RUSTCRYPTO_ERR_NULL_OUTPUT
        );
        assert_eq!(
            rustcrypto_lean_xmss_secret_key_from_seed(seed.as_ptr(), seed.len(), ptr::null_mut()),
            RUSTCRYPTO_ERR_NULL_OUTPUT
        );
    }
}
