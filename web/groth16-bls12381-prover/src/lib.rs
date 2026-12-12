//! Browser/Node prover adapter for the experimental canonical Groth16/BLS12-381
//! profile (`RCCIRB2` circuit, `RCG16B2K` proving key, `RCG16B2P` proof). This
//! is a profile-specific adapter and does not modify or replace the legacy
//! Groth16/BN254 `web/groth16-prover` crate.
//!
//! The exported `prove` function obtains fresh entropy from Web Crypto through
//! `getrandom`'s `js` backend on wasm. It exposes no seed parameter, no
//! deterministic fallback, and no setup/keygen entry point. Setup is a
//! development-only operation and must run outside the browser.
//!
//! # Browser prepared-key cache (v2 cache API)
//!
//! [`prepare`], [`prepared_prove`], [`release_prepared`], [`prepared_count`],
//! [`prepared_bytes`] and [`clear_prepared`] add an in-module cache of parsed
//! `RCG16B2K` proving keys. This is **not** the revision-1 prepared-key C ABI:
//! the handle is a `u32` scoped to this WASM module instance, it is never
//! passed across the C ABI, and the existing [`prove`] entry point is
//! unchanged. See `docs/engineering/browser-pk-cache.md`.
//!
//! - At most [`MAX_BROWSER_PREPARED_KEYS`] handles and
//!   [`MAX_BROWSER_PREPARED_BYTES`] of canonical `RCG16B2K` bytes may be
//!   cached at once.
//! - `prepare` runs the same checked decode as `prove` exactly once.
//! - `prepared_prove` clones the `Arc`, releases the lock and then proves, so a
//!   concurrent `release_prepared` cannot invalidate an in-flight proof. Every
//!   call obtains fresh Web Crypto entropy; there is no deterministic fallback.
//! - Handles are never reused while cached, `0` is never a valid handle,
//!   double release and invalid handles are errors, and `clear_prepared`
//!   removes everything.
//! - The cache lives in this module instance. Terminating the Worker drops it,
//!   and separate Workers have separate module instances (no sharing, no
//!   SharedArrayBuffer requirement, single-threaded).
//!
//! Security status: experimental. There is no approved ceremony, audit, or
//! production key-provenance claim. Witness bytes are zeroized in this adapter
//! and in the prover core, but JavaScript/WASM copies may outlive the call; see
//! the repository threat-model notes.
#[path = "../../../rustcrypto-ffi/src/status.rs"]
mod status;
pub use status::*;
#[path = "../../../rustcrypto-ffi/src/aead_common.rs"]
mod aead_common;
#[path = "../../../rustcrypto-ffi/src/groth16_bls12381.rs"]
mod groth16_bls12381;
#[path = "../../../rustcrypto-ffi/src/groth16_bls12381_codec.rs"]
mod groth16_bls12381_codec;
#[allow(dead_code)]
#[path = "../../../rustcrypto-ffi/src/groth16_bls12381_hash.rs"]
mod groth16_bls12381_hash;
#[allow(dead_code)]
#[path = "../../../rustcrypto-ffi/src/groth16_bls12381_prover.rs"]
mod groth16_bls12381_prover;
#[path = "../../../rustcrypto-ffi/src/groth16_bls12381_rng.rs"]
mod groth16_bls12381_rng;
#[path = "../../../rustcrypto-ffi/src/groth16_circuit.rs"]
mod groth16_circuit;

use groth16_bls12381_prover::{
    PreparedProvingKey, prepare as prepare_core, prove as prove_core,
    prove_prepared as prove_prepared_core,
};
use groth16_circuit::Circuit;
use std::collections::HashMap;
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, OnceLock};
use wasm_bindgen::prelude::*;

/// Maximum number of cached prepared keys in one WASM module instance.
pub const MAX_BROWSER_PREPARED_KEYS: usize = 2;
/// Maximum total canonical `RCG16B2K` envelope bytes cached per module.
///
/// Two T10 proving keys (6,203,284 B each) fit; the cap is checked before any
/// decode and again before insertion.
pub const MAX_BROWSER_PREPARED_BYTES: usize = 16 * 1024 * 1024;

struct CacheEntry {
    prepared: Arc<PreparedProvingKey>,
    key_len: usize,
}

static CACHE: OnceLock<Mutex<HashMap<u32, CacheEntry>>> = OnceLock::new();
static NEXT_HANDLE: AtomicU32 = AtomicU32::new(1);

fn cache() -> MutexGuard<'static, HashMap<u32, CacheEntry>> {
    match CACHE.get_or_init(|| Mutex::new(HashMap::new())).lock() {
        Ok(guard) => guard,
        // A poisoned cache is recovered rather than panicking across the wasm
        // boundary. Entries are plain parsed public keys.
        Err(poisoned) => poisoned.into_inner(),
    }
}

fn prepared_fail(code: impl core::fmt::Display) -> JsValue {
    JsValue::from_str(&format!("Groth16/BLS12-381 prepared-key error: {code}"))
}

fn cached_bytes(map: &HashMap<u32, CacheEntry>) -> usize {
    map.values().map(|entry| entry.key_len).sum()
}

/// Parses and validates a canonical `RCG16B2K` proving key once and returns a
/// non-zero `u32` handle for [`prepared_prove`].
///
/// The key must match `circuit`; validation and failure modes are those of
/// [`prove`]. The cache is bounded to [`MAX_BROWSER_PREPARED_KEYS`] entries and
/// [`MAX_BROWSER_PREPARED_BYTES`] total canonical key bytes. Exceeding either
/// limit is an error and no handle is returned.
#[wasm_bindgen]
pub fn prepare(circuit: &[u8], key: &[u8]) -> Result<u32, JsValue> {
    if key.is_empty() {
        return Err(prepared_fail("empty proving key"));
    }
    if key.len() > MAX_BROWSER_PREPARED_BYTES {
        return Err(prepared_fail("proving key exceeds cache byte cap"));
    }
    {
        let map = cache();
        if map.len() >= MAX_BROWSER_PREPARED_KEYS {
            return Err(prepared_fail("prepared-key handle cap reached"));
        }
        if cached_bytes(&map).saturating_add(key.len()) > MAX_BROWSER_PREPARED_BYTES {
            return Err(prepared_fail("prepared-key byte cap reached"));
        }
    }

    let circuit = Circuit::from_bytes(circuit).map_err(prepared_fail)?;
    // The checked decode runs outside the lock: it is the dominant cost
    // (~16 s for T10) and must not block an in-flight prepared_prove.
    let prepared = Arc::new(prepare_core(&circuit, key).map_err(prepared_fail)?);

    let mut map = cache();
    // Re-check under the lock in case another call inserted meanwhile.
    if map.len() >= MAX_BROWSER_PREPARED_KEYS {
        return Err(prepared_fail("prepared-key handle cap reached"));
    }
    if cached_bytes(&map).saturating_add(key.len()) > MAX_BROWSER_PREPARED_BYTES {
        return Err(prepared_fail("prepared-key byte cap reached"));
    }
    let handle = loop {
        let candidate = NEXT_HANDLE.fetch_add(1, Ordering::Relaxed);
        if candidate != 0 && !map.contains_key(&candidate) {
            break candidate;
        }
    };
    map.insert(
        handle,
        CacheEntry {
            prepared,
            key_len: key.len(),
        },
    );
    Ok(handle)
}

/// Proves a statement with a handle returned by [`prepare`].
///
/// The handle is looked up under the cache lock, the `Arc` is cloned, and the
/// lock is released before proving. A `release_prepared` racing this call is
/// therefore safe: the in-flight proof keeps its own `Arc`. Unknown, zero,
/// released or cleared handles are errors. Fresh Web Crypto entropy is obtained
/// on every call.
#[wasm_bindgen]
pub fn prepared_prove(
    handle: u32,
    circuit: &[u8],
    public_inputs: &[u8],
    witness: Vec<u8>,
) -> Result<Vec<u8>, JsValue> {
    let witness = zeroize::Zeroizing::new(witness);
    let prepared = {
        let map = cache();
        map.get(&handle)
            .map(|entry| Arc::clone(&entry.prepared))
            .ok_or_else(|| prepared_fail("invalid or released prepared handle"))?
    };
    let circuit = Circuit::from_bytes(circuit).map_err(prepared_fail)?;
    let mut seed = zeroize::Zeroizing::new([0u8; 32]);
    getrandom::getrandom(seed.as_mut())
        .map_err(|_| JsValue::from_str("Web Crypto entropy unavailable"))?;
    let mut rng = groth16_bls12381_prover::ProverRng::from_entropy(&seed);
    prove_prepared_core(&circuit, &prepared, public_inputs, &witness, &mut rng)
        .map_err(prepared_fail)
}

/// Releases a handle. Releasing an unknown, already released or cleared handle
/// is an error (double release is rejected).
#[wasm_bindgen]
pub fn release_prepared(handle: u32) -> Result<(), JsValue> {
    let mut map = cache();
    if map.remove(&handle).is_none() {
        return Err(prepared_fail("invalid or already released prepared handle"));
    }
    Ok(())
}

/// Number of currently cached prepared keys.
#[wasm_bindgen]
pub fn prepared_count() -> usize {
    cache().len()
}

/// Total canonical `RCG16B2K` bytes currently cached.
#[wasm_bindgen]
pub fn prepared_bytes() -> usize {
    cached_bytes(&cache())
}

/// Drops every cached prepared key. Subsequent `prepared_prove` /
/// `release_prepared` calls for old handles are errors.
#[wasm_bindgen]
pub fn clear_prepared() {
    cache().clear();
}

/// Proves a circuit-defined statement using fresh Web Crypto entropy.
///
/// `circuit` is the canonical `RCCIRB2` definition, `key` is the complete
/// development `RCG16B2K` proving key, and `public_inputs` / `witness` are
/// ordered 32-byte big-endian BLS12-381 `Fr` values. Returns the 276-byte
/// `RCG16B2P` proof envelope.
///
/// Failure to obtain entropy is an error; there is intentionally no fallback
/// seed or deterministic mode.
#[wasm_bindgen]
pub fn prove(
    circuit: &[u8],
    key: &[u8],
    public_inputs: &[u8],
    witness: Vec<u8>,
) -> Result<Vec<u8>, JsValue> {
    let witness = zeroize::Zeroizing::new(witness);
    let fail = |code| JsValue::from_str(&format!("Groth16/BLS12-381 prover error: {code}"));
    let circuit = Circuit::from_bytes(circuit).map_err(fail)?;
    let mut seed = zeroize::Zeroizing::new([0u8; 32]);
    getrandom::getrandom(seed.as_mut())
        .map_err(|_| JsValue::from_str("Web Crypto entropy unavailable"))?;
    let mut rng = groth16_bls12381_prover::ProverRng::from_entropy(&seed);
    prove_core(&circuit, key, public_inputs, &witness, &mut rng).map_err(fail)
}

/// Returns the experimental profile id implemented by this adapter.
#[wasm_bindgen]
pub fn profile_id() -> u32 {
    groth16_bls12381::PROFILE_ID
}

/// Returns the wire codec version implemented by this adapter.
#[wasm_bindgen]
pub fn codec_version() -> u32 {
    groth16_bls12381::CODEC_VERSION
}
