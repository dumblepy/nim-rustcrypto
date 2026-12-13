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
//! - At most [`MAX_BROWSER_PREPARED_KEYS`] handles,
//!   [`MAX_BROWSER_PREPARED_BYTES`] of canonical `RCG16B2K` bytes and
//!   [`MAX_BROWSER_PREPARED_MEMORY_BYTES`] of estimated parsed/decoded memory
//!   may be cached at once.
//! - `prepare` runs the same checked decode as `prove` exactly once. The
//!   memory reservation is acquired before decode and released when the last
//!   `Arc` drops; a failed or panicking decode rolls it back.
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

use ark_ff::{BigInteger, PrimeField as _};
use groth16_bls12381_prover::{
    PreparedProvingKey, estimate_prepared_memory, prepare as prepare_core, prove as prove_core,
    prove_prepared as prove_prepared_core,
};
use groth16_circuit::Circuit;
use std::collections::HashMap;
use std::sync::atomic::{AtomicU32, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, OnceLock};
use wasm_bindgen::prelude::*;

/// Maximum number of cached prepared keys in one WASM module instance.
pub const MAX_BROWSER_PREPARED_KEYS: usize = 2;
/// Maximum total canonical `RCG16B2K` envelope bytes cached per module.
///
/// Two T10 proving keys (6,203,284 B each) fit; the cap is checked before any
/// decode and again before insertion.
pub const MAX_BROWSER_PREPARED_BYTES: usize = 16 * 1024 * 1024;
/// Maximum estimated memory charged to cached prepared keys in one module.
///
/// This is the conservative [`estimate_prepared_memory`] budget, not WASM
/// linear memory. Two T10 keys fit under this bound. The cap is checked before
/// decode and the reservation is released when the last `Arc` drops.
pub const MAX_BROWSER_PREPARED_MEMORY_BYTES: usize = 64 * 1024 * 1024;

struct CacheEntryInner {
    prepared: PreparedProvingKey,
    /// Estimated bytes charged to [`CACHE_MEMORY`]. Released when the last
    /// `Arc` drops, including an in-flight prepared proof.
    reservation_bytes: usize,
}

impl Drop for CacheEntryInner {
    fn drop(&mut self) {
        CACHE_MEMORY
            .try_update(Ordering::Relaxed, Ordering::Relaxed, |current| {
                Some(current.saturating_sub(self.reservation_bytes))
            })
            .ok();
    }
}

struct CacheEntry {
    prepared: Arc<CacheEntryInner>,
    key_len: usize,
}

static CACHE: OnceLock<Mutex<HashMap<u32, CacheEntry>>> = OnceLock::new();
static NEXT_HANDLE: AtomicU32 = AtomicU32::new(1);
static CACHE_MEMORY: AtomicUsize = AtomicUsize::new(0);

/// Holds a WASM cache memory reservation until it is transferred to a
/// [`CacheEntryInner`]. On an error or panic before the transfer, dropping the
/// guard rolls the atomic counter back.
struct CacheReservation {
    bytes: usize,
}

impl CacheReservation {
    fn transfer(self) {
        core::mem::forget(self);
    }
}

impl Drop for CacheReservation {
    fn drop(&mut self) {
        CACHE_MEMORY
            .try_update(Ordering::Relaxed, Ordering::Relaxed, |current| {
                Some(current.saturating_sub(self.bytes))
            })
            .ok();
    }
}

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

/// Atomically reserves `bytes` in [`CACHE_MEMORY`] if the result would stay
/// within [`MAX_BROWSER_PREPARED_MEMORY_BYTES`].
///
/// The caller holds the cache lock while calling this, so the count/byte checks
/// and the memory reservation are one critical section for this module.
fn reserve_cache_memory(bytes: usize) -> Result<CacheReservation, JsValue> {
    let reserved = CACHE_MEMORY.try_update(Ordering::Relaxed, Ordering::Relaxed, |current| {
        let next = current.saturating_add(bytes);
        (next <= MAX_BROWSER_PREPARED_MEMORY_BYTES).then_some(next)
    });
    match reserved {
        Ok(_) => Ok(CacheReservation { bytes }),
        Err(_) => Err(prepared_fail("prepared-key memory cap reached")),
    }
}

/// Parses and validates a canonical `RCG16B2K` proving key once and returns a
/// non-zero `u32` handle for [`prepared_prove`].
///
/// The key must match `circuit`; validation and failure modes are those of
/// [`prove`]. The cache is bounded to [`MAX_BROWSER_PREPARED_KEYS`] entries,
/// [`MAX_BROWSER_PREPARED_BYTES`] total canonical key bytes and
/// [`MAX_BROWSER_PREPARED_MEMORY_BYTES`] estimated parsed/decoded memory.
/// Exceeding any limit is an error and no handle is returned.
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
    let estimate = estimate_prepared_memory(&circuit, key.len());
    // Reserve the conservative memory budget before the dominant decode cost.
    // The reservation is rolled back on an error or panic before transfer.
    let reservation = {
        let map = cache();
        // Re-check count/bytes under the same lock as the memory reservation.
        if map.len() >= MAX_BROWSER_PREPARED_KEYS {
            return Err(prepared_fail("prepared-key handle cap reached"));
        }
        if cached_bytes(&map).saturating_add(key.len()) > MAX_BROWSER_PREPARED_BYTES {
            return Err(prepared_fail("prepared-key byte cap reached"));
        }
        reserve_cache_memory(estimate.reservation_bytes)?
    };
    // The checked decode runs outside the lock: it is the dominant cost
    // (~16 s for T10) and must not block an in-flight prepared_prove.
    let prepared = {
        let prepared = prepare_core(&circuit, key).map_err(prepared_fail)?;
        Arc::new(CacheEntryInner {
            prepared,
            reservation_bytes: estimate.reservation_bytes,
        })
    };
    reservation.transfer();

    let mut map = cache();
    // Re-check under the lock in case another call inserted meanwhile.
    if map.len() >= MAX_BROWSER_PREPARED_KEYS {
        // `map` drops before `prepared`, so its Drop can release the memory.
        return Err(prepared_fail("prepared-key handle cap reached"));
    }
    if cached_bytes(&map).saturating_add(key.len()) > MAX_BROWSER_PREPARED_BYTES {
        return Err(prepared_fail("prepared-key byte cap reached"));
    }
    if CACHE_MEMORY.load(Ordering::Relaxed) > MAX_BROWSER_PREPARED_MEMORY_BYTES {
        return Err(prepared_fail("prepared-key memory cap reached"));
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
    prove_prepared_core(
        &circuit,
        &prepared.prepared,
        public_inputs,
        &witness,
        &mut rng,
    )
    .map_err(prepared_fail)
}

/// Releases a handle. Releasing an unknown, already released or cleared handle
/// is an error (double release is rejected). The estimated memory reservation
/// stays charged while an in-flight prepared proof still holds the `Arc`.
#[wasm_bindgen]
pub fn release_prepared(handle: u32) -> Result<(), JsValue> {
    let removed = {
        let mut map = cache();
        map.remove(&handle)
    };
    // Drop outside the cache lock; `CacheEntryInner::drop` updates the atomic
    // memory counter.
    match removed {
        Some(entry) => {
            drop(entry);
            Ok(())
        }
        None => Err(prepared_fail("invalid or already released prepared handle")),
    }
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

/// Current estimated prepared-key memory (conservative budget, not WASM
/// linear memory). Returned as an `f64` because `u64` would be a JS `BigInt`.
#[wasm_bindgen]
pub fn prepared_memory_bytes() -> f64 {
    CACHE_MEMORY.load(Ordering::Relaxed) as f64
}

/// Maximum estimated prepared-key memory for this module instance.
#[wasm_bindgen]
pub fn prepared_memory_limit() -> f64 {
    MAX_BROWSER_PREPARED_MEMORY_BYTES as f64
}

/// Drops every cached prepared key. Subsequent `prepared_prove` /
/// `release_prepared` calls for old handles are errors. Memory reservations
/// held by in-flight proofs are released when their `Arc` drops.
#[wasm_bindgen]
pub fn clear_prepared() {
    let removed = {
        let mut map = cache();
        core::mem::take(&mut *map)
    };
    // Drop outside the cache lock; every `CacheEntryInner::drop` updates the
    // atomic memory counter.
    drop(removed);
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

/// Verifies a canonical `RCG16B2P` proof against a canonical `RCG16B2V`
/// verifying key and the canonical `RCCIRB2` circuit definition.
///
/// This is a thin export of the same [`groth16_bls12381_prover::verify`] used
/// by the native/C ABI/Gadget paths: it performs the full cryptographic check
/// (VK digest / circuit digest binding, point validation, public-input count,
/// pairing). It changes no `prove` / prepared-cache semantics and exposes no
/// setup, keygen or seed entry point.
///
/// Returns [`RUSTCRYPTO_OK`] (`0`) on success, or a negative
/// `RUSTCRYPTO_ERR_*` status on failure (fail closed). A non-canonical circuit
/// definition is reported as [`RUSTCRYPTO_ERR_INVALID_CIRCUIT_DATA`] with the
/// underlying `Circuit::from_bytes` status.
#[wasm_bindgen]
pub fn verify(circuit: &[u8], vk: &[u8], proof: &[u8], public_inputs: &[u8]) -> i32 {
    match Circuit::from_bytes(circuit) {
        Ok(circuit) => groth16_bls12381_prover::verify(&circuit, vk, proof, public_inputs),
        Err(code) => code,
    }
}

fn prf_diagnostic_fail(code: impl core::fmt::Display) -> JsValue {
    JsValue::from_str(&format!("Groth16/BLS12-381 PRF diagnostic error: {code}"))
}

/// Decodes a canonical 32-byte big-endian BLS12-381 `Fr` hex string.
///
/// Non-hex, wrong-length and non-canonical (>= p) encodings are rejected; no
/// value is silently reduced modulo the field.
fn parse_canonical_fr_be_hex(label: &str, text: &str) -> Result<ark_bls12_381::Fr, JsValue> {
    if text.len() != 64 || !text.is_ascii() {
        return Err(prf_diagnostic_fail(format!(
            "{label} must be 64 ASCII hex characters (32-byte canonical big-endian Fr), got {} characters",
            text.len()
        )));
    }
    let mut bytes = [0u8; 32];
    for (index, byte) in bytes.iter_mut().enumerate() {
        let pair = &text[index * 2..index * 2 + 2];
        *byte = u8::from_str_radix(pair, 16)
            .map_err(|_| prf_diagnostic_fail(format!("{label} is not valid hex")))?;
    }
    let value = <ark_bls12_381::Fr as ark_ff::PrimeField>::from_be_bytes_mod_order(&bytes);
    if value.into_bigint().to_bytes_be().as_slice() != bytes.as_slice() {
        return Err(prf_diagnostic_fail(format!(
            "{label} is not a canonical BLS12-381 Fr element (>= p)"
        )));
    }
    Ok(value)
}

/// Canonical 32-byte big-endian lowercase hex of a BLS12-381 `Fr`.
fn fr_to_be_hex(value: &ark_bls12_381::Fr) -> String {
    value
        .into_bigint()
        .to_bytes_be()
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect()
}

/// Computes the experimental H3 field-native keyed-sponge PRF digest:
/// `Poseidon([key + CAP_TAG, domain, context])[1]`.
///
/// `key_hex`, `domain_hex` and `context_hex` are canonical 32-byte big-endian
/// BLS12-381 `Fr` values (64 lowercase/uppercase hex characters). Non-canonical
/// (`>= p`), wrong-length and non-hex inputs return a `JsValue` error. The
/// return value is the 32-byte big-endian lowercase hex digest.
///
/// This is a **diagnostic/test export of the experimental browser prover crate**
/// (T01 cross-runtime KAT). It is **not** part of the canonical C ABI
/// (`docs/groth16-bls12381.h`, `archives.json`): no C ABI symbol, Nim wrapper,
/// archive ownership or wire/profile semantics change. It calls the same
/// [`groth16_bls12381_hash::native_prf`] reference used by the Rust native and
/// R1CS gadget KATs; it does not participate in proving and does not alter the
/// `prove` / prepared-key cache semantics.
#[wasm_bindgen]
pub fn prf_digest_hex(
    key_hex: &str,
    domain_hex: &str,
    context_hex: &str,
) -> Result<String, JsValue> {
    let key = parse_canonical_fr_be_hex("key_hex", key_hex)?;
    let domain = parse_canonical_fr_be_hex("domain_hex", domain_hex)?;
    let context = parse_canonical_fr_be_hex("context_hex", context_hex)?;
    let digest = groth16_bls12381_hash::native_prf(key, domain, context);
    Ok(fr_to_be_hex(&digest))
}

/// Computes the pinned Filecoin/Neptune Poseidon node hash over two canonical
/// BLS12-381 `Fr` elements: `permute([3, a, b])[1]`.
///
/// `a_hex` and `b_hex` are canonical 32-byte big-endian `Fr` values (64 hex
/// characters). Non-canonical (`>= p`), wrong-length and non-hex inputs return a
/// `JsValue` error. The return value is the 32-byte big-endian lowercase hex
/// digest.
///
/// This is a **diagnostic/test export of the experimental browser prover crate**
/// (T01 cross-runtime KAT), not part of the canonical C ABI. It calls the same
/// [`groth16_bls12381_hash::native_poseidon`] reference used by the Rust native
/// and R1CS gadget Poseidon KATs; it does not participate in proving.
#[wasm_bindgen]
pub fn poseidon_digest_hex(a_hex: &str, b_hex: &str) -> Result<String, JsValue> {
    let a = parse_canonical_fr_be_hex("a_hex", a_hex)?;
    let b = parse_canonical_fr_be_hex("b_hex", b_hex)?;
    let digest = groth16_bls12381_hash::native_poseidon([a, b]);
    Ok(fr_to_be_hex(&digest))
}

/// Computes the pinned fixed-depth-32 Merkle root over the Poseidon node hash.
///
/// * `leaf_hex`: canonical 32-byte big-endian `Fr` (64 hex characters).
/// * `siblings_joined_hex`: exactly 32 canonical big-endian `Fr` encodings
///   concatenated (1024 hex characters), level 0 first.
/// * `directions_hex`: exactly 32 two-hex-character bytes (64 hex characters),
///   each `00` (`0`: current node on the left) or `01` (`1`: current node on
///   the right), level 0 first.
///
/// Wrong lengths, non-hex, non-canonical field elements and direction bytes
/// other than `0`/`1` return a `JsValue` error. The return value is the 32-byte
/// big-endian lowercase hex root.
///
/// This is a **diagnostic/test export of the experimental browser prover crate**
/// (T01 cross-runtime KAT), not part of the canonical C ABI. It calls the same
/// [`groth16_bls12381_hash::native_merkle_root32`] reference used by the Rust
/// native and R1CS gadget Merkle tests; it does not participate in proving.
#[wasm_bindgen]
pub fn merkle_root_hex(
    leaf_hex: &str,
    siblings_joined_hex: &str,
    directions_hex: &str,
) -> Result<String, JsValue> {
    use groth16_bls12381_hash::MERKLE_DEPTH;

    let leaf = parse_canonical_fr_be_hex("leaf_hex", leaf_hex)?;
    if siblings_joined_hex.len() != MERKLE_DEPTH * 64 || !siblings_joined_hex.is_ascii() {
        return Err(prf_diagnostic_fail(format!(
            "siblings_joined_hex must be {} ASCII hex characters ({} concatenated 32-byte Fr values), got {}",
            MERKLE_DEPTH * 64,
            MERKLE_DEPTH,
            siblings_joined_hex.len()
        )));
    }
    if directions_hex.len() != MERKLE_DEPTH * 2 || !directions_hex.is_ascii() {
        return Err(prf_diagnostic_fail(format!(
            "directions_hex must be {} ASCII hex characters ({} direction bytes), got {}",
            MERKLE_DEPTH * 2,
            MERKLE_DEPTH,
            directions_hex.len()
        )));
    }

    let mut siblings: [ark_bls12_381::Fr; MERKLE_DEPTH] =
        core::array::from_fn(|_| ark_bls12_381::Fr::from(0u64));
    for (index, slot) in siblings.iter_mut().enumerate() {
        let start = index * 64;
        let label = format!("siblings_joined_hex[{index}]");
        *slot = parse_canonical_fr_be_hex(
            &label,
            &siblings_joined_hex[start..start + 64],
        )?;
    }

    let mut directions = [false; MERKLE_DEPTH];
    for (index, slot) in directions.iter_mut().enumerate() {
        let start = index * 2;
        let pair = &directions_hex[start..start + 2];
        let byte = u8::from_str_radix(pair, 16).map_err(|_| {
            prf_diagnostic_fail(format!("directions_hex[{index}] is not valid hex"))
        })?;
        *slot = match byte {
            0 => false,
            1 => true,
            other => {
                return Err(prf_diagnostic_fail(format!(
                    "directions_hex[{index}] must be 0 or 1, got {other}"
                )));
            }
        };
    }

    let root = groth16_bls12381_hash::native_merkle_root32(leaf, &siblings, &directions);
    Ok(fr_to_be_hex(&root))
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
