//! Minimal `wasm-bindgen` adapter for the opt-in `zakura` namespace.
//!
//! This is a **single-thread Node/WASM smoke adapter**. It is intentionally not
//! a Browser Worker profile: there is no `SharedArrayBuffer`, no
//! wasm-bindgen-rayon thread pool, no COOP/COEP requirement, no ICP canister
//! entry point, and no key-artifact loading. The adapter wraps the reviewed
//! `rust_crypto_ffi::zakura` Rust API directly; it adds no cryptography and no
//! wire format of its own.
//!
//! # JavaScript type mapping (wasm-bindgen 0.2.129)
//!
//! | Rust signature | JavaScript surface |
//! | --- | --- |
//! | `u32` | `number` |
//! | `u64` (handle) | `bigint` |
//! | `&[u8]`, `Vec<u8>` | `Uint8Array` |
//! | `bool` | `boolean` |
//! | `Result<T, JsValue>` | returns `T`, or throws the `JsValue` |
//!
//! Handles returned by [`zakura_prepare_cubic`] are opaque `u64` values that are
//! valid only inside this wasm instance. Because `u64` maps to `bigint` in JS,
//! callers must keep the `n` suffix:
//!
//! ```js
//! const handle = zakura_prepare_cubic(8); // 8 is k (u32) -> number
//! zakura_prove_cubic(handle, witness, instances); // handle is bigint
//! zakura_release(handle);
//! ```
//!
//! # Building
//!
//! ```text
//! cargo build --locked --release --no-default-features --features zakura-web \
//!   --target wasm32-unknown-unknown --example zakura_web
//! wasm-bindgen --target nodejs --out-dir <dir> --out-name zakura_web \
//!   target/wasm32-unknown-unknown/release/examples/zakura_web.wasm
//! ```
//!
//! The historical `ci/test_zakura_web.sh` runner was removed by ADR-0126.
//! This source is retained as an example only and is outside the test platform.

#[cfg(all(target_arch = "wasm32", target_os = "unknown"))]
mod wasm {
    use rust_crypto_ffi::zakura::circuits::cubic_output;
    use rust_crypto_ffi::zakura::codec::decode_field;
    use rust_crypto_ffi::zakura::profile::CUBIC_PROFILE;
    use rust_crypto_ffi::zakura::{
        CIRCUIT_CUBIC, DigestKind, ZakuraError, digest_for_handle, encode_builtin_instances,
        prepare, prove, release, verify, verify_pinned,
    };
    use wasm_bindgen::prelude::*;

    /// Capability bit: deterministic prepare/keygen is available.
    pub const CAP_PREPARE: u32 = 1 << 0;
    /// Capability bit: proving is available (cleared by `zakura-verify-only`).
    pub const CAP_PROVE: u32 = 1 << 1;
    /// Capability bit: verification with a trusted handle is available.
    pub const CAP_VERIFY: u32 = 1 << 2;
    /// Capability bit: pinned verifying-key digest verification is available.
    pub const CAP_VERIFY_PINNED: u32 = 1 << 3;

    /// Converts a registry error to a JS exception value.
    ///
    /// `ZakuraError` deliberately does not implement `std::error::Error`; the
    /// adapter exposes the reviewed debug name plus the frozen numeric status
    /// so JS callers can branch on a stable value without parsing prose.
    fn js_error(error: ZakuraError) -> JsValue {
        JsValue::from_str(&format!("zakura {:?} (status {})", error, error.status()))
    }

    /// Runs a registry operation and converts its result across the boundary.
    ///
    /// Registry inputs are validated before arithmetic, so malformed handles,
    /// lengths, field elements, envelopes and witness bytes return `Err`
    /// rather than panicking. `catch_unwind` is used as a backstop; note that
    /// `wasm32-unknown-unknown` may be compiled with `panic = "abort"`, where
    /// this guard compiles but cannot catch. No panic is expected on the
    /// reviewed paths either way.
    fn guarded<T>(operation: impl FnOnce() -> Result<T, ZakuraError>) -> Result<T, JsValue> {
        match std::panic::catch_unwind(std::panic::AssertUnwindSafe(operation)) {
            Ok(Ok(value)) => Ok(value),
            Ok(Err(error)) => Err(js_error(error)),
            Err(_) => Err(JsValue::from_str("zakura internal panic")),
        }
    }

    /// Returns the capability bit mask for this build.
    ///
    /// A full `zakura-web` build returns `15` (prepare, prove, verify and
    /// verifyPinned). A build that also enables `zakura-verify-only` clears the
    /// proving bit and returns `13`.
    #[wasm_bindgen]
    pub fn zakura_profile_capabilities() -> u32 {
        let mut capabilities = CAP_PREPARE | CAP_VERIFY | CAP_VERIFY_PINNED;
        if !cfg!(feature = "zakura-verify-only") {
            capabilities |= CAP_PROVE;
        }
        capabilities
    }

    /// Prepares the built-in cubic circuit (`out = x^3 + x + 5`) at `k`.
    ///
    /// JS: `const handle = zakura_prepare_cubic(8); // bigint`
    ///
    /// The caller owns the handle and must pass it to [`zakura_release`].
    #[wasm_bindgen]
    pub fn zakura_prepare_cubic(k: u32) -> Result<u64, JsValue> {
        guarded(|| prepare(CIRCUIT_CUBIC, CUBIC_PROFILE.circuit_version, k))
    }

    /// Releases a prepared handle.
    ///
    /// JS: `zakura_release(handle)` where `handle` is a `bigint`. Releasing an
    /// unknown or already-released handle throws instead of leaking or
    /// panicking.
    #[wasm_bindgen]
    pub fn zakura_release(handle: u64) -> Result<(), JsValue> {
        guarded(|| release(handle))
    }

    /// Returns the 32-byte pinned verifying-key digest for a handle.
    #[wasm_bindgen]
    pub fn zakura_vk_digest(handle: u64) -> Result<Vec<u8>, JsValue> {
        guarded(|| {
            digest_for_handle(handle, DigestKind::VerifyingKey).map(|digest| digest.to_vec())
        })
    }

    /// Encodes the canonical public-instances envelope for the cubic circuit.
    ///
    /// `x` is a 32-byte canonical big-endian `Fp` encoding (the same encoding
    /// the witness uses). The returned `Uint8Array` is the `RCZKURIN` envelope
    /// accepted by [`zakura_prove_cubic`] and [`zakura_verify`].
    #[wasm_bindgen]
    pub fn zakura_cubic_instances(k: u32, x: &[u8]) -> Result<Vec<u8>, JsValue> {
        guarded(|| {
            let x = decode_field(x)?;
            let output = cubic_output(x);
            encode_builtin_instances(CIRCUIT_CUBIC, CUBIC_PROFILE.circuit_version, k, &[output])
        })
    }

    /// Creates a cubic proof for a prepared handle.
    ///
    /// `witness` is one canonical 32-byte big-endian `Fp`; `instances` is the
    /// envelope returned by [`zakura_cubic_instances`]. The result is the
    /// opaque `RCZKURPF` proof envelope.
    #[wasm_bindgen]
    pub fn zakura_prove_cubic(
        handle: u64,
        witness: &[u8],
        instances: &[u8],
    ) -> Result<Vec<u8>, JsValue> {
        guarded(|| prove(handle, witness, instances))
    }

    /// Verifies a proof against a trusted prepared handle.
    ///
    /// Returns `false` for a well-formed proof that does not verify. Malformed
    /// envelopes, wrong metadata and handle errors throw.
    #[wasm_bindgen]
    pub fn zakura_verify(handle: u64, proof: &[u8], instances: &[u8]) -> Result<bool, JsValue> {
        guarded(|| verify(handle, proof, instances))
    }

    /// Verifies a proof only when `digest` matches the handle's pinned VK digest.
    ///
    /// A digest mismatch throws `ZakuraError::VerifyingKeyMismatch` (fail
    /// closed) instead of returning `false`; this separates "not approved" from
    /// "proof invalid". A matching digest with an invalid proof returns `false`.
    #[wasm_bindgen]
    pub fn zakura_verify_pinned(
        handle: u64,
        digest: &[u8],
        proof: &[u8],
        instances: &[u8],
    ) -> Result<bool, JsValue> {
        guarded(|| verify_pinned(handle, digest, proof, instances))
    }
}

#[cfg(not(all(target_arch = "wasm32", target_os = "unknown")))]
#[allow(dead_code)]
fn main() {
    // Native `cargo check` only needs the wasm-gated adapter to parse; there is
    // nothing to run outside `wasm32-unknown-unknown`.
}
