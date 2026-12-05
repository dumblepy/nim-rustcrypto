//! Browser/Worker adapter for the experimental Plonky3 profile.
//!
//! Build with:
//! `cargo build --release --features web --manifest-path examples/plonky3-legacy-air/Cargo.toml --target wasm32-unknown-unknown --example plonky3_web`
//!
//! The caller owns all buffers. `prove` uses the platform CSPRNG; `verify`
//! does not consume entropy. The JS glue must be generated with the pinned
//! wasm-bindgen version.

use wasm_bindgen::prelude::*;

use plonky3_legacy_air::profile::PROFILE_REVISION;
use plonky3_legacy_air::registry::{prove_with_os_entropy, verify_proof};

fn err(err: impl core::fmt::Debug) -> JsValue {
    JsValue::from_str(&format!("{err:?}"))
}

#[wasm_bindgen]
pub fn plonky3_verify(air_id: u32, proof: &[u8], expected_values: &[u8]) -> Result<bool, JsValue> {
    verify_proof(air_id, PROFILE_REVISION, proof, expected_values)
        .map(|()| true)
        .map_err(err)
}

#[wasm_bindgen]
pub fn plonky3_prove(
    air_id: u32,
    witness: &[u8],
    expected_values: &[u8],
) -> Result<Vec<u8>, JsValue> {
    prove_with_os_entropy(air_id, PROFILE_REVISION, witness, expected_values).map_err(err)
}

#[wasm_bindgen]
pub fn plonky3_max_proof_len() -> usize {
    plonky3_legacy_air::profile::MAX_PROOF_BYTES
}
