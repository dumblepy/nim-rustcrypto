//! Minimal wasm-bindgen adapter for the independent fresh consumer AIR.
//!
//! This crate is test/consumer-owned. It exposes only the fresh AIR identity
//! `0x7000_0001 / revision 7` and uses the public `rust_crypto_ffi::plonky3`
//! application API. It must not be linked into the library or the standard
//! release bundle.
//!
//! The browser smoke drives real Web Crypto entropy through `prove`, then
//! checks the resulting proof with the native Rust verifier and the Nim
//! verify-only adapter. The verify-only artifact has no `prove` export and no
//! prover entropy import.

#![allow(clippy::missing_safety_doc)]

use plonky3_fresh_consumer::FreshAir;
use rust_crypto_ffi::plonky3::{
    application::{self, ApprovedAir},
    error::P3Error,
};
use wasm_bindgen::prelude::*;
#[cfg(not(feature = "verify-only"))]
use zeroize::Zeroizing;

fn js_error(error: P3Error) -> JsValue {
    JsValue::from_str(&format!("{error:?}"))
}

/// Canonical `RCP3AIR2` descriptor manifest for the fresh AIR.
#[wasm_bindgen]
pub fn inspect() -> Result<Vec<u8>, JsValue> {
    application::inspect::<FreshAir>()
        .and_then(|descriptor| descriptor.manifest().map_err(|_| P3Error::InvalidParameter))
        .map_err(js_error)
}

/// Witness bytes, public envelope bytes and the descriptor proof cap.
#[wasm_bindgen]
pub fn limits() -> Result<Vec<u32>, JsValue> {
    let descriptor = application::inspect::<FreshAir>().map_err(js_error)?;
    let limits = &descriptor.limits;
    Ok(vec![
        limits.witness_bytes,
        limits.public_bytes,
        limits.max_proof_bytes,
    ])
}

/// Prove with OS/Web Crypto entropy. Not exported by a verify-only build.
#[cfg(not(feature = "verify-only"))]
#[wasm_bindgen]
pub fn prove(witness: Vec<u8>, expected: &[u8]) -> Result<Vec<u8>, JsValue> {
    let witness = Zeroizing::new(witness);
    application::prove::<FreshAir>(&witness, expected).map_err(js_error)
}

/// Verify a proof against independently constructed expected public values.
#[wasm_bindgen]
pub fn verify(proof: &[u8], expected: &[u8]) -> Result<bool, JsValue> {
    match application::verify::<FreshAir>(proof, expected) {
        Ok(()) => Ok(true),
        Err(P3Error::VerificationFailed) => Ok(false),
        Err(error) => Err(js_error(error)),
    }
}
