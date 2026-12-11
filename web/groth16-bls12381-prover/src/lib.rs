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
#[allow(dead_code)]
#[path = "../../../rustcrypto-ffi/src/groth16_bls12381_prover.rs"]
mod groth16_bls12381_prover;
#[path = "../../../rustcrypto-ffi/src/groth16_circuit.rs"]
mod groth16_circuit;
#[path = "../../../rustcrypto-ffi/src/groth16_bls12381_codec.rs"]
mod groth16_bls12381_codec;
#[path = "../../../rustcrypto-ffi/src/groth16_bls12381_rng.rs"]
mod groth16_bls12381_rng;
#[allow(dead_code)]
#[path = "../../../rustcrypto-ffi/src/groth16_bls12381_hash.rs"]
mod groth16_bls12381_hash;

use groth16_bls12381_prover::prove as prove_core;
use groth16_circuit::Circuit;
use wasm_bindgen::prelude::*;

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
