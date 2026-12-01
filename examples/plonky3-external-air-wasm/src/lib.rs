//! Browser adapter for the fixed external AIR registry. Use the companion
//! Worker client to bound buffers before wasm-bindgen copies them into WASM.

use plonky3_external_air::{
    deposit::DepositLike, deposit_v2::DepositV2, spend::Spend, spend_v2::SpendV2,
};
use rust_crypto_ffi::plonky3::{
    application::{self, ApprovedAir},
    application_hash::{MAX_MESSAGE_FIELDS, merkle_compress_bytes, sponge_bytes},
    descriptor::AirDescriptor,
    registry::P3Error,
};
use wasm_bindgen::prelude::*;
use zeroize::Zeroizing;

fn error(error: P3Error) -> JsValue {
    JsValue::from_str(&format!("{error:?}"))
}

fn descriptor(air: u32, revision: u32) -> Result<&'static AirDescriptor, P3Error> {
    match (air, revision) {
        (3, 1) => application::inspect::<DepositLike>(),
        (3, 2) => application::inspect::<DepositV2>(),
        (4, 1) => application::inspect::<Spend>(),
        (4, 2) => application::inspect::<SpendV2>(),
        _ => Err(P3Error::InvalidParameter),
    }
}

#[wasm_bindgen]
pub fn inspect(air: u32, revision: u32) -> Result<Vec<u8>, JsValue> {
    descriptor(air, revision)
        .and_then(|value| value.manifest().map_err(|_| P3Error::InvalidParameter))
        .map_err(error)
}

/// Exact witness and public lengths followed by the maximum proof length.
#[wasm_bindgen]
pub fn limits(air: u32, revision: u32) -> Result<Vec<u32>, JsValue> {
    let limits = &descriptor(air, revision).map_err(error)?.limits;
    Ok(vec![
        limits.witness_bytes,
        limits.public_bytes,
        limits.max_proof_bytes,
    ])
}

#[wasm_bindgen]
pub fn prove(
    air: u32,
    revision: u32,
    witness_bytes: Vec<u8>,
    expected: &[u8],
) -> Result<Vec<u8>, JsValue> {
    let witness = Zeroizing::new(witness_bytes);
    match (air, revision) {
        (3, 1) => application::prove::<DepositLike>(&witness, expected),
        (3, 2) => application::prove::<DepositV2>(&witness, expected),
        (4, 1) => application::prove::<Spend>(&witness, expected),
        (4, 2) => application::prove::<SpendV2>(&witness, expected),
        _ => Err(P3Error::InvalidParameter),
    }
    .map_err(error)
}

#[wasm_bindgen]
pub fn verify(air: u32, revision: u32, proof: &[u8], expected: &[u8]) -> Result<bool, JsValue> {
    match match (air, revision) {
        (3, 1) => application::verify::<DepositLike>(proof, expected),
        (3, 2) => application::verify::<DepositV2>(proof, expected),
        (4, 1) => application::verify::<Spend>(proof, expected),
        (4, 2) => application::verify::<SpendV2>(proof, expected),
        _ => Err(P3Error::InvalidParameter),
    } {
        Ok(()) => Ok(true),
        Err(P3Error::VerificationFailed) => Ok(false),
        Err(reason) => Err(error(reason)),
    }
}

#[wasm_bindgen]
pub fn sponge_max_bytes() -> usize {
    MAX_MESSAGE_FIELDS * 8
}

#[wasm_bindgen]
pub fn sponge(domain: u32, message_bytes: Vec<u8>) -> Result<Vec<u8>, JsValue> {
    let message = Zeroizing::new(message_bytes);
    sponge_bytes(domain, &message)
        .map(Vec::from)
        .ok_or_else(|| error(P3Error::InvalidFieldElement))
}

#[wasm_bindgen]
pub fn merkle(left: Vec<u8>, right: Vec<u8>) -> Result<Vec<u8>, JsValue> {
    let left = Zeroizing::new(left);
    let right = Zeroizing::new(right);
    merkle_compress_bytes(&left, &right)
        .map(Vec::from)
        .ok_or_else(|| error(P3Error::InvalidFieldElement))
}

#[cfg(feature = "test-fixtures")]
#[wasm_bindgen]
pub fn fixture(air: u32, revision: u32) -> Result<Vec<u8>, JsValue> {
    let fixture = match (air, revision) {
        (3, 1) => {
            let (witness, public) = plonky3_external_air::deposit::fixture();
            application::encode_public_values::<DepositLike>(&public)
                .map(|expected| (witness.to_vec(), expected))
        }
        (3, 2) => {
            let (witness, public) = plonky3_external_air::deposit::fixture();
            application::encode_public_values::<DepositV2>(&public)
                .map(|expected| (witness.to_vec(), expected))
        }
        (4, 1) => Ok(plonky3_external_air::spend::fixture()),
        (4, 2) => {
            let (witness, expected) = plonky3_external_air::spend::fixture();
            let public = match Spend::descriptor().decode_public_body(&expected[62..]) {
                Ok(public) => public,
                Err(_) => return Err(error(P3Error::InvalidPublicValues)),
            };
            application::encode_public_values::<SpendV2>(&public)
                .map(|expected| (witness, expected))
        }
        _ => Err(P3Error::InvalidParameter),
    };
    fixture
        .map(|(mut witness, expected)| {
            witness.extend(expected);
            witness
        })
        .map_err(error)
}
