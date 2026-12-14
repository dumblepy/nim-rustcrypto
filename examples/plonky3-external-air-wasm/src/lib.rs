//! Browser adapter for the fixed external AIR registry. Use the companion
//! Worker client to bound buffers before wasm-bindgen copies them into WASM.

use plonky3_external_air::{
    deposit::DepositLike, deposit_v2::DepositV2, prf_unit::PrfUnit, spend::Spend,
    spend_u128::SpendU128, spend_u128_prf::SpendU128Prf, spend_v2::SpendV2,
};
use rust_crypto_ffi::plonky3::{
    application::{self, ApprovedAir},
    application_hash::{MAX_MESSAGE_FIELDS, merkle_compress_bytes, sponge_bytes},
    application_prf::prf_bytes_multi,
    descriptor::AirDescriptor,
    error::P3Error,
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
        (6, 1) => application::inspect::<SpendU128>(),
        (8, 1) => application::inspect::<SpendU128Prf>(),
        (9, 1) => application::inspect::<PrfUnit>(),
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
        (6, 1) => application::prove::<SpendU128>(&witness, expected),
        (8, 1) => application::prove::<SpendU128Prf>(&witness, expected),
        (9, 1) => application::prove::<PrfUnit>(&witness, expected),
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
        (6, 1) => application::verify::<SpendU128>(proof, expected),
        (8, 1) => application::verify::<SpendU128Prf>(proof, expected),
        (9, 1) => application::verify::<PrfUnit>(proof, expected),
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

fn decode_hex_bytes(text: &str, expected: usize) -> Result<Vec<u8>, JsValue> {
    if text.len() != expected * 2 {
        return Err(error(P3Error::InvalidLength));
    }
    let bytes = text.as_bytes();
    let mut out = Vec::with_capacity(expected);
    for pair in bytes.chunks_exact(2) {
        let digit = |byte: u8| -> Option<u8> {
            match byte {
                b'0'..=b'9' => Some(byte - b'0'),
                b'a'..=b'f' => Some(byte - b'a' + 10),
                b'A'..=b'F' => Some(byte - b'A' + 10),
                _ => None,
            }
        };
        let high = digit(pair[0]).ok_or_else(|| error(P3Error::InvalidFieldElement))?;
        let low = digit(pair[1]).ok_or_else(|| error(P3Error::InvalidFieldElement))?;
        out.push((high << 4) | low);
    }
    Ok(out)
}

/// Diagnostic direct KAT for the P1 multi-context PRF (AIR 9 / profile
/// revision 3).
///
/// `key_hex` is 24 bytes (three canonical little-endian Goldilocks limbs),
/// `domain_hex` is 8 bytes and `context_joined_hex` is 32 bytes (four canonical
/// little-endian limbs in canonical order). The return value is the 32-byte
/// little-endian digest as lowercase hex.
///
/// This is a **diagnostic/test export** of the browser adapter, not part of the
/// canonical C ABI, an archive, a Nim wrapper or the AIR wire format. It calls
/// the same `application_prf::prf_bytes_multi` native reference used by the
/// Rust KATs; it does not prove and does not change the `prove`/`verify`
/// semantics. Non-canonical elements and wrong byte lengths are rejected.
#[wasm_bindgen]
pub fn prf_multi_digest(
    key_hex: &str,
    domain_hex: &str,
    context_joined_hex: &str,
) -> Result<String, JsValue> {
    let key: [u8; 24] = decode_hex_bytes(key_hex, 24)?
        .try_into()
        .map_err(|_| error(P3Error::InvalidLength))?;
    let domain: [u8; 8] = decode_hex_bytes(domain_hex, 8)?
        .try_into()
        .map_err(|_| error(P3Error::InvalidLength))?;
    let context_bytes = decode_hex_bytes(context_joined_hex, 32)?;
    let mut context = [[0u8; 8]; 4];
    for (limb, chunk) in context.iter_mut().zip(context_bytes.chunks_exact(8)) {
        limb.copy_from_slice(chunk);
    }
    let digest = prf_bytes_multi(&key, domain, &context)
        .ok_or_else(|| error(P3Error::InvalidFieldElement))?;
    Ok(digest.iter().map(|byte| format!("{byte:02x}")).collect())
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
        // The u128 fixtures already return their canonical public envelope, so
        // they must not be re-encoded (same as `spend`).
        (6, 1) => Ok(plonky3_external_air::spend_u128::fixture()),
        (8, 1) => Ok(plonky3_external_air::spend_u128_prf::fixture()),
        (9, 1) => Ok(plonky3_external_air::prf_unit::fixture()),
        _ => Err(P3Error::InvalidParameter),
    };
    fixture
        .map(|(mut witness, expected)| {
            witness.extend(expected);
            witness
        })
        .map_err(error)
}
