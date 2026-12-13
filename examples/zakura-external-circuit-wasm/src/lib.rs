//! Minimal `wasm-bindgen` adapter for the P2 `TwoPathU128PrfCircuit`.
//!
//! The circuit stays a compile-time [`ApprovedCircuit`] owned by the consumer
//! crate; this adapter only wraps `prepare_external` / `prove_external` /
//! `registry::{verify, verify_pinned}`.  No circuit, witness or key is loaded
//! from JavaScript, and the core `rustcrypto-ffi` archive is not modified.
//!
//! # JavaScript surface
//!
//! | export | JS signature | notes |
//! | --- | --- | --- |
//! | `prepare` | `(k: number) => bigint` | process-local handle |
//! | `vk_digest` | `(handle: bigint) => Uint8Array(32)` | pin for `verify_pinned` |
//! | `instances` | `(k: number, values: Uint8Array) => Uint8Array` | 6 x 32-byte BE `Fp` |
//! | `prove` | `(handle, witness, instances) => Uint8Array` | 2320-byte witness |
//! | `verify` | `(handle, proof, instances) => boolean` | `false` = well-formed reject |
//! | `verify_pinned` | `(handle, digest, proof, instances) => boolean` | digest mismatch throws |
//! | `release` | `(handle) => void` | double release throws |
//! | `fixture` | `() => Uint8Array` | `u32 LE witnessLen || witness || instances` |
//!
//! `fixture` exists for the Node/Worker smoke only.  It is built from the
//! independent native PRF reference (`prf_native`) and the public Merkle root,
//! not from a proof or from circuit output.

use halo2_proofs::arithmetic::Field;
use halo2_proofs::pasta::Fp;
use halo2_proofs::pasta::group::ff::PrimeField;
use rust_crypto_ffi::zakura::ZakuraError;
use rust_crypto_ffi::zakura::circuits::merkle_root;
use rust_crypto_ffi::zakura::codec::{decode_field, encode_field};
use rust_crypto_ffi::zakura::external::{
    ApprovedCircuit, encode_external_instances, prepare_external, prove_external,
};
use rust_crypto_ffi::zakura::profile::FIELD_LEN;
use rust_crypto_ffi::zakura::registry::{self, DigestKind};
use wasm_bindgen::prelude::*;
use zakura_external_circuit::prf::{PrfCircuit, WITNESS_LEN as PRF_WITNESS_LEN, prf_native};
use zakura_external_circuit::two_path_u128_prf::{
    LIMBS, MERKLE_DEPTH, PRF_DOMAIN, TwoPathU128PrfCircuit, WITNESS_LEN, fp_from_u128,
};
use zeroize::Zeroizing;

/// The public profile metadata exposed to the Worker.
#[wasm_bindgen]
pub fn circuit_id() -> u32 {
    TwoPathU128PrfCircuit::PROFILE.circuit_id
}

/// Circuit version (the adapter accepts exactly `1`).
#[wasm_bindgen]
pub fn circuit_version() -> u32 {
    TwoPathU128PrfCircuit::PROFILE.circuit_version
}

/// Exact witness length in bytes.
#[wasm_bindgen]
pub fn witness_len() -> usize {
    WITNESS_LEN
}

/// Number of public instance values.
#[wasm_bindgen]
pub fn public_values() -> usize {
    TwoPathU128PrfCircuit::PROFILE.total_instance_values()
}

/// App-owned circuit digest (`[0x9e; 32]`), pinned out of band.
#[wasm_bindgen]
pub fn circuit_digest() -> Vec<u8> {
    TwoPathU128PrfCircuit::PROFILE.circuit_digest.to_vec()
}

fn error(reason: ZakuraError) -> JsValue {
    JsValue::from_str(&format!(
        "{} (status {})",
        reason_name(reason),
        reason.status()
    ))
}

fn reason_name(reason: ZakuraError) -> &'static str {
    match reason {
        ZakuraError::InvalidHandle => "InvalidHandle",
        ZakuraError::UnknownCircuit => "UnknownCircuit",
        ZakuraError::UnsupportedCircuit => "UnsupportedCircuit",
        ZakuraError::UnsupportedProfile => "UnsupportedProfile",
        ZakuraError::VersionMismatch => "VersionMismatch",
        ZakuraError::InvalidLength => "InvalidLength",
        ZakuraError::InvalidFieldElement => "InvalidFieldElement",
        ZakuraError::InvalidProofFormat => "InvalidProofFormat",
        ZakuraError::InvalidPublicInputCount => "InvalidPublicInputCount",
        ZakuraError::ResourceLimit => "ResourceLimit",
        ZakuraError::InvalidParameter => "InvalidParameter",
        ZakuraError::InvalidCircuitData => "InvalidCircuitData",
        ZakuraError::InvalidWitness => "InvalidWitness",
        ZakuraError::RandomFailed => "RandomFailed",
        ZakuraError::VerifyingKeyMismatch => "VerifyingKeyMismatch",
        ZakuraError::UnsupportedCapability => "UnsupportedCapability",
        ZakuraError::InternalError => "InternalError",
    }
}

/// Prepares deterministic keys and returns a process-local `u64` handle.
#[wasm_bindgen]
pub fn prepare(k: u32) -> Result<u64, JsValue> {
    prepare_external::<TwoPathU128PrfCircuit>(k).map_err(error)
}

/// Returns the 32-byte pinned verifying-key digest for a handle.
#[wasm_bindgen]
pub fn vk_digest(handle: u64) -> Result<Vec<u8>, JsValue> {
    registry::digest_for_handle(handle, DigestKind::VerifyingKey)
        .map(|digest| digest.to_vec())
        .map_err(error)
}

/// Encodes six packed canonical 32-byte big-endian `Fp` values into the
/// canonical public-instances envelope.
#[wasm_bindgen]
pub fn instances(k: u32, values: &[u8]) -> Result<Vec<u8>, JsValue> {
    let expected = TwoPathU128PrfCircuit::PROFILE.total_instance_values() * FIELD_LEN;
    if values.len() != expected {
        return Err(error(ZakuraError::InvalidLength));
    }
    let mut column = Vec::with_capacity(values.len() / FIELD_LEN);
    for chunk in values.chunks_exact(FIELD_LEN) {
        column.push(decode_field(chunk).map_err(error)?);
    }
    encode_external_instances::<TwoPathU128PrfCircuit>(k, &[column]).map_err(error)
}

/// Produces a real proof.  The witness copy is zeroized by the adapter and the
/// wrapper's own copy.
#[wasm_bindgen]
pub fn prove(handle: u64, witness: &[u8], instances: &[u8]) -> Result<Vec<u8>, JsValue> {
    let witness = Zeroizing::new(witness.to_vec());
    prove_external::<TwoPathU128PrfCircuit>(handle, &witness, instances).map_err(error)
}

/// Verifies a proof against a trusted prepared handle.
#[wasm_bindgen]
pub fn verify(handle: u64, proof: &[u8], instances: &[u8]) -> Result<bool, JsValue> {
    registry::verify(handle, proof, instances).map_err(error)
}

/// Verifies a proof only when `digest` matches the handle's pinned VK digest.
#[wasm_bindgen]
pub fn verify_pinned(
    handle: u64,
    digest: &[u8],
    proof: &[u8],
    instances: &[u8],
) -> Result<bool, JsValue> {
    registry::verify_pinned(handle, digest, proof, instances).map_err(error)
}

/// Releases a prepared handle.  Releasing it again throws instead of panicking.
#[wasm_bindgen]
pub fn release(handle: u64) -> Result<(), JsValue> {
    registry::release(handle).map_err(error)
}

/// Builds the deterministic smoke fixture used by the Node/Worker harnesses.
///
/// Layout: `witness_len (u32 LE) || witness || instances`.
#[wasm_bindgen]
pub fn fixture() -> Result<Vec<u8>, JsValue> {
    let (witness, instances) = fixture_parts();
    let mut out = Vec::with_capacity(4 + witness.len() + instances.len());
    out.extend_from_slice(&(witness.len() as u32).to_le_bytes());
    out.extend_from_slice(&witness);
    out.extend_from_slice(&instances);
    Ok(out)
}

fn fixture_parts() -> (Vec<u8>, Vec<u8>) {
    const KEY0: Fp = Fp::from_raw([
        0x0123_4567_89ab_cdef,
        0xfedc_ba98_7654_3210,
        0x0f1e_2d3c_4b5a_6978,
        0x0011_2233_4455_6677,
    ]);
    const KEY1: Fp = Fp::from_raw([
        0x8899_aabb_ccdd_eeff,
        0x1020_3040_5060_7080,
        0x90a0_b0c0_d0e0_f001,
        0x0022_4466_88aa_cc01,
    ]);

    let leaf0 = Fp::from(11);
    let leaf1 = Fp::from(22);
    let mut siblings = [[Fp::ZERO; MERKLE_DEPTH]; 2];
    siblings[0][0] = leaf1;
    siblings[1][0] = leaf0;
    for level in 1..MERKLE_DEPTH {
        let sibling = Fp::from(1000 + level as u64);
        siblings[0][level] = sibling;
        siblings[1][level] = sibling;
    }

    let mut bool_dirs = [[false; MERKLE_DEPTH]; 2];
    bool_dirs[0][0] = false;
    bool_dirs[1][0] = true;
    for level in 1..MERKLE_DEPTH {
        let direction = level % 2 == 0;
        bool_dirs[0][level] = direction;
        bool_dirs[1][level] = direction;
    }

    let root0 = merkle_root(leaf0, &siblings[0], &bool_dirs[0]);
    let root1 = merkle_root(leaf1, &siblings[1], &bool_dirs[1]);
    assert_eq!(root0, root1);

    let mut directions = [[Fp::ZERO; MERKLE_DEPTH]; 2];
    for path in 0..2 {
        for level in 0..MERKLE_DEPTH {
            directions[path][level] = if bool_dirs[path][level] {
                Fp::ONE
            } else {
                Fp::ZERO
            };
        }
    }

    let amounts = [1_000u128, 2_500, 1_200, 1_800];
    let fee = 500u128;
    let total_in = amounts[0] + amounts[1];
    let total_out = amounts[2] + amounts[3];
    assert_eq!(total_in, total_out + fee);
    let prf0 = prf_native(KEY0, PRF_DOMAIN, leaf0);
    let prf1 = prf_native(KEY1, PRF_DOMAIN, leaf1);

    let mut witness = Vec::with_capacity(WITNESS_LEN);
    for path in 0..2 {
        witness.extend_from_slice(&encode_field([leaf0, leaf1][path]));
        for level in 0..MERKLE_DEPTH {
            witness.extend_from_slice(&encode_field(siblings[path][level]));
        }
        for level in 0..MERKLE_DEPTH {
            witness.push(u8::from(directions[path][level] == Fp::ONE));
        }
    }
    for amount in amounts {
        witness.extend_from_slice(&amount.to_le_bytes());
    }
    let sum_carries = |a: u128, b: u128| -> [u8; LIMBS] {
        let mut carry = 0u128;
        let mut out = [0u8; LIMBS];
        for (index, byte) in out.iter_mut().enumerate() {
            let t = ((a >> (16 * index)) & 0xffff) + ((b >> (16 * index)) & 0xffff) + carry;
            *byte = (t >> 16) as u8;
            carry = t >> 16;
        }
        out
    };
    let sum3_carries = |a: u128, b: u128, c: u128| -> [u8; LIMBS] {
        let mut carry = 0u128;
        let mut out = [0u8; LIMBS];
        for (index, byte) in out.iter_mut().enumerate() {
            let t = ((a >> (16 * index)) & 0xffff)
                + ((b >> (16 * index)) & 0xffff)
                + ((c >> (16 * index)) & 0xffff)
                + carry;
            *byte = (t >> 16) as u8;
            carry = t >> 16;
        }
        out
    };
    for carry in sum_carries(amounts[0], amounts[1]) {
        witness.push(carry);
    }
    for carry in sum3_carries(amounts[2], amounts[3], fee) {
        witness.push(carry);
    }
    for key in [KEY0, KEY1] {
        let repr = key.to_repr();
        witness.extend_from_slice(repr.as_ref());
    }
    assert_eq!(witness.len(), WITNESS_LEN);

    let instances = encode_external_instances::<TwoPathU128PrfCircuit>(
        14,
        &[vec![
            root0,
            fp_from_u128(total_in),
            fp_from_u128(total_out),
            fp_from_u128(fee),
            prf0,
            prf1,
        ]],
    )
    .expect("fixture instances");
    (witness, instances)
}

// ---------------------------------------------------------------------------
// `PrfCircuit` (`0x2_0004`, k=8): single field-native PRF, 96-byte witness and
// one public instance. These exports are deliberately separate from the
// composite `0x2_0003` functions above; handles and instance envelopes are not
// interchangeable across the two profiles.
// ---------------------------------------------------------------------------

/// k pinned by the single-PRF circuit (`MIN_K = MAX_K = 8`).
const PRF_K: u32 = 8;

const PRF_UNIT_KEY: Fp = Fp::from_raw([
    0x0123_4567_89ab_cdef,
    0xfedc_ba98_7654_3210,
    0x0f1e_2d3c_4b5a_6978,
    0x0011_2233_4455_6677,
]);

const PRF_UNIT_DOMAIN: Fp = Fp::from_raw([
    0x9e37_79b9_7f4a_7c15,
    0xbf58_476d_1ce4_e5b9,
    0x94d0_49bb_1331_11eb,
    0x0000_0000_0000_0001,
]);

const PRF_UNIT_CONTEXT: Fp = Fp::from_raw([
    0xdead_beef_cafe_babe,
    0x0000_0000_0000_0000,
    0x1111_2222_3333_4444,
    0x0000_0000_0000_0002,
]);

#[wasm_bindgen]
pub fn prf_circuit_id() -> u32 {
    PrfCircuit::PROFILE.circuit_id
}

#[wasm_bindgen]
pub fn prf_circuit_version() -> u32 {
    PrfCircuit::PROFILE.circuit_version
}

#[wasm_bindgen]
pub fn prf_circuit_digest() -> Vec<u8> {
    PrfCircuit::PROFILE.circuit_digest.to_vec()
}

#[wasm_bindgen]
pub fn prf_witness_len() -> usize {
    PRF_WITNESS_LEN
}

#[wasm_bindgen]
pub fn prf_public_values() -> usize {
    PrfCircuit::PROFILE.total_instance_values()
}

/// Prepares the `PrfCircuit` keys at the pinned k=8 and returns a handle.
#[wasm_bindgen]
pub fn prf_prepare(k: u32) -> Result<u64, JsValue> {
    prepare_external::<PrfCircuit>(k).map_err(error)
}

#[wasm_bindgen]
pub fn prf_vk_digest(handle: u64) -> Result<Vec<u8>, JsValue> {
    registry::digest_for_handle(handle, DigestKind::VerifyingKey)
        .map(|digest| digest.to_vec())
        .map_err(error)
}

/// Encodes one canonical 32-byte big-endian `Fp` instance value.
#[wasm_bindgen]
pub fn prf_instances(value_be32: &[u8]) -> Result<Vec<u8>, JsValue> {
    if value_be32.len() != FIELD_LEN {
        return Err(error(ZakuraError::InvalidLength));
    }
    let value = decode_field(value_be32).map_err(error)?;
    encode_external_instances::<PrfCircuit>(PRF_K, &[vec![value]]).map_err(error)
}

#[wasm_bindgen]
pub fn prf_prove(handle: u64, witness: &[u8], instances: &[u8]) -> Result<Vec<u8>, JsValue> {
    let witness = Zeroizing::new(witness.to_vec());
    prove_external::<PrfCircuit>(handle, &witness, instances).map_err(error)
}

#[wasm_bindgen]
pub fn prf_verify(handle: u64, proof: &[u8], instances: &[u8]) -> Result<bool, JsValue> {
    registry::verify(handle, proof, instances).map_err(error)
}

#[wasm_bindgen]
pub fn prf_verify_pinned(
    handle: u64,
    digest: &[u8],
    proof: &[u8],
    instances: &[u8],
) -> Result<bool, JsValue> {
    registry::verify_pinned(handle, digest, proof, instances).map_err(error)
}

#[wasm_bindgen]
pub fn prf_release(handle: u64) -> Result<(), JsValue> {
    registry::release(handle).map_err(error)
}

/// Deterministic smoke fixture for `PrfCircuit`.
///
/// Layout: `witness_len (u32 LE) || witness || instances`. The expected public
/// value comes from the independent native reference `prf_native`, not from a
/// proof or from circuit output.
#[wasm_bindgen]
pub fn prf_fixture() -> Result<Vec<u8>, JsValue> {
    let expected = prf_native(PRF_UNIT_KEY, PRF_UNIT_DOMAIN, PRF_UNIT_CONTEXT);
    let mut witness = Vec::with_capacity(PRF_WITNESS_LEN);
    witness.extend_from_slice(&encode_field(PRF_UNIT_KEY));
    witness.extend_from_slice(&encode_field(PRF_UNIT_DOMAIN));
    witness.extend_from_slice(&encode_field(PRF_UNIT_CONTEXT));
    assert_eq!(witness.len(), PRF_WITNESS_LEN);
    let instances =
        encode_external_instances::<PrfCircuit>(PRF_K, &[vec![expected]]).map_err(error)?;
    let mut out = Vec::with_capacity(4 + witness.len() + instances.len());
    out.extend_from_slice(&(witness.len() as u32).to_le_bytes());
    out.extend_from_slice(&witness);
    out.extend_from_slice(&instances);
    Ok(out)
}
