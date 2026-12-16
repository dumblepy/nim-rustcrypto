//! `rustcrypto_zakura_*` C ABI.
//!
//! All entry points are panic-guarded and use caller-owned buffers with the
//! same two-call sizing convention as the rest of the crate.  Handles are
//! process-local prepared keys; they are not wire artifacts.

use super::ZakuraError;
use super::codec::{decode_field, encode_field};
use super::profile::{
    CircuitProfile, DIGEST_LEN, FIELD_LEN, MAX_INSTANCE_VALUES, MAX_K, MAX_PARAMS_ARTIFACT_LEN,
    MAX_PROOF_LEN, MAX_WITNESS_LEN, PROFILE_VESTA_IPA, builtin_profiles, profile_for,
};
use super::registry;
use crate::{
    RUSTCRYPTO_ERR_INVALID_LENGTH, RUSTCRYPTO_ERR_INVALID_WITNESS,
    RUSTCRYPTO_ERR_NULL_INPUT_WITH_DATA, RUSTCRYPTO_ERR_NULL_OUTPUT,
    RUSTCRYPTO_ERR_OUTPUT_TOO_SHORT, RUSTCRYPTO_ERR_RESOURCE_LIMIT,
    RUSTCRYPTO_ERR_VERIFICATION_FAILED, RUSTCRYPTO_OK,
};
use core::ffi::c_int;
use halo2_proofs::arithmetic::Field;
use halo2_proofs::pasta::Fp;
use halo2_proofs::pasta::group::ff::PrimeField;
use std::panic::{AssertUnwindSafe, catch_unwind};

const MAX_PROOF_BLOB_LEN: usize = match MAX_PROOF_LEN.checked_add(64) {
    Some(value) => value,
    None => usize::MAX,
};
const MAX_INSTANCE_VALUES_BLOB_LEN: usize = match MAX_INSTANCE_VALUES.checked_mul(FIELD_LEN) {
    Some(value) => value,
    None => usize::MAX,
};
const MAX_INSTANCE_BLOB_LEN: usize = match MAX_INSTANCE_VALUES_BLOB_LEN.checked_add(64) {
    Some(value) => value,
    None => usize::MAX,
};

/// Profile capability bits.
pub const ZAKURA_CAP_PREPARE: u32 = 1 << 0;
/// Proving capability (`zakura-verify-only` clears this bit).
pub const ZAKURA_CAP_PROVE: u32 = 1 << 1;
/// Verification capability.
pub const ZAKURA_CAP_VERIFY: u32 = 1 << 2;
/// Pinned verification capability.
pub const ZAKURA_CAP_VERIFY_PINNED: u32 = 1 << 3;
/// Prepared key artifacts are not available in the first integration.
pub const ZAKURA_CAP_KEY_ARTIFACTS: u32 = 1 << 4;
/// Strict public params artifact encode/validate/load capability.
pub const ZAKURA_CAP_PARAMS_ARTIFACT: u32 = 1 << 5;

/// Profile introspection structure (native-endian `u32` fields).
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ZakuraProfileInfo {
    /// Profile id.
    pub profile_id: u32,
    /// Codec revision.
    pub codec_version: u32,
    /// Minimum `k`.
    pub min_k: u32,
    /// Maximum `k`.
    pub max_k: u32,
    /// Maximum witness length.
    pub max_witness_len: u32,
    /// Maximum proof length.
    pub max_proof_len: u32,
    /// Capability bitmask.
    pub capabilities: u32,
}

/// Circuit introspection structure (native-endian `u32` fields).
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ZakuraCircuitInfo {
    /// Circuit id.
    pub circuit_id: u32,
    /// Circuit version.
    pub circuit_version: u32,
    /// Minimum `k`.
    pub min_k: u32,
    /// Maximum `k`.
    pub max_k: u32,
    /// Witness length.
    pub witness_len: u32,
    /// Number of instance columns.
    pub instance_columns: u32,
    /// Total instance values.
    pub instance_values: u32,
}

fn guard(f: impl FnOnce() -> c_int) -> c_int {
    catch_unwind(AssertUnwindSafe(f)).unwrap_or(crate::RUSTCRYPTO_ERR_PANIC)
}

fn read_input<'a>(ptr: *const u8, len: usize, max: usize) -> Result<&'a [u8], c_int> {
    if len > max {
        return Err(RUSTCRYPTO_ERR_INVALID_LENGTH);
    }
    if len == 0 {
        return Ok(&[]);
    }
    if ptr.is_null() {
        return Err(RUSTCRYPTO_ERR_NULL_INPUT_WITH_DATA);
    }
    Ok(unsafe { core::slice::from_raw_parts(ptr, len) })
}

fn write_output(out: *mut u8, cap: usize, data: &[u8], out_len: *mut usize) -> c_int {
    if out_len.is_null() {
        return RUSTCRYPTO_ERR_NULL_OUTPUT;
    }
    let required = data.len();
    unsafe {
        *out_len = required;
    }
    if out.is_null() {
        return RUSTCRYPTO_ERR_NULL_OUTPUT;
    }
    if cap < required {
        return RUSTCRYPTO_ERR_OUTPUT_TOO_SHORT;
    }
    unsafe {
        core::ptr::copy_nonoverlapping(data.as_ptr(), out, required);
    }
    RUSTCRYPTO_OK
}

fn capabilities() -> u32 {
    #[allow(unused_mut)]
    let mut caps =
        ZAKURA_CAP_PREPARE | ZAKURA_CAP_VERIFY | ZAKURA_CAP_VERIFY_PINNED | ZAKURA_CAP_PARAMS_ARTIFACT;
    #[cfg(not(feature = "zakura-verify-only"))]
    {
        caps |= ZAKURA_CAP_PROVE;
    }
    caps
}

/// Fills the profile introspection structure.
#[unsafe(no_mangle)]
pub extern "C" fn rustcrypto_zakura_profile_info(out: *mut ZakuraProfileInfo) -> c_int {
    guard(|| {
        if out.is_null() {
            return RUSTCRYPTO_ERR_NULL_OUTPUT;
        }
        let info = ZakuraProfileInfo {
            profile_id: PROFILE_VESTA_IPA,
            codec_version: super::CODEC_VERSION,
            min_k: super::MIN_K,
            max_k: MAX_K,
            max_witness_len: MAX_WITNESS_LEN as u32,
            max_proof_len: MAX_PROOF_LEN as u32,
            capabilities: capabilities(),
        };
        unsafe {
            out.write(info);
        }
        RUSTCRYPTO_OK
    })
}

/// Fills the circuit introspection structure for a built-in circuit id.
#[unsafe(no_mangle)]
pub extern "C" fn rustcrypto_zakura_circuit_info(
    circuit_id: u32,
    out: *mut ZakuraCircuitInfo,
) -> c_int {
    guard(|| {
        if out.is_null() {
            return RUSTCRYPTO_ERR_NULL_OUTPUT;
        }
        let Some(profile) = profile_for(circuit_id) else {
            return super::ZakuraError::UnknownCircuit.status();
        };
        let info = circuit_info_for(profile);
        unsafe {
            out.write(info);
        }
        RUSTCRYPTO_OK
    })
}

fn circuit_info_for(profile: &CircuitProfile) -> ZakuraCircuitInfo {
    ZakuraCircuitInfo {
        circuit_id: profile.circuit_id,
        circuit_version: profile.circuit_version,
        min_k: profile.min_k,
        max_k: profile.max_k,
        witness_len: profile.witness_len as u32,
        instance_columns: profile.instance_columns.len() as u32,
        instance_values: profile.instance_value_count() as u32,
    }
}

/// Number of built-in circuits (useful for Nim introspection).
#[unsafe(no_mangle)]
pub extern "C" fn rustcrypto_zakura_circuit_count() -> u32 {
    builtin_profiles().len() as u32
}

/// Fills the circuit info for a built-in index in `[0, circuit_count())`.
#[unsafe(no_mangle)]
pub extern "C" fn rustcrypto_zakura_circuit_info_at(
    index: u32,
    out: *mut ZakuraCircuitInfo,
) -> c_int {
    guard(|| {
        if out.is_null() {
            return RUSTCRYPTO_ERR_NULL_OUTPUT;
        }
        let profiles = builtin_profiles();
        let Some(profile) = usize::try_from(index)
            .ok()
            .and_then(|index| profiles.get(index))
        else {
            return super::ZakuraError::UnknownCircuit.status();
        };
        unsafe {
            out.write(circuit_info_for(profile));
        }
        RUSTCRYPTO_OK
    })
}

/// Prepares deterministic keys and returns a process-local handle.
#[unsafe(no_mangle)]
pub extern "C" fn rustcrypto_zakura_prepare(
    circuit_id: u32,
    circuit_version: u32,
    k: u32,
    handle_out: *mut u64,
) -> c_int {
    guard(|| {
        if handle_out.is_null() {
            return RUSTCRYPTO_ERR_NULL_OUTPUT;
        }
        match registry::prepare(circuit_id, circuit_version, k) {
            Ok(handle) => {
                unsafe {
                    handle_out.write(handle);
                }
                RUSTCRYPTO_OK
            }
            Err(error) => error.status(),
        }
    })
}

/// Releases a prepared-key handle.
#[unsafe(no_mangle)]
pub extern "C" fn rustcrypto_zakura_release(handle: u64) -> c_int {
    guard(|| match registry::release(handle) {
        Ok(()) => RUSTCRYPTO_OK,
        Err(error) => error.status(),
    })
}

/// Writes a digest for a prepared handle.
///
/// `kind`: 0 = params, 1 = verifying key, 2 = proving key.
#[unsafe(no_mangle)]
pub extern "C" fn rustcrypto_zakura_handle_digest(
    handle: u64,
    kind: u32,
    out: *mut u8,
    out_cap: usize,
    out_len: *mut usize,
) -> c_int {
    guard(|| {
        let kind = match kind {
            0 => registry::DigestKind::Params,
            1 => registry::DigestKind::VerifyingKey,
            2 => registry::DigestKind::ProvingKey,
            _ => return super::ZakuraError::InvalidParameter.status(),
        };
        match registry::digest_for_handle(handle, kind) {
            Ok(digest) => write_output(out, out_cap, &digest, out_len),
            Err(error) => error.status(),
        }
    })
}

/// Writes the deterministic params digest for `k` (generates params if absent).
#[unsafe(no_mangle)]
pub extern "C" fn rustcrypto_zakura_params_digest(
    k: u32,
    out: *mut u8,
    out_cap: usize,
    out_len: *mut usize,
) -> c_int {
    guard(|| match registry::params_digest(k) {
        Ok(digest) => write_output(out, out_cap, &digest, out_len),
        Err(error) => error.status(),
    })
}

/// Encodes the strict public params artifact for `k`.
#[unsafe(no_mangle)]
pub extern "C" fn rustcrypto_zakura_params_artifact(
    k: u32,
    out: *mut u8,
    out_cap: usize,
    out_len: *mut usize,
) -> c_int {
    guard(|| match registry::params_artifact(k) {
        Ok(artifact) => write_output(out, out_cap, &artifact, out_len),
        Err(error) => error.status(),
    })
}

/// Strictly validates a public params artifact and writes its params digest.
#[unsafe(no_mangle)]
pub extern "C" fn rustcrypto_zakura_params_artifact_validate(
    input: *const u8,
    input_len: usize,
    out_digest: *mut u8,
    out_digest_cap: usize,
    out_digest_len: *mut usize,
) -> c_int {
    guard(|| {
        let input = match read_input(input, input_len, MAX_PARAMS_ARTIFACT_LEN) {
            Ok(value) => value,
            Err(status) => return status,
        };
        match registry::validate_params_artifact(input) {
            Ok(digest) => write_output(out_digest, out_digest_cap, &digest, out_digest_len),
            Err(error) => error.status(),
        }
    })
}

/// Strictly validates and pins a public params artifact into the cache.
#[unsafe(no_mangle)]
pub extern "C" fn rustcrypto_zakura_params_artifact_load(
    input: *const u8,
    input_len: usize,
    expected_digest: *const u8,
    expected_digest_len: usize,
) -> c_int {
    guard(|| {
        if expected_digest_len != DIGEST_LEN {
            return RUSTCRYPTO_ERR_INVALID_LENGTH;
        }
        let expected = match read_input(expected_digest, expected_digest_len, DIGEST_LEN) {
            Ok(value) => value,
            Err(status) => return status,
        };
        let input = match read_input(input, input_len, MAX_PARAMS_ARTIFACT_LEN) {
            Ok(value) => value,
            Err(status) => return status,
        };
        match registry::load_params_artifact(input, expected) {
            Ok(_) => RUSTCRYPTO_OK,
            Err(error) => error.status(),
        }
    })
}

/// Arms the upstream prepared zero-check cache. Returns `1` if prepared,
/// `0` if upstream declined/no-op, or a negative status on invalid handle.
#[unsafe(no_mangle)]
pub extern "C" fn rustcrypto_zakura_prepare_zero_checks(handle: u64) -> c_int {
    guard(|| match registry::prepare_zero_checks(handle) {
        Ok(true) => 1,
        Ok(false) => 0,
        Err(error) => error.status(),
    })
}

/// Proves with a prepared handle.
#[unsafe(no_mangle)]
pub extern "C" fn rustcrypto_zakura_prove(
    handle: u64,
    witness: *const u8,
    witness_len: usize,
    instances: *const u8,
    instances_len: usize,
    proof_out: *mut u8,
    proof_cap: usize,
    proof_len: *mut usize,
) -> c_int {
    guard(|| {
        if proof_len.is_null() {
            return RUSTCRYPTO_ERR_NULL_OUTPUT;
        }
        // One-shot sizing: never run the prover just to discover the length.
        // The bounded fixed maximum is the only value reported here.
        if proof_out.is_null() {
            unsafe {
                *proof_len = MAX_PROOF_BLOB_LEN;
            }
            return RUSTCRYPTO_ERR_NULL_OUTPUT;
        }
        let witness = match read_input(witness, witness_len, MAX_WITNESS_LEN) {
            Ok(value) => value,
            Err(status) => return status,
        };
        let instances = match read_input(instances, instances_len, MAX_INSTANCE_BLOB_LEN) {
            Ok(value) => value,
            Err(status) => return status,
        };
        match registry::prove(handle, witness, instances) {
            Ok(proof) => write_output(proof_out, proof_cap, &proof, proof_len),
            Err(error) => error.status(),
        }
    })
}

/// Verifies with a trusted prepared handle.  Returns OK for a valid proof and
/// `RUSTCRYPTO_ERR_VERIFICATION_FAILED` for an invalid proof.
#[unsafe(no_mangle)]
pub extern "C" fn rustcrypto_zakura_verify(
    handle: u64,
    proof: *const u8,
    proof_len: usize,
    instances: *const u8,
    instances_len: usize,
) -> c_int {
    guard(|| {
        let proof = match read_input(proof, proof_len, MAX_PROOF_BLOB_LEN) {
            Ok(value) => value,
            Err(status) => return status,
        };
        let instances = match read_input(instances, instances_len, MAX_INSTANCE_BLOB_LEN) {
            Ok(value) => value,
            Err(status) => return status,
        };
        match registry::verify(handle, proof, instances) {
            Ok(true) => RUSTCRYPTO_OK,
            Ok(false) => RUSTCRYPTO_ERR_VERIFICATION_FAILED,
            Err(error) => error.status(),
        }
    })
}

/// Verifies only when the VK digest matches the caller's pinned digest.
#[unsafe(no_mangle)]
pub extern "C" fn rustcrypto_zakura_verify_pinned(
    handle: u64,
    vk_digest: *const u8,
    vk_digest_len: usize,
    proof: *const u8,
    proof_len: usize,
    instances: *const u8,
    instances_len: usize,
) -> c_int {
    guard(|| {
        if vk_digest_len != DIGEST_LEN {
            return RUSTCRYPTO_ERR_INVALID_LENGTH;
        }
        let digest = match read_input(vk_digest, vk_digest_len, DIGEST_LEN) {
            Ok(value) => value,
            Err(status) => return status,
        };
        let proof = match read_input(proof, proof_len, MAX_PROOF_BLOB_LEN) {
            Ok(value) => value,
            Err(status) => return status,
        };
        let instances = match read_input(instances, instances_len, MAX_INSTANCE_BLOB_LEN) {
            Ok(value) => value,
            Err(status) => return status,
        };
        match registry::verify_pinned(handle, digest, proof, instances) {
            Ok(true) => RUSTCRYPTO_OK,
            Ok(false) => RUSTCRYPTO_ERR_VERIFICATION_FAILED,
            Err(error) => error.status(),
        }
    })
}

/// Validates only the VK pin for a prepared handle.
#[unsafe(no_mangle)]
pub extern "C" fn rustcrypto_zakura_vk_validate_pinned(
    handle: u64,
    vk_digest: *const u8,
    vk_digest_len: usize,
) -> c_int {
    guard(|| {
        if vk_digest_len != DIGEST_LEN {
            return RUSTCRYPTO_ERR_INVALID_LENGTH;
        }
        let digest = match read_input(vk_digest, vk_digest_len, DIGEST_LEN) {
            Ok(value) => value,
            Err(status) => return status,
        };
        match registry::validate_vk_pinned(handle, digest) {
            Ok(()) => RUSTCRYPTO_OK,
            Err(error) => error.status(),
        }
    })
}

/// Validates a proof envelope without verifying it.
#[unsafe(no_mangle)]
pub extern "C" fn rustcrypto_zakura_proof_validate(proof: *const u8, proof_len: usize) -> c_int {
    guard(|| {
        let proof = match read_input(proof, proof_len, MAX_PROOF_BLOB_LEN) {
            Ok(value) => value,
            Err(status) => return status,
        };
        match registry::validate_proof(proof) {
            Ok(()) => RUSTCRYPTO_OK,
            Err(error) => error.status(),
        }
    })
}

/// Validates a public-instances envelope.
#[unsafe(no_mangle)]
pub extern "C" fn rustcrypto_zakura_instances_validate(
    instances: *const u8,
    instances_len: usize,
) -> c_int {
    guard(|| {
        let instances = match read_input(instances, instances_len, MAX_INSTANCE_BLOB_LEN) {
            Ok(value) => value,
            Err(status) => return status,
        };
        match registry::validate_instances(instances) {
            Ok(()) => RUSTCRYPTO_OK,
            Err(error) => error.status(),
        }
    })
}

/// Encodes canonical instances for a built-in circuit.
///
/// `values` is a packed array of `instance_value_count` 32-byte big-endian
/// field elements.
#[unsafe(no_mangle)]
pub extern "C" fn rustcrypto_zakura_encode_instances(
    circuit_id: u32,
    circuit_version: u32,
    k: u32,
    values: *const u8,
    values_len: usize,
    out: *mut u8,
    out_cap: usize,
    out_len: *mut usize,
) -> c_int {
    guard(|| {
        let Some(profile) = profile_for(circuit_id) else {
            return super::ZakuraError::UnknownCircuit.status();
        };
        let expected = profile.instance_value_count();
        let expected_bytes = match expected.checked_mul(FIELD_LEN) {
            Some(bytes) => bytes,
            None => return RUSTCRYPTO_ERR_INVALID_LENGTH,
        };
        if values_len != expected_bytes {
            return RUSTCRYPTO_ERR_INVALID_WITNESS;
        }
        let values_bytes = match read_input(values, values_len, MAX_INSTANCE_VALUES_BLOB_LEN) {
            Ok(value) => value,
            Err(status) => return status,
        };
        let mut decoded = Vec::new();
        if decoded.try_reserve_exact(expected).is_err() {
            return RUSTCRYPTO_ERR_RESOURCE_LIMIT;
        }
        for chunk in values_bytes.chunks_exact(FIELD_LEN) {
            match decode_field(chunk) {
                Ok(value) => decoded.push(value),
                Err(error) => return error.status(),
            }
        }
        // This helper only encodes; it does not prove the relation.
        match registry::encode_builtin_instances(circuit_id, circuit_version, k, &decoded) {
            Ok(encoded) => write_output(out, out_cap, &encoded, out_len),
            Err(error) => error.status(),
        }
    })
}

/// Converts one canonical 32-byte big-endian value into the native slot
/// encoding used by the Nim wrapper (currently the same bytes).
#[unsafe(no_mangle)]
pub extern "C" fn rustcrypto_zakura_field_reencode(
    input: *const u8,
    input_len: usize,
    out: *mut u8,
    out_cap: usize,
) -> c_int {
    guard(|| {
        if input_len != FIELD_LEN || out_cap < FIELD_LEN {
            return RUSTCRYPTO_ERR_INVALID_LENGTH;
        }
        let input = match read_input(input, input_len, FIELD_LEN) {
            Ok(value) => value,
            Err(status) => return status,
        };
        match decode_field(input) {
            Ok(value) => {
                if out.is_null() {
                    return RUSTCRYPTO_ERR_NULL_OUTPUT;
                }
                let canonical = encode_field(value);
                unsafe {
                    core::ptr::copy_nonoverlapping(canonical.as_ptr(), out, FIELD_LEN);
                }
                RUSTCRYPTO_OK
            }
            Err(error) => error.status(),
        }
    })
}

/// Returns the field element encoding length.
#[unsafe(no_mangle)]
pub extern "C" fn rustcrypto_zakura_field_len() -> u32 {
    FIELD_LEN as u32
}

/// Returns the digest length.
#[unsafe(no_mangle)]
pub extern "C" fn rustcrypto_zakura_digest_len() -> u32 {
    DIGEST_LEN as u32
}

/// Computes the cubic profile output `x^3 + x + 5` for statement building.
#[unsafe(no_mangle)]
pub extern "C" fn rustcrypto_zakura_cubic_output(
    input: *const u8,
    input_len: usize,
    out: *mut u8,
) -> c_int {
    guard(|| {
        if input_len != FIELD_LEN {
            return RUSTCRYPTO_ERR_INVALID_LENGTH;
        }
        let input = match read_input(input, input_len, FIELD_LEN) {
            Ok(value) => value,
            Err(status) => return status,
        };
        let x = match decode_field(input) {
            Ok(value) => value,
            Err(error) => return error.status(),
        };
        if out.is_null() {
            return RUSTCRYPTO_ERR_NULL_OUTPUT;
        }
        let encoded = encode_field(super::circuits::cubic_output(x));
        unsafe {
            core::ptr::copy_nonoverlapping(encoded.as_ptr(), out, FIELD_LEN);
        }
        RUSTCRYPTO_OK
    })
}

/// Computes the upstream Pasta Poseidon digest for statement building.
#[unsafe(no_mangle)]
pub extern "C" fn rustcrypto_zakura_poseidon_preimage_digest(
    input: *const u8,
    input_len: usize,
    out: *mut u8,
) -> c_int {
    guard(|| {
        if input_len != 2 * FIELD_LEN {
            return RUSTCRYPTO_ERR_INVALID_LENGTH;
        }
        let input = match read_input(input, input_len, 2 * FIELD_LEN) {
            Ok(value) => value,
            Err(status) => return status,
        };
        let first = match decode_field(&input[..FIELD_LEN]) {
            Ok(value) => value,
            Err(error) => return error.status(),
        };
        let second = match decode_field(&input[FIELD_LEN..]) {
            Ok(value) => value,
            Err(error) => return error.status(),
        };
        if out.is_null() {
            return RUSTCRYPTO_ERR_NULL_OUTPUT;
        }
        let encoded = encode_field(super::circuits::poseidon_preimage_digest([first, second]));
        unsafe {
            core::ptr::copy_nonoverlapping(encoded.as_ptr(), out, FIELD_LEN);
        }
        RUSTCRYPTO_OK
    })
}

/// Computes the native depth-32 Poseidon Merkle root for statement building.
#[unsafe(no_mangle)]
pub extern "C" fn rustcrypto_zakura_merkle_root(
    leaf: *const u8,
    leaf_len: usize,
    siblings: *const u8,
    siblings_len: usize,
    directions: *const u8,
    directions_len: usize,
    out: *mut u8,
) -> c_int {
    guard(|| {
        use super::circuits::MERKLE_DEPTH;
        if leaf_len != FIELD_LEN
            || siblings_len != MERKLE_DEPTH * FIELD_LEN
            || directions_len != MERKLE_DEPTH
        {
            return RUSTCRYPTO_ERR_INVALID_LENGTH;
        }
        let leaf = match read_input(leaf, leaf_len, FIELD_LEN) {
            Ok(value) => value,
            Err(status) => return status,
        };
        let siblings = match read_input(siblings, siblings_len, MERKLE_DEPTH * FIELD_LEN) {
            Ok(value) => value,
            Err(status) => return status,
        };
        let directions = match read_input(directions, directions_len, MERKLE_DEPTH) {
            Ok(value) => value,
            Err(status) => return status,
        };
        let leaf = match decode_field(leaf) {
            Ok(value) => value,
            Err(error) => return error.status(),
        };
        let mut sibling_values = [Fp::ZERO; MERKLE_DEPTH];
        for (index, value) in sibling_values.iter_mut().enumerate() {
            let start = index * FIELD_LEN;
            *value = match decode_field(&siblings[start..start + FIELD_LEN]) {
                Ok(value) => value,
                Err(error) => return error.status(),
            };
        }
        let mut direction_values = [false; MERKLE_DEPTH];
        for (index, value) in direction_values.iter_mut().enumerate() {
            *value = match directions[index] {
                0 => false,
                1 => true,
                _ => return RUSTCRYPTO_ERR_INVALID_WITNESS,
            };
        }
        if out.is_null() {
            return RUSTCRYPTO_ERR_NULL_OUTPUT;
        }
        let root = super::circuits::merkle_root(leaf, &sibling_values, &direction_values);
        let encoded = encode_field(root);
        unsafe {
            core::ptr::copy_nonoverlapping(encoded.as_ptr(), out, FIELD_LEN);
        }
        RUSTCRYPTO_OK
    })
}

/// Encodes a little-endian `u128` as the canonical public `Fp` encoding.
#[unsafe(no_mangle)]
pub extern "C" fn rustcrypto_zakura_u128_to_field(
    input: *const u8,
    input_len: usize,
    out: *mut u8,
) -> c_int {
    guard(|| {
        if input_len != 16 {
            return RUSTCRYPTO_ERR_INVALID_LENGTH;
        }
        let input = match read_input(input, input_len, 16) {
            Ok(value) => value,
            Err(status) => return status,
        };
        let mut bytes = [0u8; 16];
        bytes.copy_from_slice(input);
        if out.is_null() {
            return RUSTCRYPTO_ERR_NULL_OUTPUT;
        }
        let encoded = encode_field(Fp::from_u128(u128::from_le_bytes(bytes)));
        unsafe {
            core::ptr::copy_nonoverlapping(encoded.as_ptr(), out, FIELD_LEN);
        }
        RUSTCRYPTO_OK
    })
}

/// Computes a note commitment for statement building.
#[unsafe(no_mangle)]
pub extern "C" fn rustcrypto_zakura_note_commitment(
    domain: *const u8,
    domain_len: usize,
    amount: u64,
    owner: *const u8,
    owner_len: usize,
    randomness: *const u8,
    randomness_len: usize,
    out: *mut u8,
) -> c_int {
    guard(|| {
        if domain_len != FIELD_LEN || owner_len != FIELD_LEN || randomness_len != FIELD_LEN {
            return RUSTCRYPTO_ERR_INVALID_LENGTH;
        }
        let domain = match read_input(domain, domain_len, FIELD_LEN) {
            Ok(value) => value,
            Err(status) => return status,
        };
        let owner = match read_input(owner, owner_len, FIELD_LEN) {
            Ok(value) => value,
            Err(status) => return status,
        };
        let randomness = match read_input(randomness, randomness_len, FIELD_LEN) {
            Ok(value) => value,
            Err(status) => return status,
        };
        let domain = match decode_field(domain) {
            Ok(value) => value,
            Err(error) => return error.status(),
        };
        let owner = match decode_field(owner) {
            Ok(value) => value,
            Err(error) => return error.status(),
        };
        let randomness = match decode_field(randomness) {
            Ok(value) => value,
            Err(error) => return error.status(),
        };
        if out.is_null() {
            return RUSTCRYPTO_ERR_NULL_OUTPUT;
        }
        let commitment =
            super::gadget_circuits::native_note_commitment(domain, amount, owner, randomness);
        let encoded = encode_field(commitment);
        unsafe {
            core::ptr::copy_nonoverlapping(encoded.as_ptr(), out, FIELD_LEN);
        }
        RUSTCRYPTO_OK
    })
}

/// Computes a domain-separated nullifier for statement building.
#[unsafe(no_mangle)]
pub extern "C" fn rustcrypto_zakura_nullifier(
    domain: *const u8,
    domain_len: usize,
    commitment: *const u8,
    commitment_len: usize,
    owner_secret: *const u8,
    owner_secret_len: usize,
    out: *mut u8,
) -> c_int {
    guard(|| {
        if domain_len != FIELD_LEN || commitment_len != FIELD_LEN || owner_secret_len != FIELD_LEN {
            return RUSTCRYPTO_ERR_INVALID_LENGTH;
        }
        let domain = match read_input(domain, domain_len, FIELD_LEN) {
            Ok(value) => value,
            Err(status) => return status,
        };
        let commitment = match read_input(commitment, commitment_len, FIELD_LEN) {
            Ok(value) => value,
            Err(status) => return status,
        };
        let owner_secret = match read_input(owner_secret, owner_secret_len, FIELD_LEN) {
            Ok(value) => value,
            Err(status) => return status,
        };
        let domain = match decode_field(domain) {
            Ok(value) => value,
            Err(error) => return error.status(),
        };
        let commitment = match decode_field(commitment) {
            Ok(value) => value,
            Err(error) => return error.status(),
        };
        let owner_secret = match decode_field(owner_secret) {
            Ok(value) => value,
            Err(error) => return error.status(),
        };
        if out.is_null() {
            return RUSTCRYPTO_ERR_NULL_OUTPUT;
        }
        let nullifier = super::gadget_circuits::native_nullifier(domain, commitment, owner_secret);
        let encoded = encode_field(nullifier);
        unsafe {
            core::ptr::copy_nonoverlapping(encoded.as_ptr(), out, FIELD_LEN);
        }
        RUSTCRYPTO_OK
    })
}

/// Computes an arbitrary-depth Merkle root with canonical zero padding.
#[unsafe(no_mangle)]
pub extern "C" fn rustcrypto_zakura_arbitrary_merkle_root(
    leaf: *const u8,
    leaf_len: usize,
    siblings: *const u8,
    siblings_len: usize,
    directions: *const u8,
    directions_len: usize,
    depth: u32,
    out: *mut u8,
) -> c_int {
    guard(|| {
        use super::gadget_circuits::ARBITRARY_DEPTH_MERKLE_MAX_DEPTH as MAX_DEPTH;
        let depth = match usize::try_from(depth) {
            Ok(depth) if depth > 0 && depth <= MAX_DEPTH => depth,
            _ => return RUSTCRYPTO_ERR_INVALID_LENGTH,
        };
        if leaf_len != FIELD_LEN
            || siblings_len != MAX_DEPTH * FIELD_LEN
            || directions_len != MAX_DEPTH
        {
            return RUSTCRYPTO_ERR_INVALID_LENGTH;
        }
        let leaf = match read_input(leaf, leaf_len, FIELD_LEN) {
            Ok(value) => value,
            Err(status) => return status,
        };
        let siblings = match read_input(siblings, siblings_len, MAX_DEPTH * FIELD_LEN) {
            Ok(value) => value,
            Err(status) => return status,
        };
        let directions = match read_input(directions, directions_len, MAX_DEPTH) {
            Ok(value) => value,
            Err(status) => return status,
        };
        let leaf = match decode_field(leaf) {
            Ok(value) => value,
            Err(error) => return error.status(),
        };
        let mut sibling_values = [Fp::ZERO; MAX_DEPTH];
        for (index, value) in sibling_values.iter_mut().enumerate() {
            let start = index * FIELD_LEN;
            *value = match decode_field(&siblings[start..start + FIELD_LEN]) {
                Ok(value) => value,
                Err(error) => return error.status(),
            };
        }
        let mut direction_values = [false; MAX_DEPTH];
        for (index, value) in direction_values.iter_mut().enumerate() {
            *value = match directions[index] {
                0 => false,
                1 => true,
                _ => return RUSTCRYPTO_ERR_INVALID_WITNESS,
            };
        }
        if out.is_null() {
            return RUSTCRYPTO_ERR_NULL_OUTPUT;
        }
        let root = super::gadget_circuits::native_arbitrary_merkle_root(
            leaf,
            &sibling_values,
            &direction_values,
            depth,
        );
        let encoded = encode_field(root);
        unsafe {
            core::ptr::copy_nonoverlapping(encoded.as_ptr(), out, FIELD_LEN);
        }
        RUSTCRYPTO_OK
    })
}

/// Encodes a `u64` amount as the canonical public `Fp` encoding.
#[unsafe(no_mangle)]
pub extern "C" fn rustcrypto_zakura_u64_to_field(value: u64, out: *mut u8) -> c_int {
    guard(|| {
        if out.is_null() {
            return RUSTCRYPTO_ERR_NULL_OUTPUT;
        }
        let encoded = encode_field(Fp::from(value));
        unsafe {
            core::ptr::copy_nonoverlapping(encoded.as_ptr(), out, FIELD_LEN);
        }
        RUSTCRYPTO_OK
    })
}

/// Decodes a canonical 32-byte big-endian field element into a `u64` if it
/// fits.  Used by application statement builders, not by the circuit.
#[unsafe(no_mangle)]
pub extern "C" fn rustcrypto_zakura_field_to_u64(
    input: *const u8,
    input_len: usize,
    out: *mut u64,
) -> c_int {
    guard(|| {
        if input_len != FIELD_LEN {
            return RUSTCRYPTO_ERR_INVALID_LENGTH;
        }
        let input = match read_input(input, input_len, FIELD_LEN) {
            Ok(value) => value,
            Err(status) => return status,
        };
        let value = match decode_field(input) {
            Ok(value) => value,
            Err(error) => return error.status(),
        };
        let repr = value.to_repr();
        let mut bytes = [0u8; 32];
        bytes.copy_from_slice(repr.as_ref());
        if bytes[8..].iter().any(|byte| *byte != 0) {
            return super::ZakuraError::InvalidFieldElement.status();
        }
        if out.is_null() {
            return RUSTCRYPTO_ERR_NULL_OUTPUT;
        }
        let mut low = [0u8; 8];
        low.copy_from_slice(&bytes[..8]);
        unsafe {
            out.write(u64::from_le_bytes(low));
        }
        RUSTCRYPTO_OK
    })
}

/// Returns `1` if the proof verifies, `0` if not, and a negative status for
/// malformed input.  Intended for JS/wasm adapters and simple probes.
#[unsafe(no_mangle)]
pub extern "C" fn rustcrypto_zakura_verify_bool(
    handle: u64,
    proof: *const u8,
    proof_len: usize,
    instances: *const u8,
    instances_len: usize,
) -> c_int {
    let status = rustcrypto_zakura_verify(handle, proof, proof_len, instances, instances_len);
    if status == RUSTCRYPTO_OK {
        1
    } else if status == RUSTCRYPTO_ERR_VERIFICATION_FAILED {
        0
    } else {
        -status.abs().max(1)
    }
}

/// Maps a raw error status to a stable textual category (for diagnostics).
#[unsafe(no_mangle)]
pub extern "C" fn rustcrypto_zakura_status_name(status: c_int) -> *const u8 {
    let name: &'static [u8] = match status {
        RUSTCRYPTO_OK => b"ok\0",
        RUSTCRYPTO_ERR_VERIFICATION_FAILED => b"verification-failed\0",
        RUSTCRYPTO_ERR_INVALID_LENGTH => b"invalid-length\0",
        RUSTCRYPTO_ERR_INVALID_WITNESS => b"invalid-witness\0",
        _ => b"error\0",
    };
    name.as_ptr()
}

// Keep the error type referenced for documentation links even when a
// verifier-only build trims code paths.
#[allow(dead_code)]
fn _error_type_is_public(error: ZakuraError) -> c_int {
    error.status()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::zakura::circuits::cubic_output;
    use crate::zakura::codec::encode_field;
    use crate::zakura::profile::CIRCUIT_CUBIC;
    use halo2_proofs::pasta::Fp;

    fn encode_instance_values(circuit_id: u32, version: u32, k: u32, values: &[Fp]) -> Vec<u8> {
        let packed: Vec<u8> = values.iter().flat_map(|v| encode_field(*v)).collect();
        let mut len = 0usize;
        let first = rustcrypto_zakura_encode_instances(
            circuit_id,
            version,
            k,
            packed.as_ptr(),
            packed.len(),
            core::ptr::null_mut(),
            0,
            &mut len,
        );
        assert_eq!(first, RUSTCRYPTO_ERR_NULL_OUTPUT);
        let mut out = vec![0u8; len];
        let status = rustcrypto_zakura_encode_instances(
            circuit_id,
            version,
            k,
            packed.as_ptr(),
            packed.len(),
            out.as_mut_ptr(),
            out.len(),
            &mut len,
        );
        assert_eq!(status, RUSTCRYPTO_OK);
        out.truncate(len);
        out
    }

    fn prove_to_vec(handle: u64, witness: &[u8], instances: &[u8]) -> Vec<u8> {
        let mut len = 0usize;
        let first = rustcrypto_zakura_prove(
            handle,
            witness.as_ptr(),
            witness.len(),
            instances.as_ptr(),
            instances.len(),
            core::ptr::null_mut(),
            0,
            &mut len,
        );
        assert_eq!(first, RUSTCRYPTO_ERR_NULL_OUTPUT);
        let mut out = vec![0u8; len];
        let status = rustcrypto_zakura_prove(
            handle,
            witness.as_ptr(),
            witness.len(),
            instances.as_ptr(),
            instances.len(),
            out.as_mut_ptr(),
            out.len(),
            &mut len,
        );
        assert_eq!(status, RUSTCRYPTO_OK);
        out.truncate(len);
        out
    }

    #[cfg(not(feature = "zakura-verify-only"))]
    #[test]
    fn c_abi_cubic_roundtrip_and_negative_paths() {
        let mut info = ZakuraProfileInfo {
            profile_id: 0,
            codec_version: 0,
            min_k: 0,
            max_k: 0,
            max_witness_len: 0,
            max_proof_len: 0,
            capabilities: 0,
        };
        assert_eq!(rustcrypto_zakura_profile_info(&mut info), RUSTCRYPTO_OK);
        assert_eq!(info.profile_id, PROFILE_VESTA_IPA);
        assert_eq!(info.codec_version, super::super::CODEC_VERSION);

        let mut circuit = ZakuraCircuitInfo {
            circuit_id: 0,
            circuit_version: 0,
            min_k: 0,
            max_k: 0,
            witness_len: 0,
            instance_columns: 0,
            instance_values: 0,
        };
        assert_eq!(
            rustcrypto_zakura_circuit_info(CIRCUIT_CUBIC, &mut circuit),
            RUSTCRYPTO_OK
        );
        assert_eq!(circuit.instance_values, 1);

        let mut handle = 0u64;
        assert_eq!(
            rustcrypto_zakura_prepare(CIRCUIT_CUBIC, 1, 8, &mut handle),
            RUSTCRYPTO_OK
        );
        assert_ne!(handle, 0);

        let x = Fp::from(3);
        let out = cubic_output(x);
        let instances = encode_instance_values(CIRCUIT_CUBIC, 1, 8, &[out]);
        let witness = encode_field(x);
        let proof = prove_to_vec(handle, &witness, &instances);

        assert_eq!(
            rustcrypto_zakura_verify(
                handle,
                proof.as_ptr(),
                proof.len(),
                instances.as_ptr(),
                instances.len()
            ),
            RUSTCRYPTO_OK
        );
        let mut bad = proof.clone();
        let last = bad.len() - 1;
        bad[last] ^= 1;
        assert_eq!(
            rustcrypto_zakura_verify(
                handle,
                bad.as_ptr(),
                bad.len(),
                instances.as_ptr(),
                instances.len()
            ),
            RUSTCRYPTO_ERR_VERIFICATION_FAILED
        );

        let wrong_instances =
            encode_instance_values(CIRCUIT_CUBIC, 1, 8, &[cubic_output(Fp::from(4))]);
        assert_eq!(
            rustcrypto_zakura_verify(
                handle,
                proof.as_ptr(),
                proof.len(),
                wrong_instances.as_ptr(),
                wrong_instances.len()
            ),
            RUSTCRYPTO_ERR_VERIFICATION_FAILED
        );

        let mut digest = [0u8; DIGEST_LEN];
        let mut digest_len = 0usize;
        assert_eq!(
            rustcrypto_zakura_handle_digest(
                handle,
                1,
                digest.as_mut_ptr(),
                digest.len(),
                &mut digest_len
            ),
            RUSTCRYPTO_OK
        );
        assert_eq!(digest_len, DIGEST_LEN);
        assert_eq!(
            rustcrypto_zakura_vk_validate_pinned(handle, digest.as_ptr(), digest.len()),
            RUSTCRYPTO_OK
        );
        assert_eq!(
            rustcrypto_zakura_verify_pinned(
                handle,
                digest.as_ptr(),
                digest.len(),
                proof.as_ptr(),
                proof.len(),
                instances.as_ptr(),
                instances.len()
            ),
            RUSTCRYPTO_OK
        );

        assert_eq!(rustcrypto_zakura_release(handle), RUSTCRYPTO_OK);
        assert_eq!(
            rustcrypto_zakura_verify(
                handle,
                proof.as_ptr(),
                proof.len(),
                instances.as_ptr(),
                instances.len()
            ),
            crate::RUSTCRYPTO_ERR_INVALID_PARAMETER
        );
    }

    #[cfg(feature = "zakura-verify-only")]
    #[test]
    fn verify_only_capabilities_and_prove_rejection() {
        assert_eq!(crate::RUSTCRYPTO_ERR_UNSUPPORTED_PROFILE, 27);
        let mut info = ZakuraProfileInfo {
            profile_id: 0,
            codec_version: 0,
            min_k: 0,
            max_k: 0,
            max_witness_len: 0,
            max_proof_len: 0,
            capabilities: 0,
        };
        assert_eq!(rustcrypto_zakura_profile_info(&mut info), RUSTCRYPTO_OK);
        assert_eq!(info.capabilities & ZAKURA_CAP_PROVE, 0);
        assert_eq!(
            info.capabilities
                & (ZAKURA_CAP_PREPARE
                    | ZAKURA_CAP_VERIFY
                    | ZAKURA_CAP_VERIFY_PINNED
                    | ZAKURA_CAP_PARAMS_ARTIFACT),
            ZAKURA_CAP_PREPARE
                | ZAKURA_CAP_VERIFY
                | ZAKURA_CAP_VERIFY_PINNED
                | ZAKURA_CAP_PARAMS_ARTIFACT
        );

        let mut handle = 0u64;
        assert_eq!(
            rustcrypto_zakura_prepare(CIRCUIT_CUBIC, 1, 8, &mut handle),
            RUSTCRYPTO_OK
        );
        let x = Fp::from(3);
        let instances = encode_instance_values(CIRCUIT_CUBIC, 1, 8, &[cubic_output(x)]);
        let witness = encode_field(x);
        let sentinel_len = 0x5A5A_5A5Ausize;
        let mut out = [0xA5u8; 64];
        let mut len = sentinel_len;
        assert_eq!(
            rustcrypto_zakura_prove(
                handle,
                witness.as_ptr(),
                witness.len(),
                instances.as_ptr(),
                instances.len(),
                out.as_mut_ptr(),
                out.len(),
                &mut len,
            ),
            crate::RUSTCRYPTO_ERR_UNSUPPORTED_PROFILE
        );
        assert_eq!(len, sentinel_len);
        assert!(out.iter().all(|byte| *byte == 0xA5));
        assert_eq!(rustcrypto_zakura_release(handle), RUSTCRYPTO_OK);
    }

    #[cfg(feature = "zakura-verify-only")]
    #[test]
    fn verify_only_fixture_verify_and_prove_contract() {
        use crate::zakura::profile::CIRCUIT_U128_CONSERVATION;

        fn parse_digest(text: &str) -> [u8; DIGEST_LEN] {
            let text = text.trim();
            assert_eq!(text.len(), DIGEST_LEN * 2);
            let mut out = [0u8; DIGEST_LEN];
            for (index, byte) in out.iter_mut().enumerate() {
                *byte = u8::from_str_radix(&text[2 * index..2 * index + 2], 16)
                    .expect("fixture hex digit");
            }
            out
        }

        const PROOF: &[u8] =
            include_bytes!("../../../tests/fixtures/zakura/u128_conservation.proof");
        const INSTANCES: &[u8] =
            include_bytes!("../../../tests/fixtures/zakura/u128_conservation.instances");
        let vk_digest = parse_digest(include_str!(
            "../../../tests/fixtures/zakura/u128_conservation.vk_digest"
        ));
        let params_digest = parse_digest(include_str!(
            "../../../tests/fixtures/zakura/u128_conservation.params_digest"
        ));

        let mut handle = 0u64;
        assert_eq!(
            rustcrypto_zakura_prepare(CIRCUIT_U128_CONSERVATION, 1, 11, &mut handle),
            RUSTCRYPTO_OK
        );

        let mut digest = [0u8; DIGEST_LEN];
        let mut digest_len = 0usize;
        assert_eq!(
            rustcrypto_zakura_handle_digest(
                handle,
                0,
                digest.as_mut_ptr(),
                digest.len(),
                &mut digest_len,
            ),
            RUSTCRYPTO_OK
        );
        assert_eq!(digest_len, DIGEST_LEN);
        assert_eq!(digest, params_digest);
        assert_eq!(
            rustcrypto_zakura_handle_digest(
                handle,
                1,
                digest.as_mut_ptr(),
                digest.len(),
                &mut digest_len,
            ),
            RUSTCRYPTO_OK
        );
        assert_eq!(digest_len, DIGEST_LEN);
        assert_eq!(digest, vk_digest);

        assert_eq!(
            rustcrypto_zakura_vk_validate_pinned(
                handle,
                vk_digest.as_ptr(),
                vk_digest.len(),
            ),
            RUSTCRYPTO_OK
        );
        assert_eq!(
            rustcrypto_zakura_verify(
                handle,
                PROOF.as_ptr(),
                PROOF.len(),
                INSTANCES.as_ptr(),
                INSTANCES.len(),
            ),
            RUSTCRYPTO_OK
        );
        assert_eq!(
            rustcrypto_zakura_verify_pinned(
                handle,
                vk_digest.as_ptr(),
                vk_digest.len(),
                PROOF.as_ptr(),
                PROOF.len(),
                INSTANCES.as_ptr(),
                INSTANCES.len(),
            ),
            RUSTCRYPTO_OK
        );

        let mut circuit = ZakuraCircuitInfo {
            circuit_id: 0,
            circuit_version: 0,
            min_k: 0,
            max_k: 0,
            witness_len: 0,
            instance_columns: 0,
            instance_values: 0,
        };
        assert_eq!(
            rustcrypto_zakura_circuit_info(CIRCUIT_U128_CONSERVATION, &mut circuit),
            RUSTCRYPTO_OK
        );
        let witness = vec![0u8; circuit.witness_len as usize];
        let sentinel_len = 0x5A5A_5A5Ausize;
        let mut output = [0xA5u8; 64];
        let mut out_len = sentinel_len;
        assert_eq!(
            rustcrypto_zakura_prove(
                handle,
                witness.as_ptr(),
                witness.len(),
                INSTANCES.as_ptr(),
                INSTANCES.len(),
                output.as_mut_ptr(),
                output.len(),
                &mut out_len,
            ),
            crate::RUSTCRYPTO_ERR_UNSUPPORTED_PROFILE
        );
        assert_eq!(out_len, sentinel_len);
        assert!(output.iter().all(|byte| *byte == 0xA5));
        assert_eq!(rustcrypto_zakura_release(handle), RUSTCRYPTO_OK);
    }

    #[test]
    fn unsupported_circuit_and_bad_arguments_are_rejected() {
        let mut handle = 0u64;
        assert_eq!(
            rustcrypto_zakura_prepare(0x1_0000, 1, 8, &mut handle),
            crate::RUSTCRYPTO_ERR_UNSUPPORTED_PROFILE
        );
        assert_eq!(
            rustcrypto_zakura_prepare(CIRCUIT_CUBIC, 2, 8, &mut handle),
            crate::RUSTCRYPTO_ERR_VERSION_MISMATCH
        );
        assert_eq!(
            rustcrypto_zakura_prepare(CIRCUIT_CUBIC, 1, 7, &mut handle),
            crate::RUSTCRYPTO_ERR_INVALID_PARAMETER
        );
        assert_eq!(
            rustcrypto_zakura_prepare(CIRCUIT_CUBIC, 1, 8, core::ptr::null_mut()),
            RUSTCRYPTO_ERR_NULL_OUTPUT
        );
        assert_eq!(
            rustcrypto_zakura_verify(1, core::ptr::null(), 1, core::ptr::null(), 0),
            RUSTCRYPTO_ERR_NULL_INPUT_WITH_DATA
        );
    }

    #[test]
    fn params_artifact_c_abi_roundtrip_and_negative_paths() {
        let mut info = ZakuraProfileInfo {
            profile_id: 0,
            codec_version: 0,
            min_k: 0,
            max_k: 0,
            max_witness_len: 0,
            max_proof_len: 0,
            capabilities: 0,
        };
        assert_eq!(rustcrypto_zakura_profile_info(&mut info), RUSTCRYPTO_OK);
        assert_ne!(info.capabilities & ZAKURA_CAP_PARAMS_ARTIFACT, 0);
        assert_eq!(info.capabilities & ZAKURA_CAP_KEY_ARTIFACTS, 0);

        let mut len = 0usize;
        assert_eq!(
            rustcrypto_zakura_params_artifact(8, core::ptr::null_mut(), 0, &mut len),
            RUSTCRYPTO_ERR_NULL_OUTPUT
        );
        assert!(len > super::super::profile::PARAMS_ARTIFACT_HEADER_LEN);
        let mut artifact = vec![0u8; len];
        let mut written = 0usize;
        assert_eq!(
            rustcrypto_zakura_params_artifact(8, artifact.as_mut_ptr(), artifact.len(), &mut written),
            RUSTCRYPTO_OK
        );
        assert_eq!(written, len);
        artifact.truncate(written);

        let mut short = vec![0u8; len - 1];
        let mut short_len = 0usize;
        assert_eq!(
            rustcrypto_zakura_params_artifact(
                8,
                short.as_mut_ptr(),
                short.len(),
                &mut short_len
            ),
            RUSTCRYPTO_ERR_OUTPUT_TOO_SHORT
        );
        assert_eq!(short_len, len);
        assert_eq!(
            rustcrypto_zakura_params_artifact(
                7,
                artifact.as_mut_ptr(),
                artifact.len(),
                &mut written
            ),
            crate::RUSTCRYPTO_ERR_INVALID_PARAMETER
        );

        let mut digest = [0u8; DIGEST_LEN];
        let mut digest_len = 0usize;
        assert_eq!(
            rustcrypto_zakura_params_artifact_validate(
                artifact.as_ptr(),
                artifact.len(),
                core::ptr::null_mut(),
                0,
                &mut digest_len
            ),
            RUSTCRYPTO_ERR_NULL_OUTPUT
        );
        assert_eq!(digest_len, DIGEST_LEN);
        assert_eq!(
            rustcrypto_zakura_params_artifact_validate(
                artifact.as_ptr(),
                artifact.len(),
                digest.as_mut_ptr(),
                digest.len(),
                &mut digest_len
            ),
            RUSTCRYPTO_OK
        );
        assert_eq!(digest_len, DIGEST_LEN);
        assert_eq!(digest, registry::params_digest(8).unwrap());

        let mut tiny = [0u8; DIGEST_LEN - 1];
        assert_eq!(
            rustcrypto_zakura_params_artifact_validate(
                artifact.as_ptr(),
                artifact.len(),
                tiny.as_mut_ptr(),
                tiny.len(),
                &mut digest_len
            ),
            RUSTCRYPTO_ERR_OUTPUT_TOO_SHORT
        );
        assert_eq!(
            rustcrypto_zakura_params_artifact_validate(
                core::ptr::null(),
                1,
                core::ptr::null_mut(),
                0,
                &mut digest_len
            ),
            RUSTCRYPTO_ERR_NULL_INPUT_WITH_DATA
        );
        assert_eq!(
            rustcrypto_zakura_params_artifact_validate(
                core::ptr::null(),
                MAX_PARAMS_ARTIFACT_LEN + 1,
                core::ptr::null_mut(),
                0,
                &mut digest_len
            ),
            RUSTCRYPTO_ERR_INVALID_LENGTH
        );

        let mut bad = artifact.clone();
        bad[0] ^= 1;
        assert_eq!(
            rustcrypto_zakura_params_artifact_validate(
                bad.as_ptr(),
                bad.len(),
                digest.as_mut_ptr(),
                digest.len(),
                &mut digest_len
            ),
            crate::RUSTCRYPTO_ERR_INVALID_CIRCUIT_DATA
        );
        let mut bad_k = artifact.clone();
        bad_k[24..28].copy_from_slice(&7u32.to_be_bytes());
        assert_eq!(
            rustcrypto_zakura_params_artifact_validate(
                bad_k.as_ptr(),
                bad_k.len(),
                digest.as_mut_ptr(),
                digest.len(),
                &mut digest_len
            ),
            crate::RUSTCRYPTO_ERR_INVALID_PARAMETER
        );

        assert_eq!(
            rustcrypto_zakura_params_artifact_load(
                artifact.as_ptr(),
                artifact.len(),
                digest.as_ptr(),
                digest.len()
            ),
            RUSTCRYPTO_OK
        );
        let mut wrong = digest;
        wrong[0] ^= 1;
        assert_eq!(
            rustcrypto_zakura_params_artifact_load(
                artifact.as_ptr(),
                artifact.len(),
                wrong.as_ptr(),
                wrong.len()
            ),
            crate::RUSTCRYPTO_ERR_INVALID_PARAMETER
        );
        assert_eq!(
            rustcrypto_zakura_params_artifact_load(
                artifact.as_ptr(),
                artifact.len(),
                digest.as_ptr(),
                digest.len() - 1
            ),
            RUSTCRYPTO_ERR_INVALID_LENGTH
        );
        assert_eq!(
            rustcrypto_zakura_params_artifact_load(
                artifact.as_ptr(),
                artifact.len(),
                core::ptr::null(),
                digest.len()
            ),
            RUSTCRYPTO_ERR_NULL_INPUT_WITH_DATA
        );
        assert_eq!(
            rustcrypto_zakura_params_artifact_load(
                core::ptr::null(),
                1,
                digest.as_ptr(),
                digest.len()
            ),
            RUSTCRYPTO_ERR_NULL_INPUT_WITH_DATA
        );
        assert_eq!(
            rustcrypto_zakura_params_artifact_load(
                core::ptr::null(),
                MAX_PARAMS_ARTIFACT_LEN + 1,
                digest.as_ptr(),
                digest.len()
            ),
            RUSTCRYPTO_ERR_INVALID_LENGTH
        );
    }

    #[test]
    fn params_artifact_c_abi_rejects_non_generator_artifact() {
        let canonical_digest = registry::params_digest(8).unwrap();
        let mut artifact = registry::params_artifact(8).unwrap();
        // Permute two canonical points and recompute the body SHA-256 so the
        // envelope is syntactically self-consistent but not generator output.
        let first = artifact[68..100].to_vec();
        let second = artifact[100..132].to_vec();
        artifact[68..100].copy_from_slice(&second);
        artifact[100..132].copy_from_slice(&first);
        let body_hash = {
            let body = &artifact[super::super::profile::PARAMS_ARTIFACT_HEADER_LEN..];
            super::super::codec::sha256(body)
        };
        artifact[32..64].copy_from_slice(&body_hash);
        let body = &artifact[super::super::profile::PARAMS_ARTIFACT_HEADER_LEN..];
        let mut input = Vec::new();
        input.extend_from_slice(super::super::codec::PARAMS_MAGIC);
        input.extend_from_slice(&8u32.to_be_bytes());
        input.extend_from_slice(body);
        let self_digest = super::super::codec::sha256(&input);
        assert_ne!(self_digest, canonical_digest);

        let mut out_digest = [0u8; DIGEST_LEN];
        let mut digest_len = 0usize;
        assert_eq!(
            rustcrypto_zakura_params_artifact_validate(
                artifact.as_ptr(),
                artifact.len(),
                out_digest.as_mut_ptr(),
                out_digest.len(),
                &mut digest_len,
            ),
            crate::RUSTCRYPTO_ERR_INVALID_CIRCUIT_DATA
        );
        assert_eq!(
            rustcrypto_zakura_params_artifact_load(
                artifact.as_ptr(),
                artifact.len(),
                self_digest.as_ptr(),
                self_digest.len(),
            ),
            crate::RUSTCRYPTO_ERR_INVALID_CIRCUIT_DATA
        );
        assert_eq!(
            rustcrypto_zakura_params_artifact_load(
                artifact.as_ptr(),
                artifact.len(),
                canonical_digest.as_ptr(),
                canonical_digest.len(),
            ),
            crate::RUSTCRYPTO_ERR_INVALID_CIRCUIT_DATA
        );
        // The canonical slot remains usable and unchanged.
        assert_eq!(registry::params_digest(8).unwrap(), canonical_digest);
    }

    #[test]
    fn c_abi_panic_guard_returns_panic_without_touching_output() {
        let sentinel = 0xDEAD_BEEF_CAFE_BABEu64;
        let mut handle = sentinel;
        // k=15 is not used by other unit fixtures, so this is a cold params miss.
        registry::force_params_generation_panic_once_for_test();
        assert_eq!(
            rustcrypto_zakura_prepare(CIRCUIT_CUBIC, 1, 15, &mut handle),
            crate::RUSTCRYPTO_ERR_PANIC
        );
        assert_eq!(handle, sentinel);
    }

    #[cfg(not(feature = "zakura-verify-only"))]
    #[test]
    fn c_abi_entropy_failure_returns_random_failed() {
        assert_eq!(crate::RUSTCRYPTO_ERR_RANDOM_FAILED, 19);
        let mut handle = 0u64;
        assert_eq!(
            rustcrypto_zakura_prepare(CIRCUIT_CUBIC, 1, 8, &mut handle),
            RUSTCRYPTO_OK
        );
        let x = Fp::from(3);
        let instances = encode_instance_values(CIRCUIT_CUBIC, 1, 8, &[cubic_output(x)]);
        let witness = encode_field(x);
        let sentinel_len = 0x5A5A_5A5Ausize;
        let mut output = [0xA5u8; 64];
        let mut out_len = sentinel_len;
        let failure = registry::force_rng_failure_for_test();
        assert_eq!(
            rustcrypto_zakura_prove(
                handle,
                witness.as_ptr(),
                witness.len(),
                instances.as_ptr(),
                instances.len(),
                output.as_mut_ptr(),
                output.len(),
                &mut out_len,
            ),
            crate::RUSTCRYPTO_ERR_RANDOM_FAILED
        );
        assert_eq!(out_len, sentinel_len);
        assert!(output.iter().all(|byte| *byte == 0xA5));
        drop(failure);

        // After the fault is cleared the normal prover path recovers without
        // any fixed-seed fallback.
        let mut max_len = 0usize;
        assert_eq!(
            rustcrypto_zakura_prove(
                handle,
                witness.as_ptr(),
                witness.len(),
                instances.as_ptr(),
                instances.len(),
                core::ptr::null_mut(),
                0,
                &mut max_len,
            ),
            RUSTCRYPTO_ERR_NULL_OUTPUT
        );
        assert_eq!(max_len, MAX_PROOF_BLOB_LEN);
        let mut proof = vec![0u8; max_len];
        let mut proof_len = 0usize;
        assert_eq!(
            rustcrypto_zakura_prove(
                handle,
                witness.as_ptr(),
                witness.len(),
                instances.as_ptr(),
                instances.len(),
                proof.as_mut_ptr(),
                proof.len(),
                &mut proof_len,
            ),
            RUSTCRYPTO_OK
        );
        assert!(proof_len > 0 && proof_len <= proof.len());
        proof.truncate(proof_len);
        assert_eq!(
            rustcrypto_zakura_verify(
                handle,
                proof.as_ptr(),
                proof.len(),
                instances.as_ptr(),
                instances.len(),
            ),
            RUSTCRYPTO_OK
        );
        assert_eq!(rustcrypto_zakura_release(handle), RUSTCRYPTO_OK);
    }

    #[test]
    fn raw_ffi_resource_limit_status_contract() {
        assert_eq!(crate::RUSTCRYPTO_ERR_RESOURCE_LIMIT, 28);
        assert_eq!(
            crate::zakura::ZakuraError::ResourceLimit.status(),
            crate::RUSTCRYPTO_ERR_RESOURCE_LIMIT
        );
        // Raw artifact validation of an oversized/truncated header still maps
        // to existing statuses; admission denials use the same status mapping.
        assert_eq!(
            rustcrypto_zakura_params_artifact_validate(
                core::ptr::null(),
                0,
                core::ptr::null_mut(),
                0,
                core::ptr::null_mut(),
            ),
            crate::RUSTCRYPTO_ERR_INVALID_CIRCUIT_DATA
        );
    }
}
