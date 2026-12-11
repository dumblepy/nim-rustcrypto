//! Groth16 over BLS12-381 (experimental, opt-in canonical profile).
//!
//! # Scope and security status
//!
//! This module is an **experimental** Groth16/BLS12-381 profile. It is not a
//! production approval, not a claim that BLS12-381 satisfies a strict 128-bit
//! requirement, and not a replacement for an independent audit. The legacy
//! Groth16/BN254 API remains a separate, deprecated compatibility surface.
//!
//! This is the canonical verifier for the `RCCIRB2` revision and the
//! `RCG16B2K` proving-key envelope. Envelopes carrying the deleted revision-1
//! magic (`RCG16B1P`/`RCG16B1V`) or codec version 1 are rejected fail-closed.
//!
//! # Profile identity
//!
//! - scheme: Groth16
//! - curve: BLS12-381 (`Bls12_381`)
//! - scalar field: BLS12-381 `Fr` (canonical 32-byte big-endian)
//! - transcript: arkworks 0.5 Groth16 (upstream, unchanged)
//! - proof payload: upstream canonical compressed `A:G1(48) || B:G2(96) || C:G1(48)`
//! - profile id: [`PROFILE_ID`]
//! - codec version: [`CODEC_VERSION`]
//!
//! # Wire formats
//!
//! ## Proof envelope (`RCG16B2P`)
//!
//! ```text
//! magic              8   "RCG16B2P"
//! codec version      u32 big-endian
//! profile id         u32 big-endian
//! circuit digest     32  SHA-256 binding the exact circuit definition
//! vk digest          32  SHA-256 over the complete VK envelope
//! body length        u32 big-endian (must be 192)
//! body               192 = A G1 compressed || B G2 compressed || C G1 compressed
//! ```
//!
//! ## Verifying key envelope (`RCG16B2V`)
//!
//! ```text
//! magic              8   "RCG16B2V"
//! codec version      u32 big-endian
//! profile id         u32 big-endian
//! circuit digest     32
//! alpha_g1           48  compressed G1
//! beta_g2            96  compressed G2
//! gamma_g2           96  compressed G2
//! delta_g2           96  compressed G2
//! ic count           u32 big-endian (1..=4096)
//! ic                 ic_count * 48 compressed G1
//! ```
//!
//! The complete VK envelope is hashed with SHA-256 to produce the `vk digest`
//! carried by a proof. Verification requires the caller to supply the
//! verifying key independently (for example a build-time pin). A proof cannot
//! make its own embedded key trustworthy: this library does not maintain an
//! approved-circuit registry.
//!
//! # Encoding policy
//!
//! Points use arkworks' upstream checked compressed deserializer (canonical
//! encoding, on-curve and subgroup checked). Infinity is permitted in proof
//! points but rejected in verifying-key points. Public inputs are canonical
//! big-endian `Fr` values; non-canonical values return
//! [`crate::RUSTCRYPTO_ERR_INVALID_FIELD_ELEMENT`]. Trailing bytes, wrong
//! magic, version or profile, digest mismatches, oversized counts and
//! length overflows are rejected before any pairing work.
//!
//! The BLS12-381 compressed point encoding here is arkworks' format. It is
//! **not** the Zcash `blst` compressed encoding exposed by
//! `rustcrypto/algorithm/bls`; the two must never be mixed.

// Encode helpers are only reachable from the prover feature, but keeping them
// in this module makes the wire format single-sourced. Verify-only builds do
// not link any prover root.
#![allow(dead_code)]

use crate::groth16_bls12381_codec::{
    CIRCUIT_DIGEST_LEN, FR_LEN, G1_COMPRESSED_LEN, G2_COMPRESSED_LEN, fr_from_be, fr_to_be,
};
use crate::{
    RUSTCRYPTO_ERR_INVALID_CURVE_POINT, RUSTCRYPTO_ERR_INVALID_LENGTH,
    RUSTCRYPTO_ERR_INVALID_PROOF_FORMAT, RUSTCRYPTO_ERR_INVALID_PUBLIC_INPUT_COUNT,
    RUSTCRYPTO_ERR_INVALID_VERIFYING_KEY, RUSTCRYPTO_ERR_NULL_INPUT_WITH_DATA,
    RUSTCRYPTO_ERR_UNSUPPORTED_PROFILE, RUSTCRYPTO_ERR_VERIFICATION_FAILED,
    RUSTCRYPTO_ERR_VERSION_MISMATCH, RUSTCRYPTO_OK, aead_common,
};
use ark_bls12_381::{Bls12_381, Fr, G1Affine, G2Affine};
use ark_ec::AffineRepr;
use ark_groth16::{Groth16, Proof, VerifyingKey, prepare_verifying_key};
use ark_serialize::{CanonicalDeserialize, CanonicalSerialize};
use core::ffi::c_int;
use sha2::{Digest, Sha256};
use std::panic::{AssertUnwindSafe, catch_unwind};

pub const PROFILE_ID: u32 = 2;
pub const CODEC_VERSION: u32 = 2;
pub const PROOF_MAGIC: &[u8; 8] = b"RCG16B2P";
pub const VK_MAGIC: &[u8; 8] = b"RCG16B2V";
pub const DIGEST_LEN: usize = 32;
pub const MAX_IC_LEN: usize = 4096;
pub const MAX_PUBLIC_INPUTS: usize = MAX_IC_LEN - 1;
pub const PROOF_BODY_LEN: usize = G1_COMPRESSED_LEN + G2_COMPRESSED_LEN + G1_COMPRESSED_LEN;
pub const PROOF_HEADER_LEN: usize = 8 + 4 + 4 + DIGEST_LEN + DIGEST_LEN + 4;
pub const PROOF_LEN: usize = PROOF_HEADER_LEN + PROOF_BODY_LEN;
pub const VK_FIXED_LEN: usize =
    8 + 4 + 4 + DIGEST_LEN + G1_COMPRESSED_LEN + 3 * G2_COMPRESSED_LEN + 4;
pub const VK_MAX_LEN: usize = VK_FIXED_LEN + MAX_IC_LEN * G1_COMPRESSED_LEN;

const PROOF_BODY_LEN_U32: u32 = PROOF_BODY_LEN as u32;

fn read_u32(bytes: &[u8], offset: usize) -> Option<u32> {
    Some(u32::from_be_bytes(
        bytes.get(offset..offset + 4)?.try_into().ok()?,
    ))
}

fn parse_header<'a>(
    bytes: &'a [u8],
    magic: &[u8; 8],
    header_len: usize,
    body_len: usize,
    invalid: c_int,
) -> Result<(&'a [u8], [u8; DIGEST_LEN], [u8; DIGEST_LEN]), c_int> {
    if bytes.len() != header_len + body_len {
        return Err(invalid);
    }
    if &bytes[..8] != magic {
        return Err(invalid);
    }
    let version = read_u32(bytes, 8).ok_or(invalid)?;
    if version != CODEC_VERSION {
        return Err(RUSTCRYPTO_ERR_VERSION_MISMATCH);
    }
    let profile = read_u32(bytes, 12).ok_or(invalid)?;
    if profile != PROFILE_ID {
        return Err(RUSTCRYPTO_ERR_UNSUPPORTED_PROFILE);
    }
    let mut circuit_digest = [0u8; DIGEST_LEN];
    circuit_digest.copy_from_slice(&bytes[16..16 + DIGEST_LEN]);
    let mut vk_digest = [0u8; DIGEST_LEN];
    vk_digest.copy_from_slice(&bytes[16 + DIGEST_LEN..16 + 2 * DIGEST_LEN]);
    let declared_body = read_u32(bytes, 16 + 2 * DIGEST_LEN).ok_or(invalid)?;
    if declared_body as usize != body_len {
        return Err(invalid);
    }
    Ok((&bytes[header_len..], circuit_digest, vk_digest))
}

/// Parses a compressed G1 point with upstream checked decoding.
pub(crate) fn g1_from_compressed(bytes: &[u8], allow_infinity: bool) -> Result<G1Affine, c_int> {
    if bytes.len() != G1_COMPRESSED_LEN {
        return Err(RUSTCRYPTO_ERR_INVALID_LENGTH);
    }
    let mut reader = bytes;
    let point = G1Affine::deserialize_compressed(&mut reader)
        .map_err(|_| RUSTCRYPTO_ERR_INVALID_CURVE_POINT)?;
    if !reader.is_empty() {
        return Err(RUSTCRYPTO_ERR_INVALID_CURVE_POINT);
    }
    if !allow_infinity && point.is_zero() {
        return Err(RUSTCRYPTO_ERR_INVALID_CURVE_POINT);
    }
    Ok(point)
}

/// Parses a compressed G2 point with upstream checked decoding.
pub(crate) fn g2_from_compressed(bytes: &[u8], allow_infinity: bool) -> Result<G2Affine, c_int> {
    if bytes.len() != G2_COMPRESSED_LEN {
        return Err(RUSTCRYPTO_ERR_INVALID_LENGTH);
    }
    let mut reader = bytes;
    let point = G2Affine::deserialize_compressed(&mut reader)
        .map_err(|_| RUSTCRYPTO_ERR_INVALID_CURVE_POINT)?;
    if !reader.is_empty() {
        return Err(RUSTCRYPTO_ERR_INVALID_CURVE_POINT);
    }
    if !allow_infinity && point.is_zero() {
        return Err(RUSTCRYPTO_ERR_INVALID_CURVE_POINT);
    }
    Ok(point)
}

pub(crate) fn g1_to_compressed(point: &G1Affine) -> Result<[u8; G1_COMPRESSED_LEN], c_int> {
    let mut out = [0u8; G1_COMPRESSED_LEN];
    point
        .serialize_compressed(&mut out[..])
        .map_err(|_| RUSTCRYPTO_ERR_INVALID_CURVE_POINT)?;
    Ok(out)
}

pub(crate) fn g2_to_compressed(point: &G2Affine) -> Result<[u8; G2_COMPRESSED_LEN], c_int> {
    let mut out = [0u8; G2_COMPRESSED_LEN];
    point
        .serialize_compressed(&mut out[..])
        .map_err(|_| RUSTCRYPTO_ERR_INVALID_CURVE_POINT)?;
    Ok(out)
}

pub fn vk_digest(vk_bytes: &[u8]) -> [u8; DIGEST_LEN] {
    let mut hasher = Sha256::new();
    hasher.update(vk_bytes);
    hasher.finalize().into()
}

pub(crate) fn parse_vk(bytes: &[u8]) -> Result<VerifyingKey<Bls12_381>, c_int> {
    if bytes.len() < VK_FIXED_LEN || bytes.len() > VK_MAX_LEN {
        return Err(RUSTCRYPTO_ERR_INVALID_VERIFYING_KEY);
    }
    if &bytes[..8] != VK_MAGIC {
        return Err(RUSTCRYPTO_ERR_INVALID_VERIFYING_KEY);
    }
    if read_u32(bytes, 8) != Some(CODEC_VERSION) {
        return Err(RUSTCRYPTO_ERR_VERSION_MISMATCH);
    }
    if read_u32(bytes, 12) != Some(PROFILE_ID) {
        return Err(RUSTCRYPTO_ERR_UNSUPPORTED_PROFILE);
    }
    let ic_count =
        read_u32(bytes, VK_FIXED_LEN - 4).ok_or(RUSTCRYPTO_ERR_INVALID_VERIFYING_KEY)? as usize;
    if ic_count == 0 || ic_count > MAX_IC_LEN {
        return Err(RUSTCRYPTO_ERR_INVALID_VERIFYING_KEY);
    }
    let expected = VK_FIXED_LEN
        .checked_add(
            ic_count
                .checked_mul(G1_COMPRESSED_LEN)
                .ok_or(RUSTCRYPTO_ERR_INVALID_LENGTH)?,
        )
        .ok_or(RUSTCRYPTO_ERR_INVALID_LENGTH)?;
    if bytes.len() != expected {
        return Err(RUSTCRYPTO_ERR_INVALID_VERIFYING_KEY);
    }

    let alpha_g1 = g1_from_compressed(&bytes[48..96], false)?;
    let beta_g2 = g2_from_compressed(&bytes[96..192], false)?;
    let gamma_g2 = g2_from_compressed(&bytes[192..288], false)?;
    let delta_g2 = g2_from_compressed(&bytes[288..384], false)?;

    let mut gamma_abc_g1 = Vec::with_capacity(ic_count);
    let mut offset = VK_FIXED_LEN;
    for _ in 0..ic_count {
        gamma_abc_g1.push(g1_from_compressed(
            &bytes[offset..offset + G1_COMPRESSED_LEN],
            false,
        )?);
        offset += G1_COMPRESSED_LEN;
    }
    if offset != bytes.len() {
        return Err(RUSTCRYPTO_ERR_INVALID_VERIFYING_KEY);
    }

    Ok(VerifyingKey {
        alpha_g1,
        beta_g2,
        gamma_g2,
        delta_g2,
        gamma_abc_g1,
    })
}

pub(crate) struct ParsedProof {
    pub proof: Proof<Bls12_381>,
    pub circuit_digest: [u8; DIGEST_LEN],
    pub vk_digest: [u8; DIGEST_LEN],
}

pub(crate) fn parse_proof(bytes: &[u8]) -> Result<ParsedProof, c_int> {
    let (body, circuit_digest, vk_digest) = parse_header(
        bytes,
        PROOF_MAGIC,
        PROOF_HEADER_LEN,
        PROOF_BODY_LEN,
        RUSTCRYPTO_ERR_INVALID_PROOF_FORMAT,
    )?;
    let a = g1_from_compressed(&body[..G1_COMPRESSED_LEN], true)?;
    let b = g2_from_compressed(
        &body[G1_COMPRESSED_LEN..G1_COMPRESSED_LEN + G2_COMPRESSED_LEN],
        true,
    )?;
    let c = g1_from_compressed(&body[G1_COMPRESSED_LEN + G2_COMPRESSED_LEN..], true)?;
    Ok(ParsedProof {
        proof: Proof { a, b, c },
        circuit_digest,
        vk_digest,
    })
}

fn decode_inputs(bytes: &[u8], count: usize) -> Result<Vec<Fr>, c_int> {
    if bytes.len() != count * FR_LEN {
        return Err(RUSTCRYPTO_ERR_INVALID_LENGTH);
    }
    let mut inputs = Vec::with_capacity(count);
    for chunk in bytes.chunks_exact(FR_LEN) {
        inputs.push(fr_from_be(chunk)?);
    }
    Ok(inputs)
}

fn verify_impl(
    vk_ptr: *const u8,
    vk_len: usize,
    proof_ptr: *const u8,
    proof_len: usize,
    inputs_ptr: *const u8,
    inputs_len: usize,
    input_count: usize,
) -> c_int {
    if vk_len == 0 || vk_len > VK_MAX_LEN {
        return RUSTCRYPTO_ERR_INVALID_VERIFYING_KEY;
    }
    let vk_bytes = match aead_common::optional_input(vk_ptr, vk_len) {
        Ok(bytes) => bytes,
        Err(err) => return err,
    };
    if proof_len != PROOF_LEN {
        return RUSTCRYPTO_ERR_INVALID_PROOF_FORMAT;
    }
    let proof_bytes = match aead_common::optional_input(proof_ptr, proof_len) {
        Ok(bytes) => bytes,
        Err(err) => return err,
    };
    if input_count > MAX_PUBLIC_INPUTS {
        return RUSTCRYPTO_ERR_INVALID_PUBLIC_INPUT_COUNT;
    }
    let expected_len = match input_count.checked_mul(FR_LEN) {
        Some(len) => len,
        None => return RUSTCRYPTO_ERR_INVALID_LENGTH,
    };
    if inputs_len != expected_len {
        return RUSTCRYPTO_ERR_INVALID_LENGTH;
    }
    if input_count != 0 && inputs_ptr.is_null() {
        return RUSTCRYPTO_ERR_NULL_INPUT_WITH_DATA;
    }
    let input_bytes = match aead_common::optional_input(inputs_ptr, inputs_len) {
        Ok(bytes) => bytes,
        Err(err) => return err,
    };

    let vk = match parse_vk(vk_bytes) {
        Ok(vk) => vk,
        Err(err) => return err,
    };
    if vk.gamma_abc_g1.len() != input_count + 1 {
        return RUSTCRYPTO_ERR_INVALID_PUBLIC_INPUT_COUNT;
    }
    let parsed = match parse_proof(proof_bytes) {
        Ok(parsed) => parsed,
        Err(err) => return err,
    };
    if parsed.vk_digest != vk_digest(vk_bytes) {
        return RUSTCRYPTO_ERR_INVALID_VERIFYING_KEY;
    }
    if parsed.circuit_digest != vk_bytes[16..16 + CIRCUIT_DIGEST_LEN] {
        return RUSTCRYPTO_ERR_VERSION_MISMATCH;
    }
    let public_inputs = match decode_inputs(input_bytes, input_count) {
        Ok(inputs) => inputs,
        Err(err) => return err,
    };

    let prepared_vk = prepare_verifying_key(&vk);
    match Groth16::<Bls12_381>::verify_proof(&prepared_vk, &parsed.proof, &public_inputs) {
        Ok(true) => RUSTCRYPTO_OK,
        Ok(false) => RUSTCRYPTO_ERR_VERIFICATION_FAILED,
        Err(_) => RUSTCRYPTO_ERR_VERIFICATION_FAILED,
    }
}

fn validate_vk_impl(vk_ptr: *const u8, vk_len: usize) -> c_int {
    if vk_len == 0 || vk_len > VK_MAX_LEN {
        return RUSTCRYPTO_ERR_INVALID_VERIFYING_KEY;
    }
    let bytes = match aead_common::optional_input(vk_ptr, vk_len) {
        Ok(bytes) => bytes,
        Err(err) => return err,
    };
    match parse_vk(bytes) {
        Ok(_) => RUSTCRYPTO_OK,
        Err(err) => err,
    }
}

fn validate_proof_impl(proof_ptr: *const u8, proof_len: usize) -> c_int {
    if proof_len != PROOF_LEN {
        return RUSTCRYPTO_ERR_INVALID_PROOF_FORMAT;
    }
    let bytes = match aead_common::optional_input(proof_ptr, proof_len) {
        Ok(bytes) => bytes,
        Err(err) => return err,
    };
    match parse_proof(bytes) {
        Ok(_) => RUSTCRYPTO_OK,
        Err(err) => err,
    }
}

/// Verifies a Groth16/BLS12-381 proof against a caller-supplied verifying key.
///
/// Returns [`RUSTCRYPTO_OK`] only when the proof is valid. Structurally valid
/// proofs that do not verify return
/// [`RUSTCRYPTO_ERR_VERIFICATION_FAILED`]; malformed envelopes, wrong
/// versions/profiles, wrong key/circuit bindings and non-canonical inputs
/// return their own error codes.
#[unsafe(no_mangle)]
pub extern "C" fn rustcrypto_groth16_bls12381_verify(
    vk_ptr: *const u8,
    vk_len: usize,
    proof_ptr: *const u8,
    proof_len: usize,
    inputs_ptr: *const u8,
    inputs_len: usize,
    input_count: usize,
) -> c_int {
    catch_unwind(AssertUnwindSafe(|| {
        verify_impl(
            vk_ptr,
            vk_len,
            proof_ptr,
            proof_len,
            inputs_ptr,
            inputs_len,
            input_count,
        )
    }))
    .unwrap_or(crate::RUSTCRYPTO_ERR_PANIC)
}

/// Validates a canonical verifying-key envelope without a pairing check.
#[unsafe(no_mangle)]
pub extern "C" fn rustcrypto_groth16_bls12381_vk_validate(
    vk_ptr: *const u8,
    vk_len: usize,
) -> c_int {
    catch_unwind(AssertUnwindSafe(|| validate_vk_impl(vk_ptr, vk_len)))
        .unwrap_or(crate::RUSTCRYPTO_ERR_PANIC)
}

/// Validates a canonical proof envelope without a pairing check.
#[unsafe(no_mangle)]
pub extern "C" fn rustcrypto_groth16_bls12381_proof_validate(
    proof_ptr: *const u8,
    proof_len: usize,
) -> c_int {
    catch_unwind(AssertUnwindSafe(|| {
        validate_proof_impl(proof_ptr, proof_len)
    }))
    .unwrap_or(crate::RUSTCRYPTO_ERR_PANIC)
}

/// Writes the SHA-256 digest of a complete VK envelope into a 32-byte buffer.
///
/// Callers can pin this value and compare it out of band. The digest is an
/// identity helper, not proof that a key was produced by an approved ceremony.
#[unsafe(no_mangle)]
pub extern "C" fn rustcrypto_groth16_bls12381_vk_digest(
    vk_ptr: *const u8,
    vk_len: usize,
    out_ptr: *mut u8,
    out_len: usize,
) -> c_int {
    catch_unwind(AssertUnwindSafe(|| {
        if vk_len == 0 || vk_len > VK_MAX_LEN {
            return RUSTCRYPTO_ERR_INVALID_VERIFYING_KEY;
        }
        let bytes = match aead_common::optional_input(vk_ptr, vk_len) {
            Ok(bytes) => bytes,
            Err(err) => return err,
        };
        if let Err(err) = parse_vk(bytes) {
            return err;
        }
        let digest = vk_digest(bytes);
        match aead_common::output_buffer(out_ptr, out_len, DIGEST_LEN) {
            Ok(out) => {
                out.copy_from_slice(&digest);
                RUSTCRYPTO_OK
            }
            Err(err) => err,
        }
    }))
    .unwrap_or(crate::RUSTCRYPTO_ERR_PANIC)
}

/// Returns the profile id for runtime introspection.
#[unsafe(no_mangle)]
pub extern "C" fn rustcrypto_groth16_bls12381_profile_id() -> u32 {
    PROFILE_ID
}

/// Returns the wire codec version for runtime introspection.
#[unsafe(no_mangle)]
pub extern "C" fn rustcrypto_groth16_bls12381_codec_version() -> u32 {
    CODEC_VERSION
}

pub fn encode_vk(vk: &VerifyingKey<Bls12_381>, circuit_digest: &[u8; 32]) -> Vec<u8> {
    let mut out = Vec::with_capacity(VK_FIXED_LEN + vk.gamma_abc_g1.len() * G1_COMPRESSED_LEN);
    out.extend_from_slice(VK_MAGIC);
    out.extend_from_slice(&CODEC_VERSION.to_be_bytes());
    out.extend_from_slice(&PROFILE_ID.to_be_bytes());
    out.extend_from_slice(circuit_digest);
    out.extend_from_slice(&g1_to_compressed(&vk.alpha_g1).expect("G1 serialize"));
    out.extend_from_slice(&g2_to_compressed(&vk.beta_g2).expect("G2 serialize"));
    out.extend_from_slice(&g2_to_compressed(&vk.gamma_g2).expect("G2 serialize"));
    out.extend_from_slice(&g2_to_compressed(&vk.delta_g2).expect("G2 serialize"));
    out.extend_from_slice(&(vk.gamma_abc_g1.len() as u32).to_be_bytes());
    for point in &vk.gamma_abc_g1 {
        out.extend_from_slice(&g1_to_compressed(point).expect("G1 serialize"));
    }
    out
}

pub fn encode_proof(
    proof: &Proof<Bls12_381>,
    circuit_digest: &[u8; 32],
    vk_digest: &[u8; 32],
) -> Vec<u8> {
    let mut out = Vec::with_capacity(PROOF_LEN);
    out.extend_from_slice(PROOF_MAGIC);
    out.extend_from_slice(&CODEC_VERSION.to_be_bytes());
    out.extend_from_slice(&PROFILE_ID.to_be_bytes());
    out.extend_from_slice(circuit_digest);
    out.extend_from_slice(vk_digest);
    out.extend_from_slice(&PROOF_BODY_LEN_U32.to_be_bytes());
    out.extend_from_slice(&g1_to_compressed(&proof.a).expect("G1 serialize"));
    out.extend_from_slice(&g2_to_compressed(&proof.b).expect("G2 serialize"));
    out.extend_from_slice(&g1_to_compressed(&proof.c).expect("G1 serialize"));
    out
}

/// Encodes canonical public inputs as 32-byte big-endian `Fr` values.
pub fn encode_public_inputs(inputs: &[Fr]) -> Vec<u8> {
    let mut out = Vec::with_capacity(inputs.len() * FR_LEN);
    for input in inputs {
        out.extend_from_slice(&fr_to_be(input));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use ark_groth16::Groth16;
    use ark_relations::lc;
    use ark_relations::r1cs::{ConstraintSynthesizer, ConstraintSystemRef, SynthesisError};
    use ark_snark::SNARK;
    use ark_std::rand::SeedableRng;

    #[derive(Clone)]
    struct MulCircuit {
        a: Option<u64>,
        b: Option<u64>,
    }

    impl ConstraintSynthesizer<Fr> for MulCircuit {
        fn generate_constraints(self, cs: ConstraintSystemRef<Fr>) -> Result<(), SynthesisError> {
            let a = cs.new_witness_variable(|| Ok(Fr::from(self.a.unwrap())))?;
            let b = cs.new_input_variable(|| Ok(Fr::from(self.b.unwrap())))?;
            cs.enforce_constraint(lc!() + a, lc!() + a, lc!() + b)?;
            Ok(())
        }
    }

    fn fixture(seed: u64) -> (Vec<u8>, Vec<u8>, Vec<Fr>) {
        let circuit = MulCircuit {
            a: Some(3),
            b: Some(9),
        };
        let mut rng = ark_std::rand::rngs::StdRng::seed_from_u64(seed);
        let params = Groth16::<Bls12_381>::generate_random_parameters_with_reduction(
            circuit.clone(),
            &mut rng,
        )
        .unwrap();
        let proof = Groth16::<Bls12_381>::prove(&params, circuit, &mut rng).unwrap();
        let circuit_digest = [7u8; 32];
        let vk = encode_vk(&params.vk, &circuit_digest);
        let vk_digest = vk_digest(&vk);
        let proof = encode_proof(&proof, &circuit_digest, &vk_digest);
        (vk, proof, vec![Fr::from(9u64)])
    }

    fn verify(vk: &[u8], proof: &[u8], inputs: &[Fr]) -> c_int {
        let input_bytes = encode_public_inputs(inputs);
        verify_impl(
            vk.as_ptr(),
            vk.len(),
            proof.as_ptr(),
            proof.len(),
            input_bytes.as_ptr(),
            input_bytes.len(),
            inputs.len(),
        )
    }

    #[test]
    fn verifies_generated_proof_and_rejects_tampering() {
        let (vk, proof, inputs) = fixture(19);
        assert_eq!(verify(&vk, &proof, &inputs), RUSTCRYPTO_OK);

        let mut wrong = inputs.clone();
        wrong[0] = Fr::from(10u64);
        assert_eq!(
            verify(&vk, &proof, &wrong),
            RUSTCRYPTO_ERR_VERIFICATION_FAILED
        );

        let mut tampered = proof.clone();
        tampered[PROOF_HEADER_LEN] ^= 1;
        assert_eq!(
            verify(&vk, &tampered, &inputs),
            RUSTCRYPTO_ERR_INVALID_CURVE_POINT
        );

        let mut bad_version = proof.clone();
        bad_version[11] = 1;
        assert_eq!(
            verify(&vk, &bad_version, &inputs),
            RUSTCRYPTO_ERR_VERSION_MISMATCH
        );

        let mut bad_profile = proof.clone();
        bad_profile[15] = 1;
        assert_eq!(
            verify(&vk, &bad_profile, &inputs),
            RUSTCRYPTO_ERR_UNSUPPORTED_PROFILE
        );

        let mut bad_vk_digest = proof.clone();
        bad_vk_digest[48] ^= 1;
        assert_eq!(
            verify(&vk, &bad_vk_digest, &inputs),
            RUSTCRYPTO_ERR_INVALID_VERIFYING_KEY
        );

        let mut bad_circuit = proof.clone();
        bad_circuit[16] ^= 1;
        assert_eq!(
            verify(&vk, &bad_circuit, &inputs),
            RUSTCRYPTO_ERR_VERSION_MISMATCH
        );

        let mut trailing = proof.clone();
        trailing.push(0);
        assert_eq!(
            verify(&vk, &trailing, &inputs),
            RUSTCRYPTO_ERR_INVALID_PROOF_FORMAT
        );

        let mut bad_input = [0xffu8; 32];
        assert_eq!(
            verify_impl(
                vk.as_ptr(),
                vk.len(),
                proof.as_ptr(),
                proof.len(),
                bad_input.as_mut_ptr(),
                bad_input.len(),
                1,
            ),
            crate::RUSTCRYPTO_ERR_INVALID_FIELD_ELEMENT
        );
    }

    #[test]
    fn rejects_wrong_key_curve_and_profile_bindings() {
        let (vk, proof, inputs) = fixture(19);
        let (other_vk, _, _) = fixture(20);
        assert_eq!(
            verify(&other_vk, &proof, &inputs),
            RUSTCRYPTO_ERR_INVALID_VERIFYING_KEY
        );

        let mut wrong_curve_vk = vk.clone();
        wrong_curve_vk[12..16].copy_from_slice(&1u32.to_be_bytes());
        assert_eq!(
            verify(&wrong_curve_vk, &proof, &inputs),
            RUSTCRYPTO_ERR_UNSUPPORTED_PROFILE
        );

        let mut wrong_vk_magic = vk.clone();
        wrong_vk_magic[0] ^= 1;
        assert_eq!(
            validate_vk_impl(wrong_vk_magic.as_ptr(), wrong_vk_magic.len()),
            RUSTCRYPTO_ERR_INVALID_VERIFYING_KEY
        );

        // The deleted revision-1 VK magic and version are rejected.
        let mut revision1_vk = vk.clone();
        revision1_vk[..8].copy_from_slice(b"RCG16B1V");
        assert_eq!(
            validate_vk_impl(revision1_vk.as_ptr(), revision1_vk.len()),
            RUSTCRYPTO_ERR_INVALID_VERIFYING_KEY
        );
        let mut version1_vk = vk.clone();
        version1_vk[8..12].copy_from_slice(&1u32.to_be_bytes());
        assert_eq!(
            validate_vk_impl(version1_vk.as_ptr(), version1_vk.len()),
            RUSTCRYPTO_ERR_VERSION_MISMATCH
        );
    }

    #[test]
    fn rejects_null_short_and_oversized_inputs() {
        assert_eq!(
            verify_impl(
                std::ptr::null(),
                0,
                std::ptr::null(),
                0,
                std::ptr::null(),
                0,
                0
            ),
            RUSTCRYPTO_ERR_INVALID_VERIFYING_KEY
        );
        assert_eq!(
            verify_impl(
                std::ptr::null(),
                1,
                std::ptr::null(),
                0,
                std::ptr::null(),
                0,
                0
            ),
            RUSTCRYPTO_ERR_NULL_INPUT_WITH_DATA
        );
        assert_eq!(
            validate_proof_impl(std::ptr::null(), 0),
            RUSTCRYPTO_ERR_INVALID_PROOF_FORMAT
        );
        assert_eq!(
            validate_vk_impl(std::ptr::null(), VK_MAX_LEN + 1),
            RUSTCRYPTO_ERR_INVALID_VERIFYING_KEY
        );
        let (vk, proof, inputs) = fixture(19);
        assert_eq!(
            verify_impl(
                vk.as_ptr(),
                vk.len(),
                proof.as_ptr(),
                proof.len(),
                std::ptr::null(),
                32,
                1,
            ),
            RUSTCRYPTO_ERR_NULL_INPUT_WITH_DATA
        );
        assert_eq!(
            verify_impl(
                vk.as_ptr(),
                vk.len(),
                proof.as_ptr(),
                proof.len(),
                std::ptr::null(),
                0,
                0,
            ),
            RUSTCRYPTO_ERR_INVALID_PUBLIC_INPUT_COUNT
        );
        assert!(inputs.len() == 1);
    }

    #[test]
    fn point_codec_roundtrip() {
        let g1 = G1Affine::generator();
        let g1_bytes = g1_to_compressed(&g1).unwrap();
        eprintln!("g1 len {} bytes {:?}", g1_bytes.len(), &g1_bytes[..8]);
        let g1_back = g1_from_compressed(&g1_bytes, false).unwrap();
        assert_eq!(g1_back, g1);
        let g2 = G2Affine::generator();
        let g2_bytes = g2_to_compressed(&g2).unwrap();
        eprintln!("g2 len {} bytes {:?}", g2_bytes.len(), &g2_bytes[..8]);
        let g2_back = g2_from_compressed(&g2_bytes, false).unwrap();
        assert_eq!(g2_back, g2);
    }

    #[test]
    fn vk_digest_helper_matches_proof_binding() {
        let (vk, proof, _inputs) = fixture(19);
        let mut out = [0u8; DIGEST_LEN];
        assert_eq!(
            rustcrypto_groth16_bls12381_vk_digest(
                vk.as_ptr(),
                vk.len(),
                out.as_mut_ptr(),
                out.len()
            ),
            RUSTCRYPTO_OK
        );
        assert_eq!(out, vk_digest(&vk));
        assert_eq!(&proof[48..80], &out);
    }

    #[test]
    fn rejects_revision1_snarkjs_circom_vector() {
        // Generated by snarkjs 0.7.6 / circom 2.2.3 on `bls12381` for a
        // square circuit, converted by tools/groth16_bls12381_snarkjs_convert.cjs.
        // The committed file still carries the deleted `RCG16B1P`/`RCG16B1V`
        // envelopes, so it is a rejection input only. A fresh v2 envelope from
        // the same raw vector can be built with the external-vector example.
        let text = include_str!("../../tests/fixtures/groth16_bls12381_snarkjs_v1.hex");
        let value = |name: &str| {
            text.lines()
                .find_map(|line| line.split_once('=').filter(|(key, _)| *key == name))
                .map(|(_, value)| value)
                .unwrap()
        };
        let decode = |name: &str| {
            let mut out = Vec::new();
            let hex = value(name);
            for pair in hex.as_bytes().chunks_exact(2) {
                let digit = |b: u8| (b as char).to_digit(16).unwrap() as u8;
                out.push((digit(pair[0]) << 4) | digit(pair[1]));
            }
            out
        };
        let vk = decode("VK");
        let proof = decode("PROOF");
        let inputs = decode("INPUTS");
        assert_eq!(
            validate_vk_impl(vk.as_ptr(), vk.len()),
            RUSTCRYPTO_ERR_INVALID_VERIFYING_KEY
        );
        assert_eq!(
            validate_proof_impl(proof.as_ptr(), proof.len()),
            RUSTCRYPTO_ERR_INVALID_PROOF_FORMAT
        );
        assert_eq!(
            verify_impl(
                vk.as_ptr(),
                vk.len(),
                proof.as_ptr(),
                proof.len(),
                inputs.as_ptr(),
                inputs.len(),
                1,
            ),
            RUSTCRYPTO_ERR_INVALID_VERIFYING_KEY
        );
    }

    #[cfg(feature = "bn254-legacy")]
    #[test]
    fn legacy_bn254_wire_is_not_accepted_as_bls12381() {
        // A 256-byte BN254 v1 proof is not a 276-byte BLS12-381 envelope.
        let legacy = vec![0u8; crate::groth16::GROTH16_BN254_PROOF_V1_LEN];
        assert_eq!(
            validate_proof_impl(legacy.as_ptr(), legacy.len()),
            RUSTCRYPTO_ERR_INVALID_PROOF_FORMAT
        );
    }
}
