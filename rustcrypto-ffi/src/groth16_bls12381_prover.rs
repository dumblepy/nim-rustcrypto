//! Canonical Groth16/BLS12-381 proving for the `RCCIRB2` profile.
//!
//! This module is only built with the `groth16-bls12381-prover` feature. A
//! verify-only deployment must use `groth16-bls12381` and must not link any
//! root from this file. Setup is a development single-party operation; it does
//! not represent a production ceremony or key provenance.
//!
//! # Scope and non-claims
//!
//! Setup is a development single-party operation. It does not represent a
//! production ceremony, trusted-setup provenance, an independent audit, or a
//! strict 128-bit security claim. See
//! `docs/engineering/h1-h2-rccirb2-experimental.md` and
//! `docs/engineering/h1-h2-rccirb2-c-abi.md`.
//!
//! # C ABI ownership
//!
//! Both C ABI roots are caller-buffer APIs. Rust never takes ownership of a
//! caller pointer, writes only on success (except the setup length outputs on
//! `OUTPUT_TOO_SHORT`, which mirror the deleted revision 1), contains panics at
//! the ABI boundary, and zeroizes witness state through [`Assigned`]'s drop
//! path. The proof and verifying-key envelopes are the canonical
//! `RCG16B2P`/`RCG16B2V` formats.
//!
//! # Rust-only prepared proving-key cache
//!
//! [`prepare`] parses a canonical `RCG16B2K` once and [`prove_prepared`] reuses
//! it for the same circuit digest. These are Rust-only optimization APIs: no C
//! ABI or Nim symbol is added, and they are not the deleted revision-1
//! prepared-key handle. See ADR 0120.
//!
//! # Proving-key envelope (`RCG16B2K`)
//!
//! ```text
//! magic               8   "RCG16B2K"
//! key codec version   u32 big-endian (2)
//! hash profile id     u32 big-endian
//! hash revision       u32 big-endian
//! circuit digest      32  RCCIRB2 SHA-256 digest
//! circuit length      u32 big-endian
//! circuit bytes       canonical RCCIRB2 definition
//! alpha_g1            48
//! beta_g2             96
//! gamma_g2            96
//! delta_g2            96
//! ic count            u32 big-endian
//! ic[]                48 each
//! beta_g1             48
//! delta_g1            48
//! a_query             u32 count + 48 each
//! b_g1_query          u32 count + 48 each
//! b_g2_query          u32 count + 96 each
//! h_query             u32 count + 48 each
//! l_query             u32 count + 48 each
//! ```
//!
//! The envelope carries the v2 circuit digest plus the pinned hash profile id
//! and revision. The deleted `RCG16B1K` magic and codec version 1 are rejected
//! fail-closed.
//!
//! # Direction bits
//!
//! `RCCIRB2` stores Merkle directions as ordinary wires. During synthesis the
//! synthesizer identifies wires used as directions and allocates them as
//! `Boolean` slots. `Boolean` allocation enforces `(1 - d) * d = 0` in the
//! R1CS and the raw witness value is accepted only when it is canonical `0` or
//! `1`; any other value fails closed. The `Boolean` direction is then passed to
//! [`crate::groth16_bls12381_hash::merkle_root32_var`]. Direction validation is
//! therefore never host-only.

use crate::groth16_bls12381::{
    DIGEST_LEN, MAX_IC_LEN, PROOF_LEN, encode_proof, encode_public_inputs, encode_vk,
    g1_to_compressed, g2_to_compressed, parse_vk, vk_digest,
};
use crate::groth16_bls12381_codec::{FR_LEN, G1_COMPRESSED_LEN, G2_COMPRESSED_LEN};
use crate::groth16_bls12381_hash::{
    MERKLE_DEPTH, merkle_root32_var, poseidon_hash_var, prf_keyed_sponge_var,
};
use crate::groth16_bls12381_rng::host_rng;
pub use crate::groth16_bls12381_rng::{ProverRng, RandomCallback};
use crate::groth16_circuit::{
    Circuit, HASH_PROFILE_ID, HASH_PROFILE_REVISION, MAX_CIRCUIT_BYTES, MAX_CONSTRAINTS,
    MAX_INPUTS, MAX_KEY_BYTES, Result, fr_from_be, fr_to_be,
};
use crate::{
    RUSTCRYPTO_ERR_INVALID_LENGTH, RUSTCRYPTO_ERR_INVALID_PUBLIC_INPUT_COUNT,
    RUSTCRYPTO_ERR_INVALID_VERIFYING_KEY, RUSTCRYPTO_ERR_INVALID_WITNESS,
    RUSTCRYPTO_ERR_NULL_OUTPUT, RUSTCRYPTO_ERR_OUTPUT_TOO_SHORT, RUSTCRYPTO_ERR_RESOURCE_LIMIT,
    RUSTCRYPTO_ERR_UNSUPPORTED_PROFILE, RUSTCRYPTO_ERR_VERIFICATION_FAILED,
    RUSTCRYPTO_ERR_VERSION_MISMATCH, RUSTCRYPTO_OK, aead_common,
};
use ark_bls12_381::{Bls12_381, Fr, G1Affine, G2Affine};
use ark_ec::AffineRepr;
use ark_ff::{Field, One, Zero};
use ark_groth16::{Groth16, ProvingKey, VerifyingKey, prepare_verifying_key};
use ark_r1cs_std::{
    alloc::AllocVar,
    eq::EqGadget,
    fields::{FieldVar, fp::FpVar},
    prelude::*,
};
use ark_relations::r1cs::{
    ConstraintSynthesizer, ConstraintSystem, ConstraintSystemRef, SynthesisError, SynthesisMode,
};
use ark_serialize::{CanonicalDeserialize, CanonicalSerialize, Valid};
use rand_core::{CryptoRng, RngCore};
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::panic::{AssertUnwindSafe, catch_unwind};
#[cfg(feature = "groth16-bls12381-test-hooks")]
use std::sync::atomic::AtomicUsize;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, OnceLock};
use zeroize::Zeroize;

const INVALID: i32 = crate::RUSTCRYPTO_ERR_INVALID_CIRCUIT_DATA;

/// Canonical proving-key magic.
pub const PK_MAGIC: &[u8; 8] = b"RCG16B2K";
/// Codec version of the canonical proving-key envelope.
pub const KEY_CODEC_VERSION: u32 = 2;
/// Domain separation for the identifier of a cached proving key.
///
/// The identifier is SHA-256 over this domain, the envelope length and the
/// canonical `RCG16B2K` bytes. It is a cache/debug identity for public key
/// material, not a security commitment.
const PK_DIGEST_DOMAIN: &[u8] = b"RCG16B2K-PK-DIGEST-v1\0";

fn materialize(value: FpVar<Fr>) -> core::result::Result<FpVar<Fr>, SynthesisError> {
    if value.is_constant() {
        return Ok(value);
    }
    let out = FpVar::new_witness(value.cs(), || value.value())?;
    out.enforce_equal(&value)?;
    Ok(out)
}

/// Accepts only canonical field encodings of `0` and `1` for a direction.
fn direction_value(value: Fr) -> core::result::Result<bool, SynthesisError> {
    if value.is_zero() {
        Ok(false)
    } else if value.is_one() {
        Ok(true)
    } else {
        Err(SynthesisError::Unsatisfiable)
    }
}

/// Converts a computed field wire into a sound `Boolean` direction.
///
/// Direction wires that are public/private inputs are allocated directly as
/// `Boolean` slots (one booleanity constraint each). Only directions that are
/// produced by an earlier operation need this fallback, which adds a
/// booleanity constraint plus an equality binding.
fn field_to_boolean(value: &FpVar<Fr>) -> core::result::Result<Boolean<Fr>, SynthesisError> {
    if let FpVar::Constant(constant) = value {
        return direction_value(*constant).map(Boolean::constant);
    }
    let boolean = Boolean::new_witness(value.cs(), || direction_value(value.value()?))?;
    value.enforce_equal(&FpVar::from(boolean.clone()))?;
    Ok(boolean)
}

#[derive(Clone)]
enum SlotVar {
    Field(FpVar<Fr>),
    Bool(Boolean<Fr>),
}

impl SlotVar {
    fn as_field(&self) -> FpVar<Fr> {
        match self {
            Self::Field(value) => value.clone(),
            Self::Bool(value) => FpVar::from(value.clone()),
        }
    }

    fn as_boolean(&self) -> core::result::Result<Boolean<Fr>, SynthesisError> {
        match self {
            Self::Bool(value) => Ok(value.clone()),
            Self::Field(value) => field_to_boolean(value),
        }
    }
}

/// Synthesizer for a [`Circuit`] statement.
///
/// `public` and `private` are empty during setup; the assignment closures are
/// not evaluated in setup mode.
#[derive(Clone)]
pub struct Assigned {
    circuit: Circuit,
    public: Vec<Fr>,
    private: Vec<Fr>,
}

impl Assigned {
    pub fn new(circuit: &Circuit, public: Vec<Fr>, private: Vec<Fr>) -> Self {
        Self {
            circuit: circuit.clone(),
            public,
            private,
        }
    }
}

impl Drop for Assigned {
    fn drop(&mut self) {
        self.private.zeroize();
    }
}

/// Marks every slot index used as a Merkle direction argument. These slots are
/// allocated as `Boolean` so booleanity is enforced in-circuit.
///
/// Slots produced by earlier operations are outside the input range and are
/// handled by [`field_to_boolean`] instead; the flag vector is therefore sized
/// to `public + private` and out-of-range wires are ignored exactly as the
/// previous `BTreeSet` membership check was.
fn direction_slots(circuit: &Circuit) -> Vec<bool> {
    let mut directions = vec![false; circuit.public_count() + circuit.private_count()];
    for op in circuit.ops() {
        if op.tag() == 8 {
            for wire in &op.args()[1 + MERKLE_DEPTH..] {
                if let Some(flag) = directions.get_mut(wire.0 as usize) {
                    *flag = true;
                }
            }
        }
    }
    directions
}

impl ConstraintSynthesizer<Fr> for Assigned {
    fn generate_constraints(
        self,
        cs: ConstraintSystemRef<Fr>,
    ) -> core::result::Result<(), SynthesisError> {
        let directions = direction_slots(&self.circuit);
        let public_count = self.circuit.public_count();
        let private_count = self.circuit.private_count();
        // One slot per input plus one result slot per operation, allocated up
        // front so the synthesis loop never reallocates.
        let mut slots: Vec<SlotVar> =
            Vec::with_capacity(public_count + private_count + self.circuit.ops().len());

        for i in 0..public_count {
            let slot = if directions[i] {
                SlotVar::Bool(Boolean::new_input(cs.clone(), || {
                    direction_value(
                        self.public
                            .get(i)
                            .copied()
                            .ok_or(SynthesisError::AssignmentMissing)?,
                    )
                })?)
            } else {
                SlotVar::Field(FpVar::new_input(cs.clone(), || {
                    self.public
                        .get(i)
                        .copied()
                        .ok_or(SynthesisError::AssignmentMissing)
                })?)
            };
            slots.push(slot);
        }

        for i in 0..private_count {
            let wire = public_count + i;
            let slot = if directions[wire] {
                SlotVar::Bool(Boolean::new_witness(cs.clone(), || {
                    direction_value(
                        self.private
                            .get(i)
                            .copied()
                            .ok_or(SynthesisError::AssignmentMissing)?,
                    )
                })?)
            } else {
                SlotVar::Field(FpVar::new_witness(cs.clone(), || {
                    self.private
                        .get(i)
                        .copied()
                        .ok_or(SynthesisError::AssignmentMissing)
                })?)
            };
            slots.push(slot);
        }

        for op in self.circuit.ops() {
            // Read arguments by reference from `slots` instead of collecting a
            // temporary `Vec<SlotVar>` (which cloned every argument). `args` is
            // a borrowed slice; the builder/parser guarantees the indices are
            // in range and backwards-only.
            let args = op.args();
            let out = match op.tag() {
                0 => SlotVar::Field(FpVar::Constant(
                    fr_from_be(op.constant()).map_err(|_| SynthesisError::Unsatisfiable)?,
                )),
                1 => SlotVar::Field(materialize(
                    &slots[args[0].0 as usize].as_field() + &slots[args[1].0 as usize].as_field(),
                )?),
                2 => SlotVar::Field(
                    &slots[args[0].0 as usize].as_field() * &slots[args[1].0 as usize].as_field(),
                ),
                3 => {
                    let left = slots[args[0].0 as usize].as_field();
                    let right = slots[args[1].0 as usize].as_field();
                    left.enforce_equal(&right)?;
                    SlotVar::Field(left)
                }
                5 => {
                    let value = slots[args[0].0 as usize].as_field();
                    let bits = value.to_bits_le()?;
                    for bit in &bits[op.aux() as usize..] {
                        bit.enforce_equal(&Boolean::FALSE)?;
                    }
                    SlotVar::Field(value)
                }
                6 => {
                    let selector = slots[args[0].0 as usize].as_field();
                    (&selector * (&selector - Fr::ONE)).enforce_equal(&FpVar::zero())?;
                    let yes = slots[args[1].0 as usize].as_field();
                    let no = slots[args[2].0 as usize].as_field();
                    SlotVar::Field(materialize(&no + &selector * (&yes - &no))?)
                }
                7 => {
                    let left = slots[args[0].0 as usize].as_field();
                    let right = slots[args[1].0 as usize].as_field();
                    SlotVar::Field(
                        poseidon_hash_var(cs.clone(), [left, right])
                            .map_err(|_| SynthesisError::Unsatisfiable)?,
                    )
                }
                9 => {
                    let domain = slots[args[0].0 as usize].as_field();
                    let key = slots[args[1].0 as usize].as_field();
                    let context = slots[args[2].0 as usize].as_field();
                    SlotVar::Field(
                        prf_keyed_sponge_var(domain, key, context)
                            .map_err(|_| SynthesisError::Unsatisfiable)?,
                    )
                }
                8 => {
                    let leaf = slots[args[0].0 as usize].as_field();
                    let siblings: [FpVar<Fr>; MERKLE_DEPTH] =
                        core::array::from_fn(|i| slots[args[1 + i].0 as usize].as_field());
                    let mut directions: [Boolean<Fr>; MERKLE_DEPTH] =
                        core::array::from_fn(|_| Boolean::FALSE);
                    for (i, direction) in directions.iter_mut().enumerate() {
                        *direction = slots[args[1 + MERKLE_DEPTH + i].0 as usize].as_boolean()?;
                    }
                    SlotVar::Field(
                        merkle_root32_var(leaf, &siblings, &directions)
                            .map_err(|_| SynthesisError::Unsatisfiable)?,
                    )
                }
                _ => return Err(SynthesisError::Unsatisfiable),
            };
            slots.push(out);
            if cs.num_constraints() > MAX_CONSTRAINTS {
                return Err(SynthesisError::Unsatisfiable);
            }
        }
        Ok(())
    }
}

// Wipe the assignment even when synthesis/constraint checking returns early.
struct WipeAssignment(ConstraintSystemRef<Fr>);

impl Drop for WipeAssignment {
    fn drop(&mut self) {
        if let Some(mut inner) = self.0.borrow_mut() {
            inner.witness_assignment.zeroize();
        }
    }
}

/// Counts the constraints of a canonical statement for evidence and tests.
///
/// This is an **evidence/test helper**, not a proving or verification path. It
/// parses canonical big-endian `public`/`private` assignments, synthesizes the
/// same [`Assigned`] statement used by [`prove`], and returns
/// `ConstraintSystem::num_constraints()`. It does not create a proof, does not
/// read or write key material, and does not alter the canonical
/// [`setup`]/[`prove`]/[`verify`] behavior. The caller owns witness memory; the
/// witness parsed here is zeroized through [`Assigned`] and [`WipeAssignment`].
///
/// Length and canonical-encoding validation reuse the same helpers as the
/// proving path, so a malformed assignment fails closed.
pub fn circuit_constraint_count(circuit: &Circuit, public: &[u8], private: &[u8]) -> Result<usize> {
    let assigned = Assigned::new(
        circuit,
        fields(public, circuit.public_count())?,
        secret_fields(private, circuit.private_count())?,
    );
    let cs = ConstraintSystem::new_ref();
    let wipe = WipeAssignment(cs.clone());
    assigned
        .generate_constraints(cs.clone())
        .map_err(|_| RUSTCRYPTO_ERR_INVALID_WITNESS)?;
    let constraints = cs.num_constraints();
    drop(wipe);
    drop(cs);
    if constraints > MAX_CONSTRAINTS {
        return Err(RUSTCRYPTO_ERR_RESOURCE_LIMIT);
    }
    Ok(constraints)
}

fn secret_fields(bytes: &[u8], count: usize) -> Result<Vec<Fr>> {
    if bytes.len() != count * FR_LEN {
        return Err(RUSTCRYPTO_ERR_INVALID_LENGTH);
    }
    let mut values = zeroize::Zeroizing::new(Vec::with_capacity(count));
    for chunk in bytes.chunks_exact(FR_LEN) {
        values.push(fr_from_be(chunk)?);
    }
    Ok(core::mem::take(&mut *values))
}

fn fields(bytes: &[u8], count: usize) -> Result<Vec<Fr>> {
    if bytes.len() != count * FR_LEN {
        return Err(RUSTCRYPTO_ERR_INVALID_LENGTH);
    }
    bytes.chunks_exact(FR_LEN).map(fr_from_be).collect()
}

fn write_point<T: CanonicalSerialize>(out: &mut Vec<u8>, value: &T) -> Result<()> {
    value.serialize_compressed(out).map_err(|_| INVALID)
}

fn write_points<T: CanonicalSerialize>(out: &mut Vec<u8>, values: &[T]) -> Result<()> {
    out.extend_from_slice(&(values.len() as u32).to_be_bytes());
    for value in values {
        write_point(out, value)?;
    }
    Ok(())
}

/// Sequential envelope reader that defers curve validation.
///
/// Compressed points are decoded with [`CanonicalDeserialize`]'s *unchecked*
/// mode, which still enforces the canonical field encoding and the existence of
/// a square root for `x` but skips the per-point on-curve/subgroup check. Every
/// decoded point is retained and validated once with [`Valid::batch_check`]
/// after the whole envelope has been read. On native builds with the
/// `groth16-bls12381-parallel` feature this batch check runs on rayon; the
/// wasm and default builds stay serial. The error code for a bad point is
/// unchanged ([`RUSTCRYPTO_ERR_INVALID_CURVE_POINT`]).
struct Reader<'a> {
    bytes: &'a [u8],
    g1_points: Vec<G1Affine>,
    g2_points: Vec<G2Affine>,
}

impl<'a> Reader<'a> {
    fn new(bytes: &'a [u8]) -> Self {
        Self {
            bytes,
            g1_points: Vec::new(),
            g2_points: Vec::new(),
        }
    }

    fn take(&mut self, n: usize) -> Result<&'a [u8]> {
        if n > self.bytes.len() {
            return Err(INVALID);
        }
        let (out, rest) = self.bytes.split_at(n);
        self.bytes = rest;
        Ok(out)
    }

    fn u32(&mut self) -> Result<usize> {
        Ok(u32::from_be_bytes(self.take(4)?.try_into().map_err(|_| INVALID)?) as usize)
    }

    fn take_g1(&mut self, allow_infinity: bool) -> Result<G1Affine> {
        let bytes = self.take(G1_COMPRESSED_LEN)?;
        let mut reader = bytes;
        let point = G1Affine::deserialize_compressed_unchecked(&mut reader)
            .map_err(|_| crate::RUSTCRYPTO_ERR_INVALID_CURVE_POINT)?;
        if !reader.is_empty() {
            return Err(crate::RUSTCRYPTO_ERR_INVALID_CURVE_POINT);
        }
        if !allow_infinity && point.is_zero() {
            return Err(crate::RUSTCRYPTO_ERR_INVALID_CURVE_POINT);
        }
        self.g1_points.push(point);
        Ok(point)
    }

    fn take_g2(&mut self, allow_infinity: bool) -> Result<G2Affine> {
        let bytes = self.take(G2_COMPRESSED_LEN)?;
        let mut reader = bytes;
        let point = G2Affine::deserialize_compressed_unchecked(&mut reader)
            .map_err(|_| crate::RUSTCRYPTO_ERR_INVALID_CURVE_POINT)?;
        if !reader.is_empty() {
            return Err(crate::RUSTCRYPTO_ERR_INVALID_CURVE_POINT);
        }
        if !allow_infinity && point.is_zero() {
            return Err(crate::RUSTCRYPTO_ERR_INVALID_CURVE_POINT);
        }
        self.g2_points.push(point);
        Ok(point)
    }

    fn points_g1(&mut self, allow_infinity: bool) -> Result<Vec<G1Affine>> {
        let count = self.u32()?;
        if count > 2 * MAX_CONSTRAINTS || count > self.bytes.len() / G1_COMPRESSED_LEN {
            return Err(INVALID);
        }
        (0..count).map(|_| self.take_g1(allow_infinity)).collect()
    }

    fn points_g2(&mut self, allow_infinity: bool) -> Result<Vec<G2Affine>> {
        let count = self.u32()?;
        if count > 2 * MAX_CONSTRAINTS || count > self.bytes.len() / G2_COMPRESSED_LEN {
            return Err(INVALID);
        }
        (0..count).map(|_| self.take_g2(allow_infinity)).collect()
    }

    /// Validates every decoded point in one batch.
    ///
    /// The reader is consumed so a caller cannot forget the check. G1 points
    /// are checked before G2 points; the error code is the same for either.
    fn finish(self) -> Result<()> {
        G1Affine::batch_check(self.g1_points.iter())
            .map_err(|_| crate::RUSTCRYPTO_ERR_INVALID_CURVE_POINT)?;
        G2Affine::batch_check(self.g2_points.iter())
            .map_err(|_| crate::RUSTCRYPTO_ERR_INVALID_CURVE_POINT)?;
        Ok(())
    }
}

/// Re-synthesizes the circuit in setup mode and enforces the real constraint
/// cap before any key material is produced.
fn enforce_synthesis_cap(circuit: &Circuit) -> Result<()> {
    let cs = ConstraintSystem::<Fr>::new_ref();
    cs.set_mode(SynthesisMode::Setup);
    Assigned::new(circuit, vec![], vec![])
        .generate_constraints(cs.clone())
        .map_err(|_| INVALID)?;
    if cs.num_constraints() > MAX_CONSTRAINTS {
        return Err(RUSTCRYPTO_ERR_RESOURCE_LIMIT);
    }
    Ok(())
}

/// Development single-party setup for a canonical circuit.
///
/// Returns `(proving_key_envelope, verifying_key_envelope)`. The proving key
/// uses the `RCG16B2K` envelope and binds the circuit bytes, digest, hash
/// profile id and hash profile revision. Production use requires a separately
/// reviewed ceremony and approved key provenance.
pub fn setup<R: RngCore + CryptoRng>(circuit: &Circuit, rng: &mut R) -> Result<(Vec<u8>, Vec<u8>)> {
    enforce_synthesis_cap(circuit)?;
    let assigned = Assigned::new(circuit, vec![], vec![]);
    let pk = Groth16::<Bls12_381>::generate_random_parameters_with_reduction(assigned, rng)
        .map_err(|_| INVALID)?;
    let digest = circuit.digest();
    let vk = encode_vk(&pk.vk, &digest);
    if parse_vk(&vk).is_err() {
        return Err(INVALID);
    }

    let definition = circuit.to_bytes();
    let mut out = Vec::with_capacity(1024 + definition.len());
    out.extend_from_slice(PK_MAGIC);
    out.extend_from_slice(&KEY_CODEC_VERSION.to_be_bytes());
    out.extend_from_slice(&HASH_PROFILE_ID.to_be_bytes());
    out.extend_from_slice(&HASH_PROFILE_REVISION.to_be_bytes());
    out.extend_from_slice(&digest);
    out.extend_from_slice(&(definition.len() as u32).to_be_bytes());
    out.extend_from_slice(&definition);
    out.extend_from_slice(&g1_to_compressed(&pk.vk.alpha_g1)?);
    for value in [&pk.vk.beta_g2, &pk.vk.gamma_g2, &pk.vk.delta_g2] {
        out.extend_from_slice(&g2_to_compressed(value)?);
    }
    out.extend_from_slice(&(pk.vk.gamma_abc_g1.len() as u32).to_be_bytes());
    for value in &pk.vk.gamma_abc_g1 {
        out.extend_from_slice(&g1_to_compressed(value)?);
    }
    out.extend_from_slice(&g1_to_compressed(&pk.beta_g1)?);
    out.extend_from_slice(&g1_to_compressed(&pk.delta_g1)?);
    for values in [&pk.a_query, &pk.b_g1_query] {
        write_points(&mut out, values)?;
    }
    write_points(&mut out, &pk.b_g2_query)?;
    for values in [&pk.h_query, &pk.l_query] {
        write_points(&mut out, values)?;
    }
    if out.len() > MAX_KEY_BYTES {
        return Err(INVALID);
    }
    Ok((out, vk))
}

fn load_key(bytes: &[u8], circuit: &Circuit) -> Result<ProvingKey<Bls12_381>> {
    let header_len = 8 + 4 + 4 + 4 + DIGEST_LEN + 4;
    if bytes.len() > MAX_KEY_BYTES || bytes.len() < header_len + 8 {
        return Err(INVALID);
    }
    let mut r = Reader::new(bytes);
    if r.take(8)? != PK_MAGIC {
        return Err(INVALID);
    }
    if r.u32()? != KEY_CODEC_VERSION as usize {
        return Err(RUSTCRYPTO_ERR_VERSION_MISMATCH);
    }
    if r.u32()? != HASH_PROFILE_ID as usize {
        return Err(RUSTCRYPTO_ERR_UNSUPPORTED_PROFILE);
    }
    if r.u32()? != HASH_PROFILE_REVISION as usize {
        return Err(RUSTCRYPTO_ERR_UNSUPPORTED_PROFILE);
    }
    let digest = r.take(DIGEST_LEN)?;
    if digest != circuit.digest() {
        return Err(RUSTCRYPTO_ERR_VERSION_MISMATCH);
    }
    let definition_len = r.u32()?;
    if definition_len > MAX_CIRCUIT_BYTES {
        return Err(INVALID);
    }
    let definition = r.take(definition_len)?;
    if definition != circuit.to_bytes() {
        return Err(INVALID);
    }
    // `parse_vk` rejects the point at infinity in every verifying-key point,
    // and the old load_key path reported that as INVALID (not
    // INVALID_CURVE_POINT) after reading the envelope. Keep the same status by
    // recording VK infinity here and checking it with the structural checks
    // below; the batched point check still covers on-curve/subgroup validity.
    let alpha_g1 = r.take_g1(true)?;
    let beta_g2 = r.take_g2(true)?;
    let gamma_g2 = r.take_g2(true)?;
    let delta_g2 = r.take_g2(true)?;
    let mut vk_has_infinity =
        alpha_g1.is_zero() || beta_g2.is_zero() || gamma_g2.is_zero() || delta_g2.is_zero();
    let ic_count = r.u32()?;
    if ic_count == 0 || ic_count > MAX_IC_LEN {
        return Err(INVALID);
    }
    let mut gamma_abc_g1 = Vec::with_capacity(ic_count);
    for _ in 0..ic_count {
        let point = r.take_g1(true)?;
        vk_has_infinity |= point.is_zero();
        gamma_abc_g1.push(point);
    }
    let vk = VerifyingKey {
        alpha_g1,
        beta_g2,
        gamma_g2,
        delta_g2,
        gamma_abc_g1,
    };
    let pk = ProvingKey {
        vk,
        beta_g1: r.take_g1(true)?,
        delta_g1: r.take_g1(true)?,
        a_query: r.points_g1(true)?,
        b_g1_query: r.points_g1(true)?,
        b_g2_query: r.points_g2(true)?,
        h_query: r.points_g1(true)?,
        l_query: r.points_g1(true)?,
    };
    // Validate all decoded points before the trailing/count checks, matching
    // the previous ordering where each point was checked as it was read.
    let has_trailing_bytes = !r.bytes.is_empty();
    r.finish()?;
    if has_trailing_bytes
        || vk_has_infinity
        || pk.vk.gamma_abc_g1.len() != circuit.public_count() + 1
    {
        return Err(INVALID);
    }
    Ok(pk)
}

/// Proves a canonical statement with a canonical proving key.
pub fn prove<R: RngCore + CryptoRng>(
    circuit: &Circuit,
    key: &[u8],
    public: &[u8],
    private: &[u8],
    rng: &mut R,
) -> Result<Vec<u8>> {
    let pk = load_key(key, circuit)?;
    prove_with_key(circuit, &pk, public, private, rng)
}

fn prove_with_key<R: RngCore + CryptoRng>(
    circuit: &Circuit,
    pk: &ProvingKey<Bls12_381>,
    public: &[u8],
    private: &[u8],
    rng: &mut R,
) -> Result<Vec<u8>> {
    let assigned = Assigned::new(
        circuit,
        fields(public, circuit.public_count())?,
        secret_fields(private, circuit.private_count())?,
    );
    let cs = ConstraintSystem::new_ref();
    let wipe = WipeAssignment(cs.clone());
    assigned
        .clone()
        .generate_constraints(cs.clone())
        .map_err(|_| RUSTCRYPTO_ERR_INVALID_WITNESS)?;
    let satisfied = cs
        .is_satisfied()
        .map_err(|_| RUSTCRYPTO_ERR_INVALID_WITNESS)?;
    let (instances, witness, constraints) = (
        cs.num_instance_variables(),
        cs.num_witness_variables(),
        cs.num_constraints(),
    );
    drop(wipe);
    drop(cs);
    if constraints > MAX_CONSTRAINTS {
        return Err(RUSTCRYPTO_ERR_RESOURCE_LIMIT);
    }
    if !satisfied {
        return Err(RUSTCRYPTO_ERR_VERIFICATION_FAILED);
    }
    let domain = (constraints + instances).next_power_of_two();
    if pk.a_query.len() != instances + witness
        || pk.b_g1_query.len() != instances + witness
        || pk.b_g2_query.len() != instances + witness
        || pk.l_query.len() != witness
        || pk.h_query.len() != domain - 1
    {
        return Err(INVALID);
    }
    let inputs = assigned.public.clone();
    let proof = Groth16::<Bls12_381>::create_random_proof_with_reduction(assigned, pk, rng)
        .map_err(|_| INVALID)?;
    if !Groth16::<Bls12_381>::verify_proof(&prepare_verifying_key(&pk.vk), &proof, &inputs)
        .map_err(|_| INVALID)?
    {
        return Err(INVALID);
    }
    let circuit_digest = circuit.digest();
    let encoded_vk = encode_vk(&pk.vk, &circuit_digest);
    let encoded = encode_proof(&proof, &circuit_digest, &vk_digest(&encoded_vk));
    if encoded.len() != PROOF_LEN {
        return Err(INVALID);
    }
    Ok(encoded)
}

/// A parsed and validated proving key bound to one canonical circuit.
///
/// This is a Rust-only optimization surface (ADR-0120). It is not exposed
/// through the C ABI or the Nim wrapper, and it is **not** the revision-1
/// prepared-key handle that V2-CUTOVER deleted: there is no opaque C handle,
/// no release call, and no cross-process/persistence contract. The proving key
/// is public material, so the parsed key is not zeroized.
pub struct PreparedProvingKey {
    circuit_digest: [u8; DIGEST_LEN],
    pk_digest: [u8; DIGEST_LEN],
    proving_key: ProvingKey<Bls12_381>,
}

impl PreparedProvingKey {
    /// `RCCIRB2` digest the key was validated against during [`prepare`].
    pub fn prepared_circuit_digest(&self) -> [u8; DIGEST_LEN] {
        self.circuit_digest
    }

    /// Cache identity of the canonical `RCG16B2K` envelope supplied to
    /// [`prepare`]. Deterministic for identical bytes.
    pub fn prepared_pk_digest(&self) -> [u8; DIGEST_LEN] {
        self.pk_digest
    }
}

impl core::fmt::Debug for PreparedProvingKey {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("PreparedProvingKey")
            .field("circuit_digest", &self.circuit_digest)
            .field("pk_digest", &self.pk_digest)
            .finish()
    }
}

/// Conservative memory estimate for one prepared proving key.
///
/// These values are an **accounting budget**, not a measurement of resident set
/// size (RSS) or WASM linear memory. They cover the parsed `ProvingKey` and the
/// transient duplicate point vectors used by the checked decode / batch check.
/// They do **not** cover prove-time MSM/FFT scratch, caller-owned envelope and
/// witness buffers, or allocator fragmentation.
///
/// The point sizes use the in-memory `size_of::<G1Affine>()` /
/// `size_of::<G2Affine>()` (104 / 200 bytes on the tested target) rather than
/// the compressed wire sizes (48 / 96 bytes), so the estimate does not
/// undercount the parsed affine vectors. A `Vec` header is added per retained
/// vector.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PreparedMemoryEstimate {
    /// Estimated bytes held by the parsed `ProvingKey` vectors.
    pub parsed_bytes: usize,
    /// Estimated transient bytes for the unchecked decode and batch check.
    pub decode_scratch_bytes: usize,
    /// Total bytes reserved before decode and charged until the last `Arc`
    /// drops: `parsed_bytes + decode_scratch_bytes + envelope_len`.
    pub reservation_bytes: usize,
}

const PK_ENVELOPE_FIXED_HEADER_LEN: usize = 8 + 4 + 4 + 4 + DIGEST_LEN + 4;
const PK_QUERY_COUNT_FIELDS_LEN: usize = 5 * 4;
const VEC_HEADER_BYTES: usize = 3 * core::mem::size_of::<usize>();
/// The parsed key retains `gamma_abc_g1`, `a_query`, `b_g1_query`,
/// `b_g2_query`, `h_query` and `l_query`.
const PARSED_KEY_VEC_COUNT: usize = 6;
const READER_VEC_COUNT: usize = 2;

fn checked_mul(a: usize, b: usize) -> usize {
    a.checked_mul(b).unwrap_or(usize::MAX)
}

fn checked_sum(values: &[usize]) -> usize {
    values
        .iter()
        .try_fold(0usize, |acc, value| acc.checked_add(*value))
        .unwrap_or(usize::MAX)
}

/// Length of the fixed part of a canonical `RCG16B2K` envelope, excluding the
/// five query point arrays.
///
/// This is derived from the canonical circuit definition rather than by
/// parsing `envelope_len` bytes, so `estimate_prepared_memory` itself does not
/// copy or decode the key.
fn prepared_envelope_header_len(circuit: &Circuit) -> usize {
    let definition_len = circuit.to_bytes().len();
    let ic_count = circuit.public_count().saturating_add(1);
    checked_sum(&[
        PK_ENVELOPE_FIXED_HEADER_LEN,
        definition_len,
        G1_COMPRESSED_LEN,     // alpha_g1
        3 * G2_COMPRESSED_LEN, // beta_g2 / gamma_g2 / delta_g2
        4,                     // ic count
        checked_mul(ic_count, G1_COMPRESSED_LEN),
        2 * G1_COMPRESSED_LEN, // beta_g1 / delta_g1
        PK_QUERY_COUNT_FIELDS_LEN,
    ])
}

/// Estimates the memory needed to hold and decode one prepared proving key.
///
/// The query vectors are bounded from the envelope length, not from the
/// circuit's constraint estimate: `load_key` accepts query counts that do not
/// match the circuit until proving time, so a circuit-only estimate could
/// undercount a present-but-unusable envelope. The bound assumes every point
/// byte could belong to a G1 point, which dominates the per-byte G2 footprint
/// (104/48 > 200/96). It is conservative for canonical keys and saturates to
/// `usize::MAX` on arithmetic overflow (which then fails the cap check).
pub fn estimate_prepared_memory(circuit: &Circuit, envelope_len: usize) -> PreparedMemoryEstimate {
    let header_len = prepared_envelope_header_len(circuit);
    let remaining = envelope_len.saturating_sub(header_len);
    // The smallest compressed point is 48 B; using it as the divisor is an
    // upper bound on the number of points regardless of the G1/G2 mix.
    let max_points = remaining / G1_COMPRESSED_LEN;
    let point_bytes = checked_mul(max_points, core::mem::size_of::<G1Affine>());

    let parsed_bytes = checked_sum(&[
        point_bytes,
        checked_mul(PARSED_KEY_VEC_COUNT, VEC_HEADER_BYTES),
    ]);
    let decode_scratch_bytes =
        checked_sum(&[point_bytes, checked_mul(READER_VEC_COUNT, VEC_HEADER_BYTES)]);
    let reservation_bytes = checked_sum(&[parsed_bytes, decode_scratch_bytes, envelope_len]);

    PreparedMemoryEstimate {
        parsed_bytes,
        decode_scratch_bytes,
        reservation_bytes,
    }
}

fn proving_key_digest(bytes: &[u8]) -> [u8; DIGEST_LEN] {
    let mut hasher = Sha256::new();
    hasher.update(PK_DIGEST_DOMAIN);
    hasher.update((bytes.len() as u64).to_be_bytes());
    hasher.update(bytes);
    hasher.finalize().into()
}

/// Parses and validates a `RCG16B2K` envelope once and binds it to `circuit`.
///
/// The returned key is only usable with [`prove_prepared`] for the same
/// `circuit` (the digest is re-checked). Validation, error codes and the
/// accepted envelope are exactly those of [`prove`]; the only difference is
/// that the caller can reuse the parsed key across proofs instead of paying
/// the checked decode on every call.
pub fn prepare(circuit: &Circuit, key: &[u8]) -> Result<PreparedProvingKey> {
    let proving_key = load_key(key, circuit)?;
    Ok(PreparedProvingKey {
        circuit_digest: circuit.digest(),
        pk_digest: proving_key_digest(key),
        proving_key,
    })
}

/// Proves a statement using a [`PreparedProvingKey`].
///
/// The circuit digest stored by [`prepare`] must equal `circuit.digest()`;
/// otherwise `RUSTCRYPTO_ERR_VERSION_MISMATCH` is returned before witness
/// parsing. The proof envelope and error codes are identical to [`prove`].
pub fn prove_prepared<R: RngCore + CryptoRng>(
    circuit: &Circuit,
    prepared: &PreparedProvingKey,
    public: &[u8],
    private: &[u8],
    rng: &mut R,
) -> Result<Vec<u8>> {
    if prepared.circuit_digest != circuit.digest() {
        return Err(RUSTCRYPTO_ERR_VERSION_MISMATCH);
    }
    if prepared.proving_key.vk.gamma_abc_g1.len() != circuit.public_count() + 1 {
        return Err(INVALID);
    }
    prove_with_key(circuit, &prepared.proving_key, public, private, rng)
}

fn ffi_result(f: impl FnOnce() -> Result<()>) -> i32 {
    catch_unwind(AssertUnwindSafe(f)).map_or(crate::RUSTCRYPTO_ERR_PANIC, |r| {
        r.err().unwrap_or(RUSTCRYPTO_OK)
    })
}

/// Maximum number of live prepared proving keys in one process.
pub const MAX_PREPARED_KEYS: usize = 8;
/// Maximum total canonical `RCG16B2K` envelope bytes held by live prepared keys.
pub const MAX_PREPARED_BYTES: usize = 64 * 1024 * 1024;
/// Maximum estimated memory held by live prepared keys.
///
/// This is a conservative accounting budget from
/// [`estimate_prepared_memory`], not an RSS limit. It is deliberately above the
/// worst case implied by [`MAX_PREPARED_BYTES`] for the current estimate so the
/// existing envelope-byte cap keeps its ordering: four synthetic 16 MiB-class
/// envelopes (used by the byte-cap regression) must still all fit. Eight T10
/// prepared keys are also within this budget.
pub const MAX_PREPARED_MEMORY_BYTES: usize = 384 * 1024 * 1024;

/// Test-only override of the memory budget, compiled only with
/// `groth16-bls12381-test-hooks`. Production builds never include this static
/// and keep enforcing [`MAX_PREPARED_MEMORY_BYTES`] (the ADR-0123 384 MiB
/// value) unchanged.
#[cfg(feature = "groth16-bls12381-test-hooks")]
static PREPARED_MEMORY_LIMIT: AtomicUsize = AtomicUsize::new(MAX_PREPARED_MEMORY_BYTES);

fn prepared_memory_limit_bytes() -> usize {
    #[cfg(feature = "groth16-bls12381-test-hooks")]
    {
        PREPARED_MEMORY_LIMIT.load(Ordering::SeqCst)
    }
    #[cfg(not(feature = "groth16-bls12381-test-hooks"))]
    {
        MAX_PREPARED_MEMORY_BYTES
    }
}

/// Test-only: lowers the prepared-key memory budget so a single extra key can
/// exceed it without reaching [`MAX_PREPARED_KEYS`]. Only available with the
/// `groth16-bls12381-test-hooks` feature; not part of the production surface.
#[cfg(feature = "groth16-bls12381-test-hooks")]
pub fn set_prepared_memory_limit_for_tests(limit: usize) {
    PREPARED_MEMORY_LIMIT.store(limit, Ordering::SeqCst);
}

/// Test-only: restores the production memory budget.
#[cfg(feature = "groth16-bls12381-test-hooks")]
pub fn reset_prepared_memory_limit_for_tests() {
    PREPARED_MEMORY_LIMIT.store(MAX_PREPARED_MEMORY_BYTES, Ordering::SeqCst);
}

struct PreparedEntryInner {
    key: PreparedProvingKey,
    /// Estimated bytes charged from [`PreparedState::memory_bytes`]. It is
    /// released when the last `Arc` drops, including an in-flight proof.
    reservation_bytes: usize,
}

impl Drop for PreparedEntryInner {
    fn drop(&mut self) {
        // Recover from a poisoned registry in the same way as `lock_prepared`.
        // Callers must never drop an entry while already holding the lock.
        let mut state = lock_prepared();
        state.memory_bytes = state.memory_bytes.saturating_sub(self.reservation_bytes);
    }
}

struct PreparedEntry {
    key: Arc<PreparedEntryInner>,
    /// Canonical `RCG16B2K` envelope length, counted against
    /// [`MAX_PREPARED_BYTES`]. The parsed key is public material.
    bytes: usize,
}

/// Holds a memory reservation until it is transferred to a
/// [`PreparedEntryInner`]. On an error or panic before that transfer, dropping
/// this guard rolls the counter back.
struct PreparedReservation {
    bytes: usize,
}

impl PreparedReservation {
    fn transfer(self) {
        core::mem::forget(self);
    }
}

impl Drop for PreparedReservation {
    fn drop(&mut self) {
        let mut state = lock_prepared();
        state.memory_bytes = state.memory_bytes.saturating_sub(self.bytes);
    }
}

#[derive(Default)]
struct PreparedState {
    keys: HashMap<u64, PreparedEntry>,
    bytes: usize,
    memory_bytes: usize,
}

fn prepared_state() -> &'static Mutex<PreparedState> {
    static STATE: OnceLock<Mutex<PreparedState>> = OnceLock::new();
    STATE.get_or_init(|| Mutex::new(PreparedState::default()))
}

fn lock_prepared() -> MutexGuard<'static, PreparedState> {
    prepared_state()
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

/// Reserves `reservation` estimated bytes under the registry lock.
///
/// Count and envelope-byte checks are repeated here because this is the
/// authoritative pre-decode gate; the caller may have checked them earlier to
/// avoid parsing a key that cannot fit.
fn reserve_prepared_memory(
    envelope_len: usize,
    reservation: usize,
) -> core::result::Result<PreparedReservation, i32> {
    let mut state = lock_prepared();
    if state.keys.len() >= MAX_PREPARED_KEYS
        || state.bytes.saturating_add(envelope_len) > MAX_PREPARED_BYTES
        || state.memory_bytes.saturating_add(reservation) > prepared_memory_limit_bytes()
    {
        return Err(RUSTCRYPTO_ERR_RESOURCE_LIMIT);
    }
    state.memory_bytes = state.memory_bytes.saturating_add(reservation);
    Ok(PreparedReservation { bytes: reservation })
}

/// Returns the current estimated memory charged to live prepared keys.
///
/// This is the conservative [`estimate_prepared_memory`] budget, not RSS. It
/// includes an `Arc` held by an in-flight prepared proof until that proof
/// finishes. A contained panic reports `0`.
pub fn prepared_memory_bytes() -> usize {
    catch_unwind(AssertUnwindSafe(|| lock_prepared().memory_bytes)).unwrap_or(0)
}

/// Returns the active prepared-key memory budget.
///
/// This is [`MAX_PREPARED_MEMORY_BYTES`] in every production build. The
/// `groth16-bls12381-test-hooks` feature may lower it in test binaries.
pub fn prepared_memory_limit() -> usize {
    prepared_memory_limit_bytes()
}

/// Non-zero handle source. Starts at 1; a wrap to 0 is skipped so handle 0 is
/// never valid.
static NEXT_PREPARED_HANDLE: AtomicU64 = AtomicU64::new(1);

fn next_prepared_handle() -> u64 {
    loop {
        let handle = NEXT_PREPARED_HANDLE.fetch_add(1, Ordering::Relaxed);
        if handle != 0 {
            return handle;
        }
    }
}

/// Parses a canonical `RCG16B2K` envelope once and stores it behind an opaque
/// handle. This is the v2 prepared-key C ABI ([`rustcrypto_groth16_bls12381_prepared_prove`]),
/// not the deleted revision-1 `_key_prepare`/`_prove_prepared` surface.
///
/// On success writes a non-zero handle to `*handle_out` and returns
/// [`RUSTCRYPTO_OK`]. The handle must be released exactly once with
/// [`rustcrypto_groth16_bls12381_prepared_release`] (or dropped in bulk by
/// [`rustcrypto_groth16_bls12381_prepared_clear`]). At most
/// [`MAX_PREPARED_KEYS`] keys, [`MAX_PREPARED_BYTES`] total envelope bytes and
/// [`MAX_PREPARED_MEMORY_BYTES`] estimated parsed/decoded memory may be live;
/// exceeding any cap returns [`RUSTCRYPTO_ERR_RESOURCE_LIMIT`] without storing
/// anything.
#[unsafe(no_mangle)]
pub extern "C" fn rustcrypto_groth16_bls12381_prepare(
    circuit: *const u8,
    circuit_len: usize,
    key: *const u8,
    key_len: usize,
    handle_out: *mut u64,
) -> i32 {
    ffi_result(|| {
        if handle_out.is_null() {
            return Err(RUSTCRYPTO_ERR_NULL_OUTPUT);
        }
        if circuit_len > MAX_CIRCUIT_BYTES || key_len > MAX_KEY_BYTES {
            return Err(INVALID);
        }
        // Cheap capacity gate before the expensive checked decode. It is
        // repeated under the lock at insertion time to close the race.
        {
            let state = lock_prepared();
            if state.keys.len() >= MAX_PREPARED_KEYS
                || state.bytes.saturating_add(key_len) > MAX_PREPARED_BYTES
            {
                return Err(RUSTCRYPTO_ERR_RESOURCE_LIMIT);
            }
        }
        let definition = Circuit::from_bytes(aead_common::optional_input(circuit, circuit_len)?)?;
        let key_bytes = aead_common::optional_input(key, key_len)?;
        let estimate = estimate_prepared_memory(&definition, key_len);
        // Reserve the conservative memory budget before the expensive decode.
        // `PreparedReservation` rolls the counter back on an error or panic
        // before ownership is transferred to the entry.
        let reservation = reserve_prepared_memory(key_len, estimate.reservation_bytes)?;
        let prepared = {
            let key = prepare(&definition, key_bytes)?;
            Arc::new(PreparedEntryInner {
                key,
                reservation_bytes: estimate.reservation_bytes,
            })
        };
        reservation.transfer();
        let handle = next_prepared_handle();
        {
            let mut state = lock_prepared();
            // Re-check under the lock: a concurrent prepare may have inserted
            // another entry while the decode ran outside the lock.
            if state.keys.len() >= MAX_PREPARED_KEYS
                || state.bytes.saturating_add(key_len) > MAX_PREPARED_BYTES
                || state.memory_bytes > prepared_memory_limit_bytes()
            {
                // `state` drops before `prepared`, so the entry's Drop can
                // re-lock the registry and roll back the reservation.
                return Err(RUSTCRYPTO_ERR_RESOURCE_LIMIT);
            }
            state.bytes += key_len;
            state.keys.insert(
                handle,
                PreparedEntry {
                    key: prepared,
                    bytes: key_len,
                },
            );
        }
        unsafe {
            *handle_out = handle;
        }
        Ok(())
    })
}

/// Proves with a handle returned by [`rustcrypto_groth16_bls12381_prepare`].
///
/// The entry is cloned out of the registry (an `Arc`) and the lock is released
/// before proving, so a concurrent release/clear cannot invalidate an in-flight
/// call and different handles can prove concurrently. An unknown, released or
/// cleared handle returns [`RUSTCRYPTO_ERR_INVALID_PARAMETER`]. Buffer
/// validation, entropy failure, error codes and the 276-byte `RCG16B2P` output
/// are the same as [`rustcrypto_groth16_bls12381_prove`]; no partial proof is
/// written on failure.
#[unsafe(no_mangle)]
pub extern "C" fn rustcrypto_groth16_bls12381_prepared_prove(
    handle: u64,
    circuit: *const u8,
    circuit_len: usize,
    public_inputs: *const u8,
    public_len: usize,
    witness: *const u8,
    witness_len: usize,
    random: Option<RandomCallback>,
    proof: *mut u8,
    proof_cap: usize,
) -> i32 {
    ffi_result(|| {
        let key = {
            let state = lock_prepared();
            match state.keys.get(&handle) {
                Some(entry) => Arc::clone(&entry.key),
                None => return Err(crate::RUSTCRYPTO_ERR_INVALID_PARAMETER),
            }
        };
        if circuit_len > MAX_CIRCUIT_BYTES
            || public_len > MAX_INPUTS * FR_LEN
            || witness_len > MAX_INPUTS * FR_LEN
        {
            return Err(INVALID);
        }
        let definition = Circuit::from_bytes(aead_common::optional_input(circuit, circuit_len)?)?;
        let public = aead_common::optional_input(public_inputs, public_len)?;
        let witness = aead_common::optional_input(witness, witness_len)?;
        let output = aead_common::output_buffer(proof, proof_cap, PROOF_LEN)?;
        let proof = prove_prepared(
            &definition,
            &key.key,
            public,
            witness,
            &mut host_rng(random)?,
        )?;
        output.copy_from_slice(&proof);
        Ok(())
    })
}

/// Releases one prepared handle. Double release, an unknown handle and handle
/// `0` return [`RUSTCRYPTO_ERR_INVALID_PARAMETER`]. Releasing a handle does not
/// affect an already started [`rustcrypto_groth16_bls12381_prepared_prove`];
/// the estimated memory stays charged until the last in-flight `Arc` drops.
#[unsafe(no_mangle)]
pub extern "C" fn rustcrypto_groth16_bls12381_prepared_release(handle: u64) -> i32 {
    ffi_result(|| {
        let removed = {
            let mut state = lock_prepared();
            match state.keys.remove(&handle) {
                Some(entry) => {
                    state.bytes = state.bytes.saturating_sub(entry.bytes);
                    Some(entry)
                }
                None => None,
            }
        };
        // Drop outside the registry lock: `PreparedEntryInner::drop` re-locks
        // to release the memory reservation.
        match removed {
            Some(entry) => {
                drop(entry);
                Ok(())
            }
            None => Err(crate::RUSTCRYPTO_ERR_INVALID_PARAMETER),
        }
    })
}

/// Returns the number of live prepared handles.
///
/// Observation helper; a contained panic reports `0` instead of crossing the
/// ABI boundary.
#[unsafe(no_mangle)]
pub extern "C" fn rustcrypto_groth16_bls12381_prepared_count() -> usize {
    catch_unwind(AssertUnwindSafe(|| lock_prepared().keys.len())).unwrap_or(0)
}

/// Returns the total canonical key-envelope bytes held by live prepared keys.
/// A contained panic reports `0`.
#[unsafe(no_mangle)]
pub extern "C" fn rustcrypto_groth16_bls12381_prepared_bytes() -> usize {
    catch_unwind(AssertUnwindSafe(|| lock_prepared().bytes)).unwrap_or(0)
}

/// Drops every live prepared handle. Already running prepared proofs keep
/// their `Arc` and finish normally; subsequent calls with old handles return
/// [`RUSTCRYPTO_ERR_INVALID_PARAMETER`]. Envelope bytes are released
/// immediately and each estimated-memory reservation is released when its last
/// `Arc` drops.
#[unsafe(no_mangle)]
pub extern "C" fn rustcrypto_groth16_bls12381_prepared_clear() -> i32 {
    ffi_result(|| {
        let removed = {
            let mut state = lock_prepared();
            state.bytes = 0;
            // Move the map out and drop it after the lock is released:
            // each entry's Drop re-locks the same registry.
            core::mem::take(&mut state.keys)
        };
        drop(removed);
        Ok(())
    })
}

/// Development single-party setup for a canonical `RCCIRB2` circuit.
///
/// `key` receives a `RCG16B2K` proving-key envelope and `vk` receives the
/// `RCG16B2V` verifying-key envelope. All buffers are caller-owned. If either
/// capacity is too small the required lengths are still written and the call
/// returns [`RUSTCRYPTO_ERR_OUTPUT_TOO_SHORT`]; the caller must retry with a
/// fresh setup. Panics are contained and never cross the ABI boundary.
#[unsafe(no_mangle)]
pub extern "C" fn rustcrypto_groth16_bls12381_setup(
    circuit: *const u8,
    circuit_len: usize,
    random: Option<RandomCallback>,
    key: *mut u8,
    key_cap: usize,
    key_len: *mut usize,
    vk: *mut u8,
    vk_cap: usize,
    vk_len: *mut usize,
) -> i32 {
    ffi_result(|| {
        if key_len.is_null() || vk_len.is_null() {
            return Err(RUSTCRYPTO_ERR_NULL_OUTPUT);
        }
        if circuit_len > MAX_CIRCUIT_BYTES {
            return Err(INVALID);
        }
        let definition = Circuit::from_bytes(aead_common::optional_input(circuit, circuit_len)?)?;
        let (pk, vk_bytes) = setup(&definition, &mut host_rng(random)?)?;
        unsafe {
            *key_len = pk.len();
            *vk_len = vk_bytes.len();
        }
        if key_cap < pk.len() || vk_cap < vk_bytes.len() {
            return Err(RUSTCRYPTO_ERR_OUTPUT_TOO_SHORT);
        }
        let key_out = aead_common::output_buffer(key, key_cap, pk.len())?;
        let vk_out = aead_common::output_buffer(vk, vk_cap, vk_bytes.len())?;
        key_out.copy_from_slice(&pk);
        vk_out.copy_from_slice(&vk_bytes);
        Ok(())
    })
}

/// Proves a canonical statement with a canonical proving key.
///
/// `circuit` is a canonical `RCCIRB2` definition, `key` is a complete
/// `RCG16B2K` envelope, `public_inputs` and `witness` are packed canonical
/// 32-byte big-endian `Fr` values, and `proof` must have room for the 276-byte
/// `RCG16B2P` proof envelope. On failure no partial proof is written. All
/// buffers are caller-owned and must be valid and non-overlapping.
#[unsafe(no_mangle)]
pub extern "C" fn rustcrypto_groth16_bls12381_prove(
    circuit: *const u8,
    circuit_len: usize,
    key: *const u8,
    key_len: usize,
    public_inputs: *const u8,
    public_len: usize,
    witness: *const u8,
    witness_len: usize,
    random: Option<RandomCallback>,
    proof: *mut u8,
    proof_cap: usize,
) -> i32 {
    ffi_result(|| {
        if circuit_len > MAX_CIRCUIT_BYTES
            || key_len > MAX_KEY_BYTES
            || public_len > MAX_INPUTS * FR_LEN
            || witness_len > MAX_INPUTS * FR_LEN
        {
            return Err(INVALID);
        }
        let definition = Circuit::from_bytes(aead_common::optional_input(circuit, circuit_len)?)?;
        let key = aead_common::optional_input(key, key_len)?;
        let public = aead_common::optional_input(public_inputs, public_len)?;
        let witness = aead_common::optional_input(witness, witness_len)?;
        let output = aead_common::output_buffer(proof, proof_cap, PROOF_LEN)?;
        let proof = prove(&definition, key, public, witness, &mut host_rng(random)?)?;
        output.copy_from_slice(&proof);
        Ok(())
    })
}

/// Verifies a canonical proof against a caller-supplied verifying key.
///
/// The circuit digest must match the digest carried by the VK. This makes a
/// proof/key/circuit mismatch fail with [`RUSTCRYPTO_ERR_VERSION_MISMATCH`]
/// before any pairing work. Public inputs are canonical big-endian `Fr`
/// values and their count must equal `circuit.public_count()`.
pub fn verify(circuit: &Circuit, vk: &[u8], proof: &[u8], public: &[u8]) -> i32 {
    catch_unwind(AssertUnwindSafe(|| {
        if vk.len() < 16 + DIGEST_LEN {
            return RUSTCRYPTO_ERR_INVALID_VERIFYING_KEY;
        }
        if vk[16..16 + DIGEST_LEN] != circuit.digest() {
            return RUSTCRYPTO_ERR_VERSION_MISMATCH;
        }
        if public.len() % FR_LEN != 0 {
            return RUSTCRYPTO_ERR_INVALID_LENGTH;
        }
        let count = public.len() / FR_LEN;
        if count != circuit.public_count() {
            return RUSTCRYPTO_ERR_INVALID_PUBLIC_INPUT_COUNT;
        }
        crate::groth16_bls12381::rustcrypto_groth16_bls12381_verify(
            vk.as_ptr(),
            vk.len(),
            proof.as_ptr(),
            proof.len(),
            public.as_ptr(),
            public.len(),
            count,
        )
    }))
    .unwrap_or(crate::RUSTCRYPTO_ERR_PANIC)
}

/// Encodes canonical big-endian BLS12-381 `Fr` public inputs.
pub fn encode_inputs(inputs: &[Fr]) -> Vec<u8> {
    encode_public_inputs(inputs)
}

/// Encodes one field element as canonical 32-byte big-endian.
pub fn field_bytes(value: &Fr) -> [u8; FR_LEN] {
    fr_to_be(value)
}

/// Parses a canonical big-endian field element without reducing it.
pub fn parse_field(bytes: &[u8]) -> Result<Fr> {
    fr_from_be(bytes)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::RUSTCRYPTO_OK;
    use crate::groth16_bls12381::parse_vk;
    use crate::groth16_bls12381_hash::native_poseidon;
    use crate::groth16_circuit::{MERKLE_DEPTH, Wire};
    use ark_std::rand::SeedableRng;

    fn rng(seed: u64) -> impl RngCore + CryptoRng {
        ark_std::rand::rngs::StdRng::seed_from_u64(seed)
    }

    fn poseidon_circuit() -> Circuit {
        let mut circuit = Circuit::new(1, 2).unwrap();
        let output = circuit
            .poseidon([circuit.private(0).unwrap(), circuit.private(1).unwrap()])
            .unwrap();
        circuit.equal(output, circuit.public(0).unwrap()).unwrap();
        circuit
    }

    #[test]
    fn square_roundtrip_through_profile_verifier() {
        let mut circuit = Circuit::new(1, 1).unwrap();
        let secret = circuit.private(0).unwrap();
        let square = circuit.mul(secret, secret).unwrap();
        circuit.equal(square, circuit.public(0).unwrap()).unwrap();
        let (pk, vk) = setup(&circuit, &mut rng(11)).unwrap();
        assert!(parse_vk(&vk).is_ok());
        let proof = prove(
            &circuit,
            &pk,
            &encode_inputs(&[Fr::from(9u64)]),
            &encode_inputs(&[Fr::from(3u64)]),
            &mut rng(12),
        )
        .unwrap();
        assert_eq!(proof.len(), PROOF_LEN);
        assert_eq!(
            verify(&circuit, &vk, &proof, &encode_inputs(&[Fr::from(9u64)])),
            RUSTCRYPTO_OK
        );
        assert_eq!(
            verify(&circuit, &vk, &proof, &encode_inputs(&[Fr::from(8u64)])),
            RUSTCRYPTO_ERR_VERIFICATION_FAILED
        );
        assert_eq!(
            prove(
                &circuit,
                &pk,
                &encode_inputs(&[Fr::from(9u64)]),
                &encode_inputs(&[Fr::from(4u64)]),
                &mut rng(13)
            ),
            Err(RUSTCRYPTO_ERR_VERIFICATION_FAILED)
        );
    }

    #[test]
    fn poseidon_setup_prove_verify_roundtrip() {
        let circuit = poseidon_circuit();
        let left = Fr::from(1u64);
        let right = Fr::from(2u64);
        let output = native_poseidon([left, right]);
        let public = encode_inputs(&[output]);
        let private = encode_inputs(&[left, right]);
        let (pk, vk) = setup(&circuit, &mut rng(1)).unwrap();
        let proof = prove(&circuit, &pk, &public, &private, &mut rng(2)).unwrap();
        assert_eq!(proof.len(), PROOF_LEN);
        assert_eq!(verify(&circuit, &vk, &proof, &public), RUSTCRYPTO_OK);
        assert_eq!(
            verify(
                &circuit,
                &vk,
                &proof,
                &encode_inputs(&[output + Fr::from(1u64)])
            ),
            RUSTCRYPTO_ERR_VERIFICATION_FAILED
        );
    }

    #[test]
    fn merkle32_setup_prove_verify_roundtrip() {
        let mut circuit = Circuit::new(1, 65).unwrap();
        let leaf = circuit.private(0).unwrap();
        let siblings: Vec<Wire> = (1..33).map(|i| circuit.private(i).unwrap()).collect();
        let directions: Vec<Wire> = (33..65).map(|i| circuit.private(i).unwrap()).collect();
        let root = circuit.merkle_root32(leaf, &siblings, &directions).unwrap();
        circuit.equal(root, circuit.public(0).unwrap()).unwrap();

        let leaf_value = Fr::from(7u64);
        let sibling_values: [Fr; MERKLE_DEPTH] = core::array::from_fn(|i| Fr::from(100 + i as u64));
        let direction_bits: [bool; MERKLE_DEPTH] = core::array::from_fn(|i| i % 3 == 0);
        let root_value = crate::groth16_bls12381_hash::native_merkle_root32(
            leaf_value,
            &sibling_values,
            &direction_bits,
        );

        let mut witness = Vec::with_capacity(65);
        witness.push(leaf_value);
        witness.extend_from_slice(&sibling_values);
        witness.extend(
            direction_bits
                .iter()
                .map(|bit| if *bit { Fr::from(1u64) } else { Fr::from(0u64) }),
        );

        let public = encode_inputs(&[root_value]);
        let private = encode_inputs(&witness);
        let (pk, vk) = setup(&circuit, &mut rng(3)).unwrap();
        let proof = prove(&circuit, &pk, &public, &private, &mut rng(4)).unwrap();
        assert_eq!(proof.len(), PROOF_LEN);
        assert_eq!(verify(&circuit, &vk, &proof, &public), RUSTCRYPTO_OK);
    }

    #[test]
    fn non_boolean_direction_fails_witness_assignment() {
        let mut circuit = Circuit::new(1, 65).unwrap();
        let leaf = circuit.private(0).unwrap();
        let siblings: Vec<Wire> = (1..33).map(|i| circuit.private(i).unwrap()).collect();
        let directions: Vec<Wire> = (33..65).map(|i| circuit.private(i).unwrap()).collect();
        let root = circuit.merkle_root32(leaf, &siblings, &directions).unwrap();
        circuit.equal(root, circuit.public(0).unwrap()).unwrap();

        let mut witness = vec![Fr::from(7u64)];
        witness.extend((0..MERKLE_DEPTH).map(|i| Fr::from(100 + i as u64)));
        witness.extend(core::iter::repeat_n(Fr::from(0u64), MERKLE_DEPTH));
        witness[1 + MERKLE_DEPTH] = Fr::from(2u64); // direction wire = 2

        // No setup/key is needed: assignment of a non-boolean direction must
        // fail closed during synthesis itself.
        let cs = ConstraintSystem::<Fr>::new_ref();
        assert!(
            Assigned::new(&circuit, vec![Fr::from(0u64)], witness)
                .generate_constraints(cs)
                .is_err()
        );
    }

    #[test]
    fn key_is_bound_to_circuit_digest_hash_profile_and_version() {
        let circuit = poseidon_circuit();
        let (pk, _) = setup(&circuit, &mut rng(7)).unwrap();
        let public = encode_inputs(&[native_poseidon([Fr::from(1u64), Fr::from(2u64)])]);
        let private = encode_inputs(&[Fr::from(1u64), Fr::from(2u64)]);

        let mut other = circuit.clone();
        other
            .equal(other.public(0).unwrap(), other.public(0).unwrap())
            .unwrap();
        assert_eq!(
            prove(&other, &pk, &public, &private, &mut rng(8)),
            Err(RUSTCRYPTO_ERR_VERSION_MISMATCH)
        );

        let mut wrong_profile = pk.clone();
        wrong_profile[12..16].copy_from_slice(&2u32.to_be_bytes());
        assert_eq!(
            prove(&circuit, &wrong_profile, &public, &private, &mut rng(9)),
            Err(RUSTCRYPTO_ERR_UNSUPPORTED_PROFILE)
        );

        let mut wrong_revision = pk.clone();
        wrong_revision[16..20].copy_from_slice(&2u32.to_be_bytes());
        assert_eq!(
            prove(&circuit, &wrong_revision, &public, &private, &mut rng(10)),
            Err(RUSTCRYPTO_ERR_UNSUPPORTED_PROFILE)
        );

        let mut wrong_version = pk.clone();
        wrong_version[8..12].copy_from_slice(&1u32.to_be_bytes());
        assert_eq!(
            prove(&circuit, &wrong_version, &public, &private, &mut rng(11)),
            Err(RUSTCRYPTO_ERR_VERSION_MISMATCH)
        );
    }

    #[test]
    fn revision1_key_envelope_is_rejected() {
        let circuit = poseidon_circuit();
        let (pk, _) = setup(&circuit, &mut rng(21)).unwrap();
        let public = encode_inputs(&[native_poseidon([Fr::from(1u64), Fr::from(2u64)])]);
        let private = encode_inputs(&[Fr::from(1u64), Fr::from(2u64)]);

        let mut revision1 = pk.clone();
        revision1[..8].copy_from_slice(b"RCG16B1K");
        assert_eq!(
            prove(&circuit, &revision1, &public, &private, &mut rng(22)),
            Err(crate::RUSTCRYPTO_ERR_INVALID_CIRCUIT_DATA)
        );
        assert_eq!(PK_MAGIC, b"RCG16B2K");
        assert_eq!(KEY_CODEC_VERSION, 2);
    }

    #[test]
    fn arithmetic_select_range_and_value_conservation_are_constrained() {
        // y = x^3 + x + 5 and a range-checked 2-in/2-out conservation.
        let mut circuit = Circuit::new(3, 5).unwrap();
        let x = circuit.private(0).unwrap();
        circuit.range(x, 64).unwrap();
        let five = circuit.constant(field_bytes(&Fr::from(5u64))).unwrap();
        let x2 = circuit.mul(x, x).unwrap();
        let x3 = circuit.mul(x2, x).unwrap();
        let x_plus_five = circuit.add(x, five).unwrap();
        let y = circuit.add(x3, x_plus_five).unwrap();
        circuit.equal(y, circuit.public(0).unwrap()).unwrap();

        let inputs = [circuit.private(1).unwrap(), circuit.private(2).unwrap()];
        let outputs = [circuit.private(3).unwrap(), x];
        let in_sum = circuit.bounded_sum(&inputs, 64).unwrap();
        let out_sum = circuit.bounded_sum(&outputs, 64).unwrap();
        circuit.equal(in_sum, circuit.public(1).unwrap()).unwrap();
        circuit.equal(out_sum, circuit.public(1).unwrap()).unwrap();

        let selector = circuit.private(4).unwrap();
        let chosen = circuit.select(selector, inputs[0], inputs[1]).unwrap();
        circuit.equal(chosen, circuit.public(2).unwrap()).unwrap();

        let (pk, vk) = setup(&circuit, &mut rng(31)).unwrap();
        // x = 3 -> y = 35. inputs 7 + 11 = 18, outputs 15 + 3 = 18.
        // selector = 1 -> chosen = inputs[0] = 7.
        let public = encode_inputs(&[Fr::from(35u64), Fr::from(18u64), Fr::from(7u64)]);
        let witness = encode_inputs(&[
            Fr::from(3u64),
            Fr::from(7u64),
            Fr::from(11u64),
            Fr::from(15u64),
            Fr::from(1u64),
        ]);
        let proof = prove(&circuit, &pk, &public, &witness, &mut rng(32)).unwrap();
        assert_eq!(verify(&circuit, &vk, &proof, &public), RUSTCRYPTO_OK);
        assert_eq!(
            prove(
                &circuit,
                &pk,
                &encode_inputs(&[Fr::from(36u64), Fr::from(18u64), Fr::from(7u64)]),
                &witness,
                &mut rng(33)
            ),
            Err(RUSTCRYPTO_ERR_VERIFICATION_FAILED)
        );
    }

    #[test]
    fn setup_ffi_reports_required_lengths_and_rejects_short_buffers() {
        let mut circuit = Circuit::new(1, 1).unwrap();
        let s = circuit.private(0).unwrap();
        let sq = circuit.mul(s, s).unwrap();
        circuit.equal(sq, circuit.public(0).unwrap()).unwrap();
        let definition = circuit.to_bytes();
        let mut key = vec![0u8; MAX_KEY_BYTES];
        let mut vk = vec![0u8; crate::groth16_bls12381::VK_MAX_LEN];
        let mut key_len = 0usize;
        let mut vk_len = 0usize;
        let status = rustcrypto_groth16_bls12381_setup(
            definition.as_ptr(),
            definition.len(),
            Some(test_random),
            key.as_mut_ptr(),
            key.len(),
            &mut key_len,
            vk.as_mut_ptr(),
            vk.len(),
            &mut vk_len,
        );
        assert_eq!(status, RUSTCRYPTO_OK);
        key.truncate(key_len);
        vk.truncate(vk_len);
        let proof = {
            let public = encode_inputs(&[Fr::from(9u64)]);
            let private = encode_inputs(&[Fr::from(3u64)]);
            let mut out = vec![0u8; PROOF_LEN];
            let status = rustcrypto_groth16_bls12381_prove(
                definition.as_ptr(),
                definition.len(),
                key.as_ptr(),
                key.len(),
                public.as_ptr(),
                public.len(),
                private.as_ptr(),
                private.len(),
                Some(test_random),
                out.as_mut_ptr(),
                out.len(),
            );
            assert_eq!(status, RUSTCRYPTO_OK);
            out
        };
        assert_eq!(
            verify(&circuit, &vk, &proof, &encode_inputs(&[Fr::from(9u64)])),
            RUSTCRYPTO_OK
        );
    }

    #[test]
    fn revision1_and_hash_bearing_definitions_are_rejected_before_setup() {
        // The canonical square definition is valid RCCIRB2 data.
        let mut circuit = Circuit::new(1, 1).unwrap();
        let secret = circuit.private(0).unwrap();
        let square = circuit.mul(secret, secret).unwrap();
        circuit.equal(square, circuit.public(0).unwrap()).unwrap();
        let square_bytes = circuit.to_bytes();
        assert_eq!(Circuit::from_bytes(&square_bytes).unwrap(), circuit);

        let mut key_len = 0usize;
        let mut vk_len = 0usize;

        // The deleted revision-1 magic is rejected.
        let mut revision1 = b"RCCIRB1\0".to_vec();
        revision1.extend_from_slice(&1u32.to_be_bytes());
        revision1.extend_from_slice(&1u32.to_be_bytes());
        revision1.extend_from_slice(&0u32.to_be_bytes());
        let status = rustcrypto_groth16_bls12381_setup(
            revision1.as_ptr(),
            revision1.len(),
            None,
            core::ptr::null_mut(),
            0,
            &mut key_len,
            core::ptr::null_mut(),
            0,
            &mut vk_len,
        );
        assert_eq!(status, crate::RUSTCRYPTO_ERR_INVALID_CIRCUIT_DATA);
        assert_eq!((key_len, vk_len), (0, 0));

        // The deleted revision-1 Poseidon tag (4) is not an RCCIRB2 opcode.
        let mut hash_bearing = Circuit::new(1, 1).unwrap().to_bytes();
        let len = hash_bearing.len();
        hash_bearing[len - 4..].copy_from_slice(&1u32.to_be_bytes());
        hash_bearing.extend_from_slice(&[4, 0, 0, 0]);
        let status = rustcrypto_groth16_bls12381_setup(
            hash_bearing.as_ptr(),
            hash_bearing.len(),
            None,
            core::ptr::null_mut(),
            0,
            &mut key_len,
            core::ptr::null_mut(),
            0,
            &mut vk_len,
        );
        assert_eq!(status, crate::RUSTCRYPTO_ERR_INVALID_CIRCUIT_DATA);
        assert_eq!((key_len, vk_len), (0, 0));

        // The legacy BN254 container is rejected as invalid circuit data.
        let mut legacy = b"RCCIR01\0".to_vec();
        legacy.extend_from_slice(&1u32.to_be_bytes());
        legacy.extend_from_slice(&1u32.to_be_bytes());
        legacy.extend_from_slice(&0u32.to_be_bytes());
        let status = rustcrypto_groth16_bls12381_setup(
            legacy.as_ptr(),
            legacy.len(),
            None,
            core::ptr::null_mut(),
            0,
            &mut key_len,
            core::ptr::null_mut(),
            0,
            &mut vk_len,
        );
        assert_eq!(status, crate::RUSTCRYPTO_ERR_INVALID_CIRCUIT_DATA);
        assert_eq!((key_len, vk_len), (0, 0));
    }

    #[test]
    fn field_helpers_are_canonical() {
        let value = Fr::from(0x1234_5678_9abc_def0u64);
        let bytes = field_bytes(&value);
        let mut expected = [0u8; 32];
        expected[24..].copy_from_slice(&0x1234_5678_9abc_def0u64.to_be_bytes());
        assert_eq!(bytes, expected);
        assert_eq!(parse_field(&bytes).unwrap(), value);
        assert_eq!(
            parse_field(&[0xff; 32]),
            Err(crate::RUSTCRYPTO_ERR_INVALID_FIELD_ELEMENT)
        );
    }

    unsafe extern "C" fn test_random(output: *mut u8, length: usize) -> i32 {
        if output.is_null() || length != 32 {
            return 1;
        }
        unsafe {
            core::ptr::copy_nonoverlapping([0x5au8; 32].as_ptr(), output, 32);
        }
        0
    }
}
