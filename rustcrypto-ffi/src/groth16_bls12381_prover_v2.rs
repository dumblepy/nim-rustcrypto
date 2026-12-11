//! Experimental revision-2 Groth16/BLS12-381 proving for `RCCIRB2`.
//!
//! This module is only built with the `groth16-bls12381-hash` feature. It adds
//! an experimental layer on top of the existing Groth16/BLS12-381
//! verifier/prover and the pinned Neptune / Filecoin Poseidon gadget core. It
//! exposes the C ABI roots [`rustcrypto_groth16_bls12381_v2_setup`] and
//! [`rustcrypto_groth16_bls12381_v2_prove`] for the `RCCIRB2` revision. Those
//! roots are additive: `RCCIRB1` revision 1, the default `full` graph, and the
//! revision-1 C ABI symbols are unchanged. Nim/FFI/WASM integration is not
//! provided here.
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
//! `OUTPUT_TOO_SHORT`, which mirror revision 1), contains panics at the ABI
//! boundary, and zeroizes witness state through the existing `AssignedV2`
//! drop path. The proof and verifying-key envelopes are the existing
//! `RCG16B1P`/`RCG16B1V` formats, so [`crate::groth16_bls12381::rustcrypto_groth16_bls12381_verify`]
//! verifies a v2 proof and VK without a new verifier ABI.
//!
//! # Proving-key envelope (`RCG16B2K`)
//!
//! ```text
//! magic               8   "RCG16B2K"
//! key codec version   u32 big-endian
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
//! The envelope is deliberately distinct from the revision-1 `RCG16B1K`
//! envelope: it carries the v2 circuit digest plus the pinned hash profile id
//! and revision. The proof and verifying-key envelopes remain the existing
//! `RCG16B1P`/`RCG16B1V` wire formats so a v2 proof can be checked by the same
//! BLS12-381 verifier; they already bind the circuit digest and the VK digest.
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
    DIGEST_LEN, MAX_IC_LEN, PROOF_V1_LEN, encode_proof, encode_public_inputs, encode_vk,
    g1_from_compressed, g1_to_compressed, g2_from_compressed, g2_to_compressed, parse_vk,
    vk_digest,
};
use crate::groth16_bls12381_hash::{MERKLE_DEPTH, merkle_root32_var, poseidon_hash_var};
use crate::groth16_bls12381_prover::{ProverRng, RandomCallback};
use crate::groth16_circuit::{FR_LEN, G1_COMPRESSED_LEN, G2_COMPRESSED_LEN};
use crate::groth16_circuit_v2::{
    CircuitV2, HASH_PROFILE_ID, HASH_PROFILE_REVISION, MAX_CIRCUIT_BYTES, MAX_CONSTRAINTS,
    MAX_INPUTS, MAX_KEY_BYTES, Result, fr_from_be, fr_to_be,
};
use crate::{
    RUSTCRYPTO_ERR_INVALID_LENGTH, RUSTCRYPTO_ERR_INVALID_PUBLIC_INPUT_COUNT,
    RUSTCRYPTO_ERR_INVALID_VERIFYING_KEY, RUSTCRYPTO_ERR_INVALID_WITNESS,
    RUSTCRYPTO_ERR_NULL_OUTPUT, RUSTCRYPTO_ERR_OUTPUT_TOO_SHORT, RUSTCRYPTO_ERR_RANDOM_FAILED,
    RUSTCRYPTO_ERR_RESOURCE_LIMIT, RUSTCRYPTO_ERR_UNSUPPORTED_PROFILE,
    RUSTCRYPTO_ERR_VERIFICATION_FAILED, RUSTCRYPTO_ERR_VERSION_MISMATCH, RUSTCRYPTO_OK,
    aead_common,
};
use ark_bls12_381::{Bls12_381, Fr, G1Affine, G2Affine};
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
use ark_serialize::CanonicalSerialize;
use rand_core::{CryptoRng, RngCore};
use std::collections::BTreeSet;
use std::panic::{AssertUnwindSafe, catch_unwind};
use zeroize::Zeroize;

const INVALID: i32 = crate::RUSTCRYPTO_ERR_INVALID_CIRCUIT_DATA;

/// Revision-2 proving-key magic. Distinct from `RCG16B1K`.
pub const PK_V2_MAGIC: &[u8; 8] = b"RCG16B2K";
/// Codec version of the revision-2 proving-key envelope.
pub const KEY_CODEC_VERSION: u32 = 1;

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

/// Synthesizer for an [`CircuitV2`] statement.
///
/// `public` and `private` are empty during setup; the assignment closures are
/// not evaluated in setup mode.
#[derive(Clone)]
pub struct AssignedV2 {
    circuit: CircuitV2,
    public: Vec<Fr>,
    private: Vec<Fr>,
}

impl AssignedV2 {
    pub fn new(circuit: &CircuitV2, public: Vec<Fr>, private: Vec<Fr>) -> Self {
        Self {
            circuit: circuit.clone(),
            public,
            private,
        }
    }
}

impl Drop for AssignedV2 {
    fn drop(&mut self) {
        self.private.zeroize();
    }
}

/// All slot indices used as Merkle direction arguments. These slots are
/// allocated as `Boolean` so booleanity is enforced in-circuit.
fn direction_wires(circuit: &CircuitV2) -> BTreeSet<usize> {
    let mut directions = BTreeSet::new();
    for op in circuit.ops() {
        if op.tag() == 8 {
            for wire in &op.args()[1 + MERKLE_DEPTH..] {
                directions.insert(wire.0 as usize);
            }
        }
    }
    directions
}

impl ConstraintSynthesizer<Fr> for AssignedV2 {
    fn generate_constraints(
        self,
        cs: ConstraintSystemRef<Fr>,
    ) -> core::result::Result<(), SynthesisError> {
        let directions = direction_wires(&self.circuit);
        let public_count = self.circuit.public_count();
        let private_count = self.circuit.private_count();
        let mut slots: Vec<SlotVar> = Vec::with_capacity(public_count + private_count);

        for i in 0..public_count {
            let slot = if directions.contains(&i) {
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
            let slot = if directions.contains(&wire) {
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
            let args: Vec<SlotVar> = op
                .args()
                .iter()
                .map(|wire| slots[wire.0 as usize].clone())
                .collect();
            let out = match op.tag() {
                0 => SlotVar::Field(FpVar::Constant(
                    fr_from_be(op.constant()).map_err(|_| SynthesisError::Unsatisfiable)?,
                )),
                1 => SlotVar::Field(materialize(&args[0].as_field() + &args[1].as_field())?),
                2 => SlotVar::Field(&args[0].as_field() * &args[1].as_field()),
                3 => {
                    let left = args[0].as_field();
                    let right = args[1].as_field();
                    left.enforce_equal(&right)?;
                    SlotVar::Field(left)
                }
                5 => {
                    let value = args[0].as_field();
                    let bits = value.to_bits_le()?;
                    for bit in &bits[op.aux() as usize..] {
                        bit.enforce_equal(&Boolean::FALSE)?;
                    }
                    SlotVar::Field(value)
                }
                6 => {
                    let selector = args[0].as_field();
                    (&selector * (&selector - Fr::ONE)).enforce_equal(&FpVar::zero())?;
                    let yes = args[1].as_field();
                    let no = args[2].as_field();
                    SlotVar::Field(materialize(&no + &selector * (&yes - &no))?)
                }
                7 => {
                    let left = args[0].as_field();
                    let right = args[1].as_field();
                    SlotVar::Field(
                        poseidon_hash_var(cs.clone(), [left, right])
                            .map_err(|_| SynthesisError::Unsatisfiable)?,
                    )
                }
                8 => {
                    let leaf = args[0].as_field();
                    let siblings: [FpVar<Fr>; MERKLE_DEPTH] =
                        core::array::from_fn(|i| args[1 + i].as_field());
                    let mut direction_bits = Vec::with_capacity(MERKLE_DEPTH);
                    for i in 0..MERKLE_DEPTH {
                        direction_bits.push(args[1 + MERKLE_DEPTH + i].as_boolean()?);
                    }
                    let directions: [Boolean<Fr>; MERKLE_DEPTH] = direction_bits
                        .try_into()
                        .map_err(|_| SynthesisError::Unsatisfiable)?;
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

struct Reader<'a>(&'a [u8]);

impl<'a> Reader<'a> {
    fn take(&mut self, n: usize) -> Result<&'a [u8]> {
        if n > self.0.len() {
            return Err(INVALID);
        }
        let (out, rest) = self.0.split_at(n);
        self.0 = rest;
        Ok(out)
    }

    fn u32(&mut self) -> Result<usize> {
        Ok(u32::from_be_bytes(self.take(4)?.try_into().map_err(|_| INVALID)?) as usize)
    }

    fn g1(&mut self) -> Result<G1Affine> {
        g1_from_compressed(self.take(G1_COMPRESSED_LEN)?, true)
    }

    fn g2(&mut self) -> Result<G2Affine> {
        g2_from_compressed(self.take(G2_COMPRESSED_LEN)?, true)
    }

    fn points_g1(&mut self) -> Result<Vec<G1Affine>> {
        let count = self.u32()?;
        if count > 2 * MAX_CONSTRAINTS || count > self.0.len() / G1_COMPRESSED_LEN {
            return Err(INVALID);
        }
        (0..count).map(|_| self.g1()).collect()
    }

    fn points_g2(&mut self) -> Result<Vec<G2Affine>> {
        let count = self.u32()?;
        if count > 2 * MAX_CONSTRAINTS || count > self.0.len() / G2_COMPRESSED_LEN {
            return Err(INVALID);
        }
        (0..count).map(|_| self.g2()).collect()
    }
}

/// Re-synthesizes the circuit in setup mode and enforces the real constraint
/// cap before any key material is produced.
fn enforce_synthesis_cap(circuit: &CircuitV2) -> Result<()> {
    let cs = ConstraintSystem::<Fr>::new_ref();
    cs.set_mode(SynthesisMode::Setup);
    AssignedV2::new(circuit, vec![], vec![])
        .generate_constraints(cs.clone())
        .map_err(|_| INVALID)?;
    if cs.num_constraints() > MAX_CONSTRAINTS {
        return Err(RUSTCRYPTO_ERR_RESOURCE_LIMIT);
    }
    Ok(())
}

/// Development single-party setup for a revision-2 circuit.
///
/// Returns `(proving_key_envelope, verifying_key_envelope)`. The proving key
/// uses the revision-2 `RCG16B2K` envelope and binds the v2 circuit bytes,
/// digest, hash profile id and hash profile revision. Production use requires a
/// separately reviewed ceremony and approved key provenance.
pub fn setup_v2<R: RngCore + CryptoRng>(
    circuit: &CircuitV2,
    rng: &mut R,
) -> Result<(Vec<u8>, Vec<u8>)> {
    enforce_synthesis_cap(circuit)?;
    let assigned = AssignedV2::new(circuit, vec![], vec![]);
    let pk = Groth16::<Bls12_381>::generate_random_parameters_with_reduction(assigned, rng)
        .map_err(|_| INVALID)?;
    let digest = circuit.digest();
    let vk = encode_vk(&pk.vk, &digest);
    if parse_vk(&vk).is_err() {
        return Err(INVALID);
    }

    let definition = circuit.to_bytes();
    let mut out = Vec::with_capacity(1024 + definition.len());
    out.extend_from_slice(PK_V2_MAGIC);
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

fn load_key_v2(bytes: &[u8], circuit: &CircuitV2) -> Result<ProvingKey<Bls12_381>> {
    let header_len = 8 + 4 + 4 + 4 + DIGEST_LEN + 4;
    if bytes.len() > MAX_KEY_BYTES || bytes.len() < header_len + 8 {
        return Err(INVALID);
    }
    let mut r = Reader(bytes);
    if r.take(8)? != PK_V2_MAGIC {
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
    let alpha_g1 = r.g1()?;
    let beta_g2 = r.g2()?;
    let gamma_g2 = r.g2()?;
    let delta_g2 = r.g2()?;
    let ic_count = r.u32()?;
    if ic_count == 0 || ic_count > MAX_IC_LEN {
        return Err(INVALID);
    }
    let mut gamma_abc_g1 = Vec::with_capacity(ic_count);
    for _ in 0..ic_count {
        gamma_abc_g1.push(r.g1()?);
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
        beta_g1: r.g1()?,
        delta_g1: r.g1()?,
        a_query: r.points_g1()?,
        b_g1_query: r.points_g1()?,
        b_g2_query: r.points_g2()?,
        h_query: r.points_g1()?,
        l_query: r.points_g1()?,
    };
    if !r.0.is_empty() || pk.vk.gamma_abc_g1.len() != circuit.public_count() + 1 {
        return Err(INVALID);
    }
    let vk_bytes = encode_vk(&pk.vk, &circuit.digest());
    if parse_vk(&vk_bytes).is_err() {
        return Err(INVALID);
    }
    Ok(pk)
}

/// Proves a revision-2 statement with a revision-2 proving key.
pub fn prove_v2<R: RngCore + CryptoRng>(
    circuit: &CircuitV2,
    key: &[u8],
    public: &[u8],
    private: &[u8],
    rng: &mut R,
) -> Result<Vec<u8>> {
    let pk = load_key_v2(key, circuit)?;
    prove_with_key_v2(circuit, &pk, public, private, rng)
}

fn prove_with_key_v2<R: RngCore + CryptoRng>(
    circuit: &CircuitV2,
    pk: &ProvingKey<Bls12_381>,
    public: &[u8],
    private: &[u8],
    rng: &mut R,
) -> Result<Vec<u8>> {
    let assigned = AssignedV2::new(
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
    if encoded.len() != PROOF_V1_LEN {
        return Err(INVALID);
    }
    Ok(encoded)
}

/// Builds the revision-1 host CSPRNG from a caller entropy callback.
///
/// The callback contract and failure status match
/// [`crate::groth16_bls12381_prover::RandomCallback`].
fn host_rng(callback: Option<RandomCallback>) -> Result<ProverRng> {
    let mut seed = zeroize::Zeroizing::new([0u8; 32]);
    let callback = callback.ok_or(RUSTCRYPTO_ERR_RANDOM_FAILED)?;
    if unsafe { callback(seed.as_mut_ptr(), 32) } != 0 {
        return Err(RUSTCRYPTO_ERR_RANDOM_FAILED);
    }
    Ok(ProverRng::from_entropy(&seed))
}

fn ffi_result(f: impl FnOnce() -> Result<()>) -> i32 {
    catch_unwind(AssertUnwindSafe(f)).map_or(crate::RUSTCRYPTO_ERR_PANIC, |r| {
        r.err().unwrap_or(RUSTCRYPTO_OK)
    })
}

/// Development single-party setup for a canonical `RCCIRB2` circuit.
///
/// `key` receives a `RCG16B2K` proving-key envelope and `vk` receives the
/// existing `RCG16B1V` verifying-key envelope. All buffers are caller-owned.
/// If either capacity is too small the required lengths are still written and
/// the call returns [`RUSTCRYPTO_ERR_OUTPUT_TOO_SHORT`], matching revision 1;
/// the caller must retry with a fresh setup. Panics are contained and never
/// cross the ABI boundary.
#[unsafe(no_mangle)]
pub extern "C" fn rustcrypto_groth16_bls12381_v2_setup(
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
        let definition = CircuitV2::from_bytes(aead_common::optional_input(circuit, circuit_len)?)?;
        let (pk, vk_bytes) = setup_v2(&definition, &mut host_rng(random)?)?;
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

/// Proves a revision-2 statement with a revision-2 proving key.
///
/// `circuit` is a canonical `RCCIRB2` definition, `key` is a complete
/// `RCG16B2K` envelope, `public_inputs` and `witness` are packed canonical
/// 32-byte big-endian `Fr` values, and `proof` must have room for the existing
/// 276-byte `RCG16B1P` proof envelope. On failure no partial proof is written.
/// All buffers are caller-owned and must be valid and non-overlapping.
#[unsafe(no_mangle)]
pub extern "C" fn rustcrypto_groth16_bls12381_v2_prove(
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
        let definition = CircuitV2::from_bytes(aead_common::optional_input(circuit, circuit_len)?)?;
        let key = aead_common::optional_input(key, key_len)?;
        let public = aead_common::optional_input(public_inputs, public_len)?;
        let witness = aead_common::optional_input(witness, witness_len)?;
        let output = aead_common::output_buffer(proof, proof_cap, PROOF_V1_LEN)?;
        let proof = prove_v2(&definition, key, public, witness, &mut host_rng(random)?)?;
        output.copy_from_slice(&proof);
        Ok(())
    })
}

/// Verifies a revision-2 proof against a caller-supplied verifying key.
///
/// The v2 circuit digest must match the digest carried by the VK. This makes a
/// proof/key/circuit mismatch fail with [`RUSTCRYPTO_ERR_VERSION_MISMATCH`]
/// before any pairing work. Public inputs are canonical big-endian `Fr`
/// values and their count must equal `circuit.public_count()`.
pub fn verify_v2(circuit: &CircuitV2, vk: &[u8], proof: &[u8], public: &[u8]) -> i32 {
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
pub fn encode_inputs_v2(inputs: &[Fr]) -> Vec<u8> {
    encode_public_inputs(inputs)
}

/// Encodes one field element as canonical 32-byte big-endian.
pub fn field_bytes_v2(value: &Fr) -> [u8; FR_LEN] {
    fr_to_be(value)
}

/// Parses a canonical big-endian field element without reducing it.
pub fn parse_field_v2(bytes: &[u8]) -> Result<Fr> {
    fr_from_be(bytes)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::RUSTCRYPTO_OK;
    use crate::groth16_bls12381_hash::native_poseidon;
    use crate::groth16_circuit_v2::WireV2;
    use ark_std::rand::SeedableRng;

    fn rng(seed: u64) -> impl RngCore + CryptoRng {
        ark_std::rand::rngs::StdRng::seed_from_u64(seed)
    }

    fn poseidon_circuit() -> CircuitV2 {
        let mut circuit = CircuitV2::new(1, 2).unwrap();
        let output = circuit
            .poseidon([circuit.private(0).unwrap(), circuit.private(1).unwrap()])
            .unwrap();
        circuit.equal(output, circuit.public(0).unwrap()).unwrap();
        circuit
    }

    #[test]
    fn poseidon_v2_setup_prove_verify_roundtrip() {
        let circuit = poseidon_circuit();
        let left = Fr::from(1u64);
        let right = Fr::from(2u64);
        let output = native_poseidon([left, right]);
        let public = encode_inputs_v2(&[output]);
        let private = encode_inputs_v2(&[left, right]);
        let (pk, vk) = setup_v2(&circuit, &mut rng(1)).unwrap();
        let proof = prove_v2(&circuit, &pk, &public, &private, &mut rng(2)).unwrap();
        assert_eq!(proof.len(), PROOF_V1_LEN);
        assert_eq!(verify_v2(&circuit, &vk, &proof, &public), RUSTCRYPTO_OK);
    }

    #[test]
    fn merkle32_v2_setup_prove_verify_roundtrip() {
        let mut circuit = CircuitV2::new(1, 65).unwrap();
        let leaf = circuit.private(0).unwrap();
        let siblings: Vec<WireV2> = (1..33).map(|i| circuit.private(i).unwrap()).collect();
        let directions: Vec<WireV2> = (33..65).map(|i| circuit.private(i).unwrap()).collect();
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

        let public = encode_inputs_v2(&[root_value]);
        let private = encode_inputs_v2(&witness);
        let (pk, vk) = setup_v2(&circuit, &mut rng(3)).unwrap();
        let proof = prove_v2(&circuit, &pk, &public, &private, &mut rng(4)).unwrap();
        assert_eq!(proof.len(), PROOF_V1_LEN);
        assert_eq!(verify_v2(&circuit, &vk, &proof, &public), RUSTCRYPTO_OK);
    }

    #[test]
    fn non_boolean_direction_fails_witness_assignment() {
        let mut circuit = CircuitV2::new(1, 65).unwrap();
        let leaf = circuit.private(0).unwrap();
        let siblings: Vec<WireV2> = (1..33).map(|i| circuit.private(i).unwrap()).collect();
        let directions: Vec<WireV2> = (33..65).map(|i| circuit.private(i).unwrap()).collect();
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
            AssignedV2::new(&circuit, vec![Fr::from(0u64)], witness)
                .generate_constraints(cs)
                .is_err()
        );
    }

    #[test]
    fn key_is_bound_to_circuit_digest_hash_profile_and_version() {
        let circuit = poseidon_circuit();
        let (pk, _) = setup_v2(&circuit, &mut rng(7)).unwrap();
        let public = encode_inputs_v2(&[native_poseidon([Fr::from(1u64), Fr::from(2u64)])]);
        let private = encode_inputs_v2(&[Fr::from(1u64), Fr::from(2u64)]);

        let mut other = circuit.clone();
        other
            .equal(other.public(0).unwrap(), other.public(0).unwrap())
            .unwrap();
        assert_eq!(
            prove_v2(&other, &pk, &public, &private, &mut rng(8)),
            Err(RUSTCRYPTO_ERR_VERSION_MISMATCH)
        );

        let mut wrong_profile = pk.clone();
        wrong_profile[12..16].copy_from_slice(&2u32.to_be_bytes());
        assert_eq!(
            prove_v2(&circuit, &wrong_profile, &public, &private, &mut rng(9)),
            Err(RUSTCRYPTO_ERR_UNSUPPORTED_PROFILE)
        );

        let mut wrong_revision = pk.clone();
        wrong_revision[16..20].copy_from_slice(&2u32.to_be_bytes());
        assert_eq!(
            prove_v2(&circuit, &wrong_revision, &public, &private, &mut rng(10)),
            Err(RUSTCRYPTO_ERR_UNSUPPORTED_PROFILE)
        );

        let mut wrong_version = pk.clone();
        wrong_version[8..12].copy_from_slice(&2u32.to_be_bytes());
        assert_eq!(
            prove_v2(&circuit, &wrong_version, &public, &private, &mut rng(11)),
            Err(RUSTCRYPTO_ERR_VERSION_MISMATCH)
        );
    }

    #[test]
    fn v2_and_v1_key_envelopes_are_disjoint() {
        assert_ne!(PK_V2_MAGIC, crate::groth16_bls12381::PK_MAGIC);
        assert_eq!(KEY_CODEC_VERSION, 1);
    }
}
