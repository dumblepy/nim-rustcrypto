//! Circuit-bound Groth16/BLS12-381 proving (experimental profile v1).
//!
//! This module is only built with the `groth16-bls12381-prover` feature. A
//! verify-only deployment must use `groth16-bls12381` and must not link any
//! root from this file. Setup is a development single-party operation; it does
//! not represent a production ceremony or key provenance.
//!
//! # Proving key envelope (`RCG16B1K`)
//!
//! ```text
//! magic               8   "RCG16B1K"
//! codec version       u32 big-endian
//! profile id          u32 big-endian
//! circuit digest      32
//! circuit length      u32 big-endian
//! circuit bytes       canonical RCCIRB1 definition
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
//! All points use the upstream checked compressed deserializer. The parser
//! checks digest/circuit equality, exact lengths, allocation bounds and that no
//! trailing bytes remain before returning a key.

use crate::groth16_bls12381::{
    CODEC_VERSION, DIGEST_LEN, MAX_IC_LEN, PK_MAGIC, PROFILE_ID, PROOF_V1_LEN, encode_proof,
    encode_public_inputs, encode_vk, g1_from_compressed, g1_to_compressed, g2_from_compressed,
    g2_to_compressed, vk_digest,
};
use crate::groth16_circuit::{
    Circuit, FR_LEN, G1_COMPRESSED_LEN, G2_COMPRESSED_LEN, MAX_CIRCUIT_BYTES, MAX_CONSTRAINTS,
    MAX_INPUTS, MAX_KEY_BYTES, Result, fr_from_be,
};
use crate::{
    RUSTCRYPTO_ERR_INVALID_LENGTH, RUSTCRYPTO_ERR_INVALID_WITNESS, RUSTCRYPTO_ERR_NULL_OUTPUT,
    RUSTCRYPTO_ERR_OUTPUT_TOO_SHORT, RUSTCRYPTO_ERR_RANDOM_FAILED,
    RUSTCRYPTO_ERR_VERIFICATION_FAILED, RUSTCRYPTO_OK, aead_common,
};
use ark_bls12_381::{Bls12_381, Fr, G1Affine, G2Affine};
use ark_ff::{BigInteger, Field, PrimeField};
use ark_groth16::{Groth16, ProvingKey, VerifyingKey, prepare_verifying_key};
use ark_r1cs_std::{
    alloc::AllocVar,
    eq::EqGadget,
    fields::{FieldVar, fp::FpVar},
    prelude::*,
};
use ark_relations::r1cs::{
    ConstraintSynthesizer, ConstraintSystem, ConstraintSystemRef, SynthesisError,
};
use ark_serialize::CanonicalSerialize;
use rand_core::{CryptoRng, RngCore};
use std::collections::HashMap;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use zeroize::Zeroize;

const INVALID: i32 = crate::RUSTCRYPTO_ERR_INVALID_CIRCUIT_DATA;

/// Maximum number of live prepared keys. Prepared keys are public proving
/// material, but the registry is bounded so an application cannot grow
/// unbounded memory by repeatedly calling `prepare`.
pub const MAX_PREPARED_KEYS: usize = 8;

struct PreparedKey {
    circuit: Circuit,
    pk: ProvingKey<Bls12_381>,
}

fn prepared_registry() -> &'static Mutex<HashMap<u64, Arc<PreparedKey>>> {
    static REGISTRY: OnceLock<Mutex<HashMap<u64, Arc<PreparedKey>>>> = OnceLock::new();
    REGISTRY.get_or_init(|| Mutex::new(HashMap::new()))
}

fn next_handle() -> u64 {
    static NEXT: AtomicU64 = AtomicU64::new(1);
    NEXT.fetch_add(1, Ordering::Relaxed)
}

fn materialize(value: FpVar<Fr>) -> core::result::Result<FpVar<Fr>, SynthesisError> {
    if value.is_constant() {
        return Ok(value);
    }
    let out = FpVar::new_witness(value.cs(), || value.value())?;
    out.enforce_equal(&value)?;
    Ok(out)
}

#[derive(Clone)]
struct Assigned {
    circuit: Circuit,
    public: Vec<Fr>,
    private: Vec<Fr>,
}

impl Drop for Assigned {
    fn drop(&mut self) {
        self.private.zeroize();
    }
}

impl ConstraintSynthesizer<Fr> for Assigned {
    fn generate_constraints(
        self,
        cs: ConstraintSystemRef<Fr>,
    ) -> core::result::Result<(), SynthesisError> {
        let mut slots = Vec::new();
        for i in 0..self.circuit.public_count() {
            slots.push(FpVar::new_input(cs.clone(), || {
                self.public
                    .get(i)
                    .copied()
                    .ok_or(SynthesisError::AssignmentMissing)
            })?);
        }
        for i in 0..self.circuit.private_count() {
            slots.push(FpVar::new_witness(cs.clone(), || {
                self.private
                    .get(i)
                    .copied()
                    .ok_or(SynthesisError::AssignmentMissing)
            })?);
        }
        for op in self.circuit.ops() {
            let a: Vec<_> = op
                .args()
                .iter()
                .map(|w| slots[w.0 as usize].clone())
                .collect();
            let out = match op.tag() {
                0 => FpVar::Constant(
                    fr_from_be(op.constant()).map_err(|_| SynthesisError::Unsatisfiable)?,
                ),
                1 => materialize(&a[0] + &a[1])?,
                2 => &a[0] * &a[1],
                3 => {
                    a[0].enforce_equal(&a[1])?;
                    a[0].clone()
                }
                5 => {
                    let bits = a[0].to_bits_le()?;
                    for bit in &bits[op.aux() as usize..] {
                        bit.enforce_equal(&Boolean::FALSE)?;
                    }
                    a[0].clone()
                }
                6 => {
                    (&a[0] * (&a[0] - Fr::ONE)).enforce_equal(&FpVar::zero())?;
                    materialize(&a[2] + &a[0] * (&a[1] - &a[2]))?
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

/// Development single-party setup. Production requires a separately reviewed
/// ceremony and approved key provenance.
pub fn setup<R: RngCore + CryptoRng>(circuit: &Circuit, rng: &mut R) -> Result<(Vec<u8>, Vec<u8>)> {
    let assigned = Assigned {
        circuit: circuit.clone(),
        public: vec![],
        private: vec![],
    };
    let pk = Groth16::<Bls12_381>::generate_random_parameters_with_reduction(assigned, rng)
        .map_err(|_| INVALID)?;
    let digest = circuit.digest();
    let vk = encode_vk(&pk.vk, &digest);
    if crate::groth16_bls12381::parse_vk(&vk).is_err() {
        return Err(INVALID);
    }

    let definition = circuit.to_bytes();
    let mut out = Vec::with_capacity(1024 + definition.len());
    out.extend_from_slice(PK_MAGIC);
    out.extend_from_slice(&CODEC_VERSION.to_be_bytes());
    out.extend_from_slice(&PROFILE_ID.to_be_bytes());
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
    if bytes.len() > MAX_KEY_BYTES || bytes.len() < 16 + DIGEST_LEN + 4 + 8 {
        return Err(INVALID);
    }
    let mut r = Reader(bytes);
    if r.take(8)? != PK_MAGIC {
        return Err(INVALID);
    }
    if r.u32()? != CODEC_VERSION as usize {
        return Err(crate::RUSTCRYPTO_ERR_VERSION_MISMATCH);
    }
    if r.u32()? != PROFILE_ID as usize {
        return Err(crate::RUSTCRYPTO_ERR_UNSUPPORTED_PROFILE);
    }
    let digest = r.take(DIGEST_LEN)?;
    if digest != circuit.digest() {
        return Err(crate::RUSTCRYPTO_ERR_VERSION_MISMATCH);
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
    // Re-encode and validate through the same checksum path used by verify.
    let vk_bytes = encode_vk(&pk.vk, &circuit.digest());
    if crate::groth16_bls12381::parse_vk(&vk_bytes).is_err() {
        return Err(INVALID);
    }
    Ok(pk)
}

/// Parses and checked-decodes a proving key once and binds it to `circuit`.
///
/// The returned handle is process-local, opaque and never reused. Call
/// [`release_prepared`] when the key is no longer needed. A handle is not a
/// wire artifact and must not cross a process boundary.
pub fn prepare(circuit: &Circuit, key: &[u8]) -> Result<u64> {
    let pk = load_key(key, circuit)?;
    let mut registry = prepared_registry()
        .lock()
        .map_err(|_| crate::RUSTCRYPTO_ERR_PANIC)?;
    if registry.len() >= MAX_PREPARED_KEYS {
        return Err(crate::RUSTCRYPTO_ERR_RESOURCE_LIMIT);
    }
    let handle = next_handle();
    registry.insert(
        handle,
        Arc::new(PreparedKey {
            circuit: circuit.clone(),
            pk,
        }),
    );
    Ok(handle)
}

/// Releases a prepared key handle. Unknown or already-released handles are
/// rejected; a release never affects another handle.
pub fn release_prepared(handle: u64) -> Result<()> {
    let mut registry = prepared_registry()
        .lock()
        .map_err(|_| crate::RUSTCRYPTO_ERR_PANIC)?;
    registry
        .remove(&handle)
        .map(|_| ())
        .ok_or(crate::RUSTCRYPTO_ERR_INVALID_PARAMETER)
}

/// Proves with an already prepared key. The circuit is taken from the handle,
/// so the caller cannot mix a key with a different circuit definition.
pub fn prove_prepared<R: RngCore + CryptoRng>(
    handle: u64,
    public: &[u8],
    private: &[u8],
    rng: &mut R,
) -> Result<Vec<u8>> {
    let prepared = {
        let registry = prepared_registry()
            .lock()
            .map_err(|_| crate::RUSTCRYPTO_ERR_PANIC)?;
        registry
            .get(&handle)
            .cloned()
            .ok_or(crate::RUSTCRYPTO_ERR_INVALID_PARAMETER)?
    };
    prove_with_key(&prepared.circuit, &prepared.pk, public, private, rng)
}

/// Checks the full witness before proving; returns a profile-v1 proof envelope.
///
/// This compatibility entry point re-parses and checked-decodes the caller-owned
/// proving key on every call. Performance-sensitive callers should use
/// [`prepare`] plus [`prove_prepared`].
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
    let assigned = Assigned {
        circuit: circuit.clone(),
        public: fields(public, circuit.public_count())?,
        private: secret_fields(private, circuit.private_count())?,
    };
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

/// ChaCha20 CSPRNG with zeroizing state. Use a fresh 256-bit host entropy seed.
pub struct ProverRng(chacha20::ChaCha20);

impl ProverRng {
    pub fn from_entropy(seed: &[u8; 32]) -> Self {
        use chacha20::cipher::KeyIvInit;
        Self(chacha20::ChaCha20::new(seed.into(), (&[0u8; 12]).into()))
    }
}

impl CryptoRng for ProverRng {}

impl RngCore for ProverRng {
    fn next_u32(&mut self) -> u32 {
        let mut b = [0; 4];
        self.fill_bytes(&mut b);
        u32::from_le_bytes(b)
    }

    fn next_u64(&mut self) -> u64 {
        let mut b = [0; 8];
        self.fill_bytes(&mut b);
        u64::from_le_bytes(b)
    }

    fn fill_bytes(&mut self, dest: &mut [u8]) {
        self.try_fill_bytes(dest)
            .expect("ChaCha20 stream exhausted");
    }

    fn try_fill_bytes(&mut self, dest: &mut [u8]) -> core::result::Result<(), rand_core::Error> {
        use chacha20::cipher::StreamCipher;
        dest.fill(0);
        self.0.try_apply_keystream(dest).map_err(|_| {
            rand_core::Error::from(
                core::num::NonZeroU32::new(rand_core::Error::CUSTOM_START).unwrap(),
            )
        })
    }
}

/// Host randomness callback: fill the entire requested buffer, return 0 on
/// success. Must use OS getrandom / Web Crypto. Deterministic callbacks are
/// test-only and must not be exposed to applications.
pub type RandomCallback = unsafe extern "C" fn(*mut u8, usize) -> i32;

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

/// Proves a circuit-defined statement. All buffers are caller-owned and must be
/// valid and non-overlapping. On failure no partial proof is written.
#[unsafe(no_mangle)]
pub extern "C" fn rustcrypto_groth16_bls12381_prove(
    circuit: *const u8,
    circuit_len: usize,
    key: *const u8,
    key_len: usize,
    public: *const u8,
    public_len: usize,
    private: *const u8,
    private_len: usize,
    random: Option<RandomCallback>,
    output: *mut u8,
    output_len: usize,
) -> i32 {
    ffi_result(|| {
        if circuit_len > MAX_CIRCUIT_BYTES
            || key_len > MAX_KEY_BYTES
            || public_len > MAX_INPUTS * FR_LEN
            || private_len > MAX_INPUTS * FR_LEN
        {
            return Err(INVALID);
        }
        let definition =
            Circuit::from_bytes(crate::aead_common::optional_input(circuit, circuit_len)?)?;
        let key = aead_common::optional_input(key, key_len)?;
        let public = aead_common::optional_input(public, public_len)?;
        let private = aead_common::optional_input(private, private_len)?;
        let output = aead_common::output_buffer(output, output_len, PROOF_V1_LEN)?;
        let proof = prove(&definition, key, public, private, &mut host_rng(random)?)?;
        output.copy_from_slice(&proof);
        Ok(())
    })
}

/// Prepares a checked proving key once and returns an opaque process-local
/// handle. Handles are bounded by [`MAX_PREPARED_KEYS`] and never reused.
#[unsafe(no_mangle)]
pub extern "C" fn rustcrypto_groth16_bls12381_key_prepare(
    circuit: *const u8,
    circuit_len: usize,
    key: *const u8,
    key_len: usize,
    out_handle: *mut u64,
) -> i32 {
    ffi_result(|| {
        if out_handle.is_null() {
            return Err(RUSTCRYPTO_ERR_NULL_OUTPUT);
        }
        if circuit_len > MAX_CIRCUIT_BYTES || key_len > MAX_KEY_BYTES {
            return Err(INVALID);
        }
        let definition =
            Circuit::from_bytes(crate::aead_common::optional_input(circuit, circuit_len)?)?;
        let key = aead_common::optional_input(key, key_len)?;
        let handle = prepare(&definition, key)?;
        unsafe {
            *out_handle = handle;
        }
        Ok(())
    })
}

/// Releases a prepared key handle. Unknown/released handles return
/// `RUSTCRYPTO_ERR_INVALID_PARAMETER`.
#[unsafe(no_mangle)]
pub extern "C" fn rustcrypto_groth16_bls12381_key_release(handle: u64) -> i32 {
    ffi_result(|| release_prepared(handle))
}

/// Proves with a prepared key handle. The circuit is fixed by the handle.
#[unsafe(no_mangle)]
pub extern "C" fn rustcrypto_groth16_bls12381_prove_prepared(
    handle: u64,
    public: *const u8,
    public_len: usize,
    private: *const u8,
    private_len: usize,
    random: Option<RandomCallback>,
    output: *mut u8,
    output_len: usize,
) -> i32 {
    ffi_result(|| {
        if public_len > MAX_INPUTS * FR_LEN || private_len > MAX_INPUTS * FR_LEN {
            return Err(INVALID);
        }
        let public = aead_common::optional_input(public, public_len)?;
        let private = aead_common::optional_input(private, private_len)?;
        let output = aead_common::output_buffer(output, output_len, PROOF_V1_LEN)?;
        let proof = prove_prepared(handle, public, private, &mut host_rng(random)?)?;
        output.copy_from_slice(&proof);
        Ok(())
    })
}

/// Development single-party setup. Writes caller-owned PK/VK buffers and
/// lengths. If a buffer is too short the required lengths are still written so
/// the caller can retry with a fresh setup.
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

/// Encodes canonical big-endian BLS12-381 `Fr` public inputs.
#[allow(dead_code)] // Rust-facing helper used by examples/tests.
pub fn encode_inputs(inputs: &[Fr]) -> Vec<u8> {
    encode_public_inputs(inputs)
}

/// Safe slice interface used by Rust examples/tests. It implies no key approval.
pub fn verify(vk: &[u8], proof: &[u8], inputs: &[u8], input_count: usize) -> i32 {
    crate::groth16_bls12381::rustcrypto_groth16_bls12381_verify(
        vk.as_ptr(),
        vk.len(),
        proof.as_ptr(),
        proof.len(),
        inputs.as_ptr(),
        inputs.len(),
        input_count,
    )
}

/// Parses a canonical BE field element without reducing it.
#[allow(dead_code)] // Rust-facing helper used by examples/tests.
pub fn parse_field(bytes: &[u8]) -> Result<Fr> {
    fr_from_be(bytes)
}

/// Encodes one field element as canonical 32-byte BE.
#[allow(dead_code)] // Rust-facing helper used by examples/tests.
pub fn field_bytes(value: &Fr) -> [u8; FR_LEN] {
    let mut out = [0u8; FR_LEN];
    let bytes = value.into_bigint().to_bytes_be();
    out[FR_LEN - bytes.len()..].copy_from_slice(&bytes);
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::groth16_bls12381::{PROOF_V1_LEN, parse_vk};
    use ark_std::rand::SeedableRng;

    static PREPARE_TEST_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

    fn rng(seed: u64) -> impl RngCore + CryptoRng {
        let mut r = ark_std::rand::rngs::StdRng::seed_from_u64(seed);
        // ark_std::rand implements both traits through rand_core 0.6.
        let _ = &mut r;
        r
    }

    fn fr(value: u64) -> Fr {
        Fr::from(value)
    }

    fn input_bytes(values: &[Fr]) -> Vec<u8> {
        encode_inputs(values)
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
            &input_bytes(&[fr(9)]),
            &input_bytes(&[fr(3)]),
            &mut rng(12),
        )
        .unwrap();
        assert_eq!(proof.len(), PROOF_V1_LEN);
        assert_eq!(
            verify(&vk, &proof, &input_bytes(&[fr(9)]), 1),
            RUSTCRYPTO_OK
        );
        assert_eq!(
            verify(&vk, &proof, &input_bytes(&[fr(8)]), 1),
            crate::RUSTCRYPTO_ERR_VERIFICATION_FAILED
        );
        assert_eq!(
            prove(
                &circuit,
                &pk,
                &input_bytes(&[fr(9)]),
                &input_bytes(&[fr(4)]),
                &mut rng(13)
            ),
            Err(crate::RUSTCRYPTO_ERR_VERIFICATION_FAILED)
        );
    }

    #[test]
    fn range_and_bounded_sum_bind_value_conservation() {
        // public[0] = sum of four private values, each < 2^64.
        let mut circuit = Circuit::new(1, 4).unwrap();
        let values: Vec<_> = (0..4).map(|i| circuit.private(i).unwrap()).collect();
        let sum = circuit.bounded_sum(&values, 64).unwrap();
        circuit.equal(sum, circuit.public(0).unwrap()).unwrap();
        let (pk, vk) = setup(&circuit, &mut rng(21)).unwrap();
        let public = [fr(18)];
        let witness = [fr(7), fr(11), fr(0), fr(0)];
        let proof = prove(
            &circuit,
            &pk,
            &input_bytes(&public),
            &input_bytes(&witness),
            &mut rng(22),
        )
        .unwrap();
        assert_eq!(verify(&vk, &proof, &input_bytes(&public), 1), RUSTCRYPTO_OK);

        // Out-of-range witness is rejected by the circuit, not only by decoding.
        let overflow = [u64::MAX, 1, 0, 0];
        let overflow: Vec<Fr> = overflow.iter().map(|v| fr(*v)).collect();
        assert_eq!(
            prove(
                &circuit,
                &pk,
                &input_bytes(&[fr(0)]),
                &input_bytes(&overflow),
                &mut rng(23),
            ),
            Err(RUSTCRYPTO_ERR_VERIFICATION_FAILED)
        );
    }

    #[test]
    fn cubic_statement_is_constrained() {
        // y = x^3 + x + 5, with x = 3 -> 35.
        let mut circuit = Circuit::new(1, 1).unwrap();
        let x = circuit.private(0).unwrap();
        let x2 = circuit.mul(x, x).unwrap();
        let x3 = circuit.mul(x2, x).unwrap();
        let five = circuit.constant(field_bytes(&fr(5))).unwrap();
        let x_plus_5 = circuit.add(x, five).unwrap();
        let y = circuit.add(x3, x_plus_5).unwrap();
        circuit.equal(y, circuit.public(0).unwrap()).unwrap();
        let (pk, vk) = setup(&circuit, &mut rng(41)).unwrap();
        let proof = prove(
            &circuit,
            &pk,
            &input_bytes(&[fr(35)]),
            &input_bytes(&[fr(3)]),
            &mut rng(42),
        )
        .unwrap();
        assert_eq!(
            verify(&vk, &proof, &input_bytes(&[fr(35)]), 1),
            RUSTCRYPTO_OK
        );
        assert_eq!(
            verify(&vk, &proof, &input_bytes(&[fr(36)]), 1),
            crate::RUSTCRYPTO_ERR_VERIFICATION_FAILED
        );
        assert_eq!(
            prove(
                &circuit,
                &pk,
                &input_bytes(&[fr(35)]),
                &input_bytes(&[fr(4)]),
                &mut rng(43),
            ),
            Err(crate::RUSTCRYPTO_ERR_VERIFICATION_FAILED)
        );
    }

    #[test]
    fn select_requires_a_boolean_selector() {
        let mut circuit = Circuit::new(1, 2).unwrap();
        let selector = circuit.private(0).unwrap();
        let chosen = circuit
            .select(
                selector,
                circuit.private(0).unwrap(),
                circuit.private(1).unwrap(),
            )
            .unwrap();
        circuit.equal(chosen, circuit.public(0).unwrap()).unwrap();
        let (pk, vk) = setup(&circuit, &mut rng(51)).unwrap();
        let valid = prove(
            &circuit,
            &pk,
            &input_bytes(&[fr(1)]),
            &input_bytes(&[fr(1), fr(7)]),
            &mut rng(52),
        )
        .unwrap();
        assert_eq!(
            verify(&vk, &valid, &input_bytes(&[fr(1)]), 1),
            RUSTCRYPTO_OK
        );
        let zero = prove(
            &circuit,
            &pk,
            &input_bytes(&[fr(7)]),
            &input_bytes(&[fr(0), fr(7)]),
            &mut rng(54),
        )
        .unwrap();
        assert_eq!(verify(&vk, &zero, &input_bytes(&[fr(7)]), 1), RUSTCRYPTO_OK);
        // selector must be exactly 0 or 1.
        assert_eq!(
            prove(
                &circuit,
                &pk,
                &input_bytes(&[fr(1)]),
                &input_bytes(&[fr(2), fr(7)]),
                &mut rng(53),
            ),
            Err(crate::RUSTCRYPTO_ERR_VERIFICATION_FAILED)
        );
    }

    #[test]
    fn range_128_boundaries_and_overflow() {
        // public[0] = private[0], range-checked to 128 bits.
        let mut circuit = Circuit::new(1, 1).unwrap();
        let value = circuit.private(0).unwrap();
        circuit.range(value, 128).unwrap();
        circuit.equal(value, circuit.public(0).unwrap()).unwrap();
        let (pk, vk) = setup(&circuit, &mut rng(61)).unwrap();

        let max = {
            let mut bytes = [0u8; 32];
            bytes[16..].fill(0xff);
            bytes
        };
        let overflow = {
            let mut bytes = [0u8; 32];
            bytes[15] = 1; // 2^128
            bytes
        };
        let max_fr = parse_field(&max).unwrap();
        let overflow_fr = parse_field(&overflow).unwrap();
        let proof = prove(
            &circuit,
            &pk,
            &input_bytes(&[max_fr]),
            &input_bytes(&[max_fr]),
            &mut rng(62),
        )
        .unwrap();
        assert_eq!(
            verify(&vk, &proof, &input_bytes(&[max_fr]), 1),
            RUSTCRYPTO_OK
        );
        assert_eq!(
            prove(
                &circuit,
                &pk,
                &input_bytes(&[overflow_fr]),
                &input_bytes(&[overflow_fr]),
                &mut rng(63),
            ),
            Err(crate::RUSTCRYPTO_ERR_VERIFICATION_FAILED)
        );
    }

    #[test]
    fn two_in_two_out_value_conservation_is_constrained() {
        // public[0] = in1 + in2, public[1] = out1 + out2.
        let mut circuit = Circuit::new(2, 4).unwrap();
        let inputs = [circuit.private(0).unwrap(), circuit.private(1).unwrap()];
        let outputs = [circuit.private(2).unwrap(), circuit.private(3).unwrap()];
        let in_sum = circuit.bounded_sum(&inputs, 64).unwrap();
        let out_sum = circuit.bounded_sum(&outputs, 64).unwrap();
        circuit.equal(in_sum, circuit.public(0).unwrap()).unwrap();
        circuit.equal(out_sum, circuit.public(1).unwrap()).unwrap();
        let (pk, vk) = setup(&circuit, &mut rng(71)).unwrap();
        let public = [fr(18), fr(18)];
        let witness = [fr(7), fr(11), fr(5), fr(13)];
        let proof = prove(
            &circuit,
            &pk,
            &input_bytes(&public),
            &input_bytes(&witness),
            &mut rng(72),
        )
        .unwrap();
        assert_eq!(verify(&vk, &proof, &input_bytes(&public), 2), RUSTCRYPTO_OK);
        // One unit of inflation must be rejected.
        let inflated = [fr(7), fr(11), fr(5), fr(14)];
        assert_eq!(
            prove(
                &circuit,
                &pk,
                &input_bytes(&public),
                &input_bytes(&inflated),
                &mut rng(73),
            ),
            Err(crate::RUSTCRYPTO_ERR_VERIFICATION_FAILED)
        );
        // A caller-supplied wrong public total must not verify.
        assert_eq!(
            verify(&vk, &proof, &input_bytes(&[fr(19), fr(18)]), 2),
            RUSTCRYPTO_ERR_VERIFICATION_FAILED
        );
    }

    #[test]
    fn prepared_key_handle_roundtrip_and_lifecycle() {
        let _guard = PREPARE_TEST_LOCK.lock().unwrap();
        let mut circuit = Circuit::new(1, 1).unwrap();
        let s = circuit.private(0).unwrap();
        let sq = circuit.mul(s, s).unwrap();
        circuit.equal(sq, circuit.public(0).unwrap()).unwrap();
        let (pk, vk) = setup(&circuit, &mut rng(81)).unwrap();
        let handle = prepare(&circuit, &pk).unwrap();
        for seed in [82, 83] {
            let proof = prove_prepared(
                handle,
                &input_bytes(&[fr(9)]),
                &input_bytes(&[fr(3)]),
                &mut rng(seed),
            )
            .unwrap();
            assert_eq!(
                verify(&vk, &proof, &input_bytes(&[fr(9)]), 1),
                RUSTCRYPTO_OK
            );
        }
        release_prepared(handle).unwrap();
        assert_eq!(
            prove_prepared(
                handle,
                &input_bytes(&[fr(9)]),
                &input_bytes(&[fr(3)]),
                &mut rng(84)
            ),
            Err(crate::RUSTCRYPTO_ERR_INVALID_PARAMETER)
        );
        assert_eq!(
            release_prepared(handle),
            Err(crate::RUSTCRYPTO_ERR_INVALID_PARAMETER)
        );

        let mut handles = Vec::new();
        for _ in 0..MAX_PREPARED_KEYS {
            handles.push(prepare(&circuit, &pk).unwrap());
        }
        assert_eq!(
            prepare(&circuit, &pk),
            Err(crate::RUSTCRYPTO_ERR_RESOURCE_LIMIT)
        );
        for handle in handles {
            release_prepared(handle).unwrap();
        }
    }

    #[test]
    fn key_is_bound_to_circuit_and_curve() {
        let mut circuit = Circuit::new(1, 1).unwrap();
        let s = circuit.private(0).unwrap();
        let sq = circuit.mul(s, s).unwrap();
        circuit.equal(sq, circuit.public(0).unwrap()).unwrap();
        let (pk, _) = setup(&circuit, &mut rng(31)).unwrap();
        let mut other = circuit.clone();
        let constant = other.constant([0u8; 32]).unwrap();
        other.equal(constant, constant).unwrap();
        assert_eq!(
            prove(
                &other,
                &pk,
                &input_bytes(&[fr(9)]),
                &input_bytes(&[fr(3)]),
                &mut rng(32)
            ),
            Err(crate::RUSTCRYPTO_ERR_VERSION_MISMATCH)
        );

        let mut wrong_curve = pk.clone();
        wrong_curve[12..16].copy_from_slice(&2u32.to_be_bytes());
        assert_eq!(
            prove(
                &circuit,
                &wrong_curve,
                &input_bytes(&[fr(9)]),
                &input_bytes(&[fr(3)]),
                &mut rng(33)
            ),
            Err(crate::RUSTCRYPTO_ERR_UNSUPPORTED_PROFILE)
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
            let mut out = vec![0u8; PROOF_V1_LEN];
            let status = rustcrypto_groth16_bls12381_prove(
                definition.as_ptr(),
                definition.len(),
                key.as_ptr(),
                key.len(),
                input_bytes(&[fr(9)]).as_ptr(),
                32,
                input_bytes(&[fr(3)]).as_ptr(),
                32,
                Some(test_random),
                out.as_mut_ptr(),
                out.len(),
            );
            assert_eq!(status, RUSTCRYPTO_OK);
            out
        };
        assert_eq!(
            verify(&vk, &proof, &input_bytes(&[fr(9)]), 1),
            RUSTCRYPTO_OK
        );
    }

    #[test]
    fn hash_bearing_definition_is_rejected_before_setup() {
        // A hash-free square definition is valid profile-revision-1 data.
        let mut circuit = Circuit::new(1, 1).unwrap();
        let secret = circuit.private(0).unwrap();
        let square = circuit.mul(secret, secret).unwrap();
        circuit.equal(square, circuit.public(0).unwrap()).unwrap();
        let square_bytes = circuit.to_bytes();
        assert_eq!(Circuit::from_bytes(&square_bytes).unwrap(), circuit);

        // Append one legacy Poseidon (tag 4) operation to a canonical header.
        let mut hash_bearing = Circuit::new(1, 1).unwrap().to_bytes();
        let len = hash_bearing.len();
        hash_bearing[len - 4..].copy_from_slice(&1u32.to_be_bytes());
        hash_bearing.extend_from_slice(&[4, 0, 0]);

        let mut key_len = 0usize;
        let mut vk_len = 0usize;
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
        assert_eq!(status, crate::RUSTCRYPTO_ERR_UNSUPPORTED_PROFILE);
        assert_eq!(status, 27);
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
