//! Compile-time external circuit adapter for the Zakura namespace.
//!
//! External circuit ids start at [`EXTERNAL_CIRCUIT_ID_BASE`] and are never
//! selected from the wire.  Applications register a concrete [`Circuit`] type
//! at compile time by implementing [`ApprovedCircuit`].  The adapter exposes
//! [`ExternalCircuitProfile`], typed helpers ([`prepare_external`],
//! [`prove_external`], [`encode_external_instances`]) that reuse the built-in
//! prepared-key handle table, and [`external_circuit_ffi!`] for literal-symbol
//! C ABI entry points.
//!
//! # Collision and shadow rules
//!
//! - Ids below [`EXTERNAL_CIRCUIT_ID_BASE`] are rejected, so a built-in
//!   circuit can never be shadowed.
//! - Duplicate external ids cannot be detected at runtime across independent
//!   crates.  The application MUST choose a unique id/version per concrete
//!   circuit; linking two adapters with the same id is an application bug.
//! - Nothing loads circuit code from bytes: the concrete Rust type is the only
//!   source of truth for witness decoding.
//!
//! An [`ApprovedCircuit`] must use a deterministic layout
//! (`without_witnesses()` must match every witnessed instance), fit the
//! profile's `k` bound, and constrain its own witness cells to the public
//! instance cells.  The adapter checks instance *shape*, not semantics.

use super::ZakuraError;
#[cfg(not(feature = "zakura-verify-only"))]
use super::codec::encode_proof;
use super::codec::{EnvelopeHeader, decode_field, encode_instances, validate_instance_shape};
use super::profile::{
    CircuitProfile, DIGEST_LEN, EXTERNAL_CIRCUIT_ID_BASE, FIELD_LEN, MAX_INSTANCE_COLUMNS,
    MAX_INSTANCE_VALUES, MAX_K, MAX_PROOF_LEN, MAX_WITNESS_LEN, MIN_K, PROFILE_VESTA_IPA,
};
use super::registry::{self, PreparedKeys};
use crate::{
    RUSTCRYPTO_ERR_INVALID_LENGTH, RUSTCRYPTO_ERR_NULL_INPUT_WITH_DATA, RUSTCRYPTO_ERR_NULL_OUTPUT,
    RUSTCRYPTO_ERR_OUTPUT_TOO_SHORT, RUSTCRYPTO_ERR_PANIC, RUSTCRYPTO_ERR_VERIFICATION_FAILED,
    RUSTCRYPTO_OK,
};
use core::ffi::c_int;
use halo2_proofs::pasta::Fp;
use halo2_proofs::plonk::Circuit;
#[cfg(not(feature = "zakura-verify-only"))]
use halo2_proofs::plonk::create_proof;
#[cfg(not(feature = "zakura-verify-only"))]
use halo2_proofs::transcript::{Blake2bWrite, Challenge255};
use std::collections::HashMap;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::{Arc, Mutex, OnceLock};
#[cfg(not(feature = "zakura-verify-only"))]
use zeroize::Zeroize;

/// Maximum accepted instances envelope size for the C ABI.
const MAX_INSTANCES_BLOB_LEN: usize = MAX_INSTANCE_VALUES * FIELD_LEN + 64;

/// Reviewed, compile-time description of an external circuit (a
/// [`CircuitProfile`] plus an application-owned `circuit_digest`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ExternalCircuitProfile {
    /// Circuit id.  Must be `>= EXTERNAL_CIRCUIT_ID_BASE`.
    pub circuit_id: u32,
    /// Application-owned circuit version.  The adapter currently requires `1`.
    pub circuit_version: u32,
    /// Short human-readable name (not part of the wire format).
    pub name: &'static str,
    /// Minimum accepted `k`.
    pub min_k: u32,
    /// Maximum accepted `k`.
    pub max_k: u32,
    /// Number of public-instance values in each column.
    pub instance_columns: &'static [usize],
    /// Exact witness encoding length in bytes.
    pub witness_len: usize,
    /// Application-owned digest binding the circuit code/layout.  It is not
    /// part of the wire envelope; applications should pin it out of band.
    pub circuit_digest: [u8; DIGEST_LEN],
}

impl ExternalCircuitProfile {
    /// Creates a const-friendly external profile.
    #[allow(clippy::too_many_arguments)]
    pub const fn new(
        circuit_id: u32,
        circuit_version: u32,
        name: &'static str,
        min_k: u32,
        max_k: u32,
        instance_columns: &'static [usize],
        witness_len: usize,
        circuit_digest: [u8; DIGEST_LEN],
    ) -> Self {
        Self {
            circuit_id,
            circuit_version,
            name,
            min_k,
            max_k,
            instance_columns,
            witness_len,
            circuit_digest,
        }
    }

    /// Converts to the registry's built-in-compatible profile shape.
    pub const fn to_circuit_profile(&self) -> CircuitProfile {
        CircuitProfile::new(
            self.circuit_id,
            self.circuit_version,
            self.name,
            self.min_k,
            self.max_k,
            self.instance_columns,
            self.witness_len,
        )
    }

    /// Total number of public-instance values across all columns.
    pub fn total_instance_values(&self) -> usize {
        self.instance_columns.iter().sum()
    }

    /// Rejects built-in-shadow ids and profiles that exceed global bounds.
    /// The version is checked separately by [`Self::validate_binding`].
    pub fn validate(&self) -> Result<(), ZakuraError> {
        if self.circuit_id < EXTERNAL_CIRCUIT_ID_BASE {
            return Err(ZakuraError::InvalidParameter);
        }
        if self.min_k < MIN_K || self.max_k > MAX_K || self.min_k > self.max_k {
            return Err(ZakuraError::InvalidParameter);
        }
        if self.witness_len > MAX_WITNESS_LEN {
            return Err(ZakuraError::InvalidParameter);
        }
        if self.instance_columns.is_empty() || self.instance_columns.len() > MAX_INSTANCE_COLUMNS {
            return Err(ZakuraError::InvalidParameter);
        }
        let mut total = 0usize;
        for &length in self.instance_columns {
            if length == 0 || length > MAX_INSTANCE_VALUES {
                return Err(ZakuraError::InvalidParameter);
            }
            total = total
                .checked_add(length)
                .ok_or(ZakuraError::InvalidParameter)?;
            if total > MAX_INSTANCE_VALUES {
                return Err(ZakuraError::InvalidParameter);
            }
        }
        Ok(())
    }

    /// Validates this profile for the requested `k`, including version `1`.
    pub fn validate_binding(&self, k: u32) -> Result<(), ZakuraError> {
        self.validate()?;
        if self.circuit_version != 1 {
            return Err(ZakuraError::VersionMismatch);
        }
        self.to_circuit_profile().validate_k(k)
    }
}

/// A circuit approved at compile time for the Zakura external namespace.
/// Keygen/proving helpers additionally require `Self::Config: Send`.
pub trait ApprovedCircuit: Circuit<Fp> + Default + Sync {
    /// Reviewed profile for this circuit.  Must be constant for the type.
    const PROFILE: ExternalCircuitProfile;

    /// Decodes exactly `PROFILE.witness_len` bytes into a circuit instance.
    ///
    /// Implementations must validate field elements and lengths and return an
    /// error instead of panicking.
    fn from_witness(witness: &[u8]) -> Result<Self, ZakuraError>;
}

fn profile_cache() -> &'static Mutex<HashMap<(u32, u32, [u8; DIGEST_LEN]), &'static CircuitProfile>>
{
    static CACHE: OnceLock<Mutex<HashMap<(u32, u32, [u8; DIGEST_LEN]), &'static CircuitProfile>>> =
        OnceLock::new();
    CACHE.get_or_init(|| Mutex::new(HashMap::new()))
}

/// Returns a process-lifetime [`CircuitProfile`] for `C` (bounded cache).
///
/// `PreparedKeys` stores a `&'static CircuitProfile`, so the converted profile
/// is leaked once per distinct (id, version, digest) triple.  The cache keeps
/// this bounded for the lifetime of the process.
fn static_profile<C: ApprovedCircuit>() -> Result<&'static CircuitProfile, ZakuraError> {
    let external = C::PROFILE;
    external.validate()?;
    if external.circuit_version != 1 {
        return Err(ZakuraError::VersionMismatch);
    }
    let key = (
        external.circuit_id,
        external.circuit_version,
        external.circuit_digest,
    );
    let mut cache = profile_cache()
        .lock()
        .map_err(|_| ZakuraError::InternalError)?;
    if let Some(profile) = cache.get(&key) {
        return Ok(*profile);
    }
    if cache.len() >= 64 {
        return Err(ZakuraError::ResourceLimit);
    }
    let profile: &'static CircuitProfile = Box::leak(Box::new(external.to_circuit_profile()));
    cache.insert(key, profile);
    Ok(profile)
}

/// Resolves a handle and requires it to belong to `C`'s external profile.
fn checked_external_handle<C: ApprovedCircuit>(
    handle: u64,
) -> Result<Arc<PreparedKeys>, ZakuraError> {
    let external = C::PROFILE;
    external.validate()?;
    if external.circuit_version != 1 {
        return Err(ZakuraError::VersionMismatch);
    }
    let prepared = registry::prepared(handle)?;
    if prepared.circuit_id() != external.circuit_id
        || prepared.circuit_version() != external.circuit_version
    {
        return Err(ZakuraError::VersionMismatch);
    }
    Ok(prepared)
}

#[cfg(not(feature = "zakura-verify-only"))]
fn new_rng() -> Result<rand10::rngs::StdRng, ZakuraError> {
    use rand10::SeedableRng;
    use rand10::rngs::{StdRng, SysRng};
    let mut sys = SysRng;
    StdRng::try_from_rng(&mut sys).map_err(|_| ZakuraError::RandomFailed)
}

/// Deterministically prepares keys and inserts them into the shared bounded
/// handle table used by the built-in circuits.  Returns a process-local
/// handle usable with [`registry::verify`] / [`registry::verify_pinned`].
pub fn prepare_external<C: ApprovedCircuit>(k: u32) -> Result<u64, ZakuraError>
where
    C::Config: Send,
{
    let external = C::PROFILE;
    external.validate_binding(k)?;
    let profile = static_profile::<C>()?;
    let params = registry::params_for(k)?;
    let (vk, pk) = registry::keygen_for(&params, &C::default())?;
    let params_digest = registry::params_digest_for(&params, k)?;
    let vk_digest = registry::compute_vk_digest(profile, k, &params_digest, &vk);
    let pk_digest = registry::compute_pk_digest(profile, k, &vk_digest);

    #[cfg(not(feature = "zakura-verify-only"))]
    let prepared = PreparedKeys::from_parts(
        profile,
        k,
        params,
        vk,
        pk,
        params_digest,
        vk_digest,
        pk_digest,
    );
    #[cfg(feature = "zakura-verify-only")]
    let prepared = {
        let _ = pk;
        PreparedKeys::from_parts(profile, k, params, vk, params_digest, vk_digest, pk_digest)
    };

    registry::insert_prepared(prepared)
}

/// Proves an approved external circuit with a prepared handle.
/// The witness must be exactly `C::PROFILE.witness_len` bytes and is zeroized
/// after decoding; a verify-only build returns `UnsupportedCapability`.
pub fn prove_external<C: ApprovedCircuit>(
    handle: u64,
    witness: &[u8],
    instances: &[u8],
) -> Result<Vec<u8>, ZakuraError>
where
    C::Config: Send,
{
    #[cfg(feature = "zakura-verify-only")]
    {
        let _ = (handle, witness, instances);
        return Err(ZakuraError::UnsupportedCapability);
    }
    #[cfg(not(feature = "zakura-verify-only"))]
    {
        let external = C::PROFILE;
        external.validate()?;
        if external.circuit_version != 1 {
            return Err(ZakuraError::VersionMismatch);
        }
        if witness.len() != external.witness_len {
            return Err(ZakuraError::InvalidLength);
        }
        let prepared = checked_external_handle::<C>(handle)?;
        if prepared.profile() != &external.to_circuit_profile() {
            return Err(ZakuraError::VersionMismatch);
        }
        let columns = registry::decode_instances_checked(&prepared, instances)?;
        let header = EnvelopeHeader::new(
            PROFILE_VESTA_IPA,
            external.circuit_id,
            external.circuit_version,
            prepared.k(),
        )?;
        let pk = prepared.pk().ok_or(ZakuraError::UnsupportedCapability)?;

        let mut witness_copy = witness.to_vec();
        let circuit = match C::from_witness(&witness_copy) {
            Ok(circuit) => circuit,
            Err(error) => {
                witness_copy.zeroize();
                return Err(error);
            }
        };
        witness_copy.zeroize();

        let refs: Vec<&[Fp]> = columns.iter().map(|column| column.as_slice()).collect();
        let instance_sets: [&[&[Fp]]; 1] = [refs.as_slice()];
        let mut rng = new_rng()?;
        let mut transcript = Blake2bWrite::<
            Vec<u8>,
            super::registry::Curve,
            Challenge255<super::registry::Curve>,
        >::init(Vec::new());
        create_proof(
            prepared.params(),
            pk,
            &[circuit],
            &instance_sets,
            &mut rng,
            &mut transcript,
        )
        .map_err(|_| ZakuraError::InvalidWitness)?;
        let proof = transcript.finalize();
        encode_proof(&header, &proof)
    }
}

/// Encodes a canonical instances envelope for an approved external circuit.
pub fn encode_external_instances<C: ApprovedCircuit>(
    k: u32,
    columns: &[Vec<Fp>],
) -> Result<Vec<u8>, ZakuraError> {
    let external = C::PROFILE;
    external.validate_binding(k)?;
    let profile = external.to_circuit_profile();
    validate_instance_shape(&profile, columns)?;
    let header = EnvelopeHeader::new(
        PROFILE_VESTA_IPA,
        external.circuit_id,
        external.circuit_version,
        k,
    )?;
    encode_instances(&header, columns)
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

fn write_output(out: *mut u8, capacity: usize, data: &[u8], out_len: *mut usize) -> c_int {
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
    if capacity < required {
        return RUSTCRYPTO_ERR_OUTPUT_TOO_SHORT;
    }
    unsafe {
        core::ptr::copy_nonoverlapping(data.as_ptr(), out, required);
    }
    RUSTCRYPTO_OK
}

fn guard(f: impl FnOnce() -> c_int) -> c_int {
    catch_unwind(AssertUnwindSafe(f)).unwrap_or(RUSTCRYPTO_ERR_PANIC)
}

/// C ABI prepare core for `C` (used by [`external_circuit_ffi!`]).
pub fn ffi_prepare<C: ApprovedCircuit>(k: u32, handle_out: *mut u64) -> c_int
where
    C::Config: Send,
{
    guard(|| {
        if handle_out.is_null() {
            return RUSTCRYPTO_ERR_NULL_OUTPUT;
        }
        match prepare_external::<C>(k) {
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

/// C ABI prove core for `C` (used by [`external_circuit_ffi!`]).
///
/// The first call with a null `proof_out` writes the fixed sizing bound
/// `MAX_PROOF_LEN + 64` to `proof_len` and returns
/// `RUSTCRYPTO_ERR_NULL_OUTPUT` without invoking the prover.
pub fn ffi_prove<C: ApprovedCircuit>(
    handle: u64,
    witness: *const u8,
    witness_len: usize,
    instances: *const u8,
    instances_len: usize,
    proof_out: *mut u8,
    proof_cap: usize,
    proof_len: *mut usize,
) -> c_int
where
    C::Config: Send,
{
    guard(|| {
        if proof_len.is_null() {
            return RUSTCRYPTO_ERR_NULL_OUTPUT;
        }
        if proof_out.is_null() {
            unsafe {
                *proof_len = MAX_PROOF_LEN + 64;
            }
            return RUSTCRYPTO_ERR_NULL_OUTPUT;
        }
        let witness_limit = C::PROFILE.witness_len.min(MAX_WITNESS_LEN);
        let witness = match read_input(witness, witness_len, witness_limit) {
            Ok(value) => value,
            Err(status) => return status,
        };
        let instances = match read_input(instances, instances_len, MAX_INSTANCES_BLOB_LEN) {
            Ok(value) => value,
            Err(status) => return status,
        };
        match prove_external::<C>(handle, witness, instances) {
            Ok(proof) => write_output(proof_out, proof_cap, &proof, proof_len),
            Err(error) => error.status(),
        }
    })
}

/// C ABI verify core for `C` (used by [`external_circuit_ffi!`]).
pub fn ffi_verify<C: ApprovedCircuit>(
    handle: u64,
    proof: *const u8,
    proof_len: usize,
    instances: *const u8,
    instances_len: usize,
) -> c_int {
    guard(|| {
        if let Err(error) = checked_external_handle::<C>(handle) {
            return error.status();
        }
        let proof = match read_input(proof, proof_len, MAX_PROOF_LEN + 64) {
            Ok(value) => value,
            Err(status) => return status,
        };
        let instances = match read_input(instances, instances_len, MAX_INSTANCES_BLOB_LEN) {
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

/// C ABI pinned-verify core for `C` (used by [`external_circuit_ffi!`]).
#[allow(clippy::too_many_arguments)]
pub fn ffi_verify_pinned<C: ApprovedCircuit>(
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
        if let Err(error) = checked_external_handle::<C>(handle) {
            return error.status();
        }
        let proof = match read_input(proof, proof_len, MAX_PROOF_LEN + 64) {
            Ok(value) => value,
            Err(status) => return status,
        };
        let instances = match read_input(instances, instances_len, MAX_INSTANCES_BLOB_LEN) {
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

/// C ABI instances-encode core for `C` (used by [`external_circuit_ffi!`]).
///
/// `values` is a packed array of
/// `C::PROFILE.total_instance_values()` canonical 32-byte big-endian field
/// elements, column by column.
pub fn ffi_instances_encode<C: ApprovedCircuit>(
    k: u32,
    values: *const u8,
    values_len: usize,
    out: *mut u8,
    out_cap: usize,
    out_len: *mut usize,
) -> c_int {
    guard(|| {
        let external = C::PROFILE;
        if let Err(error) = external.validate_binding(k) {
            return error.status();
        }
        let total = external.total_instance_values();
        let expected = match total.checked_mul(FIELD_LEN) {
            Some(expected) => expected,
            None => return RUSTCRYPTO_ERR_INVALID_LENGTH,
        };
        if values_len != expected {
            return RUSTCRYPTO_ERR_INVALID_LENGTH;
        }
        let bytes = match read_input(values, values_len, MAX_INSTANCE_VALUES * FIELD_LEN) {
            Ok(value) => value,
            Err(status) => return status,
        };
        let mut columns = Vec::with_capacity(external.instance_columns.len());
        let mut offset = 0usize;
        for &count in external.instance_columns {
            let mut column = Vec::with_capacity(count);
            for _ in 0..count {
                let end = offset + FIELD_LEN;
                match decode_field(&bytes[offset..end]) {
                    Ok(value) => column.push(value),
                    Err(error) => return error.status(),
                }
                offset = end;
            }
            columns.push(column);
        }
        match encode_external_instances::<C>(k, &columns) {
            Ok(encoded) => write_output(out, out_cap, &encoded, out_len),
            Err(error) => error.status(),
        }
    })
}

/// Emits a compile-time C ABI adapter for one [`ApprovedCircuit`].
///
/// Rust cannot synthesise exported names from a prefix without `paste`, so the
/// five literal symbol names are passed explicitly together with the concrete
/// circuit type:
///
/// ```ignore
/// rust_crypto_ffi::external_circuit_ffi!(
///     MyCircuit,
///     prepare = my_circuit_prepare,
///     prove = my_circuit_prove,
///     verify = my_circuit_verify,
///     verify_pinned = my_circuit_verify_pinned,
///     instances = my_circuit_instances,
/// );
/// ```
///
/// The generated symbols use the crate's caller-owned buffer convention:
/// `prepare` writes a `u64` handle, `prove` reports `MAX_PROOF_LEN + 64` for a
/// null output without proving, and the remaining entry points verify or encode
/// canonical envelopes.  Every entry point is panic-guarded.
#[macro_export]
macro_rules! external_circuit_ffi {
    (
        $circuit:ty,
        prepare = $prepare:ident,
        prove = $prove:ident,
        verify = $verify:ident,
        verify_pinned = $verify_pinned:ident,
        instances = $instances:ident $(,)?
    ) => {
        #[unsafe(no_mangle)]
        #[allow(dead_code, non_snake_case)]
        pub extern "C" fn $prepare(k: u32, handle_out: *mut u64) -> ::core::ffi::c_int {
            $crate::zakura::external::ffi_prepare::<$circuit>(k, handle_out)
        }

        #[unsafe(no_mangle)]
        #[allow(dead_code, non_snake_case)]
        pub extern "C" fn $prove(
            handle: u64,
            witness: *const u8,
            witness_len: usize,
            instances: *const u8,
            instances_len: usize,
            proof_out: *mut u8,
            proof_cap: usize,
            proof_len: *mut usize,
        ) -> ::core::ffi::c_int {
            $crate::zakura::external::ffi_prove::<$circuit>(
                handle,
                witness,
                witness_len,
                instances,
                instances_len,
                proof_out,
                proof_cap,
                proof_len,
            )
        }

        #[unsafe(no_mangle)]
        #[allow(dead_code, non_snake_case)]
        pub extern "C" fn $verify(
            handle: u64,
            proof: *const u8,
            proof_len: usize,
            instances: *const u8,
            instances_len: usize,
        ) -> ::core::ffi::c_int {
            $crate::zakura::external::ffi_verify::<$circuit>(
                handle,
                proof,
                proof_len,
                instances,
                instances_len,
            )
        }

        #[unsafe(no_mangle)]
        #[allow(dead_code, non_snake_case)]
        pub extern "C" fn $verify_pinned(
            handle: u64,
            vk_digest: *const u8,
            vk_digest_len: usize,
            proof: *const u8,
            proof_len: usize,
            instances: *const u8,
            instances_len: usize,
        ) -> ::core::ffi::c_int {
            $crate::zakura::external::ffi_verify_pinned::<$circuit>(
                handle,
                vk_digest,
                vk_digest_len,
                proof,
                proof_len,
                instances,
                instances_len,
            )
        }

        #[unsafe(no_mangle)]
        #[allow(dead_code, non_snake_case)]
        pub extern "C" fn $instances(
            k: u32,
            values: *const u8,
            values_len: usize,
            out: *mut u8,
            out_cap: usize,
            out_len: *mut usize,
        ) -> ::core::ffi::c_int {
            $crate::zakura::external::ffi_instances_encode::<$circuit>(
                k, values, values_len, out, out_cap, out_len,
            )
        }
    };
}

#[cfg(test)]
mod tests {
    use super::*;
    #[cfg(not(feature = "zakura-verify-only"))]
    use crate::zakura::codec::encode_field;
    use crate::zakura::profile::CIRCUIT_CUBIC;
    use halo2_proofs::circuit::{Layouter, SimpleFloorPlanner, Value};
    use halo2_proofs::plonk::{Advice, Column, ConstraintSystem, Error, Instance, Selector};
    use halo2_proofs::poly::Rotation;

    const TEST_CIRCUIT_ID: u32 = 0x1_0000;
    const TEST_WITNESS_LEN: usize = FIELD_LEN;

    #[derive(Clone, Debug, Default)]
    struct DoubleCircuit {
        x: Value<Fp>,
    }

    #[derive(Clone)]
    struct DoubleConfig {
        value: Column<Advice>,
        instance: Column<Instance>,
        s_double: Selector,
    }

    impl Circuit<Fp> for DoubleCircuit {
        type Config = DoubleConfig;
        type FloorPlanner = SimpleFloorPlanner;

        fn without_witnesses(&self) -> Self {
            Self::default()
        }

        fn configure(meta: &mut ConstraintSystem<Fp>) -> Self::Config {
            let value = meta.advice_column();
            let instance = meta.instance_column();
            meta.enable_equality(value);
            meta.enable_equality(instance);
            let s_double = meta.selector();
            meta.create_gate("double", |meta| {
                let s = meta.query_selector(s_double);
                let current = meta.query_advice(value, Rotation::cur());
                let next = meta.query_advice(value, Rotation::next());
                vec![s * (current.clone() + current - next)]
            });
            Self::Config {
                value,
                instance,
                s_double,
            }
        }

        fn synthesize(
            &self,
            config: Self::Config,
            mut layouter: impl Layouter<Fp>,
        ) -> Result<(), Error> {
            let out_cell = layouter.assign_region(
                || "double",
                |mut region| {
                    config.s_double.enable(&mut region, 0)?;
                    region.assign_advice(|| "x", config.value, 0, || self.x)?;
                    region.assign_advice(
                        || "out",
                        config.value,
                        1,
                        || self.x.map(|value| value + value),
                    )
                },
            )?;
            layouter.constrain_instance(out_cell.cell(), config.instance, 0)
        }
    }

    impl ApprovedCircuit for DoubleCircuit {
        const PROFILE: ExternalCircuitProfile = ExternalCircuitProfile::new(
            TEST_CIRCUIT_ID,
            1,
            "double",
            8,
            10,
            &[1],
            TEST_WITNESS_LEN,
            [0x11; DIGEST_LEN],
        );

        fn from_witness(witness: &[u8]) -> Result<Self, ZakuraError> {
            if witness.len() != TEST_WITNESS_LEN {
                return Err(ZakuraError::InvalidLength);
            }
            Ok(Self {
                x: Value::known(decode_field(witness)?),
            })
        }
    }

    #[cfg(not(feature = "zakura-verify-only"))]
    fn instances(output: Fp, k: u32) -> Vec<u8> {
        encode_external_instances::<DoubleCircuit>(k, &[vec![output]]).expect("instances")
    }

    #[cfg(not(feature = "zakura-verify-only"))]
    fn witness(x: Fp) -> Vec<u8> {
        encode_field(x).to_vec()
    }

    mod double_ffi {
        use super::DoubleCircuit;

        crate::external_circuit_ffi!(
            DoubleCircuit,
            prepare = double_ext_prepare,
            prove = double_ext_prove,
            verify = double_ext_verify,
            verify_pinned = double_ext_verify_pinned,
            instances = double_ext_instances,
        );
    }

    #[cfg(not(feature = "zakura-verify-only"))]
    #[test]
    fn external_prepare_prove_verify_and_negative_paths() {
        let k = 8;
        let handle = prepare_external::<DoubleCircuit>(k).expect("prepare");
        let x = Fp::from(21);
        let output = x + x;
        let instance_blob = instances(output, k);
        let witness_blob = witness(x);

        let proof =
            prove_external::<DoubleCircuit>(handle, &witness_blob, &instance_blob).expect("prove");
        assert!(registry::verify(handle, &proof, &instance_blob).unwrap());

        // Wrong public instance.
        let wrong_instance = instances(output + Fp::from(1), k);
        assert!(!registry::verify(handle, &proof, &wrong_instance).unwrap());

        // Tampered proof.
        let mut tampered = proof.clone();
        let last = tampered.len() - 1;
        tampered[last] ^= 1;
        assert!(!registry::verify(handle, &tampered, &instance_blob).unwrap());

        // Wrong witness length is rejected before decoding.
        assert_eq!(
            prove_external::<DoubleCircuit>(handle, &witness_blob[..31], &instance_blob),
            Err(ZakuraError::InvalidLength)
        );

        // Pinned verification with the handle's VK digest.
        let vk_digest = registry::digest_for_handle(handle, registry::DigestKind::VerifyingKey)
            .expect("vk digest");
        assert!(registry::verify_pinned(handle, &vk_digest, &proof, &instance_blob).unwrap());
        let mut wrong_digest = vk_digest;
        wrong_digest[0] ^= 1;
        assert_eq!(
            registry::verify_pinned(handle, &wrong_digest, &proof, &instance_blob),
            Err(ZakuraError::VerifyingKeyMismatch)
        );

        registry::release(handle).expect("release");
    }

    #[cfg(not(feature = "zakura-verify-only"))]
    #[test]
    fn c_abi_macro_roundtrip_and_sizing() {
        let k = 8;
        let mut handle = 0u64;
        assert_eq!(
            double_ffi::double_ext_prepare(k, core::ptr::null_mut()),
            RUSTCRYPTO_ERR_NULL_OUTPUT
        );
        assert_eq!(
            double_ffi::double_ext_prepare(k, &mut handle),
            RUSTCRYPTO_OK
        );
        assert_ne!(handle, 0);

        let x = Fp::from(7);
        let packed = encode_field(x + x);
        let mut instances_len = 0usize;
        assert_eq!(
            double_ffi::double_ext_instances(
                k,
                packed.as_ptr(),
                packed.len(),
                core::ptr::null_mut(),
                0,
                &mut instances_len,
            ),
            RUSTCRYPTO_ERR_NULL_OUTPUT
        );
        let mut instance_blob = vec![0u8; instances_len];
        assert_eq!(
            double_ffi::double_ext_instances(
                k,
                packed.as_ptr(),
                packed.len(),
                instance_blob.as_mut_ptr(),
                instance_blob.len(),
                &mut instances_len,
            ),
            RUSTCRYPTO_OK
        );
        instance_blob.truncate(instances_len);

        let witness_blob = witness(x);
        let mut proof_len = 0usize;
        assert_eq!(
            double_ffi::double_ext_prove(
                handle,
                witness_blob.as_ptr(),
                witness_blob.len(),
                instance_blob.as_ptr(),
                instance_blob.len(),
                core::ptr::null_mut(),
                0,
                &mut proof_len,
            ),
            RUSTCRYPTO_ERR_NULL_OUTPUT
        );
        assert_eq!(proof_len, MAX_PROOF_LEN + 64);

        let mut proof = vec![0u8; proof_len];
        assert_eq!(
            double_ffi::double_ext_prove(
                handle,
                witness_blob.as_ptr(),
                witness_blob.len(),
                instance_blob.as_ptr(),
                instance_blob.len(),
                proof.as_mut_ptr(),
                proof.len(),
                &mut proof_len,
            ),
            RUSTCRYPTO_OK
        );
        proof.truncate(proof_len);

        assert_eq!(
            double_ffi::double_ext_verify(
                handle,
                proof.as_ptr(),
                proof.len(),
                instance_blob.as_ptr(),
                instance_blob.len(),
            ),
            RUSTCRYPTO_OK
        );

        let vk_digest = registry::digest_for_handle(handle, registry::DigestKind::VerifyingKey)
            .expect("vk digest");
        assert_eq!(
            double_ffi::double_ext_verify_pinned(
                handle,
                vk_digest.as_ptr(),
                vk_digest.len(),
                proof.as_ptr(),
                proof.len(),
                instance_blob.as_ptr(),
                instance_blob.len(),
            ),
            RUSTCRYPTO_OK
        );

        let mut tampered = proof.clone();
        let last = tampered.len() - 1;
        tampered[last] ^= 1;
        assert_eq!(
            double_ffi::double_ext_verify(
                handle,
                tampered.as_ptr(),
                tampered.len(),
                instance_blob.as_ptr(),
                instance_blob.len(),
            ),
            RUSTCRYPTO_ERR_VERIFICATION_FAILED
        );

        registry::release(handle).expect("release");
        assert_eq!(
            double_ffi::double_ext_verify(
                handle,
                proof.as_ptr(),
                proof.len(),
                instance_blob.as_ptr(),
                instance_blob.len(),
            ),
            crate::RUSTCRYPTO_ERR_INVALID_PARAMETER
        );
    }

    #[test]
    fn builtin_shadow_id_and_bad_version_are_rejected() {
        // A built-in id cannot be used as an external circuit id.
        let shadow = ExternalCircuitProfile::new(
            CIRCUIT_CUBIC,
            1,
            "shadow",
            8,
            10,
            &[1],
            TEST_WITNESS_LEN,
            [0x33; DIGEST_LEN],
        );
        assert_eq!(shadow.validate(), Err(ZakuraError::InvalidParameter));

        // Version must be exactly 1.
        let wrong_version = ExternalCircuitProfile::new(
            TEST_CIRCUIT_ID + 1,
            2,
            "wrong-version",
            8,
            10,
            &[1],
            TEST_WITNESS_LEN,
            [0x44; DIGEST_LEN],
        );
        assert_eq!(
            wrong_version.validate_binding(8),
            Err(ZakuraError::VersionMismatch)
        );
        assert_eq!(wrong_version.to_circuit_profile().validate_k(8), Ok(()));

        // `k` bounds come from the profile and the global bound.
        assert_eq!(
            DoubleCircuit::PROFILE.validate_binding(7),
            Err(ZakuraError::InvalidParameter)
        );
        assert_eq!(
            DoubleCircuit::PROFILE.validate_binding(11),
            Err(ZakuraError::InvalidParameter)
        );
    }
}
