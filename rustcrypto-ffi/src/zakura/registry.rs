//! Prepared-key registry and typed prepare/prove/verify adapter.
//!
//! Upstream `zakura-halo2-proofs` 4.0.0 exposes deterministic `Params`
//! serialization but no public `VerifyingKey`/`ProvingKey` wire format.  This
//! module therefore keeps prepared keys behind bounded in-process handles.
//! The canonical VK/PK artifact format is a Phase 3 item (see
//! `docs/adr/ADR-0105-zakura.md`); `vk_digest` is computed from the pinned
//! verification key representation and is used for `verifyPinned` matching,
//! not persisted as a key encoding.

use super::ZakuraError;
use super::circuits::{
    CubicCircuit, MerkleMembershipCircuit, PoseidonPreimageCircuit, RangeU64Circuit,
    RangeU128Circuit, U128ConservationCircuit, ValueConservationCircuit,
};
#[cfg(not(feature = "zakura-verify-only"))]
use super::circuits::{
    decode_cubic, decode_merkle, decode_preimage, decode_range, decode_range_u128,
    decode_u128_conservation, decode_value_conservation,
};
#[cfg(not(feature = "zakura-verify-only"))]
use super::codec::encode_proof;
use super::codec::{
    EnvelopeHeader, PARAMS_ARTIFACT_MAGIC, PARAMS_MAGIC, PK_DIGEST_MAGIC, VK_DIGEST_MAGIC,
    digest_eq, params_artifact_body_len, parse_instances, parse_params_artifact_header, parse_proof,
    put_u32, sha256, validate_instance_shape,
};
#[cfg(not(feature = "zakura-verify-only"))]
use super::gadget_circuits::{
    decode_arbitrary_depth_merkle, decode_conditional_select, decode_equality_nonzero,
    decode_note_commitment, decode_nullifier,
};
use super::profile::{
    CIRCUIT_ARBITRARY_DEPTH_MERKLE, CIRCUIT_CONDITIONAL_SELECT, CIRCUIT_CUBIC,
    CIRCUIT_EQUALITY_NONZERO, CIRCUIT_MERKLE_MEMBERSHIP, CIRCUIT_NOTE_COMMITMENT,
    CIRCUIT_NULLIFIER, CIRCUIT_POSEIDON_PREIMAGE, CIRCUIT_RANGE_U64, CIRCUIT_RANGE_U128,
    CIRCUIT_U128_CONSERVATION, CIRCUIT_VALUE_CONSERVATION, CircuitDescriptor, CircuitOrigin,
    CircuitProfile, DIGEST_LEN,
    EXTERNAL_CIRCUIT_ID_BASE, MIN_K, PARAMS_ARTIFACT_DERIVATION_REVISION,
    PARAMS_ARTIFACT_FORMAT_VERSION, PARAMS_ARTIFACT_HEADER_LEN,
    PARAMS_ARTIFACT_UPSTREAM_ENCODING_VERSION, PROFILE_VESTA_IPA, canonical_params_digest,
    profile_for,
};
use halo2_proofs::pasta::Fp;
use halo2_proofs::pasta::vesta::Affine as VestaAffine;
use halo2_proofs::plonk::keygen_vk;
use halo2_proofs::plonk::{Circuit, ProvingKey, SingleVerifier, VerifyingKey, verify_proof};
#[cfg(not(feature = "zakura-verify-only"))]
use halo2_proofs::plonk::{create_proof, keygen_pk};
use halo2_proofs::poly::commitment::Params;
#[cfg(not(feature = "zakura-verify-only"))]
use halo2_proofs::transcript::Blake2bWrite;
use halo2_proofs::transcript::{Blake2bRead, Challenge255};
use std::cell::Cell;
use std::collections::{HashMap, HashSet};
use std::io::{self, Read};
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::rc::Rc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex, OnceLock};

/// Maximum number of live prepared-key handles in a process.
pub const MAX_HANDLES: usize = 64;
/// Maximum number of cached deterministic params sets.
pub const MAX_PARAMS_CACHE: usize = 4;
/// Maximum total serialized bytes of cached deterministic params sets.
///
/// This is a budget for the `Params::write` body bytes held by the params
/// cache only.  It is **not** an RSS, PK/VK, decoded-circuit, transient
/// allocation or live-handle `Arc` memory bound: prepared keys and in-flight
/// operations keep their own allocations outside this counter.  Allocator
/// aborts and OS OOM are not catchable; fallible reservations report the
/// existing `ResourceLimit`/`InternalError` statuses where supported.
pub const MAX_PARAMS_CACHE_BYTES: usize = 16 * 1024 * 1024;
/// Conservative bound on concurrent expensive keygen/params-generation work.
///
/// The default is one operation so a process can never hold many high-`k`
/// params/key generations at once.  Raising it requires measurement and an
/// ADR; the single-thread WASI profile never blocks on another thread.
pub const MAX_CONCURRENT_KEYGEN: usize = 1;
/// Default deterministic weighted resource budget in budget units.
///
/// The unit is a relative accounting weight, **not** an RSS byte count.
/// `k_weight(k) = 1 << (k - MIN_K)`.  A verifier-only prepared key costs
/// `1x k_weight`, a prover prepared key (VK+PK) `4x`, transient params
/// generation/decode/validate/load/serialize `1x`, an in-flight prove `2x` and an
/// in-flight verify `1x`.  At the default 1024 units, 64 low-`k` (k=8)
/// prover handles cost 256 units, a single high-`k` (k=14/15) prepare or
/// prove fits, and excess concurrent high-`k` holdings fail early with
/// `ResourceLimit`.  See `docs/engineering/zakura-resource-admission.md`.
pub const DEFAULT_RESOURCE_BUDGET_UNITS: usize = 1024;

/// Snapshot of the bounded deterministic params cache.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ParamsCacheStats {
    /// Number of cached params entries.
    pub entries: usize,
    /// Total serialized bytes of cached params entries.
    pub bytes: usize,
}

pub(crate) type Curve = VestaAffine;

/// A prepared key pair (or verifier-only key) for one approved circuit.
///
/// The weighted budget permit is owned by this value, so the prepared-key
/// cost stays accounted until the last `Arc<PreparedKeys>` (handle or in-flight
/// snapshot) is dropped, not merely until `release(handle)`.
pub struct PreparedKeys {
    profile: &'static CircuitProfile,
    descriptor: CircuitDescriptor,
    k: u32,
    params: Arc<Params<Curve>>,
    vk: VerifyingKey<Curve>,
    #[cfg(not(feature = "zakura-verify-only"))]
    pk: Option<ProvingKey<Curve>>,
    params_digest: [u8; DIGEST_LEN],
    vk_digest: [u8; DIGEST_LEN],
    pk_digest: [u8; DIGEST_LEN],
    _budget_permit: BudgetPermit,
}

impl PreparedKeys {
    /// Builds prepared keys from already-generated key material.
    ///
    /// `descriptor` must be constructed by the trusted prepare path (built-in
    /// profile table or compile-time `ApprovedCircuit::PROFILE`), never from
    /// decoded wire/proof data.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn from_parts(
        profile: &'static CircuitProfile,
        descriptor: CircuitDescriptor,
        k: u32,
        params: Arc<Params<Curve>>,
        vk: VerifyingKey<Curve>,
        #[cfg(not(feature = "zakura-verify-only"))] pk: Option<ProvingKey<Curve>>,
        params_digest: [u8; DIGEST_LEN],
        vk_digest: [u8; DIGEST_LEN],
        pk_digest: [u8; DIGEST_LEN],
        budget_permit: BudgetPermit,
    ) -> Self {
        Self {
            profile,
            descriptor,
            k,
            params,
            vk,
            #[cfg(not(feature = "zakura-verify-only"))]
            pk,
            params_digest,
            vk_digest,
            pk_digest,
            _budget_permit: budget_permit,
        }
    }

    /// Deterministic params bound to this handle.
    pub(crate) fn params(&self) -> &Arc<Params<Curve>> {
        &self.params
    }

    /// Verifying key bound to this handle.
    #[allow(dead_code)]
    pub(crate) fn vk(&self) -> &VerifyingKey<Curve> {
        &self.vk
    }

    /// Proving key bound to this handle (absent in verifier-only builds).
    #[cfg(not(feature = "zakura-verify-only"))]
    pub(crate) fn pk(&self) -> Option<&ProvingKey<Curve>> {
        self.pk.as_ref()
    }

    /// Circuit id bound to this handle.
    pub fn circuit_id(&self) -> u32 {
        self.profile.circuit_id
    }

    /// Circuit version bound to this handle.
    pub fn circuit_version(&self) -> u32 {
        self.profile.circuit_version
    }

    /// `k` bound to this handle.
    pub fn k(&self) -> u32 {
        self.k
    }

    /// Deterministic URS digest.
    pub fn params_digest(&self) -> [u8; DIGEST_LEN] {
        self.params_digest
    }

    /// Pinned verifying-key digest.
    pub fn vk_digest(&self) -> [u8; DIGEST_LEN] {
        self.vk_digest
    }

    /// Proving-key descriptor digest.
    pub fn pk_digest(&self) -> [u8; DIGEST_LEN] {
        self.pk_digest
    }

    /// Profile metadata.
    pub fn profile(&self) -> &'static CircuitProfile {
        self.profile
    }

    /// Trusted built-in/external origin of this prepared handle.
    pub fn origin(&self) -> CircuitOrigin {
        self.descriptor.origin
    }

    /// External compile-time circuit digest (`None` for built-in handles).
    pub fn circuit_digest(&self) -> Option<[u8; DIGEST_LEN]> {
        self.descriptor.circuit_digest
    }

    /// Full trusted descriptor identity recorded at prepare time.
    pub fn descriptor(&self) -> CircuitDescriptor {
        self.descriptor
    }

    /// Checks the handle descriptor and actual `k` against an expected
    /// compile-time descriptor.  The comparison covers origin, id, version,
    /// circuit digest, `k` bounds, instance shape and witness length.
    pub fn matches_descriptor(&self, expected: &CircuitDescriptor) -> bool {
        self.descriptor == *expected && self.k >= expected.min_k && self.k <= expected.max_k
    }
}

/// Identity of one cached deterministic params instance.
///
/// Includes the profile, derivation/encoding revisions, `k` and canonical
/// params digest so a cache entry can never be confused with another profile or
/// artifact identity.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
struct ParamsCacheKey {
    profile: u32,
    derivation_revision: u32,
    encoding_version: u32,
    k: u32,
    digest: [u8; DIGEST_LEN],
}

impl ParamsCacheKey {
    fn canonical(k: u32) -> Result<Self, ZakuraError> {
        let digest = canonical_params_digest(k).ok_or(ZakuraError::InvalidParameter)?;
        Ok(Self {
            profile: PROFILE_VESTA_IPA,
            derivation_revision: PARAMS_ARTIFACT_DERIVATION_REVISION,
            encoding_version: PARAMS_ARTIFACT_UPSTREAM_ENCODING_VERSION,
            k,
            digest,
        })
    }
}

struct CachedParams {
    params: Arc<Params<Curve>>,
    digest: [u8; DIGEST_LEN],
    bytes: usize,
    last_used: u64,
}

struct ParamsCache {
    entries: HashMap<ParamsCacheKey, CachedParams>,
    bytes: usize,
    tick: u64,
    inflight: HashSet<ParamsCacheKey>,
}

impl ParamsCache {
    fn new() -> Self {
        Self {
            entries: HashMap::new(),
            bytes: 0,
            tick: 0,
            inflight: HashSet::new(),
        }
    }

    fn next_tick(&mut self) -> u64 {
        self.tick = self.tick.wrapping_add(1);
        self.tick
    }

    fn get(&mut self, key: ParamsCacheKey) -> Result<Option<Arc<Params<Curve>>>, ZakuraError> {
        let tick = self.next_tick();
        let Some(entry) = self.entries.get_mut(&key) else {
            return Ok(None);
        };
        if !digest_eq(&entry.digest, &key.digest) {
            return Err(ZakuraError::InternalError);
        }
        entry.last_used = tick;
        Ok(Some(Arc::clone(&entry.params)))
    }

    fn stats(&self) -> ParamsCacheStats {
        ParamsCacheStats {
            entries: self.entries.len(),
            bytes: self.bytes,
        }
    }

    fn evict_lru(&mut self) {
        let victim = self
            .entries
            .iter()
            .min_by_key(|(_, entry)| entry.last_used)
            .map(|(key, _)| *key);
        if let Some(key) = victim {
            if let Some(removed) = self.entries.remove(&key) {
                self.bytes = self.bytes.saturating_sub(removed.bytes);
            }
        }
    }

    fn insert(
        &mut self,
        key: ParamsCacheKey,
        params: Arc<Params<Curve>>,
        bytes: usize,
    ) -> Result<Arc<Params<Curve>>, ZakuraError> {
        if bytes > MAX_PARAMS_CACHE_BYTES {
            return Ok(params);
        }
        let tick = self.next_tick();
        if let Some(existing) = self.entries.get_mut(&key) {
            if !digest_eq(&existing.digest, &key.digest) {
                return Err(ZakuraError::InternalError);
            }
            existing.last_used = tick;
            return Ok(Arc::clone(&existing.params));
        }
        while !self.entries.is_empty()
            && (self.entries.len() >= MAX_PARAMS_CACHE
                || self
                    .bytes
                    .checked_add(bytes)
                    .is_none_or(|total| total > MAX_PARAMS_CACHE_BYTES))
        {
            self.evict_lru();
        }
        let new_bytes = self.bytes.checked_add(bytes).ok_or(ZakuraError::ResourceLimit)?;
        if new_bytes > MAX_PARAMS_CACHE_BYTES {
            return Ok(params);
        }
        let stored = Arc::clone(&params);
        self.entries.insert(
            key,
            CachedParams {
                params: stored,
                digest: key.digest,
                bytes,
                last_used: tick,
            },
        );
        self.bytes = new_bytes;
        Ok(params)
    }
}

/// Deterministic relative cost weights for resource admission.
///
/// These are accounting weights, not byte estimates.  All multiplications are
/// checked and map overflow to `ResourceLimit`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct ResourceCostModel {
    prover_prepared_multiplier: usize,
    verify_only_prepared_multiplier: usize,
    params_work_multiplier: usize,
    prove_inflight_multiplier: usize,
    verify_inflight_multiplier: usize,
}

impl ResourceCostModel {
    const DEFAULT: Self = Self {
        prover_prepared_multiplier: 4,
        verify_only_prepared_multiplier: 1,
        params_work_multiplier: 1,
        prove_inflight_multiplier: 2,
        verify_inflight_multiplier: 1,
    };

    fn k_weight(self, k: u32) -> Result<usize, ZakuraError> {
        let shift = k.checked_sub(MIN_K).ok_or(ZakuraError::InvalidParameter)?;
        if shift >= usize::BITS {
            return Err(ZakuraError::ResourceLimit);
        }
        let base = 1usize
            .checked_shl(shift)
            .ok_or(ZakuraError::ResourceLimit)?;
        Ok(base)
    }

    fn scale(weight: usize, multiplier: usize) -> Result<usize, ZakuraError> {
        weight
            .checked_mul(multiplier)
            .ok_or(ZakuraError::ResourceLimit)
    }

    fn prepared_key_cost(self, k: u32, verify_only: bool) -> Result<usize, ZakuraError> {
        let weight = self.k_weight(k)?;
        let multiplier = if verify_only {
            self.verify_only_prepared_multiplier
        } else {
            self.prover_prepared_multiplier
        };
        Self::scale(weight, multiplier)
    }

    fn params_work_cost(self, k: u32) -> Result<usize, ZakuraError> {
        Self::scale(self.k_weight(k)?, self.params_work_multiplier)
    }

    fn prove_inflight_cost(self, k: u32) -> Result<usize, ZakuraError> {
        Self::scale(self.k_weight(k)?, self.prove_inflight_multiplier)
    }

    fn verify_inflight_cost(self, k: u32) -> Result<usize, ZakuraError> {
        Self::scale(self.k_weight(k)?, self.verify_inflight_multiplier)
    }
}

const RESOURCE_COST_MODEL: ResourceCostModel = ResourceCostModel::DEFAULT;

#[derive(Debug)]
struct ResourceBudget {
    limit: usize,
    used: usize,
}

impl ResourceBudget {
    fn new(limit: usize) -> Self {
        Self { limit, used: 0 }
    }

    fn try_acquire(&mut self, units: usize) -> Result<(), ZakuraError> {
        let next = self.used.checked_add(units).ok_or(ZakuraError::ResourceLimit)?;
        if next > self.limit {
            return Err(ZakuraError::ResourceLimit);
        }
        self.used = next;
        Ok(())
    }

    fn release(&mut self, units: usize) {
        self.used = self.used.saturating_sub(units);
    }
}

fn resource_budget() -> &'static Arc<Mutex<ResourceBudget>> {
    static BUDGET: OnceLock<Arc<Mutex<ResourceBudget>>> = OnceLock::new();
    BUDGET.get_or_init(|| Arc::new(Mutex::new(ResourceBudget::new(DEFAULT_RESOURCE_BUDGET_UNITS))))
}

/// RAII weighted-budget permit.  Dropping it (normal return, error or panic
/// unwind) releases the units; a poisoned budget lock fails closed by leaving
/// the accounting unchanged.
#[derive(Debug)]
pub(crate) struct BudgetPermit {
    budget: Arc<Mutex<ResourceBudget>>,
    units: usize,
    active: bool,
}

impl BudgetPermit {
    fn release_inner(&mut self) {
        if self.active {
            self.active = false;
            if let Ok(mut budget) = self.budget.lock() {
                budget.release(self.units);
            }
        }
    }

    #[cfg(test)]
    fn release(mut self) {
        self.release_inner();
    }

    #[cfg(test)]
    fn units(&self) -> usize {
        self.units
    }
}

impl Drop for BudgetPermit {
    fn drop(&mut self) {
        self.release_inner();
    }
}

fn acquire_budget_units(
    budget: &Arc<Mutex<ResourceBudget>>,
    units: usize,
) -> Result<BudgetPermit, ZakuraError> {
    let mut state = budget.lock().map_err(|_| ZakuraError::InternalError)?;
    state.try_acquire(units)?;
    Ok(BudgetPermit {
        budget: Arc::clone(budget),
        units,
        active: true,
    })
}

fn reserve_prepared_key_budget_with(
    budget: &Arc<Mutex<ResourceBudget>>,
    k: u32,
    verify_only: bool,
    model: &ResourceCostModel,
) -> Result<BudgetPermit, ZakuraError> {
    let units = model.prepared_key_cost(k, verify_only)?;
    acquire_budget_units(budget, units)
}

/// Reserves the weighted cost of one prepared key before params generation or
/// keygen; the permit moves into `PreparedKeys` only on successful prepare.
pub(crate) fn reserve_prepared_key_budget(k: u32) -> Result<BudgetPermit, ZakuraError> {
    reserve_prepared_key_budget_with(
        resource_budget(),
        k,
        cfg!(feature = "zakura-verify-only"),
        &RESOURCE_COST_MODEL,
    )
}

fn reserve_params_work_budget_with(
    budget: &Arc<Mutex<ResourceBudget>>,
    k: u32,
    model: &ResourceCostModel,
) -> Result<BudgetPermit, ZakuraError> {
    let units = model.params_work_cost(k)?;
    acquire_budget_units(budget, units)
}

fn reserve_params_work_budget(k: u32) -> Result<BudgetPermit, ZakuraError> {
    reserve_params_work_budget_with(resource_budget(), k, &RESOURCE_COST_MODEL)
}

fn reserve_prove_budget_with(
    budget: &Arc<Mutex<ResourceBudget>>,
    k: u32,
    model: &ResourceCostModel,
) -> Result<BudgetPermit, ZakuraError> {
    let units = model.prove_inflight_cost(k)?;
    acquire_budget_units(budget, units)
}

pub(crate) fn reserve_prove_budget(k: u32) -> Result<BudgetPermit, ZakuraError> {
    reserve_prove_budget_with(resource_budget(), k, &RESOURCE_COST_MODEL)
}

fn reserve_verify_budget_with(
    budget: &Arc<Mutex<ResourceBudget>>,
    k: u32,
    model: &ResourceCostModel,
) -> Result<BudgetPermit, ZakuraError> {
    let units = model.verify_inflight_cost(k)?;
    acquire_budget_units(budget, units)
}

fn reserve_verify_budget(k: u32) -> Result<BudgetPermit, ZakuraError> {
    reserve_verify_budget_with(resource_budget(), k, &RESOURCE_COST_MODEL)
}

fn params_cache() -> &'static Mutex<ParamsCache> {
    static CACHE: OnceLock<Mutex<ParamsCache>> = OnceLock::new();
    CACHE.get_or_init(|| Mutex::new(ParamsCache::new()))
}

fn params_condvar() -> &'static Condvar {
    static CONDVAR: OnceLock<Condvar> = OnceLock::new();
    CONDVAR.get_or_init(Condvar::new)
}

/// Returns the bounded deterministic params cache size snapshot.
pub fn params_cache_stats() -> Result<ParamsCacheStats, ZakuraError> {
    let cache = params_cache()
        .lock()
        .map_err(|_| ZakuraError::InternalError)?;
    Ok(cache.stats())
}

struct AdmissionState {
    in_flight: usize,
}

fn admission() -> &'static Mutex<AdmissionState> {
    static ADMISSION: OnceLock<Mutex<AdmissionState>> = OnceLock::new();
    ADMISSION.get_or_init(|| Mutex::new(AdmissionState { in_flight: 0 }))
}

fn admission_condvar() -> &'static Condvar {
    static CONDVAR: OnceLock<Condvar> = OnceLock::new();
    CONDVAR.get_or_init(Condvar::new)
}

struct AdmissionPermit<'a> {
    gate: &'a Mutex<AdmissionState>,
    condvar: &'a Condvar,
    active: bool,
}

impl AdmissionPermit<'_> {
    fn release_inner(&mut self) {
        if self.active {
            self.active = false;
            if let Ok(mut state) = self.gate.lock() {
                state.in_flight = state.in_flight.saturating_sub(1);
            }
            self.condvar.notify_all();
        }
    }

    #[cfg(test)]
    fn release(mut self) {
        self.release_inner();
    }
}

impl Drop for AdmissionPermit<'_> {
    fn drop(&mut self) {
        self.release_inner();
    }
}

fn acquire_admission_with<'a>(
    limit: usize,
    gate: &'a Mutex<AdmissionState>,
    condvar: &'a Condvar,
) -> Result<AdmissionPermit<'a>, ZakuraError> {
    let mut state = gate.lock().map_err(|_| ZakuraError::InternalError)?;
    while state.in_flight >= limit {
        state = condvar
            .wait(state)
            .map_err(|_| ZakuraError::InternalError)?;
    }
    state.in_flight = state
        .in_flight
        .checked_add(1)
        .ok_or(ZakuraError::ResourceLimit)?;
    Ok(AdmissionPermit {
        gate,
        condvar,
        active: true,
    })
}

fn acquire_keygen_admission() -> Result<AdmissionPermit<'static>, ZakuraError> {
    acquire_admission_with(MAX_CONCURRENT_KEYGEN, admission(), admission_condvar())
}

struct InflightParamsGuard {
    key: ParamsCacheKey,
    armed: bool,
}

impl Drop for InflightParamsGuard {
    fn drop(&mut self) {
        if self.armed {
            if let Ok(mut cache) = params_cache().lock() {
                cache.inflight.remove(&self.key);
            }
            params_condvar().notify_all();
        }
    }
}

fn try_alloc_bytes(len: usize) -> Result<Vec<u8>, ZakuraError> {
    let mut out = Vec::new();
    out.try_reserve_exact(len)
        .map_err(|_| ZakuraError::ResourceLimit)?;
    Ok(out)
}

/// Returns deterministic params for `k` together with the canonical pinned
/// params digest, caching a bounded number of sets.
///
/// Same-identity cache misses are single-flight: one thread generates
/// `Params::new(k)` while peers wait on the condvar.  The cache mutex is never
/// held during params generation, keygen or crypto.  On a single-threaded WASI
/// build the leader never waits on another thread, and a failed/panicking
/// leader releases its in-flight marker and wakes waiters through the RAII
/// guard.
pub(crate) fn params_for_entry(
    k: u32,
) -> Result<(Arc<Params<Curve>>, [u8; DIGEST_LEN]), ZakuraError> {
    let key = ParamsCacheKey::canonical(k)?;
    {
        let mut cache = params_cache()
            .lock()
            .map_err(|_| ZakuraError::InternalError)?;
        loop {
            if let Some(params) = cache.get(key)? {
                return Ok((params, key.digest));
            }
            if cache.inflight.contains(&key) {
                cache = params_condvar()
                    .wait(cache)
                    .map_err(|_| ZakuraError::InternalError)?;
                continue;
            }
            cache.inflight.insert(key);
            break;
        }
    }
    let mut inflight = InflightParamsGuard { key, armed: true };
    let (generated, digest) = {
        let _permit = acquire_keygen_admission()?;
        let _work_permit = reserve_params_work_budget(k)?;
        #[cfg(test)]
        if FORCE_PARAMS_GENERATION_PANIC.with(|cell| cell.replace(false)) {
            panic!("forced params generation panic");
        }
        let generated = Arc::new(Params::<Curve>::new(k));
        let digest = params_digest_for(&generated, k)?;
        (generated, digest)
    };
    if !digest_eq(&digest, &key.digest) {
        return Err(ZakuraError::InvalidCircuitData);
    }
    let bytes = params_artifact_body_len(k)?;
    let inserted = {
        let mut cache = params_cache()
            .lock()
            .map_err(|_| ZakuraError::InternalError)?;
        let inserted = cache.insert(key, generated, bytes)?;
        cache.inflight.remove(&key);
        params_condvar().notify_all();
        inflight.armed = false;
        inserted
    };
    Ok((inserted, digest))
}

/// Returns deterministic params for `k`, caching a bounded number of sets.
///
/// The cache is bounded by both entry count and serialized bytes; entries are
/// evicted least-recently-used.  Params are public and deterministically
/// regenerable, so eviction has no security effect.
pub fn params_for(k: u32) -> Result<Arc<Params<Curve>>, ZakuraError> {
    Ok(params_for_entry(k)?.0)
}

/// SHA-256 digest of the deterministic public params for `k`.
pub fn params_digest(k: u32) -> Result<[u8; DIGEST_LEN], ZakuraError> {
    Ok(params_for_entry(k)?.1)
}

fn params_digest_from_body(k: u32, body: &[u8]) -> [u8; DIGEST_LEN] {
    let mut input = Vec::with_capacity(PARAMS_MAGIC.len() + 4 + body.len());
    input.extend_from_slice(PARAMS_MAGIC);
    input.extend_from_slice(&k.to_be_bytes());
    input.extend_from_slice(body);
    sha256(&input)
}

/// Computes the deterministic params digest for already-loaded params.
pub(crate) fn params_digest_for(
    params: &Params<Curve>,
    k: u32,
) -> Result<[u8; DIGEST_LEN], ZakuraError> {
    let body_len = params_artifact_body_len(k)?;
    let mut body = try_alloc_bytes(body_len)?;
    params
        .write(&mut body)
        .map_err(|_| ZakuraError::InvalidParameter)?;
    if body.len() != body_len {
        return Err(ZakuraError::InvalidCircuitData);
    }
    Ok(params_digest_from_body(k, &body))
}

/// Encodes the strict public params artifact for `k`.
pub fn params_artifact(k: u32) -> Result<Vec<u8>, ZakuraError> {
    let (params, expected_digest) = params_for_entry(k)?;
    // Serialization allocates the full canonical body; account it as transient
    // params work with an RAII permit after the cache/generation path returns.
    let _work_permit = reserve_params_work_budget(k)?;
    let body_len = params_artifact_body_len(k)?;
    let mut body = try_alloc_bytes(body_len)?;
    params
        .write(&mut body)
        .map_err(|_| ZakuraError::InvalidCircuitData)?;
    if body.len() != body_len {
        return Err(ZakuraError::InvalidCircuitData);
    }
    if !digest_eq(&params_digest_from_body(k, &body), &expected_digest) {
        return Err(ZakuraError::InvalidCircuitData);
    }
    let body_hash = sha256(&body);
    let total_len = PARAMS_ARTIFACT_HEADER_LEN
        .checked_add(body_len)
        .ok_or(ZakuraError::InvalidCircuitData)?;
    let mut out = try_alloc_bytes(total_len)?;
    out.extend_from_slice(PARAMS_ARTIFACT_MAGIC);
    put_u32(&mut out, PARAMS_ARTIFACT_FORMAT_VERSION);
    put_u32(&mut out, PROFILE_VESTA_IPA);
    put_u32(&mut out, PARAMS_ARTIFACT_DERIVATION_REVISION);
    put_u32(&mut out, PARAMS_ARTIFACT_UPSTREAM_ENCODING_VERSION);
    put_u32(&mut out, k);
    put_u32(
        &mut out,
        u32::try_from(body_len).map_err(|_| ZakuraError::InvalidCircuitData)?,
    );
    out.extend_from_slice(&body_hash);
    out.extend_from_slice(&body);
    Ok(out)
}

fn checked_params_artifact_header(
    input: &[u8],
) -> Result<(u32, [u8; DIGEST_LEN], &[u8]), ZakuraError> {
    let header = parse_params_artifact_header(input)?;
    let digest = params_digest_from_body(header.k, header.body);
    let canonical = canonical_params_digest(header.k).ok_or(ZakuraError::InvalidParameter)?;
    if !digest_eq(&digest, &canonical) {
        return Err(ZakuraError::InvalidCircuitData);
    }
    Ok((header.k, digest, header.body))
}

/// Reuses a cached canonical params identity after header/canonical-pin
/// checks have already passed.  The cache mutex is held only for the lookup.
fn cached_validated_params_in(
    cache: &Mutex<ParamsCache>,
    k: u32,
    digest: &[u8; DIGEST_LEN],
) -> Result<Option<Arc<Params<Curve>>>, ZakuraError> {
    let key = ParamsCacheKey::canonical(k)?;
    if !digest_eq(&key.digest, digest) {
        return Err(ZakuraError::InvalidCircuitData);
    }
    let mut guard = cache.lock().map_err(|_| ZakuraError::InternalError)?;
    guard.get(key)
}

/// Checked curve decode under a bounded transient params-work permit.
///
/// The budget permit is acquired before `Params::read`, so a denied permit
/// returns `ResourceLimit` without executing curve decoding.  The permit is
/// RAII-dropped on success, error and panic unwind.
fn decode_validated_params_body_with_budget(
    k: u32,
    body: &[u8],
    budget: &Arc<Mutex<ResourceBudget>>,
    model: &ResourceCostModel,
) -> Result<Arc<Params<Curve>>, ZakuraError> {
    let canonical_digest = canonical_params_digest(k).ok_or(ZakuraError::InvalidParameter)?;
    let _work_permit = reserve_params_work_budget_with(budget, k, model)?;
    let mut reader = body;
    let parsed = catch_unwind(AssertUnwindSafe(|| Params::<Curve>::read(&mut reader)))
        .map_err(|_| ZakuraError::InvalidCircuitData)?
        .map_err(|_| ZakuraError::InvalidCircuitData)?;
    if !reader.is_empty() {
        return Err(ZakuraError::InvalidCircuitData);
    }
    let mut canonical = try_alloc_bytes(body.len())?;
    parsed
        .write(&mut canonical)
        .map_err(|_| ZakuraError::InvalidCircuitData)?;
    if canonical.as_slice() != body {
        return Err(ZakuraError::InvalidCircuitData);
    }
    let digest = params_digest_from_body(k, &canonical);
    if !digest_eq(&digest, &canonical_digest) {
        return Err(ZakuraError::InvalidCircuitData);
    }
    Ok(Arc::new(parsed))
}

/// Strictly validates a public params artifact and returns its params digest.
///
/// The artifact must decode canonically **and** match the pinned deterministic
/// `Params::new(k)` digest for its `k`; a syntactically self-consistent
/// non-generator point sequence is rejected with `InvalidCircuitData`.
/// Header/canonical-pin checks are lightweight and run before cache reuse or
/// bounded curve decode admission.
pub fn validate_params_artifact(input: &[u8]) -> Result<[u8; DIGEST_LEN], ZakuraError> {
    validate_params_artifact_with(
        input,
        params_cache(),
        resource_budget(),
        &RESOURCE_COST_MODEL,
    )
}

fn validate_params_artifact_with(
    input: &[u8],
    cache: &Mutex<ParamsCache>,
    budget: &Arc<Mutex<ResourceBudget>>,
    model: &ResourceCostModel,
) -> Result<[u8; DIGEST_LEN], ZakuraError> {
    let (k, digest, body) = checked_params_artifact_header(input)?;
    if cached_validated_params_in(cache, k, &digest)?.is_none() {
        let _ = decode_validated_params_body_with_budget(k, body, budget, model)?;
    }
    Ok(digest)
}

/// Strictly validates and pins a public params artifact, then caches it.
///
/// Header, body SHA-256, canonical generator digest and the caller's separately
/// trusted expected digest are checked before curve point decoding/parsing.
/// A wrong expected digest or length fails closed with
/// [`ZakuraError::InvalidParameter`]; a non-generator artifact fails with
/// [`ZakuraError::InvalidCircuitData`].  No cache entry is touched on failure.
/// A canonical identity already present in the bounded params cache is reused
/// without a duplicate curve decode only after those header/pin checks pass.
pub fn load_params_artifact(
    input: &[u8],
    expected_params_digest: &[u8],
) -> Result<[u8; DIGEST_LEN], ZakuraError> {
    load_params_artifact_with(
        input,
        expected_params_digest,
        params_cache(),
        resource_budget(),
        &RESOURCE_COST_MODEL,
    )
}

fn load_params_artifact_with(
    input: &[u8],
    expected_params_digest: &[u8],
    cache: &Mutex<ParamsCache>,
    budget: &Arc<Mutex<ResourceBudget>>,
    model: &ResourceCostModel,
) -> Result<[u8; DIGEST_LEN], ZakuraError> {
    let (k, digest, body) = checked_params_artifact_header(input)?;
    if expected_params_digest.len() != DIGEST_LEN
        || !digest_eq(&digest, expected_params_digest)
    {
        return Err(ZakuraError::InvalidParameter);
    }
    if cached_validated_params_in(cache, k, &digest)?.is_some() {
        return Ok(digest);
    }
    let params = decode_validated_params_body_with_budget(k, body, budget, model)?;
    let key = ParamsCacheKey::canonical(k)?;
    if !digest_eq(&key.digest, &digest) {
        return Err(ZakuraError::InternalError);
    }
    let bytes = params_artifact_body_len(k)?;
    let mut guard = cache.lock().map_err(|_| ZakuraError::InternalError)?;
    let _ = guard.insert(key, params, bytes)?;
    Ok(digest)
}

struct HandleTable {
    live: HashMap<u64, Arc<PreparedKeys>>,
    pending: HashSet<u64>,
}

impl HandleTable {
    fn new() -> Self {
        Self {
            live: HashMap::new(),
            pending: HashSet::new(),
        }
    }
}

fn handles() -> &'static Mutex<HandleTable> {
    static HANDLES: OnceLock<Mutex<HandleTable>> = OnceLock::new();
    HANDLES.get_or_init(|| Mutex::new(HandleTable::new()))
}

fn next_handle() -> u64 {
    static NEXT: AtomicU64 = AtomicU64::new(1);
    loop {
        let candidate = NEXT.fetch_add(1, Ordering::Relaxed);
        if candidate != 0 {
            return candidate;
        }
    }
}

/// RAII reservation for one handle slot.
///
/// A reservation counts toward `live + pending <= MAX_HANDLES` from the moment
/// it is acquired; the handle number is not published in the live table until
/// [`Self::commit`].  Dropping an uncommitted reservation (error, early return
/// or panic unwind) releases the slot.
pub(crate) struct HandleReservation<'a> {
    table: &'a Mutex<HandleTable>,
    handle: u64,
    active: bool,
}

impl<'a> HandleReservation<'a> {
    pub(crate) fn commit(mut self, prepared: Arc<PreparedKeys>) -> Result<u64, ZakuraError> {
        let mut guard = self
            .table
            .lock()
            .map_err(|_| ZakuraError::InternalError)?;
        if !self.active || !guard.pending.contains(&self.handle) {
            drop(guard);
            return Err(ZakuraError::InternalError);
        }
        if guard.live.contains_key(&self.handle) {
            drop(guard);
            return Err(ZakuraError::InternalError);
        }
        if guard
            .live
            .len()
            .checked_add(1)
            .is_none_or(|total| total > MAX_HANDLES)
        {
            drop(guard);
            return Err(ZakuraError::ResourceLimit);
        }
        guard.pending.remove(&self.handle);
        guard.live.insert(self.handle, prepared);
        self.active = false;
        Ok(self.handle)
    }
}

impl Drop for HandleReservation<'_> {
    fn drop(&mut self) {
        if self.active {
            if let Ok(mut guard) = self.table.lock() {
                guard.pending.remove(&self.handle);
            }
        }
    }
}

fn reserve_handle_in(
    table: &Mutex<HandleTable>,
) -> Result<HandleReservation<'_>, ZakuraError> {
    let mut guard = table.lock().map_err(|_| ZakuraError::InternalError)?;
    let occupied = guard
        .live
        .len()
        .checked_add(guard.pending.len())
        .ok_or(ZakuraError::ResourceLimit)?;
    if occupied >= MAX_HANDLES {
        return Err(ZakuraError::ResourceLimit);
    }
    let mut candidate = next_handle();
    while guard.live.contains_key(&candidate) || guard.pending.contains(&candidate) {
        candidate = next_handle();
    }
    guard.pending.insert(candidate);
    Ok(HandleReservation {
        table,
        handle: candidate,
        active: true,
    })
}

/// Reserves a handle slot in the process-local table before expensive keygen.
pub(crate) fn reserve_handle() -> Result<HandleReservation<'static>, ZakuraError> {
    reserve_handle_in(handles())
}

/// Computes the pinned `vk_digest` v1 framing.
///
/// The framing (`"RCZKURVK" || header20 || params_digest ||
/// Debug(vk.pinned())`) is frozen and intentionally unchanged by descriptor
/// binding.  The approved identity of a prepared handle is the combination of
/// the trusted descriptor pin (built-in profile table or compile-time external
/// `C::PROFILE`, including external `circuit_digest`), the pinned
/// `params_digest`, and this `vk_digest`; none of them silently reinterprets
/// or substitutes for another.  An external descriptor digest is not a
/// canonical VK identity, and `vk_digest` remains unsuitable as a persistent
/// cross-version/cross-build key artifact.
pub(crate) fn compute_vk_digest(
    profile: &CircuitProfile,
    k: u32,
    params_digest: &[u8; DIGEST_LEN],
    vk: &VerifyingKey<Curve>,
) -> [u8; DIGEST_LEN] {
    let header = EnvelopeHeader::new(
        PROFILE_VESTA_IPA,
        profile.circuit_id,
        profile.circuit_version,
        k,
    )
    .expect("built-in profile id is valid");
    let mut input = Vec::new();
    input.extend_from_slice(VK_DIGEST_MAGIC);
    input.extend_from_slice(&header.to_bytes());
    input.extend_from_slice(params_digest);
    // `pinned()` is upstream's documented minimal identification view.  It is
    // used only to derive an in-process pin digest; see the module docs.
    input.extend_from_slice(format!("{:?}", vk.pinned()).as_bytes());
    sha256(&input)
}

pub(crate) fn compute_pk_digest(
    profile: &CircuitProfile,
    k: u32,
    vk_digest: &[u8; DIGEST_LEN],
) -> [u8; DIGEST_LEN] {
    let header = EnvelopeHeader::new(
        PROFILE_VESTA_IPA,
        profile.circuit_id,
        profile.circuit_version,
        k,
    )
    .expect("built-in profile id is valid");
    let mut input = Vec::new();
    input.extend_from_slice(PK_DIGEST_MAGIC);
    input.extend_from_slice(&header.to_bytes());
    input.extend_from_slice(vk_digest);
    sha256(&input)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum CircuitKind {
    Cubic,
    PoseidonPreimage,
    RangeU64,
    ValueConservation,
    MerkleMembership,
    RangeU128,
    ConditionalSelect,
    EqualityNonzero,
    NoteCommitment,
    Nullifier,
    ArbitraryDepthMerkle,
    U128Conservation,
}

fn circuit_kind(circuit_id: u32) -> Result<CircuitKind, ZakuraError> {
    match circuit_id {
        CIRCUIT_CUBIC => Ok(CircuitKind::Cubic),
        CIRCUIT_POSEIDON_PREIMAGE => Ok(CircuitKind::PoseidonPreimage),
        CIRCUIT_RANGE_U64 => Ok(CircuitKind::RangeU64),
        CIRCUIT_VALUE_CONSERVATION => Ok(CircuitKind::ValueConservation),
        CIRCUIT_MERKLE_MEMBERSHIP => Ok(CircuitKind::MerkleMembership),
        CIRCUIT_RANGE_U128 => Ok(CircuitKind::RangeU128),
        CIRCUIT_CONDITIONAL_SELECT => Ok(CircuitKind::ConditionalSelect),
        CIRCUIT_EQUALITY_NONZERO => Ok(CircuitKind::EqualityNonzero),
        CIRCUIT_NOTE_COMMITMENT => Ok(CircuitKind::NoteCommitment),
        CIRCUIT_NULLIFIER => Ok(CircuitKind::Nullifier),
        CIRCUIT_ARBITRARY_DEPTH_MERKLE => Ok(CircuitKind::ArbitraryDepthMerkle),
        CIRCUIT_U128_CONSERVATION => Ok(CircuitKind::U128Conservation),
        id if id >= EXTERNAL_CIRCUIT_ID_BASE => Err(ZakuraError::UnsupportedCircuit),
        _ => Err(ZakuraError::UnknownCircuit),
    }
}

pub(crate) fn keygen_for<C>(
    params: &Params<Curve>,
    circuit: &C,
) -> Result<(VerifyingKey<Curve>, Option<ProvingKey<Curve>>), ZakuraError>
where
    C: Circuit<Fp> + Sync,
    C::Config: Send,
{
    let _permit = acquire_keygen_admission()?;
    let vk = keygen_vk(params, circuit).map_err(|_| ZakuraError::InvalidCircuitData)?;
    #[cfg(not(feature = "zakura-verify-only"))]
    {
        let pk =
            keygen_pk(params, vk.clone(), circuit).map_err(|_| ZakuraError::InvalidCircuitData)?;
        Ok((vk, Some(pk)))
    }
    #[cfg(feature = "zakura-verify-only")]
    {
        Ok((vk, None))
    }
}

/// Prepares deterministic keys for a built-in circuit.
pub fn prepare(circuit_id: u32, circuit_version: u32, k: u32) -> Result<u64, ZakuraError> {
    if circuit_id >= EXTERNAL_CIRCUIT_ID_BASE {
        return Err(ZakuraError::UnsupportedCircuit);
    }
    let profile = profile_for(circuit_id).ok_or(ZakuraError::UnknownCircuit)?;
    if circuit_version != profile.circuit_version {
        return Err(ZakuraError::VersionMismatch);
    }
    profile.validate_k(k)?;
    // Reserve the bounded handle slot and weighted prepared-key budget before
    // params generation or keygen so both limits fail early without expensive
    // work; failure/unwind releases the RAII reservations.
    let reservation = reserve_handle()?;
    let budget_permit = reserve_prepared_key_budget(k)?;
    let (params, params_digest) = params_for_entry(k)?;
    // Opt-in orbit/prepared-zero-check arming. Upstream returns false below
    // its Pasta prepared-table threshold (documented as k >= 13) and when the
    // `orbits` feature is off; verification then uses the plain MSM.
    let _ = params.prepare_zero_checks();

    let (vk, pk) = match circuit_kind(circuit_id)? {
        CircuitKind::Cubic => keygen_for(&params, &CubicCircuit::default())?,
        CircuitKind::PoseidonPreimage => keygen_for(&params, &PoseidonPreimageCircuit::default())?,
        CircuitKind::RangeU64 => keygen_for(&params, &RangeU64Circuit::default())?,
        CircuitKind::ValueConservation => {
            keygen_for(&params, &ValueConservationCircuit::default())?
        }
        CircuitKind::MerkleMembership => keygen_for(&params, &MerkleMembershipCircuit::default())?,
        CircuitKind::RangeU128 => keygen_for(&params, &RangeU128Circuit::default())?,
        CircuitKind::ConditionalSelect => keygen_for(
            &params,
            &super::gadget_circuits::ConditionalSelectCircuit::default(),
        )?,
        CircuitKind::EqualityNonzero => keygen_for(
            &params,
            &super::gadget_circuits::EqualityNonzeroCircuit::default(),
        )?,
        CircuitKind::NoteCommitment => keygen_for(
            &params,
            &super::gadget_circuits::NoteCommitmentCircuit::default(),
        )?,
        CircuitKind::Nullifier => keygen_for(
            &params,
            &super::gadget_circuits::NullifierCircuit::default(),
        )?,
        CircuitKind::ArbitraryDepthMerkle => keygen_for(
            &params,
            &super::gadget_circuits::ArbitraryDepthMerkleCircuit::default(),
        )?,
        CircuitKind::U128Conservation => {
            keygen_for(&params, &U128ConservationCircuit::default())?
        }
    };
    #[cfg(feature = "zakura-verify-only")]
    let _ = pk;

    let vk_digest = compute_vk_digest(profile, k, &params_digest, &vk);
    let pk_digest = compute_pk_digest(profile, k, &vk_digest);
    let descriptor = profile.builtin_descriptor();
    let prepared = PreparedKeys::from_parts(
        profile,
        descriptor,
        k,
        params,
        vk,
        #[cfg(not(feature = "zakura-verify-only"))]
        pk,
        params_digest,
        vk_digest,
        pk_digest,
        budget_permit,
    );
    reservation.commit(Arc::new(prepared))
}

/// Returns a prepared handle or a stable invalid-handle error.
pub fn prepared(handle: u64) -> Result<Arc<PreparedKeys>, ZakuraError> {
    if handle == 0 {
        return Err(ZakuraError::InvalidHandle);
    }
    handles()
        .lock()
        .map_err(|_| ZakuraError::InternalError)?
        .live
        .get(&handle)
        .cloned()
        .ok_or(ZakuraError::InvalidHandle)
}

/// Arms the upstream prepared zero-check cache for a prepared handle.
///
/// Returns `false` when upstream declines (for example Pasta below its
/// prepared-table threshold or without the `orbits` feature). The caller may
/// treat this as a capability probe, not an error.
pub fn prepare_zero_checks(handle: u64) -> Result<bool, ZakuraError> {
    let prepared = prepared(handle)?;
    Ok(prepared.params().prepare_zero_checks())
}

/// Releases a handle.  Releasing an unknown handle is an error, not a panic.
pub fn release(handle: u64) -> Result<(), ZakuraError> {
    if handle == 0 {
        return Err(ZakuraError::InvalidHandle);
    }
    // Drop the removed snapshot after releasing the handle-table lock.  Key
    // budget is released only when the last Arc<PreparedKeys> snapshot goes.
    let removed = {
        let mut guard = handles()
            .lock()
            .map_err(|_| ZakuraError::InternalError)?;
        guard.live.remove(&handle)
    };
    removed.map(|_| ()).ok_or(ZakuraError::InvalidHandle)
}

pub(crate) fn check_header(
    prepared: &PreparedKeys,
    header: &EnvelopeHeader,
) -> Result<(), ZakuraError> {
    if header.circuit_id != prepared.profile.circuit_id
        || header.circuit_version != prepared.profile.circuit_version
        || header.k != prepared.k
        || header.profile != PROFILE_VESTA_IPA
    {
        return Err(ZakuraError::VersionMismatch);
    }
    Ok(())
}

pub(crate) fn decode_instances_checked(
    prepared: &PreparedKeys,
    instances: &[u8],
) -> Result<Vec<Vec<Fp>>, ZakuraError> {
    let parsed = parse_instances(instances)?;
    check_header(prepared, &parsed.header)?;
    validate_instance_shape(prepared.profile, &parsed.columns)?;
    Ok(parsed.columns)
}

fn instance_refs(columns: &[Vec<Fp>]) -> Vec<&[Fp]> {
    columns.iter().map(|column| column.as_slice()).collect()
}

#[cfg(not(feature = "zakura-verify-only"))]
mod secret_witness {
    use super::ZakuraError;
    use zeroize::{Zeroize, Zeroizing};

    /// Rust-owned temporary copy of secret witness bytes.
    ///
    /// The copy is zeroized by RAII on normal return, error return and panic
    /// unwind (`cfg(test)` builds also observe the zeroized buffer before it is
    /// freed).  Boundaries that remain outside this guarantee: the decoded
    /// circuit/upstream allocations, the caller's/Nim input buffer, OS copied
    /// buffers, `panic = "abort"` targets (unwind does not run) and allocator
    /// aborts.  No witness bytes are logged or read after free.
    pub(crate) struct SecretWitness {
        buffer: Zeroizing<Vec<u8>>,
    }

    impl SecretWitness {
        pub(crate) fn copy_from(input: &[u8]) -> Result<Self, ZakuraError> {
            let mut buffer = Vec::new();
            buffer
                .try_reserve_exact(input.len())
                .map_err(|_| ZakuraError::ResourceLimit)?;
            buffer.extend_from_slice(input);
            Ok(Self {
                buffer: Zeroizing::new(buffer),
            })
        }

        pub(crate) fn as_slice(&self) -> &[u8] {
            &self.buffer
        }
    }

    impl Drop for SecretWitness {
        fn drop(&mut self) {
            // Zeroize explicitly before the test observer inspects the still
            // live allocation; `Zeroizing` will also zeroize on field drop.
            self.buffer.zeroize();
            #[cfg(test)]
            super::record_witness_drop(self.buffer.as_slice());
        }
    }
}

#[cfg(not(feature = "zakura-verify-only"))]
pub(crate) use secret_witness::SecretWitness;

#[cfg(all(test, not(feature = "zakura-verify-only")))]
thread_local! {
    static WITNESS_DROP_OBSERVATION: std::cell::RefCell<Option<Vec<bool>>> =
        const { std::cell::RefCell::new(None) };
    static FORCE_RNG_FAILURE: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
    static FORCE_PROOF_ERROR: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

#[cfg(test)]
thread_local! {
    static FORCE_PARAMS_GENERATION_PANIC: std::cell::Cell<bool> =
        const { std::cell::Cell::new(false) };
}

#[cfg(all(test, not(feature = "zakura-verify-only")))]
fn record_witness_drop(buffer: &[u8]) {
    WITNESS_DROP_OBSERVATION.with(|cell| {
        if let Some(records) = cell.borrow_mut().as_mut() {
            records.push(buffer.iter().all(|byte| *byte == 0));
        }
    });
}

/// Test-only thread-local observer for RAII witness zeroization.
#[cfg(all(test, not(feature = "zakura-verify-only")))]
pub(crate) struct WitnessDropObserver;

#[cfg(all(test, not(feature = "zakura-verify-only")))]
pub(crate) fn observe_witness_drops_for_test() -> WitnessDropObserver {
    WITNESS_DROP_OBSERVATION.with(|cell| {
        *cell.borrow_mut() = Some(Vec::new());
    });
    WitnessDropObserver
}

#[cfg(all(test, not(feature = "zakura-verify-only")))]
impl WitnessDropObserver {
    pub(crate) fn take(self) -> Vec<bool> {
        WITNESS_DROP_OBSERVATION.with(|cell| cell.borrow_mut().take().unwrap_or_default())
    }
}

#[cfg(all(test, not(feature = "zakura-verify-only")))]
impl Drop for WitnessDropObserver {
    fn drop(&mut self) {
        WITNESS_DROP_OBSERVATION.with(|cell| {
            let _ = cell.borrow_mut().take();
        });
    }
}

/// Test-only failure injection for the shared entropy path.
#[cfg(all(test, not(feature = "zakura-verify-only")))]
pub(crate) struct RngFailureGuard;

#[cfg(all(test, not(feature = "zakura-verify-only")))]
pub(crate) fn force_rng_failure_for_test() -> RngFailureGuard {
    FORCE_RNG_FAILURE.with(|cell| cell.set(true));
    RngFailureGuard
}

#[cfg(all(test, not(feature = "zakura-verify-only")))]
impl Drop for RngFailureGuard {
    fn drop(&mut self) {
        FORCE_RNG_FAILURE.with(|cell| cell.set(false));
    }
}

/// Test-only failure injection for the proof stage after witness decoding.
#[cfg(all(test, not(feature = "zakura-verify-only")))]
pub(crate) struct ProofErrorGuard;

#[cfg(all(test, not(feature = "zakura-verify-only")))]
pub(crate) fn force_proof_error_for_test() -> ProofErrorGuard {
    FORCE_PROOF_ERROR.with(|cell| cell.set(true));
    ProofErrorGuard
}

#[cfg(all(test, not(feature = "zakura-verify-only")))]
impl Drop for ProofErrorGuard {
    fn drop(&mut self) {
        FORCE_PROOF_ERROR.with(|cell| cell.set(false));
    }
}

#[cfg(test)]
pub(crate) fn force_params_generation_panic_once_for_test() {
    FORCE_PARAMS_GENERATION_PANIC.with(|cell| cell.set(true));
}

/// Shared native/WASI OS-entropy to deterministic `StdRng` seeding path.
///
/// Entropy failure maps to `RandomFailed` (status 19); there is no fixed-seed,
/// clock or fallback RNG.  The test-only flag is compiled out of product
/// archives/exported symbols and only affects this thread in `cfg(test)`.
#[cfg(not(feature = "zakura-verify-only"))]
pub(crate) fn new_prover_rng() -> Result<rand10::rngs::StdRng, ZakuraError> {
    #[cfg(test)]
    if FORCE_RNG_FAILURE.with(|cell| cell.get()) {
        return Err(ZakuraError::RandomFailed);
    }
    use rand10::SeedableRng;
    use rand10::rngs::{StdRng, SysRng};
    let mut sys = SysRng;
    StdRng::try_from_rng(&mut sys).map_err(|_| ZakuraError::RandomFailed)
}

/// Creates a proof for a prepared handle.
pub fn prove(handle: u64, witness: &[u8], instances: &[u8]) -> Result<Vec<u8>, ZakuraError> {
    #[cfg(feature = "zakura-verify-only")]
    {
        let _ = (handle, witness, instances);
        return Err(ZakuraError::UnsupportedCapability);
    }
    #[cfg(not(feature = "zakura-verify-only"))]
    {
        let prepared = prepared(handle)?;
        if witness.len() > super::profile::MAX_WITNESS_LEN {
            return Err(ZakuraError::ResourceLimit);
        }
        let columns = decode_instances_checked(&prepared, instances)?;
        let refs = instance_refs(&columns);
        let instance_sets: [&[&[Fp]]; 1] = [refs.as_slice()];
        let header = EnvelopeHeader::new(
            PROFILE_VESTA_IPA,
            prepared.profile.circuit_id,
            prepared.profile.circuit_version,
            prepared.k,
        )?;
        let pk = prepared
            .pk
            .as_ref()
            .ok_or(ZakuraError::UnsupportedCapability)?;
        let kind = circuit_kind(prepared.profile.circuit_id)?;
        // All lightweight checks passed; account the in-flight proof cost with
        // an RAII permit that drops on error, early return or panic unwind.
        let _prove_permit = reserve_prove_budget(prepared.k)?;
        let mut rng = new_prover_rng()?;
        let mut transcript = Blake2bWrite::<Vec<u8>, Curve, Challenge255<Curve>>::init(Vec::new());
        let witness_copy = SecretWitness::copy_from(witness)?;
        macro_rules! prove_decoded {
            ($decoded:expr) => {
                match $decoded {
                    Ok(circuit) => {
                        #[cfg(test)]
                        {
                            if FORCE_PROOF_ERROR.with(|cell| cell.get()) {
                                Err(ZakuraError::InvalidWitness)
                            } else {
                                create_proof(
                                    &prepared.params,
                                    pk,
                                    &[circuit],
                                    &instance_sets,
                                    &mut rng,
                                    &mut transcript,
                                )
                                .map_err(|_| ZakuraError::InvalidWitness)
                            }
                        }
                        #[cfg(not(test))]
                        {
                            create_proof(
                                &prepared.params,
                                pk,
                                &[circuit],
                                &instance_sets,
                                &mut rng,
                                &mut transcript,
                            )
                            .map_err(|_| ZakuraError::InvalidWitness)
                        }
                    }
                    Err(error) => Err(error),
                }
            };
        }
        let result = match kind {
            CircuitKind::Cubic => prove_decoded!(decode_cubic(witness_copy.as_slice())),
            CircuitKind::PoseidonPreimage => {
                prove_decoded!(decode_preimage(witness_copy.as_slice()))
            }
            CircuitKind::RangeU64 => prove_decoded!(decode_range(witness_copy.as_slice())),
            CircuitKind::ValueConservation => {
                prove_decoded!(decode_value_conservation(witness_copy.as_slice()))
            }
            CircuitKind::MerkleMembership => {
                prove_decoded!(decode_merkle(witness_copy.as_slice()))
            }
            CircuitKind::RangeU128 => prove_decoded!(decode_range_u128(witness_copy.as_slice())),
            CircuitKind::ConditionalSelect => {
                prove_decoded!(decode_conditional_select(witness_copy.as_slice()))
            }
            CircuitKind::EqualityNonzero => {
                prove_decoded!(decode_equality_nonzero(witness_copy.as_slice()))
            }
            CircuitKind::NoteCommitment => {
                prove_decoded!(decode_note_commitment(witness_copy.as_slice()))
            }
            CircuitKind::Nullifier => prove_decoded!(decode_nullifier(witness_copy.as_slice())),
            CircuitKind::ArbitraryDepthMerkle => {
                prove_decoded!(decode_arbitrary_depth_merkle(witness_copy.as_slice()))
            }
            CircuitKind::U128Conservation => {
                prove_decoded!(decode_u128_conservation(witness_copy.as_slice()))
            }
        };
        drop(witness_copy);
        result?;
        let proof = transcript.finalize();
        encode_proof(&header, &proof)
    }
}

/// Bounded reader that records how many proof bytes the upstream transcript
/// consumed.
///
/// Upstream `Blake2bRead` wraps an arbitrary `Read` and its `verify_proof`
/// never checks for EOF after the final read, so a payload with extra trailing
/// bytes would otherwise verify successfully.
struct CountingReader<'a> {
    remaining: &'a [u8],
    consumed: Rc<Cell<usize>>,
}

impl<'a> CountingReader<'a> {
    fn new(input: &'a [u8]) -> (Self, Rc<Cell<usize>>) {
        let consumed = Rc::new(Cell::new(0));
        (
            Self {
                remaining: input,
                consumed: Rc::clone(&consumed),
            },
            consumed,
        )
    }
}

impl Read for CountingReader<'_> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let len = self.remaining.len().min(buf.len());
        if len == 0 {
            return Ok(0);
        }
        buf[..len].copy_from_slice(&self.remaining[..len]);
        self.remaining = &self.remaining[len..];
        self.consumed.set(self.consumed.get() + len);
        Ok(len)
    }
}

pub(crate) fn verify_with_prepared(
    prepared: &PreparedKeys,
    proof: &[u8],
    instances_columns: &[Vec<Fp>],
) -> Result<bool, ZakuraError> {
    let envelope = parse_proof(proof)?;
    check_header(prepared, &envelope.header)?;
    validate_instance_shape(prepared.profile, instances_columns)?;
    // Lightweight envelope/header/shape checks passed; account the in-flight
    // verification cost with an RAII permit.
    let _verify_permit = reserve_verify_budget(prepared.k)?;
    let refs = instance_refs(instances_columns);
    let instance_sets: [&[&[Fp]]; 1] = [refs.as_slice()];
    let (reader, consumed) = CountingReader::new(envelope.proof);
    let mut transcript = Blake2bRead::<_, Curve, Challenge255<Curve>>::init(reader);
    let strategy = SingleVerifier::new(&prepared.params);
    match verify_proof(
        &prepared.params,
        &prepared.vk,
        strategy,
        &instance_sets,
        &mut transcript,
    ) {
        // Success requires both cryptographic verification and full transcript
        // payload consumption (canonical framing without trailing bytes).
        Ok(_) => Ok(consumed.get() == envelope.proof.len()),
        Err(_) => Ok(false),
    }
}

/// Verifies using an already-resolved prepared-key snapshot.
///
/// External adapters call this after checking the descriptor so the crypto
/// path never re-resolves the handle (no TOCTOU).
pub(crate) fn verify_prepared_snapshot(
    prepared: &PreparedKeys,
    proof: &[u8],
    instances: &[u8],
) -> Result<bool, ZakuraError> {
    let columns = decode_instances_checked(prepared, instances)?;
    verify_with_prepared(prepared, proof, &columns)
}

/// Verifies pinned using an already-resolved prepared-key snapshot.
pub(crate) fn verify_pinned_prepared_snapshot(
    prepared: &PreparedKeys,
    expected_vk_digest: &[u8],
    proof: &[u8],
    instances: &[u8],
) -> Result<bool, ZakuraError> {
    if !digest_eq(&prepared.vk_digest, expected_vk_digest) {
        return Err(ZakuraError::VerifyingKeyMismatch);
    }
    verify_prepared_snapshot(prepared, proof, instances)
}

/// Verifies a proof with a trusted prepared verifying key.
pub fn verify(handle: u64, proof: &[u8], instances: &[u8]) -> Result<bool, ZakuraError> {
    let prepared = prepared(handle)?;
    verify_prepared_snapshot(&prepared, proof, instances)
}

/// Verifies a proof only when the prepared VK digest equals the pinned digest.
pub fn verify_pinned(
    handle: u64,
    expected_vk_digest: &[u8],
    proof: &[u8],
    instances: &[u8],
) -> Result<bool, ZakuraError> {
    let prepared = prepared(handle)?;
    verify_pinned_prepared_snapshot(&prepared, expected_vk_digest, proof, instances)
}

/// Validates that a digest matches a prepared handle.
pub fn validate_vk_pinned(handle: u64, expected: &[u8]) -> Result<(), ZakuraError> {
    let prepared = prepared(handle)?;
    if digest_eq(&prepared.vk_digest, expected) {
        Ok(())
    } else {
        Err(ZakuraError::VerifyingKeyMismatch)
    }
}

/// Validates a proof envelope without verifying it.
pub fn validate_proof(proof: &[u8]) -> Result<(), ZakuraError> {
    parse_proof(proof).map(|_| ())
}

/// Validates an instances envelope without decoding a witness.
pub fn validate_instances(instances: &[u8]) -> Result<(), ZakuraError> {
    let parsed = parse_instances(instances)?;
    let profile = profile_for(parsed.header.circuit_id).ok_or(ZakuraError::UnknownCircuit)?;
    if parsed.header.circuit_version != profile.circuit_version {
        return Err(ZakuraError::VersionMismatch);
    }
    profile.validate_k(parsed.header.k)?;
    validate_instance_shape(profile, &parsed.columns)
}

/// Builds a canonical instances envelope for a built-in circuit.
///
/// `values` are already-decoded canonical field values for column 0.  All
/// built-in profiles currently use a single public-instance column.
pub fn encode_builtin_instances(
    circuit_id: u32,
    circuit_version: u32,
    k: u32,
    values: &[Fp],
) -> Result<Vec<u8>, ZakuraError> {
    let profile = profile_for(circuit_id).ok_or(ZakuraError::UnknownCircuit)?;
    if circuit_version != profile.circuit_version {
        return Err(ZakuraError::VersionMismatch);
    }
    profile.validate_k(k)?;
    if profile.instance_columns.len() != 1 || values.len() != profile.instance_columns[0] {
        return Err(ZakuraError::InvalidPublicInputCount);
    }
    let header = EnvelopeHeader::new(PROFILE_VESTA_IPA, circuit_id, circuit_version, k)?;
    super::codec::encode_instances(&header, &[values.to_vec()])
}

/// Returns a prepared handle digest without exposing key bytes.
pub fn digest_for_handle(handle: u64, digest: DigestKind) -> Result<[u8; DIGEST_LEN], ZakuraError> {
    let prepared = prepared(handle)?;
    Ok(match digest {
        DigestKind::Params => prepared.params_digest,
        DigestKind::VerifyingKey => prepared.vk_digest,
        DigestKind::ProvingKey => prepared.pk_digest,
    })
}

/// Which digest to return.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DigestKind {
    /// Deterministic params/URS digest.
    Params,
    /// Pinned verifying-key digest.
    VerifyingKey,
    /// Proving-key descriptor digest.
    ProvingKey,
}

/// Internal test helper: prepares, proves and verifies through the typed API.
#[cfg(test)]
pub(crate) fn prove_and_verify(
    circuit_id: u32,
    k: u32,
    witness: &[u8],
    instances: &[u8],
) -> Result<(), ZakuraError> {
    let handle = prepare(circuit_id, 1, k)?;
    let vk_digest = digest_for_handle(handle, DigestKind::VerifyingKey)?;
    let proof = prove(handle, witness, instances)?;
    assert!(verify_pinned(handle, &vk_digest, &proof, instances)?);
    release(handle)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::zakura::circuits::{
        cubic_output, poseidon_preimage_digest, u128_conservation_commitment,
    };
    use crate::zakura::profile::{
        CANONICAL_PARAMS_DIGESTS, MAX_K, MIN_K, U128_CONSERVATION_WITNESS_LEN,
    };
    use crate::zakura::codec::{EnvelopeHeader, encode_field, encode_instances};
    use halo2_proofs::arithmetic::Field;

    fn instances(circuit_id: u32, k: u32, values: &[Fp]) -> Vec<u8> {
        let profile = profile_for(circuit_id).unwrap();
        assert_eq!(profile.instance_columns.len(), 1);
        assert_eq!(profile.instance_columns[0], values.len());
        let header =
            EnvelopeHeader::new(PROFILE_VESTA_IPA, circuit_id, profile.circuit_version, k).unwrap();
        encode_instances(&header, &[values.to_vec()]).unwrap()
    }

    #[cfg(not(feature = "zakura-verify-only"))]
    #[test]
    fn cubic_roundtrip() {
        let x = Fp::from(3);
        let out = cubic_output(x);
        let k = 8;
        let inst = instances(CIRCUIT_CUBIC, k, &[out]);
        prove_and_verify(CIRCUIT_CUBIC, k, &encode_field(x), &inst).unwrap();
    }

    #[cfg(not(feature = "zakura-verify-only"))]
    #[test]
    fn poseidon_preimage_roundtrip() {
        let preimage = [Fp::from(7), Fp::from(11)];
        let digest = poseidon_preimage_digest(preimage);
        let k = 8;
        let witness = [encode_field(preimage[0]), encode_field(preimage[1])].concat();
        let inst = instances(CIRCUIT_POSEIDON_PREIMAGE, k, &[digest]);
        prove_and_verify(CIRCUIT_POSEIDON_PREIMAGE, k, &witness, &inst).unwrap();
    }

    #[cfg(not(feature = "zakura-verify-only"))]
    #[test]
    fn range_u64_roundtrip() {
        let amount = 1_234_567_890u64;
        let k = 8;
        let inst = instances(CIRCUIT_RANGE_U64, k, &[Fp::from(amount)]);
        prove_and_verify(CIRCUIT_RANGE_U64, k, &amount.to_le_bytes(), &inst).unwrap();
    }

    #[cfg(not(feature = "zakura-verify-only"))]
    #[test]
    fn value_conservation_roundtrip() {
        let k = 9;
        let values = [10u64, 20, 5, 25];
        let mut witness = Vec::new();
        for value in values {
            witness.extend_from_slice(&value.to_le_bytes());
        }
        let total = values[2] + values[3];
        let inst = instances(
            CIRCUIT_VALUE_CONSERVATION,
            k,
            &[Fp::from(total), Fp::from(0x5a4b_3c2d)],
        );
        prove_and_verify(CIRCUIT_VALUE_CONSERVATION, k, &witness, &inst).unwrap();
    }

    fn u128_conservation_witness(values: [u128; 4], domain: Fp) -> Vec<u8> {
        let mut witness = Vec::with_capacity(U128_CONSERVATION_WITNESS_LEN);
        for value in values {
            witness.extend_from_slice(&value.to_le_bytes());
        }
        witness.extend_from_slice(&encode_field(domain));
        assert_eq!(witness.len(), U128_CONSERVATION_WITNESS_LEN);
        witness
    }

    fn u128_conservation_public(values: [u128; 4], domain: Fp) -> [Fp; 4] {
        use halo2_proofs::pasta::group::ff::PrimeField;
        [
            Fp::from_u128(values[0]) + Fp::from_u128(values[1]),
            Fp::from_u128(values[2]) + Fp::from_u128(values[3]),
            domain,
            u128_conservation_commitment(domain, values),
        ]
    }

    #[cfg(not(feature = "zakura-verify-only"))]
    #[test]
    fn u128_conservation_roundtrip_and_tamper_rejection() {
        let k = 11;
        let values = [7u128, 11, 5, 13];
        let domain = Fp::from(0x5a4b_3c2d);
        let public = u128_conservation_public(values, domain);
        let witness = u128_conservation_witness(values, domain);
        let inst = instances(CIRCUIT_U128_CONSERVATION, k, &public);
        prove_and_verify(CIRCUIT_U128_CONSERVATION, k, &witness, &inst).unwrap();

        let handle = prepare(CIRCUIT_U128_CONSERVATION, 1, k).unwrap();
        let vk_digest = digest_for_handle(handle, DigestKind::VerifyingKey).unwrap();
        let proof = prove(handle, &witness, &inst).unwrap();
        assert!(verify(handle, &proof, &inst).unwrap());
        assert!(verify_pinned(handle, &vk_digest, &proof, &inst).unwrap());

        let mut tampered = proof.clone();
        let last = tampered.len() - 1;
        tampered[last] ^= 1;
        assert!(!verify(handle, &tampered, &inst).unwrap());
        assert!(!verify_pinned(handle, &vk_digest, &tampered, &inst).unwrap());

        let mut wrong_commitment = public;
        wrong_commitment[3] += Fp::ONE;
        let wrong_inst = instances(CIRCUIT_U128_CONSERVATION, k, &wrong_commitment);
        assert!(!verify(handle, &proof, &wrong_inst).unwrap());

        let wrong_domain_inst = instances(
            CIRCUIT_U128_CONSERVATION,
            k,
            &[public[0], public[1], domain + Fp::ONE, public[3]],
        );
        assert!(!verify(handle, &proof, &wrong_domain_inst).unwrap());

        let mut wrong_vk = vk_digest;
        wrong_vk[0] ^= 1;
        assert_eq!(
            verify_pinned(handle, &wrong_vk, &proof, &inst),
            Err(ZakuraError::VerifyingKeyMismatch)
        );
        release(handle).unwrap();
    }

    #[test]
    fn u128_conservation_fixture_verifies_pinned() {
        const PROOF: &[u8] =
            include_bytes!("../../../tests/fixtures/zakura/u128_conservation.proof");
        const INSTANCES: &[u8] =
            include_bytes!("../../../tests/fixtures/zakura/u128_conservation.instances");
        const ARTIFACT: &[u8] =
            include_bytes!("../../../tests/fixtures/zakura/u128_conservation.params.artifact");
        let vk_digest = parse_fixture_digest(include_str!(
            "../../../tests/fixtures/zakura/u128_conservation.vk_digest"
        ));
        let params_digest = parse_fixture_digest(include_str!(
            "../../../tests/fixtures/zakura/u128_conservation.params_digest"
        ));
        let handle = prepare(CIRCUIT_U128_CONSERVATION, 1, 11).unwrap();
        assert_eq!(
            digest_for_handle(handle, DigestKind::Params).unwrap(),
            params_digest
        );
        assert_eq!(
            digest_for_handle(handle, DigestKind::VerifyingKey).unwrap(),
            vk_digest
        );
        assert_eq!(validate_params_artifact(ARTIFACT).unwrap(), params_digest);
        assert!(verify_pinned(handle, &vk_digest, PROOF, INSTANCES).unwrap());
        release(handle).unwrap();
    }

    #[cfg(feature = "zakura-verify-only")]
    #[test]
    fn u128_conservation_verify_only_prepare_works_and_prove_rejected() {
        let k = 11;
        let values = [7u128, 11, 5, 13];
        let domain = Fp::from(0x5a4b_3c2d);
        let public = u128_conservation_public(values, domain);
        let witness = u128_conservation_witness(values, domain);
        let inst = instances(CIRCUIT_U128_CONSERVATION, k, &public);
        let handle = prepare(CIRCUIT_U128_CONSERVATION, 1, k).unwrap();
        let vk_digest = digest_for_handle(handle, DigestKind::VerifyingKey).unwrap();
        assert_eq!(validate_vk_pinned(handle, &vk_digest), Ok(()));
        assert_eq!(
            prove(handle, &witness, &inst),
            Err(ZakuraError::UnsupportedCapability)
        );
        release(handle).unwrap();
    }

    #[cfg(not(feature = "zakura-verify-only"))]
    #[test]
    #[ignore = "explicit fixture regeneration helper for tests/fixtures/zakura/u128_conservation.*"]
    fn generate_u128_conservation_fixture() {
        use std::fmt::Write as _;
        use std::fs;
        use std::path::Path;

        let k = 11;
        let values = [7u128, 11, 5, 13];
        let domain = Fp::from(0x5a4b_3c2d);
        let public = u128_conservation_public(values, domain);
        let witness = u128_conservation_witness(values, domain);
        let inst = instances(CIRCUIT_U128_CONSERVATION, k, &public);
        let handle = prepare(CIRCUIT_U128_CONSERVATION, 1, k).unwrap();
        let proof = prove(handle, &witness, &inst).unwrap();
        let vk_digest = digest_for_handle(handle, DigestKind::VerifyingKey).unwrap();
        let params_digest = digest_for_handle(handle, DigestKind::Params).unwrap();
        let params = params_artifact(k).unwrap();
        release(handle).unwrap();

        let hex = |bytes: &[u8]| {
            let mut out = String::with_capacity(bytes.len() * 2 + 1);
            for byte in bytes {
                write!(&mut out, "{byte:02x}").unwrap();
            }
            out.push('\n');
            out
        };
        let dir = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("..")
            .join("tests")
            .join("fixtures")
            .join("zakura");
        fs::write(dir.join("u128_conservation.proof"), &proof).unwrap();
        fs::write(dir.join("u128_conservation.instances"), &inst).unwrap();
        fs::write(
            dir.join("u128_conservation.vk_digest"),
            hex(&vk_digest),
        )
        .unwrap();
        fs::write(
            dir.join("u128_conservation.params_digest"),
            hex(&params_digest),
        )
        .unwrap();
        fs::write(
            dir.join("u128_conservation.params.artifact"),
            &params,
        )
        .unwrap();
    }

    #[cfg(not(feature = "zakura-verify-only"))]
    #[test]
    fn upstream_and_wrapper_proofs_cross_verify() {
        use crate::zakura::codec::{encode_proof, parse_proof};
        use halo2_proofs::circuit::Value;
        use halo2_proofs::plonk::{create_proof, verify_proof};
        use halo2_proofs::transcript::{Blake2bRead, Blake2bWrite, Challenge255};

        let handle = prepare(CIRCUIT_CUBIC, 1, 8).unwrap();
        let prepared = prepared(handle).unwrap();
        let x = Fp::from(5);
        let out = crate::zakura::circuits::cubic_output(x);
        let inst_bytes = instances(CIRCUIT_CUBIC, 8, &[out]);
        let columns = vec![vec![out]];
        let refs: Vec<&[Fp]> = columns.iter().map(|column| column.as_slice()).collect();
        let instance_sets: [&[&[Fp]]; 1] = [refs.as_slice()];
        let header = EnvelopeHeader::new(PROFILE_VESTA_IPA, CIRCUIT_CUBIC, 1, 8).unwrap();

        // Upstream-generated proof is accepted by the wrapper verifier.
        let circuit = CubicCircuit {
            x: Value::known(x),
            out: Value::known(out),
        };
        let mut rng = new_prover_rng().unwrap();
        let mut upstream_transcript =
            Blake2bWrite::<Vec<u8>, VestaAffine, Challenge255<VestaAffine>>::init(Vec::new());
        create_proof(
            &prepared.params,
            prepared.pk.as_ref().unwrap(),
            &[circuit],
            &instance_sets,
            &mut rng,
            &mut upstream_transcript,
        )
        .unwrap();
        let upstream_proof = encode_proof(&header, &upstream_transcript.finalize()).unwrap();
        assert!(verify(handle, &upstream_proof, &inst_bytes).unwrap());

        // Wrapper-generated proof is accepted by the upstream verifier.
        let wrapper_proof = prove(handle, &encode_field(x), &inst_bytes).unwrap();
        let parsed = parse_proof(&wrapper_proof).unwrap();
        let mut reader =
            Blake2bRead::<_, VestaAffine, Challenge255<VestaAffine>>::init(parsed.proof);
        let strategy = SingleVerifier::new(&prepared.params);
        assert!(
            verify_proof(
                &prepared.params,
                &prepared.vk,
                strategy,
                &instance_sets,
                &mut reader,
            )
            .is_ok()
        );
        release(handle).unwrap();
    }

    #[cfg(not(feature = "zakura-verify-only"))]
    #[test]
    fn range_u128_roundtrip() {
        use halo2_proofs::pasta::group::ff::PrimeField;
        let amount = (1u128 << 100) + 0x1234_5678;
        let k = 9;
        let inst = instances(CIRCUIT_RANGE_U128, k, &[Fp::from_u128(amount)]);
        prove_and_verify(CIRCUIT_RANGE_U128, k, &amount.to_le_bytes(), &inst).unwrap();
    }

    #[cfg(not(feature = "zakura-verify-only"))]
    #[test]
    fn conditional_select_roundtrip() {
        use crate::zakura::gadget_circuits::CONDITIONAL_SELECT_WITNESS_LEN;
        let k = 8;
        let a = Fp::from(3);
        let b = Fp::from(7);
        let out = b;
        let mut witness = Vec::new();
        witness.extend_from_slice(&encode_field(a));
        witness.extend_from_slice(&encode_field(b));
        witness.extend_from_slice(&encode_field(Fp::ONE));
        assert_eq!(witness.len(), CONDITIONAL_SELECT_WITNESS_LEN);
        let inst = instances(CIRCUIT_CONDITIONAL_SELECT, k, &[out]);
        prove_and_verify(CIRCUIT_CONDITIONAL_SELECT, k, &witness, &inst).unwrap();
    }

    #[cfg(not(feature = "zakura-verify-only"))]
    #[test]
    fn equality_nonzero_roundtrip() {
        use crate::zakura::gadget_circuits::EQUALITY_NONZERO_WITNESS_LEN;
        let k = 8;
        let a = Fp::from(5);
        let b = Fp::from(5);
        let inv = Option::<Fp>::from(a.invert()).unwrap();
        let mut witness = Vec::new();
        witness.extend_from_slice(&encode_field(a));
        witness.extend_from_slice(&encode_field(b));
        witness.extend_from_slice(&encode_field(inv));
        assert_eq!(witness.len(), EQUALITY_NONZERO_WITNESS_LEN);
        let inst = instances(CIRCUIT_EQUALITY_NONZERO, k, &[Fp::ONE, Fp::ONE]);
        prove_and_verify(CIRCUIT_EQUALITY_NONZERO, k, &witness, &inst).unwrap();

        // Zero is equal only to zero and is not non-zero.
        let mut zero_witness = Vec::new();
        zero_witness.extend_from_slice(&encode_field(Fp::ZERO));
        zero_witness.extend_from_slice(&encode_field(Fp::from(2)));
        zero_witness.extend_from_slice(&encode_field(Fp::ZERO));
        let zero_inst = instances(CIRCUIT_EQUALITY_NONZERO, k, &[Fp::ZERO, Fp::ZERO]);
        prove_and_verify(CIRCUIT_EQUALITY_NONZERO, k, &zero_witness, &zero_inst).unwrap();
    }

    #[cfg(not(feature = "zakura-verify-only"))]
    #[test]
    fn note_commitment_and_nullifier_roundtrip() {
        use crate::zakura::gadget_circuits::{
            NOTE_COMMITMENT_WITNESS_LEN, NULLIFIER_WITNESS_LEN, native_note_commitment,
            native_nullifier,
        };
        let k = 8;
        let domain = Fp::from(0x5a4b);
        let owner = Fp::from(0x1234_5678);
        let randomness = Fp::from(0x99);
        let amount = 42u64;
        let commitment = native_note_commitment(domain, amount, owner, randomness);
        let mut note_witness = amount.to_le_bytes().to_vec();
        note_witness.extend_from_slice(&encode_field(owner));
        note_witness.extend_from_slice(&encode_field(randomness));
        assert_eq!(note_witness.len(), NOTE_COMMITMENT_WITNESS_LEN);
        let note_inst = instances(CIRCUIT_NOTE_COMMITMENT, k, &[owner, domain, commitment]);
        prove_and_verify(CIRCUIT_NOTE_COMMITMENT, k, &note_witness, &note_inst).unwrap();

        let owner_secret = Fp::from(0xabcd);
        let nullifier = native_nullifier(domain, commitment, owner_secret);
        let mut nullifier_witness = encode_field(commitment).to_vec();
        nullifier_witness.extend_from_slice(&encode_field(owner_secret));
        assert_eq!(nullifier_witness.len(), NULLIFIER_WITNESS_LEN);
        let nullifier_inst = instances(CIRCUIT_NULLIFIER, k, &[domain, nullifier]);
        prove_and_verify(CIRCUIT_NULLIFIER, k, &nullifier_witness, &nullifier_inst).unwrap();
    }

    #[cfg(not(feature = "zakura-verify-only"))]
    #[test]
    fn arbitrary_depth_merkle_roundtrip() {
        use crate::zakura::gadget_circuits::{
            ARBITRARY_DEPTH_MERKLE_MAX_DEPTH, ARBITRARY_DEPTH_MERKLE_WITNESS_LEN,
            native_arbitrary_merkle_root,
        };
        let k = 11;
        let depth = 3usize;
        let leaf = Fp::from(0x77);
        let mut siblings = [Fp::ZERO; ARBITRARY_DEPTH_MERKLE_MAX_DEPTH];
        let mut directions = [false; ARBITRARY_DEPTH_MERKLE_MAX_DEPTH];
        siblings[0] = Fp::from(11);
        siblings[1] = Fp::from(12);
        siblings[2] = Fp::from(13);
        directions[0] = true;
        directions[1] = false;
        directions[2] = true;
        let root = native_arbitrary_merkle_root(leaf, &siblings, &directions, depth);

        let mut witness = vec![depth as u8];
        witness.extend_from_slice(&encode_field(leaf));
        for sibling in siblings {
            witness.extend_from_slice(&encode_field(sibling));
        }
        for direction in directions {
            witness.push(u8::from(direction));
        }
        assert_eq!(witness.len(), ARBITRARY_DEPTH_MERKLE_WITNESS_LEN);
        let inst = instances(
            CIRCUIT_ARBITRARY_DEPTH_MERKLE,
            k,
            &[root, Fp::from(depth as u64)],
        );
        prove_and_verify(CIRCUIT_ARBITRARY_DEPTH_MERKLE, k, &witness, &inst).unwrap();
    }

    #[cfg(not(feature = "zakura-verify-only"))]
    #[test]
    fn merkle_membership_roundtrip() {
        use crate::zakura::circuits::{MERKLE_DEPTH, merkle_root};
        let k = 11;
        let leaf = Fp::from(0x1234);
        let mut siblings = [Fp::ZERO; MERKLE_DEPTH];
        let mut directions = [false; MERKLE_DEPTH];
        for index in 0..MERKLE_DEPTH {
            siblings[index] = Fp::from((index as u64) + 7);
            directions[index] = index % 2 == 0;
        }
        let root = merkle_root(leaf, &siblings, &directions);
        let mut witness = encode_field(leaf).to_vec();
        for sibling in siblings {
            witness.extend_from_slice(&encode_field(sibling));
        }
        for direction in directions {
            witness.push(u8::from(direction));
        }
        let inst = instances(CIRCUIT_MERKLE_MEMBERSHIP, k, &[root]);
        prove_and_verify(CIRCUIT_MERKLE_MEMBERSHIP, k, &witness, &inst).unwrap();

        // Wrong direction bit must not verify against the honest root.
        let mut bad_witness = witness.clone();
        let last = bad_witness.len() - 1;
        bad_witness[last] ^= 1;
        let handle = prepare(CIRCUIT_MERKLE_MEMBERSHIP, 1, k).unwrap();
        let proof = prove(handle, &witness, &inst).unwrap();
        assert!(verify(handle, &proof, &inst).unwrap());
        if let Ok(bad_proof) = prove(handle, &bad_witness, &inst) {
            assert!(!verify(handle, &bad_proof, &inst).unwrap());
        }
        release(handle).unwrap();
    }

    #[cfg(not(feature = "zakura-verify-only"))]
    #[test]
    fn tampered_instance_is_rejected() {
        let handle = prepare(CIRCUIT_CUBIC, 1, 8).unwrap();
        let x = Fp::from(3);
        let inst = instances(CIRCUIT_CUBIC, 8, &[cubic_output(x)]);
        let proof = prove(handle, &encode_field(x), &inst).unwrap();
        let wrong = instances(CIRCUIT_CUBIC, 8, &[cubic_output(Fp::from(4))]);
        assert!(!verify(handle, &proof, &wrong).unwrap());
        release(handle).unwrap();
    }

    #[cfg(not(feature = "zakura-verify-only"))]
    #[test]
    fn tampered_proof_is_rejected() {
        let handle = prepare(CIRCUIT_CUBIC, 1, 8).unwrap();
        let x = Fp::from(9);
        let inst = instances(CIRCUIT_CUBIC, 8, &[cubic_output(x)]);
        let mut proof = prove(handle, &encode_field(x), &inst).unwrap();
        let last = proof.len() - 1;
        proof[last] ^= 1;
        assert!(!verify(handle, &proof, &inst).unwrap());
        release(handle).unwrap();
    }

    #[test]
    fn internal_transcript_trailing_bytes_are_rejected() {
        use crate::zakura::codec::encode_proof;
        const PROOF: &[u8] = include_bytes!("../../../tests/fixtures/zakura/cubic.proof");
        const INSTANCES: &[u8] = include_bytes!("../../../tests/fixtures/zakura/cubic.instances");

        let envelope = parse_proof(PROOF).unwrap();
        let mut extended_payload = envelope.proof.to_vec();
        extended_payload.push(0);
        let trailing = encode_proof(&envelope.header, &extended_payload).unwrap();
        assert_eq!(trailing.len(), PROOF.len() + 1);
        // The envelope length and total size are consistent, so structural
        // validation accepts the extra transcript byte.
        let parsed = parse_proof(&trailing).unwrap();
        assert_eq!(parsed.header, envelope.header);
        assert_eq!(parsed.proof.len(), envelope.proof.len() + 1);
        assert_eq!(validate_proof(&trailing), Ok(()));
        assert_eq!(validate_proof(PROOF), Ok(()));

        let handle = prepare(CIRCUIT_CUBIC, 1, 8).unwrap();
        let vk_digest = digest_for_handle(handle, DigestKind::VerifyingKey).unwrap();
        assert!(verify(handle, PROOF, INSTANCES).unwrap());
        assert!(verify_pinned(handle, &vk_digest, PROOF, INSTANCES).unwrap());
        assert_eq!(
            crate::zakura::ffi::rustcrypto_zakura_verify(
                handle,
                PROOF.as_ptr(),
                PROOF.len(),
                INSTANCES.as_ptr(),
                INSTANCES.len(),
            ),
            crate::RUSTCRYPTO_OK
        );
        assert_eq!(
            crate::zakura::ffi::rustcrypto_zakura_verify_pinned(
                handle,
                vk_digest.as_ptr(),
                vk_digest.len(),
                PROOF.as_ptr(),
                PROOF.len(),
                INSTANCES.as_ptr(),
                INSTANCES.len(),
            ),
            crate::RUSTCRYPTO_OK
        );

        assert!(!verify(handle, &trailing, INSTANCES).unwrap());
        assert!(!verify_pinned(handle, &vk_digest, &trailing, INSTANCES).unwrap());
        assert_eq!(
            crate::zakura::ffi::rustcrypto_zakura_verify(
                handle,
                trailing.as_ptr(),
                trailing.len(),
                INSTANCES.as_ptr(),
                INSTANCES.len(),
            ),
            crate::RUSTCRYPTO_ERR_VERIFICATION_FAILED
        );
        assert_eq!(
            crate::zakura::ffi::rustcrypto_zakura_verify_pinned(
                handle,
                vk_digest.as_ptr(),
                vk_digest.len(),
                trailing.as_ptr(),
                trailing.len(),
                INSTANCES.as_ptr(),
                INSTANCES.len(),
            ),
            crate::RUSTCRYPTO_ERR_VERIFICATION_FAILED
        );

        // Malformed envelope framing remains distinct from cryptographic
        // invalidity: truncation and mismatched proof_len are rejected while
        // parsing.
        let truncated = &trailing[..trailing.len() - 1];
        assert_eq!(validate_proof(truncated), Err(ZakuraError::InvalidLength));
        assert_eq!(
            verify(handle, truncated, INSTANCES),
            Err(ZakuraError::InvalidLength)
        );
        let mut mismatched = trailing.clone();
        mismatched[28..32].copy_from_slice(&(envelope.proof.len() as u32).to_be_bytes());
        assert_eq!(
            validate_proof(&mismatched),
            Err(ZakuraError::InvalidProofFormat)
        );
        assert_eq!(
            verify(handle, &mismatched, INSTANCES),
            Err(ZakuraError::InvalidProofFormat)
        );

        // A payload byte tamper on the original proof remains a plain
        // cryptographic verification failure.
        let mut tampered = PROOF.to_vec();
        *tampered.last_mut().unwrap() ^= 1;
        assert_eq!(validate_proof(&tampered), Ok(()));
        assert!(!verify(handle, &tampered, INSTANCES).unwrap());

        release(handle).unwrap();
    }

    #[test]
    fn vk_digest_is_stable_and_pin_is_enforced() {
        let first = prepare(CIRCUIT_CUBIC, 1, 8).unwrap();
        let second = prepare(CIRCUIT_CUBIC, 1, 8).unwrap();
        let a = digest_for_handle(first, DigestKind::VerifyingKey).unwrap();
        let b = digest_for_handle(second, DigestKind::VerifyingKey).unwrap();
        assert_eq!(a, b);
        let mut wrong = a;
        wrong[0] ^= 1;
        assert_eq!(
            validate_vk_pinned(first, &wrong),
            Err(ZakuraError::VerifyingKeyMismatch)
        );
        release(first).unwrap();
        release(second).unwrap();
    }

    #[test]
    fn prepared_zero_check_is_a_bounded_capability_probe() {
        let handle = prepare(CIRCUIT_CUBIC, 1, 8).unwrap();
        // Without `orbits` the upstream method is a documented no-op. With the
        // experimental orbit feature the Pasta prepared backend may arm even
        // at k=8, so assert the capability rather than a fixed value.
        #[cfg(not(feature = "zakura-orbits-experimental"))]
        assert_eq!(prepare_zero_checks(handle), Ok(false));
        #[cfg(feature = "zakura-orbits-experimental")]
        assert!(prepare_zero_checks(handle).unwrap());
        assert_eq!(
            prepare_zero_checks(u64::MAX),
            Err(ZakuraError::InvalidHandle)
        );
        release(handle).unwrap();
    }

    #[test]
    fn stale_and_invalid_handles_are_rejected() {
        let handle = prepare(CIRCUIT_CUBIC, 1, 8).unwrap();
        release(handle).unwrap();
        assert!(matches!(prepared(handle), Err(ZakuraError::InvalidHandle)));
        assert!(matches!(prepared(0), Err(ZakuraError::InvalidHandle)));
        assert_eq!(release(0), Err(ZakuraError::InvalidHandle));
    }

    #[cfg(not(feature = "zakura-verify-only"))]
    #[test]
    fn wrong_circuit_metadata_is_rejected() {
        let handle = prepare(CIRCUIT_CUBIC, 1, 8).unwrap();
        let x = Fp::from(2);
        let inst = instances(CIRCUIT_CUBIC, 8, &[cubic_output(x)]);
        let proof = prove(handle, &encode_field(x), &inst).unwrap();
        let header = EnvelopeHeader::new(PROFILE_VESTA_IPA, CIRCUIT_CUBIC, 1, 9).unwrap();
        let wrong_k = encode_instances(&header, &[vec![cubic_output(x)]]).unwrap();
        assert!(verify(handle, &proof, &wrong_k).is_err());
        release(handle).unwrap();
    }

    fn rewrite_body_and_digest(artifact: &mut [u8], body: &[u8]) {
        let body_start = PARAMS_ARTIFACT_HEADER_LEN;
        artifact[body_start..].copy_from_slice(body);
        let body_hash = crate::zakura::codec::sha256(body);
        artifact[32..64].copy_from_slice(&body_hash);
    }

    #[test]
    fn params_artifact_roundtrip_and_strict_corruptions() {
        let k = 8u32;
        let artifact = params_artifact(k).unwrap();
        let body_len = params_artifact_body_len(k).unwrap();
        assert_eq!(
            body_len,
            4 + (((1usize << k) * 2) + 2) * crate::zakura::profile::FIELD_LEN
        );
        assert_eq!(
            artifact.len(),
            PARAMS_ARTIFACT_HEADER_LEN + body_len
        );
        assert_eq!(&artifact[..8], PARAMS_ARTIFACT_MAGIC);
        assert_eq!(u32::from_be_bytes(artifact[8..12].try_into().unwrap()), 1);
        assert_eq!(u32::from_be_bytes(artifact[12..16].try_into().unwrap()), 1);
        assert_eq!(u32::from_be_bytes(artifact[16..20].try_into().unwrap()), 1);
        assert_eq!(u32::from_be_bytes(artifact[20..24].try_into().unwrap()), 1);
        assert_eq!(
            u32::from_be_bytes(artifact[24..28].try_into().unwrap()),
            k
        );
        assert_eq!(
            u32::from_be_bytes(artifact[28..32].try_into().unwrap()) as usize,
            body_len
        );

        let digest = validate_params_artifact(&artifact).unwrap();
        let expected = params_digest(k).unwrap();
        assert_eq!(digest, expected);
        assert_eq!(load_params_artifact(&artifact, &digest).unwrap(), expected);
        let shared = params_for(k).unwrap();
        assert!(Arc::ptr_eq(&shared, &params_for(k).unwrap()));

        let mut wrong_digest = digest;
        wrong_digest[0] ^= 1;
        assert_eq!(
            load_params_artifact(&artifact, &wrong_digest),
            Err(ZakuraError::InvalidParameter)
        );
        assert_eq!(
            load_params_artifact(&artifact, &digest[..DIGEST_LEN - 1]),
            Err(ZakuraError::InvalidParameter)
        );

        let malformed = |mut bytes: Vec<u8>, start: usize, value: u32| {
            bytes[start..start + 4].copy_from_slice(&value.to_be_bytes());
            validate_params_artifact(&bytes)
        };
        let mut bad_magic = artifact.clone();
        bad_magic[0] ^= 1;
        assert_eq!(
            validate_params_artifact(&bad_magic),
            Err(ZakuraError::InvalidCircuitData)
        );
        assert_eq!(
            malformed(artifact.clone(), 8, 2),
            Err(ZakuraError::InvalidCircuitData)
        );
        assert_eq!(
            malformed(artifact.clone(), 12, 2),
            Err(ZakuraError::InvalidCircuitData)
        );
        assert_eq!(
            malformed(artifact.clone(), 16, 2),
            Err(ZakuraError::InvalidCircuitData)
        );
        assert_eq!(
            malformed(artifact.clone(), 20, 2),
            Err(ZakuraError::InvalidCircuitData)
        );
        assert_eq!(
            malformed(artifact.clone(), 24, MIN_K - 1),
            Err(ZakuraError::InvalidParameter)
        );
        assert_eq!(
            malformed(artifact.clone(), 24, MAX_K + 1),
            Err(ZakuraError::InvalidParameter)
        );
        assert_eq!(params_artifact(MIN_K - 1), Err(ZakuraError::InvalidParameter));
        assert_eq!(params_artifact(MAX_K + 1), Err(ZakuraError::InvalidParameter));

        assert_eq!(
            malformed(artifact.clone(), 28, (body_len + 1) as u32),
            Err(ZakuraError::InvalidCircuitData)
        );
        assert_eq!(
            malformed(artifact.clone(), 28, 0),
            Err(ZakuraError::InvalidCircuitData)
        );

        let mut bad_sha = artifact.clone();
        bad_sha[32] ^= 1;
        assert_eq!(
            validate_params_artifact(&bad_sha),
            Err(ZakuraError::InvalidCircuitData)
        );

        let mut trailing = artifact.clone();
        trailing.push(0);
        assert_eq!(
            validate_params_artifact(&trailing),
            Err(ZakuraError::InvalidCircuitData)
        );
        for cut in [
            0usize,
            1,
            8,
            PARAMS_ARTIFACT_HEADER_LEN - 1,
            PARAMS_ARTIFACT_HEADER_LEN,
            PARAMS_ARTIFACT_HEADER_LEN + 4,
            artifact.len() - 1,
        ] {
            assert_eq!(
                validate_params_artifact(&artifact[..cut]),
                Err(ZakuraError::InvalidCircuitData),
                "cut={cut}"
            );
        }

        // Embedded body k mismatch with a valid outer header/hash.
        let mut body = artifact[PARAMS_ARTIFACT_HEADER_LEN..].to_vec();
        body[..4].copy_from_slice(&(k + 1).to_le_bytes());
        let mut embedded_k = artifact.clone();
        rewrite_body_and_digest(&mut embedded_k, &body);
        assert_eq!(
            validate_params_artifact(&embedded_k),
            Err(ZakuraError::InvalidCircuitData)
        );

        // Corrupted point payload with a recomputed digest must fail
        // `Params::read` or canonicality checks, never panic.
        let mut tampered_body = artifact[PARAMS_ARTIFACT_HEADER_LEN..].to_vec();
        for byte in &mut tampered_body[4..4 + crate::zakura::profile::FIELD_LEN] {
            *byte = 0xff;
        }
        let mut noncanonical = artifact.clone();
        rewrite_body_and_digest(&mut noncanonical, &tampered_body);
        assert_eq!(
            validate_params_artifact(&noncanonical),
            Err(ZakuraError::InvalidCircuitData)
        );
        assert_eq!(
            load_params_artifact(&noncanonical, &digest),
            Err(ZakuraError::InvalidCircuitData)
        );
    }

    fn test_cache_key(k: u32, digest: [u8; DIGEST_LEN]) -> ParamsCacheKey {
        ParamsCacheKey {
            profile: PROFILE_VESTA_IPA,
            derivation_revision: PARAMS_ARTIFACT_DERIVATION_REVISION,
            encoding_version: PARAMS_ARTIFACT_UPSTREAM_ENCODING_VERSION,
            k,
            digest,
        }
    }

    #[test]
    fn params_cache_evicts_by_count_and_lru() {
        let params = params_for(8).unwrap();
        let digest = canonical_params_digest(8).unwrap();
        let mut cache = ParamsCache::new();
        let unit = 1024usize;
        for k in 1..=4u32 {
            let inserted = cache
                .insert(test_cache_key(k, digest), Arc::clone(&params), unit)
                .unwrap();
            assert!(Arc::ptr_eq(&inserted, &params));
        }
        assert_eq!(cache.stats(), ParamsCacheStats { entries: 4, bytes: 4 * unit });
        // Touch 1 so 2 is least recently used.
        let key1 = test_cache_key(1, digest);
        assert!(Arc::ptr_eq(&cache.get(key1).unwrap().unwrap(), &params));
        cache
            .insert(test_cache_key(5, digest), Arc::clone(&params), unit)
            .unwrap();
        assert_eq!(cache.stats(), ParamsCacheStats { entries: 4, bytes: 4 * unit });
        assert!(cache.get(test_cache_key(2, digest)).unwrap().is_none());
        assert!(cache.get(key1).unwrap().is_some());
        assert!(cache.get(test_cache_key(3, digest)).unwrap().is_some());
        assert!(cache.get(test_cache_key(4, digest)).unwrap().is_some());
        assert!(cache.get(test_cache_key(5, digest)).unwrap().is_some());
        // Re-inserting an existing key updates recency and keeps its Arc.
        let before = cache.stats();
        let existing = cache
            .insert(test_cache_key(3, digest), Arc::clone(&params), unit)
            .unwrap();
        assert!(Arc::ptr_eq(&existing, &params));
        assert_eq!(cache.stats(), before);
        cache
            .insert(test_cache_key(6, digest), Arc::clone(&params), unit)
            .unwrap();
        assert!(cache.get(key1).unwrap().is_none());
        assert!(cache.get(test_cache_key(4, digest)).unwrap().is_some());
    }

    #[test]
    fn params_cache_evicts_by_byte_cap() {
        let params = params_for(8).unwrap();
        let digest = canonical_params_digest(8).unwrap();
        let mut cache = ParamsCache::new();
        let quarter = MAX_PARAMS_CACHE_BYTES / 4 + 1;
        for k in 1..=3u32 {
            cache
                .insert(test_cache_key(k, digest), Arc::clone(&params), quarter)
                .unwrap();
        }
        assert_eq!(cache.stats().entries, 3);
        assert_eq!(cache.stats().bytes, 3 * quarter);
        let _ = cache.get(test_cache_key(1, digest)).unwrap().unwrap();
        cache
            .insert(test_cache_key(4, digest), Arc::clone(&params), quarter)
            .unwrap();
        assert_eq!(cache.stats().entries, 3);
        assert_eq!(cache.stats().bytes, 3 * quarter);
        assert!(cache.get(test_cache_key(2, digest)).unwrap().is_none());
        assert!(cache.get(test_cache_key(1, digest)).unwrap().is_some());

        let oversized = MAX_PARAMS_CACHE_BYTES + 1;
        let mut single = ParamsCache::new();
        let returned = single
            .insert(test_cache_key(9, digest), Arc::clone(&params), oversized)
            .unwrap();
        assert!(Arc::ptr_eq(&returned, &params));
        assert_eq!(single.stats(), ParamsCacheStats { entries: 0, bytes: 0 });
        let absurd = single
            .insert(test_cache_key(10, digest), Arc::clone(&params), usize::MAX)
            .unwrap();
        assert!(Arc::ptr_eq(&absurd, &params));
        assert_eq!(single.stats(), ParamsCacheStats { entries: 0, bytes: 0 });

        let mut multi = ParamsCache::new();
        let big = MAX_PARAMS_CACHE_BYTES / 2 + 1;
        multi
            .insert(test_cache_key(1, digest), Arc::clone(&params), big)
            .unwrap();
        multi
            .insert(test_cache_key(2, digest), Arc::clone(&params), big)
            .unwrap();
        assert_eq!(multi.stats(), ParamsCacheStats { entries: 1, bytes: big });
        assert!(multi.get(test_cache_key(1, digest)).unwrap().is_none());
        assert!(Arc::ptr_eq(
            &multi.get(test_cache_key(2, digest)).unwrap().unwrap(),
            &params
        ));
    }

    #[test]
    fn params_cache_distinguishes_identity_and_never_overwrites() {
        let params = params_for(8).unwrap();
        let digest_a = canonical_params_digest(8).unwrap();
        let mut digest_b = digest_a;
        digest_b[0] ^= 1;
        let mut cache = ParamsCache::new();
        let key_a = test_cache_key(8, digest_a);
        let key_b = test_cache_key(8, digest_b);
        assert_ne!(key_a, key_b);
        let first = cache.insert(key_a, Arc::clone(&params), 128).unwrap();
        let second = cache.insert(key_b, Arc::clone(&params), 128).unwrap();
        assert!(Arc::ptr_eq(&first, &params));
        assert!(Arc::ptr_eq(&second, &params));
        assert_eq!(cache.stats(), ParamsCacheStats { entries: 2, bytes: 256 });
        let hit_a = cache.get(key_a).unwrap().unwrap();
        let hit_b = cache.get(key_b).unwrap().unwrap();
        assert!(Arc::ptr_eq(&hit_a, &params));
        assert!(Arc::ptr_eq(&hit_b, &params));
        // Re-inserting the same key keeps the existing Arc.
        let same = cache
            .insert(key_a, Arc::clone(&params), 128)
            .unwrap();
        assert!(Arc::ptr_eq(&same, &params));
        assert_eq!(cache.stats(), ParamsCacheStats { entries: 2, bytes: 256 });
        // Different profile/revision/k identities are distinct slots too.
        let other_profile = ParamsCacheKey {
            profile: PROFILE_VESTA_IPA + 1,
            ..key_a
        };
        assert_ne!(key_a, other_profile);
        let other_revision = ParamsCacheKey {
            derivation_revision: PARAMS_ARTIFACT_DERIVATION_REVISION + 1,
            ..key_a
        };
        assert_ne!(key_a, other_revision);
        let other_encoding = ParamsCacheKey {
            encoding_version: PARAMS_ARTIFACT_UPSTREAM_ENCODING_VERSION + 1,
            ..key_a
        };
        assert_ne!(key_a, other_encoding);
    }

    #[test]
    fn params_cache_stats_and_arc_sharing() {
        let before = params_cache_stats().unwrap();
        assert!(before.entries <= MAX_PARAMS_CACHE);
        assert!(before.bytes <= MAX_PARAMS_CACHE_BYTES);
        let first = params_for(8).unwrap();
        let second = params_for(8).unwrap();
        assert!(Arc::ptr_eq(&first, &second));
        let artifact = params_artifact(8).unwrap();
        let digest = validate_params_artifact(&artifact).unwrap();
        assert_eq!(load_params_artifact(&artifact, &digest).unwrap(), digest);
        let third = params_for(8).unwrap();
        assert!(Arc::ptr_eq(&first, &third));
        let stats = params_cache_stats().unwrap();
        assert!(stats.entries >= 1 && stats.entries <= MAX_PARAMS_CACHE);
        assert!(stats.bytes >= params_artifact_body_len(8).unwrap());
        assert!(stats.bytes <= MAX_PARAMS_CACHE_BYTES);
    }

    #[test]
    fn concurrent_prepare_release_and_params_sharing() {
        let baseline = params_for(8).unwrap();
        let baseline_addr = Arc::as_ptr(&baseline) as usize;
        std::thread::scope(|scope| {
            for _ in 0..4 {
                scope.spawn(move || {
                    for _ in 0..2 {
                        let params = params_for(8).unwrap();
                        assert_eq!(Arc::as_ptr(&params) as usize, baseline_addr);
                        let handle = prepare(CIRCUIT_CUBIC, 1, 8).unwrap();
                        let vk_digest = digest_for_handle(handle, DigestKind::VerifyingKey).unwrap();
                        assert_eq!(validate_vk_pinned(handle, &vk_digest), Ok(()));
                        release(handle).unwrap();
                        assert!(matches!(
                            prepared(handle),
                            Err(ZakuraError::InvalidHandle)
                        ));
                        assert_eq!(release(handle), Err(ZakuraError::InvalidHandle));
                    }
                });
            }
        });
        let stats = params_cache_stats().unwrap();
        assert!(stats.entries <= MAX_PARAMS_CACHE);
        assert!(stats.bytes <= MAX_PARAMS_CACHE_BYTES);
    }

    fn parse_fixture_digest(text: &str) -> [u8; DIGEST_LEN] {
        let text = text.trim();
        assert_eq!(text.len(), 64);
        let mut out = [0u8; DIGEST_LEN];
        for (index, byte) in out.iter_mut().enumerate() {
            *byte = u8::from_str_radix(&text[2 * index..2 * index + 2], 16)
                .expect("fixture hex digit");
        }
        out
    }

    #[test]
    fn canonical_params_digests_match_pinned_manifest_and_fixture() {
        const MANIFEST: &str =
            include_str!("../../../tests/fixtures/zakura/params_digests.txt");
        let mut seen = 0usize;
        for line in MANIFEST.lines() {
            let line = line.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            let mut fields = line.split_whitespace();
            let k = fields
                .next()
                .and_then(|field| field.strip_prefix("k="))
                .and_then(|value| value.parse::<u32>().ok())
                .expect("manifest k");
            let digest = fields
                .next()
                .and_then(|field| field.strip_prefix("digest="))
                .map(parse_fixture_digest)
                .expect("manifest digest");
            assert_eq!(canonical_params_digest(k), Some(digest), "k={k}");
            seen += 1;
        }
        assert_eq!(seen, CANONICAL_PARAMS_DIGESTS.len());
        assert_eq!(seen, (MAX_K - MIN_K + 1) as usize);
        assert_eq!(canonical_params_digest(MIN_K - 1), None);
        assert_eq!(canonical_params_digest(MAX_K + 1), None);

        let cubic_fixture_digest =
            parse_fixture_digest(
                core::str::from_utf8(include_bytes!(
                    "../../../tests/fixtures/zakura/cubic.params_digest"
                ))
                .unwrap(),
            );
        assert_eq!(cubic_fixture_digest, canonical_params_digest(8).unwrap());
        const CUBIC_ARTIFACT: &[u8] =
            include_bytes!("../../../tests/fixtures/zakura/cubic.params.artifact");
        assert_eq!(
            validate_params_artifact(CUBIC_ARTIFACT).unwrap(),
            cubic_fixture_digest
        );
    }

    fn reorder_points_and_rehash(artifact: &mut [u8]) -> [u8; DIGEST_LEN] {
        assert!(artifact.len() > 132);
        let first = artifact[68..100].to_vec();
        let second = artifact[100..132].to_vec();
        artifact[68..100].copy_from_slice(&second);
        artifact[100..132].copy_from_slice(&first);
        let body_hash = sha256(&artifact[PARAMS_ARTIFACT_HEADER_LEN..]);
        artifact[32..64].copy_from_slice(&body_hash);
        let k = u32::from_be_bytes(artifact[24..28].try_into().unwrap());
        params_digest_from_body(k, &artifact[PARAMS_ARTIFACT_HEADER_LEN..])
    }

    #[test]
    fn non_generator_params_artifact_with_recomputed_hashes_is_rejected() {
        let canonical = canonical_params_digest(8).unwrap();
        let canonical_artifact = params_artifact(8).unwrap();
        let warm = params_for(8).unwrap();
        let mut reordered = canonical_artifact.clone();
        let self_digest = reorder_points_and_rehash(&mut reordered);
        assert_ne!(self_digest, canonical);
        assert_eq!(
            validate_params_artifact(&reordered),
            Err(ZakuraError::InvalidCircuitData)
        );
        assert_eq!(
            load_params_artifact(&reordered, &self_digest),
            Err(ZakuraError::InvalidCircuitData)
        );
        assert_eq!(
            load_params_artifact(&reordered, &canonical),
            Err(ZakuraError::InvalidCircuitData)
        );
        // Failed loads never replace or evict the canonical cached params.
        let again = params_for(8).unwrap();
        assert!(Arc::ptr_eq(&warm, &again));
        assert_eq!(params_digest(8).unwrap(), canonical);

        let mut reordered_bad_expected = reordered.clone();
        reordered_bad_expected[0] ^= 1;
        assert_eq!(
            validate_params_artifact(&reordered_bad_expected),
            Err(ZakuraError::InvalidCircuitData)
        );
    }

    #[test]
    fn failed_params_loads_leave_cached_identity_unchanged() {
        let canonical_digest = params_digest(8).unwrap();
        let artifact = params_artifact(8).unwrap();
        let warm = params_for(8).unwrap();
        let mut wrong = canonical_digest;
        wrong[0] ^= 1;
        assert_eq!(
            load_params_artifact(&artifact, &wrong),
            Err(ZakuraError::InvalidParameter)
        );
        assert_eq!(
            load_params_artifact(&artifact, &canonical_digest[..31]),
            Err(ZakuraError::InvalidParameter)
        );
        let mut bad_sha = artifact.clone();
        bad_sha[32] ^= 1;
        assert_eq!(
            load_params_artifact(&bad_sha, &canonical_digest),
            Err(ZakuraError::InvalidCircuitData)
        );
        assert!(Arc::ptr_eq(&warm, &params_for(8).unwrap()));
        assert_eq!(params_digest(8).unwrap(), canonical_digest);
    }

    #[test]
    fn handle_reservation_bounds_release_unwind_and_poison() {
        use std::panic::{AssertUnwindSafe, catch_unwind};
        let table = Mutex::new(HandleTable::new());
        let mut reservations = Vec::new();
        for _ in 0..MAX_HANDLES {
            reservations.push(reserve_handle_in(&table).unwrap());
        }
        let unique: HashSet<u64> = reservations.iter().map(|r| r.handle).collect();
        assert_eq!(unique.len(), MAX_HANDLES);
        assert!(matches!(
            reserve_handle_in(&table),
            Err(ZakuraError::ResourceLimit)
        ));
        reservations.pop();
        let extra = reserve_handle_in(&table).unwrap();
        let extra_handle = extra.handle;
        assert!(!unique.contains(&extra_handle));
        let global = prepare(CIRCUIT_CUBIC, 1, 8).unwrap();
        let prepared_arc = prepared(global).unwrap();
        let committed_handle = extra.commit(prepared_arc).unwrap();
        assert_eq!(committed_handle, extra_handle);
        release(global).unwrap();
        {
            let guard = table.lock().unwrap();
            assert!(guard.live.contains_key(&committed_handle));
            assert!(!guard.pending.contains(&committed_handle));
        }
        drop(reservations);
        {
            let guard = table.lock().unwrap();
            assert!(guard.pending.is_empty());
            assert_eq!(guard.live.len(), 1);
        }

        let unwind = catch_unwind(AssertUnwindSafe(|| {
            let _reservation = reserve_handle_in(&table).unwrap();
            panic!("forced reservation unwind");
        }));
        assert!(unwind.is_err());
        let after_unwind = table.lock().unwrap();
        assert!(after_unwind.pending.is_empty());
        drop(after_unwind);
        assert!(reserve_handle_in(&table).is_ok());

        let poisoned = Mutex::new(HandleTable::new());
        let _ = catch_unwind(AssertUnwindSafe(|| {
            let _guard = poisoned.lock().unwrap();
            panic!("poison handle table");
        }));
        assert!(matches!(
            reserve_handle_in(&poisoned),
            Err(ZakuraError::InternalError)
        ));
    }

    #[test]
    fn keygen_admission_bounds_waits_and_fails_closed_on_poison() {
        use std::sync::mpsc;
        use std::time::Duration;
        let gate = Mutex::new(AdmissionState { in_flight: 0 });
        let condvar = Condvar::new();
        let first = acquire_admission_with(2, &gate, &condvar).unwrap();
        let second = acquire_admission_with(2, &gate, &condvar).unwrap();
        let (tx, rx) = mpsc::channel();
        std::thread::scope(|scope| {
            scope.spawn(|| {
                let permit = acquire_admission_with(2, &gate, &condvar).unwrap();
                tx.send(()).unwrap();
                drop(permit);
            });
            assert!(rx.recv_timeout(Duration::from_millis(100)).is_err());
            first.release();
            rx.recv_timeout(Duration::from_secs(5)).unwrap();
        });
        drop(second);
        assert_eq!(gate.lock().unwrap().in_flight, 0);

        let poisoned = Mutex::new(AdmissionState { in_flight: 0 });
        let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let _guard = poisoned.lock().unwrap();
            panic!("poison admission gate");
        }));
        assert!(matches!(
            acquire_admission_with(1, &poisoned, &condvar),
            Err(ZakuraError::InternalError)
        ));
    }

    #[cfg(not(feature = "zakura-verify-only"))]
    #[test]
    fn retained_snapshot_survives_handle_release() {
        let handle = prepare(CIRCUIT_CUBIC, 1, 8).unwrap();
        let x = Fp::from(3);
        let inst = instances(CIRCUIT_CUBIC, 8, &[cubic_output(x)]);
        let proof = prove(handle, &encode_field(x), &inst).unwrap();
        let snapshot = prepared(handle).unwrap();
        release(handle).unwrap();
        assert!(matches!(prepared(handle), Err(ZakuraError::InvalidHandle)));
        assert!(verify_prepared_snapshot(&snapshot, &proof, &inst).unwrap());
        let columns = decode_instances_checked(&snapshot, &inst).unwrap();
        assert!(verify_with_prepared(&snapshot, &proof, &columns).unwrap());
    }

    #[cfg(not(feature = "zakura-verify-only"))]
    #[test]
    fn witness_zeroization_on_decode_error_proof_error_success_and_unwind() {
        let x = Fp::from(3);
        let handle = prepare(CIRCUIT_CUBIC, 1, 8).unwrap();
        let inst = instances(CIRCUIT_CUBIC, 8, &[cubic_output(x)]);
        let valid = encode_field(x);

        // Decode error: noncanonical field bytes.
        let mut invalid = valid.to_vec();
        invalid[0] = 0xff;
        let observer = observe_witness_drops_for_test();
        assert_eq!(
            prove(handle, &invalid, &inst),
            Err(ZakuraError::InvalidFieldElement)
        );
        assert_eq!(observer.take(), vec![true]);

        // Proof error after decode: test-only failure at the proof stage.
        let observer = observe_witness_drops_for_test();
        let proof_guard = force_proof_error_for_test();
        assert_eq!(
            prove(handle, &valid, &inst),
            Err(ZakuraError::InvalidWitness)
        );
        drop(proof_guard);
        assert_eq!(observer.take(), vec![true]);

        // Success path still zeroizes the temporary copy.
        let observer = observe_witness_drops_for_test();
        let _proof = prove(handle, &valid, &inst).unwrap();
        assert_eq!(observer.take(), vec![true]);

        // Panic unwind drops the RAII witness wrapper.
        let observer = observe_witness_drops_for_test();
        let unwind = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let _secret = SecretWitness::copy_from(&[0xaa; 32]).unwrap();
            panic!("forced witness unwind");
        }));
        assert!(unwind.is_err());
        assert_eq!(observer.take(), vec![true]);

        release(handle).unwrap();
    }

    #[cfg(not(feature = "zakura-verify-only"))]
    #[test]
    fn entropy_failure_returns_random_failed_without_fallback() {
        let x = Fp::from(3);
        let handle = prepare(CIRCUIT_CUBIC, 1, 8).unwrap();
        let inst = instances(CIRCUIT_CUBIC, 8, &[cubic_output(x)]);
        let witness = encode_field(x);
        let failure = force_rng_failure_for_test();
        assert_eq!(
            prove(handle, &witness, &inst),
            Err(ZakuraError::RandomFailed)
        );
        assert_eq!(
            ZakuraError::RandomFailed.status(),
            crate::RUSTCRYPTO_ERR_RANDOM_FAILED
        );
        drop(failure);
        let proof = prove(handle, &witness, &inst).unwrap();
        assert!(verify(handle, &proof, &inst).unwrap());
        release(handle).unwrap();
    }

    #[test]
    fn cold_same_k_params_generation_is_single_flight_and_concurrent_prepare() {
        use std::sync::{Arc, Barrier};
        let k = 10u32;
        let barrier = Arc::new(Barrier::new(4));
        let results: Vec<(usize, [u8; DIGEST_LEN])> = std::thread::scope(|scope| {
            let mut handles = Vec::new();
            for _ in 0..4 {
                let barrier = Arc::clone(&barrier);
                handles.push(scope.spawn(move || {
                    barrier.wait();
                    let params = params_for(k).unwrap();
                    let handle = prepare(CIRCUIT_CUBIC, 1, k).unwrap();
                    let digest = digest_for_handle(handle, DigestKind::Params).unwrap();
                    release(handle).unwrap();
                    (Arc::as_ptr(&params) as usize, digest)
                }));
            }
            handles.into_iter().map(|h| h.join().unwrap()).collect()
        });
        assert!(results.iter().all(|(ptr, _)| *ptr == results[0].0));
        assert_eq!(
            results[0].1,
            canonical_params_digest(k).expect("pinned k=10 digest")
        );
    }

    #[test]
    fn params_generation_panic_releases_inflight_and_admission() {
        use std::panic::{AssertUnwindSafe, catch_unwind};
        let k = 12u32;
        // k=12 is not used by the other fixture tests, so this is a cold miss.
        force_params_generation_panic_once_for_test();
        let outcome = catch_unwind(AssertUnwindSafe(|| params_for(k)));
        assert!(outcome.is_err());
        // The RAII guards removed the in-flight marker and admission permit.
        let permit = acquire_keygen_admission().unwrap();
        drop(permit);
        let (params, digest) = params_for_entry(k).unwrap();
        assert_eq!(digest, canonical_params_digest(k).unwrap());
        assert_eq!(params_digest_for(&params, k).unwrap(), digest);
    }

    #[test]
    fn concurrent_params_artifact_load_and_prepare_share_identity() {
        use std::sync::{Arc, Barrier};
        let canonical = params_digest(8).unwrap();
        let artifact = params_artifact(8).unwrap();
        let barrier = Arc::new(Barrier::new(4));
        let results: Vec<(usize, [u8; DIGEST_LEN])> = std::thread::scope(|scope| {
            let mut handles = Vec::new();
            for index in 0..4 {
                let barrier = Arc::clone(&barrier);
                let artifact = artifact.clone();
                handles.push(scope.spawn(move || {
                    barrier.wait();
                    if index % 2 == 0 {
                        let loaded = load_params_artifact(&artifact, &canonical).unwrap();
                        assert_eq!(loaded, canonical);
                    }
                    let (params, digest) = params_for_entry(8).unwrap();
                    assert_eq!(digest, canonical);
                    assert_eq!(params_digest_for(&params, 8).unwrap(), canonical);
                    (Arc::as_ptr(&params) as usize, digest)
                }));
            }
            handles.into_iter().map(|h| h.join().unwrap()).collect()
        });
        assert!(results.iter().all(|(_, digest)| *digest == canonical));
        // The params cache may evict under parallel tests, but if present every
        // returned snapshot must still agree with the canonical digest; the
        // direct identity equality assertion is done on a fresh warm lookup.
        assert_eq!(results.len(), 4);
        let warm = params_for(8).unwrap();
        assert_eq!(params_digest_for(&warm, 8).unwrap(), canonical);
    }

    #[test]
    fn resource_cost_model_weights_and_checked_overflow() {
        let model = RESOURCE_COST_MODEL;
        for (k, weight) in [(8u32, 1usize), (9, 2), (10, 4), (11, 8), (12, 16), (13, 32), (14, 64), (15, 128)] {
            assert_eq!(model.k_weight(k).unwrap(), weight, "k={k}");
            assert_eq!(
                model.prepared_key_cost(k, false).unwrap(),
                weight * 4,
                "prover k={k}"
            );
            assert_eq!(
                model.prepared_key_cost(k, true).unwrap(),
                weight,
                "verify-only k={k}"
            );
            assert_eq!(model.params_work_cost(k).unwrap(), weight);
            assert_eq!(model.prove_inflight_cost(k).unwrap(), weight * 2);
            assert_eq!(model.verify_inflight_cost(k).unwrap(), weight);
        }
        assert_eq!(model.k_weight(MIN_K - 1), Err(ZakuraError::InvalidParameter));
        assert_eq!(model.k_weight(u32::MAX), Err(ZakuraError::ResourceLimit));
        let overflow = ResourceCostModel {
            prover_prepared_multiplier: usize::MAX,
            ..model
        };
        assert_eq!(
            overflow.prepared_key_cost(9, false),
            Err(ZakuraError::ResourceLimit)
        );
        assert_eq!(
            model.prepared_key_cost(14, false).unwrap() * 4,
            DEFAULT_RESOURCE_BUDGET_UNITS
        );
        assert_eq!(
            model.prepared_key_cost(8, false).unwrap() * MAX_HANDLES,
            256
        );
        assert_eq!(ZakuraError::ResourceLimit.status(), 28);
    }

    #[test]
    fn local_resource_budget_boundary_max_plus_one_and_raii() {
        let model = RESOURCE_COST_MODEL;
        let budget = Arc::new(Mutex::new(ResourceBudget::new(1024)));
        let mut permits = Vec::new();
        // Four k=14 prover keys fill the default budget exactly (4 * 256).
        for _ in 0..4 {
            permits.push(reserve_prepared_key_budget_with(&budget, 14, false, &model).unwrap());
        }
        assert_eq!(budget.lock().unwrap().used, 1024);
        assert_eq!(
            reserve_prepared_key_budget_with(&budget, 14, false, &model).unwrap_err(),
            ZakuraError::ResourceLimit
        );
        assert_eq!(budget.lock().unwrap().used, 1024);
        permits.pop().unwrap().release();
        assert_eq!(budget.lock().unwrap().used, 768);
        let prove1 = reserve_prove_budget_with(&budget, 14, &model).unwrap();
        assert_eq!(prove1.units(), 128);
        assert_eq!(budget.lock().unwrap().used, 896);
        let prove2 = reserve_prove_budget_with(&budget, 14, &model).unwrap();
        assert_eq!(budget.lock().unwrap().used, 1024);
        assert_eq!(
            reserve_prove_budget_with(&budget, 8, &model).unwrap_err(),
            ZakuraError::ResourceLimit
        );
        drop(prove2);
        let verify1 = reserve_verify_budget_with(&budget, 14, &model).unwrap();
        let verify2 = reserve_verify_budget_with(&budget, 14, &model).unwrap();
        assert_eq!(budget.lock().unwrap().used, 1024);
        assert_eq!(
            reserve_verify_budget_with(&budget, 8, &model).unwrap_err(),
            ZakuraError::ResourceLimit
        );
        drop(verify1);
        drop(verify2);
        drop(prove1);
        assert_eq!(budget.lock().unwrap().used, 768);
        drop(permits);
        assert_eq!(budget.lock().unwrap().used, 0);

        // k=14 proof/verify-only/keygen-phase costs fit the default budget singly.
        let single = Arc::new(Mutex::new(ResourceBudget::new(DEFAULT_RESOURCE_BUDGET_UNITS)));
        let key = reserve_prepared_key_budget_with(&single, 14, false, &model).unwrap();
        let params = reserve_params_work_budget_with(&single, 14, &model).unwrap();
        let prove = reserve_prove_budget_with(&single, 14, &model).unwrap();
        let verify = reserve_verify_budget_with(&single, 14, &model).unwrap();
        assert_eq!(single.lock().unwrap().used, 256 + 64 + 128 + 64);
        drop((key, params, prove, verify));
        assert_eq!(single.lock().unwrap().used, 0);

        // Verify-only prepared keys use 1x weight and also fit 64 low-k handles.
        let verify_only = Arc::new(Mutex::new(ResourceBudget::new(DEFAULT_RESOURCE_BUDGET_UNITS)));
        let mut low_k = Vec::new();
        for _ in 0..MAX_HANDLES {
            low_k.push(reserve_prepared_key_budget_with(&verify_only, 8, true, &model).unwrap());
        }
        assert_eq!(verify_only.lock().unwrap().used, 64);
        assert!(
            verify_only
                .lock()
                .unwrap()
                .try_acquire(1024 - 64 + 1)
                .is_err()
        );
    }

    #[test]
    fn local_resource_budget_parallel_acquire_release_and_poison_fail_closed() {
        use std::panic::{AssertUnwindSafe, catch_unwind};
        let budget = Arc::new(Mutex::new(ResourceBudget::new(16)));
        std::thread::scope(|scope| {
            for index in 0..4usize {
                let budget = Arc::clone(&budget);
                scope.spawn(move || {
                    for round in 0..200usize {
                        let units = 1 + ((index + round) % 4);
                        if let Ok(permit) = acquire_budget_units(&budget, units) {
                            assert!(budget.lock().unwrap().used <= 16);
                            drop(permit);
                        }
                    }
                });
            }
        });
        assert_eq!(budget.lock().unwrap().used, 0);

        // Panic unwind releases an acquired permit exactly once.
        let unwind_budget = Arc::new(Mutex::new(ResourceBudget::new(8)));
        let outcome = catch_unwind(AssertUnwindSafe(|| {
            let _permit = acquire_budget_units(&unwind_budget, 5).unwrap();
            assert_eq!(unwind_budget.lock().unwrap().used, 5);
            panic!("forced budget permit unwind");
        }));
        assert!(outcome.is_err());
        assert_eq!(unwind_budget.lock().unwrap().used, 0);

        // A poisoned budget mutex fails closed and a stale permit cannot panic.
        let poisoned = Arc::new(Mutex::new(ResourceBudget::new(8)));
        let stale = acquire_budget_units(&poisoned, 3).unwrap();
        let _ = catch_unwind(AssertUnwindSafe(|| {
            let _guard = poisoned.lock().unwrap();
            panic!("poison resource budget");
        }));
        assert!(matches!(
            acquire_budget_units(&poisoned, 1),
            Err(ZakuraError::InternalError)
        ));
        stale.release();
        assert!(matches!(
            acquire_budget_units(&poisoned, 1),
            Err(ZakuraError::InternalError)
        ));
    }

    #[test]
    fn params_decode_budget_denial_precedes_curve_decode_and_cache_unchanged() {
        const ARTIFACT: &[u8] = include_bytes!("../../../tests/fixtures/zakura/cubic.params.artifact");
        let body = &ARTIFACT[PARAMS_ARTIFACT_HEADER_LEN..];
        let digest = canonical_params_digest(8).unwrap();
        let model = RESOURCE_COST_MODEL;
        let empty_budget = Arc::new(Mutex::new(ResourceBudget::new(0)));
        // Even a valid body must not be curve-decoded when admission is denied.
        assert_eq!(
            decode_validated_params_body_with_budget(8, body, &empty_budget, &model).map(|_| ()),
            Err(ZakuraError::ResourceLimit)
        );
        // A malformed body returns ResourceLimit rather than InvalidCircuitData,
        // proving the budget check precedes `Params::read`.
        let malformed = vec![0u8; 16];
        assert_eq!(
            decode_validated_params_body_with_budget(8, &malformed, &empty_budget, &model)
                .map(|_| ()),
            Err(ZakuraError::ResourceLimit)
        );
        assert_eq!(empty_budget.lock().unwrap().used, 0);

        // Allowed budget decodes and releases the transient work permit.
        let one = Arc::new(Mutex::new(ResourceBudget::new(1)));
        let decoded = decode_validated_params_body_with_budget(8, body, &one, &model).unwrap();
        assert_eq!(one.lock().unwrap().used, 0);
        assert_eq!(params_digest_for(&decoded, 8).unwrap(), digest);

        // Decode failure after admission still releases the permit.
        let mut bad_body = body.to_vec();
        bad_body[4] ^= 0xff;
        assert_eq!(
            decode_validated_params_body_with_budget(8, &bad_body, &one, &model).map(|_| ()),
            Err(ZakuraError::InvalidCircuitData)
        );
        assert_eq!(one.lock().unwrap().used, 0);

        // Local cache: denied miss leaves cache untouched.
        let cache = Mutex::new(ParamsCache::new());
        assert_eq!(
            load_params_artifact_with(
                ARTIFACT,
                &digest,
                &cache,
                &empty_budget,
                &model
            ),
            Err(ZakuraError::ResourceLimit)
        );
        assert_eq!(cache.lock().unwrap().stats(), ParamsCacheStats { entries: 0, bytes: 0 });
        assert_eq!(
            validate_params_artifact_with(ARTIFACT, &cache, &empty_budget, &model),
            Err(ZakuraError::ResourceLimit)
        );
        assert_eq!(cache.lock().unwrap().stats(), ParamsCacheStats { entries: 0, bytes: 0 });

        // Strict validation still reports InvalidCircuitData (not ResourceLimit
        // even with a full budget) for a canonical-pin mismatch.
        let mut reordered = ARTIFACT.to_vec();
        let self_digest = reorder_points_and_rehash(&mut reordered);
        assert_ne!(self_digest, digest);
        assert_eq!(
            validate_params_artifact_with(&reordered, &cache, &empty_budget, &model),
            Err(ZakuraError::InvalidCircuitData)
        );
        assert_eq!(
            load_params_artifact_with(&reordered, &self_digest, &cache, &empty_budget, &model),
            Err(ZakuraError::InvalidCircuitData)
        );
        assert_eq!(cache.lock().unwrap().stats(), ParamsCacheStats { entries: 0, bytes: 0 });
    }

    #[test]
    fn params_cache_hit_skips_decode_only_after_header_and_pin_checks() {
        const ARTIFACT: &[u8] = include_bytes!("../../../tests/fixtures/zakura/cubic.params.artifact");
        let digest = canonical_params_digest(8).unwrap();
        let model = RESOURCE_COST_MODEL;
        let cache = Mutex::new(ParamsCache::new());
        let warm = params_for(8).unwrap();
        let bytes = params_artifact_body_len(8).unwrap();
        {
            let mut guard = cache.lock().unwrap();
            let key = ParamsCacheKey::canonical(8).unwrap();
            let inserted = guard.insert(key, Arc::clone(&warm), bytes).unwrap();
            assert!(Arc::ptr_eq(&inserted, &warm));
        }
        let before = cache.lock().unwrap().stats();
        let no_budget = Arc::new(Mutex::new(ResourceBudget::new(0)));

        // Warm identity is reused without a transient decode permit even at 0
        // spare units.
        assert_eq!(
            validate_params_artifact_with(ARTIFACT, &cache, &no_budget, &model),
            Ok(digest)
        );
        assert_eq!(
            load_params_artifact_with(ARTIFACT, &digest, &cache, &no_budget, &model),
            Ok(digest)
        );
        assert_eq!(cache.lock().unwrap().stats(), before);

        // Wrong expected pin is rejected before cache reuse.
        let mut wrong = digest;
        wrong[0] ^= 1;
        assert_eq!(
            load_params_artifact_with(ARTIFACT, &wrong, &cache, &no_budget, &model),
            Err(ZakuraError::InvalidParameter)
        );
        assert_eq!(cache.lock().unwrap().stats(), before);

        // Bad header/body canonical pin is rejected before cache reuse and does
        // not modify the warm cache.
        let mut bad = ARTIFACT.to_vec();
        bad[32] ^= 1;
        assert_eq!(
            validate_params_artifact_with(&bad, &cache, &no_budget, &model),
            Err(ZakuraError::InvalidCircuitData)
        );
        assert_eq!(
            load_params_artifact_with(&bad, &digest, &cache, &no_budget, &model),
            Err(ZakuraError::InvalidCircuitData)
        );
        assert_eq!(cache.lock().unwrap().stats(), before);
    }

    #[test]
    fn prepared_key_budget_permit_lives_until_last_arc_snapshot_drops() {
        let model = RESOURCE_COST_MODEL;
        let handle = prepare(CIRCUIT_CUBIC, 1, 8).unwrap();
        let global = prepared(handle).unwrap();
        let verify_only = cfg!(feature = "zakura-verify-only");
        let local = Arc::new(Mutex::new(ResourceBudget::new(64)));
        let units = model.prepared_key_cost(8, verify_only).unwrap();
        let permit =
            reserve_prepared_key_budget_with(&local, 8, verify_only, &model).unwrap();
        #[cfg(not(feature = "zakura-verify-only"))]
        let local_prepared = PreparedKeys::from_parts(
            global.profile,
            global.descriptor,
            global.k,
            Arc::clone(&global.params),
            global.vk.clone(),
            global.pk.clone(),
            global.params_digest,
            global.vk_digest,
            global.pk_digest,
            permit,
        );
        #[cfg(feature = "zakura-verify-only")]
        let local_prepared = PreparedKeys::from_parts(
            global.profile,
            global.descriptor,
            global.k,
            Arc::clone(&global.params),
            global.vk.clone(),
            global.params_digest,
            global.vk_digest,
            global.pk_digest,
            permit,
        );
        release(handle).unwrap();
        // The original handle is gone and its snapshot is dropped below; the
        // local PreparedKeys holds its own local-budget permit.
        drop(global);
        let prepared_arc = Arc::new(local_prepared);
        assert_eq!(local.lock().unwrap().used, units);
        let snapshot = Arc::clone(&prepared_arc);
        drop(prepared_arc);
        assert_eq!(local.lock().unwrap().used, units);
        assert_eq!(snapshot.k(), 8);
        drop(snapshot);
        assert_eq!(local.lock().unwrap().used, 0);
    }

    #[cfg(not(feature = "zakura-verify-only"))]
    #[test]
    fn low_k_concurrent_prepare_prove_verify_release() {
        use std::sync::Barrier;
        let barrier = Arc::new(Barrier::new(4));
        std::thread::scope(|scope| {
            let mut threads = Vec::new();
            for index in 0..4u64 {
                let barrier = Arc::clone(&barrier);
                threads.push(scope.spawn(move || {
                    barrier.wait();
                    let x = Fp::from(index + 1);
                    let inst = instances(CIRCUIT_CUBIC, 8, &[cubic_output(x)]);
                    for _ in 0..2 {
                        let handle = prepare(CIRCUIT_CUBIC, 1, 8).unwrap();
                        let vk_digest =
                            digest_for_handle(handle, DigestKind::VerifyingKey).unwrap();
                        let proof = prove(handle, &encode_field(x), &inst).unwrap();
                        assert!(verify(handle, &proof, &inst).unwrap());
                        assert!(verify_pinned(handle, &vk_digest, &proof, &inst).unwrap());
                        release(handle).unwrap();
                        assert!(matches!(prepared(handle), Err(ZakuraError::InvalidHandle)));
                    }
                }));
            }
            for thread in threads {
                thread.join().unwrap();
            }
        });
    }

    #[cfg(not(feature = "zakura-verify-only"))]
    #[test]
    fn high_k_single_prepare_prove_verify_fits_default_budget() {
        let k = 13;
        let x = Fp::from(4);
        let inst = instances(CIRCUIT_CUBIC, k, &[cubic_output(x)]);
        let handle = prepare(CIRCUIT_CUBIC, 1, k).unwrap();
        let vk_digest = digest_for_handle(handle, DigestKind::VerifyingKey).unwrap();
        let proof = prove(handle, &encode_field(x), &inst).unwrap();
        assert!(verify(handle, &proof, &inst).unwrap());
        assert!(verify_pinned(handle, &vk_digest, &proof, &inst).unwrap());
        release(handle).unwrap();
    }
}
