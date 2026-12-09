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
    RangeU128Circuit, ValueConservationCircuit,
};
#[cfg(not(feature = "zakura-verify-only"))]
use super::circuits::{
    decode_cubic, decode_merkle, decode_preimage, decode_range, decode_range_u128,
    decode_value_conservation,
};
#[cfg(not(feature = "zakura-verify-only"))]
use super::codec::encode_proof;
use super::codec::{
    EnvelopeHeader, PK_DIGEST_MAGIC, VK_DIGEST_MAGIC, digest_eq, parse_instances, parse_proof,
    sha256, validate_instance_shape,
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
    CIRCUIT_VALUE_CONSERVATION, CircuitProfile, DIGEST_LEN, EXTERNAL_CIRCUIT_ID_BASE,
    PROFILE_VESTA_IPA, profile_for,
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
use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
#[cfg(not(feature = "zakura-verify-only"))]
use zeroize::Zeroize;

/// Maximum number of live prepared-key handles in a process.
pub const MAX_HANDLES: usize = 64;
/// Maximum number of cached deterministic params sets.
pub const MAX_PARAMS_CACHE: usize = 4;

pub(crate) type Curve = VestaAffine;

/// A prepared key pair (or verifier-only key) for one approved circuit.
pub struct PreparedKeys {
    profile: &'static CircuitProfile,
    k: u32,
    params: Arc<Params<Curve>>,
    vk: VerifyingKey<Curve>,
    #[cfg(not(feature = "zakura-verify-only"))]
    pk: Option<ProvingKey<Curve>>,
    params_digest: [u8; DIGEST_LEN],
    vk_digest: [u8; DIGEST_LEN],
    pk_digest: [u8; DIGEST_LEN],
}

impl PreparedKeys {
    /// Builds prepared keys from already-generated key material.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn from_parts(
        profile: &'static CircuitProfile,
        k: u32,
        params: Arc<Params<Curve>>,
        vk: VerifyingKey<Curve>,
        #[cfg(not(feature = "zakura-verify-only"))] pk: Option<ProvingKey<Curve>>,
        params_digest: [u8; DIGEST_LEN],
        vk_digest: [u8; DIGEST_LEN],
        pk_digest: [u8; DIGEST_LEN],
    ) -> Self {
        Self {
            profile,
            k,
            params,
            vk,
            #[cfg(not(feature = "zakura-verify-only"))]
            pk,
            params_digest,
            vk_digest,
            pk_digest,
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
}

fn params_cache() -> &'static Mutex<HashMap<u32, Arc<Params<Curve>>>> {
    static CACHE: OnceLock<Mutex<HashMap<u32, Arc<Params<Curve>>>>> = OnceLock::new();
    CACHE.get_or_init(|| Mutex::new(HashMap::new()))
}

fn handles() -> &'static Mutex<HashMap<u64, Arc<PreparedKeys>>> {
    static HANDLES: OnceLock<Mutex<HashMap<u64, Arc<PreparedKeys>>>> = OnceLock::new();
    HANDLES.get_or_init(|| Mutex::new(HashMap::new()))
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

/// Returns deterministic params for `k`, caching a bounded number of sets.
pub fn params_for(k: u32) -> Result<Arc<Params<Curve>>, ZakuraError> {
    if !(super::profile::MIN_K..=super::profile::MAX_K).contains(&k) {
        return Err(ZakuraError::InvalidParameter);
    }
    let mut cache = params_cache()
        .lock()
        .map_err(|_| ZakuraError::InternalError)?;
    if let Some(params) = cache.get(&k) {
        return Ok(Arc::clone(params));
    }
    let params = Arc::new(Params::<Curve>::new(k));
    if cache.len() >= MAX_PARAMS_CACHE {
        // Bounded eviction: drop an arbitrary entry.  Params are public and
        // deterministically regenerable, so eviction has no security effect.
        if let Some(evict) = cache.keys().next().copied() {
            cache.remove(&evict);
        }
    }
    cache.insert(k, Arc::clone(&params));
    Ok(params)
}

/// SHA-256 digest of the deterministic public params for `k`.
pub fn params_digest(k: u32) -> Result<[u8; DIGEST_LEN], ZakuraError> {
    let params = params_for(k)?;
    params_digest_for(&params, k)
}

/// Computes the deterministic params digest for already-loaded params.
pub(crate) fn params_digest_for(
    params: &Params<Curve>,
    k: u32,
) -> Result<[u8; DIGEST_LEN], ZakuraError> {
    let mut bytes = Vec::new();
    bytes.extend_from_slice(&k.to_be_bytes());
    params
        .write(&mut bytes)
        .map_err(|_| ZakuraError::InvalidParameter)?;
    let mut input = Vec::with_capacity(8 + bytes.len());
    input.extend_from_slice(super::codec::PARAMS_MAGIC);
    input.extend_from_slice(&bytes);
    Ok(sha256(&input))
}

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
    let params = params_for(k)?;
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
    };
    #[cfg(feature = "zakura-verify-only")]
    let _ = pk;

    let params_digest = params_digest_for(&params, k)?;
    let vk_digest = compute_vk_digest(profile, k, &params_digest, &vk);
    let pk_digest = compute_pk_digest(profile, k, &vk_digest);

    let prepared = Arc::new(PreparedKeys {
        profile,
        k,
        params,
        vk,
        #[cfg(not(feature = "zakura-verify-only"))]
        pk,
        params_digest,
        vk_digest,
        pk_digest,
    });

    let handle = next_handle();
    let mut table = handles().lock().map_err(|_| ZakuraError::InternalError)?;
    if table.len() >= MAX_HANDLES {
        return Err(ZakuraError::ResourceLimit);
    }
    table.insert(handle, prepared);
    Ok(handle)
}

/// Inserts already-prepared keys and returns a bounded process-local handle.
pub(crate) fn insert_prepared(prepared: PreparedKeys) -> Result<u64, ZakuraError> {
    let handle = next_handle();
    let mut table = handles().lock().map_err(|_| ZakuraError::InternalError)?;
    if table.len() >= MAX_HANDLES {
        return Err(ZakuraError::ResourceLimit);
    }
    table.insert(handle, Arc::new(prepared));
    Ok(handle)
}

/// Returns a prepared handle or a stable invalid-handle error.
pub fn prepared(handle: u64) -> Result<Arc<PreparedKeys>, ZakuraError> {
    if handle == 0 {
        return Err(ZakuraError::InvalidHandle);
    }
    handles()
        .lock()
        .map_err(|_| ZakuraError::InternalError)?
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
    let removed = handles()
        .lock()
        .map_err(|_| ZakuraError::InternalError)?
        .remove(&handle);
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
fn new_rng() -> Result<rand10::rngs::StdRng, ZakuraError> {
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
        let mut rng = new_rng()?;
        let mut transcript = Blake2bWrite::<Vec<u8>, Curve, Challenge255<Curve>>::init(Vec::new());
        let mut witness_copy = witness.to_vec();
        let result = match circuit_kind(prepared.profile.circuit_id)? {
            CircuitKind::Cubic => {
                let circuit = decode_cubic(&witness_copy)?;
                create_proof(
                    &prepared.params,
                    pk,
                    &[circuit],
                    &instance_sets,
                    &mut rng,
                    &mut transcript,
                )
            }
            CircuitKind::PoseidonPreimage => {
                let circuit = decode_preimage(&witness_copy)?;
                create_proof(
                    &prepared.params,
                    pk,
                    &[circuit],
                    &instance_sets,
                    &mut rng,
                    &mut transcript,
                )
            }
            CircuitKind::RangeU64 => {
                let circuit = decode_range(&witness_copy)?;
                create_proof(
                    &prepared.params,
                    pk,
                    &[circuit],
                    &instance_sets,
                    &mut rng,
                    &mut transcript,
                )
            }
            CircuitKind::ValueConservation => {
                let circuit = decode_value_conservation(&witness_copy)?;
                create_proof(
                    &prepared.params,
                    pk,
                    &[circuit],
                    &instance_sets,
                    &mut rng,
                    &mut transcript,
                )
            }
            CircuitKind::MerkleMembership => {
                let circuit = decode_merkle(&witness_copy)?;
                create_proof(
                    &prepared.params,
                    pk,
                    &[circuit],
                    &instance_sets,
                    &mut rng,
                    &mut transcript,
                )
            }
            CircuitKind::RangeU128 => {
                let circuit = decode_range_u128(&witness_copy)?;
                create_proof(
                    &prepared.params,
                    pk,
                    &[circuit],
                    &instance_sets,
                    &mut rng,
                    &mut transcript,
                )
            }
            CircuitKind::ConditionalSelect => {
                let circuit = decode_conditional_select(&witness_copy)?;
                create_proof(
                    &prepared.params,
                    pk,
                    &[circuit],
                    &instance_sets,
                    &mut rng,
                    &mut transcript,
                )
            }
            CircuitKind::EqualityNonzero => {
                let circuit = decode_equality_nonzero(&witness_copy)?;
                create_proof(
                    &prepared.params,
                    pk,
                    &[circuit],
                    &instance_sets,
                    &mut rng,
                    &mut transcript,
                )
            }
            CircuitKind::NoteCommitment => {
                let circuit = decode_note_commitment(&witness_copy)?;
                create_proof(
                    &prepared.params,
                    pk,
                    &[circuit],
                    &instance_sets,
                    &mut rng,
                    &mut transcript,
                )
            }
            CircuitKind::Nullifier => {
                let circuit = decode_nullifier(&witness_copy)?;
                create_proof(
                    &prepared.params,
                    pk,
                    &[circuit],
                    &instance_sets,
                    &mut rng,
                    &mut transcript,
                )
            }
            CircuitKind::ArbitraryDepthMerkle => {
                let circuit = decode_arbitrary_depth_merkle(&witness_copy)?;
                create_proof(
                    &prepared.params,
                    pk,
                    &[circuit],
                    &instance_sets,
                    &mut rng,
                    &mut transcript,
                )
            }
        };
        witness_copy.zeroize();
        result.map_err(|_| ZakuraError::InvalidWitness)?;
        let proof = transcript.finalize();
        encode_proof(&header, &proof)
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
    let refs = instance_refs(instances_columns);
    let instance_sets: [&[&[Fp]]; 1] = [refs.as_slice()];
    let mut transcript = Blake2bRead::<_, Curve, Challenge255<Curve>>::init(envelope.proof);
    let strategy = SingleVerifier::new(&prepared.params);
    match verify_proof(
        &prepared.params,
        &prepared.vk,
        strategy,
        &instance_sets,
        &mut transcript,
    ) {
        Ok(_) => Ok(true),
        Err(_) => Ok(false),
    }
}

/// Verifies a proof with a trusted prepared verifying key.
pub fn verify(handle: u64, proof: &[u8], instances: &[u8]) -> Result<bool, ZakuraError> {
    let prepared = prepared(handle)?;
    let columns = decode_instances_checked(&prepared, instances)?;
    verify_with_prepared(&prepared, proof, &columns)
}

/// Verifies a proof only when the prepared VK digest equals the pinned digest.
pub fn verify_pinned(
    handle: u64,
    expected_vk_digest: &[u8],
    proof: &[u8],
    instances: &[u8],
) -> Result<bool, ZakuraError> {
    let prepared = prepared(handle)?;
    if !digest_eq(&prepared.vk_digest, expected_vk_digest) {
        return Err(ZakuraError::VerifyingKeyMismatch);
    }
    verify(handle, proof, instances)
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
    use crate::zakura::circuits::{cubic_output, poseidon_preimage_digest};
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
        let mut rng = new_rng().unwrap();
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
}
