//! Compile-time approved AIR registry, prove/verify entry points, and
//! canonical witness schemas.
//!
//! A caller selects an AIR by id and revision from this fixed table. Unknown
//! ids, revisions, public-value counts, or witness lengths are rejected before
//! any trace allocation. The prover never lets a proof choose its own AIR.

use std::cell::RefCell;
use std::collections::BTreeMap;

use p3_air::BaseAir;

use super::chain::{CHAIN_WIDTH, ChainAir};
#[cfg(not(feature = "plonky3-verify-only"))]
use super::chain::{ChainWitness, chain_public, chain_trace};
use super::codec::{self, CodecError};
#[cfg(not(feature = "plonky3-verify-only"))]
use super::composite::composite_public_values;
use super::composite::{COMPOSITE_PUBLIC_VALUES, COMPOSITE_WIDTH, CompositeAir};
#[cfg(not(feature = "plonky3-verify-only"))]
use super::composite::{CompositeWitness, composite_trace};
#[cfg(not(feature = "plonky3-verify-only"))]
use super::config::config_with_os_entropy;
#[cfg(not(feature = "plonky3-verify-only"))]
use super::config::config_with_seed;
use super::config::{Plonky3Config, Val, verifier_config};
use super::engine;
use super::gadget::{GADGET_WIDTH, U128GadgetAir};
#[cfg(not(feature = "plonky3-verify-only"))]
use super::gadget::{U128Witness, u128_trace};
#[cfg(not(feature = "plonky3-verify-only"))]
use super::merkle::Merkle2Witness;
use super::merkle::{MERKLE2_WIDTH, Merkle2Air};
#[cfg(not(feature = "plonky3-verify-only"))]
use super::merkle::{merkle2_trace, try_merkle2_root};
use super::merkle1::{MERKLE1_WIDTH, Merkle1Air};
#[cfg(not(feature = "plonky3-verify-only"))]
use super::merkle1::{Merkle1Witness, merkle1_root, merkle1_trace};
use super::profile::*;
use super::uint::{U64_SUB_WIDTH, U64_WIDTH, U64Air, U64SubAir, U80_WIDTH, U80Air};
#[cfg(not(feature = "plonky3-verify-only"))]
use super::uint::{
    U64SubWitness, U64Witness, U80Witness, u64_public, u64_sub_public, u64_sub_trace, u64_trace,
    u80_public, u80_trace,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum P3Error {
    InvalidParameter,
    InvalidLength,
    InvalidFieldElement,
    InvalidWitness,
    InvalidPublicValues,
    ProofEncoding,
    UnsupportedProfile,
    ResourceLimit,
    VerificationFailed,
    RandomFailed,
    Panic,
}

impl P3Error {
    pub fn status(self) -> i32 {
        match self {
            Self::InvalidParameter => crate::RUSTCRYPTO_ERR_INVALID_PARAMETER,
            Self::InvalidLength => crate::RUSTCRYPTO_ERR_INVALID_LENGTH,
            Self::InvalidFieldElement => crate::RUSTCRYPTO_ERR_INVALID_FIELD_ELEMENT,
            Self::InvalidWitness => crate::RUSTCRYPTO_ERR_INVALID_WITNESS,
            Self::InvalidPublicValues => crate::RUSTCRYPTO_ERR_INVALID_PUBLIC_INPUT_COUNT,
            Self::ProofEncoding => crate::RUSTCRYPTO_ERR_INVALID_PROOF_FORMAT,
            Self::UnsupportedProfile => crate::RUSTCRYPTO_ERR_UNSUPPORTED_PROFILE,
            Self::ResourceLimit => crate::RUSTCRYPTO_ERR_RESOURCE_LIMIT,
            Self::VerificationFailed => crate::RUSTCRYPTO_ERR_VERIFICATION_FAILED,
            Self::RandomFailed => crate::RUSTCRYPTO_ERR_RANDOM_FAILED,
            Self::Panic => crate::RUSTCRYPTO_ERR_PANIC,
        }
    }
}

impl From<CodecError> for P3Error {
    fn from(value: CodecError) -> Self {
        match value {
            CodecError::BadFieldElement => Self::InvalidFieldElement,
            CodecError::BadPublicCount => Self::InvalidPublicValues,
            CodecError::BadProfile => Self::UnsupportedProfile,
            CodecError::LengthTooLarge => Self::ResourceLimit,
            CodecError::DecodeFailed
            | CodecError::BadMagic
            | CodecError::BadVersion
            | CodecError::BadProofShape
            | CodecError::BadAir
            | CodecError::BadRevision
            | CodecError::TrailingBytes
            | CodecError::LengthOverflow => Self::ProofEncoding,
            CodecError::TooShort => Self::InvalidLength,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AirKind {
    Poseidon2Preimage,
    Merkle1,
    Merkle2,
    U128Gadget,
    Composite,
    U64Add,
    U80Add,
    HashChain,
    U64Sub,
}

#[derive(Debug, Clone, Copy)]
pub struct AirSpec {
    pub id: u32,
    pub revision: u32,
    pub kind: AirKind,
    pub width: usize,
    pub public_values: usize,
    pub max_witness_bytes: usize,
}

pub const PREIMAGE_SPEC: AirSpec = AirSpec {
    id: AIR_POSEIDON2_PREIMAGE,
    revision: PROFILE_REVISION,
    kind: AirKind::Poseidon2Preimage,
    width: HASH_COLS,
    public_values: DIGEST_ELEMS,
    max_witness_bytes: RATE * 8,
};

pub const MERKLE1_SPEC: AirSpec = AirSpec {
    id: AIR_MERKLE_PATH1,
    revision: PROFILE_REVISION,
    kind: AirKind::Merkle1,
    width: MERKLE1_WIDTH,
    public_values: DIGEST_ELEMS,
    max_witness_bytes: DIGEST_ELEMS * 8 + MERKLE_DEPTH * DIGEST_ELEMS * 8 + MERKLE_DEPTH / 8,
};

pub const MERKLE2_SPEC: AirSpec = AirSpec {
    id: AIR_MERKLE_PATH2,
    revision: PROFILE_REVISION,
    kind: AirKind::Merkle2,
    width: MERKLE2_WIDTH,
    public_values: DIGEST_ELEMS,
    max_witness_bytes: 2 * DIGEST_ELEMS * 8 + 2 * MERKLE_DEPTH * DIGEST_ELEMS * 8 + 8,
};

pub const U128_SPEC: AirSpec = AirSpec {
    id: AIR_U128_GADGET,
    revision: PROFILE_REVISION,
    kind: AirKind::U128Gadget,
    width: GADGET_WIDTH,
    public_values: 4,
    max_witness_bytes: 16 + 16 + 16 + 1,
};

pub const U64_SPEC: AirSpec = AirSpec {
    id: AIR_U64_ADD,
    revision: PROFILE_REVISION,
    kind: AirKind::U64Add,
    width: U64_WIDTH,
    public_values: 4,
    max_witness_bytes: 16,
};

pub const U80_SPEC: AirSpec = AirSpec {
    id: AIR_U80_ADD,
    revision: PROFILE_REVISION,
    kind: AirKind::U80Add,
    width: U80_WIDTH,
    public_values: 4,
    max_witness_bytes: 20,
};

pub const CHAIN_SPEC: AirSpec = AirSpec {
    id: AIR_HASH_CHAIN,
    revision: PROFILE_REVISION,
    kind: AirKind::HashChain,
    width: CHAIN_WIDTH,
    public_values: DIGEST_ELEMS,
    max_witness_bytes: RATE * 8,
};

pub const U64_SUB_SPEC: AirSpec = AirSpec {
    id: AIR_U64_SUB,
    revision: PROFILE_REVISION,
    kind: AirKind::U64Sub,
    width: U64_SUB_WIDTH,
    public_values: 4,
    max_witness_bytes: 16,
};

pub const COMPOSITE_SPEC: AirSpec = AirSpec {
    id: AIR_COMPOSITE,
    revision: PROFILE_REVISION,
    kind: AirKind::Composite,
    width: COMPOSITE_WIDTH,
    public_values: COMPOSITE_PUBLIC_VALUES,
    max_witness_bytes: 16
        + 16
        + 16
        + 1
        + DIGEST_ELEMS * 8
        + (MERKLE_DEPTH - 1) * DIGEST_ELEMS * 8
        + 4,
};

pub fn lookup(air_id: u32, revision: u32) -> Option<AirSpec> {
    let spec = match air_id {
        AIR_POSEIDON2_PREIMAGE => PREIMAGE_SPEC,
        AIR_MERKLE_PATH1 => MERKLE1_SPEC,
        AIR_MERKLE_PATH2 => MERKLE2_SPEC,
        AIR_U128_GADGET => U128_SPEC,
        AIR_COMPOSITE => COMPOSITE_SPEC,
        AIR_U64_ADD => U64_SPEC,
        AIR_U80_ADD => U80_SPEC,
        AIR_HASH_CHAIN => CHAIN_SPEC,
        AIR_U64_SUB => U64_SUB_SPEC,
        _ => return None,
    };
    if spec.revision == revision {
        Some(spec)
    } else {
        None
    }
}

/// Shape and security parameters for an approved [`AirSpec`]. The degree and
/// quotient-chunk values mirror `codec::legacy_proof_shape`; the periodic count
/// matches the fixed selector columns of the hash AIRs.
fn legacy_shape(kind: AirKind) -> (usize, usize, bool) {
    match kind {
        AirKind::Poseidon2Preimage => (7, 16, false),
        AirKind::Merkle1 | AirKind::Merkle2 | AirKind::HashChain | AirKind::Composite => {
            (7, 16, true)
        }
        AirKind::U128Gadget | AirKind::U64Add | AirKind::U80Add | AirKind::U64Sub => (2, 4, false),
    }
}

fn legacy_periodic_columns(kind: AirKind) -> usize {
    match kind {
        AirKind::Merkle1 | AirKind::Merkle2 | AirKind::HashChain | AirKind::Composite => 2,
        _ => 0,
    }
}

fn legacy_limits<'a>(spec: AirSpec, next: &'a [usize]) -> engine::RegistrationLimits<'a> {
    let (degree, quotient_chunks, _) = legacy_shape(spec.kind);
    engine::RegistrationLimits {
        trace_rows: PADDED_TRACE_ROWS,
        degree_bits: COMMITTED_DEGREE_BITS,
        trace_width: spec.width,
        public_count: spec.public_values,
        max_constraint_degree: degree,
        // The legacy registry had no per-AIR constraint-count bound; the
        // symbolic count still has to be positive and the degree exact.
        constraint_count_bound: usize::MAX,
        quotient_chunks,
        next_row_columns: next,
        periodic_columns: legacy_periodic_columns(spec.kind),
        max_decode_alloc_bytes: MAX_PROOF_BYTES,
        modulus_bits: CHALLENGE_FIELD_BITS,
        collision_resistance: 128,
        min_security_bits: 128,
    }
}

fn register_kind(spec: AirSpec) -> Result<engine::Registration, P3Error> {
    macro_rules! register_air {
        ($ty:ty, $air:expr) => {{
            let air: $ty = $air;
            let next = <$ty as BaseAir<Val>>::main_next_row_columns(&air);
            engine::register(&air, legacy_limits(spec, &next))
        }};
    }
    let registered = match spec.kind {
        AirKind::Poseidon2Preimage => {
            register_air!(
                super::air::Poseidon2PreimageAir,
                super::air::Poseidon2PreimageAir
            )
        }
        AirKind::Merkle1 => register_air!(Merkle1Air, Merkle1Air),
        AirKind::Merkle2 => register_air!(Merkle2Air, Merkle2Air),
        AirKind::U128Gadget => register_air!(U128GadgetAir, U128GadgetAir),
        AirKind::Composite => register_air!(CompositeAir, CompositeAir),
        AirKind::U64Add => register_air!(U64Air, U64Air),
        AirKind::U80Add => register_air!(U80Air, U80Air),
        AirKind::HashChain => register_air!(ChainAir, ChainAir),
        AirKind::U64Sub => register_air!(U64SubAir, U64SubAir),
    }?;

    let (_, quotient_chunks, trace_next) = legacy_shape(spec.kind);
    if registered.main_width != spec.width
        || registered.proof_shape.trace_width != spec.width
        || registered.proof_shape.trace_next != trace_next
        || registered.proof_shape.degree_bits != COMMITTED_DEGREE_BITS
        || registered.proof_shape.quotient_chunks != quotient_chunks
        || registered.proof_shape.max_decode_alloc_bytes != MAX_PROOF_BYTES
        || registered.quotient_chunks != quotient_chunks
        || registered.security_bits < 128
    {
        return Err(P3Error::InvalidParameter);
    }
    Ok(registered)
}

// Bounded by the compile-time AIR table. The key is the fixed registry id and
// entries contain only public registration metadata.
thread_local! {
    static LEGACY_REGISTRATIONS: RefCell<BTreeMap<u32, engine::Registration>> =
        RefCell::new(BTreeMap::new());
}

fn registration(spec: AirSpec) -> Result<engine::Registration, P3Error> {
    if let Some(registered) =
        LEGACY_REGISTRATIONS.with(|cache| cache.borrow().get(&spec.id).cloned())
    {
        return Ok(registered);
    }
    let registered = register_kind(spec)?;
    LEGACY_REGISTRATIONS.with(|cache| {
        cache.borrow_mut().insert(spec.id, registered.clone());
    });
    Ok(registered)
}

#[cfg(not(feature = "plonky3-verify-only"))]
fn decode_u64_le(bytes: &[u8]) -> Result<u64, P3Error> {
    bytes
        .try_into()
        .map(u64::from_le_bytes)
        .map_err(|_| P3Error::InvalidLength)
}

#[cfg(not(feature = "plonky3-verify-only"))]
fn decode_u80_le(bytes: &[u8]) -> Result<u128, P3Error> {
    let arr: [u8; 10] = bytes.try_into().map_err(|_| P3Error::InvalidLength)?;
    let mut wide = [0u8; 16];
    wide[..10].copy_from_slice(&arr);
    Ok(u128::from_le_bytes(wide))
}

#[cfg(not(feature = "plonky3-verify-only"))]
fn decode_u128_le(bytes: &[u8]) -> Result<u128, P3Error> {
    bytes
        .try_into()
        .map(u128::from_le_bytes)
        .map_err(|_| P3Error::InvalidLength)
}

#[cfg(not(feature = "plonky3-verify-only"))]
fn fields(bytes: &[u8], count: usize) -> Result<Vec<Val>, P3Error> {
    if bytes.len() != count * 8 {
        return Err(P3Error::InvalidLength);
    }
    codec::decode_field_bytes(bytes, count).map_err(P3Error::from)
}

#[cfg(not(feature = "plonky3-verify-only"))]
fn digest(bytes: &[u8]) -> Result<[Val; DIGEST_ELEMS], P3Error> {
    let values = fields(bytes, DIGEST_ELEMS)?;
    let mut out = [Val::new(0); DIGEST_ELEMS];
    out.copy_from_slice(&values);
    Ok(out)
}

#[cfg(not(feature = "plonky3-verify-only"))]
fn direction_bits(bytes: &[u8], count: usize) -> Result<Vec<bool>, P3Error> {
    let needed = count.div_ceil(8);
    if bytes.len() != needed {
        return Err(P3Error::InvalidLength);
    }
    let mut out = Vec::with_capacity(count);
    for i in 0..count {
        out.push((bytes[i / 8] >> (i % 8)) & 1 == 1);
    }
    // Non-zero padding bits are a non-canonical encoding.
    let used = count % 8;
    if used != 0 && (bytes[needed - 1] >> used) != 0 {
        return Err(P3Error::InvalidWitness);
    }
    Ok(out)
}

#[cfg(not(feature = "plonky3-verify-only"))]
fn decode_preimage_witness(bytes: &[u8]) -> Result<[Val; RATE], P3Error> {
    let values = fields(bytes, RATE)?;
    let mut out = [Val::new(0); RATE];
    out.copy_from_slice(&values);
    Ok(out)
}

#[cfg(not(feature = "plonky3-verify-only"))]
fn decode_merkle2_witness(bytes: &[u8]) -> Result<Merkle2Witness, P3Error> {
    let elem = 8;
    let leaf_len = DIGEST_ELEMS * elem;
    let path_len = MERKLE_DEPTH * DIGEST_ELEMS * elem;
    let expected = 2 * leaf_len + 2 * path_len + 2 * MERKLE_DEPTH / 8;
    if bytes.len() != expected {
        return Err(P3Error::InvalidLength);
    }
    let mut offset = 0;
    let leaf0 = digest(&bytes[offset..offset + leaf_len])?;
    offset += leaf_len;
    let leaf1 = digest(&bytes[offset..offset + leaf_len])?;
    offset += leaf_len;
    let mut path = [[[Val::new(0); DIGEST_ELEMS]; MERKLE_DEPTH]; 2];
    for lane in 0..2 {
        for level in 0..MERKLE_DEPTH {
            path[lane][level] = digest(&bytes[offset..offset + leaf_len])?;
            offset += leaf_len;
        }
    }
    let dir0 = direction_bits(&bytes[offset..offset + MERKLE_DEPTH / 8], MERKLE_DEPTH)?;
    offset += MERKLE_DEPTH / 8;
    let dir1 = direction_bits(&bytes[offset..offset + MERKLE_DEPTH / 8], MERKLE_DEPTH)?;
    let mut direction = [[false; MERKLE_DEPTH]; 2];
    direction[0].copy_from_slice(&dir0);
    direction[1].copy_from_slice(&dir1);
    Ok(Merkle2Witness {
        leaf: [leaf0, leaf1],
        path,
        direction,
    })
}

#[cfg(not(feature = "plonky3-verify-only"))]
fn decode_u128_witness(bytes: &[u8]) -> Result<U128Witness, P3Error> {
    if bytes.len() != 49 {
        return Err(P3Error::InvalidLength);
    }
    let u = decode_u128_le(&bytes[0..16])?;
    let v = decode_u128_le(&bytes[16..32])?;
    let b = decode_u128_le(&bytes[32..48])?;
    let select = match bytes[48] {
        0 => false,
        1 => true,
        _ => return Err(P3Error::InvalidWitness),
    };
    Ok(U128Witness { u, v, select, b })
}

#[cfg(not(feature = "plonky3-verify-only"))]
fn decode_composite_witness(bytes: &[u8]) -> Result<CompositeWitness, P3Error> {
    let gadget_len = 49;
    let leaf_len = DIGEST_ELEMS * 8;
    let path_len = (MERKLE_DEPTH - 1) * DIGEST_ELEMS * 8;
    let dir_len = (MERKLE_DEPTH - 1).div_ceil(8);
    let expected = gadget_len + leaf_len + path_len + dir_len;
    if bytes.len() != expected {
        return Err(P3Error::InvalidLength);
    }
    let gadget = decode_u128_witness(&bytes[..gadget_len])?;
    let mut offset = gadget_len;
    let leaf1 = digest(&bytes[offset..offset + leaf_len])?;
    offset += leaf_len;
    let mut path_upper = [[Val::new(0); DIGEST_ELEMS]; MERKLE_DEPTH - 1];
    for level in 0..MERKLE_DEPTH - 1 {
        path_upper[level] = digest(&bytes[offset..offset + leaf_len])?;
        offset += leaf_len;
    }
    let dirs = direction_bits(&bytes[offset..offset + dir_len], MERKLE_DEPTH - 1)?;
    let mut direction_upper = [false; MERKLE_DEPTH - 1];
    direction_upper.copy_from_slice(&dirs);
    Ok(CompositeWitness {
        gadget,
        leaf1,
        path_upper,
        direction_upper,
    })
}

#[cfg(not(feature = "plonky3-verify-only"))]
fn decode_merkle1_witness(bytes: &[u8]) -> Result<Merkle1Witness, P3Error> {
    let elem = 8;
    let leaf_len = DIGEST_ELEMS * elem;
    let path_len = MERKLE_DEPTH * DIGEST_ELEMS * elem;
    let expected = leaf_len + path_len + MERKLE_DEPTH / 8;
    if bytes.len() != expected {
        return Err(P3Error::InvalidLength);
    }
    let mut offset = 0;
    let leaf = digest(&bytes[offset..offset + leaf_len])?;
    offset += leaf_len;
    let mut path = [[Val::new(0); DIGEST_ELEMS]; MERKLE_DEPTH];
    for level in 0..MERKLE_DEPTH {
        path[level] = digest(&bytes[offset..offset + leaf_len])?;
        offset += leaf_len;
    }
    let dirs = direction_bits(&bytes[offset..offset + MERKLE_DEPTH / 8], MERKLE_DEPTH)?;
    let mut direction = [false; MERKLE_DEPTH];
    direction.copy_from_slice(&dirs);
    Ok(Merkle1Witness {
        leaf,
        path,
        direction,
    })
}

#[cfg(not(feature = "plonky3-verify-only"))]
fn decode_u64_witness(bytes: &[u8]) -> Result<U64Witness, P3Error> {
    if bytes.len() != 16 {
        return Err(P3Error::InvalidLength);
    }
    Ok(U64Witness {
        x: decode_u64_le(&bytes[..8])?,
        b: decode_u64_le(&bytes[8..])?,
    })
}

#[cfg(not(feature = "plonky3-verify-only"))]
fn decode_u80_witness(bytes: &[u8]) -> Result<U80Witness, P3Error> {
    if bytes.len() != 20 {
        return Err(P3Error::InvalidLength);
    }
    Ok(U80Witness {
        x: decode_u80_le(&bytes[..10])?,
        b: decode_u80_le(&bytes[10..])?,
    })
}

#[cfg(not(feature = "plonky3-verify-only"))]
fn decode_chain_witness(bytes: &[u8]) -> Result<ChainWitness, P3Error> {
    let values = fields(bytes, RATE)?;
    let mut initial = [Val::new(0); RATE];
    initial.copy_from_slice(&values);
    Ok(ChainWitness { initial })
}

#[cfg(not(feature = "plonky3-verify-only"))]
fn decode_u64_sub_witness(bytes: &[u8]) -> Result<U64SubWitness, P3Error> {
    if bytes.len() != 16 {
        return Err(P3Error::InvalidLength);
    }
    Ok(U64SubWitness {
        a: decode_u64_le(&bytes[..8])?,
        b: decode_u64_le(&bytes[8..])?,
    })
}

fn decode_public_values(spec: AirSpec, bytes: &[u8]) -> Result<Vec<Val>, P3Error> {
    let values = codec::decode_public(spec, bytes).map_err(P3Error::from)?;
    if values.len() != spec.public_values {
        return Err(P3Error::InvalidPublicValues);
    }
    Ok(values)
}

#[cfg(not(feature = "plonky3-verify-only"))]
enum Prepared {
    Preimage([Val; RATE], Vec<Val>),
    Merkle1(Merkle1Witness, Vec<Val>),
    Merkle2(Merkle2Witness, Vec<Val>),
    U128(U128Witness, Vec<Val>),
    Composite(CompositeWitness, Vec<Val>),
    U64(U64Witness, Vec<Val>),
    U80(U80Witness, Vec<Val>),
    Chain(ChainWitness, Vec<Val>),
    U64Sub(U64SubWitness, Vec<Val>),
}

#[cfg(not(feature = "plonky3-verify-only"))]
fn prepare(spec: AirSpec, witness: &[u8], public: &[u8]) -> Result<Prepared, P3Error> {
    if witness.len() > spec.max_witness_bytes || witness.len() > MAX_WITNESS_BYTES {
        return Err(P3Error::InvalidLength);
    }
    match spec.kind {
        AirKind::Poseidon2Preimage => {
            let w = decode_preimage_witness(witness)?;
            let p = decode_public_values(spec, public)?;
            let expected = super::hash::compress(DOMAIN_PREIMAGE, &w);
            if !expected.iter().zip(p.iter()).all(|(a, b)| a == b) {
                return Err(P3Error::InvalidPublicValues);
            }
            Ok(Prepared::Preimage(w, p))
        }
        AirKind::Merkle1 => {
            let w = decode_merkle1_witness(witness)?;
            let p = decode_public_values(spec, public)?;
            let root = merkle1_root(&w);
            if !root.iter().zip(p.iter()).all(|(a, b)| a == b) {
                return Err(P3Error::InvalidPublicValues);
            }
            Ok(Prepared::Merkle1(w, p))
        }
        AirKind::Merkle2 => {
            let w = decode_merkle2_witness(witness)?;
            let p = decode_public_values(spec, public)?;
            let root = try_merkle2_root(&w).ok_or(P3Error::InvalidWitness)?;
            if !root.iter().zip(p.iter()).all(|(a, b)| a == b) {
                return Err(P3Error::InvalidPublicValues);
            }
            Ok(Prepared::Merkle2(w, p))
        }
        AirKind::U128Gadget => {
            let w = decode_u128_witness(witness)?;
            let p = decode_public_values(spec, public)?;
            let trace = u128_trace(&w).ok_or(P3Error::InvalidWitness)?;
            drop(trace);
            let x = w.x();
            let out = w.out().ok_or(P3Error::InvalidWitness)?;
            let low = |v: u128| Val::new((v & 0xffff_ffff_ffff_ffff) as u64);
            let high = |v: u128| Val::new((v >> 64) as u64);
            let expected = [low(x), high(x), low(out), high(out)];
            if !expected.iter().zip(p.iter()).all(|(a, b)| a == b) {
                return Err(P3Error::InvalidPublicValues);
            }
            Ok(Prepared::U128(w, p))
        }
        AirKind::Composite => {
            let w = decode_composite_witness(witness)?;
            let p = decode_public_values(spec, public)?;
            let expected = composite_public_values(&w).ok_or(P3Error::InvalidWitness)?;
            if !expected.iter().zip(p.iter()).all(|(a, b)| a == b) {
                return Err(P3Error::InvalidPublicValues);
            }
            Ok(Prepared::Composite(w, p))
        }
        AirKind::U64Add => {
            let w = decode_u64_witness(witness)?;
            let p = decode_public_values(spec, public)?;
            let expected = u64_public(&w).ok_or(P3Error::InvalidWitness)?;
            if u64_trace(&w).is_none() {
                return Err(P3Error::InvalidWitness);
            }
            if !expected.iter().zip(p.iter()).all(|(a, b)| a == b) {
                return Err(P3Error::InvalidPublicValues);
            }
            Ok(Prepared::U64(w, p))
        }
        AirKind::U80Add => {
            let w = decode_u80_witness(witness)?;
            let p = decode_public_values(spec, public)?;
            let expected = u80_public(&w).ok_or(P3Error::InvalidWitness)?;
            if u80_trace(&w).is_none() {
                return Err(P3Error::InvalidWitness);
            }
            if !expected.iter().zip(p.iter()).all(|(a, b)| a == b) {
                return Err(P3Error::InvalidPublicValues);
            }
            Ok(Prepared::U80(w, p))
        }
        AirKind::HashChain => {
            let w = decode_chain_witness(witness)?;
            let p = decode_public_values(spec, public)?;
            let expected = chain_public(&w);
            if !expected.iter().zip(p.iter()).all(|(a, b)| a == b) {
                return Err(P3Error::InvalidPublicValues);
            }
            Ok(Prepared::Chain(w, p))
        }
        AirKind::U64Sub => {
            let w = decode_u64_sub_witness(witness)?;
            let p = decode_public_values(spec, public)?;
            let expected = u64_sub_public(&w).ok_or(P3Error::InvalidWitness)?;
            if u64_sub_trace(&w).is_none() {
                return Err(P3Error::InvalidWitness);
            }
            if !expected.iter().zip(p.iter()).all(|(a, b)| a == b) {
                return Err(P3Error::InvalidPublicValues);
            }
            Ok(Prepared::U64Sub(w, p))
        }
    }
}

/// Length of the pinned legacy `RCP3PRF1` header. Kept in sync with the codec
/// constants; `codec::decode_proof` remains the structural authority.
const LEGACY_HEADER_BYTES: usize = 8 + 2 + 4 + 4 + 4 + 4;

/// Wrap a canonical proof body in the pinned legacy envelope. The engine has
/// already produced the exact body that `codec::encode_proof` would serialise,
/// so only the fixed header is added here.
#[cfg(not(feature = "plonky3-verify-only"))]
fn wrap_legacy_proof(spec: AirSpec, body: Vec<u8>) -> Result<Vec<u8>, P3Error> {
    let length = u32::try_from(body.len()).map_err(|_| P3Error::ProofEncoding)?;
    let mut bytes = Vec::with_capacity(LEGACY_HEADER_BYTES + body.len());
    bytes.extend_from_slice(&PROOF_MAGIC);
    bytes.extend_from_slice(&ENVELOPE_VERSION.to_le_bytes());
    bytes.extend_from_slice(&PROFILE_ID.to_le_bytes());
    bytes.extend_from_slice(&spec.id.to_le_bytes());
    bytes.extend_from_slice(&spec.revision.to_le_bytes());
    bytes.extend_from_slice(&length.to_le_bytes());
    bytes.extend_from_slice(&body);
    Ok(bytes)
}

#[cfg(not(feature = "plonky3-verify-only"))]
fn prove_prepared(
    cfg: &Plonky3Config,
    spec: AirSpec,
    prepared: Prepared,
) -> Result<Vec<u8>, P3Error> {
    // Ensure the legacy shape/security registration exists before proving.
    registration(spec)?;
    let cap = (MAX_PROOF_BYTES - LEGACY_HEADER_BYTES).max(1);
    macro_rules! prove_air {
        ($air:expr, $trace:expr, $public:expr) => {
            engine::prove_body(cfg, &$air, $trace, $public, cap)?
        };
    }
    let proof = match (spec.kind, prepared) {
        (AirKind::Poseidon2Preimage, Prepared::Preimage(w, p)) => prove_air!(
            super::air::Poseidon2PreimageAir,
            super::air::preimage_trace(&w, PADDED_TRACE_ROWS),
            &p
        ),
        (AirKind::Merkle1, Prepared::Merkle1(w, p)) => {
            prove_air!(Merkle1Air, merkle1_trace(&w), &p)
        }
        (AirKind::Merkle2, Prepared::Merkle2(w, p)) => {
            prove_air!(Merkle2Air, merkle2_trace(&w), &p)
        }
        (AirKind::U128Gadget, Prepared::U128(w, p)) => {
            let trace = u128_trace(&w).ok_or(P3Error::InvalidWitness)?;
            prove_air!(U128GadgetAir, trace, &p)
        }
        (AirKind::Composite, Prepared::Composite(w, p)) => {
            let trace = composite_trace(&w).ok_or(P3Error::InvalidWitness)?;
            prove_air!(CompositeAir, trace, &p)
        }
        (AirKind::U64Add, Prepared::U64(w, p)) => {
            let trace = u64_trace(&w).ok_or(P3Error::InvalidWitness)?;
            prove_air!(U64Air, trace, &p)
        }
        (AirKind::U80Add, Prepared::U80(w, p)) => {
            let trace = u80_trace(&w).ok_or(P3Error::InvalidWitness)?;
            prove_air!(U80Air, trace, &p)
        }
        (AirKind::HashChain, Prepared::Chain(w, p)) => {
            prove_air!(ChainAir, chain_trace(&w), &p)
        }
        (AirKind::U64Sub, Prepared::U64Sub(w, p)) => {
            let trace = u64_sub_trace(&w).ok_or(P3Error::InvalidWitness)?;
            prove_air!(U64SubAir, trace, &p)
        }
        _ => return Err(P3Error::InvalidParameter),
    };
    wrap_legacy_proof(spec, proof)
}

/// Prove with OS entropy. Used by the C ABI and production paths.
#[cfg(not(feature = "plonky3-verify-only"))]
pub fn prove_with_os_entropy(
    air_id: u32,
    revision: u32,
    witness: &[u8],
    public: &[u8],
) -> Result<Vec<u8>, P3Error> {
    let spec = lookup(air_id, revision).ok_or(P3Error::InvalidParameter)?;
    let prepared = prepare(spec, witness, public)?;
    let cfg = config_with_os_entropy().ok_or(P3Error::RandomFailed)?;
    prove_prepared(&cfg, spec, prepared)
}

/// Prove with a fixed seed. Only for reproducible fixtures and tests.
#[cfg(not(feature = "plonky3-verify-only"))]
pub fn prove_with_seed(
    air_id: u32,
    revision: u32,
    witness: &[u8],
    public: &[u8],
    seed: u64,
) -> Result<Vec<u8>, P3Error> {
    let spec = lookup(air_id, revision).ok_or(P3Error::InvalidParameter)?;
    let prepared = prepare(spec, witness, public)?;
    let cfg = config_with_seed(seed);
    prove_prepared(&cfg, spec, prepared)
}

fn decode_and_verify(
    cfg: &Plonky3Config,
    spec: AirSpec,
    proof_bytes: &[u8],
    public: &[u8],
) -> Result<(), P3Error> {
    let registered = registration(spec)?;
    if registered.security_bits < 128 {
        return Err(P3Error::VerificationFailed);
    }
    // Keep the codec as the structural authority for the legacy envelope and
    // its historical error mapping. The body is then verified through the
    // shared engine so the upstream verifier is called from exactly one place.
    codec::decode_proof(proof_bytes, spec).map_err(P3Error::from)?;
    let body = proof_bytes
        .get(LEGACY_HEADER_BYTES..)
        .ok_or(P3Error::InvalidLength)?;
    let public = decode_public_values(spec, public)?;
    match spec.kind {
        AirKind::Poseidon2Preimage => engine::verify_body(
            cfg,
            &super::air::Poseidon2PreimageAir,
            body,
            &public,
            registered.proof_shape,
        ),
        AirKind::Merkle1 => {
            engine::verify_body(cfg, &Merkle1Air, body, &public, registered.proof_shape)
        }
        AirKind::Merkle2 => {
            engine::verify_body(cfg, &Merkle2Air, body, &public, registered.proof_shape)
        }
        AirKind::U128Gadget => {
            engine::verify_body(cfg, &U128GadgetAir, body, &public, registered.proof_shape)
        }
        AirKind::Composite => {
            engine::verify_body(cfg, &CompositeAir, body, &public, registered.proof_shape)
        }
        AirKind::U64Add => engine::verify_body(cfg, &U64Air, body, &public, registered.proof_shape),
        AirKind::U80Add => engine::verify_body(cfg, &U80Air, body, &public, registered.proof_shape),
        AirKind::HashChain => {
            engine::verify_body(cfg, &ChainAir, body, &public, registered.proof_shape)
        }
        AirKind::U64Sub => {
            engine::verify_body(cfg, &U64SubAir, body, &public, registered.proof_shape)
        }
    }
}

/// Verify an envelope against independent expected public values.
pub fn verify_proof(
    air_id: u32,
    revision: u32,
    proof_bytes: &[u8],
    public: &[u8],
) -> Result<(), P3Error> {
    let spec = lookup(air_id, revision).ok_or(P3Error::InvalidParameter)?;
    let cfg = verifier_config();
    decode_and_verify(&cfg, spec, proof_bytes, public)
}

/// Structural validation only. This never reports cryptographic success.
pub fn validate_proof_bytes(air_id: u32, revision: u32, proof_bytes: &[u8]) -> Result<(), P3Error> {
    let spec = lookup(air_id, revision).ok_or(P3Error::InvalidParameter)?;
    codec::decode_proof(proof_bytes, spec)
        .map(|_| ())
        .map_err(P3Error::from)
}

pub fn validate_public_bytes(air_id: u32, revision: u32, public: &[u8]) -> Result<(), P3Error> {
    let spec = lookup(air_id, revision).ok_or(P3Error::InvalidParameter)?;
    decode_public_values(spec, public).map(|_| ())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn registry_rejects_unknown_ids_and_revisions() {
        assert!(lookup(0, PROFILE_REVISION).is_none());
        assert!(lookup(AIR_COMPOSITE, PROFILE_REVISION + 1).is_none());
        assert!(lookup(AIR_MERKLE_PATH1, PROFILE_REVISION).is_some());
    }

    #[cfg(not(feature = "plonky3-verify-only"))]
    #[test]
    fn witness_length_checks_precede_allocations() {
        let err =
            prove_with_seed(AIR_POSEIDON2_PREIMAGE, PROFILE_REVISION, &[0; 7], &[], 1).unwrap_err();
        assert_eq!(err, P3Error::InvalidLength);
        let err = prove_with_seed(AIR_U128_GADGET, PROFILE_REVISION, &[0; 48], &[], 1).unwrap_err();
        assert_eq!(err, P3Error::InvalidLength);
    }
}
