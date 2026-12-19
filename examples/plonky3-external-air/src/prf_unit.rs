//! Single-AIR PRF unit statement for the Goldilocks multi-context profile.
//!
//! This is a consumer example built on the R01 field-native keyed sponge
//! (`application_prf`, profile revision 3). It is a **new** AIR with its own
//! id, revision, descriptor, layout and shape. It does not edit or reinterpret
//! the composite `SpendU128Prf` AIR 8 (`0x2_0003` for P2 is a different
//! namespace); `application_prf::eval_prf_multi` is reused unchanged.
//!
//! Statement:
//!
//! ```text
//! public  = prf_digest = PRF_multi(key, domain, context)
//! witness = key[0..3] || domain || context[0..4]     (all canonical LE)
//! ```
//!
//! The witness is exactly 64 bytes: three canonical little-endian Goldilocks
//! key limbs (24 B), one canonical domain field (8 B) and four canonical
//! context fields in canonical order (32 B). The public statement is the four
//! digest limbs (32 B).
//!
//! Relations (all in-AIR, no host prechecks):
//!
//! - Every one of the 128 trace rows applies `application_prf::eval_prf_multi`
//!   to the row's key, domain and context cells. The gadget absorbs
//!   `[domain, context[0], context[1], context[2], context[3]]` with the fixed
//!   profile padding domain `PRF_MULTI_DOMAIN` and constrains the pinned
//!   Poseidon2 permutation and the keyed capacity lanes.
//! - The first row binds the gadget digest to all four public digest limbs.
//!
//! No selector is required: the honest row is repeated 128 times and every row
//! is fully constrained. The AIR therefore constrains every key limb, the
//! domain, every context limb and every output limb through the permutation,
//! not through a host-only check or a free witness cell.
//!
//! # Security scope
//!
//! Experimental only. The statement is a single self-generated PRF unit
//! evaluation; it is not a third-party KAT, not an audit and not a production
//! or strict-128-bit claim. See `docs/engineering/prf-unit-real-proof.md`.
//! The composite AIR 8 remains the only PRF composite: this unit AIR is a
//! protocol-neutral consumer example.

use p3_air::{Air, AirBuilder, BaseAir, WindowAccess};
use rust_crypto_ffi::plonky3::{
    application::ApprovedAir,
    application_hash::SpongeBlock,
    application_prf::{PRF_CONTEXT_ELEMS, PRF_KEY_ELEMS, eval_prf_multi},
    config::Val,
    descriptor::{AirDescriptor, AirLimits, AirShape, SchemaField, ValueEncoding},
};
#[cfg(not(feature = "verify-only"))]
use {
    p3_field::{PrimeCharacteristicRing, PrimeField64},
    p3_matrix::dense::RowMajorMatrix,
    rust_crypto_ffi::plonky3::{
        application::ProverAir,
        application_prf::{PrfKey, prf_native_multi, write_prf_row_multi},
        error::P3Error,
        profile::decode_field_elem,
    },
};

use crate::{DEPENDENCY_DIGEST, SOURCE_DIGEST};

/// AIR id. It is deliberately distinct from the composite AIR 8 and from the
/// legacy AIRs 1-7.
pub const AIR_ID: u32 = 9;

/// AIR revision scoped by [`AIR_ID`].
pub const AIR_REVISION: u32 = 1;

/// Base trace height.
pub const TRACE_ROWS: usize = 128;

/// Number of public statement fields: the four PRF digest limbs.
pub const PUBLIC_COUNT: usize = 4;

// Trace column layout: key limbs, domain, context limbs, one full sponge block.
const KEY_COL: usize = 0;
const DOMAIN_COL: usize = KEY_COL + PRF_KEY_ELEMS;
const CONTEXT_COL: usize = DOMAIN_COL + 1;
const HASH_COL: usize = CONTEXT_COL + PRF_CONTEXT_ELEMS;
pub const TRACE_WIDTH: usize = HASH_COL + SpongeBlock::width();

/// Absolute trace column of the first key limb.
pub const KEY_COLUMN: usize = KEY_COL;
/// Absolute trace column of the message domain.
pub const DOMAIN_COLUMN: usize = DOMAIN_COL;
/// Absolute trace column of the first context limb (four contiguous limbs).
pub const CONTEXT_COLUMN: usize = CONTEXT_COL;
/// Absolute trace column of the sponge block.
pub const HASH_COLUMN: usize = HASH_COL;

// Witness byte offsets (canonical little-endian Goldilocks elements).
pub const WITNESS_KEY: usize = 0;
pub const WITNESS_DOMAIN: usize = WITNESS_KEY + PRF_KEY_ELEMS * 8;
pub const WITNESS_CONTEXT: usize = WITNESS_DOMAIN + 8;
pub const WITNESS_BYTES: usize = WITNESS_CONTEXT + PRF_CONTEXT_ELEMS * 8;

const fn schema(name: &'static str, encoding: ValueEncoding) -> SchemaField {
    SchemaField { name, encoding }
}

use ValueEncoding::{Digest4, Field};

/// Domain-separates a build-derived digest without losing its provenance: any
/// change to the hashed sources changes the derived value as well.
const fn mix_digest(mut digest: [u8; 32], tag: u8) -> [u8; 32] {
    let mut index = 0;
    while index < digest.len() {
        digest[index] ^= tag;
        index += 1;
    }
    digest
}

// The tags are distinct from the composite AIR 8 (`0xa5` / `0x5a`) and the
// fixed labels are distinct from every other consumer AIR.
const PRF_UNIT_SOURCE_DIGEST: [u8; 32] = mix_digest(SOURCE_DIGEST, 0x3c);
const PRF_UNIT_DEPENDENCY_DIGEST: [u8; 32] = mix_digest(DEPENDENCY_DIGEST, 0xc3);

static DESCRIPTOR: AirDescriptor = AirDescriptor {
    air_id: AIR_ID,
    air_revision: AIR_REVISION,
    source_digest: PRF_UNIT_SOURCE_DIGEST,
    layout_digest: *b"p3-prf-unit-layout-v1-0000000000",
    dependency_digest: PRF_UNIT_DEPENDENCY_DIGEST,
    context_digest: *b"rustcrypto-p3-prf-unit-layout-01",
    public_schema: &[schema("prf_digest", Digest4)],
    witness_schema: &[
        schema("prf_key0", Field),
        schema("prf_key1", Field),
        schema("prf_key2", Field),
        schema("prf_domain", Field),
        schema("prf_context0", Field),
        schema("prf_context1", Field),
        schema("prf_context2", Field),
        schema("prf_context3", Field),
    ],
    shape: AirShape {
        trace_rows: TRACE_ROWS as u32,
        committed_degree_bits: 8,
        trace_width: TRACE_WIDTH as u32,
        public_count: PUBLIC_COUNT as u32,
        // No degree-raising selector is used, so the S-box stays at degree 7.
        // This is the exact symbolic maximum enforced by the engine.
        max_constraint_degree: 7,
        constraint_count_bound: 8192,
        quotient_chunks: 16,
        next_row_columns: &[],
    },
    limits: AirLimits {
        witness_bytes: WITNESS_BYTES as u32,
        public_bytes: 62 + PUBLIC_COUNT as u32 * 8,
        max_proof_bytes: 1 << 20,
        max_decode_alloc_bytes: 2 << 20,
    },
};

pub struct PrfUnit;
pub struct PrfUnitAir;

impl ApprovedAir for PrfUnit {
    type Air = PrfUnitAir;

    fn descriptor() -> &'static AirDescriptor {
        &DESCRIPTOR
    }

    fn air() -> PrfUnitAir {
        PrfUnitAir
    }
}

impl BaseAir<Val> for PrfUnitAir {
    fn width(&self) -> usize {
        TRACE_WIDTH
    }

    fn num_public_values(&self) -> usize {
        PUBLIC_COUNT
    }

    fn main_next_row_columns(&self) -> Vec<usize> {
        Vec::new()
    }
}

impl<AB: AirBuilder<F = Val>> Air<AB> for PrfUnitAir {
    fn eval(&self, builder: &mut AB) {
        let local = builder.main().current_slice().to_vec();
        let public: [AB::PublicVar; PUBLIC_COUNT] =
            core::array::from_fn(|i| builder.public_values()[i]);

        let key: [AB::Expr; PRF_KEY_ELEMS] = core::array::from_fn(|i| local[KEY_COL + i].into());
        let domain: AB::Expr = local[DOMAIN_COL].into();
        let context: [AB::Expr; PRF_CONTEXT_ELEMS] =
            core::array::from_fn(|i| local[CONTEXT_COL + i].into());

        // Every row is a fully constrained PRF block; the honest fixture repeats
        // the same row. No selector is needed.
        let digest = eval_prf_multi(builder, &local[HASH_COL..], key, domain, context);

        let mut first = builder.when_first_row();
        for (limb, expected) in digest.into_iter().zip(public) {
            first.assert_eq(limb, expected);
        }
    }
}

/// Deterministic honest fixture: a canonical 64-byte witness and its canonical
/// public envelope.
#[cfg(not(feature = "verify-only"))]
pub fn fixture() -> (Vec<u8>, Vec<u8>) {
    use rust_crypto_ffi::plonky3::application::encode_public_values;

    let key = PrfKey::from_limbs([
        Val::new(0x0123_4567_89ab_cdef),
        Val::new(0xfedc_ba98_7654_3210),
        Val::new(0x0f1e_2d3c_4b5a_6978),
    ]);
    let domain = Val::new(0x0fed_cba9_8765_4321);
    let context = [
        Val::new(0x1111_2222_3333_4444),
        Val::new(0x5555_6666_7777_8888),
        Val::new(0x9999_aaaa_bbbb_cccc),
        Val::new(0xdddd_eeee_ffff_0000),
    ];
    let digest = prf_native_multi(&key, domain, &context);

    let mut witness = Vec::with_capacity(WITNESS_BYTES);
    witness.extend_from_slice(&key.to_canonical_bytes());
    witness.extend_from_slice(&domain.as_canonical_u64().to_le_bytes());
    for limb in context {
        witness.extend_from_slice(&limb.as_canonical_u64().to_le_bytes());
    }
    assert_eq!(witness.len(), WITNESS_BYTES);

    let public = digest.to_vec();
    assert_eq!(public.len(), PUBLIC_COUNT);
    let encoded = encode_public_values::<PrfUnit>(&public).expect("valid public values");
    (witness, encoded)
}

#[cfg(not(feature = "verify-only"))]
impl ProverAir for PrfUnit {
    type Witness = Vec<u8>;

    fn decode_witness(bytes: &[u8]) -> Result<Self::Witness, P3Error> {
        if bytes.len() != WITNESS_BYTES {
            return Err(P3Error::InvalidLength);
        }
        let key: [u8; PRF_KEY_ELEMS * 8] = bytes[WITNESS_KEY..WITNESS_DOMAIN]
            .try_into()
            .map_err(|_| P3Error::InvalidWitness)?;
        PrfKey::from_canonical_bytes(key).ok_or(P3Error::InvalidWitness)?;
        let _ = decode_field_elem(&bytes[WITNESS_DOMAIN..WITNESS_CONTEXT])
            .ok_or(P3Error::InvalidWitness)?;
        for chunk in bytes[WITNESS_CONTEXT..].chunks_exact(8) {
            let _ = decode_field_elem(chunk).ok_or(P3Error::InvalidWitness)?;
        }
        Ok(bytes.to_vec())
    }

    fn build_trace(
        witness: &Self::Witness,
        expected: &[Val],
    ) -> Result<RowMajorMatrix<Val>, P3Error> {
        if expected.len() != PUBLIC_COUNT {
            return Err(P3Error::InvalidPublicValues);
        }

        let encoded_key: [u8; PRF_KEY_ELEMS * 8] = witness[WITNESS_KEY..WITNESS_DOMAIN]
            .try_into()
            .map_err(|_| P3Error::InvalidWitness)?;
        let key = PrfKey::from_canonical_bytes(encoded_key).ok_or(P3Error::InvalidWitness)?;
        let domain = decode_field_elem(&witness[WITNESS_DOMAIN..WITNESS_CONTEXT])
            .ok_or(P3Error::InvalidWitness)?;
        let mut context = [Val::ZERO; PRF_CONTEXT_ELEMS];
        for (limb, chunk) in context
            .iter_mut()
            .zip(witness[WITNESS_CONTEXT..].chunks_exact(8))
        {
            *limb = decode_field_elem(chunk).ok_or(P3Error::InvalidWitness)?;
        }

        let mut trace = vec![Val::ZERO; TRACE_ROWS * TRACE_WIDTH];
        for r in 0..TRACE_ROWS {
            let row = &mut trace[r * TRACE_WIDTH..(r + 1) * TRACE_WIDTH];
            row[KEY_COL..KEY_COL + PRF_KEY_ELEMS].copy_from_slice(key.limbs());
            row[DOMAIN_COL] = domain;
            row[CONTEXT_COL..CONTEXT_COL + PRF_CONTEXT_ELEMS].copy_from_slice(&context);
            let _ = write_prf_row_multi(&mut row[HASH_COL..], &key, domain, &context)
                .ok_or(P3Error::InvalidWitness)?;
        }

        Ok(RowMajorMatrix::new(trace, TRACE_WIDTH))
    }
}
