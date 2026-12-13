//! Consumer AIR test for the Goldilocks field-native keyed-sponge PRF.
//!
//! This crate is an external consumer of the library surface: it defines its own
//! one-row PRF AIR, calls `application_prf::eval_prf`, binds the digest columns
//! to public values and checks the constraints with `check_all_constraints`.
//! It does not add a fixed AIR or descriptor to the library.
//!
//! Profile revision 2 uses a typed three-element key (three key columns).
//! The construction is experimental and self-generated regression only; see
//! `docs/engineering/goldilocks-prf.md`.

use p3_air::{Air, AirBuilder, BaseAir, WindowAccess, check_all_constraints};
use p3_field::{PrimeCharacteristicRing, PrimeField64};
use p3_matrix::dense::RowMajorMatrix;
use rust_crypto_ffi::plonky3::{
    application_hash::SpongeBlock,
    application_prf::{
        PRF_CAPACITY_TAGS, PRF_DOMAIN, PRF_KEY_ELEMS, PrfKey, eval_prf, prf_bytes,
        prf_key_is_acceptable, prf_native, write_prf_row,
    },
    config::Val,
    profile::{DIGEST_BYTES, DIGEST_ELEMS},
};

const TRACE_ROWS: usize = 128;

const KEY_COLS: usize = PRF_KEY_ELEMS;
const DOMAIN_COL: usize = KEY_COLS;
const CONTEXT_COL: usize = KEY_COLS + 1;
const HASH_COL: usize = KEY_COLS + 2;

fn trace_width() -> usize {
    HASH_COL + SpongeBlock::width()
}

struct PrfAir;

impl BaseAir<Val> for PrfAir {
    fn width(&self) -> usize {
        trace_width()
    }

    fn num_public_values(&self) -> usize {
        DIGEST_ELEMS
    }

    fn main_next_row_columns(&self) -> Vec<usize> {
        Vec::new()
    }
}

impl<AB: AirBuilder<F = Val>> Air<AB> for PrfAir {
    fn eval(&self, builder: &mut AB) {
        let local = builder.main().current_slice().to_vec();
        let public: [AB::PublicVar; DIGEST_ELEMS] =
            core::array::from_fn(|i| builder.public_values()[i]);
        let digest = eval_prf(
            builder,
            &local[HASH_COL..],
            [
                local[0].into(),
                local[1].into(),
                local[2].into(),
            ],
            local[DOMAIN_COL].into(),
            local[CONTEXT_COL].into(),
        );
        let mut first = builder.when_first_row();
        for (limb, expected) in digest.into_iter().zip(public) {
            first.assert_eq(limb, expected);
        }
    }
}

fn row(key: &PrfKey, domain: Val, context: Val) -> Vec<Val> {
    let mut row = vec![Val::ZERO; trace_width()];
    row[..PRF_KEY_ELEMS].copy_from_slice(key.limbs());
    row[DOMAIN_COL] = domain;
    row[CONTEXT_COL] = context;
    let _ = write_prf_row(&mut row[HASH_COL..], key, domain, context).unwrap();
    row
}

fn trace(key: &PrfKey, domain: Val, context: Val) -> RowMajorMatrix<Val> {
    let row = row(key, domain, context);
    RowMajorMatrix::new(row.repeat(TRACE_ROWS), trace_width())
}

fn passes(trace: &RowMajorMatrix<Val>, digest: &[Val]) -> bool {
    check_all_constraints(&PrfAir, trace, digest, Some(1)).is_ok()
}

fn key() -> PrfKey {
    PrfKey::from_limbs([
        Val::new(0x0123_4567_89ab_cdef),
        Val::new(0xfedc_ba98_7654_3210),
        Val::new(0x0f1e_2d3c_4b5a_6978),
    ])
}

#[test]
fn prf_air_accepts_honest_trace_and_binds_public_digest() {
    let key = key();
    let domain = Val::new(PRF_DOMAIN as u64);
    let context = Val::new(0x1111_2222_3333_4444);
    let honest = trace(&key, domain, context);
    let digest = prf_native(&key, domain, context);
    assert_eq!(digest.len(), DIGEST_ELEMS);
    assert_eq!(DIGEST_BYTES, 32);
    assert!(
        passes(&honest, &digest),
        "honest consumer PRF trace was rejected"
    );

    for limb in 0..DIGEST_ELEMS {
        let mut wrong = digest;
        wrong[limb] += Val::ONE;
        assert!(
            !passes(&honest, &wrong),
            "wrong public digest limb {limb} was accepted"
        );
    }
}

#[test]
fn prf_air_rejects_all_key_lanes_domain_and_context_mutations() {
    let key = key();
    let domain = Val::new(0x0fed_cba9_8765_4321);
    let context = Val::new(0x1111_2222_3333_4444);
    let digest = prf_native(&key, domain, context);
    assert!(passes(&trace(&key, domain, context), &digest));

    for lane in 0..PRF_KEY_ELEMS {
        let mut wrong_key = trace(&key, domain, context);
        for row in wrong_key.rows_mut() {
            row[lane] += Val::ONE;
        }
        assert!(
            !passes(&wrong_key, &digest),
            "wrong key lane {lane} was accepted by the consumer AIR"
        );
    }

    let mut wrong_domain = trace(&key, domain, context);
    for row in wrong_domain.rows_mut() {
        row[DOMAIN_COL] += Val::ONE;
    }
    assert!(
        !passes(&wrong_domain, &digest),
        "wrong domain was accepted by the consumer AIR"
    );

    let mut wrong_context = trace(&key, domain, context);
    for row in wrong_context.rows_mut() {
        row[CONTEXT_COL] += Val::ONE;
    }
    assert!(
        !passes(&wrong_context, &digest),
        "wrong context was accepted by the consumer AIR"
    );

    // Mutate the final permutation state and bind the recomputed digest so only
    // the permutation constraint can reject the trace.
    let mut wrong_round = trace(&key, domain, context);
    for row in wrong_round.rows_mut() {
        row[HASH_COL + SpongeBlock::digest_offset()] += Val::ONE;
    }
    let mutated_digest: [Val; DIGEST_ELEMS] = {
        let first = wrong_round.row_slices().next().unwrap();
        core::array::from_fn(|i| first[HASH_COL + SpongeBlock::digest_offset() + i])
    };
    assert_ne!(mutated_digest, digest);
    assert!(
        !passes(&wrong_round, &mutated_digest),
        "mutated final permutation state was accepted"
    );
}

#[test]
fn consumer_uses_canonical_bytes_and_key_policy() {
    let key = key();
    let domain = Val::new(PRF_DOMAIN as u64);
    let context = Val::new(0x1111_2222_3333_4444);
    let digest = prf_native(&key, domain, context);
    let key_bytes = key.to_canonical_bytes();
    assert_eq!(PrfKey::from_canonical_bytes(key_bytes), Some(key.clone()));
    let bytes = prf_bytes(
        &key_bytes,
        domain.as_canonical_u64().to_le_bytes(),
        context.as_canonical_u64().to_le_bytes(),
    )
    .expect("canonical PRF inputs");
    assert_eq!(bytes.len(), DIGEST_BYTES);
    let expected = digest
        .iter()
        .flat_map(|value| value.as_canonical_u64().to_le_bytes())
        .collect::<Vec<_>>();
    assert_eq!(bytes.as_slice(), expected.as_slice());

    assert!(prf_key_is_acceptable(&key));
    assert!(!prf_key_is_acceptable(&PrfKey::from_limbs([
        Val::ZERO,
        Val::ZERO,
        Val::ZERO
    ])));
    for lane in 0..PRF_KEY_ELEMS {
        let mut limbs = [Val::ZERO; PRF_KEY_ELEMS];
        limbs[lane] = -PRF_CAPACITY_TAGS[lane];
        if lane == 0 {
            limbs[1] = Val::ONE;
        }
        assert!(!prf_key_is_acceptable(&PrfKey::from_limbs(limbs)));
    }

    let mut noncanonical = key_bytes;
    noncanonical[16..24].copy_from_slice(&Val::ORDER_U64.to_le_bytes());
    assert!(prf_bytes(&noncanonical, [0u8; 8], [0u8; 8]).is_none());
}
