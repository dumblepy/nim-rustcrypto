//! Consumer AIR test for the Goldilocks field-native keyed-sponge PRF.
//!
//! This crate is an external consumer of the library surface: it defines its own
//! one-row PRF AIR, calls `application_prf::eval_prf`, binds the digest columns
//! to public values and checks the constraints with `check_all_constraints`.
//! It does not add a fixed AIR or descriptor to the library.
//!
//! The construction is experimental and self-generated regression only; see
//! `docs/engineering/goldilocks-prf.md`.

use p3_air::{Air, AirBuilder, BaseAir, WindowAccess, check_all_constraints};
use p3_field::{PrimeCharacteristicRing, PrimeField64};
use p3_matrix::dense::RowMajorMatrix;
use rust_crypto_ffi::plonky3::{
    application_hash::SpongeBlock,
    application_prf::{
        PRF_CAPACITY_TAG, PRF_DOMAIN, eval_prf, prf_bytes, prf_key_is_acceptable, prf_native,
        write_prf_row,
    },
    config::Val,
    profile::{DIGEST_BYTES, DIGEST_ELEMS},
};

const TRACE_ROWS: usize = 128;

const KEY_COL: usize = 0;
const DOMAIN_COL: usize = 1;
const CONTEXT_COL: usize = 2;
const HASH_COL: usize = 3;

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
            local[KEY_COL].into(),
            local[DOMAIN_COL].into(),
            local[CONTEXT_COL].into(),
        );
        let mut first = builder.when_first_row();
        for (limb, expected) in digest.into_iter().zip(public) {
            first.assert_eq(limb, expected);
        }
    }
}

fn row(key: Val, domain: Val, context: Val) -> Vec<Val> {
    let mut row = vec![Val::ZERO; trace_width()];
    row[KEY_COL] = key;
    row[DOMAIN_COL] = domain;
    row[CONTEXT_COL] = context;
    let _ = write_prf_row(&mut row[HASH_COL..], key, domain, context).unwrap();
    row
}

fn trace(key: Val, domain: Val, context: Val) -> RowMajorMatrix<Val> {
    let row = row(key, domain, context);
    RowMajorMatrix::new(row.repeat(TRACE_ROWS), trace_width())
}

fn passes(trace: &RowMajorMatrix<Val>, digest: &[Val]) -> bool {
    check_all_constraints(&PrfAir, trace, digest, Some(1)).is_ok()
}

#[test]
fn prf_air_accepts_honest_trace_and_binds_public_digest() {
    let key = Val::new(0x0123_4567_89ab_cdef);
    let domain = Val::new(PRF_DOMAIN as u64);
    let context = Val::new(0x1111_2222_3333_4444);
    let honest = trace(key, domain, context);
    let digest = prf_native(key, domain, context);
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
fn prf_air_rejects_key_domain_and_context_mutations() {
    let key = Val::new(0xdead_beef_cafe_babe);
    let domain = Val::new(0x0fed_cba9_8765_4321);
    let context = Val::new(0x1111_2222_3333_4444);
    let digest = prf_native(key, domain, context);
    assert!(passes(&trace(key, domain, context), &digest));

    let mut wrong_key = trace(key, domain, context);
    for row in wrong_key.rows_mut() {
        row[KEY_COL] += Val::ONE;
    }
    assert!(
        !passes(&wrong_key, &digest),
        "wrong key was accepted by the consumer AIR"
    );

    let mut wrong_domain = trace(key, domain, context);
    for row in wrong_domain.rows_mut() {
        row[DOMAIN_COL] += Val::ONE;
    }
    assert!(
        !passes(&wrong_domain, &digest),
        "wrong domain was accepted by the consumer AIR"
    );

    let mut wrong_context = trace(key, domain, context);
    for row in wrong_context.rows_mut() {
        row[CONTEXT_COL] += Val::ONE;
    }
    assert!(
        !passes(&wrong_context, &digest),
        "wrong context was accepted by the consumer AIR"
    );
}

#[test]
fn consumer_uses_canonical_bytes_and_key_policy() {
    let key = Val::new(0x0123_4567_89ab_cdef);
    let domain = Val::new(PRF_DOMAIN as u64);
    let context = Val::new(0x1111_2222_3333_4444);
    let digest = prf_native(key, domain, context);
    let bytes = prf_bytes(
        key.as_canonical_u64().to_le_bytes(),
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

    assert!(prf_key_is_acceptable(key));
    assert!(!prf_key_is_acceptable(Val::ZERO));
    assert!(!prf_key_is_acceptable(-PRF_CAPACITY_TAG));
}
