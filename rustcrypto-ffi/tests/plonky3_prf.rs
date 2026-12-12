#![cfg(feature = "plonky3")]

//! Regression and AIR tests for the Goldilocks field-native keyed-sponge PRF.
//!
//! The KATs below are self-generated regression vectors from the pinned
//! upstream `Poseidon2Goldilocks<12>` permutation plus the documented keyed
//! sponge framing. They are **not** third-party known-answer tests and do not
//! establish an independent cryptanalytic claim.

use p3_air::{
    Air, AirBuilder, BaseAir, WindowAccess, check_all_constraints, get_symbolic_constraints,
};
use p3_field::{PrimeCharacteristicRing, PrimeField64};
use p3_matrix::dense::RowMajorMatrix;
use p3_uni_stark::AirLayout;
use rust_crypto_ffi::plonky3::{
    application_hash::SpongeBlock,
    application_prf::{
        PRF_CAPACITY_TAG, PRF_DOMAIN, PRF_MESSAGE_LEN, eval_prf, prf_bytes, prf_key_is_acceptable,
        prf_native, validate_prf_key, write_prf_row,
    },
    config::Val,
    profile::{DIGEST_BYTES, DIGEST_ELEMS},
};

struct Kat {
    key: u64,
    domain: u64,
    context: u64,
    digest: [u64; DIGEST_ELEMS],
}

/// Seven self-generated regression vectors. Cases 0..=4 vary the key
/// (including `0`, `1` and `p - 1`), case 5 changes the domain and case 6
/// changes the context relative to case 3.
const PRF_KATS: [Kat; 7] = [
    Kat {
        key: 0,
        domain: 1,
        context: 2,
        digest: [
            8357134084730328776,
            14288034824862893521,
            7646379158341751876,
            12298551932373121679,
        ],
    },
    Kat {
        key: 1,
        domain: 1,
        context: 2,
        digest: [
            10039373477632245954,
            10106805396500087646,
            3388097012999769986,
            5590571992380717672,
        ],
    },
    Kat {
        key: Val::ORDER_U64 - 1,
        domain: 1,
        context: 2,
        digest: [
            12225773347432431875,
            13606313627337758128,
            997320985747608433,
            2732935758158747015,
        ],
    },
    Kat {
        key: 0x0123_4567_89ab_cdef,
        domain: 0x0fed_cba9_8765_4321,
        context: 0x1111_2222_3333_4444,
        digest: [
            3249168590369625250,
            11721879300169547663,
            9265555574910196288,
            16794847251498113229,
        ],
    },
    Kat {
        key: 0xdead_beef_cafe_babe,
        domain: PRF_DOMAIN as u64,
        context: 0,
        digest: [
            16278202798116888830,
            1109843821160402003,
            10496159255155345674,
            9817388908655643098,
        ],
    },
    Kat {
        key: 0x0123_4567_89ab_cdef,
        domain: 0x0fed_cba9_8765_4322,
        context: 0x1111_2222_3333_4444,
        digest: [
            17249953075476008292,
            15850858131234099754,
            4770959350300548939,
            16562338668499976066,
        ],
    },
    Kat {
        key: 0x0123_4567_89ab_cdef,
        domain: 0x0fed_cba9_8765_4321,
        context: 0x1111_2222_3333_4445,
        digest: [
            14394047996038612378,
            9424104706636259264,
            6169890945511791543,
            5341729543585150188,
        ],
    },
];

const KEY_COL: usize = 0;
const DOMAIN_COL: usize = 1;
const CONTEXT_COL: usize = 2;
const HASH_COL: usize = 3;

fn trace_width() -> usize {
    HASH_COL + SpongeBlock::width()
}

/// One-row-layout AIR that constrains the keyed sponge and binds the returned
/// digest columns to public values.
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

fn honest_row(key: Val, domain: Val, context: Val) -> (Vec<Val>, [Val; DIGEST_ELEMS]) {
    let mut row = vec![Val::ZERO; trace_width()];
    row[KEY_COL] = key;
    row[DOMAIN_COL] = domain;
    row[CONTEXT_COL] = context;
    let digest = write_prf_row(&mut row[HASH_COL..], key, domain, context).unwrap();
    (row, digest)
}

fn passes(row: &[Val], digest: &[Val]) -> bool {
    check_all_constraints(
        &PrfAir,
        &RowMajorMatrix::new(row.to_vec(), trace_width()),
        digest,
        Some(1),
    )
    .is_ok()
}

/// Same keyed sponge without the public digest binding, used only to report
/// the absorption + permutation constraint count.
struct PrfCoreAir;

impl BaseAir<Val> for PrfCoreAir {
    fn width(&self) -> usize {
        trace_width()
    }

    fn num_public_values(&self) -> usize {
        0
    }

    fn main_next_row_columns(&self) -> Vec<usize> {
        Vec::new()
    }
}

impl<AB: AirBuilder<F = Val>> Air<AB> for PrfCoreAir {
    fn eval(&self, builder: &mut AB) {
        let local = builder.main().current_slice().to_vec();
        let _ = eval_prf(
            builder,
            &local[HASH_COL..],
            local[KEY_COL].into(),
            local[DOMAIN_COL].into(),
            local[CONTEXT_COL].into(),
        );
    }
}

#[test]
fn native_kats_match_the_pinned_regression_vectors() {
    for (index, kat) in PRF_KATS.iter().enumerate() {
        let key = Val::new(kat.key);
        let domain = Val::new(kat.domain);
        let context = Val::new(kat.context);
        let expected = kat.digest.map(Val::new);
        assert_eq!(
            prf_native(key, domain, context),
            expected,
            "native KAT {index}"
        );

        let digest_bytes = prf_bytes(
            key.as_canonical_u64().to_le_bytes(),
            domain.as_canonical_u64().to_le_bytes(),
            context.as_canonical_u64().to_le_bytes(),
        )
        .expect("canonical inputs");
        let expected_bytes = expected
            .iter()
            .flat_map(|value| value.as_canonical_u64().to_le_bytes())
            .collect::<Vec<_>>();
        assert_eq!(
            digest_bytes.as_slice(),
            expected_bytes.as_slice(),
            "byte KAT {index}"
        );
    }

    // The domain and context variants must change the output.
    assert_ne!(PRF_KATS[3].digest, PRF_KATS[5].digest);
    assert_ne!(PRF_KATS[3].digest, PRF_KATS[6].digest);
    // The keyed sponge is deterministic.
    let (key, domain, context) = (
        Val::new(PRF_KATS[3].key),
        Val::new(PRF_KATS[3].domain),
        Val::new(PRF_KATS[3].context),
    );
    assert_eq!(
        prf_native(key, domain, context),
        prf_native(key, domain, context)
    );
}

#[test]
fn wire_trace_matches_native_digest() {
    for kat in &PRF_KATS {
        let key = Val::new(kat.key);
        let domain = Val::new(kat.domain);
        let context = Val::new(kat.context);
        let (row, digest) = honest_row(key, domain, context);
        assert_eq!(digest, kat.digest.map(Val::new));
        assert_eq!(digest, prf_native(key, domain, context));
        assert_eq!(digest.len(), DIGEST_ELEMS);
        assert_eq!(DIGEST_BYTES, 32);
        assert_eq!(row.len(), trace_width());
        assert_eq!(
            SpongeBlock::blocks(PRF_MESSAGE_LEN),
            1,
            "PRF message is one block"
        );
    }
}

#[test]
fn air_accepts_honest_trace_and_rejects_key_domain_context_and_output_mutations() {
    let key = Val::new(0x0123_4567_89ab_cdef);
    let domain = Val::new(0x0fed_cba9_8765_4321);
    let context = Val::new(0x1111_2222_3333_4444);
    let (row, digest) = honest_row(key, domain, context);
    assert!(passes(&row, &digest), "honest PRF trace rejected");

    let mut wrong_key = row.clone();
    wrong_key[KEY_COL] += Val::ONE;
    assert!(!passes(&wrong_key, &digest), "wrong key was accepted");

    let mut wrong_domain = row.clone();
    wrong_domain[DOMAIN_COL] += Val::ONE;
    assert!(!passes(&wrong_domain, &digest), "wrong domain was accepted");

    let mut wrong_context = row.clone();
    wrong_context[CONTEXT_COL] += Val::ONE;
    assert!(
        !passes(&wrong_context, &digest),
        "wrong context was accepted"
    );

    for limb in 0..DIGEST_ELEMS {
        let mut wrong_output = digest;
        wrong_output[limb] += Val::ONE;
        assert!(
            !passes(&row, &wrong_output),
            "wrong public digest limb {limb} was accepted"
        );
    }

    // Recompute the public digest from a mutated digest column so only the
    // permutation constraint can reject the trace.
    let mut wrong_round = row.clone();
    wrong_round[HASH_COL + SpongeBlock::digest_offset()] += Val::ONE;
    let mutated_digest: [Val; DIGEST_ELEMS] =
        core::array::from_fn(|i| wrong_round[HASH_COL + SpongeBlock::digest_offset() + i]);
    assert_ne!(mutated_digest, digest);
    assert!(
        !passes(&wrong_round, &mutated_digest),
        "mutated final permutation state was accepted"
    );
}

#[test]
fn byte_transport_is_canonical_and_fixed_width() {
    let order = Val::ORDER_U64.to_le_bytes();
    let max_field = (Val::ORDER_U64 - 1).to_le_bytes();
    let one = 1u64.to_le_bytes();

    assert!(prf_bytes(max_field, one, one).is_some());
    assert!(prf_bytes(order, one, one).is_none(), "non-canonical key");
    assert!(prf_bytes(one, order, one).is_none(), "non-canonical domain");
    assert!(
        prf_bytes(one, one, order).is_none(),
        "non-canonical context"
    );

    let output = prf_bytes(one, one, one).unwrap();
    assert_eq!(output.len(), DIGEST_BYTES);
    assert_eq!(output.len(), 32);
    assert_eq!(
        prf_native(Val::ONE, Val::ONE, Val::ONE)
            .iter()
            .flat_map(|value| value.as_canonical_u64().to_le_bytes())
            .collect::<Vec<_>>(),
        output
    );
}

#[test]
fn key_policy_rejects_zero_and_capacity_collision_only() {
    assert!(!prf_key_is_acceptable(Val::ZERO));
    assert!(!validate_prf_key(Val::ZERO));
    assert!(!prf_key_is_acceptable(-PRF_CAPACITY_TAG));
    assert!(!validate_prf_key(-PRF_CAPACITY_TAG));

    // Canonical non-degenerate keys are accepted by the circuit/API. The KAT
    // with key 0 still computes natively; only the high-level policy rejects it.
    for kat in &PRF_KATS {
        let key = Val::new(kat.key);
        if key != Val::ZERO && key + PRF_CAPACITY_TAG != Val::ZERO {
            assert!(prf_key_is_acceptable(key));
        }
    }
    assert!(prf_key_is_acceptable(Val::ONE));
    assert!(prf_key_is_acceptable(Val::new(0xdead_beef_cafe_babe)));
}

#[test]
fn profile_domain_and_capacity_tag_are_fixed_and_distinct() {
    assert_eq!(PRF_DOMAIN, 0x5052_4631);
    assert_eq!(PRF_MESSAGE_LEN, 2);
    assert_eq!(
        PRF_CAPACITY_TAG.as_canonical_u64(),
        u64::from_le_bytes(*b"RCG-GOLD")
    );
    assert_ne!(PRF_DOMAIN, 42);
    assert_ne!(PRF_DOMAIN, 0x1020);
    assert_ne!(PRF_CAPACITY_TAG, Val::ZERO);
}

#[test]
fn constraint_count_is_measured() {
    let layout = AirLayout::from_air(&PrfCoreAir);
    let core_count = get_symbolic_constraints(&PrfCoreAir, layout).len();
    // Exactly one permutation (30 rounds x 12 state lanes) and one Pad10 block
    // absorption (8 rate lanes + 4 capacity lanes).
    assert_eq!(core_count, 30 * 12 + 12);

    let layout = AirLayout::from_air(&PrfAir);
    let count = get_symbolic_constraints(&PrfAir, layout).len();
    // Four additional public digest bindings.
    assert_eq!(count, core_count + DIGEST_ELEMS);
    println!("prf core constraint count = {core_count}, with public binding = {count}");
}
