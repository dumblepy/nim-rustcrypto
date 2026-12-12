#![cfg(feature = "plonky3")]

//! Regression and AIR tests for the Goldilocks field-native keyed-sponge PRF.
//!
//! Profile revision 2 uses a typed three-element key. The KATs below are
//! self-generated regression vectors from the pinned upstream
//! `Poseidon2Goldilocks<12>` permutation plus the documented keyed-sponge
//! framing. They are **not** third-party known-answer tests and do not establish
//! an independent cryptanalytic claim.
//!
//! The reference function in this file does not call `SpongeBlock`: it invokes
//! the pinned `p3_goldilocks::default_goldilocks_poseidon2_12` permutation
//! directly and hand-writes the Pad10 framing.

use p3_air::{
    Air, AirBuilder, BaseAir, WindowAccess, check_all_constraints, get_symbolic_constraints,
};
use p3_field::{PrimeCharacteristicRing, PrimeField64};
use p3_matrix::dense::RowMajorMatrix;
use p3_symmetric::Permutation;
use p3_uni_stark::AirLayout;
use rust_crypto_ffi::plonky3::{
    application_hash::SpongeBlock,
    application_prf::{
        PRF_CAPACITY_TAG_ASCII, PRF_CAPACITY_TAGS, PRF_DOMAIN, PRF_KEY_ELEMS, PRF_MESSAGE_LEN,
        PRF_REVISION, PrfKey, eval_prf, prf_bytes, prf_initial_state, prf_key_is_acceptable,
        prf_native, validate_prf_key, write_prf_row,
    },
    config::Val,
    profile::{DIGEST_BYTES, DIGEST_ELEMS, RATE, STATE_WIDTH},
};

struct Kat {
    key: [u64; PRF_KEY_ELEMS],
    domain: u64,
    context: u64,
    digest: [u64; DIGEST_ELEMS],
}

/// Eight self-generated regression vectors. Cases 0..=2 vary the first key
/// limb (`0`, `1`, `p - 1`), cases 3..=5 use a fixed random-looking key and
/// change key limbs 1 and 2, and cases 6/7 change only domain/context relative
/// to case 3.
const PRF_KATS: [Kat; 8] = [
    Kat {
        key: [0, 0, 0],
        domain: 1,
        context: 2,
        digest: [
            9170056273853795096,
            5866113785300664187,
            6474147754439024447,
            13436322583363621083,
        ],
    },
    Kat {
        key: [1, 0, 0],
        domain: 1,
        context: 2,
        digest: [
            4112840107294083569,
            9468894712922711837,
            542381484155466052,
            8515675694830181268,
        ],
    },
    Kat {
        key: [Val::ORDER_U64 - 1, 0, 0],
        domain: 1,
        context: 2,
        digest: [
            1485894423262164754,
            9455832132976049122,
            525869820407885228,
            16557517250113533029,
        ],
    },
    Kat {
        key: [
            0x0123_4567_89ab_cdef,
            0xfedc_ba98_7654_3210,
            0x0f1e_2d3c_4b5a_6978,
        ],
        domain: 0x0fed_cba9_8765_4321,
        context: 0x1111_2222_3333_4444,
        digest: [
            3831492418652283890,
            2935656925330016582,
            10683285679002195219,
            12187343228269656913,
        ],
    },
    Kat {
        key: [
            0x0123_4567_89ab_cdef,
            0xfedc_ba98_7654_3211,
            0x0f1e_2d3c_4b5a_6978,
        ],
        domain: 0x0fed_cba9_8765_4321,
        context: 0x1111_2222_3333_4444,
        digest: [
            14068473665015519620,
            15329113702843755756,
            15243989964873897374,
            14606555111615450030,
        ],
    },
    Kat {
        key: [
            0x0123_4567_89ab_cdef,
            0xfedc_ba98_7654_3210,
            0x0f1e_2d3c_4b5a_6979,
        ],
        domain: 0x0fed_cba9_8765_4321,
        context: 0x1111_2222_3333_4444,
        digest: [
            11792166444493929919,
            9429520186752293702,
            13899655051805448247,
            5175215939883164096,
        ],
    },
    Kat {
        key: [
            0x0123_4567_89ab_cdef,
            0xfedc_ba98_7654_3210,
            0x0f1e_2d3c_4b5a_6978,
        ],
        domain: 0x0fed_cba9_8765_4322,
        context: 0x1111_2222_3333_4444,
        digest: [
            10179998512321259527,
            13412805311959197070,
            633542399045805734,
            13662561906898977843,
        ],
    },
    Kat {
        key: [
            0x0123_4567_89ab_cdef,
            0xfedc_ba98_7654_3210,
            0x0f1e_2d3c_4b5a_6978,
        ],
        domain: 0x0fed_cba9_8765_4321,
        context: 0x1111_2222_3333_4445,
        digest: [
            3595488634510245266,
            16387823473134534023,
            7977506471679138744,
            18049559431676451472,
        ],
    },
];

const KEY_COLS: usize = PRF_KEY_ELEMS;
const DOMAIN_COL: usize = KEY_COLS;
const CONTEXT_COL: usize = KEY_COLS + 1;
const HASH_COL: usize = KEY_COLS + 2;

fn trace_width() -> usize {
    HASH_COL + SpongeBlock::width()
}

/// Independent reference: pinned upstream permutation, hand-written Pad10
/// framing, no `SpongeBlock` call.
fn reference_prf(key: &[Val; PRF_KEY_ELEMS], domain: Val, context: Val) -> [Val; DIGEST_ELEMS] {
    let mut state = [Val::ZERO; STATE_WIDTH];
    for (lane, (limb, tag)) in key.iter().zip(PRF_CAPACITY_TAGS.iter()).enumerate() {
        state[RATE + lane] = *limb + *tag;
    }
    // One partial Pad10 block: message [domain, context], sentinel domain + 1,
    // remaining rate lanes zero. `total_message_len = 2` is not a multiple of
    // RATE, so the capacity lanes are carried unchanged.
    state[0] = domain;
    state[1] = context;
    state[2] = Val::new(PRF_DOMAIN as u64 + 1);
    for lane in 3..RATE {
        state[lane] = Val::ZERO;
    }
    p3_goldilocks::default_goldilocks_poseidon2_12().permute_mut(&mut state);
    core::array::from_fn(|i| state[i])
}

/// One-row layout AIR that constrains the keyed sponge and binds the returned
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

fn honest_row(key: &PrfKey, domain: Val, context: Val) -> (Vec<Val>, [Val; DIGEST_ELEMS]) {
    let mut row = vec![Val::ZERO; trace_width()];
    row[..PRF_KEY_ELEMS].copy_from_slice(key.limbs());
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

/// Same keyed sponge without the public digest binding, used only to report the
/// absorption + permutation constraint count.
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
            [
                local[0].into(),
                local[1].into(),
                local[2].into(),
            ],
            local[DOMAIN_COL].into(),
            local[CONTEXT_COL].into(),
        );
    }
}

#[test]
fn revision_two_profile_is_fixed_and_old_profile_is_absent() {
    assert_eq!(PRF_REVISION, 2);
    assert_eq!(PRF_KEY_ELEMS, 3);
    assert_eq!(PRF_DOMAIN, 0x5052_4632);
    assert_ne!(PRF_DOMAIN, 0x5052_4631);
    assert_eq!(PRF_MESSAGE_LEN, 2);
    assert_eq!(PRF_CAPACITY_TAG_ASCII, b"RCG-GOLDILOCKS-PRF-CAP/v2");
    assert_eq!(PRF_CAPACITY_TAG_ASCII.len(), 25);

    for i in 0..PRF_KEY_ELEMS {
        for j in (i + 1)..PRF_KEY_ELEMS {
            assert_ne!(PRF_CAPACITY_TAGS[i], PRF_CAPACITY_TAGS[j]);
        }
        assert_ne!(PRF_CAPACITY_TAGS[i], Val::ZERO);
    }
    // The three tags are the little-endian chunks of the profile ASCII.
    assert_eq!(
        PRF_CAPACITY_TAGS[0].as_canonical_u64(),
        u64::from_le_bytes(*b"RCG-GOLD")
    );
    assert_eq!(
        PRF_CAPACITY_TAGS[1].as_canonical_u64(),
        u64::from_le_bytes(*b"ILOCKS-P")
    );
    assert_eq!(
        PRF_CAPACITY_TAGS[2].as_canonical_u64(),
        u64::from_le_bytes(*b"RF-CAP/v")
    );

    let key = PrfKey::from_limbs([Val::ONE, Val::ZERO, Val::ZERO]);
    let state = prf_initial_state(&key);
    assert_eq!(state[RATE], Val::ONE + PRF_CAPACITY_TAGS[0]);
    assert_eq!(state[RATE + 1], PRF_CAPACITY_TAGS[1]);
    assert_eq!(state[RATE + 2], PRF_CAPACITY_TAGS[2]);
    assert_eq!(state[RATE + 3], Val::ZERO);
}

#[test]
fn native_kats_match_the_pinned_regression_vectors_and_independent_reference() {
    for (index, kat) in PRF_KATS.iter().enumerate() {
        let key = PrfKey::from_limbs(kat.key.map(Val::new));
        let domain = Val::new(kat.domain);
        let context = Val::new(kat.context);
        let expected = kat.digest.map(Val::new);
        assert_eq!(
            prf_native(&key, domain, context),
            expected,
            "native KAT {index}"
        );
        assert_eq!(
            reference_prf(key.limbs(), domain, context),
            expected,
            "independent reference KAT {index}"
        );

        let key_bytes = key.to_canonical_bytes();
        assert_eq!(PrfKey::from_canonical_bytes(key_bytes), Some(key));
        let digest_bytes = prf_bytes(
            &key_bytes,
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

    // Key limb 1, key limb 2, domain and context variants must all change the
    // output relative to case 3.
    for index in [4usize, 5, 6, 7] {
        assert_ne!(PRF_KATS[3].digest, PRF_KATS[index].digest);
    }
    // The keyed sponge is deterministic.
    let (key, domain, context) = (
        PrfKey::from_limbs(PRF_KATS[3].key.map(Val::new)),
        Val::new(PRF_KATS[3].domain),
        Val::new(PRF_KATS[3].context),
    );
    assert_eq!(
        prf_native(&key, domain, context),
        prf_native(&key, domain, context)
    );
}

#[test]
fn wire_trace_matches_native_digest() {
    for kat in &PRF_KATS {
        let key = PrfKey::from_limbs(kat.key.map(Val::new));
        let domain = Val::new(kat.domain);
        let context = Val::new(kat.context);
        let (row, digest) = honest_row(&key, domain, context);
        assert_eq!(digest, kat.digest.map(Val::new));
        assert_eq!(digest, prf_native(&key, domain, context));
        assert_eq!(digest, reference_prf(key.limbs(), domain, context));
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
fn air_accepts_honest_trace_and_rejects_all_key_lanes_domain_context_and_output_mutations() {
    let key = PrfKey::from_limbs(PRF_KATS[3].key.map(Val::new));
    let domain = Val::new(PRF_KATS[3].domain);
    let context = Val::new(PRF_KATS[3].context);
    let (row, digest) = honest_row(&key, domain, context);
    assert!(passes(&row, &digest), "honest PRF trace rejected");

    for lane in 0..PRF_KEY_ELEMS {
        let mut wrong_key = row.clone();
        wrong_key[lane] += Val::ONE;
        assert!(
            !passes(&wrong_key, &digest),
            "wrong key lane {lane} was accepted"
        );
    }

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
    let one = 1u64.to_le_bytes();

    let max_key = PrfKey::from_limbs([Val::new(Val::ORDER_U64 - 1); PRF_KEY_ELEMS]);
    assert!(prf_bytes(&max_key.to_canonical_bytes(), one, one).is_some());

    let mut noncanonical_key = max_key.to_canonical_bytes();
    noncanonical_key[8..16].copy_from_slice(&order);
    assert!(
        prf_bytes(&noncanonical_key, one, one).is_none(),
        "non-canonical key limb"
    );

    let valid_key = PrfKey::from_limbs([Val::ONE, Val::ZERO, Val::ZERO]).to_canonical_bytes();
    assert!(prf_bytes(&valid_key, one, order).is_none(), "non-canonical domain");
    assert!(
        prf_bytes(&valid_key, one, one).is_some(),
        "canonical domain/context"
    );
    assert!(
        prf_bytes(&valid_key, order, one).is_none(),
        "non-canonical context"
    );

    let output = prf_bytes(&valid_key, one, one).unwrap();
    assert_eq!(output.len(), DIGEST_BYTES);
    assert_eq!(output.len(), 32);
    assert_eq!(
        prf_native(
            &PrfKey::from_limbs([Val::ONE, Val::ZERO, Val::ZERO]),
            Val::ONE,
            Val::ONE
        )
        .iter()
        .flat_map(|value| value.as_canonical_u64().to_le_bytes())
        .collect::<Vec<_>>(),
        output
    );
}

#[test]
fn key_policy_rejects_zero_and_capacity_collision_only() {
    let zero = PrfKey::from_limbs([Val::ZERO; PRF_KEY_ELEMS]);
    assert!(!prf_key_is_acceptable(&zero));
    assert!(!validate_prf_key(&zero));

    for lane in 0..PRF_KEY_ELEMS {
        let mut limbs = [Val::ZERO; PRF_KEY_ELEMS];
        limbs[lane] = -PRF_CAPACITY_TAGS[lane];
        if lane == 0 {
            limbs[1] = Val::ONE;
        }
        assert!(!prf_key_is_acceptable(&PrfKey::from_limbs(limbs)));
    }

    // The all-zero KAT is still computable natively; only the policy rejects it.
    assert_eq!(
        prf_native(&zero, Val::ONE, Val::new(2)),
        PRF_KATS[0].digest.map(Val::new)
    );
    for kat in &PRF_KATS {
        let key = PrfKey::from_limbs(kat.key.map(Val::new));
        let acceptable = kat.key.iter().any(|limb| *limb != 0)
            && kat
                .key
                .iter()
                .zip(PRF_CAPACITY_TAGS.iter())
                .all(|(limb, tag)| Val::new(*limb) + *tag != Val::ZERO);
        assert_eq!(prf_key_is_acceptable(&key), acceptable);
    }
    assert!(prf_key_is_acceptable(&PrfKey::from_limbs([
        Val::ONE,
        Val::ZERO,
        Val::ZERO
    ])));
    assert!(prf_key_is_acceptable(&PrfKey::from_limbs(
        [Val::new(0xdead_beef_cafe_babe), Val::ZERO, Val::ZERO]
    )));
}

#[test]
fn constraint_count_is_measured_and_unchanged() {
    let layout = AirLayout::from_air(&PrfCoreAir);
    let core_count = get_symbolic_constraints(&PrfCoreAir, layout).len();
    // Exactly one permutation (30 rounds x 12 state lanes) and one Pad10 block
    // absorption (8 rate lanes + 4 capacity lanes). The key has three limbs but
    // the capacity stays four lanes, so this is unchanged at 372.
    assert_eq!(core_count, 30 * 12 + 12);
    assert_eq!(core_count, 372);

    let layout = AirLayout::from_air(&PrfAir);
    let count = get_symbolic_constraints(&PrfAir, layout).len();
    // Four additional public digest bindings.
    assert_eq!(count, core_count + DIGEST_ELEMS);
    assert_eq!(count, 376);
    println!("prf core constraint count = {core_count}, with public binding = {count}");
}
