#![cfg(feature = "plonky3")]

//! Independent KAT for the Goldilocks / Plonky3 keyed-sponge PRF.
//!
//! This file is deliberately separate from `tests/plonky3_prf.rs`. The
//! reference below computes the digest from the **pinned upstream Poseidon2
//! permutation** (`p3_goldilocks::default_goldilocks_poseidon2_12`) plus a
//! hand-written Pad10 framing. It does **not** import or call `SpongeBlock`,
//! `write_prf_row` or `eval_prf`, and it does not use `prf_native` to produce
//! the expected value. `prf_native` is only used afterwards to confirm that the
//! production helper agrees with the independent reference.
//!
//! The fixed vectors are the eight self-generated regression vectors already
//! published in `docs/engineering/goldilocks-prf.md` and asserted in
//! `tests/plonky3_prf.rs`. They are **not** third-party KATs. The additional
//! edge cases (each key limb and each of domain/context at `0`, `1`, `p - 1`)
//! are checked as an independent-implementation equality, not as new pinned
//! third-party vectors.

use p3_field::{PrimeCharacteristicRing, PrimeField64};
use p3_symmetric::Permutation;
use rust_crypto_ffi::plonky3::{
    application_prf::{
        PRF_CAPACITY_TAGS, PRF_CONTEXT_ELEMS, PRF_DOMAIN, PRF_KEY_ELEMS, PRF_MULTI_DOMAIN,
        PRF_MULTI_MESSAGE_LEN, PRF_MULTI_REVISION, PrfKey, prf_bytes, prf_bytes_multi,
        prf_native, prf_native_multi,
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

/// The eight fixed regression vectors from `docs/engineering/goldilocks-prf.md`
/// (identical to the table in `tests/plonky3_prf.rs`). Quoted, not regenerated.
const DOCUMENTED_KATS: [Kat; 8] = [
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

/// Independent reference: only the pinned upstream permutation and the
/// documented framing. `SpongeBlock` / `write_prf_row` / `eval_prf` are not
/// imported in this file and therefore cannot be used to generate values.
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

fn base_key() -> PrfKey {
    PrfKey::from_limbs([
        Val::new(0x0123_4567_89ab_cdef),
        Val::new(0xfedc_ba98_7654_3210),
        Val::new(0x0f1e_2d3c_4b5a_6978),
    ])
}

fn p_minus_one() -> Val {
    Val::new(Val::ORDER_U64 - 1)
}

#[test]
fn profile_shape_is_fixed() {
    assert_eq!(PRF_KEY_ELEMS, 3);
    assert_eq!(DIGEST_ELEMS, 4);
    assert_eq!(DIGEST_BYTES, 32);
    assert_eq!(RATE, 8);
    assert_eq!(STATE_WIDTH, 12);
    assert_eq!(PRF_DOMAIN, 0x5052_4632);
    for i in 0..PRF_KEY_ELEMS {
        for j in (i + 1)..PRF_KEY_ELEMS {
            assert_ne!(PRF_CAPACITY_TAGS[i], PRF_CAPACITY_TAGS[j]);
        }
        assert_ne!(PRF_CAPACITY_TAGS[i], Val::ZERO);
    }
}

#[test]
fn independent_reference_reproduces_the_documented_vectors() {
    for (index, kat) in DOCUMENTED_KATS.iter().enumerate() {
        let key = PrfKey::from_limbs(kat.key.map(Val::new));
        let domain = Val::new(kat.domain);
        let context = Val::new(kat.context);

        // Generation path: independent reference only.
        let independent = reference_prf(key.limbs(), domain, context);
        assert_eq!(
            independent,
            kat.digest.map(Val::new),
            "independent reference drifted from the documented vector {index}"
        );

        // Comparison path: the production helper must agree with both.
        assert_eq!(
            prf_native(&key, domain, context),
            independent,
            "prf_native != independent reference for vector {index}"
        );
    }
}

#[test]
fn independent_reference_matches_native_on_every_key_limb_edge() {
    let domain = Val::new(0x0fed_cba9_8765_4321);
    let context = Val::new(0x1111_2222_3333_4444);
    let base = base_key().limbs().to_owned();

    for lane in 0..PRF_KEY_ELEMS {
        for value in [Val::ZERO, Val::ONE, p_minus_one()] {
            let mut limbs = base;
            limbs[lane] = value;
            let key = PrfKey::from_limbs(limbs);
            assert_eq!(
                reference_prf(key.limbs(), domain, context),
                prf_native(&key, domain, context),
                "independent reference != native for key limb {lane} = {value:?}"
            );
        }
    }
}

#[test]
fn independent_reference_matches_native_on_domain_and_context_edges() {
    let key = base_key();
    for domain in [Val::ZERO, Val::ONE, p_minus_one()] {
        for context in [Val::ZERO, Val::ONE, p_minus_one()] {
            assert_eq!(
                reference_prf(key.limbs(), domain, context),
                prf_native(&key, domain, context),
                "independent reference != native for domain={domain:?} context={context:?}"
            );
        }
    }
}

#[test]
fn key_domain_and_context_mutations_change_the_independent_output() {
    let key = base_key();
    let domain = Val::new(0x0fed_cba9_8765_4321);
    let context = Val::new(0x1111_2222_3333_4444);
    let base = reference_prf(key.limbs(), domain, context);

    for lane in 0..PRF_KEY_ELEMS {
        let mut limbs = *key.limbs();
        limbs[lane] += Val::ONE;
        assert_ne!(
            reference_prf(&limbs, domain, context),
            base,
            "key limb {lane} mutation did not change the digest"
        );
    }
    assert_ne!(
        reference_prf(key.limbs(), domain + Val::ONE, context),
        base,
        "domain mutation did not change the digest"
    );
    assert_ne!(
        reference_prf(key.limbs(), domain, context + Val::ONE),
        base,
        "context mutation did not change the digest"
    );

    // The output is four separate limbs; every limb participates in the
    // returned digest (the AIR-level public-limb mutation test lives in
    // `tests/plonky3_prf.rs`).
    assert_eq!(base.len(), DIGEST_ELEMS);
    for limb in base {
        assert_ne!(limb, Val::ZERO, "unexpected zero digest limb");
    }
}

#[test]
fn noncanonical_24_byte_keys_and_noncanonical_domain_context_are_rejected() {
    let one = 1u64.to_le_bytes();
    let order = Val::ORDER_U64.to_le_bytes();
    let key = base_key();
    let valid = key.to_canonical_bytes();

    assert_eq!(PrfKey::from_canonical_bytes(valid), Some(key));
    assert!(prf_bytes(&valid, one, one).is_some());

    // A single non-canonical limb (`>= p`) rejects the whole 24-byte key.
    for lane in 0..PRF_KEY_ELEMS {
        let mut bad = valid;
        bad[lane * 8..(lane + 1) * 8].copy_from_slice(&order);
        assert_eq!(
            PrfKey::from_canonical_bytes(bad),
            None,
            "non-canonical key limb {lane} was accepted"
        );
        assert!(
            prf_bytes(&bad, one, one).is_none(),
            "prf_bytes accepted a non-canonical key limb {lane}"
        );
    }

    // Domain and context are exactly one canonical element each.
    assert!(prf_bytes(&valid, order, one).is_none());
    assert!(prf_bytes(&valid, one, order).is_none());
    assert!(prf_bytes(&valid, one, one).is_some());
}

// ---------------------------------------------------------------------------
// Multi-context profile revision 3
// ---------------------------------------------------------------------------

struct MultiKat {
    key: [u64; PRF_KEY_ELEMS],
    domain: u64,
    context: [u64; PRF_CONTEXT_ELEMS],
    digest: [u64; DIGEST_ELEMS],
}

/// The ten revision 3 vectors published in `docs/engineering/goldilocks-prf.md`
/// and pinned in `tests/plonky3_prf.rs`. Cases 0..=2 vary the first key limb,
/// case 3 is the base vector, 4..=7 mutate one context limb each, and 8/9 are
/// the removed linear-context collision pair.
const DOCUMENTED_MULTI_KATS: [MultiKat; 10] = [
    MultiKat {
        key: [0, 0, 0],
        domain: 1,
        context: [1, 2, 3, 4],
        digest: [
            3305044320301923053,
            11962005873414499407,
            2676026269810567557,
            9157442643593953552,
        ],
    },
    MultiKat {
        key: [1, 0, 0],
        domain: 1,
        context: [1, 2, 3, 4],
        digest: [
            8587048397079966058,
            8394656717087163681,
            10767409968793475336,
            8556837648806906783,
        ],
    },
    MultiKat {
        key: [Val::ORDER_U64 - 1, 0, 0],
        domain: 1,
        context: [1, 2, 3, 4],
        digest: [
            4614418005523790891,
            11107465275196061309,
            11666584350377016465,
            15735588700267077636,
        ],
    },
    MultiKat {
        key: [
            0x0123_4567_89ab_cdef,
            0xfedc_ba98_7654_3210,
            0x0f1e_2d3c_4b5a_6978,
        ],
        domain: 0x0fed_cba9_8765_4321,
        context: [1, 2, 3, 4],
        digest: [
            13480527613606136895,
            15939670419587160323,
            13058639013799779497,
            8636267203482101652,
        ],
    },
    MultiKat {
        key: [
            0x0123_4567_89ab_cdef,
            0xfedc_ba98_7654_3210,
            0x0f1e_2d3c_4b5a_6978,
        ],
        domain: 0x0fed_cba9_8765_4321,
        context: [2, 2, 3, 4],
        digest: [
            11156470766640663994,
            15422038763509470440,
            9715857288981290164,
            7803926760356761352,
        ],
    },
    MultiKat {
        key: [
            0x0123_4567_89ab_cdef,
            0xfedc_ba98_7654_3210,
            0x0f1e_2d3c_4b5a_6978,
        ],
        domain: 0x0fed_cba9_8765_4321,
        context: [1, 3, 3, 4],
        digest: [
            11869387730567047507,
            13439492078680270284,
            8886321028094638014,
            8263525671129868939,
        ],
    },
    MultiKat {
        key: [
            0x0123_4567_89ab_cdef,
            0xfedc_ba98_7654_3210,
            0x0f1e_2d3c_4b5a_6978,
        ],
        domain: 0x0fed_cba9_8765_4321,
        context: [1, 2, 4, 4],
        digest: [
            7955058336703133594,
            1028192830253968798,
            3665467482409735197,
            2176301410622837514,
        ],
    },
    MultiKat {
        key: [
            0x0123_4567_89ab_cdef,
            0xfedc_ba98_7654_3210,
            0x0f1e_2d3c_4b5a_6978,
        ],
        domain: 0x0fed_cba9_8765_4321,
        context: [1, 2, 3, 5],
        digest: [
            7269509903283474767,
            6770785730177251674,
            14915969266641512384,
            16366401447531551487,
        ],
    },
    MultiKat {
        key: [
            0x0123_4567_89ab_cdef,
            0xfedc_ba98_7654_3210,
            0x0f1e_2d3c_4b5a_6978,
        ],
        domain: 1,
        context: [0, 1, 0, 0],
        digest: [
            11057925344027469273,
            9534876053143419372,
            15856672599500284685,
            7414164855224231675,
        ],
    },
    MultiKat {
        key: [
            0x0123_4567_89ab_cdef,
            0xfedc_ba98_7654_3210,
            0x0f1e_2d3c_4b5a_6978,
        ],
        domain: 1,
        context: [1 << 32, 0, 0, 0],
        digest: [
            17586393063674748578,
            835570365174814105,
            8823852342730615136,
            125854589186880692,
        ],
    },
];

/// Independent revision 3 reference: pinned upstream permutation plus a
/// hand-written Pad10 frame over `[domain, context[0..4]]`. Neither
/// `SpongeBlock` nor `prf_native_multi` is used to produce the expected value.
fn reference_prf_multi(
    key: &[Val; PRF_KEY_ELEMS],
    domain: Val,
    context: &[Val; PRF_CONTEXT_ELEMS],
) -> [Val; DIGEST_ELEMS] {
    let mut state = [Val::ZERO; STATE_WIDTH];
    for (lane, (limb, tag)) in key.iter().zip(PRF_CAPACITY_TAGS.iter()).enumerate() {
        state[RATE + lane] = *limb + *tag;
    }
    state[0] = domain;
    state[1..=PRF_CONTEXT_ELEMS].copy_from_slice(context);
    state[PRF_MULTI_MESSAGE_LEN] = Val::new(PRF_MULTI_DOMAIN as u64 + 1);
    for lane in PRF_MULTI_MESSAGE_LEN + 1..RATE {
        state[lane] = Val::ZERO;
    }
    p3_goldilocks::default_goldilocks_poseidon2_12().permute_mut(&mut state);
    core::array::from_fn(|i| state[i])
}

#[test]
fn multi_profile_shape_is_fixed_and_separate() {
    assert_eq!(PRF_MULTI_REVISION, 3);
    assert_eq!(PRF_CONTEXT_ELEMS, 4);
    assert_eq!(PRF_MULTI_MESSAGE_LEN, 5);
    assert_eq!(PRF_MULTI_DOMAIN, 0x5052_4633);
    assert_ne!(PRF_MULTI_DOMAIN, PRF_DOMAIN);
}

#[test]
fn independent_multi_reference_reproduces_the_documented_vectors() {
    for (index, kat) in DOCUMENTED_MULTI_KATS.iter().enumerate() {
        let key = PrfKey::from_limbs(kat.key.map(Val::new));
        let domain = Val::new(kat.domain);
        let context = kat.context.map(Val::new);

        let independent = reference_prf_multi(key.limbs(), domain, &context);
        assert_eq!(
            independent,
            kat.digest.map(Val::new),
            "independent multi reference drifted from documented vector {index}"
        );
        assert_eq!(
            prf_native_multi(&key, domain, &context),
            independent,
            "prf_native_multi != independent reference for vector {index}"
        );
    }
}

#[test]
fn independent_multi_reference_matches_native_on_context_and_domain_edges() {
    let key = base_key();
    for lane in 0..PRF_CONTEXT_ELEMS {
        for value in [Val::ZERO, Val::ONE, p_minus_one()] {
            let mut context = [Val::new(1), Val::new(2), Val::new(3), Val::new(4)];
            context[lane] = value;
            assert_eq!(
                reference_prf_multi(key.limbs(), Val::ONE, &context),
                prf_native_multi(&key, Val::ONE, &context),
                "context limb {lane} = {value:?}"
            );
        }
    }
    let context = [Val::new(1), Val::new(2), Val::new(3), Val::new(4)];
    for domain in [Val::ZERO, Val::ONE, p_minus_one()] {
        assert_eq!(
            reference_prf_multi(key.limbs(), domain, &context),
            prf_native_multi(&key, domain, &context),
            "domain {domain:?}"
        );
    }
}

#[test]
fn noncanonical_multi_context_bytes_are_rejected() {
    let key = base_key();
    let valid_key = key.to_canonical_bytes();
    let one = 1u64.to_le_bytes();
    let order = Val::ORDER_U64.to_le_bytes();
    let mut context = [one; PRF_CONTEXT_ELEMS];

    assert!(prf_bytes_multi(&valid_key, one, &context).is_some());
    for lane in 0..PRF_CONTEXT_ELEMS {
        let mut bad = context;
        bad[lane] = order;
        assert!(
            prf_bytes_multi(&valid_key, one, &bad).is_none(),
            "non-canonical context limb {lane} was accepted"
        );
    }
    assert!(prf_bytes_multi(&valid_key, order, &context).is_none());
    let mut bad_key = valid_key;
    bad_key[8..16].copy_from_slice(&order);
    assert!(prf_bytes_multi(&bad_key, one, &context).is_none());

    context[0] = one;
    assert_eq!(prf_bytes_multi(&valid_key, one, &context).unwrap().len(), DIGEST_BYTES);
}
