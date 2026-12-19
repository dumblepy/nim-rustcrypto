//! Independent KAT for the Pasta / Zakura field-native keyed-sponge PRF.
//!
//! The reference below is a **copy** of the round structure in
//! `src/prf.rs::permute_native`. It uses the pinned upstream
//! `P128Pow5T3::constants()` (round constants and MDS) and a hand-written
//! full/partial round loop. It does **not** call `Pow5Chip`,
//! `PoseidonInstructions`, `PoseidonSpongeInstructions` or the production
//! `prf_native` to generate the expected value. `prf_native` is only used
//! afterwards as the second code path in the independent-implementation KAT.
//!
//! The seven fixed vectors are the self-generated regression vectors already
//! published in `docs/engineering/crypto-safety.md` and asserted in
//! `tests/prf.rs`. They are **not** third-party KATs. The edge cases below
//! (`0`, `1`, `p - 1` for key/domain/context and the non-canonical 32-byte key
//! encoding) are additive coverage, not a new third-party claim.
//!
//! # Single-`Fp` output limitation
//!
//! The profile returns a single `Fp`. Its generic PRF advantage is about
//! `2^-127.5`, so this implementation **must not** be described as strict
//! 128-bit security. No test below asserts a strict 128-bit margin; see
//! `docs/engineering/crypto-safety.md` for the non-claim.

use halo2_gadgets::poseidon::primitives::{P128Pow5T3, Spec};
use halo2_proofs::arithmetic::Field;
use halo2_proofs::pasta::Fp;
use halo2_proofs::pasta::group::ff::PrimeField;
use rust_crypto_ffi::zakura::codec::{decode_field, encode_field};
use zakura_external_circuit::prf::{
    CAPACITY_TAG_ASCII, FULL_ROUNDS, PARTIAL_ROUNDS, RATE, STATE_WIDTH, capacity_for_key,
    prf_native,
};

/// The documented profile ASCII, copied locally so the reference derives the
/// capacity tag itself instead of reading the precomputed `CAPACITY_TAG`.
const PROFILE_ASCII: &[u8] = b"RCG-PASTA-PRF-CAP/v1";

fn pow5(value: Fp) -> Fp {
    let square = value * value;
    square * square * value
}

fn apply_mds(state: &mut [Fp; STATE_WIDTH], mds: &[[Fp; STATE_WIDTH]; STATE_WIDTH]) {
    let mut next = [Fp::ZERO; STATE_WIDTH];
    for (row, output) in mds.iter().zip(next.iter_mut()) {
        *output = row
            .iter()
            .zip(state.iter())
            .fold(Fp::ZERO, |acc, (coefficient, word)| {
                acc + *coefficient * *word
            });
    }
    *state = next;
}

/// Independent hand-written `P128Pow5T3` permutation.
///
/// This is a direct transcription of the published full/partial round
/// structure using the upstream constants. It is not a new permutation.
fn reference_permute(state: &mut [Fp; STATE_WIDTH]) {
    let (round_constants, mds, _) = <P128Pow5T3 as Spec<Fp, STATE_WIDTH, RATE>>::constants();
    let half_full = FULL_ROUNDS / 2;

    let full_round = |state: &mut [Fp; STATE_WIDTH], rc: &[Fp; STATE_WIDTH]| {
        for (word, constant) in state.iter_mut().zip(rc.iter()) {
            *word = pow5(*word + *constant);
        }
        apply_mds(state, &mds);
    };
    let partial_round = |state: &mut [Fp; STATE_WIDTH], rc: &[Fp; STATE_WIDTH]| {
        for (word, constant) in state.iter_mut().zip(rc.iter()) {
            *word += *constant;
        }
        state[0] = pow5(state[0]);
        apply_mds(state, &mds);
    };

    for rc in round_constants.iter().take(half_full) {
        full_round(state, rc);
    }
    for rc in round_constants.iter().skip(half_full).take(PARTIAL_ROUNDS) {
        partial_round(state, rc);
    }
    for rc in round_constants.iter().skip(half_full + PARTIAL_ROUNDS) {
        full_round(state, rc);
    }
}

/// Derive the capacity tag from the documented ASCII, independently of the
/// `CAPACITY_TAG` constant in `src/prf.rs`.
fn reference_capacity_tag() -> Fp {
    let mut bytes = [0u8; 32];
    bytes[..PROFILE_ASCII.len()].copy_from_slice(PROFILE_ASCII);
    Fp::from_repr(bytes).expect("the 20-byte profile tag is canonical")
}

/// Independent native PRF: `[0, 0, key + tag]`, absorb `domain`/`context`,
/// one permutation, output `state[0]`.
fn reference_prf(key: Fp, domain: Fp, context: Fp) -> Fp {
    let mut state = [Fp::ZERO, Fp::ZERO, key + reference_capacity_tag()];
    state[0] += domain;
    state[1] += context;
    reference_permute(&mut state);
    state[0]
}

const KEY_A: Fp = Fp::from_raw([
    0x0123_4567_89ab_cdef,
    0xfedc_ba98_7654_3210,
    0x0f1e_2d3c_4b5a_6978,
    0x0011_2233_4455_6677,
]);

const DOMAIN_A: Fp = Fp::from_raw([
    0x9e37_79b9_7f4a_7c15,
    0xbf58_476d_1ce4_e5b9,
    0x94d0_49bb_1331_11eb,
    0x0000_0000_0000_0001,
]);

const CONTEXT_A: Fp = Fp::from_raw([
    0xdead_beef_cafe_babe,
    0x0000_0000_0000_0000,
    0x1111_2222_3333_4444,
    0x0000_0000_0000_0002,
]);

const DOMAIN_B: Fp = Fp::from_raw([
    0x5555_5555_5555_5555,
    0xaaaa_aaaa_aaaa_aaaa,
    0x0f0f_0f0f_0f0f_0f0f,
    0x0000_0000_0000_0003,
]);

const CONTEXT_B: Fp = Fp::from_raw([
    0x1234_5678_9abc_def0,
    0x0fed_cba9_8765_4321,
    0x0000_0000_0000_0000,
    0x0000_0000_0000_0004,
]);

/// Same seven cases as `tests/prf.rs::kat_cases`.
fn kat_cases() -> [(Fp, Fp, Fp); 7] {
    [
        (Fp::ZERO, Fp::ZERO, Fp::ZERO),
        (Fp::ONE, Fp::ZERO, Fp::ZERO),
        (-Fp::ONE, Fp::from(7), Fp::from(9)),
        (KEY_A, DOMAIN_A, CONTEXT_A),
        (KEY_A, DOMAIN_B, CONTEXT_A),
        (KEY_A, DOMAIN_A, CONTEXT_B),
        (-Fp::from(2), DOMAIN_B, CONTEXT_B),
    ]
}

/// The seven fixed regression vectors from `docs/engineering/crypto-safety.md`
/// (identical to `tests/prf.rs::KAT_EXPECTED`). Quoted, not regenerated.
const DOCUMENTED_KAT_EXPECTED: [&str; 7] = [
    // (0, 0, 0)
    "07bcdd4fe3336c6475454413bc89ffc9fdd4151d07bb35ed204b15196d41a678",
    // (1, 0, 0)
    "1c2451e564244a6cc1f8af8a1c590ca6fbc91dc2095552dac3e537d6c4c6ec52",
    // (p - 1, 7, 9)
    "0857f34bf5467b3b2b14b5a5143d38709e9f377f3b8a11d60704fa262c13af82",
    // (KEY_A, DOMAIN_A, CONTEXT_A)
    "19b72220ca6742c2e30534d7b23d198f8b1d8e4e68ed7bec574b59ee96d4bbf5",
    // (KEY_A, DOMAIN_B, CONTEXT_A) -- domain change
    "2bc8eb7afe1d0f157e1ded8c0f66db4d4472ffb1b28c02e779377c9ef9602cd6",
    // (KEY_A, DOMAIN_A, CONTEXT_B) -- context change
    "06966f4d90e71001023bc9ce5977e0c95a59ee75f6e9c637e614532dee85110f",
    // (p - 2, DOMAIN_B, CONTEXT_B)
    "04fc9790605f57372821fe8348b44ec97abeeaf080436f1a5d4e898efd1dec79",
];

fn hex(value: Fp) -> String {
    encode_field(value)
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect()
}

#[test]
fn profile_constants_match_the_published_p128pow5t3_profile() {
    assert_eq!(STATE_WIDTH, 3);
    assert_eq!(RATE, 2);
    assert_eq!(FULL_ROUNDS, 8);
    assert_eq!(PARTIAL_ROUNDS, 56);
    assert_eq!(CAPACITY_TAG_ASCII, PROFILE_ASCII);
    assert_eq!(reference_capacity_tag(), capacity_for_key(Fp::ZERO));
    assert_ne!(reference_capacity_tag(), Fp::ZERO);
}

#[test]
fn independent_reference_reproduces_the_documented_vectors() {
    for (index, ((key, domain, context), expected)) in kat_cases()
        .into_iter()
        .zip(DOCUMENTED_KAT_EXPECTED)
        .enumerate()
    {
        // Generation path: independent hand-written reference only.
        let independent = reference_prf(key, domain, context);
        assert_eq!(
            hex(independent),
            expected,
            "independent reference drifted from the documented vector {index}"
        );

        // Comparison path: the production helper must agree with both.
        assert_eq!(
            prf_native(key, domain, context),
            independent,
            "prf_native != independent reference for vector {index}"
        );
    }
}

#[test]
fn independent_reference_matches_native_on_key_domain_and_context_edges() {
    let edge = [Fp::ZERO, Fp::ONE, -Fp::ONE];
    for key in edge {
        for domain in edge {
            for context in edge {
                assert_eq!(
                    reference_prf(key, domain, context),
                    prf_native(key, domain, context),
                    "independent reference != native for key={key:?} domain={domain:?} context={context:?}"
                );
            }
        }
    }
}

#[test]
fn key_domain_and_context_mutations_change_the_independent_output() {
    let base = reference_prf(KEY_A, DOMAIN_A, CONTEXT_A);
    assert_ne!(reference_prf(KEY_A + Fp::ONE, DOMAIN_A, CONTEXT_A), base);
    assert_ne!(reference_prf(KEY_A, DOMAIN_A + Fp::ONE, CONTEXT_A), base);
    assert_ne!(reference_prf(KEY_A, DOMAIN_A, CONTEXT_A + Fp::ONE), base);
}

#[test]
fn noncanonical_32_byte_key_encoding_is_rejected() {
    // `decode_field` is the canonical key-byte boundary used by consumers.
    for key in [Fp::ZERO, Fp::ONE, -Fp::ONE, KEY_A] {
        let bytes = encode_field(key);
        assert_eq!(decode_field(&bytes), Ok(key), "canonical key roundtrip");
    }

    // `0xff..ff` is far above the Pasta `Fp` modulus.
    assert!(
        decode_field(&[0xff; 32]).is_err(),
        "all-ones 32-byte key must be rejected as non-canonical"
    );

    // Pasta `Fp` modulus itself (`p`) is the first non-canonical big-endian
    // value. The canonical `p - 1` immediately below it is accepted.
    const P_BE: [u8; 32] = [
        0x40, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x22, 0x46, 0x98, 0xfc, 0x09, 0x4c, 0xf9, 0x1b, 0x99, 0x2d, 0x30, 0xed, 0x00, 0x00,
        0x00, 0x01,
    ];
    assert!(
        decode_field(&P_BE).is_err(),
        "the field modulus p must be rejected, not reduced"
    );
    let mut p_minus_one_be = P_BE;
    p_minus_one_be[31] = 0x00;
    assert_eq!(decode_field(&p_minus_one_be), Ok(-Fp::ONE));
    assert!(decode_field(&P_BE[1..]).is_err(), "31-byte key rejected");
}

#[test]
fn output_is_exactly_one_field_element() {
    let output: Fp = reference_prf(KEY_A, DOMAIN_A, CONTEXT_A);
    assert_eq!(output, prf_native(KEY_A, DOMAIN_A, CONTEXT_A));
    assert_eq!(encode_field(output).len(), 32);
    // This test intentionally makes no strict-128-bit claim: the single `Fp`
    // output has a generic bound near `2^-127.5` (see `docs/engineering/crypto-safety.md`).
}
