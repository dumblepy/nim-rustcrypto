//! End-to-end positive/negative tests for the native profile.
//!
//! These tests are intentionally small but exercise the real hiding PCS: proof
//! generation, canonical envelope round-trip, independent public values and
//! tamper rejection.
#![cfg(not(feature = "plonky3-verify-only"))]

use p3_field::PrimeField64;

use super::codec;
use super::config::Val;
use super::legacy_codec;
use super::profile::*;
use super::registry::*;

fn field_bytes(values: &[Val]) -> Vec<u8> {
    codec::encode_field_bytes(values)
}

fn public_bytes(spec: AirSpec, values: &[Val]) -> Vec<u8> {
    legacy_codec::encode_public(spec, values).expect("public envelope")
}

fn preimage_fixture() -> ([Val; RATE], Vec<u8>, Vec<u8>) {
    let preimage: [Val; RATE] = core::array::from_fn(|i| Val::new((i as u64) + 100));
    let digest = super::hash::compress(DOMAIN_PREIMAGE, &preimage);
    let witness = field_bytes(&preimage);
    let public = public_bytes(PREIMAGE_SPEC, &digest);
    (preimage, witness, public)
}

fn u128_fixture() -> (Vec<u8>, Vec<u8>) {
    let u = 0x1111_2222_3333_4444_5555_6666_7777_8888u128;
    let v = 0x9999_aaaa_bbbb_cccc_dddd_eeee_ffff_0000u128;
    let b = 0x0000_0001_0000_0002u128;
    let x = v; // select = true
    let out = x + b;
    let mut witness = Vec::with_capacity(49);
    witness.extend_from_slice(&u.to_le_bytes());
    witness.extend_from_slice(&v.to_le_bytes());
    witness.extend_from_slice(&b.to_le_bytes());
    witness.push(1);
    let low = |value: u128| Val::new((value & 0xffff_ffff_ffff_ffff) as u64);
    let high = |value: u128| Val::new((value >> 64) as u64);
    let public = public_bytes(U128_SPEC, &[low(x), high(x), low(out), high(out)]);
    (witness, public)
}

fn pack_directions(bits: &[bool]) -> Vec<u8> {
    let mut out = vec![0u8; bits.len().div_ceil(8)];
    for (i, bit) in bits.iter().enumerate() {
        if *bit {
            out[i / 8] |= 1 << (i % 8);
        }
    }
    out
}

fn merkle2_fixture() -> (Vec<u8>, Vec<u8>) {
    let leaf0 = [Val::new(1), Val::new(2), Val::new(3), Val::new(4)];
    let leaf1 = [Val::new(5), Val::new(6), Val::new(7), Val::new(8)];
    let mut path = [[[Val::new(0); DIGEST_ELEMS]; MERKLE_DEPTH]; 2];
    let mut direction = [[false; MERKLE_DEPTH]; 2];
    path[0][0] = leaf1;
    path[1][0] = leaf0;
    direction[1][0] = true;
    for level in 1..MERKLE_DEPTH {
        let sibling = [
            Val::new(level as u64 * 4 + 10),
            Val::new(level as u64 * 4 + 11),
            Val::new(level as u64 * 4 + 12),
            Val::new(level as u64 * 4 + 13),
        ];
        path[0][level] = sibling;
        path[1][level] = sibling;
        direction[0][level] = level % 2 == 1;
        direction[1][level] = level % 2 == 1;
    }
    let root = super::merkle::merkle2_root(&super::merkle::Merkle2Witness {
        leaf: [leaf0, leaf1],
        path,
        direction,
    });
    let mut witness = Vec::new();
    witness.extend_from_slice(&field_bytes(&leaf0));
    witness.extend_from_slice(&field_bytes(&leaf1));
    for lane in 0..2 {
        for level in 0..MERKLE_DEPTH {
            witness.extend_from_slice(&field_bytes(&path[lane][level]));
        }
    }
    witness.extend_from_slice(&pack_directions(&direction[0]));
    witness.extend_from_slice(&pack_directions(&direction[1]));
    let public = public_bytes(MERKLE2_SPEC, &root);
    (witness, public)
}

fn composite_fixture() -> (Vec<u8>, Vec<u8>) {
    let witness = super::composite::sample_witness(7);
    let public_values = super::composite::composite_public_values(&witness).expect("consistent");
    let mut bytes = Vec::new();
    let gadget = &witness.gadget;
    bytes.extend_from_slice(&gadget.u.to_le_bytes());
    bytes.extend_from_slice(&gadget.v.to_le_bytes());
    bytes.extend_from_slice(&gadget.b.to_le_bytes());
    bytes.push(if gadget.select { 1 } else { 0 });
    bytes.extend_from_slice(&field_bytes(&witness.leaf1));
    for level in 0..MERKLE_DEPTH - 1 {
        bytes.extend_from_slice(&field_bytes(&witness.path_upper[level]));
    }
    bytes.extend_from_slice(&pack_directions(&witness.direction_upper));
    (bytes, public_bytes(COMPOSITE_SPEC, &public_values))
}

#[test]
fn preimage_proof_roundtrip_and_tamper_rejection() {
    let (_preimage, witness, public) = preimage_fixture();
    let proof = prove_with_seed(
        AIR_POSEIDON2_PREIMAGE,
        PROFILE_REVISION,
        &witness,
        &public,
        11,
    )
    .expect("prove");
    assert!(proof.len() <= MAX_PROOF_BYTES);
    verify_proof(AIR_POSEIDON2_PREIMAGE, PROFILE_REVISION, &proof, &public).expect("verify");
    validate_proof_bytes(AIR_POSEIDON2_PREIMAGE, PROFILE_REVISION, &proof).expect("validate");

    // Wrong expected digest.
    let mut wrong_public = public.clone();
    wrong_public[26] ^= 1; // still canonical for this fixture
    assert_eq!(
        verify_proof(
            AIR_POSEIDON2_PREIMAGE,
            PROFILE_REVISION,
            &proof,
            &wrong_public
        ),
        Err(P3Error::VerificationFailed)
    );

    // Tampered proof body.
    let mut bad = proof.clone();
    let last = bad.len() - 1;
    bad[last] ^= 1;
    assert_eq!(
        verify_proof(AIR_POSEIDON2_PREIMAGE, PROFILE_REVISION, &bad, &public),
        Err(P3Error::VerificationFailed)
    );

    // Truncated envelope.
    assert!(
        verify_proof(
            AIR_POSEIDON2_PREIMAGE,
            PROFILE_REVISION,
            &proof[..proof.len() - 1],
            &public
        )
        .is_err()
    );
}

#[test]
fn proof_randomness_changes_bytes_but_both_verify() {
    let (_, witness, public) = preimage_fixture();
    let a = prove_with_seed(
        AIR_POSEIDON2_PREIMAGE,
        PROFILE_REVISION,
        &witness,
        &public,
        1,
    )
    .expect("prove a");
    let b = prove_with_seed(
        AIR_POSEIDON2_PREIMAGE,
        PROFILE_REVISION,
        &witness,
        &public,
        2,
    )
    .expect("prove b");
    assert_ne!(a, b, "hiding proofs must use fresh randomness");
    verify_proof(AIR_POSEIDON2_PREIMAGE, PROFILE_REVISION, &a, &public).unwrap();
    verify_proof(AIR_POSEIDON2_PREIMAGE, PROFILE_REVISION, &b, &public).unwrap();
}

#[test]
fn u128_proof_roundtrip() {
    let (witness, public) = u128_fixture();
    let proof =
        prove_with_seed(AIR_U128_GADGET, PROFILE_REVISION, &witness, &public, 21).expect("prove");
    verify_proof(AIR_U128_GADGET, PROFILE_REVISION, &proof, &public).expect("verify");
    let mut wrong = public.clone();
    wrong[26] ^= 1; // first payload byte, not a header byte
    assert!(verify_proof(AIR_U128_GADGET, PROFILE_REVISION, &proof, &wrong).is_err());
}

#[test]
fn merkle2_proof_roundtrip() {
    let (witness, public) = merkle2_fixture();
    let proof =
        prove_with_seed(AIR_MERKLE_PATH2, PROFILE_REVISION, &witness, &public, 31).expect("prove");
    verify_proof(AIR_MERKLE_PATH2, PROFILE_REVISION, &proof, &public).expect("verify");
}

#[test]
fn composite_proof_roundtrip() {
    let (witness, public) = composite_fixture();
    let proof =
        prove_with_seed(AIR_COMPOSITE, PROFILE_REVISION, &witness, &public, 41).expect("prove");
    verify_proof(AIR_COMPOSITE, PROFILE_REVISION, &proof, &public).expect("verify");
}

#[test]
fn canonical_encoding_rejects_non_canonical_and_trailing() {
    // Goldilocks modulus is 2^64 - 2^32 + 1; this value is >= p.
    let bad = u64::MAX.to_le_bytes();
    assert!(decode_field_elem(&bad).is_none());
    let good = 7u64.to_le_bytes();
    assert_eq!(decode_field_elem(&good).unwrap().as_canonical_u64(), 7);

    let (_, _, public) = preimage_fixture();
    let mut trailing = public.clone();
    trailing.push(0);
    assert!(legacy_codec::decode_public(PREIMAGE_SPEC, &trailing).is_err());
}

#[test]
fn air_id_is_bound_into_the_envelope() {
    let (_, witness, public) = preimage_fixture();
    let proof = prove_with_seed(
        AIR_POSEIDON2_PREIMAGE,
        PROFILE_REVISION,
        &witness,
        &public,
        51,
    )
    .expect("prove");
    // The same body must not be accepted for a different AIR.
    assert!(verify_proof(AIR_U128_GADGET, PROFILE_REVISION, &proof, &public).is_err());
    // Nor for a different revision.
    assert!(
        verify_proof(
            AIR_POSEIDON2_PREIMAGE,
            PROFILE_REVISION + 1,
            &proof,
            &public
        )
        .is_err()
    );
}

#[test]
fn envelope_header_fields_are_all_bound() {
    let (_, witness, public) = preimage_fixture();
    let proof = prove_with_seed(
        AIR_POSEIDON2_PREIMAGE,
        PROFILE_REVISION,
        &witness,
        &public,
        61,
    )
    .expect("prove");
    // magic
    let mut bad = proof.clone();
    bad[0] ^= 1;
    assert!(validate_proof_bytes(AIR_POSEIDON2_PREIMAGE, PROFILE_REVISION, &bad).is_err());
    // version (offset 8)
    let mut bad = proof.clone();
    bad[8] ^= 1;
    assert!(validate_proof_bytes(AIR_POSEIDON2_PREIMAGE, PROFILE_REVISION, &bad).is_err());
    // profile (offset 10)
    let mut bad = proof.clone();
    bad[10] ^= 1;
    assert!(validate_proof_bytes(AIR_POSEIDON2_PREIMAGE, PROFILE_REVISION, &bad).is_err());
    // air (offset 14)
    let mut bad = proof.clone();
    bad[14] ^= 1;
    assert!(validate_proof_bytes(AIR_POSEIDON2_PREIMAGE, PROFILE_REVISION, &bad).is_err());
    // revision (offset 18)
    let mut bad = proof.clone();
    bad[18] ^= 1;
    assert!(validate_proof_bytes(AIR_POSEIDON2_PREIMAGE, PROFILE_REVISION, &bad).is_err());
    // declared length beyond the cap (offset 22)
    let mut bad = proof.clone();
    bad[22..26].copy_from_slice(&u32::MAX.to_le_bytes());
    assert!(validate_proof_bytes(AIR_POSEIDON2_PREIMAGE, PROFILE_REVISION, &bad).is_err());
    // trailing byte
    let mut bad = proof.clone();
    bad.push(0);
    assert!(validate_proof_bytes(AIR_POSEIDON2_PREIMAGE, PROFILE_REVISION, &bad).is_err());
    // empty
    assert!(validate_proof_bytes(AIR_POSEIDON2_PREIMAGE, PROFILE_REVISION, &[]).is_err());
}

#[test]
fn public_envelope_rejects_non_canonical_fields_and_wrong_air() {
    let (_, _, public) = preimage_fixture();
    // Set the first payload element to the modulus p = 2^64 - 2^32 + 1.
    let mut bad = public.clone();
    let p = (u64::MAX - (1u64 << 32) + 2).to_le_bytes();
    bad[26..34].copy_from_slice(&p);
    assert!(legacy_codec::decode_public(PREIMAGE_SPEC, &bad).is_err());
    assert!(validate_public_bytes(AIR_U128_GADGET, PROFILE_REVISION, &public).is_err());
    assert!(validate_public_bytes(AIR_POSEIDON2_PREIMAGE, PROFILE_REVISION + 1, &public).is_err());
}

#[test]
fn different_witnesses_for_same_statement_are_both_valid_and_distinct() {
    // Same public x/out, different private select/u/v. This is a witness
    // equivocation check: hiding must not force a canonical witness.
    let x = 0x1234_5678_9abc_def0_1111_2222_3333_4444u128;
    let b = 7u128;
    let out = x + b;
    let low = |value: u128| Val::new((value & 0xffff_ffff_ffff_ffff) as u64);
    let high = |value: u128| Val::new((value >> 64) as u64);
    let public = public_bytes(U128_SPEC, &[low(x), high(x), low(out), high(out)]);

    let mut w1 = Vec::new();
    w1.extend_from_slice(&x.to_le_bytes()); // u
    w1.extend_from_slice(&0u128.to_le_bytes()); // v
    w1.extend_from_slice(&b.to_le_bytes());
    w1.push(0); // select u

    let mut w2 = Vec::new();
    w2.extend_from_slice(&0u128.to_le_bytes()); // u
    w2.extend_from_slice(&x.to_le_bytes()); // v
    w2.extend_from_slice(&b.to_le_bytes());
    w2.push(1); // select v

    let p1 = prove_with_seed(AIR_U128_GADGET, PROFILE_REVISION, &w1, &public, 71).expect("prove1");
    let p2 = prove_with_seed(AIR_U128_GADGET, PROFILE_REVISION, &w2, &public, 72).expect("prove2");
    assert_ne!(p1, p2);
    verify_proof(AIR_U128_GADGET, PROFILE_REVISION, &p1, &public).unwrap();
    verify_proof(AIR_U128_GADGET, PROFILE_REVISION, &p2, &public).unwrap();
}

#[test]
fn domain_and_statement_mismatches_are_rejected_before_proving() {
    // A digest computed with the Merkle leaf domain must not be accepted as a
    // preimage statement.
    let preimage: [Val; RATE] = core::array::from_fn(|i| Val::new((i as u64) + 3));
    let wrong_digest = super::hash::compress(DOMAIN_MERKLE_LEAF, &preimage);
    let witness = field_bytes(&preimage);
    let public = public_bytes(PREIMAGE_SPEC, &wrong_digest);
    assert_eq!(
        prove_with_seed(
            AIR_POSEIDON2_PREIMAGE,
            PROFILE_REVISION,
            &witness,
            &public,
            91
        ),
        Err(P3Error::InvalidPublicValues)
    );

    // A Merkle witness with a different public root is rejected.
    let (witness, public) = merkle2_fixture();
    let values = legacy_codec::decode_public(MERKLE2_SPEC, &public).expect("decode");
    let mut wrong = values.clone();
    wrong[0] = wrong[0] + Val::new(1);
    let wrong_public = public_bytes(MERKLE2_SPEC, &wrong);
    assert_eq!(
        prove_with_seed(
            AIR_MERKLE_PATH2,
            PROFILE_REVISION,
            &witness,
            &wrong_public,
            92
        ),
        Err(P3Error::InvalidPublicValues)
    );

    // A public u64 equal to p is non-canonical and must be rejected, even
    // though its field value is zero.
    let p = 0xffff_ffff_0000_0001u128;
    let x = p;
    let out = x + 1;
    let low = |v: u128| Val::new((v & 0xffff_ffff_ffff_ffff) as u64);
    let high = |v: u128| Val::new((v >> 64) as u64);
    let public = public_bytes(U128_SPEC, &[low(x), high(x), low(out), high(out)]);
    let mut witness = Vec::new();
    witness.extend_from_slice(&x.to_le_bytes());
    witness.extend_from_slice(&0u128.to_le_bytes());
    witness.extend_from_slice(&1u128.to_le_bytes());
    witness.push(0);
    assert!(prove_with_seed(AIR_U128_GADGET, PROFILE_REVISION, &witness, &public, 93).is_err());

    // A valid non-zero b with a high limb is accepted.
    let x = 7u128;
    let b = 1u128 << 64;
    let out = x + b;
    let public = public_bytes(U128_SPEC, &[low(x), high(x), low(out), high(out)]);
    let mut witness = Vec::new();
    witness.extend_from_slice(&x.to_le_bytes());
    witness.extend_from_slice(&0u128.to_le_bytes());
    witness.extend_from_slice(&b.to_le_bytes());
    witness.push(0);
    let proof = prove_with_seed(AIR_U128_GADGET, PROFILE_REVISION, &witness, &public, 94)
        .expect("high-limb b");
    verify_proof(AIR_U128_GADGET, PROFILE_REVISION, &proof, &public).expect("verify");
}

#[test]
fn additional_registered_airs_roundtrip() {
    use super::fixtures::{
        chain_fixture, merkle1_fixture, u64_fixture, u64_sub_fixture, u80_fixture,
    };
    let cases = [
        (AIR_U64_ADD, u64_fixture()),
        (AIR_U80_ADD, u80_fixture()),
        (AIR_U64_SUB, u64_sub_fixture()),
        (AIR_HASH_CHAIN, chain_fixture()),
        (AIR_MERKLE_PATH1, merkle1_fixture()),
    ];
    for (air_id, (witness, public)) in cases {
        let proof = prove_with_seed(
            air_id,
            PROFILE_REVISION,
            &witness,
            &public,
            200 + air_id as u64,
        )
        .expect("prove");
        verify_proof(air_id, PROFILE_REVISION, &proof, &public).expect("verify");
        let mut wrong = public.clone();
        wrong[26] ^= 1;
        assert!(
            verify_proof(air_id, PROFILE_REVISION, &proof, &wrong).is_err(),
            "AIR {air_id} accepted a wrong public value"
        );
    }
}

#[test]
fn merkle1_and_merkle2_are_distinct_registered_airs() {
    use super::fixtures::{merkle1_fixture, merkle2_fixture};
    let (w1, p1) = merkle1_fixture();
    let (w2, p2) = merkle2_fixture();
    let proof1 = prove_with_seed(AIR_MERKLE_PATH1, PROFILE_REVISION, &w1, &p1, 301).expect("p1");
    let proof2 = prove_with_seed(AIR_MERKLE_PATH2, PROFILE_REVISION, &w2, &p2, 302).expect("p2");
    verify_proof(AIR_MERKLE_PATH1, PROFILE_REVISION, &proof1, &p1).expect("v1");
    verify_proof(AIR_MERKLE_PATH2, PROFILE_REVISION, &proof2, &p2).expect("v2");
    assert!(verify_proof(AIR_MERKLE_PATH2, PROFILE_REVISION, &proof1, &p1).is_err());
    assert!(verify_proof(AIR_MERKLE_PATH1, PROFILE_REVISION, &proof2, &p2).is_err());
}
