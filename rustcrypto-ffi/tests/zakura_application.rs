//! Application-like 3-operation fixture for the opt-in Zakura namespace.
//!
//! This test models deposit / spend / withdraw over the built-in circuits. It
//! intentionally keeps application state (notes, Merkle tree, paths) in this
//! test only; the library does not embed ledger or Note semantics.
//!
//! Run with:
//! ```bash
//! cd rustcrypto-ffi
//! cargo test --locked --no-default-features --features zakura --test zakura_application
//! ```

// This fixture creates proofs, so it requires the opt-in prover profile.
#![cfg(all(feature = "zakura", not(feature = "zakura-verify-only")))]

use halo2_proofs::arithmetic::Field;
use halo2_proofs::pasta::Fp;
use rust_crypto_ffi::zakura::codec::{EnvelopeHeader, encode_field, encode_instances};
use rust_crypto_ffi::zakura::gadget_circuits::{
    ARBITRARY_DEPTH_MERKLE_MAX_DEPTH, native_arbitrary_merkle_root, native_note_commitment,
    native_nullifier,
};
use rust_crypto_ffi::zakura::profile::{
    CIRCUIT_ARBITRARY_DEPTH_MERKLE, CIRCUIT_NOTE_COMMITMENT, CIRCUIT_NULLIFIER,
    CIRCUIT_VALUE_CONSERVATION, PROFILE_VESTA_IPA, profile_for,
};
use rust_crypto_ffi::zakura::registry::{
    DigestKind, digest_for_handle, prepare, prove, release, verify, verify_pinned,
};

const DOMAIN: u64 = 0x5a4b;

fn instances_for(circuit_id: u32, k: u32, values: &[Fp]) -> Vec<u8> {
    let profile = profile_for(circuit_id).expect("built-in profile");
    let header = EnvelopeHeader::new(PROFILE_VESTA_IPA, circuit_id, profile.circuit_version, k)
        .expect("profile id");
    assert_eq!(profile.instance_columns.len(), 1);
    assert_eq!(profile.instance_columns[0], values.len());
    encode_instances(&header, &[values.to_vec()]).expect("encode instances")
}

fn note_witness(amount: u64, owner: Fp, randomness: Fp) -> Vec<u8> {
    let mut witness = amount.to_le_bytes().to_vec();
    witness.extend_from_slice(&encode_field(owner));
    witness.extend_from_slice(&encode_field(randomness));
    witness
}

fn merkle_witness(leaf: Fp, siblings: &[Fp; 32], directions: &[bool; 32], depth: u8) -> Vec<u8> {
    let mut witness = vec![depth];
    witness.extend_from_slice(&encode_field(leaf));
    for sibling in siblings {
        witness.extend_from_slice(&encode_field(*sibling));
    }
    for direction in directions {
        witness.push(u8::from(*direction));
    }
    witness
}

/// A note is an opening plus its commitment. The commitment is the only value
/// that enters the public Merkle tree in this fixture.
struct Note {
    amount: u64,
    owner: Fp,
    randomness: Fp,
    commitment: Fp,
}

fn make_note(amount: u64, owner: Fp, randomness: Fp) -> Note {
    let commitment = native_note_commitment(Fp::from(DOMAIN), amount, owner, randomness);
    Note {
        amount,
        owner,
        randomness,
        commitment,
    }
}

fn prove_note(note_handle: u64, note: &Note) {
    let instances = instances_for(
        CIRCUIT_NOTE_COMMITMENT,
        8,
        &[note.owner, Fp::from(DOMAIN), note.commitment],
    );
    let witness = note_witness(note.amount, note.owner, note.randomness);
    let proof = prove(note_handle, &witness, &instances).expect("note prove");
    let digest = digest_for_handle(note_handle, DigestKind::VerifyingKey).expect("vk digest");
    assert!(verify_pinned(note_handle, &digest, &proof, &instances).expect("note verify"));

    // Negative: a different amount must not verify against the honest public
    // commitment.
    let bad_witness = note_witness(note.amount + 1, note.owner, note.randomness);
    let bad_proof = prove(note_handle, &bad_witness, &instances).expect("bad note prove");
    assert!(!verify(note_handle, &bad_proof, &instances).expect("bad note verify"));
}

/// Build a 2-level tree over four commitments and return the root plus c0 path.
fn build_tree(notes: &[Note; 4]) -> (Fp, [Fp; 32], [bool; 32]) {
    let h23 = rust_crypto_ffi::zakura::circuits::poseidon_preimage_digest([
        notes[2].commitment,
        notes[3].commitment,
    ]);
    let mut siblings = [Fp::ZERO; ARBITRARY_DEPTH_MERKLE_MAX_DEPTH];
    let mut directions = [false; ARBITRARY_DEPTH_MERKLE_MAX_DEPTH];
    siblings[0] = notes[1].commitment;
    siblings[1] = h23;
    directions[0] = false;
    directions[1] = false;
    let root = native_arbitrary_merkle_root(notes[0].commitment, &siblings, &directions, 2);
    (root, siblings, directions)
}

fn prove_spend(
    merkle_handle: u64,
    nullifier_handle: u64,
    note: &Note,
    owner_secret: Fp,
    sibling_path: &[Fp; 32],
    direction_path: &[bool; 32],
    root: Fp,
) {
    // 1. Merkle membership of the note commitment.
    let merkle_witness = merkle_witness(note.commitment, sibling_path, direction_path, 2);
    let merkle_instances = instances_for(CIRCUIT_ARBITRARY_DEPTH_MERKLE, 11, &[root, Fp::from(2)]);
    let merkle_proof =
        prove(merkle_handle, &merkle_witness, &merkle_instances).expect("merkle prove");
    assert!(verify(merkle_handle, &merkle_proof, &merkle_instances).expect("merkle verify"));

    // 2. Nullifier for the same commitment and owner secret.
    let nullifier = native_nullifier(Fp::from(DOMAIN), note.commitment, owner_secret);
    let mut nullifier_witness = encode_field(note.commitment).to_vec();
    nullifier_witness.extend_from_slice(&encode_field(owner_secret));
    let nullifier_instances = instances_for(CIRCUIT_NULLIFIER, 8, &[Fp::from(DOMAIN), nullifier]);
    let nullifier_proof =
        prove(nullifier_handle, &nullifier_witness, &nullifier_instances).expect("nullifier prove");
    assert!(
        verify(nullifier_handle, &nullifier_proof, &nullifier_instances).expect("nullifier verify")
    );

    // Negative: a different owner secret must not produce the honest nullifier.
    let wrong_secret = owner_secret + Fp::ONE;
    let mut wrong_witness = encode_field(note.commitment).to_vec();
    wrong_witness.extend_from_slice(&encode_field(wrong_secret));
    let wrong_proof = prove(nullifier_handle, &wrong_witness, &nullifier_instances)
        .expect("wrong nullifier prove");
    assert!(
        !verify(nullifier_handle, &wrong_proof, &nullifier_instances)
            .expect("wrong nullifier verify")
    );
}

fn prove_withdraw(value_handle: u64, note: &Note, change: u64) {
    // 2-in/2-out shape: input = note.amount, dummy second input = 0,
    // outputs = change + (amount - change).
    let values = [note.amount, 0, change, note.amount - change];
    let mut witness = Vec::new();
    for value in values {
        witness.extend_from_slice(&value.to_le_bytes());
    }
    let instances = instances_for(
        CIRCUIT_VALUE_CONSERVATION,
        9,
        &[Fp::from(note.amount), Fp::from(DOMAIN)],
    );
    let proof = prove(value_handle, &witness, &instances).expect("withdraw prove");
    assert!(verify(value_handle, &proof, &instances).expect("withdraw verify"));

    // Negative: public total mismatch is rejected.
    let bad_instances = instances_for(
        CIRCUIT_VALUE_CONSERVATION,
        9,
        &[Fp::from(note.amount + 1), Fp::from(DOMAIN)],
    );
    assert!(!verify(value_handle, &proof, &bad_instances).expect("bad withdraw verify"));
}

#[test]
fn deposit_spend_withdraw_fixture() {
    let note_handle = prepare(CIRCUIT_NOTE_COMMITMENT, 1, 8).expect("prepare note");
    let merkle_handle = prepare(CIRCUIT_ARBITRARY_DEPTH_MERKLE, 1, 11).expect("prepare merkle");
    let nullifier_handle = prepare(CIRCUIT_NULLIFIER, 1, 8).expect("prepare nullifier");
    let value_handle = prepare(CIRCUIT_VALUE_CONSERVATION, 1, 9).expect("prepare value");

    let notes = [
        make_note(30, Fp::from(0xaa), Fp::from(0x11)),
        make_note(40, Fp::from(0xbb), Fp::from(0x22)),
        make_note(50, Fp::from(0xcc), Fp::from(0x33)),
        make_note(60, Fp::from(0xdd), Fp::from(0x44)),
    ];

    // Deposit: each note opening is committed and proven.
    for note in &notes {
        prove_note(note_handle, note);
    }

    // Spend: membership + nullifier for note 0.
    let (root, sibling_path, direction_path) = build_tree(&notes);
    assert_eq!(
        root,
        native_arbitrary_merkle_root(notes[0].commitment, &sibling_path, &direction_path, 2)
    );
    // The application-owned owner secret is not part of the note opening in
    // this fixture; derive it from the owner to keep the test explicit.
    let owner_secret = Fp::from(0x5e_c7e7);
    prove_spend(
        merkle_handle,
        nullifier_handle,
        &notes[0],
        owner_secret,
        &sibling_path,
        &direction_path,
        root,
    );

    // Withdraw: value conservation for the spent note, change = 12.
    prove_withdraw(value_handle, &notes[0], 12);

    release(note_handle).expect("release note");
    release(merkle_handle).expect("release merkle");
    release(nullifier_handle).expect("release nullifier");
    release(value_handle).expect("release value");
}
