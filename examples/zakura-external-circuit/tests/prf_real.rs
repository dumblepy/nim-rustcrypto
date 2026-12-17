//! Real prepare/prove/verify matrix for the P2 single PRF circuit `0x2_0004`.
//!
//! This suite drives the external `ApprovedCircuit` adapter with a real
//! `prepare_external` keygen/setup, `prove_external` and `registry::verify` /
//! `verify_pinned` run. It does not use `MockProver` for the acceptance path.
//!
//! The public instance is always recomputed with the independent native
//! reference `prf_native`; the circuit's expected output is set by
//! `PrfCircuit::new`. All negative statements are rejected by a real prover or
//! by real verification.

use std::sync::OnceLock;

use halo2_proofs::arithmetic::Field;
use halo2_proofs::dev::CircuitGates;
use halo2_proofs::pasta::Fp;
use rust_crypto_ffi::zakura::ZakuraError;
use rust_crypto_ffi::zakura::codec::encode_field;
use rust_crypto_ffi::zakura::external::{
    ApprovedCircuit, ExternalCircuitProfile, encode_external_instances, prepare_external,
    prove_external,
};
use rust_crypto_ffi::zakura::profile::FIELD_LEN;
use rust_crypto_ffi::zakura::registry::{self, DigestKind};
use zakura_external_circuit::SquareCircuit;
use zakura_external_circuit::prf::{
    CIRCUIT_DIGEST, CIRCUIT_ID, CIRCUIT_VERSION, INSTANCE_COLUMNS, MAX_K, MIN_K, PrfCircuit,
    WITNESS_LEN, prf_native,
};

/// The pinned `k` for this example.
const K: u32 = 8;

const KEY: Fp = Fp::from_raw([
    0x0123_4567_89ab_cdef,
    0xfedc_ba98_7654_3210,
    0x0f1e_2d3c_4b5a_6978,
    0x0011_2233_4455_6677,
]);

const DOMAIN: Fp = Fp::from_raw([
    0x9e37_79b9_7f4a_7c15,
    0xbf58_476d_1ce4_e5b9,
    0x94d0_49bb_1331_11eb,
    0x0000_0000_0000_0001,
]);

const CONTEXT: Fp = Fp::from_raw([
    0xdead_beef_cafe_babe,
    0x0000_0000_0000_0000,
    0x1111_2222_3333_4444,
    0x0000_0000_0000_0002,
]);

fn witness(key: Fp, domain: Fp, context: Fp) -> Vec<u8> {
    let mut bytes = Vec::with_capacity(WITNESS_LEN);
    bytes.extend_from_slice(&encode_field(key));
    bytes.extend_from_slice(&encode_field(domain));
    bytes.extend_from_slice(&encode_field(context));
    assert_eq!(bytes.len(), WITNESS_LEN);
    bytes
}

fn instances(expected: Fp) -> Vec<u8> {
    encode_external_instances::<PrfCircuit>(K, &[vec![expected]]).expect("encode instances")
}

struct Fixture {
    handle: u64,
    proof: Vec<u8>,
    instances: Vec<u8>,
    witness: Vec<u8>,
    expected: Fp,
}

static FIXTURE: OnceLock<Fixture> = OnceLock::new();

fn fixture() -> &'static Fixture {
    FIXTURE.get_or_init(|| {
        let expected = prf_native(KEY, DOMAIN, CONTEXT);
        let witness = witness(KEY, DOMAIN, CONTEXT);
        let instance_blob = instances(expected);
        let handle = prepare_external::<PrfCircuit>(K).expect("prepare");
        let proof =
            prove_external::<PrfCircuit>(handle, &witness, &instance_blob).expect("real proof");
        assert!(
            registry::verify(handle, &proof, &instance_blob).expect("verify"),
            "honest proof must verify"
        );
        Fixture {
            handle,
            proof,
            instances: instance_blob,
            witness,
            expected,
        }
    })
}

/// Drives one negative statement through the real prover and verifier.
fn assert_real_rejection(handle: u64, witness: &[u8], instances: &[u8], label: &str) {
    match prove_external::<PrfCircuit>(handle, witness, instances) {
        Err(_) => {}
        Ok(proof) => {
            let accepted = registry::verify(handle, &proof, instances)
                .unwrap_or_else(|error| panic!("{label}: verify errored: {error:?}"));
            assert!(
                !accepted,
                "{label}: an invalid statement was accepted by real verification"
            );
        }
    }
}

fn constraint_metadata() -> (usize, usize) {
    let text = CircuitGates::collect::<Fp, PrfCircuit>().to_string();
    let parse = |prefix: &str| {
        text.lines()
            .find_map(|line| line.strip_prefix(prefix))
            .and_then(|value| value.trim().parse::<usize>().ok())
            .unwrap_or(0)
    };
    (
        parse("Total custom constraint polynomials: "),
        parse("Total gates: "),
    )
}

#[test]
fn honest_real_setup_prove_verify_and_native_equality() {
    let fixture = fixture();
    registry::validate_proof(&fixture.proof).expect("canonical proof envelope");
    assert!(
        registry::verify(fixture.handle, &fixture.proof, &fixture.instances)
            .expect("honest verify")
    );

    let vk_digest =
        registry::digest_for_handle(fixture.handle, DigestKind::VerifyingKey).expect("vk digest");
    assert!(
        registry::verify_pinned(
            fixture.handle,
            &vk_digest,
            &fixture.proof,
            &fixture.instances
        )
        .expect("pinned verify")
    );
    registry::validate_vk_pinned(fixture.handle, &vk_digest).expect("vk pin");

    // The public instance is the independent native reference and the real
    // proof verifies against it, so the in-circuit output equals native.
    assert_eq!(fixture.expected, prf_native(KEY, DOMAIN, CONTEXT));

    // `from_witness` decodes the same canonical layout into a circuit whose
    // expected output is the native reference.
    PrfCircuit::from_witness(&fixture.witness).expect("canonical witness decodes");

    let profile = PrfCircuit::PROFILE;
    let (constraints, gates) = constraint_metadata();
    assert_eq!(K, 8);
    assert_eq!(profile.circuit_id, CIRCUIT_ID);
    assert_eq!(profile.circuit_id, 0x2_0004);
    assert_eq!(profile.circuit_version, CIRCUIT_VERSION);
    assert_eq!(profile.circuit_version, 1);
    assert_eq!(profile.min_k, MIN_K);
    assert_eq!(profile.max_k, MAX_K);
    assert_eq!((MIN_K, MAX_K), (8, 8));
    assert_eq!(profile.instance_columns, INSTANCE_COLUMNS);
    assert_eq!(profile.total_instance_values(), 1);
    assert_eq!(profile.witness_len, WITNESS_LEN);
    assert_eq!(WITNESS_LEN, 96);
    assert_eq!(profile.witness_len, 3 * FIELD_LEN);
    assert_eq!(CIRCUIT_DIGEST, [0x9f; 32]);
    assert!(constraints > 0);
    assert!(gates > 0);

    eprintln!(
        "P2 PrfCircuit: k={K} proof_bytes={} public_bytes={} public_values={} \
         witness_bytes={WITNESS_LEN} custom_constraints={constraints} gates={gates} \
         circuit_id=0x{:x} circuit_digest={:02x?}",
        fixture.proof.len(),
        fixture.instances.len(),
        profile.total_instance_values(),
        profile.circuit_id,
        CIRCUIT_DIGEST
    );
}

#[test]
fn key_domain_and_context_mutations_are_rejected_by_real_proving() {
    let fixture = fixture();

    for (label, changed_witness) in [
        ("key", witness(KEY + Fp::ONE, DOMAIN, CONTEXT)),
        ("domain", witness(KEY, DOMAIN + Fp::ONE, CONTEXT)),
        ("context", witness(KEY, DOMAIN, CONTEXT + Fp::ONE)),
    ] {
        assert_real_rejection(
            fixture.handle,
            &changed_witness,
            &fixture.instances,
            &format!("{label} mutation"),
        );
    }
}

#[test]
fn wrong_expected_and_public_instance_are_rejected_by_real_verification() {
    let fixture = fixture();

    assert!(
        !registry::verify(
            fixture.handle,
            &fixture.proof,
            &instances(fixture.expected + Fp::ONE)
        )
        .expect("verify wrong expected"),
        "wrong expected output must not verify"
    );

    // Structural public errors: truncation and an extra byte.
    assert!(
        registry::verify(
            fixture.handle,
            &fixture.proof,
            &fixture.instances[..fixture.instances.len() - 1]
        )
        .is_err()
    );
    let mut long = fixture.instances.clone();
    long.push(0);
    assert!(registry::verify(fixture.handle, &fixture.proof, &long).is_err());
}

#[test]
fn tampered_proof_wrong_vk_handle_and_profile_are_rejected() {
    let fixture = fixture();

    for position in [fixture.proof.len() - 1, fixture.proof.len() / 2, 10] {
        let mut tampered = fixture.proof.clone();
        tampered[position] ^= 1;
        assert!(
            matches!(
                registry::verify(fixture.handle, &tampered, &fixture.instances),
                Ok(false) | Err(_)
            ),
            "tampered proof byte {position} was accepted"
        );
    }

    // Wrong pinned VK digest.
    let vk_digest =
        registry::digest_for_handle(fixture.handle, DigestKind::VerifyingKey).expect("vk digest");
    let mut wrong_digest = vk_digest;
    wrong_digest[0] ^= 1;
    assert_eq!(
        registry::verify_pinned(
            fixture.handle,
            &wrong_digest,
            &fixture.proof,
            &fixture.instances
        ),
        Err(ZakuraError::VerifyingKeyMismatch)
    );

    // A handle prepared for a different external circuit must not be usable.
    let other_handle = prepare_external::<SquareCircuit>(K).expect("other circuit handle");
    assert_eq!(
        registry::verify(other_handle, &fixture.proof, &fixture.instances),
        Err(ZakuraError::VersionMismatch)
    );
    assert_eq!(
        prove_external::<PrfCircuit>(other_handle, &fixture.witness, &fixture.instances),
        Err(ZakuraError::VersionMismatch)
    );
    registry::release(other_handle).expect("release other");

    // Instances encoded for a different circuit id are rejected.
    let other_instances = encode_external_instances::<SquareCircuit>(K, &[vec![fixture.expected]])
        .expect("other circuit instances");
    assert_eq!(
        registry::verify(fixture.handle, &fixture.proof, &other_instances),
        Err(ZakuraError::VersionMismatch)
    );

    // External circuit revisions are application-owned and non-zero (#121).
    // A valid profile descriptor is not permission to use a different
    // revision's prepared handle, proof or public instances.
    let next_version = CIRCUIT_VERSION + 1;
    let versioned_profile = ExternalCircuitProfile::new(
        CIRCUIT_ID,
        next_version,
        "prf-fp-next-version",
        MIN_K,
        MAX_K,
        INSTANCE_COLUMNS,
        WITNESS_LEN,
        CIRCUIT_DIGEST,
    );
    assert_eq!(versioned_profile.validate_binding(K), Ok(()));

    let zero_version = ExternalCircuitProfile::new(
        CIRCUIT_ID,
        0,
        "prf-fp-zero-version",
        MIN_K,
        MAX_K,
        INSTANCE_COLUMNS,
        WITNESS_LEN,
        CIRCUIT_DIGEST,
    );
    assert_eq!(
        zero_version.validate_binding(K),
        Err(ZakuraError::VersionMismatch)
    );

    // Both canonical envelope headers place circuit_version after the
    // 8-byte magic, codec version, profile id and circuit id (u32 BE).
    const CIRCUIT_VERSION_OFFSET: usize = 8 + 3 * 4;
    let version_end = CIRCUIT_VERSION_OFFSET + 4;
    assert_eq!(
        &fixture.proof[CIRCUIT_VERSION_OFFSET..version_end],
        &CIRCUIT_VERSION.to_be_bytes()
    );
    assert_eq!(
        &fixture.instances[CIRCUIT_VERSION_OFFSET..version_end],
        &CIRCUIT_VERSION.to_be_bytes()
    );
    for wrong_version in [0, next_version] {
        let mut wrong_proof = fixture.proof.clone();
        wrong_proof[CIRCUIT_VERSION_OFFSET..version_end]
            .copy_from_slice(&wrong_version.to_be_bytes());
        let mut wrong_instances = fixture.instances.clone();
        wrong_instances[CIRCUIT_VERSION_OFFSET..version_end]
            .copy_from_slice(&wrong_version.to_be_bytes());

        assert_eq!(
            registry::verify(fixture.handle, &wrong_proof, &fixture.instances),
            Err(ZakuraError::VersionMismatch)
        );
        assert_eq!(
            registry::verify(fixture.handle, &fixture.proof, &wrong_instances),
            Err(ZakuraError::VersionMismatch)
        );
        assert_eq!(
            registry::verify_pinned(
                fixture.handle,
                &vk_digest,
                &wrong_proof,
                &fixture.instances
            ),
            Err(ZakuraError::VersionMismatch)
        );
        assert_eq!(
            registry::verify_pinned(
                fixture.handle,
                &vk_digest,
                &fixture.proof,
                &wrong_instances
            ),
            Err(ZakuraError::VersionMismatch)
        );
        assert_eq!(
            prove_external::<PrfCircuit>(fixture.handle, &fixture.witness, &wrong_instances),
            Err(ZakuraError::VersionMismatch)
        );
    }
}

#[test]
fn noncanonical_and_wrong_length_witnesses_are_rejected() {
    let fixture = fixture();

    // Non-canonical encodings (`>= p`) are rejected at the byte boundary for
    // every field position.
    for (offset, label) in [
        (0usize, "key"),
        (FIELD_LEN, "domain"),
        (2 * FIELD_LEN, "context"),
    ] {
        let mut noncanonical = fixture.witness.clone();
        noncanonical[offset..offset + FIELD_LEN].fill(0xff);
        assert_eq!(
            PrfCircuit::from_witness(&noncanonical).unwrap_err(),
            ZakuraError::InvalidFieldElement,
            "{label} non-canonical encoding was accepted by from_witness"
        );
        assert_eq!(
            prove_external::<PrfCircuit>(fixture.handle, &noncanonical, &fixture.instances),
            Err(ZakuraError::InvalidFieldElement),
            "{label} non-canonical encoding was accepted by prove_external"
        );
    }

    // Short and overlong witnesses are structural length errors.
    assert_eq!(
        prove_external::<PrfCircuit>(
            fixture.handle,
            &fixture.witness[..WITNESS_LEN - 1],
            &fixture.instances
        ),
        Err(ZakuraError::InvalidLength)
    );
    assert_eq!(
        PrfCircuit::from_witness(&fixture.witness[..WITNESS_LEN - 1]).unwrap_err(),
        ZakuraError::InvalidLength
    );
    let mut long = fixture.witness.clone();
    long.push(0);
    assert_eq!(
        prove_external::<PrfCircuit>(fixture.handle, &long, &fixture.instances),
        Err(ZakuraError::InvalidLength)
    );

    // The profile pins the exact witness length.
    assert_eq!(PrfCircuit::PROFILE.witness_len, WITNESS_LEN);
}

#[test]
fn profile_is_pinned_and_distinct_from_the_composite() {
    assert_eq!(CIRCUIT_ID, 0x2_0004);
    assert_eq!(CIRCUIT_VERSION, 1);
    assert_eq!(CIRCUIT_DIGEST, [0x9f; 32]);
    assert_ne!(
        CIRCUIT_DIGEST,
        zakura_external_circuit::two_path_u128_prf::CIRCUIT_DIGEST
    );
    assert_ne!(
        CIRCUIT_ID,
        zakura_external_circuit::two_path_u128_prf::CIRCUIT_ID
    );
    let profile = PrfCircuit::PROFILE;
    profile.validate().expect("valid profile");
    assert_eq!(profile.instance_columns, &[1]);
    assert_eq!(profile.witness_len, 96);
}
