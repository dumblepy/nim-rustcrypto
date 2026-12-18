//! Direct raw C ABI contract for the registered FRI migration AIR `(10, 2)`.
//!
//! The test drives `rustcrypto_plonky3_app_*` through the fixed registry,
//! independently encodes the expected public values from the reviewed fixture
//! descriptor pin, and checks both structural validation and cryptographic
//! verification statuses. It compiles in normal and verify-only builds: the
//! fixture verification/negative cases are shared, fresh proving is gated to
//! prover builds, and the historical `(10, 1)` revision is explicitly rejected.

use std::fs;
use std::path::{Path, PathBuf};

use p3_field::PrimeField64;
#[cfg(not(feature = "verify-only"))]
use plonky3_external_air::halo2_kzg_migration::{MAX_ADVICE0_START, WITNESS_BYTES};
use plonky3_external_air::{
    deposit::DepositLike,
    ffi,
    halo2_kzg_migration::{AIR_ID, AIR_REVISION, Halo2KzgMigration, PUBLIC_COUNT, TRACE_ROWS},
};
use rust_crypto_ffi::plonky3::{
    application::{self, ApprovedAir},
    config::Val,
    descriptor::{
        APPLICATION_HEADER_BYTES, APPLICATION_PROFILE_ID, APPLICATION_PROFILE_REVISION,
    },
};
#[cfg(not(feature = "verify-only"))]
use rust_crypto_ffi::RUSTCRYPTO_ERR_INVALID_WITNESS;
use rust_crypto_ffi::{
    RUSTCRYPTO_ERR_INVALID_FIELD_ELEMENT, RUSTCRYPTO_ERR_INVALID_LENGTH,
    RUSTCRYPTO_ERR_INVALID_PARAMETER, RUSTCRYPTO_ERR_INVALID_PROOF_FORMAT,
    RUSTCRYPTO_ERR_INVALID_PUBLIC_INPUT_COUNT, RUSTCRYPTO_ERR_NULL_INPUT_WITH_DATA,
    RUSTCRYPTO_ERR_NULL_OUTPUT, RUSTCRYPTO_ERR_OUTPUT_TOO_SHORT,
    RUSTCRYPTO_ERR_VERIFICATION_FAILED, RUSTCRYPTO_OK,
};
use sha2::{Digest, Sha256};

const AIR_ID_RANGE: std::ops::Range<usize> = 18..22;
const AIR_REVISION_RANGE: std::ops::Range<usize> = 22..26;
const DIGEST_RANGE: std::ops::Range<usize> = 26..58;

fn fri_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../tests/fixtures/halo2_kzg_migration/fri")
}

fn read_fixture(relative: &str) -> Vec<u8> {
    let path = fri_dir().join(relative);
    fs::read(&path).unwrap_or_else(|error| panic!("failed to read {}: {error}", path.display()))
}

fn hex_lower(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        out.push_str(&format!("{byte:02x}"));
    }
    out
}

fn decode_hex(hex: &str) -> Vec<u8> {
    assert_eq!(hex.len() % 2, 0, "hex string must have an even length");
    hex.as_bytes()
        .chunks_exact(2)
        .map(|pair| {
            let high = (pair[0] as char).to_digit(16).expect("hex digit");
            let low = (pair[1] as char).to_digit(16).expect("hex digit");
            ((high << 4) | low) as u8
        })
        .collect()
}

/// Reviewed v2 descriptor pin parsed from the public fixture manifest.
fn reviewed_descriptor_pin() -> String {
    let manifest = fs::read_to_string(fri_dir().join("manifest.json"))
        .expect("read fri fixture manifest");
    let v2_start = manifest
        .find("\"v2\": {")
        .expect("manifest v2 entry");
    let v2 = &manifest[v2_start..];
    let digest_start = v2
        .find("\"descriptor_digest\": {")
        .expect("manifest v2 descriptor_digest entry");
    let digest = &v2[digest_start..];
    let end = digest.find('}').expect("manifest descriptor_digest block end");
    let block = &digest[..end];
    let hex_key = "\"hex\": \"";
    let hex_start = block.find(hex_key).expect("manifest descriptor_digest hex") + hex_key.len();
    let rest = &block[hex_start..];
    let hex_end = rest.find('"').expect("manifest descriptor_digest hex end");
    let pin = &rest[..hex_end];
    assert_eq!(pin.len(), 64, "descriptor pin must be 64 lowercase hex");
    assert!(
        pin.bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte)),
        "descriptor pin must be lowercase hex"
    );
    pin.to_owned()
}

/// Independently encode the four-field public envelope for `(10, 2)`.
///
/// The caller supplies the reviewed descriptor pin and the expected field
/// values; nothing is taken from a proof or witness.
fn encode_expected_public(digest: &[u8; 32], values: [u64; 4]) -> Vec<u8> {
    let mut out = Vec::with_capacity(APPLICATION_HEADER_BYTES + values.len() * 8);
    out.extend_from_slice(b"RCP3PUB2");
    out.extend_from_slice(&2u16.to_le_bytes());
    out.extend_from_slice(&APPLICATION_PROFILE_ID.to_le_bytes());
    out.extend_from_slice(&APPLICATION_PROFILE_REVISION.to_le_bytes());
    out.extend_from_slice(&AIR_ID.to_le_bytes());
    out.extend_from_slice(&AIR_REVISION.to_le_bytes());
    out.extend_from_slice(digest);
    out.extend_from_slice(&((values.len() * 8) as u32).to_le_bytes());
    for value in values {
        out.extend_from_slice(&value.to_le_bytes());
    }
    out
}

#[cfg(not(feature = "verify-only"))]
fn witness_bytes(advice0_start: u64, advice1_start: u64) -> Vec<u8> {
    let mut witness = Vec::with_capacity(WITNESS_BYTES);
    witness.extend_from_slice(&advice0_start.to_le_bytes());
    witness.extend_from_slice(&advice1_start.to_le_bytes());
    assert_eq!(witness.len(), WITNESS_BYTES);
    witness
}

fn inspect(air: u32, revision: u32) -> (i32, usize, Vec<u8>) {
    let mut buffer = vec![0u8; 64 * 1024];
    let mut written = usize::MAX;
    let status = unsafe {
        ffi::rustcrypto_plonky3_app_inspect(
            air,
            revision,
            buffer.as_mut_ptr(),
            buffer.len(),
            &mut written,
        )
    };
    if status == RUSTCRYPTO_OK {
        assert!(written <= buffer.len());
        buffer.truncate(written);
        (status, written, buffer)
    } else {
        (status, written, Vec::new())
    }
}

fn validate_proof(air: u32, revision: u32, proof: &[u8]) -> i32 {
    unsafe {
        ffi::rustcrypto_plonky3_app_proof_validate(
            air,
            revision,
            proof.as_ptr(),
            proof.len(),
        )
    }
}

fn validate_public(air: u32, revision: u32, public: &[u8]) -> i32 {
    unsafe {
        ffi::rustcrypto_plonky3_app_public_values_validate(
            air,
            revision,
            public.as_ptr(),
            public.len(),
        )
    }
}

fn verify(air: u32, revision: u32, proof: &[u8], public: &[u8]) -> i32 {
    unsafe {
        ffi::rustcrypto_plonky3_app_verify(
            air,
            revision,
            proof.as_ptr(),
            proof.len(),
            public.as_ptr(),
            public.len(),
        )
    }
}

fn descriptor_digest() -> [u8; 32] {
    let pin = reviewed_descriptor_pin();
    decode_hex(&pin)
        .try_into()
        .expect("reviewed descriptor pin decodes to 32 bytes")
}

#[test]
fn inspect_pin_and_fixture_roundtrip_match_independent_public_values() {
    let pin = reviewed_descriptor_pin();
    let pin_bytes = decode_hex(&pin);
    let digest: [u8; 32] = pin_bytes.clone().try_into().expect("32-byte digest");

    let fixture_descriptor = read_fixture("v2/fixture.descriptor");
    let fixture_descriptor_digest = read_fixture("v2/fixture.descriptor.sha256");
    let fixture_public = read_fixture("v2/fixture.public");
    let fixture_proof = read_fixture("v2/fixture.proof");

    let (status, written, inspected) = inspect(AIR_ID, AIR_REVISION);
    assert_eq!(status, RUSTCRYPTO_OK);
    assert_eq!(written, fixture_descriptor.len());
    assert_eq!(inspected, fixture_descriptor);
    assert_eq!(&inspected[..8], b"RCP3AIR2");
    assert_eq!(
        &inspected[16..20],
        &AIR_ID.to_le_bytes(),
        "descriptor manifest AIR id"
    );
    assert_eq!(
        &inspected[20..24],
        &AIR_REVISION.to_le_bytes(),
        "descriptor manifest AIR revision"
    );
    let manifest_digest = hex_lower(&Sha256::digest(&inspected));
    assert_eq!(manifest_digest, pin, "inspect SHA-256 must equal reviewed pin");
    assert_eq!(
        fixture_descriptor_digest,
        format!("{pin}\n").into_bytes(),
        "fixture descriptor_digest must match the reviewed manifest pin"
    );

    // Independent expected public values [1, 2, 2, 4], not taken from proof.
    let expected_public = encode_expected_public(&digest, [1, 2, 2, 4]);
    assert_eq!(expected_public.len(), 94);
    assert_eq!(expected_public, fixture_public);
    assert_eq!(PUBLIC_COUNT, 4);
    assert_eq!(TRACE_ROWS, 256);
    let reflected = application::encode_public_values::<Halo2KzgMigration>(&[
        Val::new(1),
        Val::new(2),
        Val::new(2),
        Val::new(4),
    ])
    .expect("canonical fixture public values");
    assert_eq!(reflected, expected_public);

    // Fixture proof header is pinned to the reviewed descriptor and verifies
    // against the independently encoded caller expected values.
    assert_eq!(&fixture_proof[..8], b"RCP3PRF2");
    assert_eq!(&fixture_proof[AIR_ID_RANGE], &AIR_ID.to_le_bytes());
    assert_eq!(
        &fixture_proof[AIR_REVISION_RANGE],
        &AIR_REVISION.to_le_bytes()
    );
    assert_eq!(&fixture_proof[DIGEST_RANGE], digest.as_slice());
    assert_eq!(validate_public(AIR_ID, AIR_REVISION, &expected_public), RUSTCRYPTO_OK);
    assert_eq!(validate_proof(AIR_ID, AIR_REVISION, &fixture_proof), RUSTCRYPTO_OK);
    assert_eq!(
        verify(AIR_ID, AIR_REVISION, &fixture_proof, &expected_public),
        RUSTCRYPTO_OK
    );

    // Inspect output buffer contract: null/short buffers fail without writing
    // a manifest or reporting a successful length.
    let mut short = [0xa5u8; 1];
    let mut short_written = usize::MAX;
    assert_eq!(
        unsafe {
            ffi::rustcrypto_plonky3_app_inspect(
                AIR_ID,
                AIR_REVISION,
                short.as_mut_ptr(),
                short.len(),
                &mut short_written,
            )
        },
        RUSTCRYPTO_ERR_OUTPUT_TOO_SHORT
    );
    assert_eq!(short_written, 0);
    assert_eq!(short, [0xa5]);

    let mut written = usize::MAX;
    assert_eq!(
        unsafe {
            ffi::rustcrypto_plonky3_app_inspect(
                AIR_ID,
                AIR_REVISION,
                core::ptr::null_mut(),
                0,
                &mut written,
            )
        },
        RUSTCRYPTO_ERR_NULL_OUTPUT
    );
    assert_eq!(written, 0);
    assert_eq!(
        unsafe {
            ffi::rustcrypto_plonky3_app_inspect(
                AIR_ID,
                AIR_REVISION,
                short.as_mut_ptr(),
                short.len(),
                core::ptr::null_mut(),
            )
        },
        RUSTCRYPTO_ERR_NULL_OUTPUT
    );
}

#[test]
fn unknown_pairs_and_historical_rev1_are_rejected_before_decoding() {
    let pairs = [
        (AIR_ID, 1),
        (AIR_ID, 0),
        (AIR_ID, 3),
        (0, 1),
        (5, 1),
        (11, 2),
        (3, 0),
        (9, 2),
    ];
    for (air, revision) in pairs {
        let (status, written, _) = inspect(air, revision);
        assert_eq!(
            status, RUSTCRYPTO_ERR_INVALID_PARAMETER,
            "inspect ({air}, {revision}) must reject unknown pair"
        );
        assert_eq!(written, 0);
        assert_eq!(
            unsafe {
                ffi::rustcrypto_plonky3_app_proof_validate(
                    air,
                    revision,
                    core::ptr::null(),
                    0,
                )
            },
            RUSTCRYPTO_ERR_INVALID_PARAMETER,
            "proof_validate ({air}, {revision}) must reject before decoding"
        );
        assert_eq!(
            unsafe {
                ffi::rustcrypto_plonky3_app_public_values_validate(
                    air,
                    revision,
                    core::ptr::null(),
                    0,
                )
            },
            RUSTCRYPTO_ERR_INVALID_PARAMETER,
            "public_values_validate ({air}, {revision}) must reject before decoding"
        );
        assert_eq!(
            unsafe {
                ffi::rustcrypto_plonky3_app_verify(
                    air,
                    revision,
                    core::ptr::null(),
                    0,
                    core::ptr::null(),
                    0,
                )
            },
            RUSTCRYPTO_ERR_INVALID_PARAMETER,
            "verify ({air}, {revision}) must reject before decoding"
        );
        #[cfg(not(feature = "verify-only"))]
        {
            let mut written = 7usize;
            assert_eq!(
                unsafe {
                    ffi::rustcrypto_plonky3_app_prove(
                        air,
                        revision,
                        core::ptr::null(),
                        0,
                        core::ptr::null(),
                        0,
                        core::ptr::null_mut(),
                        0,
                        &mut written,
                    )
                },
                RUSTCRYPTO_ERR_INVALID_PARAMETER,
                "prove ({air}, {revision}) must reject before decoding"
            );
        }
    }

    // Explicit `(10, 1)` rejection must not dereference a null `written`.
    assert_eq!(
        unsafe {
            ffi::rustcrypto_plonky3_app_inspect(
                AIR_ID,
                1,
                core::ptr::null_mut(),
                0,
                core::ptr::null_mut(),
            )
        },
        RUSTCRYPTO_ERR_INVALID_PARAMETER
    );
}

#[test]
fn malformed_public_and_proof_statuses_are_distinct_from_cryptographic_failure() {
    let digest = descriptor_digest();
    let proof = read_fixture("v2/fixture.proof");
    let public = read_fixture("v2/fixture.public");

    // Baseline: structurally valid and cryptographically true.
    assert_eq!(validate_proof(AIR_ID, AIR_REVISION, &proof), RUSTCRYPTO_OK);
    assert_eq!(validate_public(AIR_ID, AIR_REVISION, &public), RUSTCRYPTO_OK);
    assert_eq!(verify(AIR_ID, AIR_REVISION, &proof, &public), RUSTCRYPTO_OK);

    // Valid-but-false: both envelopes remain structurally valid, while
    // verification fails cryptographically with the dedicated status.
    let wrong_public = encode_expected_public(&digest, [1, 2, 2, 5]);
    assert_eq!(
        validate_public(AIR_ID, AIR_REVISION, &wrong_public),
        RUSTCRYPTO_OK
    );
    assert_eq!(validate_proof(AIR_ID, AIR_REVISION, &proof), RUSTCRYPTO_OK);
    assert_eq!(
        verify(AIR_ID, AIR_REVISION, &proof, &wrong_public),
        RUSTCRYPTO_ERR_VERIFICATION_FAILED
    );

    // A body mutation that stays canonical is also a valid-but-false public
    // statement, not a malformed envelope.
    let mut mutated_public_body = public.clone();
    mutated_public_body[APPLICATION_HEADER_BYTES] ^= 1;
    assert_eq!(
        validate_public(AIR_ID, AIR_REVISION, &mutated_public_body),
        RUSTCRYPTO_OK
    );
    assert_eq!(
        verify(AIR_ID, AIR_REVISION, &proof, &mutated_public_body),
        RUSTCRYPTO_ERR_VERIFICATION_FAILED
    );

    // Malformed proof envelope: wrong magic/digest/length are structural
    // errors, never cryptographic failure.
    let mut bad_magic = proof.clone();
    bad_magic[0] ^= 1;
    assert_eq!(
        validate_proof(AIR_ID, AIR_REVISION, &bad_magic),
        RUSTCRYPTO_ERR_INVALID_PROOF_FORMAT
    );
    assert_eq!(
        verify(AIR_ID, AIR_REVISION, &bad_magic, &public),
        RUSTCRYPTO_ERR_INVALID_PROOF_FORMAT
    );

    let mut bad_digest = proof.clone();
    bad_digest[DIGEST_RANGE.start] ^= 1;
    assert_eq!(
        validate_proof(AIR_ID, AIR_REVISION, &bad_digest),
        RUSTCRYPTO_ERR_INVALID_PARAMETER
    );
    assert_eq!(
        verify(AIR_ID, AIR_REVISION, &bad_digest, &public),
        RUSTCRYPTO_ERR_INVALID_PARAMETER
    );

    let mut trailing = proof.clone();
    trailing.push(0);
    assert_eq!(
        validate_proof(AIR_ID, AIR_REVISION, &trailing),
        RUSTCRYPTO_ERR_INVALID_LENGTH
    );
    assert_eq!(
        verify(AIR_ID, AIR_REVISION, &trailing, &public),
        RUSTCRYPTO_ERR_INVALID_LENGTH
    );

    let truncated = &proof[..proof.len() - 1];
    assert_eq!(
        validate_proof(AIR_ID, AIR_REVISION, truncated),
        RUSTCRYPTO_ERR_INVALID_LENGTH
    );
    assert_eq!(
        verify(AIR_ID, AIR_REVISION, truncated, &public),
        RUSTCRYPTO_ERR_INVALID_LENGTH
    );

    let max_proof = Halo2KzgMigration::descriptor().limits.max_proof_bytes as usize;
    let mut oversize = proof.clone();
    oversize.resize(max_proof + 1, 0);
    assert_eq!(
        validate_proof(AIR_ID, AIR_REVISION, &oversize),
        RUSTCRYPTO_ERR_INVALID_LENGTH
    );
    assert_eq!(
        verify(AIR_ID, AIR_REVISION, &oversize, &public),
        RUSTCRYPTO_ERR_INVALID_LENGTH
    );

    // Payload tamper must not verify. Structural validation may still accept
    // the envelope shape, so only cryptographic success is forbidden here.
    let mut tampered_payload = proof.clone();
    *tampered_payload.last_mut().expect("non-empty proof") ^= 1;
    let status = verify(AIR_ID, AIR_REVISION, &tampered_payload, &public);
    assert_ne!(status, RUSTCRYPTO_OK, "tampered proof was accepted");
    assert!(
        matches!(
            status,
            RUSTCRYPTO_ERR_VERIFICATION_FAILED
                | RUSTCRYPTO_ERR_INVALID_PROOF_FORMAT
                | RUSTCRYPTO_ERR_INVALID_PARAMETER
                | RUSTCRYPTO_ERR_INVALID_FIELD_ELEMENT
                | RUSTCRYPTO_ERR_INVALID_LENGTH
        ),
        "unexpected tampered proof status {status}"
    );

    // Malformed public envelopes and lengths.
    let mut public_bad_magic = public.clone();
    public_bad_magic[0] ^= 1;
    assert_eq!(
        validate_public(AIR_ID, AIR_REVISION, &public_bad_magic),
        RUSTCRYPTO_ERR_INVALID_PROOF_FORMAT
    );
    assert_eq!(
        verify(AIR_ID, AIR_REVISION, &proof, &public_bad_magic),
        RUSTCRYPTO_ERR_INVALID_PROOF_FORMAT
    );

    let mut public_bad_digest = public.clone();
    public_bad_digest[DIGEST_RANGE.start] ^= 1;
    assert_eq!(
        validate_public(AIR_ID, AIR_REVISION, &public_bad_digest),
        RUSTCRYPTO_ERR_INVALID_PARAMETER
    );
    assert_eq!(
        verify(AIR_ID, AIR_REVISION, &proof, &public_bad_digest),
        RUSTCRYPTO_ERR_INVALID_PARAMETER
    );

    let mut public_trailing = public.clone();
    public_trailing.push(0);
    assert_eq!(
        validate_public(AIR_ID, AIR_REVISION, &public_trailing),
        RUSTCRYPTO_ERR_INVALID_LENGTH
    );
    assert_eq!(
        verify(AIR_ID, AIR_REVISION, &proof, &public_trailing),
        RUSTCRYPTO_ERR_INVALID_LENGTH
    );

    let public_truncated = &public[..public.len() - 1];
    assert_eq!(
        validate_public(AIR_ID, AIR_REVISION, public_truncated),
        RUSTCRYPTO_ERR_INVALID_LENGTH
    );
    assert_eq!(
        verify(AIR_ID, AIR_REVISION, &proof, public_truncated),
        RUSTCRYPTO_ERR_INVALID_LENGTH
    );

    let max_public = Halo2KzgMigration::descriptor().limits.public_bytes as usize;
    let public_oversize = vec![0u8; max_public + 1];
    assert_eq!(
        validate_public(AIR_ID, AIR_REVISION, &public_oversize),
        RUSTCRYPTO_ERR_INVALID_LENGTH
    );
    assert_eq!(
        verify(AIR_ID, AIR_REVISION, &proof, &public_oversize),
        RUSTCRYPTO_ERR_INVALID_LENGTH
    );

    let mut noncanonical = public.clone();
    noncanonical[APPLICATION_HEADER_BYTES..APPLICATION_HEADER_BYTES + 8]
        .copy_from_slice(&<Val as PrimeField64>::ORDER_U64.to_le_bytes());
    assert_eq!(
        validate_public(AIR_ID, AIR_REVISION, &noncanonical),
        RUSTCRYPTO_ERR_INVALID_PUBLIC_INPUT_COUNT
    );
    assert_eq!(
        verify(AIR_ID, AIR_REVISION, &proof, &noncanonical),
        RUSTCRYPTO_ERR_INVALID_PUBLIC_INPUT_COUNT
    );

    // Empty inputs are malformed, never successful.
    assert_ne!(validate_proof(AIR_ID, AIR_REVISION, &[]), RUSTCRYPTO_OK);
    assert_ne!(validate_public(AIR_ID, AIR_REVISION, &[]), RUSTCRYPTO_OK);
    assert_ne!(verify(AIR_ID, AIR_REVISION, &[], &[]), RUSTCRYPTO_OK);
}

#[test]
fn null_with_nonzero_length_is_rejected_on_every_input() {
    let digest = descriptor_digest();
    let proof = read_fixture("v2/fixture.proof");
    let public = read_fixture("v2/fixture.public");
    assert_eq!(public, encode_expected_public(&digest, [1, 2, 2, 4]));

    assert_eq!(
        unsafe {
            ffi::rustcrypto_plonky3_app_proof_validate(
                AIR_ID,
                AIR_REVISION,
                core::ptr::null(),
                1,
            )
        },
        RUSTCRYPTO_ERR_NULL_INPUT_WITH_DATA
    );
    assert_eq!(
        unsafe {
            ffi::rustcrypto_plonky3_app_public_values_validate(
                AIR_ID,
                AIR_REVISION,
                core::ptr::null(),
                1,
            )
        },
        RUSTCRYPTO_ERR_NULL_INPUT_WITH_DATA
    );
    assert_eq!(
        unsafe {
            ffi::rustcrypto_plonky3_app_verify(
                AIR_ID,
                AIR_REVISION,
                core::ptr::null(),
                1,
                public.as_ptr(),
                public.len(),
            )
        },
        RUSTCRYPTO_ERR_NULL_INPUT_WITH_DATA
    );
    assert_eq!(
        unsafe {
            ffi::rustcrypto_plonky3_app_verify(
                AIR_ID,
                AIR_REVISION,
                proof.as_ptr(),
                proof.len(),
                core::ptr::null(),
                1,
            )
        },
        RUSTCRYPTO_ERR_NULL_INPUT_WITH_DATA
    );

    #[cfg(not(feature = "verify-only"))]
    {
        let witness = witness_bytes(1, 2);
        let mut output = vec![0u8; 1 << 18];
        let mut written = 7usize;
        assert_eq!(
            unsafe {
                ffi::rustcrypto_plonky3_app_prove(
                    AIR_ID,
                    AIR_REVISION,
                    core::ptr::null(),
                    1,
                    public.as_ptr(),
                    public.len(),
                    output.as_mut_ptr(),
                    output.len(),
                    &mut written,
                )
            },
            RUSTCRYPTO_ERR_NULL_INPUT_WITH_DATA
        );
        assert_eq!(
            unsafe {
                ffi::rustcrypto_plonky3_app_prove(
                    AIR_ID,
                    AIR_REVISION,
                    witness.as_ptr(),
                    witness.len(),
                    core::ptr::null(),
                    1,
                    output.as_mut_ptr(),
                    output.len(),
                    &mut written,
                )
            },
            RUSTCRYPTO_ERR_NULL_INPUT_WITH_DATA
        );
    }
}

#[test]
fn cross_air_cross_revision_legacy_kzg_and_ipa_bytes_are_rejected() {
    let digest = descriptor_digest();
    let public = encode_expected_public(&digest, [1, 2, 2, 4]);
    let proof = read_fixture("v2/fixture.proof");

    // A structurally relabeled envelope for another registered AIR identity is
    // rejected before proof verification (also exercises verify-only builds).
    let mut other_air = proof.clone();
    other_air[AIR_ID_RANGE].copy_from_slice(&3u32.to_le_bytes());
    other_air[AIR_REVISION_RANGE].copy_from_slice(&1u32.to_le_bytes());
    other_air[DIGEST_RANGE]
        .copy_from_slice(&DepositLike::descriptor().digest().expect("deposit digest"));
    assert_eq!(
        validate_proof(AIR_ID, AIR_REVISION, &other_air),
        RUSTCRYPTO_ERR_INVALID_PARAMETER
    );
    assert_eq!(
        verify(AIR_ID, AIR_REVISION, &other_air, &public),
        RUSTCRYPTO_ERR_INVALID_PARAMETER
    );

    // Historical `(10, 1)` fixture proof/public are frozen rev1 bytes.
    let v1_proof = read_fixture("v1/fixture.proof");
    let v1_public = read_fixture("v1/fixture.public");
    assert_eq!(&v1_proof[AIR_REVISION_RANGE], &1u32.to_le_bytes());
    assert_eq!(&v1_public[AIR_REVISION_RANGE], &1u32.to_le_bytes());
    assert_eq!(
        validate_proof(AIR_ID, AIR_REVISION, &v1_proof),
        RUSTCRYPTO_ERR_INVALID_PARAMETER
    );
    assert_eq!(
        validate_public(AIR_ID, AIR_REVISION, &v1_public),
        RUSTCRYPTO_ERR_INVALID_PARAMETER
    );
    assert_eq!(
        verify(AIR_ID, AIR_REVISION, &v1_proof, &v1_public),
        RUSTCRYPTO_ERR_INVALID_PARAMETER
    );
    assert_eq!(
        verify(AIR_ID, AIR_REVISION, &v1_proof, &public),
        RUSTCRYPTO_ERR_INVALID_PARAMETER
    );

    // Inert legacy KZG/BN254 RCH2* negative vector: params, VK, proof,
    // instances. Example-owned copy used only for rejection assertions.
    let legacy_text = fs::read_to_string(
        Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("tests/inert_negative/halo2_kzg_bn254_multi_v1.hex"),
    )
    .expect("read inert legacy halo2 kzg negative vector");
    let legacy: Vec<(String, Vec<u8>)> = legacy_text
        .lines()
        .filter(|line| !line.trim().is_empty())
        .map(|line| {
            let (key, value) = line.split_once('=').expect("legacy fixture key=hex");
            (key.to_owned(), decode_hex(value.trim()))
        })
        .collect();
    let legacy_field = |name: &str| -> Vec<u8> {
        legacy
            .iter()
            .find(|(key, _)| key == name)
            .map(|(_, value)| value.clone())
            .unwrap_or_else(|| panic!("legacy fixture missing {name}"))
    };
    let legacy_params = legacy_field("PARAMS");
    let legacy_vk = legacy_field("VK");
    let legacy_proof = legacy_field("PROOF");
    let legacy_instances = legacy_field("INSTANCES");
    assert_eq!(&legacy_params[..8], b"RCH2P1\0\0");
    assert_eq!(&legacy_vk[..8], b"RCH2V1\0\0");
    assert_eq!(&legacy_instances[..8], b"RCH2I1\0\0");
    assert!(!legacy_proof.starts_with(b"RCP3"));
    for (label, bytes) in [
        ("params", &legacy_params),
        ("vk", &legacy_vk),
        ("proof", &legacy_proof),
        ("instances", &legacy_instances),
    ] {
        assert_ne!(
            validate_proof(AIR_ID, AIR_REVISION, bytes),
            RUSTCRYPTO_OK,
            "legacy KZG {label} bytes were accepted as a (10,2) proof"
        );
        assert_ne!(
            validate_public(AIR_ID, AIR_REVISION, bytes),
            RUSTCRYPTO_OK,
            "legacy KZG {label} bytes were accepted as (10,2) public values"
        );
        assert_ne!(
            verify(AIR_ID, AIR_REVISION, bytes, &public),
            RUSTCRYPTO_OK,
            "legacy KZG {label} bytes verified under (10,2)"
        );
    }
    for magic in [
        b"RCH2P1\0\0".as_slice(),
        b"RCH2V1\0\0".as_slice(),
        b"RCH2I1\0\0".as_slice(),
    ] {
        let mut bytes = Vec::with_capacity(magic.len() + 128);
        bytes.extend_from_slice(magic);
        bytes.extend_from_slice(&[0x5au8; 128]);
        assert_eq!(
            validate_proof(AIR_ID, AIR_REVISION, &bytes),
            RUSTCRYPTO_ERR_INVALID_PROOF_FORMAT
        );
        assert_ne!(validate_public(AIR_ID, AIR_REVISION, &bytes), RUSTCRYPTO_OK);
    }

    // Pasta/IPA RCZKUR* artifacts from the migration fixture tree.
    let ipa_proof = fs::read(
        Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../tests/fixtures/halo2_kzg_migration/multi_v2.proof"),
    )
    .expect("read IPA proof fixture");
    let ipa_instances = fs::read(
        Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../tests/fixtures/halo2_kzg_migration/multi_v2.instances"),
    )
    .expect("read IPA instances fixture");
    assert!(ipa_proof.starts_with(b"RCZKURPF"));
    assert!(ipa_instances.starts_with(b"RCZKURIN"));
    assert_eq!(
        validate_proof(AIR_ID, AIR_REVISION, &ipa_proof),
        RUSTCRYPTO_ERR_INVALID_PROOF_FORMAT
    );
    assert_eq!(
        verify(AIR_ID, AIR_REVISION, &ipa_proof, &public),
        RUSTCRYPTO_ERR_INVALID_PROOF_FORMAT
    );
    assert_ne!(
        validate_public(AIR_ID, AIR_REVISION, &ipa_instances),
        RUSTCRYPTO_OK
    );
    assert_ne!(
        validate_proof(AIR_ID, AIR_REVISION, &ipa_instances),
        RUSTCRYPTO_OK
    );
    for magic in [
        b"RCZKURPF".as_slice(),
        b"RCZKURIN".as_slice(),
        b"RCZKURPS".as_slice(),
        b"RCZKURVK".as_slice(),
        b"RCZKURPK".as_slice(),
        b"RCZKURPA".as_slice(),
    ] {
        let mut bytes = Vec::with_capacity(magic.len() + 128);
        bytes.extend_from_slice(magic);
        bytes.extend_from_slice(&[0x5au8; 128]);
        assert_eq!(
            validate_proof(AIR_ID, AIR_REVISION, &bytes),
            RUSTCRYPTO_ERR_INVALID_PROOF_FORMAT
        );
        assert_ne!(validate_public(AIR_ID, AIR_REVISION, &bytes), RUSTCRYPTO_OK);
    }
}

#[cfg(not(feature = "verify-only"))]
mod prover_tests {
    use super::*;

    fn prove(
        witness: &[u8],
        expected: &[u8],
        output: &mut [u8],
        capacity: usize,
        written: &mut usize,
    ) -> i32 {
        unsafe {
            ffi::rustcrypto_plonky3_app_prove(
                AIR_ID,
                AIR_REVISION,
                witness.as_ptr(),
                witness.len(),
                expected.as_ptr(),
                expected.len(),
                output.as_mut_ptr(),
                capacity,
                written,
            )
        }
    }

    fn prove_ok(witness: &[u8], expected: &[u8]) -> Vec<u8> {
        let mut output = vec![0u8; ffi::rustcrypto_plonky3_app_max_proof_len()];
        let capacity = output.len();
        let mut written = 0usize;
        assert_eq!(
            prove(witness, expected, &mut output, capacity, &mut written),
            RUSTCRYPTO_OK
        );
        output.truncate(written);
        output
    }

    #[test]
    fn fresh_prove_verify_and_boundary_starts_through_the_c_abi() {
        let digest = descriptor_digest();
        let expected_public = encode_expected_public(&digest, [1, 2, 2, 4]);
        let witness = witness_bytes(1, 2);
        let proof = prove_ok(&witness, &expected_public);
        assert_eq!(&proof[..8], b"RCP3PRF2");
        assert_eq!(&proof[AIR_ID_RANGE], &AIR_ID.to_le_bytes());
        assert_eq!(&proof[AIR_REVISION_RANGE], &AIR_REVISION.to_le_bytes());
        assert_eq!(&proof[DIGEST_RANGE], digest.as_slice());
        assert_eq!(validate_proof(AIR_ID, AIR_REVISION, &proof), RUSTCRYPTO_OK);
        assert_eq!(
            validate_public(AIR_ID, AIR_REVISION, &expected_public),
            RUSTCRYPTO_OK
        );
        assert_eq!(
            verify(AIR_ID, AIR_REVISION, &proof, &expected_public),
            RUSTCRYPTO_OK
        );

        assert_eq!(MAX_ADVICE0_START, 65_280);
        for start in [0u64, 1, 65_280] {
            let expected = encode_expected_public(
                &digest,
                [start, start + 1, 2 * start, 2 * (start + 1)],
            );
            let witness = witness_bytes(start, 2 * start);
            let proof = prove_ok(&witness, &expected);
            assert_eq!(validate_proof(AIR_ID, AIR_REVISION, &proof), RUSTCRYPTO_OK);
            assert_eq!(
                validate_public(AIR_ID, AIR_REVISION, &expected),
                RUSTCRYPTO_OK
            );
            assert_eq!(
                verify(AIR_ID, AIR_REVISION, &proof, &expected),
                RUSTCRYPTO_OK,
                "boundary start={start} must prove and verify"
            );
        }

        // One past the maximum start is rejected by the witness/trace decoder
        // before proving and leaves the output buffer untouched.
        let overflow_start = MAX_ADVICE0_START + 1;
        let overflow_public = encode_expected_public(
            &digest,
            [
                overflow_start,
                overflow_start + 1,
                2 * overflow_start,
                2 * (overflow_start + 1),
            ],
        );
        assert_eq!(
            validate_public(AIR_ID, AIR_REVISION, &overflow_public),
            RUSTCRYPTO_OK
        );
        let overflow_witness = witness_bytes(overflow_start, 2 * overflow_start);
        let mut output = vec![0x5au8; 1 << 18];
        let capacity = output.len();
        let mut written = 7usize;
        assert_eq!(
            prove(
                &overflow_witness,
                &overflow_public,
                &mut output,
                capacity,
                &mut written,
            ),
            RUSTCRYPTO_ERR_INVALID_WITNESS
        );
        assert_eq!(written, 0);
        assert!(output.iter().all(|&byte| byte == 0x5a));

        // Wrong or noncanonical witness values are rejected before proving.
        for (witness, expected_status, expected_written) in [
            (
                witness_bytes(1, 3),
                RUSTCRYPTO_ERR_INVALID_WITNESS,
                0usize,
            ),
            (
                witness_bytes(65_280, 130_561),
                RUSTCRYPTO_ERR_INVALID_WITNESS,
                0usize,
            ),
            (
                {
                    let mut noncanonical = witness_bytes(1, 2);
                    noncanonical[..8]
                        .copy_from_slice(&Val::ORDER_U64.to_le_bytes());
                    noncanonical
                },
                RUSTCRYPTO_ERR_INVALID_WITNESS,
                0usize,
            ),
            (
                witness_bytes(1, 2)[..WITNESS_BYTES - 1].to_vec(),
                RUSTCRYPTO_ERR_INVALID_LENGTH,
                0usize,
            ),
            (
                [witness_bytes(1, 2), vec![0]].concat(),
                RUSTCRYPTO_ERR_INVALID_LENGTH,
                7usize,
            ),
        ] {
            let mut output = vec![0xa5u8; 1 << 18];
            let capacity = output.len();
            let mut written = 7usize;
            assert_eq!(
                prove(
                    &witness,
                    &expected_public,
                    &mut output,
                    capacity,
                    &mut written,
                ),
                expected_status
            );
            assert_eq!(written, expected_written);
        }

        // Short/null output buffers are reported without partial output writes.
        let mut short = vec![0xa5u8; 16];
        let mut written = 7usize;
        assert_eq!(
            prove(&witness, &expected_public, &mut short, 8, &mut written),
            RUSTCRYPTO_ERR_OUTPUT_TOO_SHORT
        );
        assert_eq!(written, 0);
        assert!(short.iter().all(|&byte| byte == 0xa5));

        let mut written = 7usize;
        assert_eq!(
            unsafe {
                ffi::rustcrypto_plonky3_app_prove(
                    AIR_ID,
                    AIR_REVISION,
                    witness.as_ptr(),
                    witness.len(),
                    expected_public.as_ptr(),
                    expected_public.len(),
                    core::ptr::null_mut(),
                    0,
                    &mut written,
                )
            },
            RUSTCRYPTO_ERR_NULL_OUTPUT
        );
        assert_eq!(written, 0);

        let mut output = vec![0u8; 1 << 18];
        assert_eq!(
            unsafe {
                ffi::rustcrypto_plonky3_app_prove(
                    AIR_ID,
                    AIR_REVISION,
                    witness.as_ptr(),
                    witness.len(),
                    expected_public.as_ptr(),
                    expected_public.len(),
                    output.as_mut_ptr(),
                    output.len(),
                    core::ptr::null_mut(),
                )
            },
            RUSTCRYPTO_ERR_NULL_OUTPUT
        );
    }

    #[test]
    fn prove_rejects_overlapping_caller_buffers() {
        let digest = descriptor_digest();
        let expected = encode_expected_public(&digest, [1, 2, 2, 4]);
        let witness = witness_bytes(1, 2);

        // Witness region aliases the output region.
        let mut region = vec![0u8; 1 << 18];
        region[..witness.len()].copy_from_slice(&witness);
        let mut written = 7usize;
        let status = unsafe {
            ffi::rustcrypto_plonky3_app_prove(
                AIR_ID,
                AIR_REVISION,
                region.as_ptr(),
                witness.len(),
                expected.as_ptr(),
                expected.len(),
                region.as_mut_ptr(),
                region.len(),
                &mut written,
            )
        };
        assert_eq!(status, RUSTCRYPTO_ERR_INVALID_PARAMETER);
        assert_eq!(written, 7);

        // Expected-public region aliases the output region.
        let mut region = vec![0u8; 1 << 18];
        region[..expected.len()].copy_from_slice(&expected);
        let mut written = 7usize;
        let status = unsafe {
            ffi::rustcrypto_plonky3_app_prove(
                AIR_ID,
                AIR_REVISION,
                witness.as_ptr(),
                witness.len(),
                region.as_ptr(),
                expected.len(),
                region.as_mut_ptr(),
                region.len(),
                &mut written,
            )
        };
        assert_eq!(status, RUSTCRYPTO_ERR_INVALID_PARAMETER);
        assert_eq!(written, 7);

        // The `written` out-parameter aliases the witness input.
        let mut storage = [0usize; 4];
        let witness_ptr = storage.as_mut_ptr().cast::<u8>();
        let written_ptr = storage.as_mut_ptr();
        let mut output = vec![0u8; 1 << 18];
        let status = unsafe {
            ffi::rustcrypto_plonky3_app_prove(
                AIR_ID,
                AIR_REVISION,
                witness_ptr,
                witness.len(),
                expected.as_ptr(),
                expected.len(),
                output.as_mut_ptr(),
                output.len(),
                written_ptr,
            )
        };
        assert_eq!(status, RUSTCRYPTO_ERR_INVALID_PARAMETER);
    }

    #[test]
    fn a_proof_for_another_registered_air_is_rejected_by_halo2_rev2() {
        use rust_crypto_ffi::plonky3::application::encode_public_values;

        let digest = descriptor_digest();
        let halo2_public = encode_expected_public(&digest, [1, 2, 2, 4]);
        let (deposit_witness, deposit_values) = plonky3_external_air::deposit::fixture();
        let deposit_public =
            encode_public_values::<DepositLike>(&deposit_values).expect("deposit public");
        let mut output = vec![0u8; ffi::rustcrypto_plonky3_app_max_proof_len()];
        let mut written = 0usize;
        assert_eq!(
            unsafe {
                ffi::rustcrypto_plonky3_app_prove(
                    3,
                    1,
                    deposit_witness.as_ptr(),
                    deposit_witness.len(),
                    deposit_public.as_ptr(),
                    deposit_public.len(),
                    output.as_mut_ptr(),
                    output.len(),
                    &mut written,
                )
            },
            RUSTCRYPTO_OK
        );
        output.truncate(written);
        assert_eq!(&output[AIR_ID_RANGE], &3u32.to_le_bytes());

        let proof_status = validate_proof(AIR_ID, AIR_REVISION, &output);
        assert_ne!(proof_status, RUSTCRYPTO_OK);
        assert!(matches!(
            proof_status,
            RUSTCRYPTO_ERR_INVALID_PARAMETER | RUSTCRYPTO_ERR_INVALID_LENGTH
        ));
        let verify_status = verify(AIR_ID, AIR_REVISION, &output, &halo2_public);
        assert_ne!(verify_status, RUSTCRYPTO_OK);
        assert!(matches!(
            verify_status,
            RUSTCRYPTO_ERR_INVALID_PARAMETER | RUSTCRYPTO_ERR_INVALID_LENGTH
        ));

        // Also ensure the other AIR's public envelope is not accepted for
        // `(10, 2)` even though its body is canonical.
        assert_ne!(
            validate_public(AIR_ID, AIR_REVISION, &deposit_public),
            RUSTCRYPTO_OK
        );
        assert_ne!(
            verify(AIR_ID, AIR_REVISION, &output, &deposit_public),
            RUSTCRYPTO_OK
        );
    }
}
