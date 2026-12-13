//! C ABI smoke test for the AIR 6 (`SpendU128`) and AIR 8 (`SpendU128Prf`)
//! registry entries added to `src/ffi.rs`.
//!
//! The test drives the exported `rustcrypto_plonky3_app_*` entry points exactly
//! like a native/Nim consumer: an opaque `(air_id, revision)` pair, canonical
//! byte buffers and integer status codes. It pins the descriptor identity,
//! public/witness byte lengths, schema names and wire header, then checks that
//! wrong public values, descriptor digests, AIR identities and tampered proofs
//! are rejected instead of accepted. The removed weak AIR `7 / 1` must be
//! rejected explicitly rather than resolved by a compatibility fallback.
//!
//! Verifying is available in verify-only builds, but proving is not; the file
//! is gated like the crate's other prover tests.

#![cfg(not(feature = "verify-only"))]

use std::sync::OnceLock;

use p3_field::PrimeField64;
use plonky3_external_air::{
    ffi,
    spend_u128::{self, SpendU128},
    spend_u128_prf::{
        self, AIR_ID, AIR_REVISION, LEGACY_WEAK_AIR_ID, PUBLIC_COUNT, SpendU128Prf, TRACE_WIDTH,
        WITNESS_BYTES, WITNESS_KEY_0,
    },
};
use rust_crypto_ffi::plonky3::{
    application::ApprovedAir,
    config::Val,
    descriptor::{APPLICATION_HEADER_BYTES, AirDescriptor},
};
use rust_crypto_ffi::{
    RUSTCRYPTO_ERR_INVALID_LENGTH, RUSTCRYPTO_ERR_INVALID_PARAMETER,
    RUSTCRYPTO_ERR_INVALID_PROOF_FORMAT, RUSTCRYPTO_ERR_OUTPUT_TOO_SHORT,
    RUSTCRYPTO_ERR_VERIFICATION_FAILED, RUSTCRYPTO_OK,
};

const AIR_6: u32 = 6;
const AIR_8: u32 = 8;
const MAX_PROOF: usize = 1 << 20;

/// Canonical envelope header offsets: magic 0..8, version 8..10, profile id
/// 10..14, profile revision 14..18, AIR id 18..22, AIR revision 22..26,
/// descriptor digest 26..58, body length 58..62.
const AIR_ID_RANGE: std::ops::Range<usize> = 18..22;
const AIR_REVISION_RANGE: std::ops::Range<usize> = 22..26;
const DESCRIPTOR_DIGEST_RANGE: std::ops::Range<usize> = 26..58;

struct Honest {
    witness: Vec<u8>,
    public: Vec<u8>,
    proof: Vec<u8>,
}

/// One deterministic AIR 8 proof shared by the positive and negative C ABI
/// cases. Proving dominates the runtime, so the negatives reuse it.
fn honest_air_8() -> &'static Honest {
    static HONEST: OnceLock<Honest> = OnceLock::new();
    HONEST.get_or_init(|| {
        let (witness, public) = spend_u128_prf::fixture();
        let proof = prove(AIR_8, &witness, &public);
        Honest {
            witness,
            public,
            proof,
        }
    })
}

fn prove(air: u32, witness: &[u8], public: &[u8]) -> Vec<u8> {
    let mut proof = vec![0u8; MAX_PROOF];
    let mut written = 0usize;
    assert_eq!(
        unsafe {
            ffi::rustcrypto_plonky3_app_prove(
                air,
                AIR_REVISION,
                witness.as_ptr(),
                witness.len(),
                public.as_ptr(),
                public.len(),
                proof.as_mut_ptr(),
                proof.len(),
                &mut written,
            )
        },
        RUSTCRYPTO_OK,
        "C ABI prove failed for AIR {air}"
    );
    proof.truncate(written);
    proof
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

fn verify(air: u32, proof: &[u8], public: &[u8]) -> i32 {
    unsafe {
        ffi::rustcrypto_plonky3_app_verify(
            air,
            AIR_REVISION,
            proof.as_ptr(),
            proof.len(),
            public.as_ptr(),
            public.len(),
        )
    }
}

fn assert_wire_header<A: ApprovedAir>(envelope: &[u8], air: u32) {
    let descriptor: &AirDescriptor = A::descriptor();
    assert_eq!(descriptor.air_id, air);
    assert_eq!(descriptor.air_revision, AIR_REVISION);
    assert_eq!(
        &envelope[AIR_ID_RANGE],
        descriptor.air_id.to_le_bytes().as_slice(),
        "wire AIR id must match the registered descriptor"
    );
    assert_eq!(
        &envelope[AIR_REVISION_RANGE],
        descriptor.air_revision.to_le_bytes().as_slice(),
        "wire AIR revision must match the registered descriptor"
    );
    let digest = descriptor.digest().expect("valid descriptor digest");
    assert_eq!(
        &envelope[DESCRIPTOR_DIGEST_RANGE],
        digest.as_slice(),
        "wire descriptor digest must match the registered descriptor"
    );
}

#[test]
fn dispatch_inspects_air_6_and_8_and_rejects_unknown_and_legacy_pairs() {
    for (air, air_type) in [
        (AIR_6, SpendU128::descriptor()),
        (AIR_8, SpendU128Prf::descriptor()),
    ] {
        air_type.validate().expect("registered descriptor is valid");
        let expected = air_type.manifest().expect("canonical manifest");
        let (status, written, actual) = inspect(air, AIR_REVISION);
        assert_eq!(status, RUSTCRYPTO_OK, "AIR {air} inspect failed");
        assert_eq!(written, expected.len());
        assert_eq!(
            actual, expected,
            "AIR {air} C ABI manifest differs from the Rust descriptor"
        );
    }

    // The dispatch table is a closed registry: adjacent/unknown ids, revisions
    // and the removed weak AIR 7 are rejected before any decoding, and
    // `written` is reset.
    assert_eq!(LEGACY_WEAK_AIR_ID, 7);
    for (air, revision) in [
        (AIR_6, 2),
        (AIR_8, 2),
        (5, 1),
        (LEGACY_WEAK_AIR_ID, AIR_REVISION),
        (LEGACY_WEAK_AIR_ID, 2),
        (AIR_8, 0),
    ] {
        let (status, written, _) = inspect(air, revision);
        assert_eq!(
            status, RUSTCRYPTO_ERR_INVALID_PARAMETER,
            "({air}, {revision}) must be rejected"
        );
        assert_eq!(written, 0, "written must be reset for ({air}, {revision})");
    }

    // The legacy weak identity is not resolvable through any operation.
    assert_eq!(
        unsafe {
            ffi::rustcrypto_plonky3_app_verify(
                LEGACY_WEAK_AIR_ID,
                AIR_REVISION,
                core::ptr::null(),
                0,
                core::ptr::null(),
                0,
            )
        },
        RUSTCRYPTO_ERR_INVALID_PARAMETER
    );

    // A short output buffer is a format error, not a silently truncated
    // manifest: `written` stays zero.
    let mut one_byte = [0u8; 1];
    let mut written = usize::MAX;
    assert_eq!(
        unsafe {
            ffi::rustcrypto_plonky3_app_inspect(
                AIR_8,
                AIR_REVISION,
                one_byte.as_mut_ptr(),
                one_byte.len(),
                &mut written,
            )
        },
        RUSTCRYPTO_ERR_OUTPUT_TOO_SHORT
    );
    assert_eq!(written, 0);
}

#[test]
fn air_8_descriptor_and_witness_schema_are_pinned() {
    let descriptor = SpendU128Prf::descriptor();
    assert_eq!(AIR_ID, 8);
    assert_eq!(AIR_REVISION, 1);
    assert_eq!(LEGACY_WEAK_AIR_ID, 7);
    assert_ne!(LEGACY_WEAK_AIR_ID, AIR_ID);
    assert_eq!(PUBLIC_COUNT, 33);
    assert_eq!(TRACE_WIDTH, 655);
    assert_eq!(WITNESS_BYTES, 2256);
    assert_eq!(descriptor.air_id, AIR_ID);
    assert_eq!(descriptor.air_revision, AIR_REVISION);
    assert_eq!(descriptor.shape.public_count as usize, PUBLIC_COUNT);
    assert_eq!(descriptor.limits.witness_bytes as usize, WITNESS_BYTES);
    assert_eq!(
        descriptor.limits.public_bytes as usize,
        APPLICATION_HEADER_BYTES + PUBLIC_COUNT * 8
    );

    let public_names: Vec<&str> = descriptor
        .public_schema
        .iter()
        .map(|field| field.name)
        .collect();
    assert_eq!(
        public_names,
        [
            "context",
            "root",
            "total_input",
            "total_output",
            "fee",
            "prf_0",
            "prf_1",
        ]
    );
    // Eight note/amount fields, 32 siblings + 1 direction byte per path, and
    // the six revision-2 Goldilocks key limbs.
    assert_eq!(descriptor.witness_schema.len(), 8 + 2 * (32 + 1) + 6);

    let (witness, public) = spend_u128_prf::fixture();
    assert_eq!(witness.len(), WITNESS_BYTES);
    assert_eq!(public.len(), descriptor.limits.public_bytes as usize);
    assert_wire_header::<SpendU128Prf>(&public, AIR_ID);
}

#[test]
fn air_6_and_8_prove_and_verify_through_the_c_abi() {
    // AIR 6 is the existing composite that AIR 8 extends; both dispatch arms
    // must produce a proof that the exported verifier accepts.
    let (witness_6, public_6) = spend_u128::fixture();
    assert_eq!(witness_6.len(), 2208);
    assert_eq!(public_6.len(), APPLICATION_HEADER_BYTES + 25 * 8);
    let proof_6 = prove(AIR_6, &witness_6, &public_6);
    assert_wire_header::<SpendU128>(&public_6, AIR_6);
    assert_wire_header::<SpendU128>(&proof_6, AIR_6);
    assert_eq!(verify(AIR_6, &proof_6, &public_6), RUSTCRYPTO_OK);
    assert_eq!(
        unsafe {
            ffi::rustcrypto_plonky3_app_proof_validate(
                AIR_6,
                AIR_REVISION,
                proof_6.as_ptr(),
                proof_6.len(),
            )
        },
        RUSTCRYPTO_OK
    );
    assert_eq!(
        unsafe {
            ffi::rustcrypto_plonky3_app_public_values_validate(
                AIR_6,
                AIR_REVISION,
                public_6.as_ptr(),
                public_6.len(),
            )
        },
        RUSTCRYPTO_OK
    );

    let honest = honest_air_8();
    assert_wire_header::<SpendU128Prf>(&honest.public, AIR_8);
    assert_wire_header::<SpendU128Prf>(&honest.proof, AIR_8);
    assert_eq!(verify(AIR_8, &honest.proof, &honest.public), RUSTCRYPTO_OK);
    assert_eq!(
        unsafe {
            ffi::rustcrypto_plonky3_app_proof_validate(
                AIR_8,
                AIR_REVISION,
                honest.proof.as_ptr(),
                honest.proof.len(),
            )
        },
        RUSTCRYPTO_OK
    );
    assert_eq!(
        unsafe {
            ffi::rustcrypto_plonky3_app_public_values_validate(
                AIR_8,
                AIR_REVISION,
                honest.public.as_ptr(),
                honest.public.len(),
            )
        },
        RUSTCRYPTO_OK
    );
}

#[test]
fn air_8_c_abi_rejects_wrong_public_tamper_and_wrong_identity() {
    let honest = honest_air_8();

    // Every public field is bound: flipping the first body field must fail
    // cryptographically, not at decode time.
    let mut wrong_public = honest.public.clone();
    wrong_public[APPLICATION_HEADER_BYTES] ^= 1;
    assert_eq!(
        verify(AIR_8, &honest.proof, &wrong_public),
        RUSTCRYPTO_ERR_VERIFICATION_FAILED
    );

    // The descriptor digest in the public envelope is the pinned identity. A
    // mismatched digest is rejected before proving/verifying.
    let mut wrong_digest = honest.public.clone();
    wrong_digest[DESCRIPTOR_DIGEST_RANGE.start] ^= 1;
    assert_eq!(
        verify(AIR_8, &honest.proof, &wrong_digest),
        RUSTCRYPTO_ERR_INVALID_PARAMETER
    );
    assert_eq!(
        unsafe {
            ffi::rustcrypto_plonky3_app_public_values_validate(
                AIR_8,
                AIR_REVISION,
                wrong_digest.as_ptr(),
                wrong_digest.len(),
            )
        },
        RUSTCRYPTO_ERR_INVALID_PARAMETER
    );

    // The same proof under the AIR 6 descriptor is an identity mismatch at the
    // 62-byte envelope header, never an accepted AIR 6 proof.
    let (_, public_6) = spend_u128::fixture();
    assert_eq!(
        verify(AIR_6, &honest.proof, &public_6),
        RUSTCRYPTO_ERR_INVALID_PARAMETER
    );

    // Tampering with the proof body must never verify. The exact code depends
    // on where in the FRI/query data the byte lands, so only success is
    // forbidden.
    let mut tampered = honest.proof.clone();
    *tampered.last_mut().expect("non-empty proof") ^= 1;
    let status = verify(AIR_8, &tampered, &honest.public);
    assert_ne!(status, RUSTCRYPTO_OK, "tampered AIR 8 proof was accepted");
    assert!(
        status == RUSTCRYPTO_ERR_VERIFICATION_FAILED
            || status == RUSTCRYPTO_ERR_INVALID_PROOF_FORMAT
            || status == RUSTCRYPTO_ERR_INVALID_PARAMETER,
        "unexpected tamper status {status}"
    );
}

#[test]
fn air_8_c_abi_rejects_wrong_lengths_and_noncanonical_keys() {
    let honest = honest_air_8();

    // Short/long public envelopes are rejected before proving.
    let mut short_public = honest.public.clone();
    short_public.pop();
    assert_eq!(
        verify(AIR_8, &honest.proof, &short_public),
        RUSTCRYPTO_ERR_INVALID_LENGTH
    );

    // Short/long witnesses are rejected by the dispatch decode path. A short
    // witness passes the byte-limit check, so `written` is reset to zero before
    // the length error; a witness over the descriptor limit is rejected by the
    // input guard first and leaves `written` untouched.
    let short_witness = honest.witness[..WITNESS_BYTES - 1].to_vec();
    let long_witness = [honest.witness.clone(), vec![0u8]].concat();
    for (witness, expected_written) in [(short_witness, 0usize), (long_witness, 7usize)] {
        let mut proof = vec![0u8; MAX_PROOF];
        let mut written = 7usize;
        assert_eq!(
            unsafe {
                ffi::rustcrypto_plonky3_app_prove(
                    AIR_8,
                    AIR_REVISION,
                    witness.as_ptr(),
                    witness.len(),
                    honest.public.as_ptr(),
                    honest.public.len(),
                    proof.as_mut_ptr(),
                    proof.len(),
                    &mut written,
                )
            },
            RUSTCRYPTO_ERR_INVALID_LENGTH
        );
        assert_eq!(written, expected_written);
        assert!(
            proof.iter().all(|&byte| byte == 0),
            "failed prove must not write proof bytes"
        );
    }

    // A non-canonical Goldilocks key limb (== order) fails before proving.
    let mut noncanonical = honest.witness.clone();
    noncanonical[WITNESS_KEY_0..WITNESS_KEY_0 + 8]
        .copy_from_slice(&<Val as PrimeField64>::ORDER_U64.to_le_bytes());
    let mut proof = vec![0u8; MAX_PROOF];
    let mut written = 7usize;
    assert_eq!(
        unsafe {
            ffi::rustcrypto_plonky3_app_prove(
                AIR_8,
                AIR_REVISION,
                noncanonical.as_ptr(),
                noncanonical.len(),
                honest.public.as_ptr(),
                honest.public.len(),
                proof.as_mut_ptr(),
                proof.len(),
                &mut written,
            )
        },
        rust_crypto_ffi::RUSTCRYPTO_ERR_INVALID_WITNESS
    );
    assert_eq!(written, 0);

    // A mutation of a secret key limb must not prove for the same public PRF
    // digest.
    let mut changed_key = honest.witness.clone();
    changed_key[WITNESS_KEY_0] ^= 1;
    written = 7;
    assert_ne!(
        unsafe {
            ffi::rustcrypto_plonky3_app_prove(
                AIR_8,
                AIR_REVISION,
                changed_key.as_ptr(),
                changed_key.len(),
                honest.public.as_ptr(),
                honest.public.len(),
                proof.as_mut_ptr(),
                proof.len(),
                &mut written,
            )
        },
        RUSTCRYPTO_OK
    );
    assert_eq!(written, 0);

    // A malformed descriptor digest in the proof envelope is rejected by
    // structural validation.
    let mut wrong_proof_digest = honest.proof.clone();
    wrong_proof_digest[DESCRIPTOR_DIGEST_RANGE.start] ^= 1;
    assert_eq!(
        unsafe {
            ffi::rustcrypto_plonky3_app_proof_validate(
                AIR_8,
                AIR_REVISION,
                wrong_proof_digest.as_ptr(),
                wrong_proof_digest.len(),
            )
        },
        RUSTCRYPTO_ERR_INVALID_PARAMETER
    );
}

/// Evidence hook for the cross-language Nim/Node/WASI smoke tests.
///
/// Disabled unless `PLONKY3_AIR_FIXTURE_DIR` is set, so the normal test run has
/// no filesystem side effects. It writes only the public proof/public artifacts
/// (never a witness) for AIR 6 and AIR 8 so a non-Rust consumer can verify the
/// exact bytes through its own C ABI binding.
#[test]
fn write_cross_language_fixtures_when_requested() {
    let Some(directory) = std::env::var_os("PLONKY3_AIR_FIXTURE_DIR") else {
        return;
    };
    let directory = std::path::PathBuf::from(directory);
    std::fs::create_dir_all(&directory).expect("create fixture directory");

    let (witness_6, public_6) = spend_u128::fixture();
    let proof_6 = prove(AIR_6, &witness_6, &public_6);
    let honest = honest_air_8();

    for (name, proof, public) in [
        ("air6", proof_6.as_slice(), public_6.as_slice()),
        ("air8", honest.proof.as_slice(), honest.public.as_slice()),
    ] {
        std::fs::write(directory.join(format!("{name}.proof")), proof)
            .expect("write proof fixture");
        std::fs::write(directory.join(format!("{name}.public")), public)
            .expect("write public fixture");
        eprintln!(
            "wrote {name}: proof={} bytes public={} bytes",
            proof.len(),
            public.len()
        );
    }
}
