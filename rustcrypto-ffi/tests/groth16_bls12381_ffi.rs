//! C ABI integration tests for the canonical experimental `RCCIRB2` prover.
//!
//! These tests drive the canonical C ABI roots
//! `rustcrypto_groth16_bls12381_setup` and
//! `rustcrypto_groth16_bls12381_prove`, then verify the resulting proof and
//! verifying key through `rustcrypto_groth16_bls12381_verify`. Deleted
//! revision-1 circuit/key/VK/proof bytes are rejection inputs.
//!
//! The default suite is Poseidon-only to keep runtime bounded. The full
//! 7,584-constraint Merkle32 roundtrip is available behind `#[ignore]`.

#![cfg(feature = "groth16-bls12381-prover")]

use ark_bls12_381::{Fr, G1Affine, G2Affine};
use ark_serialize::CanonicalSerialize;
use rust_crypto_ffi::groth16_bls12381::{
    PROOF_HEADER_LEN, PROOF_LEN, VK_MAX_LEN, rustcrypto_groth16_bls12381_verify,
};
use rust_crypto_ffi::groth16_bls12381_hash::{
    MERKLE_DEPTH, native_merkle_root32, native_poseidon, native_prf,
};
use rust_crypto_ffi::groth16_bls12381_prover::{
    MAX_PREPARED_BYTES, MAX_PREPARED_KEYS, encode_inputs, rustcrypto_groth16_bls12381_prepare,
    rustcrypto_groth16_bls12381_prepared_bytes, rustcrypto_groth16_bls12381_prepared_clear,
    rustcrypto_groth16_bls12381_prepared_count, rustcrypto_groth16_bls12381_prepared_prove,
    rustcrypto_groth16_bls12381_prepared_release, rustcrypto_groth16_bls12381_prove,
    rustcrypto_groth16_bls12381_setup,
};
use rust_crypto_ffi::groth16_circuit::{
    Circuit, FR_LEN, MAX_CIRCUIT_BYTES, MAX_CONSTRAINTS, MAX_INPUTS, MAX_KEY_BYTES,
    PRF_CONSTRAINTS, Wire,
};
use rust_crypto_ffi::{
    RUSTCRYPTO_ERR_INVALID_CIRCUIT_DATA, RUSTCRYPTO_ERR_INVALID_CURVE_POINT,
    RUSTCRYPTO_ERR_INVALID_PARAMETER, RUSTCRYPTO_ERR_INVALID_PROOF_FORMAT,
    RUSTCRYPTO_ERR_INVALID_VERIFYING_KEY, RUSTCRYPTO_ERR_NULL_INPUT_WITH_DATA,
    RUSTCRYPTO_ERR_NULL_OUTPUT, RUSTCRYPTO_ERR_OUTPUT_TOO_SHORT, RUSTCRYPTO_ERR_RANDOM_FAILED,
    RUSTCRYPTO_ERR_RESOURCE_LIMIT, RUSTCRYPTO_ERR_UNSUPPORTED_PROFILE,
    RUSTCRYPTO_ERR_VERIFICATION_FAILED, RUSTCRYPTO_ERR_VERSION_MISMATCH, RUSTCRYPTO_OK,
};
use std::ptr;
use std::sync::{Mutex, MutexGuard, OnceLock};
use std::thread;

const PK_MAGIC: &[u8; 8] = b"RCG16B2K";
const VK_MAGIC: &[u8; 8] = b"RCG16B2V";

unsafe extern "C" fn test_random(output: *mut u8, length: usize) -> i32 {
    if output.is_null() || length != 32 {
        return 1;
    }
    unsafe {
        ptr::copy_nonoverlapping([0x5au8; 32].as_ptr(), output, 32);
    }
    0
}

/// T12: a callback that cannot supply host entropy must fail closed.
unsafe extern "C" fn failing_random(_output: *mut u8, _length: usize) -> i32 {
    1
}

fn poseidon_circuit() -> Circuit {
    let mut circuit = Circuit::new(1, 2).unwrap();
    let output = circuit
        .poseidon([circuit.private(0).unwrap(), circuit.private(1).unwrap()])
        .unwrap();
    circuit.equal(output, circuit.public(0).unwrap()).unwrap();
    circuit
}

/// Minimal H3 PRF statement: `public[0] = prf(domain, key, context)` with the
/// three inputs in private slots 0..3 (`domain`, `key`, `context`).
fn prf_circuit() -> Circuit {
    let mut circuit = Circuit::new(1, 3).unwrap();
    let domain = circuit.private(0).unwrap();
    let key = circuit.private(1).unwrap();
    let context = circuit.private(2).unwrap();
    let digest = circuit.prf(domain, key, context).unwrap();
    circuit.equal(digest, circuit.public(0).unwrap()).unwrap();
    circuit
}

struct Fixture {
    circuit: Circuit,
    circuit_bytes: Vec<u8>,
    key: Vec<u8>,
    vk: Vec<u8>,
    public: Vec<u8>,
    witness: Vec<u8>,
    proof: Vec<u8>,
}

fn fixture() -> &'static Fixture {
    static FIXTURE: OnceLock<Fixture> = OnceLock::new();
    FIXTURE.get_or_init(|| {
        let circuit = poseidon_circuit();
        let circuit_bytes = circuit.to_bytes();

        let mut key = vec![0u8; MAX_KEY_BYTES];
        let mut vk = vec![0u8; VK_MAX_LEN];
        let mut key_len = 0usize;
        let mut vk_len = 0usize;
        let status = rustcrypto_groth16_bls12381_setup(
            circuit_bytes.as_ptr(),
            circuit_bytes.len(),
            Some(test_random),
            key.as_mut_ptr(),
            key.len(),
            &mut key_len,
            vk.as_mut_ptr(),
            vk.len(),
            &mut vk_len,
        );
        assert_eq!(status, RUSTCRYPTO_OK);
        key.truncate(key_len);
        vk.truncate(vk_len);

        let left = Fr::from(1u64);
        let right = Fr::from(2u64);
        let public = encode_inputs(&[native_poseidon([left, right])]);
        let witness = encode_inputs(&[left, right]);
        let mut proof = vec![0u8; PROOF_LEN];
        let status = rustcrypto_groth16_bls12381_prove(
            circuit_bytes.as_ptr(),
            circuit_bytes.len(),
            key.as_ptr(),
            key.len(),
            public.as_ptr(),
            public.len(),
            witness.as_ptr(),
            witness.len(),
            Some(test_random),
            proof.as_mut_ptr(),
            proof.len(),
        );
        assert_eq!(status, RUSTCRYPTO_OK);

        Fixture {
            circuit,
            circuit_bytes,
            key,
            vk,
            public,
            witness,
            proof,
        }
    })
}

/// Canonical PRF fixture driven entirely through the canonical C ABI.
///
/// `domain = 0x2222`, `key = 0x1111`, `context = 0x3333` are test-only values.
/// The public digest is the native pinned-permutation reference output.
struct PrfFixture {
    circuit: Circuit,
    circuit_bytes: Vec<u8>,
    proving_key: Vec<u8>,
    vk: Vec<u8>,
    public: Vec<u8>,
    witness: Vec<u8>,
    proof: Vec<u8>,
    domain: Fr,
    secret_key: Fr,
    context: Fr,
    output: Fr,
}

fn prf_fixture() -> &'static PrfFixture {
    static FIXTURE: OnceLock<PrfFixture> = OnceLock::new();
    FIXTURE.get_or_init(|| {
        let circuit = prf_circuit();
        let circuit_bytes = circuit.to_bytes();

        let domain = Fr::from(0x2222u64);
        let secret_key = Fr::from(0x1111u64);
        let context = Fr::from(0x3333u64);
        let output = native_prf(secret_key, domain, context);

        let public = encode_inputs(&[output]);
        let witness = encode_inputs(&[domain, secret_key, context]);

        let mut proving_key = vec![0u8; MAX_KEY_BYTES];
        let mut vk = vec![0u8; VK_MAX_LEN];
        let mut key_len = 0usize;
        let mut vk_len = 0usize;
        assert_eq!(
            rustcrypto_groth16_bls12381_setup(
                circuit_bytes.as_ptr(),
                circuit_bytes.len(),
                Some(test_random),
                proving_key.as_mut_ptr(),
                proving_key.len(),
                &mut key_len,
                vk.as_mut_ptr(),
                vk.len(),
                &mut vk_len,
            ),
            RUSTCRYPTO_OK
        );
        proving_key.truncate(key_len);
        vk.truncate(vk_len);

        let mut proof = vec![0u8; PROOF_LEN];
        assert_eq!(
            rustcrypto_groth16_bls12381_prove(
                circuit_bytes.as_ptr(),
                circuit_bytes.len(),
                proving_key.as_ptr(),
                proving_key.len(),
                public.as_ptr(),
                public.len(),
                witness.as_ptr(),
                witness.len(),
                Some(test_random),
                proof.as_mut_ptr(),
                proof.len(),
            ),
            RUSTCRYPTO_OK
        );

        PrfFixture {
            circuit,
            circuit_bytes,
            proving_key,
            vk,
            public,
            witness,
            proof,
            domain,
            secret_key,
            context,
            output,
        }
    })
}

/// Proves through the canonical C ABI with an explicit statement.
fn prove_prf(fixture: &PrfFixture, circuit: &[u8], public: &[u8], witness: &[u8]) -> i32 {
    let mut proof = vec![0u8; PROOF_LEN];
    rustcrypto_groth16_bls12381_prove(
        circuit.as_ptr(),
        circuit.len(),
        fixture.proving_key.as_ptr(),
        fixture.proving_key.len(),
        public.as_ptr(),
        public.len(),
        witness.as_ptr(),
        witness.len(),
        Some(test_random),
        proof.as_mut_ptr(),
        proof.len(),
    )
}

/// Verifies through the canonical C ABI with the PRF fixture VK.
fn verify_prf(fixture: &PrfFixture, proof: &[u8], public: &[u8]) -> i32 {
    rustcrypto_groth16_bls12381_verify(
        fixture.vk.as_ptr(),
        fixture.vk.len(),
        proof.as_ptr(),
        proof.len(),
        public.as_ptr(),
        public.len(),
        1,
    )
}

/// Runs canonical setup on raw circuit bytes and returns only the status. All
/// output buffers are null, so callers must pass circuits that fail to parse.
fn setup_status(bytes: &[u8]) -> i32 {
    let mut key_len = 0usize;
    let mut vk_len = 0usize;
    rustcrypto_groth16_bls12381_setup(
        bytes.as_ptr(),
        bytes.len(),
        Some(test_random),
        ptr::null_mut(),
        0,
        &mut key_len,
        ptr::null_mut(),
        0,
        &mut vk_len,
    )
}

fn raw_circuit(public: u32, private: u32, ops: u32, body: &[u8]) -> Vec<u8> {
    let mut bytes = b"RCCIRB2\0".to_vec();
    bytes.extend_from_slice(&public.to_be_bytes());
    bytes.extend_from_slice(&private.to_be_bytes());
    bytes.extend_from_slice(&ops.to_be_bytes());
    bytes.extend_from_slice(body);
    bytes
}

fn prove_with_key(fixture: &Fixture, circuit: &[u8], key: &[u8]) -> i32 {
    let mut proof = vec![0u8; PROOF_LEN];
    rustcrypto_groth16_bls12381_prove(
        circuit.as_ptr(),
        circuit.len(),
        key.as_ptr(),
        key.len(),
        fixture.public.as_ptr(),
        fixture.public.len(),
        fixture.witness.as_ptr(),
        fixture.witness.len(),
        Some(test_random),
        proof.as_mut_ptr(),
        proof.len(),
    )
}

fn verify(fixture: &Fixture, proof: &[u8], public: &[u8]) -> i32 {
    rustcrypto_groth16_bls12381_verify(
        fixture.vk.as_ptr(),
        fixture.vk.len(),
        proof.as_ptr(),
        proof.len(),
        public.as_ptr(),
        public.len(),
        1,
    )
}

/// Serializes the prepared-key C ABI tests in this integration binary. The
/// registry is process-global, so tests that assert counts/bytes or fill the
/// caps must not run concurrently with each other.
static PREPARED_TEST_LOCK: Mutex<()> = Mutex::new(());

fn prepared_guard() -> MutexGuard<'static, ()> {
    let guard = PREPARED_TEST_LOCK
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    assert_eq!(rustcrypto_groth16_bls12381_prepared_clear(), RUSTCRYPTO_OK);
    guard
}

fn prepare_handle(circuit: &[u8], key: &[u8]) -> (i32, u64) {
    let mut handle = 0u64;
    let status = rustcrypto_groth16_bls12381_prepare(
        circuit.as_ptr(),
        circuit.len(),
        key.as_ptr(),
        key.len(),
        &mut handle,
    );
    (status, handle)
}

fn prepared_prove_into(
    handle: u64,
    circuit: &[u8],
    public: &[u8],
    witness: &[u8],
    output: &mut [u8],
) -> i32 {
    rustcrypto_groth16_bls12381_prepared_prove(
        handle,
        circuit.as_ptr(),
        circuit.len(),
        public.as_ptr(),
        public.len(),
        witness.as_ptr(),
        witness.len(),
        Some(test_random),
        output.as_mut_ptr(),
        output.len(),
    )
}

/// Offset of the first `a_query` point in a canonical `RCG16B2K` envelope.
fn a_query_offset(key: &[u8], public_count: usize) -> usize {
    let circuit_len = u32::from_be_bytes(key[52..56].try_into().unwrap()) as usize;
    let mut offset = 56 + circuit_len;
    offset += 48; // alpha_g1
    offset += 3 * 96; // beta_g2 / gamma_g2 / delta_g2
    let ic_count = u32::from_be_bytes(key[offset..offset + 4].try_into().unwrap()) as usize;
    assert_eq!(ic_count, public_count + 1);
    offset += 4 + ic_count * 48;
    offset += 48 + 48; // beta_g1 / delta_g1
    offset += 4; // a_query count
    offset
}

fn infinity_g1_bytes() -> [u8; 48] {
    let mut bytes = [0u8; 48];
    G1Affine::identity()
        .serialize_compressed(&mut bytes[..])
        .unwrap();
    bytes
}

fn infinity_g2_bytes() -> [u8; 96] {
    let mut bytes = [0u8; 96];
    G2Affine::identity()
        .serialize_compressed(&mut bytes[..])
        .unwrap();
    bytes
}

/// Rewrites the query section of a real key so it is large but still parses.
///
/// The query counts are not checked against the circuit until proving, so this
/// envelope is valid for [`rustcrypto_groth16_bls12381_prepare`] (which is what
/// the byte-cap test needs) but is not usable for a proof. Every query point is
/// the point at infinity, which is allowed outside the verifying key and keeps
/// the checked decode cheap.
fn large_prepared_key(base: &[u8], public_count: usize) -> Vec<u8> {
    // The reader caps each query at 2 * MAX_CONSTRAINTS entries.
    const G1_POINTS: usize = 2 * MAX_CONSTRAINTS;
    const G2_POINTS: usize = 2 * MAX_CONSTRAINTS;
    let mut key = base[..a_query_offset(base, public_count) - 4].to_vec();
    let g1 = infinity_g1_bytes();
    let g2 = infinity_g2_bytes();
    for _ in 0..2 {
        // a_query, then b_g1_query
        key.extend_from_slice(&(G1_POINTS as u32).to_be_bytes());
        for _ in 0..G1_POINTS {
            key.extend_from_slice(&g1);
        }
    }
    key.extend_from_slice(&(G2_POINTS as u32).to_be_bytes()); // b_g2_query
    for _ in 0..G2_POINTS {
        key.extend_from_slice(&g2);
    }
    key.extend_from_slice(&(G1_POINTS as u32).to_be_bytes()); // h_query
    for _ in 0..G1_POINTS {
        key.extend_from_slice(&g1);
    }
    key.extend_from_slice(&0u32.to_be_bytes()); // l_query
    key
}

#[test]
fn canonical_setup_prove_and_existing_verifier_accept_cross_abi() {
    let fixture = fixture();
    assert_eq!(&fixture.key[..8], PK_MAGIC);
    assert_eq!(&fixture.vk[..8], VK_MAGIC);
    assert_eq!(fixture.proof.len(), PROOF_LEN);
    assert_eq!(
        verify(fixture, &fixture.proof, &fixture.public),
        RUSTCRYPTO_OK,
        "the canonical verifier must accept a canonical proof/VK pair"
    );
    assert_eq!(
        verify(fixture, &fixture.proof, &fixture.public),
        rustcrypto_groth16_bls12381_verify(
            fixture.vk.as_ptr(),
            fixture.vk.len(),
            fixture.proof.as_ptr(),
            fixture.proof.len(),
            fixture.public.as_ptr(),
            fixture.public.len(),
            1,
        )
    );
}

#[test]
fn canonical_setup_reports_required_lengths_before_short_buffer_error() {
    let fixture = fixture();
    let mut key_len = 0usize;
    let mut vk_len = 0usize;
    let status = rustcrypto_groth16_bls12381_setup(
        fixture.circuit_bytes.as_ptr(),
        fixture.circuit_bytes.len(),
        Some(test_random),
        ptr::null_mut(),
        0,
        &mut key_len,
        ptr::null_mut(),
        0,
        &mut vk_len,
    );
    assert_eq!(status, RUSTCRYPTO_ERR_OUTPUT_TOO_SHORT);
    assert_eq!(key_len, fixture.key.len());
    assert_eq!(vk_len, fixture.vk.len());
}

#[test]
fn canonical_setup_validates_pointers_lengths_and_entropy() {
    let fixture = fixture();
    let circuit = fixture.circuit_bytes.as_ptr();
    let circuit_len = fixture.circuit_bytes.len();
    let mut key_len = 0usize;
    let mut vk_len = 0usize;

    assert_eq!(
        rustcrypto_groth16_bls12381_setup(
            circuit,
            circuit_len,
            Some(test_random),
            ptr::null_mut(),
            0,
            ptr::null_mut(),
            ptr::null_mut(),
            0,
            &mut vk_len,
        ),
        RUSTCRYPTO_ERR_NULL_OUTPUT
    );
    assert_eq!(
        rustcrypto_groth16_bls12381_setup(
            circuit,
            circuit_len,
            Some(test_random),
            ptr::null_mut(),
            0,
            &mut key_len,
            ptr::null_mut(),
            0,
            ptr::null_mut(),
        ),
        RUSTCRYPTO_ERR_NULL_OUTPUT
    );
    assert_eq!(
        rustcrypto_groth16_bls12381_setup(
            ptr::null(),
            1,
            Some(test_random),
            ptr::null_mut(),
            0,
            &mut key_len,
            ptr::null_mut(),
            0,
            &mut vk_len,
        ),
        RUSTCRYPTO_ERR_NULL_INPUT_WITH_DATA
    );
    assert_eq!(
        rustcrypto_groth16_bls12381_setup(
            circuit,
            MAX_CIRCUIT_BYTES + 1,
            Some(test_random),
            ptr::null_mut(),
            0,
            &mut key_len,
            ptr::null_mut(),
            0,
            &mut vk_len,
        ),
        RUSTCRYPTO_ERR_INVALID_CIRCUIT_DATA
    );

    // A missing entropy callback fails before any setup work or length write.
    key_len = 0;
    vk_len = 0;
    assert_eq!(
        rustcrypto_groth16_bls12381_setup(
            circuit,
            circuit_len,
            None,
            ptr::null_mut(),
            0,
            &mut key_len,
            ptr::null_mut(),
            0,
            &mut vk_len,
        ),
        RUSTCRYPTO_ERR_RANDOM_FAILED
    );
    assert_eq!((key_len, vk_len), (0, 0));
}

#[test]
fn canonical_prove_rejects_short_null_and_oversized_buffers() {
    let fixture = fixture();
    let circuit = fixture.circuit_bytes.as_ptr();
    let circuit_len = fixture.circuit_bytes.len();
    let key = fixture.key.as_ptr();
    let key_len = fixture.key.len();
    let public = fixture.public.as_ptr();
    let public_len = fixture.public.len();
    let witness = fixture.witness.as_ptr();
    let witness_len = fixture.witness.len();

    let mut short = vec![0u8; PROOF_LEN - 1];
    assert_eq!(
        rustcrypto_groth16_bls12381_prove(
            circuit,
            circuit_len,
            key,
            key_len,
            public,
            public_len,
            witness,
            witness_len,
            Some(test_random),
            short.as_mut_ptr(),
            short.len(),
        ),
        RUSTCRYPTO_ERR_OUTPUT_TOO_SHORT
    );

    let mut output = vec![0u8; PROOF_LEN];
    assert_eq!(
        rustcrypto_groth16_bls12381_prove(
            circuit,
            circuit_len,
            key,
            key_len,
            public,
            public_len,
            witness,
            witness_len,
            Some(test_random),
            ptr::null_mut(),
            output.len(),
        ),
        RUSTCRYPTO_ERR_NULL_OUTPUT
    );
    assert_eq!(
        rustcrypto_groth16_bls12381_prove(
            circuit,
            circuit_len,
            key,
            key_len,
            public,
            public_len,
            witness,
            witness_len,
            Some(test_random),
            output.as_mut_ptr(),
            0,
        ),
        RUSTCRYPTO_ERR_OUTPUT_TOO_SHORT
    );

    assert_eq!(
        rustcrypto_groth16_bls12381_prove(
            ptr::null(),
            1,
            key,
            key_len,
            public,
            public_len,
            witness,
            witness_len,
            Some(test_random),
            output.as_mut_ptr(),
            output.len(),
        ),
        RUSTCRYPTO_ERR_NULL_INPUT_WITH_DATA
    );
    assert_eq!(
        rustcrypto_groth16_bls12381_prove(
            circuit,
            MAX_CIRCUIT_BYTES + 1,
            key,
            key_len,
            public,
            public_len,
            witness,
            witness_len,
            Some(test_random),
            output.as_mut_ptr(),
            output.len(),
        ),
        RUSTCRYPTO_ERR_INVALID_CIRCUIT_DATA
    );
    assert_eq!(
        rustcrypto_groth16_bls12381_prove(
            circuit,
            circuit_len,
            key,
            key_len,
            ptr::null(),
            FR_LEN,
            witness,
            witness_len,
            Some(test_random),
            output.as_mut_ptr(),
            output.len(),
        ),
        RUSTCRYPTO_ERR_NULL_INPUT_WITH_DATA
    );
    assert_eq!(
        rustcrypto_groth16_bls12381_prove(
            circuit,
            circuit_len,
            key,
            key_len,
            public,
            public_len,
            ptr::null(),
            FR_LEN,
            Some(test_random),
            output.as_mut_ptr(),
            output.len(),
        ),
        RUSTCRYPTO_ERR_NULL_INPUT_WITH_DATA
    );
    assert_eq!(
        rustcrypto_groth16_bls12381_prove(
            circuit,
            circuit_len,
            key,
            key_len,
            public,
            MAX_INPUTS * FR_LEN + 1,
            witness,
            witness_len,
            Some(test_random),
            output.as_mut_ptr(),
            output.len(),
        ),
        RUSTCRYPTO_ERR_INVALID_CIRCUIT_DATA
    );

    // Missing entropy must fail closed before proving.
    assert_eq!(
        rustcrypto_groth16_bls12381_prove(
            circuit,
            circuit_len,
            key,
            key_len,
            public,
            public_len,
            witness,
            witness_len,
            None,
            output.as_mut_ptr(),
            output.len(),
        ),
        RUSTCRYPTO_ERR_RANDOM_FAILED
    );
}

#[test]
fn canonical_rejects_wrong_key_circuit_tampered_proof_and_wrong_public_input() {
    let fixture = fixture();

    // A different circuit definition cannot reuse the original key.
    let mut other_circuit = fixture.circuit.clone();
    other_circuit
        .equal(
            other_circuit.public(0).unwrap(),
            other_circuit.public(0).unwrap(),
        )
        .unwrap();
    let other_bytes = other_circuit.to_bytes();
    assert_eq!(
        prove_with_key(fixture, &other_bytes, &fixture.key),
        RUSTCRYPTO_ERR_VERSION_MISMATCH
    );

    // Wrong key codec/profile/revision/digest and wrong magic fail closed.
    let mut wrong = fixture.key.clone();
    wrong[8..12].copy_from_slice(&1u32.to_be_bytes());
    assert_eq!(
        prove_with_key(fixture, &fixture.circuit_bytes, &wrong),
        RUSTCRYPTO_ERR_VERSION_MISMATCH
    );

    let mut wrong = fixture.key.clone();
    wrong[12..16].copy_from_slice(&2u32.to_be_bytes());
    assert_eq!(
        prove_with_key(fixture, &fixture.circuit_bytes, &wrong),
        RUSTCRYPTO_ERR_UNSUPPORTED_PROFILE
    );

    let mut wrong = fixture.key.clone();
    wrong[16..20].copy_from_slice(&2u32.to_be_bytes());
    assert_eq!(
        prove_with_key(fixture, &fixture.circuit_bytes, &wrong),
        RUSTCRYPTO_ERR_UNSUPPORTED_PROFILE
    );

    let mut wrong = fixture.key.clone();
    wrong[20] ^= 1;
    assert_eq!(
        prove_with_key(fixture, &fixture.circuit_bytes, &wrong),
        RUSTCRYPTO_ERR_VERSION_MISMATCH
    );

    let mut wrong = fixture.key.clone();
    wrong[0] ^= 1;
    assert_eq!(
        prove_with_key(fixture, &fixture.circuit_bytes, &wrong),
        RUSTCRYPTO_ERR_INVALID_CIRCUIT_DATA
    );

    // Tampered proof body: either checked point decoding or the pairing check
    // must reject it.
    let mut tampered = fixture.proof.clone();
    tampered[PROOF_HEADER_LEN] ^= 1;
    assert!(matches!(
        verify(fixture, &tampered, &fixture.public),
        RUSTCRYPTO_ERR_INVALID_CURVE_POINT | RUSTCRYPTO_ERR_VERIFICATION_FAILED
    ));

    // Wrong public input against an honest proof.
    let wrong_public =
        encode_inputs(&[native_poseidon([Fr::from(1u64), Fr::from(2u64)]) + Fr::from(1u64)]);
    assert_eq!(
        verify(fixture, &fixture.proof, &wrong_public),
        RUSTCRYPTO_ERR_VERIFICATION_FAILED
    );
}

/// T07/T10 scope: the experimental H3 PRF statement round-trips through the
/// canonical C ABI (`setup` / `prove` / `verify`, no `_v2_*` names).
#[test]
fn canonical_prf_setup_prove_verify_through_c_abi() {
    let fixture = prf_fixture();
    assert_eq!(&fixture.proving_key[..8], PK_MAGIC);
    assert_eq!(&fixture.vk[..8], VK_MAGIC);
    assert_eq!(fixture.proof.len(), PROOF_LEN);
    assert_eq!(PRF_CONSTRAINTS, 237);
    assert_eq!(
        fixture.circuit.estimated_constraints(),
        PRF_CONSTRAINTS + 2,
        "one PRF plus one equal binding"
    );

    assert_eq!(
        verify_prf(fixture, &fixture.proof, &fixture.public),
        RUSTCRYPTO_OK,
        "a canonical PRF proof must verify through the canonical C ABI"
    );

    // The honest R1CS input is deterministic: proving again succeeds.
    assert_eq!(
        prove_prf(
            fixture,
            &fixture.circuit_bytes,
            &fixture.public,
            &fixture.witness
        ),
        RUSTCRYPTO_OK
    );

    // Wrong public digest against the honest proof.
    let wrong_public = encode_inputs(&[fixture.output + Fr::from(1u64)]);
    assert_eq!(
        verify_prf(fixture, &fixture.proof, &wrong_public),
        RUSTCRYPTO_ERR_VERIFICATION_FAILED
    );

    // Tampered proof body: checked point decoding or the pairing check rejects.
    let mut tampered = fixture.proof.clone();
    tampered[PROOF_HEADER_LEN] ^= 1;
    assert!(matches!(
        verify_prf(fixture, &tampered, &fixture.public),
        RUSTCRYPTO_ERR_INVALID_CURVE_POINT | RUSTCRYPTO_ERR_VERIFICATION_FAILED
    ));

    // The proving key is bound to the exact PRF circuit bytes.
    let mut other_circuit = fixture.circuit.clone();
    other_circuit
        .equal(
            other_circuit.public(0).unwrap(),
            other_circuit.public(0).unwrap(),
        )
        .unwrap();
    assert_eq!(
        prove_prf(
            fixture,
            &other_circuit.to_bytes(),
            &fixture.public,
            &fixture.witness
        ),
        RUSTCRYPTO_ERR_VERSION_MISMATCH
    );
}

/// T08: key / domain / context are constrained private wires, so mutating any
/// one of them while keeping the honest public digest is rejected. `key` here is
/// the private PRF key, not the proving key.
#[test]
fn canonical_prf_wrong_key_domain_and_context_witnesses_are_rejected() {
    let fixture = prf_fixture();
    let honest = [fixture.domain, fixture.secret_key, fixture.context];

    for (label, index) in [("domain", 0usize), ("key", 1), ("context", 2)] {
        let mut mutated = honest;
        mutated[index] += Fr::from(1u64);
        let witness = encode_inputs(&mutated);
        assert_eq!(
            prove_prf(fixture, &fixture.circuit_bytes, &fixture.public, &witness),
            RUSTCRYPTO_ERR_VERIFICATION_FAILED,
            "mutated PRF {label} must be rejected before a proof is produced"
        );
    }

    // Swapping domain and key also changes the constrained output.
    let mut swapped = honest;
    swapped.swap(0, 1);
    assert_eq!(
        prove_prf(
            fixture,
            &fixture.circuit_bytes,
            &fixture.public,
            &encode_inputs(&swapped)
        ),
        RUSTCRYPTO_ERR_VERIFICATION_FAILED
    );

    // The unmodified witness still satisfies the statement.
    assert_eq!(
        prove_prf(
            fixture,
            &fixture.circuit_bytes,
            &fixture.public,
            &fixture.witness
        ),
        RUSTCRYPTO_OK
    );
}

/// T12: PRF setup/prove must fail closed on entropy failure and write no
/// partial proof.
#[test]
fn t12_prf_entropy_callback_failure_fails_closed() {
    let fixture = prf_fixture();
    let mut key = vec![0u8; MAX_KEY_BYTES];
    let mut vk = vec![0u8; VK_MAX_LEN];
    let mut key_len = 0usize;
    let mut vk_len = 0usize;
    assert_eq!(
        rustcrypto_groth16_bls12381_setup(
            fixture.circuit_bytes.as_ptr(),
            fixture.circuit_bytes.len(),
            Some(failing_random),
            key.as_mut_ptr(),
            key.len(),
            &mut key_len,
            vk.as_mut_ptr(),
            vk.len(),
            &mut vk_len,
        ),
        RUSTCRYPTO_ERR_RANDOM_FAILED
    );
    assert_eq!((key_len, vk_len), (0, 0));

    let mut output = vec![0u8; PROOF_LEN];
    assert_eq!(
        rustcrypto_groth16_bls12381_prove(
            fixture.circuit_bytes.as_ptr(),
            fixture.circuit_bytes.len(),
            fixture.proving_key.as_ptr(),
            fixture.proving_key.len(),
            fixture.public.as_ptr(),
            fixture.public.len(),
            fixture.witness.as_ptr(),
            fixture.witness.len(),
            Some(failing_random),
            output.as_mut_ptr(),
            output.len(),
        ),
        RUSTCRYPTO_ERR_RANDOM_FAILED
    );
    assert_eq!(
        output,
        vec![0u8; PROOF_LEN],
        "a failed PRF prove call must not write a partial proof"
    );
}

/// Task 8 / T11: the PRF builder enforces the unchanged 32,768 constraint cap,
/// and unknown tags, wrong PRF `aux`/arity and malformed/truncated PRF circuits
/// fail closed at the canonical C ABI.
#[test]
fn prf_constraint_cap_unknown_tag_wrong_aux_and_malformed_fail_closed() {
    // PRF operations are capped: floor(32768 / 237) = 138 fit; the 139th does
    // not. The same three private wires are reused, so this only exercises cost.
    let mut circuit = Circuit::new(1, 3).unwrap();
    let domain = circuit.private(0).unwrap();
    let key = circuit.private(1).unwrap();
    let context = circuit.private(2).unwrap();
    let mut accepted = 0usize;
    loop {
        match circuit.prf(domain, key, context) {
            Ok(_) => accepted += 1,
            Err(status) => {
                assert_eq!(status, RUSTCRYPTO_ERR_INVALID_CIRCUIT_DATA);
                break;
            }
        }
    }
    assert_eq!(accepted, MAX_CONSTRAINTS / PRF_CONSTRAINTS);
    assert_eq!(accepted, 138);
    assert_eq!(circuit.estimated_constraints(), accepted * PRF_CONSTRAINTS);
    assert!(circuit.estimated_constraints() <= MAX_CONSTRAINTS);

    // Unknown tag 10 is invalid circuit data.
    let unknown_tag = raw_circuit(1, 3, 1, &[10, 0, 0, 0]);
    assert_eq!(
        setup_status(&unknown_tag),
        RUSTCRYPTO_ERR_INVALID_CIRCUIT_DATA
    );

    // Tag 9 with a non-pinned `aux` selector is an unsupported profile.
    let mut wrong_aux = vec![9u8, 2];
    wrong_aux.extend_from_slice(&3u16.to_be_bytes());
    for slot in 0..3u32 {
        wrong_aux.extend_from_slice(&slot.to_be_bytes());
    }
    assert_eq!(
        setup_status(&raw_circuit(1, 3, 1, &wrong_aux)),
        RUSTCRYPTO_ERR_UNSUPPORTED_PROFILE
    );

    // Tag 9 with argc 2 is invalid data (rejected before arguments are read).
    let mut wrong_arity = vec![9u8, 1];
    wrong_arity.extend_from_slice(&2u16.to_be_bytes());
    wrong_arity.extend_from_slice(&0u32.to_be_bytes());
    wrong_arity.extend_from_slice(&1u32.to_be_bytes());
    assert_eq!(
        setup_status(&raw_circuit(1, 3, 1, &wrong_arity)),
        RUSTCRYPTO_ERR_INVALID_CIRCUIT_DATA
    );

    // A valid PRF definition truncated by one byte, and one with a trailing
    // byte, both fail closed.
    let valid = prf_fixture().circuit_bytes.clone();
    assert_eq!(
        setup_status(&valid[..valid.len() - 1]),
        RUSTCRYPTO_ERR_INVALID_CIRCUIT_DATA
    );
    let mut trailing = valid;
    trailing.push(0);
    assert_eq!(setup_status(&trailing), RUSTCRYPTO_ERR_INVALID_CIRCUIT_DATA);
}

/// T11: key/witness caps are checked before any buffer is decoded.
#[test]
fn t11_key_and_witness_caps_fail_closed() {
    let fixture = fixture();
    let mut output = vec![0u8; PROOF_LEN];

    // A key longer than MAX_KEY_BYTES is rejected before dereferencing it.
    assert_eq!(
        rustcrypto_groth16_bls12381_prove(
            fixture.circuit_bytes.as_ptr(),
            fixture.circuit_bytes.len(),
            fixture.key.as_ptr(),
            MAX_KEY_BYTES + 1,
            fixture.public.as_ptr(),
            fixture.public.len(),
            fixture.witness.as_ptr(),
            fixture.witness.len(),
            Some(test_random),
            output.as_mut_ptr(),
            output.len(),
        ),
        RUSTCRYPTO_ERR_INVALID_CIRCUIT_DATA
    );

    // Oversized witness input is rejected before decoding.
    assert_eq!(
        rustcrypto_groth16_bls12381_prove(
            fixture.circuit_bytes.as_ptr(),
            fixture.circuit_bytes.len(),
            fixture.key.as_ptr(),
            fixture.key.len(),
            fixture.public.as_ptr(),
            fixture.public.len(),
            fixture.witness.as_ptr(),
            MAX_INPUTS * FR_LEN + 1,
            Some(test_random),
            output.as_mut_ptr(),
            output.len(),
        ),
        RUSTCRYPTO_ERR_INVALID_CIRCUIT_DATA
    );

    // At exactly MAX_KEY_BYTES the key is not rejected by the length cap; the
    // malformed (all-zero) envelope still fails closed at magic validation.
    let max_key = vec![0u8; MAX_KEY_BYTES];
    assert_eq!(
        rustcrypto_groth16_bls12381_prove(
            fixture.circuit_bytes.as_ptr(),
            fixture.circuit_bytes.len(),
            max_key.as_ptr(),
            max_key.len(),
            fixture.public.as_ptr(),
            fixture.public.len(),
            fixture.witness.as_ptr(),
            fixture.witness.len(),
            Some(test_random),
            output.as_mut_ptr(),
            output.len(),
        ),
        RUSTCRYPTO_ERR_INVALID_CIRCUIT_DATA
    );

    // At exactly MAX_CIRCUIT_BYTES the byte cap is not the rejection reason,
    // but the malformed body still fails closed without reading past the slice.
    let malformed = vec![0u8; MAX_CIRCUIT_BYTES];
    let mut key_len = 0usize;
    let mut vk_len = 0usize;
    assert_eq!(
        rustcrypto_groth16_bls12381_setup(
            malformed.as_ptr(),
            malformed.len(),
            Some(test_random),
            ptr::null_mut(),
            0,
            &mut key_len,
            ptr::null_mut(),
            0,
            &mut vk_len,
        ),
        RUSTCRYPTO_ERR_INVALID_CIRCUIT_DATA
    );
    assert_eq!((key_len, vk_len), (0, 0));
}

/// T12: an entropy callback failure aborts setup/prove with no output.
#[test]
fn t12_entropy_callback_failure_fails_closed() {
    let fixture = fixture();
    let mut key = vec![0u8; MAX_KEY_BYTES];
    let mut vk = vec![0u8; VK_MAX_LEN];
    let mut key_len = 0usize;
    let mut vk_len = 0usize;
    assert_eq!(
        rustcrypto_groth16_bls12381_setup(
            fixture.circuit_bytes.as_ptr(),
            fixture.circuit_bytes.len(),
            Some(failing_random),
            key.as_mut_ptr(),
            key.len(),
            &mut key_len,
            vk.as_mut_ptr(),
            vk.len(),
            &mut vk_len,
        ),
        RUSTCRYPTO_ERR_RANDOM_FAILED
    );
    assert_eq!((key_len, vk_len), (0, 0));

    let mut output = vec![0u8; PROOF_LEN];
    assert_eq!(
        rustcrypto_groth16_bls12381_prove(
            fixture.circuit_bytes.as_ptr(),
            fixture.circuit_bytes.len(),
            fixture.key.as_ptr(),
            fixture.key.len(),
            fixture.public.as_ptr(),
            fixture.public.len(),
            fixture.witness.as_ptr(),
            fixture.witness.len(),
            Some(failing_random),
            output.as_mut_ptr(),
            output.len(),
        ),
        RUSTCRYPTO_ERR_RANDOM_FAILED
    );
    assert_eq!(
        output,
        vec![0u8; PROOF_LEN],
        "a failed prove call must not write a partial proof"
    );
}

/// T14: the canonical C ABI has no version-suffixed or prepared-key symbols.
#[test]
fn t14_canonical_c_abi_has_no_legacy_or_prepared_symbols() {
    let manifest = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
    let files = [
        "src/groth16_bls12381.rs",
        "src/groth16_bls12381_prover.rs",
        "src/groth16_bls12381_rng.rs",
        "src/groth16_bls12381_codec.rs",
        "src/groth16_circuit.rs",
    ];
    let mut source = String::new();
    for file in files {
        source.push_str(
            &std::fs::read_to_string(manifest.join(file))
                .unwrap_or_else(|error| panic!("cannot read {file}: {error}")),
        );
    }

    for forbidden in [
        "rustcrypto_groth16_bls12381_v2_setup",
        "rustcrypto_groth16_bls12381_v2_prove",
        "rustcrypto_groth16_bls12381_key_prepare",
        "rustcrypto_groth16_bls12381_key_release",
        "rustcrypto_groth16_bls12381_prove_prepared",
    ] {
        assert!(
            !source.contains(forbidden),
            "deleted C ABI symbol {forbidden} must not remain in the Groth16 sources"
        );
    }
    assert!(
        !source.contains("_v2_"),
        "the Groth16 sources must not retain version-suffixed v2 names"
    );

    for canonical in [
        "rustcrypto_groth16_bls12381_setup",
        "rustcrypto_groth16_bls12381_prove",
        "rustcrypto_groth16_bls12381_verify",
        "rustcrypto_groth16_bls12381_vk_validate",
        "rustcrypto_groth16_bls12381_proof_validate",
        "rustcrypto_groth16_bls12381_vk_digest",
        "rustcrypto_groth16_bls12381_profile_id",
        "rustcrypto_groth16_bls12381_codec_version",
        "rustcrypto_groth16_bls12381_prepare",
        "rustcrypto_groth16_bls12381_prepared_prove",
        "rustcrypto_groth16_bls12381_prepared_release",
        "rustcrypto_groth16_bls12381_prepared_count",
        "rustcrypto_groth16_bls12381_prepared_bytes",
        "rustcrypto_groth16_bls12381_prepared_clear",
    ] {
        assert!(
            source.contains(&format!("fn {canonical}(")),
            "canonical C ABI symbol {canonical} is missing"
        );
    }
}

#[test]
#[ignore = "7,584-constraint Merkle32 setup is too slow for the default FFI suite"]
fn canonical_merkle32_roundtrip_through_c_abi() {
    let mut circuit = Circuit::new(1, 65).unwrap();
    let leaf = circuit.private(0).unwrap();
    let siblings: Vec<Wire> = (1..33).map(|i| circuit.private(i).unwrap()).collect();
    let directions: Vec<Wire> = (33..65).map(|i| circuit.private(i).unwrap()).collect();
    let root = circuit.merkle_root32(leaf, &siblings, &directions).unwrap();
    circuit.equal(root, circuit.public(0).unwrap()).unwrap();
    let circuit_bytes = circuit.to_bytes();

    let leaf = Fr::from(7u64);
    let sibling_values: [Fr; MERKLE_DEPTH] = core::array::from_fn(|i| Fr::from(100 + i as u64));
    let direction_bits: [bool; MERKLE_DEPTH] = core::array::from_fn(|i| i % 3 == 0);
    let root = native_merkle_root32(leaf, &sibling_values, &direction_bits);

    let mut witness = Vec::with_capacity(1 + MERKLE_DEPTH + MERKLE_DEPTH);
    witness.push(leaf);
    witness.extend_from_slice(&sibling_values);
    witness.extend(
        direction_bits
            .iter()
            .map(|bit| if *bit { Fr::from(1u64) } else { Fr::from(0u64) }),
    );
    let public = encode_inputs(&[root]);
    let witness = encode_inputs(&witness);

    let mut key = vec![0u8; MAX_KEY_BYTES];
    let mut vk = vec![0u8; VK_MAX_LEN];
    let mut key_len = 0usize;
    let mut vk_len = 0usize;
    assert_eq!(
        rustcrypto_groth16_bls12381_setup(
            circuit_bytes.as_ptr(),
            circuit_bytes.len(),
            Some(test_random),
            key.as_mut_ptr(),
            key.len(),
            &mut key_len,
            vk.as_mut_ptr(),
            vk.len(),
            &mut vk_len,
        ),
        RUSTCRYPTO_OK
    );
    key.truncate(key_len);
    vk.truncate(vk_len);

    let mut proof = vec![0u8; PROOF_LEN];
    assert_eq!(
        rustcrypto_groth16_bls12381_prove(
            circuit_bytes.as_ptr(),
            circuit_bytes.len(),
            key.as_ptr(),
            key.len(),
            public.as_ptr(),
            public.len(),
            witness.as_ptr(),
            witness.len(),
            Some(test_random),
            proof.as_mut_ptr(),
            proof.len(),
        ),
        RUSTCRYPTO_OK
    );
    assert_eq!(
        rustcrypto_groth16_bls12381_verify(
            vk.as_ptr(),
            vk.len(),
            proof.as_ptr(),
            proof.len(),
            public.as_ptr(),
            public.len(),
            1,
        ),
        RUSTCRYPTO_OK
    );
}

#[test]
fn rejects_revision1_fixed_bytes() {
    let fixture = fixture();

    // Deleted revision-1 circuit bytes are rejected before setup/keygen.
    let mut revision1_circuit = b"RCCIRB1\0".to_vec();
    revision1_circuit.extend_from_slice(&1u32.to_be_bytes());
    revision1_circuit.extend_from_slice(&0u32.to_be_bytes());
    revision1_circuit.extend_from_slice(&0u32.to_be_bytes());
    let mut key_len = 0usize;
    let mut vk_len = 0usize;
    assert_eq!(
        rustcrypto_groth16_bls12381_setup(
            revision1_circuit.as_ptr(),
            revision1_circuit.len(),
            Some(test_random),
            ptr::null_mut(),
            0,
            &mut key_len,
            ptr::null_mut(),
            0,
            &mut vk_len,
        ),
        RUSTCRYPTO_ERR_INVALID_CIRCUIT_DATA
    );

    // Deleted revision-1 proving-key magic.
    let mut revision1_key = fixture.key.clone();
    revision1_key[..8].copy_from_slice(b"RCG16B1K");
    assert_eq!(
        prove_with_key(fixture, &fixture.circuit_bytes, &revision1_key),
        RUSTCRYPTO_ERR_INVALID_CIRCUIT_DATA
    );

    // Deleted revision-1 verifying-key and proof magic fail closed.
    let mut revision1_vk = fixture.vk.clone();
    revision1_vk[..8].copy_from_slice(b"RCG16B1V");
    assert_eq!(
        rustcrypto_groth16_bls12381_verify(
            revision1_vk.as_ptr(),
            revision1_vk.len(),
            fixture.proof.as_ptr(),
            fixture.proof.len(),
            fixture.public.as_ptr(),
            fixture.public.len(),
            1,
        ),
        RUSTCRYPTO_ERR_INVALID_VERIFYING_KEY
    );
    let mut revision1_proof = fixture.proof.clone();
    revision1_proof[..8].copy_from_slice(b"RCG16B1P");
    assert_eq!(
        rustcrypto_groth16_bls12381_verify(
            fixture.vk.as_ptr(),
            fixture.vk.len(),
            revision1_proof.as_ptr(),
            revision1_proof.len(),
            fixture.public.as_ptr(),
            fixture.public.len(),
            1,
        ),
        RUSTCRYPTO_ERR_INVALID_PROOF_FORMAT
    );
}

/// v2 prepared-key C ABI: prepare -> prepared_prove -> verify, handle lifecycle,
/// count/bytes accounting, and byte-identical output to canonical `prove` for
/// the same key and deterministic random callback.
#[test]
fn prepared_key_roundtrip_lifecycle_and_matches_canonical_prove() {
    let _guard = prepared_guard();
    let fixture = fixture();

    let (status, handle) = prepare_handle(&fixture.circuit_bytes, &fixture.key);
    assert_eq!(status, RUSTCRYPTO_OK);
    assert_ne!(handle, 0, "handle 0 is reserved as invalid");
    assert_eq!(rustcrypto_groth16_bls12381_prepared_count(), 1);
    assert_eq!(
        rustcrypto_groth16_bls12381_prepared_bytes(),
        fixture.key.len()
    );

    let mut proof = vec![0u8; PROOF_LEN];
    assert_eq!(
        prepared_prove_into(
            handle,
            &fixture.circuit_bytes,
            &fixture.public,
            &fixture.witness,
            &mut proof,
        ),
        RUSTCRYPTO_OK
    );
    assert_eq!(proof.len(), PROOF_LEN);
    assert_eq!(verify(fixture, &proof, &fixture.public), RUSTCRYPTO_OK);
    assert_eq!(
        proof, fixture.proof,
        "same key and deterministic RNG must give the same proof as `prove`"
    );

    // The same handle can prove again and is not consumed by a proof.
    let mut second = vec![0u8; PROOF_LEN];
    assert_eq!(
        prepared_prove_into(
            handle,
            &fixture.circuit_bytes,
            &fixture.public,
            &fixture.witness,
            &mut second,
        ),
        RUSTCRYPTO_OK
    );
    assert_eq!(second, proof);

    assert_eq!(
        rustcrypto_groth16_bls12381_prepared_release(handle),
        RUSTCRYPTO_OK
    );
    assert_eq!(rustcrypto_groth16_bls12381_prepared_count(), 0);
    assert_eq!(rustcrypto_groth16_bls12381_prepared_bytes(), 0);

    // Released handles are invalid, including a second release.
    let mut output = vec![0u8; PROOF_LEN];
    assert_eq!(
        prepared_prove_into(
            handle,
            &fixture.circuit_bytes,
            &fixture.public,
            &fixture.witness,
            &mut output,
        ),
        RUSTCRYPTO_ERR_INVALID_PARAMETER
    );
    assert_eq!(
        output,
        vec![0u8; PROOF_LEN],
        "a failed prepared prove must not write a partial proof"
    );
    assert_eq!(
        rustcrypto_groth16_bls12381_prepared_release(handle),
        RUSTCRYPTO_ERR_INVALID_PARAMETER
    );
    assert_eq!(
        rustcrypto_groth16_bls12381_prepared_release(0),
        RUSTCRYPTO_ERR_INVALID_PARAMETER
    );
    assert_eq!(
        rustcrypto_groth16_bls12381_prepared_release(u64::MAX),
        RUSTCRYPTO_ERR_INVALID_PARAMETER
    );

    // clear is idempotent and succeeds even with no live handles.
    assert_eq!(rustcrypto_groth16_bls12381_prepared_clear(), RUSTCRYPTO_OK);
    assert_eq!(rustcrypto_groth16_bls12381_prepared_clear(), RUSTCRYPTO_OK);
}

/// Wrong circuit/key bindings and malformed curve points are rejected by
/// `prepare` and `prepared_prove`; `prepared_clear` invalidates live handles.
#[test]
fn prepared_key_rejects_wrong_bindings_points_and_clear_invalidates_handles() {
    let _guard = prepared_guard();
    let fixture = fixture();

    // A different circuit cannot be paired with this proving key.
    let mut other_circuit = fixture.circuit.clone();
    other_circuit
        .equal(
            other_circuit.public(0).unwrap(),
            other_circuit.public(0).unwrap(),
        )
        .unwrap();
    let other_bytes = other_circuit.to_bytes();
    assert_eq!(
        prepare_handle(&other_bytes, &fixture.key).0,
        RUSTCRYPTO_ERR_VERSION_MISMATCH
    );

    // Wrong magic / codec / profile / digest fail closed with the same codes
    // as canonical `prove`.
    let mut wrong = fixture.key.clone();
    wrong[0] ^= 1;
    assert_eq!(
        prepare_handle(&fixture.circuit_bytes, &wrong).0,
        RUSTCRYPTO_ERR_INVALID_CIRCUIT_DATA
    );
    let mut wrong = fixture.key.clone();
    wrong[8..12].copy_from_slice(&1u32.to_be_bytes());
    assert_eq!(
        prepare_handle(&fixture.circuit_bytes, &wrong).0,
        RUSTCRYPTO_ERR_VERSION_MISMATCH
    );
    let mut wrong = fixture.key.clone();
    wrong[12..16].copy_from_slice(&2u32.to_be_bytes());
    assert_eq!(
        prepare_handle(&fixture.circuit_bytes, &wrong).0,
        RUSTCRYPTO_ERR_UNSUPPORTED_PROFILE
    );
    let mut wrong = fixture.key.clone();
    wrong[20] ^= 1;
    assert_eq!(
        prepare_handle(&fixture.circuit_bytes, &wrong).0,
        RUSTCRYPTO_ERR_VERSION_MISMATCH
    );

    // A malformed verifying-key point.
    let mut bad_vk_point = fixture.key.clone();
    let offset = 56 + fixture.circuit_bytes.len();
    bad_vk_point[offset..offset + 48].fill(0xff);
    assert_eq!(
        prepare_handle(&fixture.circuit_bytes, &bad_vk_point).0,
        RUSTCRYPTO_ERR_INVALID_CURVE_POINT
    );

    // A malformed query point is caught by the deferred batch check too.
    let mut bad_query = fixture.key.clone();
    let offset = a_query_offset(&bad_query, 1);
    bad_query[offset..offset + 48].fill(0xff);
    assert_eq!(
        prepare_handle(&fixture.circuit_bytes, &bad_query).0,
        RUSTCRYPTO_ERR_INVALID_CURVE_POINT
    );

    // VK points must never be the point at infinity. The old load_key path
    // reported this as INVALID_CIRCUIT_DATA (via the VK re-parse); preserve it.
    let mut infinite_vk = fixture.key.clone();
    let offset = 56 + fixture.circuit_bytes.len();
    infinite_vk[offset..offset + 48].copy_from_slice(&infinity_g1_bytes());
    assert_eq!(
        prepare_handle(&fixture.circuit_bytes, &infinite_vk).0,
        RUSTCRYPTO_ERR_INVALID_CIRCUIT_DATA
    );

    // Buffer/entropy validation is shared with canonical `prove`.
    let (status, handle) = prepare_handle(&fixture.circuit_bytes, &fixture.key);
    assert_eq!(status, RUSTCRYPTO_OK);
    let mut output = vec![0u8; PROOF_LEN];
    assert_eq!(
        rustcrypto_groth16_bls12381_prepared_prove(
            handle,
            fixture.circuit_bytes.as_ptr(),
            fixture.circuit_bytes.len(),
            fixture.public.as_ptr(),
            fixture.public.len(),
            fixture.witness.as_ptr(),
            fixture.witness.len(),
            Some(test_random),
            output.as_mut_ptr(),
            PROOF_LEN - 1,
        ),
        RUSTCRYPTO_ERR_OUTPUT_TOO_SHORT
    );
    assert_eq!(
        rustcrypto_groth16_bls12381_prepared_prove(
            handle,
            fixture.circuit_bytes.as_ptr(),
            fixture.circuit_bytes.len(),
            fixture.public.as_ptr(),
            fixture.public.len(),
            fixture.witness.as_ptr(),
            fixture.witness.len(),
            None,
            output.as_mut_ptr(),
            output.len(),
        ),
        RUSTCRYPTO_ERR_RANDOM_FAILED
    );

    // The handle is still usable, but the circuit must match the prepared key.
    assert_eq!(
        prepared_prove_into(
            handle,
            &other_bytes,
            &fixture.public,
            &fixture.witness,
            &mut output,
        ),
        RUSTCRYPTO_ERR_VERSION_MISMATCH
    );

    assert_eq!(rustcrypto_groth16_bls12381_prepared_clear(), RUSTCRYPTO_OK);
    assert_eq!(rustcrypto_groth16_bls12381_prepared_count(), 0);
    assert_eq!(rustcrypto_groth16_bls12381_prepared_bytes(), 0);
    assert_eq!(
        prepared_prove_into(
            handle,
            &fixture.circuit_bytes,
            &fixture.public,
            &fixture.witness,
            &mut output,
        ),
        RUSTCRYPTO_ERR_INVALID_PARAMETER
    );
    assert_eq!(
        rustcrypto_groth16_bls12381_prepared_release(handle),
        RUSTCRYPTO_ERR_INVALID_PARAMETER
    );
}

/// The 8-key count cap returns RESOURCE_LIMIT on the 9th handle and recovers
/// after a release.
#[test]
fn prepared_key_count_cap_returns_resource_limit() {
    let _guard = prepared_guard();
    let fixture = prf_fixture();
    let mut handles = Vec::with_capacity(MAX_PREPARED_KEYS);

    for _ in 0..MAX_PREPARED_KEYS {
        let (status, handle) = prepare_handle(&fixture.circuit_bytes, &fixture.proving_key);
        assert_eq!(status, RUSTCRYPTO_OK);
        handles.push(handle);
    }
    assert_eq!(
        rustcrypto_groth16_bls12381_prepared_count(),
        MAX_PREPARED_KEYS
    );
    assert_eq!(
        rustcrypto_groth16_bls12381_prepared_bytes(),
        MAX_PREPARED_KEYS * fixture.proving_key.len()
    );

    let mut rejected_handle = 0u64;
    let status = rustcrypto_groth16_bls12381_prepare(
        fixture.circuit_bytes.as_ptr(),
        fixture.circuit_bytes.len(),
        fixture.proving_key.as_ptr(),
        fixture.proving_key.len(),
        &mut rejected_handle,
    );
    assert_eq!(status, RUSTCRYPTO_ERR_RESOURCE_LIMIT);
    assert_eq!(
        rejected_handle, 0,
        "a rejected prepare must not write a handle"
    );
    assert_eq!(
        rustcrypto_groth16_bls12381_prepared_count(),
        MAX_PREPARED_KEYS
    );

    assert_eq!(
        rustcrypto_groth16_bls12381_prepared_release(handles[0]),
        RUSTCRYPTO_OK
    );
    assert_eq!(
        rustcrypto_groth16_bls12381_prepared_count(),
        MAX_PREPARED_KEYS - 1
    );
    let (status, handle) = prepare_handle(&fixture.circuit_bytes, &fixture.proving_key);
    assert_eq!(status, RUSTCRYPTO_OK);
    assert_ne!(handle, 0);

    assert_eq!(rustcrypto_groth16_bls12381_prepared_clear(), RUSTCRYPTO_OK);
    assert_eq!(rustcrypto_groth16_bls12381_prepared_count(), 0);
    assert_eq!(rustcrypto_groth16_bls12381_prepared_bytes(), 0);
}

/// The 64 MiB envelope-byte cap returns RESOURCE_LIMIT before the count cap.
/// The keys are parsed but are not prove-compatible (query lengths are
/// synthetic); only decode/accounting is exercised here.
#[test]
fn prepared_key_byte_cap_returns_resource_limit() {
    let _guard = prepared_guard();
    let fixture = fixture();
    let large = large_prepared_key(&fixture.key, 1);
    assert!(large.len() <= MAX_KEY_BYTES);
    assert!(
        large.len() * 4 <= MAX_PREPARED_BYTES,
        "test key must fit four times under the byte cap (len {})",
        large.len()
    );
    assert!(
        large.len() * 5 > MAX_PREPARED_BYTES,
        "test key must exceed the byte cap on the fifth insert (len {})",
        large.len()
    );

    let mut inserted = 0usize;
    loop {
        let (status, handle) = prepare_handle(&fixture.circuit_bytes, &large);
        match status {
            RUSTCRYPTO_OK => {
                assert_ne!(handle, 0);
                inserted += 1;
                assert!(inserted <= MAX_PREPARED_KEYS);
            }
            RUSTCRYPTO_ERR_RESOURCE_LIMIT => break,
            other => panic!("unexpected prepare status {other} after {inserted} inserts"),
        }
    }
    assert_eq!(inserted, 4);
    assert_eq!(
        rustcrypto_groth16_bls12381_prepared_bytes(),
        inserted * large.len()
    );
    assert!(rustcrypto_groth16_bls12381_prepared_bytes() <= MAX_PREPARED_BYTES);
    assert!(rustcrypto_groth16_bls12381_prepared_count() < MAX_PREPARED_KEYS);

    assert_eq!(rustcrypto_groth16_bls12381_prepared_clear(), RUSTCRYPTO_OK);
    assert_eq!(rustcrypto_groth16_bls12381_prepared_bytes(), 0);
}

/// Four threads prove with the same handle; all proofs verify. Releasing the
/// handle does not affect in-flight calls (the entry is cloned as an `Arc`),
/// and every new call after release is invalid.
#[test]
fn prepared_key_prove_is_concurrent_and_release_safe() {
    let _guard = prepared_guard();
    let fixture = prf_fixture();
    let (status, handle) = prepare_handle(&fixture.circuit_bytes, &fixture.proving_key);
    assert_eq!(status, RUSTCRYPTO_OK);

    let threads: Vec<_> = (0..4)
        .map(|_| {
            thread::spawn(move || {
                let mut proof = vec![0u8; PROOF_LEN];
                let status = prepared_prove_into(
                    handle,
                    &fixture.circuit_bytes,
                    &fixture.public,
                    &fixture.witness,
                    &mut proof,
                );
                (status, proof)
            })
        })
        .collect();
    for thread in threads {
        let (status, proof) = thread.join().unwrap();
        assert_eq!(status, RUSTCRYPTO_OK);
        assert_eq!(proof.len(), PROOF_LEN);
        assert_eq!(
            verify_prf(fixture, &proof, &fixture.public),
            RUSTCRYPTO_OK,
            "every concurrent prepared proof must verify"
        );
    }

    assert_eq!(
        rustcrypto_groth16_bls12381_prepared_release(handle),
        RUSTCRYPTO_OK
    );
    let mut output = vec![0u8; PROOF_LEN];
    assert_eq!(
        prepared_prove_into(
            handle,
            &fixture.circuit_bytes,
            &fixture.public,
            &fixture.witness,
            &mut output,
        ),
        RUSTCRYPTO_ERR_INVALID_PARAMETER
    );

    // Race an in-flight proof with release. Either the proof cloned the Arc in
    // time (OK, and must verify) or it observed the removed handle
    // (INVALID_PARAMETER); neither may panic or corrupt state.
    for _ in 0..3 {
        let (status, handle) = prepare_handle(&fixture.circuit_bytes, &fixture.proving_key);
        assert_eq!(status, RUSTCRYPTO_OK);
        let in_flight = thread::spawn(move || {
            let mut proof = vec![0u8; PROOF_LEN];
            let status = prepared_prove_into(
                handle,
                &fixture.circuit_bytes,
                &fixture.public,
                &fixture.witness,
                &mut proof,
            );
            (status, proof)
        });
        assert_eq!(
            rustcrypto_groth16_bls12381_prepared_release(handle),
            RUSTCRYPTO_OK
        );
        let (status, proof) = in_flight.join().unwrap();
        assert!(
            status == RUSTCRYPTO_OK || status == RUSTCRYPTO_ERR_INVALID_PARAMETER,
            "unexpected status {status} while racing release"
        );
        if status == RUSTCRYPTO_OK {
            assert_eq!(verify_prf(fixture, &proof, &fixture.public), RUSTCRYPTO_OK);
        }
        assert_eq!(
            prepared_prove_into(
                handle,
                &fixture.circuit_bytes,
                &fixture.public,
                &fixture.witness,
                &mut output,
            ),
            RUSTCRYPTO_ERR_INVALID_PARAMETER
        );
    }

    assert_eq!(rustcrypto_groth16_bls12381_prepared_clear(), RUSTCRYPTO_OK);
}
