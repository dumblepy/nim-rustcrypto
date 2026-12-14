//! R05: prepared proving-key memory budget tests.
//!
//! These tests cover the conservative [`estimate_prepared_memory`] accounting
//! added on top of the existing handle and canonical-envelope caps. The
//! registry is process-global inside this integration-test binary, so every
//! test takes a local lock and starts from `prepared_clear`.

#![cfg(feature = "groth16-bls12381-prover")]

use ark_bls12_381::Fr;
use rust_crypto_ffi::groth16_bls12381::rustcrypto_groth16_bls12381_verify;
use rust_crypto_ffi::groth16_bls12381::{PROOF_LEN, VK_MAX_LEN};
use rust_crypto_ffi::groth16_bls12381_prover::{
    estimate_prepared_memory, prepared_memory_bytes, prepared_memory_limit,
    rustcrypto_groth16_bls12381_prepare, rustcrypto_groth16_bls12381_prepared_bytes,
    rustcrypto_groth16_bls12381_prepared_clear, rustcrypto_groth16_bls12381_prepared_count,
    rustcrypto_groth16_bls12381_prepared_prove, rustcrypto_groth16_bls12381_prepared_release,
    rustcrypto_groth16_bls12381_prove, rustcrypto_groth16_bls12381_setup, MAX_PREPARED_KEYS,
    MAX_PREPARED_MEMORY_BYTES,
};
#[cfg(feature = "groth16-bls12381-test-hooks")]
use rust_crypto_ffi::groth16_bls12381_prover::{
    reset_prepared_memory_limit_for_tests, set_prepared_memory_limit_for_tests,
};
use rust_crypto_ffi::groth16_circuit::{Circuit, MAX_KEY_BYTES};
use rust_crypto_ffi::{
    RUSTCRYPTO_ERR_INVALID_CIRCUIT_DATA, RUSTCRYPTO_ERR_INVALID_CURVE_POINT,
    RUSTCRYPTO_ERR_INVALID_PARAMETER, RUSTCRYPTO_ERR_RESOURCE_LIMIT,
    RUSTCRYPTO_ERR_VERSION_MISMATCH, RUSTCRYPTO_OK,
};
use std::sync::{Arc, Barrier, Mutex, MutexGuard, OnceLock};
use std::thread;

unsafe extern "C" fn test_random(output: *mut u8, length: usize) -> i32 {
    if output.is_null() || length != 32 {
        return 1;
    }
    unsafe {
        std::ptr::copy_nonoverlapping([0x5au8; 32].as_ptr(), output, 32);
    }
    0
}

fn square_circuit() -> Circuit {
    let mut circuit = Circuit::new(1, 1).unwrap();
    let secret = circuit.private(0).unwrap();
    let square = circuit.mul(secret, secret).unwrap();
    circuit.equal(square, circuit.public(0).unwrap()).unwrap();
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
        let circuit = square_circuit();
        let circuit_bytes = circuit.to_bytes();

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

        // 9 = 3^2.
        let public = prover_encode(&[Fr::from(9u64)]);
        let witness = prover_encode(&[Fr::from(3u64)]);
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

fn prover_encode(values: &[Fr]) -> Vec<u8> {
    values
        .iter()
        .flat_map(|value| rust_crypto_ffi::groth16_bls12381_prover::field_bytes(value))
        .collect()
}

static MEMORY_TEST_LOCK: Mutex<()> = Mutex::new(());

fn memory_guard() -> MutexGuard<'static, ()> {
    let guard = MEMORY_TEST_LOCK
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    assert_eq!(rustcrypto_groth16_bls12381_prepared_clear(), RUSTCRYPTO_OK);
    assert_eq!(prepared_memory_bytes(), 0);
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

fn verify(fixture: &Fixture, proof: &[u8]) -> i32 {
    rustcrypto_groth16_bls12381_verify(
        fixture.vk.as_ptr(),
        fixture.vk.len(),
        proof.as_ptr(),
        proof.len(),
        fixture.public.as_ptr(),
        fixture.public.len(),
        1,
    )
}

#[test]
fn estimate_is_nonzero_covers_envelope_and_saturates_on_overflow() {
    let fixture = fixture();
    assert_eq!(verify(fixture, &fixture.proof), RUSTCRYPTO_OK);
    let estimate = estimate_prepared_memory(&fixture.circuit, fixture.key.len());

    assert!(estimate.parsed_bytes > 0);
    assert!(estimate.decode_scratch_bytes > 0);
    assert!(estimate.reservation_bytes > 0);
    assert!(
        estimate.reservation_bytes >= fixture.key.len(),
        "reservation must cover at least the canonical envelope"
    );
    assert_eq!(
        estimate.reservation_bytes,
        estimate.parsed_bytes + estimate.decode_scratch_bytes + fixture.key.len()
    );

    let overflow = estimate_prepared_memory(&fixture.circuit, usize::MAX);
    assert_eq!(
        overflow.reservation_bytes,
        usize::MAX,
        "checked/saturating arithmetic must not wrap"
    );

    // Conservative two-T10-key check for the Browser 64 MiB budget. A trivial
    // five-public circuit has a shorter definition than the real T10 circuit,
    // so this header-derived bound is at least as large as the T10 estimate.
    let five_public = Circuit::new(5, 0).unwrap();
    let t10_envelope = 6_203_284usize;
    let t10 = estimate_prepared_memory(&five_public, t10_envelope);
    assert!(
        t10.reservation_bytes.saturating_mul(2) <= 64 * 1024 * 1024,
        "two T10 prepared keys must fit the Browser memory budget: {}",
        t10.reservation_bytes
    );
}

#[test]
fn prepare_charges_memory_and_release_or_clear_returns_to_zero() {
    let _guard = memory_guard();
    let fixture = fixture();
    let estimate = estimate_prepared_memory(&fixture.circuit, fixture.key.len());

    let (status, handle) = prepare_handle(&fixture.circuit_bytes, &fixture.key);
    assert_eq!(status, RUSTCRYPTO_OK);
    assert_eq!(rustcrypto_groth16_bls12381_prepared_count(), 1);
    assert_eq!(
        rustcrypto_groth16_bls12381_prepared_bytes(),
        fixture.key.len()
    );
    assert_eq!(prepared_memory_bytes(), estimate.reservation_bytes);
    assert!(prepared_memory_bytes() >= estimate.reservation_bytes);

    assert_eq!(
        rustcrypto_groth16_bls12381_prepared_release(handle),
        RUSTCRYPTO_OK
    );
    assert_eq!(prepared_memory_bytes(), 0);
    assert_eq!(rustcrypto_groth16_bls12381_prepared_bytes(), 0);

    let (status, _handle) = prepare_handle(&fixture.circuit_bytes, &fixture.key);
    assert_eq!(status, RUSTCRYPTO_OK);
    assert!(prepared_memory_bytes() > 0);
    assert_eq!(rustcrypto_groth16_bls12381_prepared_clear(), RUSTCRYPTO_OK);
    assert_eq!(prepared_memory_bytes(), 0);
    assert_eq!(rustcrypto_groth16_bls12381_prepared_count(), 0);
    assert_eq!(rustcrypto_groth16_bls12381_prepared_bytes(), 0);
}

#[test]
fn failed_or_malformed_prepares_do_not_leak_reservations() {
    let _guard = memory_guard();
    let fixture = fixture();

    // Wrong circuit for this key.
    let mut other = fixture.circuit.clone();
    other
        .equal(other.public(0).unwrap(), other.public(0).unwrap())
        .unwrap();
    assert_eq!(
        prepare_handle(&other.to_bytes(), &fixture.key).0,
        RUSTCRYPTO_ERR_VERSION_MISMATCH
    );
    assert_eq!(prepared_memory_bytes(), 0);

    // Wrong magic.
    let mut wrong = fixture.key.clone();
    wrong[0] ^= 1;
    assert_eq!(
        prepare_handle(&fixture.circuit_bytes, &wrong).0,
        RUSTCRYPTO_ERR_INVALID_CIRCUIT_DATA
    );
    assert_eq!(prepared_memory_bytes(), 0);

    // Malformed verifying-key point (deferred batch check).
    let mut bad_point = fixture.key.clone();
    let offset = 56 + fixture.circuit_bytes.len();
    bad_point[offset..offset + 48].fill(0xff);
    assert_eq!(
        prepare_handle(&fixture.circuit_bytes, &bad_point).0,
        RUSTCRYPTO_ERR_INVALID_CURVE_POINT
    );
    assert_eq!(prepared_memory_bytes(), 0);

    // Truncated envelope.
    assert_ne!(
        prepare_handle(
            &fixture.circuit_bytes,
            &fixture.key[..fixture.key.len() - 1]
        )
        .0,
        RUSTCRYPTO_OK
    );
    assert_eq!(prepared_memory_bytes(), 0);

    // A successful prepare after all failures still accounts normally.
    let (status, handle) = prepare_handle(&fixture.circuit_bytes, &fixture.key);
    assert_eq!(status, RUSTCRYPTO_OK);
    assert!(prepared_memory_bytes() > 0);
    assert_eq!(
        rustcrypto_groth16_bls12381_prepared_release(handle),
        RUSTCRYPTO_OK
    );
    assert_eq!(prepared_memory_bytes(), 0);
}

#[test]
fn handle_cap_and_memory_limit_are_observed_together() {
    let _guard = memory_guard();
    assert_eq!(prepared_memory_limit(), MAX_PREPARED_MEMORY_BYTES);
    let fixture = fixture();
    let estimate = estimate_prepared_memory(&fixture.circuit, fixture.key.len());
    let mut handles = Vec::with_capacity(MAX_PREPARED_KEYS);

    for _ in 0..MAX_PREPARED_KEYS {
        let (status, handle) = prepare_handle(&fixture.circuit_bytes, &fixture.key);
        assert_eq!(status, RUSTCRYPTO_OK);
        handles.push(handle);
    }
    assert_eq!(
        rustcrypto_groth16_bls12381_prepared_count(),
        MAX_PREPARED_KEYS
    );
    assert_eq!(
        prepared_memory_bytes(),
        MAX_PREPARED_KEYS * estimate.reservation_bytes
    );
    assert!(prepared_memory_bytes() <= prepared_memory_limit());

    let (status, rejected) = prepare_handle(&fixture.circuit_bytes, &fixture.key);
    assert_eq!(status, RUSTCRYPTO_ERR_RESOURCE_LIMIT);
    assert_eq!(rejected, 0);

    // Releasing one handle frees exactly one reservation immediately when no
    // proof is in flight.
    assert_eq!(
        rustcrypto_groth16_bls12381_prepared_release(handles[0]),
        RUSTCRYPTO_OK
    );
    assert_eq!(
        prepared_memory_bytes(),
        (MAX_PREPARED_KEYS - 1) * estimate.reservation_bytes
    );
    for handle in handles.into_iter().skip(1) {
        assert_eq!(
            rustcrypto_groth16_bls12381_prepared_release(handle),
            RUSTCRYPTO_OK
        );
    }
    assert_eq!(prepared_memory_bytes(), 0);
}

#[cfg(feature = "groth16-bls12381-test-hooks")]
struct MemoryLimitReset;

#[cfg(feature = "groth16-bls12381-test-hooks")]
impl Drop for MemoryLimitReset {
    fn drop(&mut self) {
        reset_prepared_memory_limit_for_tests();
    }
}

/// T-A06: exceed only the memory budget. The test-only hook lowers the limit
/// to between one and two reservations, so the 8-handle cap and the 64 MiB
/// envelope cap cannot be the reason the second `prepare` fails. The second
/// reservation is rejected and the failed attempt leaves no accounting behind.
#[cfg(feature = "groth16-bls12381-test-hooks")]
#[test]
fn t_a06_memory_budget_rejects_a_second_prepare_below_the_handle_cap() {
    let _guard = memory_guard();
    let fixture = fixture();
    let estimate = estimate_prepared_memory(&fixture.circuit, fixture.key.len());
    let limit = estimate.reservation_bytes + estimate.reservation_bytes / 2;
    assert!(limit > estimate.reservation_bytes);
    assert!(limit < estimate.reservation_bytes.saturating_mul(2));
    let _reset = MemoryLimitReset;
    set_prepared_memory_limit_for_tests(limit);
    assert_eq!(prepared_memory_limit(), limit);
    assert_ne!(prepared_memory_limit(), MAX_PREPARED_MEMORY_BYTES);

    let (status, first) = prepare_handle(&fixture.circuit_bytes, &fixture.key);
    assert_eq!(status, RUSTCRYPTO_OK);
    assert_eq!(rustcrypto_groth16_bls12381_prepared_count(), 1);
    assert_eq!(
        rustcrypto_groth16_bls12381_prepared_bytes(),
        fixture.key.len()
    );
    assert_eq!(prepared_memory_bytes(), estimate.reservation_bytes);
    assert!(prepared_memory_bytes() <= limit);
    assert!(MAX_PREPARED_KEYS > 1);

    // One more key would fit under the handle and envelope caps, but not the
    // memory budget.
    let (status, second) = prepare_handle(&fixture.circuit_bytes, &fixture.key);
    assert_eq!(status, RUSTCRYPTO_ERR_RESOURCE_LIMIT);
    assert_eq!(second, 0);

    // The rejected prepare is rolled back: only the first key remains.
    assert_eq!(rustcrypto_groth16_bls12381_prepared_count(), 1);
    assert_eq!(
        rustcrypto_groth16_bls12381_prepared_bytes(),
        fixture.key.len()
    );
    assert_eq!(prepared_memory_bytes(), estimate.reservation_bytes);

    assert_eq!(
        rustcrypto_groth16_bls12381_prepared_release(first),
        RUSTCRYPTO_OK
    );
    assert_eq!(prepared_memory_bytes(), 0);
    assert_eq!(rustcrypto_groth16_bls12381_prepared_bytes(), 0);
    assert_eq!(rustcrypto_groth16_bls12381_prepared_count(), 0);
}

#[test]
fn concurrent_prepare_prove_release_and_clear_leave_no_leak() {
    let _guard = memory_guard();
    let fixture = fixture();
    let barrier = Arc::new(Barrier::new(4));

    let workers: Vec<_> = (0..4)
        .map(|worker| {
            let barrier = Arc::clone(&barrier);
            thread::spawn(move || {
                barrier.wait();
                for iteration in 0..6 {
                    if worker == 0 && iteration % 2 == 0 {
                        assert_eq!(rustcrypto_groth16_bls12381_prepared_clear(), RUSTCRYPTO_OK);
                    }
                    let (status, handle) = prepare_handle(&fixture.circuit_bytes, &fixture.key);
                    assert_eq!(status, RUSTCRYPTO_OK);
                    let mut proof = vec![0u8; PROOF_LEN];
                    let prove_status = prepared_prove_into(
                        handle,
                        &fixture.circuit_bytes,
                        &fixture.public,
                        &fixture.witness,
                        &mut proof,
                    );
                    match prove_status {
                        RUSTCRYPTO_OK => {
                            assert_eq!(verify(fixture, &proof), RUSTCRYPTO_OK);
                        }
                        // A concurrent clear may remove the handle after it was
                        // used by `prepare` but before `prepared_prove`.
                        RUSTCRYPTO_ERR_INVALID_PARAMETER => {}
                        other => panic!("unexpected concurrent prove status {other}"),
                    }
                    let release_status = rustcrypto_groth16_bls12381_prepared_release(handle);
                    assert!(
                        release_status == RUSTCRYPTO_OK
                            || release_status == RUSTCRYPTO_ERR_INVALID_PARAMETER,
                        "unexpected concurrent release status {release_status}"
                    );
                }
            })
        })
        .collect();

    for worker in workers {
        worker.join().unwrap();
    }
    assert_eq!(rustcrypto_groth16_bls12381_prepared_clear(), RUSTCRYPTO_OK);
    assert_eq!(prepared_memory_bytes(), 0);
    assert_eq!(rustcrypto_groth16_bls12381_prepared_bytes(), 0);
    assert_eq!(rustcrypto_groth16_bls12381_prepared_count(), 0);
}
