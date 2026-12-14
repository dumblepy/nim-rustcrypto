//! S07: prepared proving-key memory/registry stress test.
//!
//! ADR-0123 added a conservative **accounting budget** for live prepared keys
//! (native 8 handles / 64 MiB envelope / 384 MiB estimated memory). These tests
//! stress the native C ABI registry and reservation accounting:
//!
//! * 120 sequential `prepare -> prepared_prove -> release|clear` cycles on the
//!   square circuit, asserting the memory / envelope-byte / handle counters
//!   return to zero every cycle.
//! * 6 threads x 40 iterations of concurrent prepare/prove/release/clear,
//!   mixed with double release, released handles, handle `0` and in-flight
//!   prove vs. release/clear races.
//! * The representative H3/T10 composite key (PK = 6,203,284 B, 21,212
//!   constraints) prepared twice, proved once and verified through the C ABI,
//!   then combined with synthetic large envelopes and square keys up to the
//!   handle cap. The 9th handle must return `RESOURCE_LIMIT` and the
//!   accounting must recover after release/clear.
//! * Malformed / wrong-circuit / truncated keys and an entropy failure, to
//!   show that failed paths do not leak reservations or free a key that a
//!   proof still holds.
//!
//! Linux `VmRSS` / `VmHWM` are printed for evidence. They include the test
//! harness, the fixture keys and the setup/transient prove memory, so they are
//! **not** the ADR-0123 reservation and must not be compared as if they were.
//! On non-Linux targets RSS is simply not reported.
//!
//! The registry is process-global inside this integration-test binary, so every
//! test takes a local lock and starts from `prepared_clear`.
//!
//! `SETUP=development-fixed-seed-NOT-PRODUCTION`: every key and proof here is
//! test-only. This is not a ceremony, audit or production approval.

#![cfg(feature = "groth16-bls12381-prover")]

use ark_bls12_381::{Fr, G1Affine, G2Affine};
use ark_serialize::CanonicalSerialize;
use rust_crypto_ffi::groth16_bls12381::{
    PROOF_LEN, VK_MAX_LEN, rustcrypto_groth16_bls12381_verify,
};
use rust_crypto_ffi::groth16_bls12381_hash::{MERKLE_DEPTH, native_merkle_root32, native_prf};
use rust_crypto_ffi::groth16_bls12381_prover::{
    MAX_PREPARED_BYTES, MAX_PREPARED_KEYS, MAX_PREPARED_MEMORY_BYTES, ProverRng,
    circuit_constraint_count, estimate_prepared_memory, prepared_memory_bytes,
    prepared_memory_limit, rustcrypto_groth16_bls12381_prepare,
    rustcrypto_groth16_bls12381_prepared_bytes, rustcrypto_groth16_bls12381_prepared_clear,
    rustcrypto_groth16_bls12381_prepared_count, rustcrypto_groth16_bls12381_prepared_prove,
    rustcrypto_groth16_bls12381_prepared_release, rustcrypto_groth16_bls12381_setup, setup,
};
use rust_crypto_ffi::groth16_circuit::{
    Circuit, MAX_CONSTRAINTS, MAX_KEY_BYTES, Wire,
};
use rust_crypto_ffi::{
    RUSTCRYPTO_ERR_INVALID_CIRCUIT_DATA, RUSTCRYPTO_ERR_INVALID_CURVE_POINT,
    RUSTCRYPTO_ERR_INVALID_PARAMETER, RUSTCRYPTO_ERR_RESOURCE_LIMIT,
    RUSTCRYPTO_ERR_VERSION_MISMATCH, RUSTCRYPTO_OK,
};
use std::ptr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Barrier, Condvar, Mutex, MutexGuard, OnceLock};
use std::thread;
use std::time::{Duration, Instant};

/// Sequential lifecycle cycles. Must stay at or above the S07 minimum of 100.
const SEQUENTIAL_CYCLES: usize = 120;
/// Concurrent worker count. Must stay at or above the S07 minimum of 4.
const STRESS_THREADS: usize = 6;
/// Iterations per concurrent worker (6 x 40 = 240 lifecycles).
const STRESS_ITERATIONS: usize = 40;
/// Representative H3/T10 PK size (see `docs/engineering/h3-t10-constraints.md`).
const T10_PK_BYTES: usize = 6_203_284;
/// Actual T10 constraint count (see the H3/T10 fixture).
const T10_CONSTRAINTS: usize = 21_212;
/// Browser cache budget from ADR-0123, restated for the two-T10 cross-check.
const BROWSER_PREPARED_MEMORY_BYTES: usize = 64 * 1024 * 1024;

unsafe extern "C" fn test_random(output: *mut u8, length: usize) -> i32 {
    if output.is_null() || length != 32 {
        return 1;
    }
    unsafe {
        ptr::copy_nonoverlapping([0x5au8; 32].as_ptr(), output, 32);
    }
    0
}

/// Entropy callback that cannot supply randomness. Must fail closed.
unsafe extern "C" fn failing_random(_output: *mut u8, _length: usize) -> i32 {
    1
}

/// Entropy callback that signals it was reached and then blocks until the test
/// opens it. `prepared_prove` clones the key `Arc` and looks up the handle
/// *before* calling this callback, so the test can release/clear the handle
/// while a proof is genuinely in flight.
static BLOCKING_STARTED: AtomicBool = AtomicBool::new(false);
static BLOCKING_OPEN: Mutex<bool> = Mutex::new(false);
static BLOCKING_OPENED: Condvar = Condvar::new();

unsafe extern "C" fn blocking_random(output: *mut u8, length: usize) -> i32 {
    if output.is_null() || length != 32 {
        return 1;
    }
    BLOCKING_STARTED.store(true, Ordering::SeqCst);
    let mut open = BLOCKING_OPEN
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    while !*open {
        open = BLOCKING_OPENED
            .wait(open)
            .unwrap_or_else(|poisoned| poisoned.into_inner());
    }
    unsafe {
        ptr::copy_nonoverlapping([0x5au8; 32].as_ptr(), output, 32);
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

struct SquareFixture {
    circuit: Circuit,
    circuit_bytes: Vec<u8>,
    key: Vec<u8>,
    vk: Vec<u8>,
    public: Vec<u8>,
    witness: Vec<u8>,
}

/// One deterministic square setup shared by every test (setup is expensive).
fn square_fixture() -> &'static SquareFixture {
    static FIXTURE: OnceLock<SquareFixture> = OnceLock::new();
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
        let public = encode(&[Fr::from(9u64)]);
        let witness = encode(&[Fr::from(3u64)]);
        SquareFixture {
            circuit,
            circuit_bytes,
            key,
            vk,
            public,
            witness,
        }
    })
}

struct T10Fixture {
    circuit: Circuit,
    circuit_bytes: Vec<u8>,
    key: Vec<u8>,
    vk: Vec<u8>,
    public: Vec<u8>,
    witness: Vec<u8>,
}

/// The exact H3/T10 composite statement from
/// `examples/groth16_bls12381_prf_fixture.rs`: 2 real Merkle32 memberships,
/// 2 keyed-sponge PRF outputs and the 2-in/2-out u128 conservation, in one
/// `RCCIRB2` circuit. Setup runs once and is shared, as S07 requests.
fn t10_fixture() -> &'static T10Fixture {
    static FIXTURE: OnceLock<T10Fixture> = OnceLock::new();
    FIXTURE.get_or_init(|| {
        let mut circuit = Circuit::new(5, 140).unwrap();
        let leaf0 = circuit.private(0).unwrap();
        let siblings0: Vec<Wire> = (1..33).map(|i| circuit.private(i).unwrap()).collect();
        let directions0: Vec<Wire> = (33..65).map(|i| circuit.private(i).unwrap()).collect();
        let leaf1 = circuit.private(65).unwrap();
        let siblings1: Vec<Wire> = (66..98).map(|i| circuit.private(i).unwrap()).collect();
        let directions1: Vec<Wire> = (98..130).map(|i| circuit.private(i).unwrap()).collect();
        let prf0_domain = circuit.private(130).unwrap();
        let prf0_key = circuit.private(131).unwrap();
        let prf0_context = circuit.private(132).unwrap();
        let prf1_domain = circuit.private(133).unwrap();
        let prf1_key = circuit.private(134).unwrap();
        let prf1_context = circuit.private(135).unwrap();
        let a0 = circuit.private(136).unwrap();
        let a1 = circuit.private(137).unwrap();
        let b0 = circuit.private(138).unwrap();
        let b1 = circuit.private(139).unwrap();

        let root0 = circuit
            .merkle_root32(leaf0, &siblings0, &directions0)
            .unwrap();
        circuit.equal(root0, circuit.public(0).unwrap()).unwrap();
        let root1 = circuit
            .merkle_root32(leaf1, &siblings1, &directions1)
            .unwrap();
        circuit.equal(root1, circuit.public(1).unwrap()).unwrap();
        let prf0 = circuit.prf(prf0_domain, prf0_key, prf0_context).unwrap();
        circuit.equal(prf0, circuit.public(2).unwrap()).unwrap();
        let prf1 = circuit.prf(prf1_domain, prf1_key, prf1_context).unwrap();
        circuit.equal(prf1, circuit.public(3).unwrap()).unwrap();
        let input_sum = circuit.bounded_sum(&[a0, a1], 128).unwrap();
        let output_sum = circuit.bounded_sum(&[b0, b1], 128).unwrap();
        circuit.equal(input_sum, circuit.public(4).unwrap()).unwrap();
        circuit.equal(output_sum, circuit.public(4).unwrap()).unwrap();

        let fr = Fr::from;
        let leaf0_value = fr(7u64);
        let siblings0_values: [Fr; MERKLE_DEPTH] = core::array::from_fn(|i| fr(100 + i as u64));
        let directions0_bits: [bool; MERKLE_DEPTH] = core::array::from_fn(|i| i % 3 == 0);
        let leaf1_value = fr(9u64);
        let siblings1_values: [Fr; MERKLE_DEPTH] = core::array::from_fn(|i| fr(200 + i as u64));
        let directions1_bits: [bool; MERKLE_DEPTH] = core::array::from_fn(|i| i % 2 == 0);
        let root0_value =
            native_merkle_root32(leaf0_value, &siblings0_values, &directions0_bits);
        let root1_value =
            native_merkle_root32(leaf1_value, &siblings1_values, &directions1_bits);
        let prf0_values = (fr(0x2222u64), fr(0x1111u64), fr(0x3333u64));
        let prf1_values = (fr(0x5555u64), fr(0x4444u64), fr(0x6666u64));
        let prf0_output = native_prf(prf0_values.1, prf0_values.0, prf0_values.2);
        let prf1_output = native_prf(prf1_values.1, prf1_values.0, prf1_values.2);
        let amounts = [fr(1000u64), fr(2000u64), fr(1500u64), fr(1500u64)];
        let total = fr(3000u64);

        let public_values = [root0_value, root1_value, prf0_output, prf1_output, total];
        let mut witness_values = Vec::with_capacity(140);
        for (leaf, siblings, bits) in [
            (leaf0_value, siblings0_values, directions0_bits),
            (leaf1_value, siblings1_values, directions1_bits),
        ] {
            witness_values.push(leaf);
            witness_values.extend_from_slice(&siblings);
            witness_values.extend(bits.iter().map(|bit| if *bit { fr(1) } else { fr(0) }));
        }
        witness_values.extend([prf0_values.0, prf0_values.1, prf0_values.2]);
        witness_values.extend([prf1_values.0, prf1_values.1, prf1_values.2]);
        witness_values.extend_from_slice(&amounts);

        let public = encode(&public_values);
        let witness = encode(&witness_values);
        let actual = circuit_constraint_count(&circuit, &public, &witness).unwrap();
        assert_eq!(actual, T10_CONSTRAINTS);
        assert!(actual <= MAX_CONSTRAINTS);

        let circuit_bytes = circuit.to_bytes();
        let mut setup_rng = ProverRng::from_entropy(&[0x42; 32]);
        let (key, vk) = setup(&circuit, &mut setup_rng).unwrap();
        assert_eq!(key.len(), T10_PK_BYTES, "representative T10 PK size changed");
        assert!(vk.len() <= VK_MAX_LEN);

        T10Fixture {
            circuit,
            circuit_bytes,
            key,
            vk,
            public,
            witness,
        }
    })
}

fn encode(values: &[Fr]) -> Vec<u8> {
    values
        .iter()
        .flat_map(|value| rust_crypto_ffi::groth16_bls12381_prover::field_bytes(value))
        .collect()
}

static STRESS_TEST_LOCK: Mutex<()> = Mutex::new(());

fn stress_guard() -> MutexGuard<'static, ()> {
    let guard = STRESS_TEST_LOCK
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    assert_eq!(rustcrypto_groth16_bls12381_prepared_clear(), RUSTCRYPTO_OK);
    assert_eq!(prepared_memory_bytes(), 0);
    assert_eq!(rustcrypto_groth16_bls12381_prepared_count(), 0);
    assert_eq!(rustcrypto_groth16_bls12381_prepared_bytes(), 0);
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

fn prepared_prove_with(
    handle: u64,
    circuit: &[u8],
    public: &[u8],
    witness: &[u8],
    output: &mut [u8],
    random: rust_crypto_ffi::groth16_bls12381_prover::RandomCallback,
) -> i32 {
    rustcrypto_groth16_bls12381_prepared_prove(
        handle,
        circuit.as_ptr(),
        circuit.len(),
        public.as_ptr(),
        public.len(),
        witness.as_ptr(),
        witness.len(),
        Some(random),
        output.as_mut_ptr(),
        output.len(),
    )
}

fn verify(vk: &[u8], proof: &[u8], public: &[u8], public_count: usize) -> i32 {
    rustcrypto_groth16_bls12381_verify(
        vk.as_ptr(),
        vk.len(),
        proof.as_ptr(),
        proof.len(),
        public.as_ptr(),
        public.len(),
        public_count,
    )
}

fn assert_zero_accounting() {
    assert_eq!(prepared_memory_bytes(), 0);
    assert_eq!(rustcrypto_groth16_bls12381_prepared_count(), 0);
    assert_eq!(rustcrypto_groth16_bls12381_prepared_bytes(), 0);
}

#[derive(Clone, Copy, Debug, Default)]
struct RssSnapshot {
    vm_rss_kib: u64,
    vm_hwm_kib: u64,
}

/// Linux `VmRSS` / `VmHWM` from `/proc/self/status`. Only evidence; it covers
/// the whole test process, not the ADR-0123 reservation.
fn read_rss() -> Option<RssSnapshot> {
    #[cfg(target_os = "linux")]
    {
        let status = std::fs::read_to_string("/proc/self/status").ok()?;
        let mut snapshot = RssSnapshot::default();
        for line in status.lines() {
            if let Some(value) = line.strip_prefix("VmRSS:") {
                snapshot.vm_rss_kib = parse_kib(value)?;
            } else if let Some(value) = line.strip_prefix("VmHWM:") {
                snapshot.vm_hwm_kib = parse_kib(value)?;
            }
        }
        (snapshot.vm_rss_kib != 0 && snapshot.vm_hwm_kib != 0).then_some(snapshot)
    }
    #[cfg(not(target_os = "linux"))]
    {
        None
    }
}

#[cfg(target_os = "linux")]
fn parse_kib(value: &str) -> Option<u64> {
    value.trim().split_whitespace().next()?.parse().ok()
}

fn report_rss(label: &str, snapshot: Option<RssSnapshot>) {
    if let Some(rss) = snapshot {
        println!(
            "[s07-rss] {label}: VmRSS={} KiB VmHWM={} KiB",
            rss.vm_rss_kib, rss.vm_hwm_kib
        );
    }
}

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

/// Rewrites the query section so the envelope is large but still decodes.
///
/// Query counts are not checked against the circuit until proving, so this key
/// is valid for `prepare` (decode/accounting) but not prove-compatible. Every
/// query point is the point at infinity, which is allowed outside the VK and
/// keeps the checked decode cheap. Same helper as the existing FFI byte-cap
/// test; the resulting envelope is ~15.7 MB.
fn synthetic_large_key(base: &[u8], public_count: usize) -> Vec<u8> {
    const G1_POINTS: usize = 2 * MAX_CONSTRAINTS;
    const G2_POINTS: usize = 2 * MAX_CONSTRAINTS;
    let mut key = base[..a_query_offset(base, public_count) - 4].to_vec();
    let mut g1 = [0u8; 48];
    G1Affine::identity().serialize_compressed(&mut g1[..]).unwrap();
    let mut g2 = [0u8; 96];
    G2Affine::identity().serialize_compressed(&mut g2[..]).unwrap();
    for _ in 0..2 {
        key.extend_from_slice(&(G1_POINTS as u32).to_be_bytes());
        for _ in 0..G1_POINTS {
            key.extend_from_slice(&g1);
        }
    }
    key.extend_from_slice(&(G2_POINTS as u32).to_be_bytes());
    for _ in 0..G2_POINTS {
        key.extend_from_slice(&g2);
    }
    key.extend_from_slice(&(G1_POINTS as u32).to_be_bytes());
    for _ in 0..G1_POINTS {
        key.extend_from_slice(&g1);
    }
    key.extend_from_slice(&0u32.to_be_bytes());
    key
}

#[test]
fn sequential_cycles_restore_memory_bytes_and_handles() {
    let _guard = stress_guard();
    let fixture = square_fixture();
    let estimate = estimate_prepared_memory(&fixture.circuit, fixture.key.len());
    assert!(estimate.reservation_bytes > fixture.key.len());
    assert!(estimate.reservation_bytes <= prepared_memory_limit());
    report_rss("square baseline before cycles", read_rss());

    let started = Instant::now();
    for cycle in 0..SEQUENTIAL_CYCLES {
        let (status, handle) = prepare_handle(&fixture.circuit_bytes, &fixture.key);
        assert_eq!(status, RUSTCRYPTO_OK, "cycle {cycle} prepare failed");
        assert_ne!(handle, 0, "handle 0 is reserved as invalid");
        assert_eq!(rustcrypto_groth16_bls12381_prepared_count(), 1);
        assert_eq!(
            rustcrypto_groth16_bls12381_prepared_bytes(),
            fixture.key.len()
        );
        assert_eq!(prepared_memory_bytes(), estimate.reservation_bytes);
        assert!(prepared_memory_bytes() <= prepared_memory_limit());

        let mut proof = vec![0u8; PROOF_LEN];
        assert_eq!(
            prepared_prove_into(
                handle,
                &fixture.circuit_bytes,
                &fixture.public,
                &fixture.witness,
                &mut proof,
            ),
            RUSTCRYPTO_OK,
            "cycle {cycle} prepared prove failed"
        );
        assert_eq!(
            verify(&fixture.vk, &proof, &fixture.public, 1),
            RUSTCRYPTO_OK,
            "cycle {cycle} proof did not verify"
        );
        // Account for the in-flight Arc only being released after the proof.
        assert_eq!(prepared_memory_bytes(), estimate.reservation_bytes);

        if cycle % 3 == 2 {
            assert_eq!(
                rustcrypto_groth16_bls12381_prepared_clear(),
                RUSTCRYPTO_OK
            );
        } else {
            assert_eq!(
                rustcrypto_groth16_bls12381_prepared_release(handle),
                RUSTCRYPTO_OK
            );
        }
        assert_zero_accounting();

        // Released / cleared handles are invalid, double release is rejected.
        assert_eq!(
            rustcrypto_groth16_bls12381_prepared_release(handle),
            RUSTCRYPTO_ERR_INVALID_PARAMETER
        );
        assert_eq!(
            rustcrypto_groth16_bls12381_prepared_release(0),
            RUSTCRYPTO_ERR_INVALID_PARAMETER
        );
        let mut out = vec![0u8; PROOF_LEN];
        assert_eq!(
            prepared_prove_into(
                handle,
                &fixture.circuit_bytes,
                &fixture.public,
                &fixture.witness,
                &mut out,
            ),
            RUSTCRYPTO_ERR_INVALID_PARAMETER
        );
        assert!(out.iter().all(|byte| *byte == 0), "partial proof written");

        if cycle % 30 == 0 {
            report_rss(&format!("square cycle {cycle} after release"), read_rss());
        }
    }
    assert_zero_accounting();
    println!(
        "[s07] sequential cycles: {} in {:?}, per-key reservation {} B",
        SEQUENTIAL_CYCLES,
        started.elapsed(),
        estimate.reservation_bytes
    );
    report_rss("square after all cycles", read_rss());
}

#[test]
fn concurrent_prepare_prove_release_clear_does_not_leak_or_deadlock() {
    let _guard = stress_guard();
    let fixture = square_fixture();
    let estimate = estimate_prepared_memory(&fixture.circuit, fixture.key.len());
    let barrier = Arc::new(Barrier::new(STRESS_THREADS + 1));
    let started = Instant::now();

    let workers: Vec<_> = (0..STRESS_THREADS)
        .map(|worker| {
            let barrier = Arc::clone(&barrier);
            thread::spawn(move || {
                let reference = fixture;
                let estimate = estimate;
                barrier.wait();
                let mut proved = 0usize;
                let mut prove_rejected = 0usize;
                let mut released = 0usize;
                let mut release_rejected = 0usize;
                let mut iterations_run = 0usize;
                for iteration in 0..STRESS_ITERATIONS {
                    let (status, handle) =
                        prepare_handle(&reference.circuit_bytes, &reference.key);
                    match status {
                        RUSTCRYPTO_OK => {}
                        RUSTCRYPTO_ERR_RESOURCE_LIMIT => continue,
                        other => panic!("worker {worker} prepare status {other}"),
                    }
                    iterations_run += 1;
                    assert_ne!(handle, 0);
                    assert!(prepared_memory_bytes() <= prepared_memory_limit());
                    if prepared_memory_bytes() != 0 {
                        assert!(prepared_memory_bytes() >= estimate.reservation_bytes);
                    }

                    let mut proof = vec![0u8; PROOF_LEN];
                    match prepared_prove_into(
                        handle,
                        &reference.circuit_bytes,
                        &reference.public,
                        &reference.witness,
                        &mut proof,
                    ) {
                        RUSTCRYPTO_OK => {
                            assert_eq!(
                                verify(&reference.vk, &proof, &reference.public, 1),
                                RUSTCRYPTO_OK
                            );
                            proved += 1;
                        }
                        // A concurrent clear may remove the handle between the
                        // prepare and the prove lookup.
                        RUSTCRYPTO_ERR_INVALID_PARAMETER => prove_rejected += 1,
                        other => panic!("worker {worker} prove status {other}"),
                    }

                    match rustcrypto_groth16_bls12381_prepared_release(handle) {
                        RUSTCRYPTO_OK => released += 1,
                        RUSTCRYPTO_ERR_INVALID_PARAMETER => release_rejected += 1,
                        other => panic!("worker {worker} release status {other}"),
                    }
                    // Double release of a handle this worker owns is always
                    // invalid; a concurrent clear does not make it succeed.
                    assert_eq!(
                        rustcrypto_groth16_bls12381_prepared_release(handle),
                        RUSTCRYPTO_ERR_INVALID_PARAMETER
                    );

                    if iteration % 5 == 0 {
                        let mut out = vec![0u8; PROOF_LEN];
                        assert_eq!(
                            prepared_prove_into(
                                handle,
                                &reference.circuit_bytes,
                                &reference.public,
                                &reference.witness,
                                &mut out,
                            ),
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
                    }
                }
                (proved, prove_rejected, released, release_rejected, iterations_run)
            })
        })
        .collect();

    barrier.wait();
    // Clear concurrently while the workers hold and prove keys. This is the
    // main thread's deliberate interference: it must never deadlock because
    // release/clear drop entries outside the registry lock.
    for _ in 0..40 {
        assert_eq!(
            rustcrypto_groth16_bls12381_prepared_clear(),
            RUSTCRYPTO_OK
        );
        thread::sleep(Duration::from_millis(2));
    }

    let mut totals = (0usize, 0usize, 0usize, 0usize, 0usize);
    for worker in workers {
        let counts = worker.join().expect("stress worker panicked");
        totals.0 += counts.0;
        totals.1 += counts.1;
        totals.2 += counts.2;
        totals.3 += counts.3;
        totals.4 += counts.4;
    }
    assert!(totals.0 > 0, "no prepared proof completed");
    assert!(
        totals.0 + totals.1 == totals.4,
        "prove outcomes do not cover every completed iteration"
    );

    assert_eq!(
        rustcrypto_groth16_bls12381_prepared_clear(),
        RUSTCRYPTO_OK
    );
    assert_zero_accounting();
    println!(
        "[s07] concurrent: {STRESS_THREADS} threads x {STRESS_ITERATIONS} iterations in {:?}; \
         completed={} proved={} prove_rejected={} released={} release_rejected={}",
        started.elapsed(),
        totals.4,
        totals.0,
        totals.1,
        totals.2,
        totals.3
    );
    report_rss("square after concurrent stress", read_rss());
}

#[test]
fn in_flight_proof_keeps_reservation_until_arc_drops() {
    let _guard = stress_guard();
    let fixture = square_fixture();
    let estimate = estimate_prepared_memory(&fixture.circuit, fixture.key.len());
    let (status, handle) = prepare_handle(&fixture.circuit_bytes, &fixture.key);
    assert_eq!(status, RUSTCRYPTO_OK);
    assert_eq!(prepared_memory_bytes(), estimate.reservation_bytes);

    {
        let mut open = BLOCKING_OPEN
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        *open = false;
    }
    BLOCKING_STARTED.store(false, Ordering::SeqCst);

    let in_flight = thread::spawn(move || {
        let reference = fixture;
        let mut proof = vec![0u8; PROOF_LEN];
        let status = prepared_prove_with(
            handle,
            &reference.circuit_bytes,
            &reference.public,
            &reference.witness,
            &mut proof,
            blocking_random,
        );
        (status, proof)
    });

    let deadline = Instant::now() + Duration::from_secs(60);
    while !BLOCKING_STARTED.load(Ordering::SeqCst) {
        assert!(
            Instant::now() < deadline,
            "entropy callback was never reached; prepared proof did not start"
        );
        thread::sleep(Duration::from_millis(1));
    }

    // The proof holds its own `Arc`, so release/clear remove the handle and
    // envelope bytes but the memory reservation stays charged.
    assert_eq!(
        rustcrypto_groth16_bls12381_prepared_release(handle),
        RUSTCRYPTO_OK
    );
    assert_eq!(
        rustcrypto_groth16_bls12381_prepared_clear(),
        RUSTCRYPTO_OK
    );
    assert_eq!(rustcrypto_groth16_bls12381_prepared_count(), 0);
    assert_eq!(rustcrypto_groth16_bls12381_prepared_bytes(), 0);
    assert_eq!(
        prepared_memory_bytes(),
        estimate.reservation_bytes,
        "in-flight proof must keep the reservation charged"
    );

    {
        let mut open = BLOCKING_OPEN
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        *open = true;
    }
    BLOCKING_OPENED.notify_all();

    let (status, proof) = in_flight.join().expect("in-flight prove panicked");
    assert_eq!(status, RUSTCRYPTO_OK);
    assert_eq!(
        verify(&fixture.vk, &proof, &fixture.public, 1),
        RUSTCRYPTO_OK
    );
    assert_zero_accounting();
    report_rss("square after in-flight release", read_rss());
}

#[test]
fn malformed_prepares_and_entropy_failure_do_not_leak() {
    let _guard = stress_guard();
    let fixture = square_fixture();
    let estimate = estimate_prepared_memory(&fixture.circuit, fixture.key.len());

    // Wrong circuit for this key.
    let mut other = fixture.circuit.clone();
    other
        .equal(other.public(0).unwrap(), other.public(0).unwrap())
        .unwrap();
    assert_eq!(
        prepare_handle(&other.to_bytes(), &fixture.key).0,
        RUSTCRYPTO_ERR_VERSION_MISMATCH
    );
    assert_zero_accounting();

    // Wrong magic.
    let mut wrong = fixture.key.clone();
    wrong[0] ^= 1;
    assert_eq!(
        prepare_handle(&fixture.circuit_bytes, &wrong).0,
        RUSTCRYPTO_ERR_INVALID_CIRCUIT_DATA
    );
    assert_zero_accounting();

    // Wrong codec version and hash profile.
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
        rust_crypto_ffi::RUSTCRYPTO_ERR_UNSUPPORTED_PROFILE
    );
    assert_zero_accounting();

    // Malformed VK point (deferred batch check).
    let mut bad_point = fixture.key.clone();
    let offset = 56 + fixture.circuit_bytes.len();
    bad_point[offset..offset + 48].fill(0xff);
    assert_eq!(
        prepare_handle(&fixture.circuit_bytes, &bad_point).0,
        RUSTCRYPTO_ERR_INVALID_CURVE_POINT
    );
    assert_zero_accounting();

    // Truncated envelope.
    assert_ne!(
        prepare_handle(
            &fixture.circuit_bytes,
            &fixture.key[..fixture.key.len() - 1]
        )
        .0,
        RUSTCRYPTO_OK
    );
    assert_zero_accounting();

    // Entropy failure is a normal error and does not affect the handle.
    let (status, handle) = prepare_handle(&fixture.circuit_bytes, &fixture.key);
    assert_eq!(status, RUSTCRYPTO_OK);
    let mut out = vec![0u8; PROOF_LEN];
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
            out.as_mut_ptr(),
            out.len(),
        ),
        rust_crypto_ffi::RUSTCRYPTO_ERR_RANDOM_FAILED
    );
    assert_eq!(prepared_memory_bytes(), estimate.reservation_bytes);

    // A failing entropy callback is a normal error and leaves the handle
    // usable. (A callback that *panics* is outside the C ABI contract: Rust
    // aborts when a panic unwinds through an `extern "C"` function, so that
    // path is a fail-stop, not a catchable rollback. The reservation guard's
    // panic rollback is covered by the design and the error-path checks above;
    // it is not injectable from this test.)
    assert_eq!(
        prepared_prove_with(
            handle,
            &fixture.circuit_bytes,
            &fixture.public,
            &fixture.witness,
            &mut out,
            failing_random,
        ),
        rust_crypto_ffi::RUSTCRYPTO_ERR_RANDOM_FAILED
    );
    assert_eq!(prepared_memory_bytes(), estimate.reservation_bytes);
    assert_eq!(rustcrypto_groth16_bls12381_prepared_count(), 1);
    assert!(out.iter().all(|byte| *byte == 0), "entropy failure wrote a proof");
    assert_eq!(
        prepared_prove_into(
            handle,
            &fixture.circuit_bytes,
            &fixture.public,
            &fixture.witness,
            &mut out,
        ),
        RUSTCRYPTO_OK,
        "handle must remain usable after entropy failure"
    );
    assert_eq!(
        verify(&fixture.vk, &out, &fixture.public, 1),
        RUSTCRYPTO_OK
    );

    assert_eq!(
        rustcrypto_groth16_bls12381_prepared_release(handle),
        RUSTCRYPTO_OK
    );
    assert_zero_accounting();
}

#[test]
fn t10_keys_and_native_caps_recover() {
    let _guard = stress_guard();
    let fixture = t10_fixture();
    assert_eq!(fixture.key.len(), T10_PK_BYTES);
    let estimate = estimate_prepared_memory(&fixture.circuit, fixture.key.len());
    assert!(2 * estimate.reservation_bytes <= BROWSER_PREPARED_MEMORY_BYTES);
    report_rss("T10 baseline before prepare", read_rss());

    let (status, first) = prepare_handle(&fixture.circuit_bytes, &fixture.key);
    assert_eq!(status, RUSTCRYPTO_OK);
    assert_eq!(rustcrypto_groth16_bls12381_prepared_count(), 1);
    assert_eq!(
        rustcrypto_groth16_bls12381_prepared_bytes(),
        T10_PK_BYTES
    );
    assert_eq!(prepared_memory_bytes(), estimate.reservation_bytes);
    report_rss("T10 after first prepare", read_rss());

    let mut proof = vec![0u8; PROOF_LEN];
    assert_eq!(
        prepared_prove_into(
            first,
            &fixture.circuit_bytes,
            &fixture.public,
            &fixture.witness,
            &mut proof,
        ),
        RUSTCRYPTO_OK
    );
    assert_eq!(
        verify(&fixture.vk, &proof, &fixture.public, 5),
        RUSTCRYPTO_OK
    );
    report_rss("T10 after first prepared prove", read_rss());

    let (status, second) = prepare_handle(&fixture.circuit_bytes, &fixture.key);
    assert_eq!(status, RUSTCRYPTO_OK);
    assert_ne!(second, first);
    assert_eq!(rustcrypto_groth16_bls12381_prepared_count(), 2);
    assert_eq!(
        rustcrypto_groth16_bls12381_prepared_bytes(),
        2 * T10_PK_BYTES
    );
    assert_eq!(prepared_memory_bytes(), 2 * estimate.reservation_bytes);
    report_rss("T10 after second prepare", read_rss());

    // Synthetic ~15.7 MB envelopes fill the native envelope-byte cap. They are
    // decode-only keys (query counts are not prove-compatible) and their points
    // are all at infinity, so the checked decode stays cheap.
    let large = synthetic_large_key(&fixture.key, 5);
    assert!(large.len() <= MAX_KEY_BYTES);
    let large_estimate = estimate_prepared_memory(&fixture.circuit, large.len());
    let mut synthetic = Vec::new();
    loop {
        let (status, handle) = prepare_handle(&fixture.circuit_bytes, &large);
        match status {
            RUSTCRYPTO_OK => {
                assert_ne!(handle, 0);
                synthetic.push(handle);
                assert!(synthetic.len() < MAX_PREPARED_KEYS);
            }
            RUSTCRYPTO_ERR_RESOURCE_LIMIT => {
                assert_eq!(handle, 0, "rejected prepare wrote a handle");
                break;
            }
            other => panic!("unexpected synthetic prepare status {other}"),
        }
    }
    let expected_synthetic = {
        // Native bytes cap is 64 MiB; two T10 keys leave room for three
        // 15.7 MB synthetic envelopes, not four.
        let remaining = MAX_PREPARED_BYTES - 2 * T10_PK_BYTES;
        remaining / large.len()
    };
    assert_eq!(synthetic.len(), expected_synthetic);
    assert_eq!(synthetic.len(), 3);
    let expected_memory = 2 * estimate.reservation_bytes
        + synthetic.len() * large_estimate.reservation_bytes;
    assert_eq!(prepared_memory_bytes(), expected_memory);
    assert!(prepared_memory_bytes() <= prepared_memory_limit());
    assert_eq!(
        rustcrypto_groth16_bls12381_prepared_count(),
        2 + synthetic.len()
    );
    report_rss("T10 + synthetic envelopes", read_rss());

    // Fill the remaining handle slots with cheap square keys and hit the count
    // cap on the 9th live handle.
    let square = square_fixture();
    let square_estimate = estimate_prepared_memory(&square.circuit, square.key.len());
    let mut square_handles = Vec::new();
    while rustcrypto_groth16_bls12381_prepared_count() < MAX_PREPARED_KEYS {
        let (status, handle) = prepare_handle(&square.circuit_bytes, &square.key);
        assert_eq!(status, RUSTCRYPTO_OK);
        square_handles.push(handle);
    }
    assert_eq!(
        rustcrypto_groth16_bls12381_prepared_count(),
        MAX_PREPARED_KEYS
    );
    let memory_at_cap = prepared_memory_bytes();
    assert_eq!(
        memory_at_cap,
        expected_memory + square_handles.len() * square_estimate.reservation_bytes
    );
    assert!(memory_at_cap <= prepared_memory_limit());
    assert_eq!(MAX_PREPARED_KEYS, 8);
    assert_eq!(prepared_memory_limit(), MAX_PREPARED_MEMORY_BYTES);

    let (status, rejected) = prepare_handle(&square.circuit_bytes, &square.key);
    assert_eq!(status, RUSTCRYPTO_ERR_RESOURCE_LIMIT);
    assert_eq!(rejected, 0);
    assert_eq!(prepared_memory_bytes(), memory_at_cap);
    assert_eq!(
        rustcrypto_groth16_bls12381_prepared_count(),
        MAX_PREPARED_KEYS
    );
    report_rss("T10 at handle cap (8 live)", read_rss());

    // A release frees exactly one reservation and one handle; prepare recovers.
    assert_eq!(
        rustcrypto_groth16_bls12381_prepared_release(square_handles[0]),
        RUSTCRYPTO_OK
    );
    assert_eq!(
        prepared_memory_bytes(),
        memory_at_cap - square_estimate.reservation_bytes
    );
    let (status, recovered) = prepare_handle(&square.circuit_bytes, &square.key);
    assert_eq!(status, RUSTCRYPTO_OK);
    assert_ne!(recovered, 0);
    assert_eq!(
        prepared_memory_bytes(),
        memory_at_cap
    );

    // Clear drops all entries (outside the registry lock) and returns the
    // accounting to zero even though RSS/allocator high-water does not shrink.
    assert_eq!(
        rustcrypto_groth16_bls12381_prepared_clear(),
        RUSTCRYPTO_OK
    );
    assert_zero_accounting();
    report_rss("T10 after clear", read_rss());
    println!(
        "[s07] T10: pk={} B constraints={} reservation/key={} B \
         large_envelope={} B reservation/key={} B memory_at_cap={} B limit={} B",
        T10_PK_BYTES,
        T10_CONSTRAINTS,
        estimate.reservation_bytes,
        large.len(),
        large_estimate.reservation_bytes,
        memory_at_cap,
        prepared_memory_limit()
    );
}
