//! Native microbenchmark for the pinned BLS12-381 hash/PRF helpers.
//!
//! The Groth16 proof benches measure the full prover. This example isolates the
//! native Neptune/Filecoin Poseidon helpers used by the gadget reference:
//! plain Poseidon, the H3 keyed-sponge PRF, and depth-32 Merkle roots with
//! all-left, all-right and mixed direction schedules. It is a measurement
//! harness, not a proof, KAT, audit or production approval.
//!
//! ```sh
//! cargo run --locked --release --no-default-features \
//!   --features groth16-bls12381-prover \
//!   --example groth16_bls12381_hash_bench
//! ```
//!
//! `RUNS` (default 20, minimum 1) and `WARMUP` (default 2, minimum 2) are read
//! from the environment.

use ark_bls12_381::Fr;
use rust_crypto_ffi::groth16_bls12381_hash::{
    MERKLE_DEPTH, native_merkle_root32, native_poseidon, native_prf,
};
use std::hint::black_box;
use std::time::Instant;

fn percentile(sorted: &[f64], pct: f64) -> f64 {
    if sorted.is_empty() {
        return 0.0;
    }
    let index = ((sorted.len() - 1) as f64 * pct).round() as usize;
    sorted[index]
}

fn env_count(name: &str, default: usize, minimum: usize) -> usize {
    std::env::var(name)
        .ok()
        .and_then(|value| value.parse::<usize>().ok())
        .unwrap_or(default)
        .max(minimum)
}

fn measure<F: FnMut() -> Fr>(runs: usize, warmup: usize, mut op: F) -> (f64, f64) {
    for _ in 0..warmup {
        black_box(op());
    }
    let mut samples = Vec::with_capacity(runs);
    for _ in 0..runs {
        let start = Instant::now();
        let output = op();
        let elapsed = start.elapsed().as_secs_f64() * 1e3;
        black_box(output);
        samples.push(elapsed);
    }
    samples.sort_by(|a, b| a.partial_cmp(b).unwrap());
    (percentile(&samples, 0.5), percentile(&samples, 0.95))
}

fn main() {
    let runs = env_count("RUNS", 20, 1);
    let warmup = env_count("WARMUP", 2, 2);

    let left = [false; MERKLE_DEPTH];
    let right = [true; MERKLE_DEPTH];
    let mixed: [bool; MERKLE_DEPTH] = core::array::from_fn(|i| i % 2 == 0);
    let siblings: [Fr; MERKLE_DEPTH] = core::array::from_fn(|i| Fr::from(i as u64 + 1));
    let leaf = Fr::from(7u64);
    let key = Fr::from(11u64);
    let domain = Fr::from(13u64);
    let context = Fr::from(17u64);

    let (poseidon_p50, poseidon_p95) =
        measure(runs, warmup, || native_poseidon([leaf, key]));
    let (prf_p50, prf_p95) = measure(runs, warmup, || native_prf(key, domain, context));
    let (left_p50, left_p95) =
        measure(runs, warmup, || native_merkle_root32(leaf, &siblings, &left));
    let (right_p50, right_p95) =
        measure(runs, warmup, || native_merkle_root32(leaf, &siblings, &right));
    let (mixed_p50, mixed_p95) =
        measure(runs, warmup, || native_merkle_root32(leaf, &siblings, &mixed));

    println!(
        "{{\"kind\":\"result\",\"runtime\":\"native\",\"runs\":{runs},\"warmup\":{warmup},\
\"poseidon_ms_p50\":{poseidon_p50:.6},\"poseidon_ms_p95\":{poseidon_p95:.6},\
\"prf_ms_p50\":{prf_p50:.6},\"prf_ms_p95\":{prf_p95:.6},\
\"merkle32_all_left_ms_p50\":{left_p50:.6},\"merkle32_all_left_ms_p95\":{left_p95:.6},\
\"merkle32_all_right_ms_p50\":{right_p50:.6},\"merkle32_all_right_ms_p95\":{right_p95:.6},\
\"merkle32_mixed_ms_p50\":{mixed_p50:.6},\"merkle32_mixed_ms_p95\":{mixed_p95:.6}}}"
    );
}
