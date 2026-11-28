//! IPA final-MSM / BN254 arithmetic profile for native and wasm32-wasip1.
//!
//! This example measures the pieces that dominate IPA verification cost on an
//! ICP canister:
//!
//! * `halo2_axiom::arithmetic::best_multiexp` on the real `ParamsIPA` generator
//!   set for `k = 8, 10, 12` (256 / 1,024 / 4,096 points),
//! * BN254 `Fr` field multiplication and addition loops,
//! * `G1` point addition and scalar multiplication loops,
//! * `Vec<G1Affine>` / `Vec<Fr>` clone (allocation) microbenchmarks.
//!
//! Everything is deterministic and std-only: the bases come from
//! `ParamsIPA::<G1Affine>::new(k).get_g()`, whose derivation is the vendored
//! halo2 "Halo2-Parameters" hash-to-curve (no OS RNG, no trusted setup), and the
//! scalars are derived from an integer mixing function. The MSM result is
//! cross-checked against a naive `sum(scalar * base)` for the smallest size and
//! against the `MSM(s) + MSM(-s) = identity` identity for the largest size, so
//! the benchmark is not measuring dead code.
//!
//! ```text
//! cargo run --locked --release --example halo2_ipa_msm_wasm
//! cargo build --locked --release --example halo2_ipa_msm_wasm --target wasm32-wasip1
//! node ci/halo2_ipa_msm_wasm_smoke.mjs <wasm>
//! ```
//!
//! One compact JSON object is written to stdout. It does not modify library
//! code and does not skip any MSM step; it is a measurement of the existing safe
//! implementation only.

use halo2_axiom::arithmetic::best_multiexp;
use halo2_axiom::halo2curves::bn256::{Fr, G1, G1Affine};
use halo2_axiom::halo2curves::group::Group;
use halo2_axiom::poly::commitment::{Params, ParamsProver};
use halo2_axiom::poly::ipa::commitment::ParamsIPA;
use std::hint::black_box;
use std::time::Instant;

/// `(k, size)` pairs. `ParamsIPA::new(k)` has exactly `2^k` generators.
const PLAN: &[(u32, usize)] = &[(8, 256), (10, 1_024), (12, 4_096)];

const FIELD_MUL_ITERATIONS: usize = 100_000;
const FIELD_ADD_ITERATIONS: usize = 100_000;
const POINT_ADD_ITERATIONS: usize = 10_000;
const SCALAR_MUL_ITERATIONS: usize = 1_000;
const CLONE_REPS: usize = 5;

fn target_name() -> &'static str {
    if cfg!(target_arch = "wasm32") {
        "wasm32-wasip1"
    } else {
        "native"
    }
}

/// Deterministic scalar from a position index. Wrapping arithmetic keeps this
/// identical on 32-bit and 64-bit targets.
fn scalar_at(index: usize) -> Fr {
    let mixed = (index as u64).wrapping_mul(2_654_435_761).wrapping_add(1);
    Fr::from(mixed)
}

fn median_ms(samples: &[f64]) -> f64 {
    let mut sorted = samples.to_vec();
    sorted.sort_by(|a, b| a.partial_cmp(b).unwrap_or(std::cmp::Ordering::Equal));
    let mid = sorted.len() / 2;
    if sorted.len() % 2 == 0 {
        (sorted[mid - 1] + sorted[mid]) / 2.0
    } else {
        sorted[mid]
    }
}

fn min_ms(samples: &[f64]) -> f64 {
    samples
        .iter()
        .copied()
        .fold(f64::INFINITY, |acc, value| acc.min(value))
}

/// Timing summary for one repeated workload.
struct Timing {
    reps: usize,
    min_ms: f64,
    median_ms: f64,
}

fn summarize(samples: &[f64]) -> Timing {
    Timing {
        reps: samples.len(),
        min_ms: min_ms(samples),
        median_ms: median_ms(samples),
    }
}

/// Number of MSM repetitions per size. The largest MSM is the most expensive,
/// so it gets fewer repetitions to keep the wasm run bounded.
fn msm_reps(size: usize) -> usize {
    match size {
        0..=256 => 7,
        257..=1_024 => 5,
        _ => 3,
    }
}

struct MsmResult {
    k: u32,
    size: usize,
    timing: Timing,
}

fn build_bases(k: u32) -> Vec<G1Affine> {
    let params = ParamsIPA::<G1Affine>::new(k);
    assert_eq!(params.k(), k, "ParamsIPA k mismatch");
    params.get_g().to_vec()
}

fn build_scalars(size: usize) -> Vec<Fr> {
    (0..size).map(scalar_at).collect()
}

fn bench_msm(k: u32, bases: &[G1Affine], scalars: &[Fr]) -> MsmResult {
    let reps = msm_reps(bases.len());
    let mut samples = Vec::with_capacity(reps);
    for _ in 0..reps {
        let start = Instant::now();
        let result = best_multiexp(black_box(scalars), black_box(bases));
        let elapsed = start.elapsed().as_secs_f64() * 1000.0;
        black_box(result);
        samples.push(elapsed);
    }
    MsmResult {
        k,
        size: bases.len(),
        timing: summarize(&samples),
    }
}

fn bench_field_mul() -> Timing {
    let mut acc = Fr::from(7u64);
    let mut samples = Vec::with_capacity(5);
    for _ in 0..5 {
        let start = Instant::now();
        for _ in 0..FIELD_MUL_ITERATIONS {
            acc = acc * acc + Fr::from(3u64);
        }
        samples.push(start.elapsed().as_secs_f64() * 1000.0);
        black_box(acc);
    }
    summarize(&samples)
}

fn bench_field_add() -> Timing {
    let mut acc = Fr::from(11u64);
    let mut samples = Vec::with_capacity(5);
    for _ in 0..5 {
        let start = Instant::now();
        for _ in 0..FIELD_ADD_ITERATIONS {
            acc = acc + Fr::from(5u64);
        }
        samples.push(start.elapsed().as_secs_f64() * 1000.0);
        black_box(acc);
    }
    summarize(&samples)
}

fn bench_point_add() -> Timing {
    let mut acc = G1::generator();
    let step = G1::generator() * Fr::from(9u64);
    let mut samples = Vec::with_capacity(5);
    for _ in 0..5 {
        let start = Instant::now();
        for _ in 0..POINT_ADD_ITERATIONS {
            acc = acc + step;
        }
        samples.push(start.elapsed().as_secs_f64() * 1000.0);
        black_box(acc);
    }
    summarize(&samples)
}

fn bench_scalar_mul() -> Timing {
    let base = G1::generator();
    let mut acc = G1::identity();
    let mut samples = Vec::with_capacity(5);
    for _ in 0..5 {
        let start = Instant::now();
        for index in 0..SCALAR_MUL_ITERATIONS {
            acc = acc + base * Fr::from((index as u64) + 1);
        }
        samples.push(start.elapsed().as_secs_f64() * 1000.0);
        black_box(acc);
    }
    summarize(&samples)
}

fn bench_clone(bases: &[G1Affine], scalars: &[Fr]) -> (Timing, Timing) {
    let mut affine_samples = Vec::with_capacity(CLONE_REPS);
    let mut fr_samples = Vec::with_capacity(CLONE_REPS);
    for _ in 0..CLONE_REPS {
        let start = Instant::now();
        let cloned = bases.to_vec();
        affine_samples.push(start.elapsed().as_secs_f64() * 1000.0);
        black_box(&cloned);

        let start = Instant::now();
        let cloned = scalars.to_vec();
        fr_samples.push(start.elapsed().as_secs_f64() * 1000.0);
        black_box(&cloned);
    }
    (summarize(&affine_samples), summarize(&fr_samples))
}

/// Naive `sum(scalar_i * base_i)` reference for a small MSM.
fn naive_msm(bases: &[G1Affine], scalars: &[Fr]) -> G1 {
    let mut acc = G1::identity();
    for (base, scalar) in bases.iter().zip(scalars.iter()) {
        acc += *base * *scalar;
    }
    acc
}

fn json_string() -> String {
    let mut msm_results = Vec::with_capacity(PLAN.len());
    let mut largest_bases: Vec<G1Affine> = Vec::new();
    let mut largest_scalars: Vec<Fr> = Vec::new();

    for &(k, expected_size) in PLAN {
        let bases = build_bases(k);
        assert_eq!(bases.len(), expected_size, "unexpected generator count");
        let scalars = build_scalars(expected_size);
        let result = bench_msm(k, &bases, &scalars);
        if expected_size == PLAN[PLAN.len() - 1].1 {
            largest_bases = bases;
            largest_scalars = scalars;
        }
        msm_results.push(result);
    }

    // Smallest size: compare against a naive sum so the MSM measured above is
    // known to compute the correct value.
    let small_k = PLAN[0].0;
    let small_size = PLAN[0].1;
    let small_bases = build_bases(small_k);
    let small_scalars = build_scalars(small_size);
    let start = Instant::now();
    let naive = naive_msm(black_box(&small_bases), black_box(&small_scalars));
    let naive_ms = start.elapsed().as_secs_f64() * 1000.0;
    let msm_small = best_multiexp(black_box(&small_scalars), black_box(&small_bases));
    let msm_verified = naive == msm_small;

    // Largest size: MSM(s) + MSM(-s) must be the identity.
    let negated: Vec<Fr> = largest_scalars.iter().map(|s| -*s).collect();
    let positive = best_multiexp(black_box(&largest_scalars), black_box(&largest_bases));
    let negative = best_multiexp(black_box(&negated), black_box(&largest_bases));
    let identity_verified = (positive + negative) == G1::identity();

    let field_mul = bench_field_mul();
    let field_add = bench_field_add();
    let point_add = bench_point_add();
    let scalar_mul = bench_scalar_mul();
    let (affine_clone, fr_clone) = bench_clone(&largest_bases, &largest_scalars);

    let mut sizes = String::new();
    let mut msm_json = String::new();
    for (index, result) in msm_results.iter().enumerate() {
        let comma = if index + 1 == msm_results.len() { "" } else { "," };
        if index != 0 {
            sizes.push(',');
        }
        sizes.push_str(&result.size.to_string());
        msm_json.push_str(&format!(
            "{{\"k\":{},\"size\":{},\"reps\":{},\"min_ms\":{:.3},\"median_ms\":{:.3}}}{comma}",
            result.k, result.size, result.timing.reps, result.timing.min_ms, result.timing.median_ms
        ));
    }

    format!(
        "{{\"target\":\"{}\",\"schema\":\"branch88/halo2-ipa-msm-wasm-v1\",\
         \"sizes\":[{sizes}],\
         \"msm\":[{msm_json}],\
         \"field_mul\":{{\"iterations\":{FIELD_MUL_ITERATIONS},\"reps\":{},\"min_ms\":{:.3},\"median_ms\":{:.3}}},\
         \"field_add\":{{\"iterations\":{FIELD_ADD_ITERATIONS},\"reps\":{},\"min_ms\":{:.3},\"median_ms\":{:.3}}},\
         \"point_add\":{{\"iterations\":{POINT_ADD_ITERATIONS},\"reps\":{},\"min_ms\":{:.3},\"median_ms\":{:.3}}},\
         \"scalar_mul\":{{\"iterations\":{SCALAR_MUL_ITERATIONS},\"reps\":{},\"min_ms\":{:.3},\"median_ms\":{:.3}}},\
         \"clone\":{{\"affine_size\":{},\"fr_size\":{},\"reps\":{CLONE_REPS},\
         \"affine_min_ms\":{:.3},\"affine_median_ms\":{:.3},\
         \"fr_min_ms\":{:.3},\"fr_median_ms\":{:.3}}},\
         \"naive_ms\":{naive_ms:.3},\"msm_verified\":{msm_verified},\
         \"identity_verified\":{identity_verified}}}",
        target_name(),
        field_mul.reps,
        field_mul.min_ms,
        field_mul.median_ms,
        field_add.reps,
        field_add.min_ms,
        field_add.median_ms,
        point_add.reps,
        point_add.min_ms,
        point_add.median_ms,
        scalar_mul.reps,
        scalar_mul.min_ms,
        scalar_mul.median_ms,
        largest_bases.len(),
        largest_scalars.len(),
        affine_clone.min_ms,
        affine_clone.median_ms,
        fr_clone.min_ms,
        fr_clone.median_ms,
    )
}

fn run() -> bool {
    let output = json_string();
    println!("{output}");
    let verified = output.contains("\"msm_verified\":true")
        && output.contains("\"identity_verified\":true");
    verified
}

fn main() -> Result<(), std::process::ExitCode> {
    if run() {
        Ok(())
    } else {
        Err(std::process::ExitCode::FAILURE)
    }
}
