//! IPA final-MSM / BN254 arithmetic profile for native and wasm32-wasip1.
//!
//! This example measures the pieces that dominate IPA verification cost on an
//! ICP canister:
//!
//! * `halo2_axiom::arithmetic::best_multiexp` on the real `ParamsIPA` generator
//!   sets for `k = 8, 10, 12, 13, 14, 15` (256 … 32,768 points), with
//!   - the historical *small* integer scalars `Fr::from(i * 2654435761 + 1)`,
//!     kept for comparison, and
//!   - deterministic *full-width* `Fr` scalars produced by hashing a documented
//!     public seed with SHA-256 and reducing 64 hash bytes with
//!     `Fr::from_uniform_bytes` (the same wide-reduction used by the transcript),
//! * boundary scalar vectors (zero, one, p−1, high-bit, sparse single bit,
//!   dense full-width, duplicated values), checked at a small size against a
//!   naive `sum(scalar_i * base_i)` and timed at `k = 12`,
//! * the committed Poseidon2 hash3 `k = 8` fixture through the real C ABI
//!   `rustcrypto_halo2_ipa_bn254_verify` (full `verify_proof`), measured
//!   separately from the isolated MSM,
//! * BN254 `Fr` field multiplication and addition loops,
//! * `G1` point addition and scalar multiplication loops,
//! * `Vec<G1Affine>` / `Vec<Fr>` clone (allocation) microbenchmarks.
//!
//! Everything is deterministic and std-only: the bases come from
//! `ParamsIPA::<G1Affine>::new(k).get_g()`, whose derivation is the vendored
//! halo2 "Halo2-Parameters" hash-to-curve (no OS RNG, no trusted setup), and the
//! full-width scalars come from a fixed public SHA-256 seed (no OS RNG). The
//! MSM result is cross-checked against a naive `sum(scalar * base)` at the small
//! size for every distribution and boundary vector, and against
//! `MSM(s) + MSM(-s) = identity` at the largest size; the identity check alone
//! is **not** a proof of equality.
//!
//! The exact final-MSM scalar/base vectors used inside `halo2_axiom`'s
//! `verify_proof` are internal to the verifier (they are the output of the
//! transcript and the queried commitments, spread across the multiopen/strategy
//! code). Extracting them would need invasive hooks in release code, so this
//! example does **not** fabricate them: it reports a synthetic full-width MSM
//! plus the full fixture verification, and records the limitation in the JSON
//! (`final_msm_extracted: false`).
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
use halo2_axiom::halo2curves::ff::{FromUniformBytes, PrimeField};
use halo2_axiom::halo2curves::group::Group;
use halo2_axiom::poly::commitment::{Params, ParamsProver};
use halo2_axiom::poly::ipa::commitment::ParamsIPA;
use rust_crypto_ffi::halo2_ipa::rustcrypto_halo2_ipa_bn254_verify;
use sha2::{Digest, Sha256};
use std::hint::black_box;
use std::time::Instant;

/// `(k, size)` pairs. `ParamsIPA::new(k)` has exactly `2^k` generators.
///
/// `k = 13/14/15` are the composite-circuit sizes from branch 88. Repetitions
/// are reduced as the point count grows so the wasm run stays bounded.
const PLAN: &[(u32, usize)] = &[
    (8, 256),
    (10, 1_024),
    (12, 4_096),
    (13, 8_192),
    (14, 16_384),
    (15, 32_768),
];

/// Size used for the naive known-result boundary checks (cheap, exhaustive).
const BOUNDARY_VERIFY_SIZE: usize = 16;

/// Public, fixed seed for the deterministic full-width scalars. This is a
/// measurement-only seed; it never feeds the production prover CSPRNG.
const FULL_WIDTH_SEED: &[u8] = b"branch88/halo2-ipa-msm-wasm/full-width/v1";

/// The committed Poseidon2 hash3 `k = 8` fixture, verified through the C ABI.
const POSEIDON2_FIXTURE: &str = include_str!("../../tests/fixtures/halo2_ipa_poseidon2_v1.hex");
const FULL_VERIFY_REPS: usize = 5;

const FIELD_MUL_ITERATIONS: usize = 100_000;
const FIELD_ADD_ITERATIONS: usize = 100_000;
const POINT_ADD_ITERATIONS: usize = 10_000;
const SCALAR_MUL_ITERATIONS: usize = 1_000;
const CLONE_REPS: usize = 5;

const SCHEMA: &str = "branch88/halo2-ipa-msm-wasm-v2";

fn target_name() -> &'static str {
    if cfg!(target_arch = "wasm32") {
        "wasm32-wasip1"
    } else {
        "native"
    }
}

/// Active `(k, size)` plan. `HALO2_IPA_MSM_MAX_K` caps the largest measured
/// `k`; the CI sets it for the slower wasm32-wasip1 run while recording the cap
/// in the JSON. The default (unset) measures every entry.
fn active_plan() -> Vec<(u32, usize)> {
    let max_k = std::env::var("HALO2_IPA_MSM_MAX_K")
        .ok()
        .and_then(|value| value.parse::<u32>().ok())
        .unwrap_or(u32::MAX);
    PLAN.iter().copied().filter(|(k, _)| *k <= max_k).collect()
}

/// Historical small scalar from a position index. Wrapping arithmetic keeps
/// this identical on 32-bit and 64-bit targets.
fn small_scalar_at(index: usize) -> Fr {
    let mixed = (index as u64).wrapping_mul(2_654_435_761).wrapping_add(1);
    Fr::from(mixed)
}

/// Deterministic full-width `Fr` from `FULL_WIDTH_SEED` and a position index.
///
/// Method (documented so the vector is reproducible):
/// `FULL_WIDTH_SEED || index.to_be_bytes() || half` is hashed with SHA-256 for
/// `half = 0` and `half = 1`; the two 32-byte digests are concatenated into 64
/// bytes and reduced with `Fr::from_uniform_bytes` (512-bit wide reduction, mod
/// the BN254 scalar field order). No rejection sampling is needed because the
/// reduction is over the whole field.
fn full_width_scalar(index: usize) -> Fr {
    let mut wide = [0u8; 64];
    for (half, chunk) in wide.chunks_mut(32).enumerate() {
        let mut hasher = Sha256::new();
        hasher.update(FULL_WIDTH_SEED);
        hasher.update((index as u64).to_be_bytes());
        hasher.update([half as u8]);
        chunk.copy_from_slice(&hasher.finalize());
    }
    Fr::from_uniform_bytes(&wide)
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Distribution {
    Small,
    FullWidth,
}

impl Distribution {
    const ALL: [Distribution; 2] = [Distribution::Small, Distribution::FullWidth];

    fn name(self) -> &'static str {
        match self {
            Distribution::Small => "small",
            Distribution::FullWidth => "full-width",
        }
    }

    fn scalar(self, index: usize) -> Fr {
        match self {
            Distribution::Small => small_scalar_at(index),
            Distribution::FullWidth => full_width_scalar(index),
        }
    }
}

#[derive(Clone, Copy)]
enum BoundaryCase {
    Zero,
    One,
    MinusOne,
    HighBit,
    Sparse,
    Dense,
    Duplicate,
}

impl BoundaryCase {
    const ALL: [BoundaryCase; 7] = [
        BoundaryCase::Zero,
        BoundaryCase::One,
        BoundaryCase::MinusOne,
        BoundaryCase::HighBit,
        BoundaryCase::Sparse,
        BoundaryCase::Dense,
        BoundaryCase::Duplicate,
    ];

    fn name(self) -> &'static str {
        match self {
            BoundaryCase::Zero => "zero",
            BoundaryCase::One => "one",
            BoundaryCase::MinusOne => "p-1",
            BoundaryCase::HighBit => "high-bit-253",
            BoundaryCase::Sparse => "sparse-single-bit",
            BoundaryCase::Dense => "dense-full-width",
            BoundaryCase::Duplicate => "duplicate-pairs",
        }
    }

    fn scalar(self, index: usize) -> Fr {
        match self {
            BoundaryCase::Zero => Fr::zero(),
            BoundaryCase::One => Fr::one(),
            BoundaryCase::MinusOne => -Fr::one(),
            BoundaryCase::HighBit => fr_from_bit(253),
            BoundaryCase::Sparse => fr_from_bit((index % 254) as u32),
            BoundaryCase::Dense => full_width_scalar(index),
            BoundaryCase::Duplicate => full_width_scalar(index / 2),
        }
    }
}

/// Canonical `Fr` with exactly one bit set at `bit` (`bit < 254`).
fn fr_from_bit(bit: u32) -> Fr {
    let mut repr = [0u8; 32];
    repr[(bit / 8) as usize] = 1u8 << (bit % 8);
    Option::<Fr>::from(Fr::from_repr(repr)).expect("single-bit value is canonical")
}

fn bit_len(value: &Fr) -> u32 {
    let repr = value.to_repr();
    let bytes = repr.as_ref();
    for (index, byte) in bytes.iter().enumerate().rev() {
        if *byte != 0 {
            return (index as u32) * 8 + (8 - byte.leading_zeros());
        }
    }
    0
}

fn median(values: &[u32]) -> f64 {
    let mut sorted = values.to_vec();
    sorted.sort_unstable();
    let mid = sorted.len() / 2;
    if sorted.len() % 2 == 0 {
        (f64::from(sorted[mid - 1]) + f64::from(sorted[mid])) / 2.0
    } else {
        f64::from(sorted[mid])
    }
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
        0..=256 => 5,
        257..=1_024 => 4,
        1_025..=4_096 => 3,
        4_097..=8_192 => 3,
        8_193..=16_384 => 2,
        _ => 2,
    }
}

/// Population summary of a scalar vector: observed bit lengths and special
/// values. `p-1` has bit length 254, so `max_bits` documents whether the vector
/// really reaches full width.
struct ScalarStats {
    size: usize,
    min_bits: u32,
    median_bits: f64,
    max_bits: u32,
    zero_count: usize,
    one_count: usize,
    high_bit_count: usize,
}

fn scalar_stats(scalars: &[Fr]) -> ScalarStats {
    let bits: Vec<u32> = scalars.iter().map(bit_len).collect();
    ScalarStats {
        size: scalars.len(),
        min_bits: *bits.iter().min().unwrap_or(&0),
        median_bits: median(&bits),
        max_bits: *bits.iter().max().unwrap_or(&0),
        zero_count: scalars.iter().filter(|value| **value == Fr::zero()).count(),
        one_count: scalars.iter().filter(|value| **value == Fr::one()).count(),
        high_bit_count: bits.iter().filter(|bits| **bits >= 254).count(),
    }
}

struct MsmResult {
    k: u32,
    size: usize,
    distribution: &'static str,
    timing: Timing,
    stats: ScalarStats,
    identity_points: usize,
}

/// `ParamsIPA` generators should all be non-identity; record the count so the
/// report documents that no base was silently skipped or zeroed.
fn identity_point_count(bases: &[G1Affine]) -> usize {
    let identity = G1Affine::from(G1::identity());
    bases.iter().filter(|base| **base == identity).count()
}

struct BoundaryResult {
    name: &'static str,
    k: u32,
    size: usize,
    timing: Timing,
    stats: ScalarStats,
    small_verified: bool,
    result_is_identity: bool,
}

struct FullVerifyResult {
    fixture: &'static str,
    k: u32,
    proof_bytes: usize,
    cold_ms: f64,
    timing: Timing,
    verified: bool,
    wrong_instance_rejected: bool,
    skipped: bool,
}

/// `HALO2_IPA_MSM_SKIP_FULL_VERIFY=1` omits the fixture verify. The CI uses it
/// for a small wasm run that proves the MSM/boundary path itself never calls
/// OS entropy; linking the C ABI for the full fixture verify would otherwise
/// introduce that unrelated import.
fn skip_full_verify() -> bool {
    std::env::var("HALO2_IPA_MSM_SKIP_FULL_VERIFY").is_ok_and(|value| value == "1")
}

fn build_bases(k: u32) -> Vec<G1Affine> {
    let params = ParamsIPA::<G1Affine>::new(k);
    assert_eq!(params.k(), k, "ParamsIPA k mismatch");
    params.get_g().to_vec()
}

fn bench_msm(k: u32, distribution: Distribution, bases: &[G1Affine], scalars: &[Fr]) -> MsmResult {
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
        distribution: distribution.name(),
        timing: summarize(&samples),
        stats: scalar_stats(scalars),
        identity_points: identity_point_count(bases),
    }
}

/// Naive `sum(scalar_i * base_i)` reference for a small MSM.
fn naive_msm(bases: &[G1Affine], scalars: &[Fr]) -> G1 {
    let mut acc = G1::identity();
    for (base, scalar) in bases.iter().zip(scalars.iter()) {
        acc += *base * *scalar;
    }
    acc
}

/// Runs one boundary vector at `k = 12`: times the safe `best_multiexp` and
/// records the result identity (only the all-zero vector should be identity).
fn bench_boundary(
    k: u32,
    case: BoundaryCase,
    bases: &[G1Affine],
    small_verified: bool,
) -> BoundaryResult {
    let scalars: Vec<Fr> = (0..bases.len()).map(|index| case.scalar(index)).collect();
    let reps = msm_reps(bases.len());
    let mut samples = Vec::with_capacity(reps);
    let mut result_is_identity = false;
    for _ in 0..reps {
        let start = Instant::now();
        let result = best_multiexp(black_box(&scalars), black_box(bases));
        let elapsed = start.elapsed().as_secs_f64() * 1000.0;
        result_is_identity = result == G1::identity();
        black_box(result);
        samples.push(elapsed);
    }
    BoundaryResult {
        name: case.name(),
        k,
        size: bases.len(),
        timing: summarize(&samples),
        stats: scalar_stats(&scalars),
        small_verified,
        result_is_identity,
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

fn unhex(text: &str) -> Option<Vec<u8>> {
    if text.len() % 2 != 0 {
        return None;
    }
    let mut out = Vec::with_capacity(text.len() / 2);
    for index in (0..text.len()).step_by(2) {
        out.push(u8::from_str_radix(text.get(index..index + 2)?, 16).ok()?);
    }
    Some(out)
}

fn fixture_value(name: &str) -> Option<Vec<u8>> {
    let prefix = format!("{name}=");
    POSEIDON2_FIXTURE
        .lines()
        .find_map(|line| line.strip_prefix(&prefix))
        .and_then(unhex)
}

/// Full `verify_proof` of the committed Poseidon2 hash3 `k = 8` fixture through
/// the same C ABI the Nim wrapper uses.
///
/// The first call is recorded separately (`cold_ms`) because it pays for
/// `ParamsIPA::new(8)` generation and VK decode. The remaining calls use the
/// thread-local prepared-VK / Params caches, like a warm canister. The fixture
/// proof is the committed one; nothing is regenerated.
fn bench_full_verify() -> FullVerifyResult {
    let (Some(vk), Some(proof), Some(instances)) = (
        fixture_value("VK"),
        fixture_value("PROOF"),
        fixture_value("INSTANCES"),
    ) else {
        return FullVerifyResult {
            fixture: "halo2_ipa_poseidon2_v1.hex",
            k: 8,
            proof_bytes: 0,
            cold_ms: 0.0,
            timing: Timing {
                reps: 0,
                min_ms: 0.0,
                median_ms: 0.0,
            },
            verified: false,
            wrong_instance_rejected: false,
            skipped: false,
        };
    };

    let verify = |proof: &[u8], instances: &[u8]| {
        rustcrypto_halo2_ipa_bn254_verify(
            vk.as_ptr(),
            vk.len(),
            proof.as_ptr(),
            proof.len(),
            instances.as_ptr(),
            instances.len(),
        )
    };

    let cold_start = Instant::now();
    let cold_status = verify(&proof, &instances);
    let cold_ms = cold_start.elapsed().as_secs_f64() * 1000.0;
    let verified = cold_status == 0;

    let mut samples = Vec::with_capacity(FULL_VERIFY_REPS);
    for _ in 0..FULL_VERIFY_REPS {
        let start = Instant::now();
        let status = verify(&proof, &instances);
        samples.push(start.elapsed().as_secs_f64() * 1000.0);
        if status != 0 {
            return FullVerifyResult {
                fixture: "halo2_ipa_poseidon2_v1.hex",
                k: 8,
                proof_bytes: proof.len(),
                cold_ms,
                timing: summarize(&samples),
                verified: false,
                wrong_instance_rejected: false,
                skipped: false,
            };
        }
    }

    // Flip the last instance byte (still a canonical Fr for the Poseidon2
    // arity-3 public column) and require rejection.
    let mut wrong_instances = instances.clone();
    let wrong_instance_rejected = match wrong_instances.last_mut() {
        Some(last) => {
            *last ^= 1;
            verify(&proof, &wrong_instances) != 0
        }
        None => false,
    };

    FullVerifyResult {
        fixture: "halo2_ipa_poseidon2_v1.hex",
        k: 8,
        proof_bytes: proof.len(),
        cold_ms,
        timing: summarize(&samples),
        verified,
        wrong_instance_rejected,
        skipped: false,
    }
}

/// Placeholder used for the entropy-audit wasm run.
fn skipped_full_verify() -> FullVerifyResult {
    FullVerifyResult {
        fixture: "halo2_ipa_poseidon2_v1.hex",
        k: 8,
        proof_bytes: 0,
        cold_ms: 0.0,
        timing: Timing {
            reps: 0,
            min_ms: 0.0,
            median_ms: 0.0,
        },
        verified: false,
        wrong_instance_rejected: false,
        skipped: true,
    }
}

fn json_stats(stats: &ScalarStats) -> String {
    format!(
        "\"scalars\":{},\"min_bits\":{},\"median_bits\":{:.1},\"max_bits\":{},\
         \"zero_scalars\":{},\"one_scalars\":{},\"high_bit_scalars\":{}",
        stats.size,
        stats.min_bits,
        stats.median_bits,
        stats.max_bits,
        stats.zero_count,
        stats.one_count,
        stats.high_bit_count,
    )
}

fn json_string() -> String {
    let mut msm_results: Vec<MsmResult> = Vec::new();
    let mut boundary_results: Vec<BoundaryResult> = Vec::new();
    let mut largest_bases: Vec<G1Affine> = Vec::new();
    let mut largest_scalars: Vec<Fr> = Vec::new();
    let mut identity_verified = true;

    // ---- boundary known-result checks at the smallest size -----------------
    let check_bases: Vec<G1Affine> = build_bases(8)
        .into_iter()
        .take(BOUNDARY_VERIFY_SIZE)
        .collect();
    let mut boundary_verified = true;
    for case in BoundaryCase::ALL {
        let scalars: Vec<Fr> = (0..check_bases.len())
            .map(|index| case.scalar(index))
            .collect();
        let naive = naive_msm(&check_bases, &scalars);
        let msm = best_multiexp(black_box(&scalars), black_box(&check_bases));
        let equals = naive == msm;
        if !equals {
            boundary_verified = false;
        }
        if matches!(case, BoundaryCase::Zero) && msm != G1::identity() {
            boundary_verified = false;
        }
        boundary_results.push(BoundaryResult {
            name: case.name(),
            k: 8,
            size: check_bases.len(),
            timing: Timing {
                reps: 0,
                min_ms: 0.0,
                median_ms: 0.0,
            },
            stats: scalar_stats(&scalars),
            small_verified: equals,
            result_is_identity: msm == G1::identity(),
        });
    }

    // ---- scaling: small vs full-width at every k --------------------------
    // Remember the known-result outcome from the small check; the k = 12
    // timings are emitted later with the same `small_verified` flag.
    let boundary_verify_flags: Vec<bool> = BoundaryCase::ALL
        .iter()
        .map(|case| {
            let scalars: Vec<Fr> = (0..check_bases.len())
                .map(|index| case.scalar(index))
                .collect();
            naive_msm(&check_bases, &scalars)
                == best_multiexp(black_box(&scalars), black_box(&check_bases))
        })
        .collect();
    boundary_results.clear();

    let plan = active_plan();
    assert!(
        !plan.is_empty(),
        "HALO2_IPA_MSM_MAX_K selected no plan entries"
    );
    let largest_k = plan[plan.len() - 1].0;
    let boundary_k = if plan.iter().any(|(k, _)| *k == 12) {
        12
    } else {
        largest_k
    };

    for &(k, expected_size) in &plan {
        let bases = build_bases(k);
        assert_eq!(bases.len(), expected_size, "unexpected generator count");
        for distribution in Distribution::ALL {
            let scalars: Vec<Fr> = (0..expected_size)
                .map(|index| distribution.scalar(index))
                .collect();
            let result = bench_msm(k, distribution, &bases, &scalars);
            if k == largest_k {
                let negated: Vec<Fr> = scalars.iter().map(|value| -*value).collect();
                let positive = best_multiexp(black_box(&scalars), black_box(&bases));
                let negative = best_multiexp(black_box(&negated), black_box(&bases));
                if positive + negative != G1::identity() {
                    identity_verified = false;
                }
                largest_bases = bases.clone();
                largest_scalars = scalars;
            }
            msm_results.push(result);
        }

        // Boundary timing at k = 12 reuses the just-built generator set.
        if k == boundary_k {
            for (case, small_verified) in BoundaryCase::ALL
                .into_iter()
                .zip(boundary_verify_flags.iter().copied())
            {
                boundary_results.push(bench_boundary(k, case, &bases, small_verified));
            }
        }
    }

    // Smallest size, historical vector: explicit naive comparison so the
    // baseline small-scalar MSM is also known correct.
    let small_k = plan[0].0;
    let small_size = plan[0].1;
    let small_bases = build_bases(small_k);
    let small_scalars: Vec<Fr> = (0..small_size)
        .map(|index| Distribution::Small.scalar(index))
        .collect();
    let start = Instant::now();
    let naive = naive_msm(black_box(&small_bases), black_box(&small_scalars));
    let naive_ms = start.elapsed().as_secs_f64() * 1000.0;
    let msm_small = best_multiexp(black_box(&small_scalars), black_box(&small_bases));
    let small_verified = naive == msm_small;

    // Full fixture verification, separately from the isolated MSM.
    let full_verify = if skip_full_verify() {
        skipped_full_verify()
    } else {
        bench_full_verify()
    };

    let field_mul = bench_field_mul();
    let field_add = bench_field_add();
    let point_add = bench_point_add();
    let scalar_mul = bench_scalar_mul();
    let (affine_clone, fr_clone) = bench_clone(&largest_bases, &largest_scalars);

    let mut sizes = String::new();
    for (index, &(_, size)) in plan.iter().enumerate() {
        if index != 0 {
            sizes.push(',');
        }
        sizes.push_str(&size.to_string());
    }

    let mut msm_json = String::new();
    for (index, result) in msm_results.iter().enumerate() {
        if index != 0 {
            msm_json.push(',');
        }
        msm_json.push_str(&format!(
            "{{\"k\":{},\"size\":{},\"distribution\":\"{}\",\"reps\":{},\
             \"min_ms\":{:.3},\"median_ms\":{:.3},\"identity_points\":{},{}}}",
            result.k,
            result.size,
            result.distribution,
            result.timing.reps,
            result.timing.min_ms,
            result.timing.median_ms,
            result.identity_points,
            json_stats(&result.stats),
        ));
    }

    let mut boundary_json = String::new();
    let mut all_boundary_verified = boundary_verified;
    for (index, result) in boundary_results.iter().enumerate() {
        if index != 0 {
            boundary_json.push(',');
        }
        if !result.small_verified {
            all_boundary_verified = false;
        }
        boundary_json.push_str(&format!(
            "{{\"case\":\"{}\",\"k\":{},\"size\":{},\"reps\":{},\
             \"min_ms\":{:.3},\"median_ms\":{:.3},\"small_verified\":{},\
             \"result_is_identity\":{},{}}}",
            result.name,
            result.k,
            result.size,
            result.timing.reps,
            result.timing.min_ms,
            result.timing.median_ms,
            result.small_verified,
            result.result_is_identity,
            json_stats(&result.stats),
        ));
    }

    let full_verify_verified = !full_verify.skipped
        && full_verify.verified
        && full_verify.wrong_instance_rejected
        && full_verify.timing.reps == FULL_VERIFY_REPS;

    format!(
        "{{\"target\":\"{}\",\"schema\":\"{SCHEMA}\",\
         \"full_width_seed\":\"{}\",\
         \"full_width_method\":\"sha256(seed||index_be_u64||half) x2 -> 64 bytes -> Fr::from_uniform_bytes\",\
         \"final_msm_extracted\":false,\
         \"final_msm_limitation\":\"halo2 verify_proof final-MSM vectors are internal; synthetic full-width MSM + full fixture verify are reported instead\",\
         \"identity_check_caveat\":\"MSM(s)+MSM(-s)=identity is necessary but not a full equality proof\",\
         \"plan_max_k\":{},\"boundary_k\":{},\
         \"sizes\":[{sizes}],\
         \"msm\":[{msm_json}],\
         \"boundary\":[{boundary_json}],\
         \"full_verify\":{{\"fixture\":\"{}\",\"k\":{},\"proof_bytes\":{},\
         \"cold_ms\":{:.3},\"reps\":{},\"min_ms\":{:.3},\"median_ms\":{:.3},\
         \"verified\":{},\"wrong_instance_rejected\":{},\"skipped\":{}}},\
         \"field_mul\":{{\"iterations\":{FIELD_MUL_ITERATIONS},\"reps\":{},\"min_ms\":{:.3},\"median_ms\":{:.3}}},\
         \"field_add\":{{\"iterations\":{FIELD_ADD_ITERATIONS},\"reps\":{},\"min_ms\":{:.3},\"median_ms\":{:.3}}},\
         \"point_add\":{{\"iterations\":{POINT_ADD_ITERATIONS},\"reps\":{},\"min_ms\":{:.3},\"median_ms\":{:.3}}},\
         \"scalar_mul\":{{\"iterations\":{SCALAR_MUL_ITERATIONS},\"reps\":{},\"min_ms\":{:.3},\"median_ms\":{:.3}}},\
         \"clone\":{{\"affine_size\":{},\"fr_size\":{},\"reps\":{CLONE_REPS},\
         \"affine_min_ms\":{:.3},\"affine_median_ms\":{:.3},\
         \"fr_min_ms\":{:.3},\"fr_median_ms\":{:.3}}},\
         \"naive_ms\":{naive_ms:.3},\"small_msm_verified\":{small_verified},\
         \"boundary_verified\":{all_boundary_verified},\"identity_verified\":{identity_verified},\
         \"full_verify_verified\":{full_verify_verified}}}",
        target_name(),
        String::from_utf8_lossy(FULL_WIDTH_SEED),
        largest_k,
        boundary_k,
        full_verify.fixture,
        full_verify.k,
        full_verify.proof_bytes,
        full_verify.cold_ms,
        full_verify.timing.reps,
        full_verify.timing.min_ms,
        full_verify.timing.median_ms,
        full_verify.verified,
        full_verify.wrong_instance_rejected,
        full_verify.skipped,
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
    let full_verify_ok =
        output.contains("\"full_verify_verified\":true") || output.contains("\"skipped\":true");
    output.contains("\"small_msm_verified\":true")
        && output.contains("\"boundary_verified\":true")
        && output.contains("\"identity_verified\":true")
        && full_verify_ok
}

fn main() -> Result<(), std::process::ExitCode> {
    if run() {
        Ok(())
    } else {
        Err(std::process::ExitCode::FAILURE)
    }
}
