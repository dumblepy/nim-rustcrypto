//! Native prove/verify benchmark for the external application AIRs.
//!
//! This prints CSV to stdout. It is a measurement tool, not a pass/fail gate.
//! The prover uses the OS CSPRNG for every repetition; the expected public
//! values and witness are the deterministic fixtures. Warm-up and repetition
//! counts follow the branch rule (warm-up >= 2, repetitions >= 20).
//!
//! `P3_BENCH_WARMUP` and `P3_BENCH_REPS` override the defaults; the defaults are
//! `2` warm-up runs and `20` measured repetitions. `P3_BENCH_WARMUP=0` is
//! allowed, repetitions are clamped to at least one.
//!
//! The `statement` column maps the AIR to the migration statement:
//! - `cubic` -> cubic `y = x^3 + x + 5`
//! - `deposit_v2` -> range u128 (limb/range + commitment/receipt)
//! - `spend` -> Merkle32 membership + 2-in/2-out value conservation
//! - `spend_v2` -> revision-2 layout of the same composite statement
//! - `deposit` -> revision-1 commitment/receipt fixture
//!
//! Usage:
//!   cargo run --locked --release --example bench
//!   P3_BENCH_REPS=30 P3_BENCH_WARMUP=3 cargo run --locked --release --example bench

use std::time::{Duration, Instant};

use plonky3_external_air::{cubic, deposit, deposit_v2, spend, spend_v2};
#[cfg(not(feature = "verify-only"))]
use rust_crypto_ffi::plonky3::application::ProverAir;
use rust_crypto_ffi::plonky3::application::{self, ApprovedAir};
use rust_crypto_ffi::plonky3::config::Val;
use rust_crypto_ffi::plonky3::descriptor::APPLICATION_HEADER_BYTES;

const DEFAULT_WARMUP: usize = 2;
const DEFAULT_REPETITIONS: usize = 20;

struct Timing {
    samples: Vec<Duration>,
}

impl Timing {
    fn new(repetitions: usize) -> Self {
        Self {
            samples: Vec::with_capacity(repetitions),
        }
    }

    fn record(&mut self, elapsed: Duration) {
        self.samples.push(elapsed);
    }

    fn percentile(&self, fraction: f64) -> f64 {
        let mut sorted = self.samples.clone();
        sorted.sort();
        let index = ((sorted.len() as f64 * fraction).ceil() as usize)
            .saturating_sub(1)
            .min(sorted.len() - 1);
        sorted[index].as_secs_f64() * 1_000.0
    }

    /// Nearest-rank p50. This is the `median_ms` column of the CSV.
    fn median_ms(&self) -> f64 {
        self.percentile(0.5)
    }

    fn min_ms(&self) -> f64 {
        self.samples.iter().min().unwrap().as_secs_f64() * 1_000.0
    }

    fn max_ms(&self) -> f64 {
        self.samples.iter().max().unwrap().as_secs_f64() * 1_000.0
    }
}

fn env_usize(name: &str, default: usize) -> usize {
    std::env::var(name)
        .ok()
        .and_then(|value| value.parse().ok())
        .unwrap_or(default)
}

fn measure<F: FnMut()>(warmup: usize, repetitions: usize, mut run: F) -> Timing {
    let mut timing = Timing::new(repetitions);
    for _ in 0..warmup {
        run();
    }
    for _ in 0..repetitions {
        let start = Instant::now();
        run();
        timing.record(start.elapsed());
    }
    timing
}

fn report_header() {
    println!(
        "air,statement,proof_bytes,public_bytes,operation,min_ms,median_ms,p95_ms,max_ms,samples,warmup"
    );
}

/// Print descriptor metadata to stderr so the CSV stays a clean measurement
/// table while the report can cite rows/limits from the pinned descriptor.
fn describe<A: ApprovedAir>(air: &str) {
    let descriptor = A::descriptor();
    let shape = &descriptor.shape;
    eprintln!(
        "descriptor {air}: air_id={} air_revision={} rows={} width={} public_count={} max_constraint_degree={} constraint_count_bound={} quotient_chunks={}",
        descriptor.air_id,
        descriptor.air_revision,
        shape.trace_rows,
        shape.trace_width,
        shape.public_count,
        shape.max_constraint_degree,
        shape.constraint_count_bound,
        shape.quotient_chunks,
    );
}

fn report(
    air: &str,
    statement: &str,
    proof_bytes: usize,
    public_bytes: usize,
    prove: &Timing,
    verify: &Timing,
    warmup: usize,
) {
    for (operation, timing) in [("prove", prove), ("verify", verify)] {
        println!(
            "{air},{statement},{proof_bytes},{public_bytes},{operation},{:.3},{:.3},{:.3},{:.3},{},{}",
            timing.min_ms(),
            timing.median_ms(),
            timing.percentile(0.95),
            timing.max_ms(),
            timing.samples.len(),
            warmup,
        );
    }
}

/// Prove and verify one registered AIR with the public
/// `application::prove` / `application::verify` API.
#[cfg(not(feature = "verify-only"))]
fn bench_air<A: ProverAir>(
    air: &str,
    statement: &str,
    witness: &[u8],
    public: &[Val],
    warmup: usize,
    repetitions: usize,
) {
    let expected = application::encode_public_values::<A>(public).expect("encode public values");
    // Validate every proof outside the prove timer. A measured proof that does
    // not verify is a hard failure, not a timing sample.
    let mut last_proof = Vec::new();
    for _ in 0..warmup {
        let proof = application::prove::<A>(witness, &expected).expect("prove warm-up");
        application::verify::<A>(&proof, &expected).expect("verify warm-up proof");
        last_proof = proof;
    }
    let mut prove = Timing::new(repetitions);
    for _ in 0..repetitions {
        let start = Instant::now();
        let proof = application::prove::<A>(witness, &expected).expect("prove");
        prove.record(start.elapsed());
        application::verify::<A>(&proof, &expected).expect("verify measured proof");
        last_proof = proof;
    }
    let proof = last_proof;
    let verify = measure(warmup, repetitions, || {
        application::verify::<A>(&proof, &expected).expect("verify");
    });
    report(
        air,
        statement,
        proof.len(),
        expected.len(),
        &prove,
        &verify,
        warmup,
    );
}

#[cfg(not(feature = "verify-only"))]
fn main_impl() {
    let warmup = env_usize("P3_BENCH_WARMUP", DEFAULT_WARMUP);
    let repetitions = env_usize("P3_BENCH_REPS", DEFAULT_REPETITIONS).max(1);
    eprintln!("measurement: warmup={warmup} repetitions={repetitions}");

    report_header();

    // cubic y = x^3 + x + 5 (Goldilocks base field, AIR id 5 / rev 1).
    {
        let (witness, public) = cubic::fixture();
        describe::<cubic::Cubic>("cubic");
        bench_air::<cubic::Cubic>(
            "cubic",
            "cubic_y_eq_x3_plus_x_plus_5",
            &witness,
            &public,
            warmup,
            repetitions,
        );
    }

    // Revision-1 commitment/receipt fixture.
    {
        let (witness, public) = deposit::fixture();
        describe::<deposit::DepositLike>("deposit");
        bench_air::<deposit::DepositLike>(
            "deposit",
            "commitment_receipt_v1",
            &witness,
            &public,
            warmup,
            repetitions,
        );
    }

    // Merkle32 membership + 2-in/2-out value conservation composite.
    {
        let (witness, expected) = spend::fixture();
        let public = spend::Spend::descriptor()
            .decode_public_body(&expected[APPLICATION_HEADER_BYTES..])
            .expect("spend public body");
        describe::<spend::Spend>("spend");
        bench_air::<spend::Spend>(
            "spend",
            "merkle32_membership_2in2out_composite",
            &witness,
            &public,
            warmup,
            repetitions,
        );
    }

    // Revision-2 layout of the same range u128 deposit statement.
    {
        let (witness, public) = deposit::fixture();
        describe::<deposit_v2::DepositV2>("deposit_v2");
        bench_air::<deposit_v2::DepositV2>(
            "deposit_v2",
            "range_u128",
            &witness,
            &public,
            warmup,
            repetitions,
        );
    }

    // Revision-2 layout of the same 2-in/2-out composite statement.
    {
        let (witness, expected_v1) = spend::fixture();
        let public = spend::Spend::descriptor()
            .decode_public_body(&expected_v1[APPLICATION_HEADER_BYTES..])
            .expect("v1 public spend");
        describe::<spend_v2::SpendV2>("spend_v2");
        bench_air::<spend_v2::SpendV2>(
            "spend_v2",
            "merkle32_membership_2in2out_composite_v2",
            &witness,
            &public,
            warmup,
            repetitions,
        );
    }
}

#[cfg(not(feature = "verify-only"))]
fn main() {
    main_impl();
}

// A verify-only build has no prover, so the example is a no-op there. Cargo
// still type-checks example targets on `cargo test`.
#[cfg(feature = "verify-only")]
fn main() {
    eprintln!("skipping benchmark: verify-only build has no prover");
}
