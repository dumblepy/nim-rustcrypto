//! Native prove/verify benchmark for the external application AIRs.
//!
//! This prints CSV to stdout. It is a measurement tool, not a pass/fail gate.
//! The prover uses the OS CSPRNG for every repetition; the expected public
//! values and witness are the deterministic fixtures. Warm-up and repetition
//! counts follow the branch rule (warm-up >= 2, repetitions >= 10).
//!
//! Usage: cargo run --release --manifest-path examples/plonky3-external-air/Cargo.toml --example bench

use std::time::{Duration, Instant};

use plonky3_external_air::{deposit, deposit_v2, spend, spend_v2};
use rust_crypto_ffi::plonky3::application::{self, ApprovedAir};
use rust_crypto_ffi::plonky3::descriptor::APPLICATION_HEADER_BYTES;

const WARMUP: usize = 2;
const REPETITIONS: usize = 10;

struct Timing {
    samples: Vec<Duration>,
}

impl Timing {
    fn new() -> Self {
        Self {
            samples: Vec::with_capacity(REPETITIONS),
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

fn measure<F: FnMut()>(mut run: F) -> Timing {
    let mut timing = Timing::new();
    for _ in 0..WARMUP {
        run();
    }
    for _ in 0..REPETITIONS {
        let start = Instant::now();
        run();
        timing.record(start.elapsed());
    }
    timing
}

fn report(air: &str, proof_bytes: usize, public_bytes: usize, prove: &Timing, verify: &Timing) {
    println!(
        "air,proof_bytes,public_bytes,operation,min_ms,median_ms,p95_ms,max_ms,samples"
    );
    for (operation, timing) in [("prove", prove), ("verify", verify)] {
        println!(
            "{air},{proof_bytes},{public_bytes},{operation},{:.3},{:.3},{:.3},{:.3},{}",
            timing.min_ms(),
            timing.median_ms(),
            timing.percentile(0.95),
            timing.max_ms(),
            timing.samples.len(),
        );
    }
}

#[cfg(not(feature = "verify-only"))]
fn main_impl() {
    {
        let (witness, public) = deposit::fixture();
        let expected =
            application::encode_public_values::<deposit::DepositLike>(&public).expect("public");
        let mut last_proof = Vec::new();
        let prove = measure(|| {
            last_proof = application::prove::<deposit::DepositLike>(&witness, &expected)
                .expect("prove deposit");
        });
        let proof = last_proof.clone();
        application::verify::<deposit::DepositLike>(&proof, &expected).expect("verify deposit");
        let verify = measure(|| {
            application::verify::<deposit::DepositLike>(&proof, &expected).expect("verify deposit");
        });
        report("deposit", proof.len(), expected.len(), &prove, &verify);
    }
    {
        let (witness, expected) = spend::fixture();
        let mut last_proof = Vec::new();
        let prove = measure(|| {
            last_proof =
                application::prove::<spend::Spend>(&witness, &expected).expect("prove spend");
        });
        let proof = last_proof.clone();
        application::verify::<spend::Spend>(&proof, &expected).expect("verify spend");
        let verify = measure(|| {
            application::verify::<spend::Spend>(&proof, &expected).expect("verify spend");
        });
        report("spend", proof.len(), expected.len(), &prove, &verify);
    }
    {
        let (witness, public) = deposit::fixture();
        let expected = application::encode_public_values::<deposit_v2::DepositV2>(&public)
            .expect("public deposit v2");
        let mut last_proof = Vec::new();
        let prove = measure(|| {
            last_proof = application::prove::<deposit_v2::DepositV2>(&witness, &expected)
                .expect("prove deposit v2");
        });
        let proof = last_proof.clone();
        application::verify::<deposit_v2::DepositV2>(&proof, &expected).expect("verify deposit v2");
        let verify = measure(|| {
            application::verify::<deposit_v2::DepositV2>(&proof, &expected)
                .expect("verify deposit v2");
        });
        report("deposit_v2", proof.len(), expected.len(), &prove, &verify);
    }
    {
        let (witness, expected_v1) = spend::fixture();
        let public = spend::Spend::descriptor()
            .decode_public_body(&expected_v1[APPLICATION_HEADER_BYTES..])
            .expect("v1 public spend");
        let expected = application::encode_public_values::<spend_v2::SpendV2>(&public)
            .expect("public spend v2");
        let mut last_proof = Vec::new();
        let prove = measure(|| {
            last_proof = application::prove::<spend_v2::SpendV2>(&witness, &expected)
                .expect("prove spend v2");
        });
        let proof = last_proof.clone();
        application::verify::<spend_v2::SpendV2>(&proof, &expected).expect("verify spend v2");
        let verify = measure(|| {
            application::verify::<spend_v2::SpendV2>(&proof, &expected)
                .expect("verify spend v2");
        });
        report("spend_v2", proof.len(), expected.len(), &prove, &verify);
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
