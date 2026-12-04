//! Native benchmark for the fixed Plonky3 profile.
//!
//! Run with:
//! `cargo run --release --manifest-path examples/plonky3-legacy-air/Cargo.toml --example plonky3_bench`
//!
//! Prover randomness is a fixed seed so repeated runs are comparable. These
//! numbers are native x86_64 release measurements.

#[cfg(not(feature = "verify-only"))]
mod run {
    use std::time::Instant;

    use plonky3_legacy_air::fixtures::all_fixtures;
    use plonky3_legacy_air::profile::PROFILE_REVISION;
    use plonky3_legacy_air::registry::{prove_with_seed, verify_proof};

    fn percentile(values: &mut [u128], pct: usize) -> u128 {
        values.sort_unstable();
        let index = (values.len() * pct).div_ceil(100).saturating_sub(1);
        values[index.min(values.len() - 1)]
    }

    fn peak_rss_kib() -> u64 {
        std::fs::read_to_string("/proc/self/status")
            .ok()
            .and_then(|text| {
                text.lines()
                    .find(|line| line.starts_with("VmHWM:"))
                    .and_then(|line| line.split_whitespace().nth(1)?.parse().ok())
            })
            .unwrap_or(0)
    }

    pub fn main() {
        println!(
            "case,air_id,proof_bytes,prove_samples,prove_ms_median,prove_ms_p95,verify_samples,verify_ms_median,verify_ms_p95,peak_rss_kib,verify_ok"
        );
        let mut global_rss = 0;
        for (name, air_id, witness, public) in all_fixtures() {
            let mut prove = Vec::new();
            let mut proof = Vec::new();
            for i in 0..5u64 {
                let start = Instant::now();
                proof = prove_with_seed(air_id, PROFILE_REVISION, &witness, &public, 1000 + i)
                    .expect("prove");
                prove.push(start.elapsed().as_micros());
            }
            let mut verify = Vec::new();
            for _ in 0..10 {
                let start = Instant::now();
                verify_proof(air_id, PROFILE_REVISION, &proof, &public).expect("verify");
                verify.push(start.elapsed().as_micros());
            }
            let rss = peak_rss_kib();
            global_rss = global_rss.max(rss);
            println!(
                "{},{},{},{},{:.3},{:.3},{},{:.3},{:.3},{},true",
                name,
                air_id,
                proof.len(),
                prove.len(),
                percentile(&mut prove, 50) as f64 / 1000.0,
                percentile(&mut prove, 95) as f64 / 1000.0,
                verify.len(),
                percentile(&mut verify, 50) as f64 / 1000.0,
                percentile(&mut verify, 95) as f64 / 1000.0,
                rss,
            );
        }
        println!("peak_rss_kib_all={global_rss}");
    }
}

#[cfg(feature = "verify-only")]
fn main() {
    eprintln!("plonky3_bench requires a prover build");
}

#[cfg(not(feature = "verify-only"))]
fn main() {
    run::main();
}
