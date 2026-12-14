//! Native prove/verify benchmark for the P1 Goldilocks `SpendU128Prf` AIR.
//!
//! R04 measurement harness for the single-AIR two-path Merkle32 + u128
//! 2-in/2-out composite with two field-native PRFs in
//! `src/spend_u128_prf.rs`. It uses only the example fixture and the public
//! `application` API; it does not change library code or the AIR.
//!
//! Output is one machine-readable JSON object per line (`kind":"result"`) plus
//! a short human-readable summary on stderr. Proving uses the OS CSPRNG for
//! every repetition; only the witness and public statement are deterministic.
//!
//! Environment:
//! - `WARMUP` (default 1, clamped to at least 1)
//! - `RUNS` (default 3, clamped to at least 1)
//!
//! These defaults are a quick R04 reference run. R11 owns the formal
//! `>= 20 samples`, `warmup >= 2` p95 measurement; three samples are not a
//! performance claim.
//!
//! Usage:
//!   cargo run --locked --release --example bench_spend_u128_prf
//!   RUNS=5 WARMUP=2 cargo run --locked --release --example bench_spend_u128_prf
//!
//! Debug builds are not benchmark evidence; use `--release`.

#[cfg(not(feature = "verify-only"))]
mod run {
    use std::process::Command;
    use std::time::{Duration, Instant};

    use p3_air::get_symbolic_constraints;
    use p3_air::symbolic::AirLayout;
    use plonky3_external_air::spend_u128_prf::{
        self, PUBLIC_COUNT, SpendU128Prf, TRACE_ROWS, TRACE_WIDTH, WITNESS_BYTES,
    };
    use rust_crypto_ffi::plonky3::application::{self, ApprovedAir};
    use rust_crypto_ffi::plonky3::config::Val;
    use rust_crypto_ffi::plonky3::descriptor::APPLICATION_HEADER_BYTES;

    const DEFAULT_WARMUP: usize = 1;
    const DEFAULT_RUNS: usize = 3;

    struct Stats {
        p50_ms: f64,
        p95_ms: f64,
        mean_ms: f64,
    }

    impl Stats {
        fn summarize(samples: &[Duration]) -> Self {
            assert!(!samples.is_empty());
            let mut sorted = samples.to_vec();
            sorted.sort_unstable();
            let mean_ms = sorted
                .iter()
                .fold(Duration::ZERO, |acc, value| acc + *value)
                .as_secs_f64()
                * 1_000.0
                / sorted.len() as f64;
            Self {
                p50_ms: percentile_ms(&sorted, 0.50),
                p95_ms: percentile_ms(&sorted, 0.95),
                mean_ms,
            }
        }
    }

    fn percentile_ms(sorted: &[Duration], fraction: f64) -> f64 {
        let rank = ((sorted.len() as f64 * fraction).ceil() as usize)
            .saturating_sub(1)
            .min(sorted.len() - 1);
        sorted[rank].as_secs_f64() * 1_000.0
    }

    fn env_usize(name: &str, default: usize) -> usize {
        std::env::var(name)
            .ok()
            .and_then(|value| value.trim().parse().ok())
            .unwrap_or(default)
    }

    fn command_output(program: &str, args: &[&str]) -> String {
        Command::new(program)
            .args(args)
            .output()
            .ok()
            .filter(|output| output.status.success())
            .map(|output| String::from_utf8_lossy(&output.stdout).trim().to_string())
            .filter(|value| !value.is_empty())
            .unwrap_or_else(|| "unknown".to_string())
    }

    fn json_escape(value: &str) -> String {
        let mut out = String::with_capacity(value.len());
        for character in value.chars() {
            match character {
                '\\' => out.push_str("\\\\"),
                '"' => out.push_str("\\\""),
                '\n' => out.push_str("\\n"),
                '\r' => out.push_str("\\r"),
                '\t' => out.push_str("\\t"),
                c if c.is_control() => out.push_str(&format!("\\u{:04x}", c as u32)),
                c => out.push(c),
            }
        }
        out
    }

    fn symbolic_constraint_count() -> usize {
        let air = SpendU128Prf::air();
        let layout = AirLayout::from_air(&air);
        get_symbolic_constraints::<Val, _>(&air, layout).len()
    }

    /// Linux `/proc/self/status` `VmHWM` (process peak RSS, not a prepared /
    /// prover budget). Returns `null` on non-Linux hosts.
    fn peak_rss_kib() -> Option<u64> {
        let status = std::fs::read_to_string("/proc/self/status").ok()?;
        for line in status.lines() {
            if let Some(rest) = line.strip_prefix("VmHWM:") {
                return rest.trim().trim_end_matches("kB").trim().parse().ok();
            }
        }
        None
    }

    pub(crate) fn bench() {
        let warmup = env_usize("WARMUP", DEFAULT_WARMUP).max(1);
        let runs = env_usize("RUNS", DEFAULT_RUNS).max(1);

        let commit = command_output("git", &["rev-parse", "HEAD"]);
        let toolchain = command_output("rustc", &["--version"]);
        let host = command_output("uname", &["-a"]);
        let date = command_output("date", &["-u", "+%Y-%m-%dT%H:%M:%SZ"]);

        let (witness, expected) = spend_u128_prf::fixture();
        application::validate_public::<SpendU128Prf>(&expected).expect("canonical public envelope");
        let descriptor = SpendU128Prf::descriptor();
        let constraint_count = symbolic_constraint_count();
        let constraint_bound = descriptor.shape.constraint_count_bound as usize;

        eprintln!(
            "P1 SpendU128Prf: rows={TRACE_ROWS} width={TRACE_WIDTH} public={PUBLIC_COUNT} \
             witness={WITNESS_BYTES} constraints={constraint_count} bound={constraint_bound}"
        );
        eprintln!(
            "P1 SpendU128Prf: warmup={warmup} runs={runs} (only --release measurements are evidence; \
             R11 owns the >=20 sample p95)"
        );

        let mut last_proof = Vec::new();
        for _ in 0..warmup {
            let proof =
                application::prove::<SpendU128Prf>(&witness, &expected).expect("prove warm-up");
            application::verify::<SpendU128Prf>(&proof, &expected).expect("verify warm-up proof");
            last_proof = proof;
        }

        let mut prove_samples = Vec::with_capacity(runs);
        let mut all_samples_verified = true;
        for _ in 0..runs {
            let start = Instant::now();
            let proof = application::prove::<SpendU128Prf>(&witness, &expected).expect("prove");
            prove_samples.push(start.elapsed());
            if application::verify::<SpendU128Prf>(&proof, &expected).is_err() {
                all_samples_verified = false;
            }
            last_proof = proof;
        }
        assert!(
            all_samples_verified,
            "a measured SpendU128Prf proof did not verify"
        );

        let mut verify_samples = Vec::with_capacity(runs);
        for _ in 0..runs {
            let start = Instant::now();
            application::verify::<SpendU128Prf>(&last_proof, &expected).expect("verify");
            verify_samples.push(start.elapsed());
        }

        let mut tampered = last_proof.clone();
        if let Some(last) = tampered.last_mut() {
            *last ^= 1;
        }
        let invalid_start = Instant::now();
        let invalid_rejected = application::verify::<SpendU128Prf>(&tampered, &expected).is_err();
        let invalid_verify_ms = invalid_start.elapsed().as_secs_f64() * 1_000.0;
        assert!(invalid_rejected, "tampered SpendU128Prf proof was accepted");

        let prove = Stats::summarize(&prove_samples);
        let verify = Stats::summarize(&verify_samples);
        let rss = match peak_rss_kib() {
            Some(value) => value.to_string(),
            None => "null".to_string(),
        };

        println!(
            "{{\"kind\":\"result\",\"composite\":\"P1\",\"air\":\"SpendU128Prf\",\"air_id\":{},\"air_revision\":{},\"commit\":\"{}\",\"toolchain\":\"{}\",\"host\":\"{}\",\"date\":\"{}\",\"warmup\":{},\"runs\":{},\"proof_bytes\":{},\"public_bytes\":{},\"public_values\":{},\"witness_bytes\":{},\"constraint_count\":{},\"constraint_count_source\":\"p3_air_symbolic_base_constraints\",\"constraint_count_bound\":{},\"trace_rows\":{},\"trace_width\":{},\"prove\":{{\"p50_ms\":{:.3},\"p95_ms\":{:.3},\"mean_ms\":{:.3}}},\"verify\":{{\"p50_ms\":{:.3},\"p95_ms\":{:.3},\"mean_ms\":{:.3}}},\"all_samples_verified\":{},\"invalid_proof_rejected\":{},\"invalid_verify_ms\":{:.3},\"peak_rss_kib\":{}}}",
            descriptor.air_id,
            descriptor.air_revision,
            json_escape(&commit),
            json_escape(&toolchain),
            json_escape(&host),
            json_escape(&date),
            warmup,
            runs,
            last_proof.len(),
            expected.len(),
            PUBLIC_COUNT,
            WITNESS_BYTES,
            constraint_count,
            constraint_bound,
            TRACE_ROWS,
            TRACE_WIDTH,
            prove.p50_ms,
            prove.p95_ms,
            prove.mean_ms,
            verify.p50_ms,
            verify.p95_ms,
            verify.mean_ms,
            all_samples_verified,
            invalid_rejected,
            invalid_verify_ms,
            rss,
        );

        eprintln!(
            "P1 SpendU128Prf: proof={} B public={} B ({} header + {} body) prove p50/p95/mean={:.3}/{:.3}/{:.3} ms verify p50/p95/mean={:.3}/{:.3}/{:.3} ms invalid_reject={:.3} ms",
            last_proof.len(),
            expected.len(),
            APPLICATION_HEADER_BYTES,
            expected.len() - APPLICATION_HEADER_BYTES,
            prove.p50_ms,
            prove.p95_ms,
            prove.mean_ms,
            verify.p50_ms,
            verify.p95_ms,
            verify.mean_ms,
            invalid_verify_ms,
        );
    }
}

#[cfg(not(feature = "verify-only"))]
fn main() {
    run::bench();
}

#[cfg(feature = "verify-only")]
fn main() {
    eprintln!("skipping benchmark: verify-only build has no prover");
}
