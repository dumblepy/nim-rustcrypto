//! Native prove/verify benchmark for the P2 Pasta `TwoPathU128Circuit`.
//!
//! This is an H5-style measurement harness for the external Zakura circuit in
//! `src/two_path_u128.rs`: two Merkle32 memberships, one shared public root,
//! u128 amounts and 2-in/2-out value conservation. It reuses the public
//! `ApprovedCircuit`, `prepare_external`, `prove_external`, `registry::verify`
//! and codec APIs. It does not change library code or the circuit.
//!
//! Output is one machine-readable JSON object per line (`kind":"result"`) plus
//! a short human-readable summary on stderr. Proving uses the OS CSPRNG for
//! every repetition; only the witness and public instances are deterministic.
//!
//! Environment:
//! - `WARMUP` (default 2, clamped to at least 2)
//! - `RUNS` (default 20, clamped to at least 1)
//!
//! Usage:
//!   cargo run --locked --release --example bench_two_path_u128
//!   RUNS=30 WARMUP=3 cargo run --locked --release --example bench_two_path_u128
//!
//! Debug builds are not benchmark evidence; use `--release`.

use std::process::Command;
use std::time::{Duration, Instant};

use halo2_proofs::arithmetic::Field;
use halo2_proofs::dev::CircuitGates;
use halo2_proofs::pasta::Fp;
use rust_crypto_ffi::zakura::circuits::merkle_root;
use rust_crypto_ffi::zakura::codec::encode_field;
use rust_crypto_ffi::zakura::external::{
    ApprovedCircuit, encode_external_instances, prepare_external, prove_external,
};
use rust_crypto_ffi::zakura::registry;
use zakura_external_circuit::two_path_u128::{
    LIMBS, MERKLE_DEPTH, MIN_K, TwoPathU128Circuit, WITNESS_LEN, decode_two_path_u128, fp_from_u128,
};

const K: u32 = MIN_K;
const DEFAULT_WARMUP: usize = 2;
const DEFAULT_RUNS: usize = 20;

struct Statement {
    leaves: [Fp; 2],
    siblings: [[Fp; MERKLE_DEPTH]; 2],
    directions: [[Fp; MERKLE_DEPTH]; 2],
    amounts: [u128; 4],
    fee: u128,
    carries: [[u8; LIMBS]; 2],
    root: Fp,
    total_in: u128,
    total_out: u128,
}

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

fn limb(value: u128, index: usize) -> u128 {
    (value >> (16 * index)) & 0xffff
}

fn sum_carries(a: u128, b: u128) -> [u8; LIMBS] {
    let mut carry = 0u128;
    let mut out = [0u8; LIMBS];
    for (index, byte) in out.iter_mut().enumerate() {
        let total = limb(a, index) + limb(b, index) + carry;
        *byte = (total >> 16) as u8;
        carry = total >> 16;
    }
    out
}

fn sum3_carries(a: u128, b: u128, c: u128) -> [u8; LIMBS] {
    let mut carry = 0u128;
    let mut out = [0u8; LIMBS];
    for (index, byte) in out.iter_mut().enumerate() {
        let total = limb(a, index) + limb(b, index) + limb(c, index) + carry;
        *byte = (total >> 16) as u8;
        carry = total >> 16;
    }
    out
}

/// Deterministic honest statement (mirrors the public test fixture).
fn honest_statement() -> Statement {
    let leaf0 = Fp::from(11);
    let leaf1 = Fp::from(22);

    let mut siblings = [[Fp::ZERO; MERKLE_DEPTH]; 2];
    // The two leaves are siblings at level 0; levels 1..32 are shared.
    siblings[0][0] = leaf1;
    siblings[1][0] = leaf0;
    for level in 1..MERKLE_DEPTH {
        let sibling = Fp::from(1000 + level as u64);
        siblings[0][level] = sibling;
        siblings[1][level] = sibling;
    }

    let mut bool_directions = [[false; MERKLE_DEPTH]; 2];
    bool_directions[0][0] = false;
    bool_directions[1][0] = true;
    for level in 1..MERKLE_DEPTH {
        let direction = level % 2 == 0;
        bool_directions[0][level] = direction;
        bool_directions[1][level] = direction;
    }

    let root0 = merkle_root(leaf0, &siblings[0], &bool_directions[0]);
    let root1 = merkle_root(leaf1, &siblings[1], &bool_directions[1]);
    assert_eq!(root0, root1, "honest statement must share one root");

    let mut directions = [[Fp::ZERO; MERKLE_DEPTH]; 2];
    for path in 0..2 {
        for level in 0..MERKLE_DEPTH {
            directions[path][level] = if bool_directions[path][level] {
                Fp::ONE
            } else {
                Fp::ZERO
            };
        }
    }

    let amounts = [1_000u128, 2_500, 1_200, 1_800];
    let fee = 500u128;
    let total_in = amounts[0] + amounts[1];
    let total_out = amounts[2] + amounts[3];
    assert_eq!(total_in, total_out + fee);

    Statement {
        leaves: [leaf0, leaf1],
        siblings,
        directions,
        amounts,
        fee,
        carries: [
            sum_carries(amounts[0], amounts[1]),
            sum3_carries(amounts[2], amounts[3], fee),
        ],
        root: root0,
        total_in,
        total_out,
    }
}

fn encode_witness(statement: &Statement) -> Vec<u8> {
    let mut witness = Vec::with_capacity(WITNESS_LEN);
    for path in 0..2 {
        witness.extend_from_slice(&encode_field(statement.leaves[path]));
        for level in 0..MERKLE_DEPTH {
            witness.extend_from_slice(&encode_field(statement.siblings[path][level]));
        }
        for level in 0..MERKLE_DEPTH {
            witness.push(u8::from(statement.directions[path][level] == Fp::ONE));
        }
    }
    for amount in statement.amounts {
        witness.extend_from_slice(&amount.to_le_bytes());
    }
    for carry in statement.carries[0] {
        witness.push(carry);
    }
    for carry in statement.carries[1] {
        witness.push(carry);
    }
    assert_eq!(witness.len(), WITNESS_LEN);
    witness
}

fn instances(statement: &Statement) -> Vec<u8> {
    encode_external_instances::<TwoPathU128Circuit>(
        K,
        &[vec![
            statement.root,
            fp_from_u128(statement.total_in),
            fp_from_u128(statement.total_out),
            fp_from_u128(statement.fee),
        ]],
    )
    .expect("encode instances")
}

/// `CircuitGates` exposes the configured custom constraint polynomials. That is
/// the closest public halo2 cost view without reading private constraint-system
/// fields; the gate count is reported alongside it.
fn constraint_metadata() -> (usize, usize) {
    let text = CircuitGates::collect::<Fp, TwoPathU128Circuit>().to_string();
    let parse = |prefix: &str| {
        text.lines()
            .find_map(|line| line.strip_prefix(prefix))
            .and_then(|value| value.trim().parse::<usize>().ok())
            .unwrap_or(0)
    };
    (
        parse("Total custom constraint polynomials: "),
        parse("Total gates: "),
    )
}

fn main() {
    let warmup = env_usize("WARMUP", DEFAULT_WARMUP).max(2);
    let runs = env_usize("RUNS", DEFAULT_RUNS).max(1);

    let commit = command_output("git", &["rev-parse", "HEAD"]);
    let toolchain = command_output("rustc", &["--version"]);
    let host = command_output("uname", &["-a"]);
    let date = command_output("date", &["-u", "+%Y-%m-%dT%H:%M:%SZ"]);

    let statement = honest_statement();
    let witness = encode_witness(&statement);
    let instances_blob = instances(&statement);
    assert!(
        decode_two_path_u128(&witness).is_ok(),
        "honest witness must decode"
    );

    let (constraint_count, gate_count) = constraint_metadata();
    let profile = TwoPathU128Circuit::PROFILE;
    eprintln!(
        "P2 TwoPathU128: k={K} public={} witness={} custom_constraints={constraint_count} gates={gate_count} profile={:?}",
        profile.total_instance_values(),
        WITNESS_LEN,
        profile.name,
    );
    eprintln!(
        "P2 TwoPathU128: warmup={warmup} runs={runs} (only --release measurements are evidence)"
    );

    let handle = prepare_external::<TwoPathU128Circuit>(K).expect("prepare external circuit");

    // Warm up. Every warm-up proof must verify before measurement starts.
    let mut last_proof = Vec::new();
    for _ in 0..warmup {
        let proof = prove_external::<TwoPathU128Circuit>(handle, &witness, &instances_blob)
            .expect("prove warm-up");
        assert!(
            registry::verify(handle, &proof, &instances_blob).expect("verify warm-up"),
            "warm-up proof must verify"
        );
        last_proof = proof;
    }

    let mut prove_samples = Vec::with_capacity(runs);
    let mut all_samples_verified = true;
    for _ in 0..runs {
        let start = Instant::now();
        let proof =
            prove_external::<TwoPathU128Circuit>(handle, &witness, &instances_blob).expect("prove");
        prove_samples.push(start.elapsed());
        match registry::verify(handle, &proof, &instances_blob) {
            Ok(true) => {}
            _ => all_samples_verified = false,
        }
        last_proof = proof;
    }
    assert!(
        all_samples_verified,
        "a measured TwoPathU128 proof did not verify"
    );

    // Measure verification on a known-valid proof outside the prove timer.
    let mut verify_samples = Vec::with_capacity(runs);
    for _ in 0..runs {
        let start = Instant::now();
        assert!(
            registry::verify(handle, &last_proof, &instances_blob).expect("verify"),
            "known-valid proof must verify"
        );
        verify_samples.push(start.elapsed());
    }

    // Optional negative path: tamper the final proof byte and require rejection.
    let mut tampered = last_proof.clone();
    if let Some(last) = tampered.last_mut() {
        *last ^= 1;
    }
    let invalid_start = Instant::now();
    let invalid_rejected = matches!(
        registry::verify(handle, &tampered, &instances_blob),
        Ok(false) | Err(_)
    );
    let invalid_verify_ms = invalid_start.elapsed().as_secs_f64() * 1_000.0;
    assert!(invalid_rejected, "tampered TwoPathU128 proof was accepted");

    let prove = Stats::summarize(&prove_samples);
    let verify = Stats::summarize(&verify_samples);

    println!(
        "{{\"kind\":\"result\",\"composite\":\"P2\",\"circuit\":\"TwoPathU128Circuit\",\"circuit_id\":{},\"commit\":\"{}\",\"toolchain\":\"{}\",\"host\":\"{}\",\"date\":\"{}\",\"warmup\":{},\"runs\":{},\"k\":{},\"proof_bytes\":{},\"public_bytes\":{},\"public_values\":{},\"witness_bytes\":{},\"constraint_count\":{},\"constraint_count_source\":\"halo2_CircuitGates_custom_constraint_polynomials\",\"gate_count\":{},\"prove\":{{\"p50_ms\":{:.3},\"p95_ms\":{:.3},\"mean_ms\":{:.3}}},\"verify\":{{\"p50_ms\":{:.3},\"p95_ms\":{:.3},\"mean_ms\":{:.3}}},\"all_samples_verified\":{},\"invalid_proof_rejected\":{},\"invalid_verify_ms\":{:.3}}}",
        profile.circuit_id,
        json_escape(&commit),
        json_escape(&toolchain),
        json_escape(&host),
        json_escape(&date),
        warmup,
        runs,
        K,
        last_proof.len(),
        instances_blob.len(),
        profile.total_instance_values(),
        WITNESS_LEN,
        constraint_count,
        gate_count,
        prove.p50_ms,
        prove.p95_ms,
        prove.mean_ms,
        verify.p50_ms,
        verify.p95_ms,
        verify.mean_ms,
        all_samples_verified,
        invalid_rejected,
        invalid_verify_ms,
    );

    eprintln!(
        "P2 TwoPathU128: proof={} B public={} B prove p50/p95/mean={:.3}/{:.3}/{:.3} ms verify p50/p95/mean={:.3}/{:.3}/{:.3} ms invalid_reject={:.3} ms",
        last_proof.len(),
        instances_blob.len(),
        prove.p50_ms,
        prove.p95_ms,
        prove.mean_ms,
        verify.p50_ms,
        verify.p95_ms,
        verify.mean_ms,
        invalid_verify_ms,
    );
}
