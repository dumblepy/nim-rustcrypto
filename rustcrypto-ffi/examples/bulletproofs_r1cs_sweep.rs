//! Capacity sweep for the Bulletproofs R1CS profile.
//!
//! Usage:
//! `cargo run --release --features bulletproofs-r1cs-poc --example bulletproofs_r1cs_sweep -- [max-log2]`
//!
//! `max-log2` defaults to 11 so CI stays fast. Passing a larger value (up to
//! 16) opts in to the correspondingly slower 2^k circuits. The CSV layout is
//! stable; timing and peak-RSS columns are measurements.

mod support {
    pub mod bulletproofs_fixture;
}
use rust_crypto_ffi::bulletproofs_r1cs::*;
use std::{env, fs, time::Instant};
use support::bulletproofs_fixture::*;

const CONTEXT: &[u8] = b"bulletproofs-r1cs/sweep/v2";
const FIRST_LOG2: u32 = 11;
const MAX_LOG2: u32 = 16;

fn bp<T>(result: Result<T, Error>) -> Result<T, Box<dyn std::error::Error>> {
    result.map_err(|error| format!("bulletproofs-r1cs: {error:?}").into())
}

fn peak_rss_kb() -> u64 {
    fs::read_to_string("/proc/self/status")
        .ok()
        .and_then(|status| {
            status
                .lines()
                .find(|line| line.starts_with("VmHWM:"))
                .and_then(|line| line.split_whitespace().nth(1))
                .and_then(|value| value.parse().ok())
        })
        .unwrap_or(0)
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let max_log2 = match env::args().nth(1) {
        Some(raw) => raw.parse::<u32>()?,
        None => FIRST_LOG2,
    };
    if max_log2 > MAX_LOG2 {
        return Err(format!("max-log2 must be at most {MAX_LOG2}").into());
    }
    let first = FIRST_LOG2.min(max_log2);

    println!(
        "log2_gates,gates,constraints,linear,multiply,actual_gates,padded_gates,circuit_bytes,proof_body_bytes,proof_bytes,commitment_bytes,generator_bytes,build_ms,parse_ms,generator_ms,prove_ms,verify_ms,peak_rss_kb"
    );

    for log2 in first..=max_log2 {
        let gates = 1usize << log2;

        let started = Instant::now();
        let fixture = synthetic_gates(gates);
        let build_ms = started.elapsed().as_secs_f64() * 1000.;

        let started = Instant::now();
        let circuit = bp(CircuitDefinition::from_bytes(&fixture.circuit))?;
        let parse_ms = started.elapsed().as_secs_f64() * 1000.;

        let started = Instant::now();
        let _generators = bulletproofs::BulletproofGens::new(circuit.padded_gates(), 1);
        let generator_ms = started.elapsed().as_secs_f64() * 1000.;

        let started = Instant::now();
        let proof = bp(circuit.prove(
            PublicInputs(&fixture.public),
            Witness(&fixture.witness),
            CONTEXT,
        ))?;
        let prove_ms = started.elapsed().as_secs_f64() * 1000.;

        let started = Instant::now();
        let valid = bp(circuit.verify(PublicInputs(&fixture.public), CONTEXT, Proof(&proof)))?;
        let verify_ms = started.elapsed().as_secs_f64() * 1000.;
        if !valid {
            return Err(format!("2^{log2}: proof did not verify").into());
        }

        let inspect = circuit.inspect();
        println!(
            "{log2},{gates},{},{},{},{},{},{},{},{},{},{},{build_ms:.3},{parse_ms:.3},{generator_ms:.3},{prove_ms:.3},{verify_ms:.3},{}",
            inspect.constraints,
            inspect.linear_constraints,
            inspect.multiply_constraints,
            inspect.actual_gates,
            inspect.padded_gates,
            inspect.circuit_bytes,
            inspect.proof_body_len,
            inspect.proof_len,
            inspect.committed as usize * 32,
            inspect.generator_bytes,
            peak_rss_kb()
        );
    }
    Ok(())
}
