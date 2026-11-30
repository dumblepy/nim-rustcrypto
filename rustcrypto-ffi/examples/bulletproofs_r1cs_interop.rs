//! Cross-language fixture generator and benchmark for the Bulletproofs R1CS
//! profile.
//!
//! Usage:
//! * `fixture DIR`  writes the composite circuit/statement/proof plus a
//!   range128 circuit/statement and inspect metadata.
//! * `verify DIR FILE` verifies the composite proof stored in `FILE`.
//! * `bench` prints deterministic CSV columns; timing columns are measured.

mod support {
    pub mod bulletproofs_fixture;
}
use rust_crypto_ffi::bulletproofs_r1cs::*;
use std::{env, fs, path::Path, time::Instant};
use support::bulletproofs_fixture::*;

const CONTEXT: &[u8] = b"nim-rustcrypto/interop/v1";
const BENCH_ITERATIONS: u32 = 10;

fn bp<T>(result: Result<T, Error>) -> Result<T, Box<dyn std::error::Error>> {
    result.map_err(|error| format!("bulletproofs-r1cs: {error:?}").into())
}

fn write_fixture(
    dir: &Path,
    prefix: &str,
    fixture: &Fixture,
    circuit: &CircuitDefinition,
    proof: &[u8],
) -> Result<(), Box<dyn std::error::Error>> {
    fs::write(dir.join(format!("{prefix}circuit.bin")), &fixture.circuit)?;
    fs::write(dir.join(format!("{prefix}public.bin")), &fixture.public)?;
    fs::write(dir.join(format!("{prefix}witness.bin")), &fixture.witness)?;
    fs::write(dir.join(format!("{prefix}context.bin")), CONTEXT)?;
    fs::write(dir.join(format!("{prefix}native.bin")), proof)?;
    fs::write(
        dir.join(format!("{prefix}inspect.bin")),
        circuit.inspect().to_bytes(),
    )?;
    Ok(())
}

fn fixture_command(dir: &Path) -> Result<(), Box<dyn std::error::Error>> {
    fs::create_dir_all(dir)?;

    let composite = composite();
    let composite_circuit = bp(CircuitDefinition::from_bytes(&composite.circuit))?;
    let composite_proof = bp(composite_circuit.prove(
        PublicInputs(&composite.public),
        Witness(&composite.witness),
        CONTEXT,
    ))?;

    // The Nim test keeps the unprefixed names for the composite statement.
    write_fixture(dir, "", &composite, &composite_circuit, &composite_proof)?;

    let range = ranged(128);
    let range_circuit = bp(CircuitDefinition::from_bytes(&range.circuit))?;
    let range_proof = bp(range_circuit.prove(
        PublicInputs(&range.public),
        Witness(&range.witness),
        CONTEXT,
    ))?;
    // Nim-side names requested for the standalone range128 statement.
    fs::write(dir.join("range128.bin"), &range.circuit)?;
    fs::write(dir.join("range128-public.bin"), &range.public)?;
    fs::write(dir.join("range128-witness.bin"), &range.witness)?;
    fs::write(dir.join("range128-context.bin"), CONTEXT)?;
    fs::write(dir.join("range128-native.bin"), &range_proof)?;
    fs::write(
        dir.join("range128-inspect.bin"),
        range_circuit.inspect().to_bytes(),
    )?;

    println!(
        "composite: constraints={} linear={} multiply={} gates={} padded={} proof_len={}",
        composite_circuit.constraints(),
        composite_circuit.linear_constraints(),
        composite_circuit.multiply_constraints(),
        composite_circuit.multiplication_gates(),
        composite_circuit.padded_gates(),
        composite_circuit.proof_len()
    );
    println!(
        "range128: constraints={} gates={} padded={} proof_len={}",
        range_circuit.constraints(),
        range_circuit.multiplication_gates(),
        range_circuit.padded_gates(),
        range_circuit.proof_len()
    );
    Ok(())
}

fn verify_command(dir: &Path, proof_name: &str) -> Result<(), Box<dyn std::error::Error>> {
    let circuit = bp(CircuitDefinition::from_bytes(&fs::read(
        dir.join("circuit.bin"),
    )?))?;
    let public = fs::read(dir.join("public.bin"))?;
    let context = fs::read(dir.join("context.bin"))?;
    let proof = fs::read(dir.join(proof_name))?;
    let started = Instant::now();
    let valid = bp(circuit.verify(PublicInputs(&public), &context, Proof(&proof)))?;
    let elapsed = started.elapsed().as_secs_f64() * 1000.;
    if !valid {
        return Err(format!("proof {proof_name} did not verify").into());
    }
    println!("verifier_ms={elapsed:.3}");
    Ok(())
}

fn bench_command() -> Result<(), Box<dyn std::error::Error>> {
    println!(
        "case,constraints,linear,multiply,actual_gates,padded_gates,proof_body_bytes,commitment_bytes,public_input_bytes,payload_bytes,generator_bytes,circuit_bytes,prover_ms,verifier_ms"
    );
    let cases: [(&str, Fixture); 8] = [
        ("range32", ranged(32)),
        ("range64", ranged(64)),
        ("range128", ranged(128)),
        ("sum32", bounded_sum(32)),
        ("sum64", bounded_sum(64)),
        ("sum128", bounded_sum(128)),
        ("composite", composite()),
        ("multiplication", multiplication()),
    ];
    for (name, fixture) in cases {
        let circuit = bp(CircuitDefinition::from_bytes(&fixture.circuit))?;
        let inspect = circuit.inspect();
        let mut prover_total = 0.;
        let mut verifier_total = 0.;
        for iteration in 0..=BENCH_ITERATIONS {
            let started = Instant::now();
            let proof = bp(circuit.prove(
                PublicInputs(&fixture.public),
                Witness(&fixture.witness),
                CONTEXT,
            ))?;
            let prover_ms = started.elapsed().as_secs_f64() * 1000.;
            let started = Instant::now();
            let valid = bp(circuit.verify(PublicInputs(&fixture.public), CONTEXT, Proof(&proof)))?;
            let verifier_ms = started.elapsed().as_secs_f64() * 1000.;
            if !valid {
                return Err(format!("{name}: proof did not verify").into());
            }
            if iteration != 0 {
                prover_total += prover_ms;
                verifier_total += verifier_ms;
            }
        }
        let payload_bytes = fixture.public.len() + inspect.proof_len as usize;
        println!(
            "{name},{},{},{},{},{},{},{},{},{},{},{},{:.3},{:.3}",
            inspect.constraints,
            inspect.linear_constraints,
            inspect.multiply_constraints,
            inspect.actual_gates,
            inspect.padded_gates,
            inspect.proof_body_len,
            inspect.committed as usize * 32,
            fixture.public.len(),
            payload_bytes,
            inspect.generator_bytes,
            inspect.circuit_bytes,
            prover_total / f64::from(BENCH_ITERATIONS),
            verifier_total / f64::from(BENCH_ITERATIONS)
        );
    }
    Ok(())
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let args: Vec<_> = env::args().collect();
    match args.get(1).map(String::as_str) {
        Some("fixture") if args.len() == 3 => fixture_command(Path::new(&args[2]))?,
        Some("verify") if args.len() == 4 => verify_command(Path::new(&args[2]), &args[3])?,
        Some("bench") if args.len() == 2 => bench_command()?,
        _ => return Err("usage: fixture DIR | verify DIR FILE | bench".into()),
    }
    Ok(())
}
