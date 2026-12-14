//! WASI verify-only smoke for the P2 external circuits.
//!
//! The binary never links a proving key: it is built with the
//! `zakura-verify-only` core feature, prepares only the verifying key, and
//! checks that `prove_external` fails closed.  A proof and instances envelope
//! produced by the native fixture generator or the Node/Worker prover are read
//! from the filesystem (WASI preopen) and verified in-process.
//!
//! Two external circuits are supported:
//!
//! - `0x2_0003` (`TwoPathU128PrfCircuit`, k=14): the default for backwards
//!   compatibility with the original two-argument invocation.
//! - `0x2_0004` (`PrfCircuit`, k=8): selected with `--circuit 0x2_0004`.
//!
//! Usage:
//!
//! ```text
//! zakura-external-prf-wasi [--circuit 0x2_0003|0x2_0004] <proof.bin> <instances.bin>
//! ```
//!
//! `--circuit=0x2_0004`, `prf-unit` and `two-path-u128-prf` aliases are also
//! accepted.  Exit code 0 means every expected result matched.  Results are
//! printed as one `key=value` line per observation so the harness can assert
//! exact values without a JSON dependency.

use std::process::ExitCode;

use rust_crypto_ffi::zakura::ZakuraError;
use rust_crypto_ffi::zakura::external::{ApprovedCircuit, prepare_external, prove_external};
use rust_crypto_ffi::zakura::profile::FIELD_LEN;
use rust_crypto_ffi::zakura::registry::{self, DigestKind};
use zakura_external_circuit::prf::PrfCircuit;
use zakura_external_circuit::two_path_u128_prf::TwoPathU128PrfCircuit;

/// Canonical `RCZKURIN` envelope header: magic (8) + header (20) + column
/// count (4) + one column length (4).
const INSTANCE_ENVELOPE_HEADER_BYTES: usize = 8 + 20 + 4 + 4;

/// Expected shape of one supported fixture.
struct Expectations {
    circuit_id: u32,
    k: u32,
    witness_len: usize,
    instance_values: usize,
    proof_bytes: usize,
}

/// `0x2_0003` composite: k=14, witness 2,320 B, 6 public values, proof 7,744 B.
const TWO_PATH_U128_PRF: Expectations = Expectations {
    circuit_id: 0x2_0003,
    k: 14,
    witness_len: 2_320,
    instance_values: 6,
    proof_bytes: 7_744,
};

/// `0x2_0004` single PRF: k=8, witness 96 B, 1 public value, proof 2,848 B.
const PRF_UNIT: Expectations = Expectations {
    circuit_id: 0x2_0004,
    k: 8,
    witness_len: 96,
    instance_values: 1,
    proof_bytes: 2_848,
};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum CircuitChoice {
    TwoPathU128Prf,
    PrfUnit,
}

fn usage() {
    eprintln!(
        "usage: zakura-external-prf-wasi [--circuit 0x2_0003|0x2_0004] \
         <proof.bin> <instances.bin>"
    );
}

fn parse_circuit(value: &str) -> Option<CircuitChoice> {
    match value.trim().to_ascii_lowercase().as_str() {
        "0x2_0003" | "0x20003" | "composite" | "two-path-u128-prf" => {
            Some(CircuitChoice::TwoPathU128Prf)
        }
        "0x2_0004" | "0x20004" | "prf-unit" => Some(CircuitChoice::PrfUnit),
        _ => None,
    }
}

fn parse_args(args: Vec<String>) -> Result<(CircuitChoice, String, String), ()> {
    let mut circuit = CircuitChoice::TwoPathU128Prf;
    let mut positional = Vec::with_capacity(2);
    let mut iter = args.into_iter();

    while let Some(arg) = iter.next() {
        if let Some(value) = arg.strip_prefix("--circuit=") {
            circuit = parse_circuit(value).ok_or(())?;
        } else if arg == "--circuit" {
            let value = iter.next().ok_or(())?;
            circuit = parse_circuit(&value).ok_or(())?;
        } else if arg == "--help" || arg == "-h" {
            usage();
            return Err(());
        } else if arg.starts_with('-') {
            usage();
            return Err(());
        } else {
            positional.push(arg);
        }
    }

    if positional.len() != 2 {
        usage();
        return Err(());
    }
    let instances_path = positional.pop().ok_or(())?;
    let proof_path = positional.pop().ok_or(())?;
    Ok((circuit, proof_path, instances_path))
}

fn main() -> ExitCode {
    let (choice, proof_path, instances_path) = match parse_args(std::env::args().skip(1).collect())
    {
        Ok(parsed) => parsed,
        Err(()) => return ExitCode::from(2),
    };
    let proof = match std::fs::read(&proof_path) {
        Ok(proof) => proof,
        Err(error) => {
            eprintln!("cannot read proof: {error}");
            return ExitCode::from(2);
        }
    };
    let instances = match std::fs::read(&instances_path) {
        Ok(instances) => instances,
        Err(error) => {
            eprintln!("cannot read instances: {error}");
            return ExitCode::from(2);
        }
    };

    let failures = match choice {
        CircuitChoice::TwoPathU128Prf => {
            run::<TwoPathU128PrfCircuit>(TWO_PATH_U128_PRF, &proof, &instances)
        }
        CircuitChoice::PrfUnit => run::<PrfCircuit>(PRF_UNIT, &proof, &instances),
    };

    println!("failures={failures}");
    if failures == 0 {
        println!("wasi_verify_only=PASS");
        ExitCode::SUCCESS
    } else {
        ExitCode::FAILURE
    }
}

/// Runs the verify-only matrix for one approved external circuit.
///
/// The proof and instances are checked against the pinned circuit profile and
/// exact fixture sizes before any verification so that passing a fixture for
/// the other circuit is reported as a fixture failure.
fn run<C: ApprovedCircuit>(expected: Expectations, proof: &[u8], instances: &[u8]) -> usize
where
    C::Config: Send,
{
    let profile = C::PROFILE;
    let expected_instances = INSTANCE_ENVELOPE_HEADER_BYTES + FIELD_LEN * expected.instance_values;

    println!("circuit_id={}", profile.circuit_id);
    println!("circuit_name={}", profile.name);
    println!("circuit_version={}", profile.circuit_version);
    println!("k={}", expected.k);
    println!("witness_bytes={}", profile.witness_len);
    println!("public_values={}", profile.total_instance_values());
    println!("public_bytes={}", instances.len());
    println!("proof_bytes={}", proof.len());

    let mut failures = 0usize;
    let fixture_ok = profile.circuit_id == expected.circuit_id
        && profile.circuit_version == 1
        && profile.validate_binding(expected.k).is_ok()
        && profile.witness_len == expected.witness_len
        && profile.total_instance_values() == expected.instance_values
        && instances.len() == expected_instances
        && proof.len() == expected.proof_bytes;
    if fixture_ok {
        println!("fixture=ok");
    } else {
        println!("fixture=FAIL");
        failures += 1;
    }

    let handle = match prepare_external::<C>(expected.k) {
        Ok(handle) => handle,
        Err(error) => {
            eprintln!("prepare failed: {error:?}");
            return failures + 1;
        }
    };
    println!("prepare=ok");
    println!(
        "prove_capability={}",
        match prove_external::<C>(handle, &[], instances) {
            Err(ZakuraError::UnsupportedCapability) => "unsupported".to_string(),
            other => format!("unexpected:{other:?}"),
        }
    );

    match registry::verify(handle, proof, instances) {
        Ok(true) => println!("honest=verify"),
        other => {
            println!("honest=FAIL:{other:?}");
            failures += 1;
        }
    }

    let vk_digest = match registry::digest_for_handle(handle, DigestKind::VerifyingKey) {
        Ok(digest) => digest,
        Err(error) => {
            eprintln!("vk digest failed: {error:?}");
            return failures + 1;
        }
    };
    println!("vk_digest_len={}", vk_digest.len());
    match registry::verify_pinned(handle, &vk_digest, proof, instances) {
        Ok(true) => println!("pinned=verify"),
        other => {
            println!("pinned=FAIL:{other:?}");
            failures += 1;
        }
    }
    let mut wrong_digest = vk_digest;
    wrong_digest[0] ^= 1;
    match registry::verify_pinned(handle, wrong_digest.as_slice(), proof, instances) {
        Err(ZakuraError::VerifyingKeyMismatch) => println!("wrong_vk=reject"),
        other => {
            println!("wrong_vk=FAIL:{other:?}");
            failures += 1;
        }
    }

    let mut tampered = proof.to_vec();
    let middle = tampered.len() / 2;
    tampered[middle] ^= 1;
    match registry::verify(handle, &tampered, instances) {
        Ok(false) | Err(_) => println!("tampered_proof=reject"),
        other => {
            println!("tampered_proof=FAIL:{other:?}");
            failures += 1;
        }
    }

    let mut wrong_public = instances.to_vec();
    let last = wrong_public.len() - 1;
    wrong_public[last] ^= 1;
    match registry::verify(handle, proof, &wrong_public) {
        Ok(false) => println!("wrong_public=reject"),
        other => {
            println!("wrong_public=FAIL:{other:?}");
            failures += 1;
        }
    }

    let mut truncated = instances.to_vec();
    truncated.truncate(truncated.len() - 1);
    match registry::verify(handle, proof, &truncated) {
        Err(_) => println!("truncated_public=reject"),
        other => {
            println!("truncated_public=FAIL:{other:?}");
            failures += 1;
        }
    }

    match registry::release(handle) {
        Ok(()) => println!("release=ok"),
        Err(error) => {
            println!("release=FAIL:{error:?}");
            failures += 1;
        }
    }

    failures
}
