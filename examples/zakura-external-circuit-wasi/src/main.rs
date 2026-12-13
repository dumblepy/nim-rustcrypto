//! WASI verify-only smoke for the P2 `TwoPathU128PrfCircuit`.
//!
//! The binary never links a proving key: it is built with the
//! `zakura-verify-only` core feature, prepares only the verifying key, and
//! checks that `prove_external` fails closed.  A proof and instances envelope
//! produced by the Node/Worker prover are read from the filesystem (WASI
//! preopen) and verified in-process.
//!
//! Usage:
//!
//! ```text
//! zakura-external-prf-wasi <proof.bin> <instances.bin>
//! ```
//!
//! Exit code 0 means every expected result matched.  Results are printed as
//! one `key=value` line per observation so the harness can assert exact
//! values without a JSON dependency.

use std::process::ExitCode;

use rust_crypto_ffi::zakura::ZakuraError;
use rust_crypto_ffi::zakura::external::{ApprovedCircuit, prepare_external, prove_external};
use rust_crypto_ffi::zakura::registry::{self, DigestKind};
use zakura_external_circuit::two_path_u128_prf::{MIN_K, TwoPathU128PrfCircuit, WITNESS_LEN};

fn main() -> ExitCode {
    let mut args = std::env::args().skip(1);
    let (Some(proof_path), Some(instances_path)) = (args.next(), args.next()) else {
        eprintln!("usage: zakura-external-prf-wasi <proof.bin> <instances.bin>");
        return ExitCode::from(2);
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

    let profile = TwoPathU128PrfCircuit::PROFILE;
    println!("circuit_id={}", profile.circuit_id);
    println!("circuit_version={}", profile.circuit_version);
    println!("k={MIN_K}");
    println!("witness_bytes={WITNESS_LEN}");
    println!("public_bytes={}", instances.len());
    println!("proof_bytes={}", proof.len());

    let handle = match prepare_external::<TwoPathU128PrfCircuit>(MIN_K) {
        Ok(handle) => handle,
        Err(error) => {
            eprintln!("prepare failed: {error:?}");
            return ExitCode::from(1);
        }
    };
    println!("prepare=ok");
    println!(
        "prove_capability={}",
        match prove_external::<TwoPathU128PrfCircuit>(handle, &[], &instances) {
            Err(ZakuraError::UnsupportedCapability) => "unsupported".to_string(),
            other => format!("unexpected:{other:?}"),
        }
    );

    let mut failures = 0usize;
    match registry::verify(handle, &proof, &instances) {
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
            return ExitCode::from(1);
        }
    };
    println!("vk_digest_len={}", vk_digest.len());
    match registry::verify_pinned(handle, &vk_digest, &proof, &instances) {
        Ok(true) => println!("pinned=verify"),
        other => {
            println!("pinned=FAIL:{other:?}");
            failures += 1;
        }
    }
    let mut wrong_digest = vk_digest;
    wrong_digest[0] ^= 1;
    match registry::verify_pinned(handle, wrong_digest.as_slice(), &proof, &instances) {
        Err(ZakuraError::VerifyingKeyMismatch) => println!("wrong_vk=reject"),
        other => {
            println!("wrong_vk=FAIL:{other:?}");
            failures += 1;
        }
    }

    let mut tampered = proof.clone();
    let middle = tampered.len() / 2;
    tampered[middle] ^= 1;
    match registry::verify(handle, &tampered, &instances) {
        Ok(false) | Err(_) => println!("tampered_proof=reject"),
        other => {
            println!("tampered_proof=FAIL:{other:?}");
            failures += 1;
        }
    }

    let mut wrong_public = instances.clone();
    let last = wrong_public.len() - 1;
    wrong_public[last] ^= 1;
    match registry::verify(handle, &proof, &wrong_public) {
        Ok(false) => println!("wrong_public=reject"),
        other => {
            println!("wrong_public=FAIL:{other:?}");
            failures += 1;
        }
    }

    let mut truncated = instances;
    truncated.truncate(truncated.len() - 1);
    match registry::verify(handle, &proof, &truncated) {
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
    println!("failures={failures}");
    if failures == 0 {
        println!("wasi_verify_only=PASS");
        ExitCode::SUCCESS
    } else {
        ExitCode::FAILURE
    }
}
