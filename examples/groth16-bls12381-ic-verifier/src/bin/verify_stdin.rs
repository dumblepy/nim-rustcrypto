//! WASI stdin verifier for the experimental Groth16/BLS12-381 profile.
//!
//! Input is two hex lines:
//!
//! ```text
//! <276-byte RCG16B2P proof>
//! <ordered canonical 32-byte big-endian Fr public inputs>
//! ```
//!
//! The verifying key is the same build-time pinned
//! `GROTH16_BLS12381_APPROVED_VK` envelope used by the ICP canister. This
//! binary is intentionally verify-only: it links no setup, keygen or prover
//! root.
//!
//! Exit code 0 means the pinned key accepted the proof. Any other status is
//! printed to stderr and the process exits 1.
use groth16_bls12381_ic_verifier::{
    FR_LEN, MAX_ADAPTER_PUBLIC_INPUTS, PROOF_LEN, RUSTCRYPTO_OK, codec_version, profile_id,
    verify_pinned,
};
use std::io::{self, Read};

fn decode_hex(text: &str) -> Result<Vec<u8>, String> {
    let text = text.trim();
    if !text.len().is_multiple_of(2) {
        return Err("hex string has an odd length".into());
    }
    text.as_bytes()
        .chunks_exact(2)
        .map(|pair| {
            let pair = std::str::from_utf8(pair).map_err(|_| "hex is not UTF-8")?;
            u8::from_str_radix(pair, 16).map_err(|_| format!("invalid hex pair: {pair}"))
        })
        .collect()
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let mut text = String::new();
    io::stdin().take(2_000_000).read_to_string(&mut text)?;
    let lines: Vec<&str> = text
        .lines()
        .filter(|line| !line.trim().is_empty())
        .collect();
    if lines.len() != 2 {
        return Err("expected exactly two lines: proof hex, public-inputs hex".into());
    }
    let proof = decode_hex(lines[0])?;
    let inputs = decode_hex(lines[1])?;
    if proof.len() != PROOF_LEN {
        return Err(format!("proof must be {PROOF_LEN} bytes, got {}", proof.len()).into());
    }
    if !inputs.len().is_multiple_of(FR_LEN) {
        return Err("public inputs must be a multiple of 32 bytes".into());
    }
    let count = inputs.len() / FR_LEN;
    if count > MAX_ADAPTER_PUBLIC_INPUTS {
        return Err(format!(
            "public input count {count} exceeds adapter cap {MAX_ADAPTER_PUBLIC_INPUTS}"
        )
        .into());
    }
    let status = verify_pinned(&proof, &inputs);
    if status != RUSTCRYPTO_OK {
        eprintln!(
            "verification failed: status={status} profile={} codec={}",
            profile_id(),
            codec_version()
        );
        std::process::exit(1);
    }
    println!("verified");
    Ok(())
}
