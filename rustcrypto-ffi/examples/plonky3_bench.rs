//! Native benchmark for the fixed Plonky3 profile.
//!
//! Run with:
//! `cargo run --release --features plonky3 --example plonky3_bench`
//!
//! Prover randomness is a fixed seed so repeated runs are comparable. These
//! numbers are native x86_64 release measurements, not ICP instructions.

use std::time::Instant;

use rust_crypto_ffi::plonky3::fixtures::all_fixtures;
use rust_crypto_ffi::plonky3::profile::PROFILE_REVISION;
use rust_crypto_ffi::plonky3::registry::{prove_with_seed, verify_proof};

fn median(values: &mut [u128]) -> u128 {
    values.sort_unstable();
    values[values.len() / 2]
}

fn main() {
    println!("case,air_id,proof_bytes,prove_ms_median,verify_ms_median,verify_ok");
    for (name, air_id, witness, public) in all_fixtures() {
        let mut prove = Vec::new();
        let mut proof = Vec::new();
        for i in 0..3u64 {
            let start = Instant::now();
            proof = prove_with_seed(air_id, PROFILE_REVISION, &witness, &public, 1000 + i)
                .expect("prove");
            prove.push(start.elapsed().as_micros());
        }
        let mut verify = Vec::new();
        for _ in 0..5 {
            let start = Instant::now();
            verify_proof(air_id, PROFILE_REVISION, &proof, &public).expect("verify");
            verify.push(start.elapsed().as_micros());
        }
        println!(
            "{},{},{},{:.3},{:.3},true",
            name,
            air_id,
            proof.len(),
            median(&mut prove) as f64 / 1000.0,
            median(&mut verify) as f64 / 1000.0,
        );
    }
}
