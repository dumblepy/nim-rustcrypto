//! FRI parameter sweep for the P0 preimage AIR.
//!
//! `cargo run --release --features plonky3-legacy --example plonky3_param_sweep`
//!
//! The registered profile always uses the first row. Other rows are
//! experiments only and are not accepted by the fixed verifier.

use std::time::Instant;

use p3_uni_stark::{prove, verify};
use rust_crypto_ffi::plonky3::air::{Poseidon2PreimageAir, preimage_trace};
use rust_crypto_ffi::plonky3::codec;
use rust_crypto_ffi::plonky3::config::{FriSettings, config_with_seed_and_fri};
use rust_crypto_ffi::plonky3::fixtures::preimage_fixture;
use rust_crypto_ffi::plonky3::legacy_codec;
use rust_crypto_ffi::plonky3::profile::*;
use rust_crypto_ffi::plonky3::security::proven_security_bits_with;

fn main() {
    let (witness_bytes, public_bytes) = preimage_fixture();
    let witness_values = codec::decode_field_bytes(&witness_bytes, RATE).expect("witness");
    let mut witness = [witness_values[0]; RATE];
    witness.copy_from_slice(&witness_values);
    let public = legacy_codec::decode_public(registry_spec(), &public_bytes).expect("public");
    let trace = preimage_trace(&witness, PADDED_TRACE_ROWS);

    println!(
        "log_blowup,queries,batch_pow,query_pow,ood_pow,proven_bits,proof_bytes,prove_ms,verify_ms,ok"
    );
    let cases = [
        FriSettings {
            log_blowup: 5,
            num_queries: 48,
            batch_pow_bits: 16,
            query_pow_bits: 16,
            ood_pow_bits: 16,
        },
        FriSettings {
            log_blowup: 5,
            num_queries: 54,
            batch_pow_bits: 16,
            query_pow_bits: 16,
            ood_pow_bits: 16,
        },
        FriSettings {
            log_blowup: 5,
            num_queries: 40,
            batch_pow_bits: 16,
            query_pow_bits: 16,
            ood_pow_bits: 16,
        },
        FriSettings {
            log_blowup: 6,
            num_queries: 40,
            batch_pow_bits: 16,
            query_pow_bits: 16,
            ood_pow_bits: 16,
        },
        FriSettings {
            log_blowup: 4,
            num_queries: 48,
            batch_pow_bits: 16,
            query_pow_bits: 16,
            ood_pow_bits: 16,
        },
    ];
    for (i, settings) in cases.into_iter().enumerate() {
        let cfg = config_with_seed_and_fri(500 + i as u64, settings);
        let start = Instant::now();
        let proof = prove(&cfg, &Poseidon2PreimageAir, trace.clone(), &public).expect("prove");
        let prove_ms = start.elapsed().as_secs_f64() * 1000.0;
        let start = Instant::now();
        let ok = verify(&cfg, &Poseidon2PreimageAir, &proof, &public).is_ok();
        let verify_ms = start.elapsed().as_secs_f64() * 1000.0;
        let bytes = bincode::serialize(&proof).expect("serialize").len();
        let bits = proven_security_bits_with(HASH_COLS, settings);
        println!(
            "{},{},{},{},{},{},{},{:.1},{:.1},{}",
            settings.log_blowup,
            settings.num_queries,
            settings.batch_pow_bits,
            settings.query_pow_bits,
            settings.ood_pow_bits,
            bits,
            bytes,
            prove_ms,
            verify_ms,
            ok
        );
    }
}

fn registry_spec() -> rust_crypto_ffi::plonky3::registry::AirSpec {
    rust_crypto_ffi::plonky3::registry::PREIMAGE_SPEC
}
