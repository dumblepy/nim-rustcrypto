//! Development benchmark for the experimental Groth16/BLS12-381 profile.
//!
//! This is **not** a production setup: the RNG seed is fixed so runs are
//! reproducible. It measures this machine only and makes no cross-device
//! claim. Output is a single JSON object on stdout.
//!
//! ```sh
//! cargo run --locked --release --no-default-features \
//!   --features groth16-bls12381-prover --example groth16_bls12381_bench -- 20
//! ```
use rust_crypto_ffi::groth16_bls12381::VK_MAX_LEN;
use rust_crypto_ffi::groth16_bls12381_prover::{
    ProverRng, field_bytes, prepare, prove, prove_prepared, release_prepared, setup, verify,
};
use rust_crypto_ffi::groth16_circuit::Circuit;
use std::time::Instant;

fn percentile(sorted: &[f64], pct: f64) -> f64 {
    if sorted.is_empty() {
        return 0.0;
    }
    let index = ((sorted.len() - 1) as f64 * pct).round() as usize;
    sorted[index]
}

fn stats(mut values: Vec<f64>) -> (f64, f64, f64) {
    values.sort_by(|a, b| a.partial_cmp(b).unwrap());
    let mean = values.iter().sum::<f64>() / values.len() as f64;
    (percentile(&values, 0.5), percentile(&values, 0.95), mean)
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let runs: usize = std::env::args()
        .nth(1)
        .map(|v| v.parse())
        .transpose()?
        .unwrap_or(20);
    if runs < 20 {
        return Err("runs must be >= 20 (smoke runs are not a benchmark)".into());
    }

    let mut circuit = Circuit::new(1, 4).map_err(|e| format!("circuit: {e}"))?;
    let values: Vec<_> = (0..4)
        .map(|i| circuit.private(i).map_err(|e| format!("circuit: {e}")))
        .collect::<Result<_, _>>()?;
    let sum = circuit
        .bounded_sum(&values, 64)
        .map_err(|e| format!("circuit: {e}"))?;
    circuit
        .equal(sum, circuit.public(0).map_err(|e| format!("circuit: {e}"))?)
        .map_err(|e| format!("circuit: {e}"))?;

    let mut setup_rng = ProverRng::from_entropy(&[0x11; 32]);
    let start = Instant::now();
    let (pk, vk) = setup(&circuit, &mut setup_rng).map_err(|e| format!("setup: {e}"))?;
    let setup_ms = start.elapsed().as_secs_f64() * 1e3;
    assert!(vk.len() <= VK_MAX_LEN);

    // Cold: checked-decode the proving key once and bind it to the circuit.
    let start = Instant::now();
    let handle = prepare(&circuit, &pk).map_err(|e| format!("prepare: {e}"))?;
    let prepare_ms = start.elapsed().as_secs_f64() * 1e3;

    let public = [field_bytes(&ark_bls12_381::Fr::from(18u64))];
    let witness = [
        field_bytes(&ark_bls12_381::Fr::from(7u64)),
        field_bytes(&ark_bls12_381::Fr::from(11u64)),
        field_bytes(&ark_bls12_381::Fr::from(0u64)),
        field_bytes(&ark_bls12_381::Fr::from(0u64)),
    ];
    let public_bytes = public.concat();
    let witness_bytes = witness.concat();

    let mut prove_times = Vec::with_capacity(runs);
    let mut verify_times = Vec::with_capacity(runs);
    let mut last_proof = Vec::new();
    // Warmup >= 2 with the prepared handle.
    for _ in 0..2 {
        last_proof = prove_prepared(
            handle,
            &public_bytes,
            &witness_bytes,
            &mut ProverRng::from_entropy(&[0x22; 32]),
        )
        .map_err(|e| format!("prove_prepared: {e}"))?;
        assert_eq!(verify(&vk, &last_proof, &public_bytes, 1), 0);
    }
    for run in 0..runs {
        let mut seed = [0x22u8; 32];
        seed[..8].copy_from_slice(&(run as u64).to_le_bytes());
        let start = Instant::now();
        last_proof = prove_prepared(
            handle,
            &public_bytes,
            &witness_bytes,
            &mut ProverRng::from_entropy(&seed),
        )
        .map_err(|e| format!("prove_prepared: {e}"))?;
        prove_times.push(start.elapsed().as_secs_f64() * 1e3);
        let start = Instant::now();
        assert_eq!(verify(&vk, &last_proof, &public_bytes, 1), 0);
        verify_times.push(start.elapsed().as_secs_f64() * 1e3);
    }
    let (prove_p50, prove_p95, prove_mean) = stats(prove_times);
    let (verify_p50, verify_p95, verify_mean) = stats(verify_times);

    // Compatibility path: re-checked-decode the caller-owned key on every call.
    // Three samples are enough to expose the fixed decode cost; this is not a
    // p50/p95 estimate for that path.
    let mut legacy_prove_times = Vec::with_capacity(3);
    for run in 0..3u64 {
        let start = Instant::now();
        let _ = prove(
            &circuit,
            &pk,
            &public_bytes,
            &witness_bytes,
            &mut ProverRng::from_entropy(&{
                let mut seed = [0x33u8; 32];
                seed[..8].copy_from_slice(&run.to_le_bytes());
                seed
            }),
        )
        .map_err(|e| format!("prove: {e}"))?;
        legacy_prove_times.push(start.elapsed().as_secs_f64() * 1e3);
    }
    let legacy_prove_mean =
        legacy_prove_times.iter().sum::<f64>() / legacy_prove_times.len() as f64;
    release_prepared(handle).map_err(|e| format!("release: {e}"))?;

    let rustc = std::process::Command::new("rustc")
        .arg("-V")
        .output()
        .ok()
        .and_then(|out| String::from_utf8(out.stdout).ok())
        .unwrap_or_else(|| "NOT MEASURED".into())
        .trim()
        .to_string();
    println!(
        "{{\"profile\":\"groth16-bls12381-rccirb1-rcg16b1\",\
\"setup\":\"development-fixed-seed-NOT-PRODUCTION\",\
\"runs\":{runs},\"warmup\":2,\
\"rustc\":\"{rustc}\",\
\"proof_bytes\":{},\"vk_bytes\":{},\"pk_bytes\":{},\
\"setup_ms\":{setup_ms},\
\"prepare_ms\":{prepare_ms},\
\"prove_prepared_ms_p50\":{prove_p50},\"prove_prepared_ms_p95\":{prove_p95},\"prove_prepared_ms_mean\":{prove_mean},\
\"prove_with_key_bytes_ms_mean_3runs\":{legacy_prove_mean},\
\"verify_ms_p50\":{verify_p50},\"verify_ms_p95\":{verify_p95},\"verify_ms_mean\":{verify_mean},\
\"icp_instructions\":\"NOT MEASURED\",\"mobile\":\"NOT MEASURED\",\
\"security_note\":\"experimental; no independent audit; not a production approval\"}}",
        last_proof.len(),
        vk.len(),
        pk.len()
    );
    Ok(())
}
