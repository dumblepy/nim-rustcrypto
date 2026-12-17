//! Native/WASI container performance measurement for the three Pasta/IPA
//! migration statements.  Deterministic synthetic witnesses are constructed in
//! memory; proofs are produced with the normal CSPRNG and every sample is
//! verified before being recorded.
//!
//! Usage: cargo run --locked --release --example bench -- [--label native|wasi]
//!        [--runs 20] [--warmup 2]

use std::time::Instant;

use halo2_proofs::pasta::Fp;
use plonk_bn254_migration::add::AddCircuit;
use plonk_bn254_migration::mul_add::MulAddCircuit;
use plonk_bn254_migration::u128_conservation::U128ConservationCircuit;
use rust_crypto_ffi::zakura::codec::encode_field;
use rust_crypto_ffi::zakura::external::{
    ApprovedCircuit, encode_external_instances, prepare_external, prove_external,
};
use rust_crypto_ffi::zakura::registry::{self, DigestKind};

fn percentile(sorted: &[f64], p: f64) -> f64 {
    if sorted.is_empty() {
        return 0.0;
    }
    let rank = ((p / 100.0) * (sorted.len() as f64 - 1.0)).round() as usize;
    sorted[rank.min(sorted.len() - 1)]
}

fn measure<C: ApprovedCircuit>(
    label: &str,
    target: &str,
    runs: usize,
    warmup: usize,
    k: u32,
    witness: &[u8],
    columns: &[Vec<Fp>],
) where
    C::Config: Send,
{
    let instances = encode_external_instances::<C>(k, columns).expect("encode instances");
    let handle = prepare_external::<C>(k).expect("prepare");
    let vk_digest = registry::digest_for_handle(handle, DigestKind::VerifyingKey)
        .expect("vk digest");
    let params_digest =
        registry::digest_for_handle(handle, DigestKind::Params).expect("params digest");

    let mut prove_times = Vec::with_capacity(runs);
    let mut verify_times = Vec::with_capacity(runs);
    let mut proof_bytes = 0usize;

    for _ in 0..warmup.saturating_add(runs) {
        let start = Instant::now();
        let proof = prove_external::<C>(handle, witness, &instances).expect("prove");
        let prove_ms = start.elapsed().as_secs_f64() * 1000.0;
        let start = Instant::now();
        let ok = registry::verify(handle, &proof, &instances).expect("verify");
        let verify_ms = start.elapsed().as_secs_f64() * 1000.0;
        assert!(ok, "{label}: honest proof must verify");
        proof_bytes = proof.len();
        if prove_times.len() < runs {
            prove_times.push(prove_ms);
            verify_times.push(verify_ms);
        }
    }
    registry::release(handle).expect("release");
    prove_times.sort_by(|a, b| a.total_cmp(b));
    verify_times.sort_by(|a, b| a.total_cmp(b));
    let p50 = |values: &[f64]| percentile(values, 50.0);
    let p95 = |values: &[f64]| percentile(values, 95.0);
    println!(
        "{{\"target\":\"{target}\",\"circuit\":\"{label}\",\"circuit_id\":{}, \
         \"k\":{k},\"runs\":{runs},\"warmup\":{warmup}, \
         \"prove_ms_p50\":{:.3},\"prove_ms_p95\":{:.3}, \
         \"verify_ms_p50\":{:.3},\"verify_ms_p95\":{:.3}, \
         \"proof_bytes\":{proof_bytes},\"instances_bytes\":{}, \
         \"vk_digest\":\"{}\",\"params_digest\":\"{}\"}}",
        C::PROFILE.circuit_id,
        p50(&prove_times),
        p95(&prove_times),
        p50(&verify_times),
        p95(&verify_times),
        instances.len(),
        hex(&vk_digest),
        hex(&params_digest),
    );
}

fn hex(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        out.push_str(&format!("{byte:02x}"));
    }
    out
}

fn field_pair(a: u64, b: u64) -> Vec<u8> {
    let mut out = encode_field(Fp::from(a)).to_vec();
    out.extend_from_slice(&encode_field(Fp::from(b)));
    out
}

fn u128_le(values: [u128; 4]) -> Vec<u8> {
    let mut out = Vec::with_capacity(64);
    for value in values {
        out.extend_from_slice(&value.to_le_bytes());
    }
    out
}

fn main() {
    let mut target = "native".to_string();
    let mut runs = 20usize;
    let mut warmup = 2usize;
    let args: Vec<String> = std::env::args().skip(1).collect();
    let mut index = 0;
    while index < args.len() {
        match args[index].as_str() {
            "--label" => {
                target = args[index + 1].clone();
                index += 2;
            }
            "--runs" => {
                runs = args[index + 1].parse().expect("runs");
                index += 2;
            }
            "--warmup" => {
                warmup = args[index + 1].parse().expect("warmup");
                index += 2;
            }
            other => panic!("unknown argument: {other}"),
        }
    }
    assert!(runs >= 20, "runs must be >= 20");
    assert!(warmup >= 2, "warmup must be >= 2");

    measure::<AddCircuit>("add", &target, runs, warmup, 8, &field_pair(3, 5), &[vec![Fp::from(8)]]);
    measure::<MulAddCircuit>("mul_add", &target, runs, warmup, 8, &field_pair(3, 5), &[vec![Fp::from(18)]]);
    let u128_values = [7u128, 11, 5, 13];
    let witness = u128_le(u128_values);
    let public = [Fp::from(18u64), Fp::from(18u64)];
    measure::<U128ConservationCircuit>(
        "u128_conservation",
        &target,
        runs,
        warmup,
        9,
        &witness,
        &[public.to_vec()],
    );
}
