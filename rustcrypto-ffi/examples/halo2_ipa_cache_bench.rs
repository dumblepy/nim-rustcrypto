//! Native timing demo for the branch-88 params / verifier-key caches.
//!
//! ```text
//! cargo run --locked --release --example halo2_ipa_cache_bench
//! cargo run --locked --release --features halo2-ipa-params-artifact-multi \
//!   --example halo2_ipa_cache_bench
//! ```
//!
//! The process starts with empty thread-local caches, so the first
//! `rustcrypto_halo2_ipa_bn254_verify` call pays for the deterministic
//! `ParamsIPA` creation and the `VerifyingKey` decode. Later calls reuse both.
//! Alternating the cubic and Poseidon2 fixtures exercises the bounded
//! multi-`k` / multi-VK caches instead of a single-slot cache.
//!
//! The `params_scaling` section compares `ParamsIPA::new(k)` against loading the
//! pinned artifact for k = 8/12/13/14/15. With
//! `halo2-ipa-params-artifact-multi` the artifact bytes come from the embedded
//! build; without it the example generates a local artifact once (untimed) and
//! measures only the validation/decode cost of that artifact.
//!
//! This example measures the native C ABI / params path. It is not an ICP or
//! browser benchmark; instruction/cycle counts must be measured separately.

use halo2_axiom::halo2curves::bn256::G1Affine;
use halo2_axiom::poly::commitment::{Params, ParamsProver};
use halo2_axiom::poly::ipa::commitment::ParamsIPA;
use rust_crypto_ffi::halo2_ipa::rustcrypto_halo2_ipa_bn254_verify;
use rust_crypto_ffi::halo2_ipa_params::{
    ParamsArtifactKind, embedded_artifact, embedded_payload_sha256, generate, parse_and_validate,
};
use std::time::Instant;

const CUBIC: &str = include_str!("../../tests/fixtures/halo2_ipa_bn254_v1.hex");
const POSEIDON2: &str = include_str!("../../tests/fixtures/halo2_ipa_poseidon2_v1.hex");

const PARAMS_SCALING_K: [u32; 5] = [8, 12, 13, 14, 15];

struct Fixture {
    vk: Vec<u8>,
    proof: Vec<u8>,
    instances: Vec<u8>,
}

fn value(fixture: &str, name: &str) -> Vec<u8> {
    let hex = fixture
        .lines()
        .find_map(|line| {
            let (key, value) = line.split_once('=')?;
            (key == name).then_some(value)
        })
        .expect("fixture field");
    let mut bytes = Vec::with_capacity(hex.len() / 2);
    for chunk in hex.as_bytes().chunks_exact(2) {
        let text = core::str::from_utf8(chunk).expect("ascii hex");
        bytes.push(u8::from_str_radix(text, 16).expect("hex byte"));
    }
    bytes
}

fn fixture(text: &str) -> Fixture {
    Fixture {
        vk: value(text, "VK"),
        proof: value(text, "PROOF"),
        instances: value(text, "INSTANCES"),
    }
}

fn verify(f: &Fixture) -> i32 {
    rustcrypto_halo2_ipa_bn254_verify(
        f.vk.as_ptr(),
        f.vk.len(),
        f.proof.as_ptr(),
        f.proof.len(),
        f.instances.as_ptr(),
        f.instances.len(),
    )
}

struct ParamsMeasurement {
    k: u32,
    new_ms: f64,
    artifact_bytes: usize,
    load_ms: f64,
    embedded: bool,
    runtime_generation_avoided: bool,
}

fn measure_params(k: u32) -> ParamsMeasurement {
    let start = Instant::now();
    let generated = ParamsIPA::<G1Affine>::new(k);
    let new_ms = start.elapsed().as_secs_f64() * 1000.0;
    assert_eq!(generated.k(), k);
    drop(generated);

    let kind = ParamsArtifactKind::ProverFull;
    let digest = embedded_payload_sha256(k, kind);
    let embedded_bytes = embedded_artifact(k, kind);
    let owned_artifact;
    let artifact: &[u8] = match embedded_bytes {
        Some(bytes) => bytes,
        None => {
            owned_artifact = generate(k, kind).expect("generate local artifact");
            &owned_artifact
        }
    };

    let start = Instant::now();
    let loaded = parse_and_validate(artifact, digest).expect("validate artifact");
    let load_ms = start.elapsed().as_secs_f64() * 1000.0;
    assert_eq!(loaded.manifest.k, k);
    assert_eq!(loaded.params.k(), k);

    let embedded = embedded_bytes.is_some();
    ParamsMeasurement {
        k,
        new_ms,
        artifact_bytes: artifact.len(),
        load_ms,
        embedded,
        runtime_generation_avoided: embedded,
    }
}

fn main() {
    let cubic = fixture(CUBIC);
    let poseidon2 = fixture(POSEIDON2);

    // ---- Params generation vs pinned artifact load (k = 8) --------------
    let start = Instant::now();
    let params = ParamsIPA::<G1Affine>::new(8);
    let params_new_ms = start.elapsed().as_secs_f64() * 1000.0;
    let full_bytes = {
        let mut bytes = Vec::new();
        params.write(&mut bytes).expect("params write");
        bytes.len()
    };
    let verifier_bytes = generate(8, ParamsArtifactKind::Verifier)
        .expect("generate verifier artifact")
        .len();

    let verifier_artifact =
        generate(8, ParamsArtifactKind::Verifier).expect("generate verifier artifact");
    let start = Instant::now();
    let loaded = parse_and_validate(
        &verifier_artifact,
        embedded_payload_sha256(8, ParamsArtifactKind::Verifier),
    )
    .expect("load verifier artifact");
    let verifier_load_ms = start.elapsed().as_secs_f64() * 1000.0;
    assert_eq!(loaded.params.k(), 8);

    // ---- Cold / warm C ABI verify ---------------------------------------
    let start = Instant::now();
    let cubic_cold = verify(&cubic);
    let cubic_cold_ms = start.elapsed().as_secs_f64() * 1000.0;

    let start = Instant::now();
    let cubic_warm = verify(&cubic);
    let cubic_warm_ms = start.elapsed().as_secs_f64() * 1000.0;

    let start = Instant::now();
    let poseidon2_cold = verify(&poseidon2);
    let poseidon2_cold_ms = start.elapsed().as_secs_f64() * 1000.0;

    let start = Instant::now();
    let poseidon2_warm = verify(&poseidon2);
    let poseidon2_warm_ms = start.elapsed().as_secs_f64() * 1000.0;

    // Alternate k=8 / k=8 VKs repeatedly. Both VKs and the shared k=8 params
    // must stay cached.
    let start = Instant::now();
    for _ in 0..4 {
        assert_eq!(verify(&cubic), 0);
        assert_eq!(verify(&poseidon2), 0);
    }
    let alternating_8_verifies_ms = start.elapsed().as_secs_f64() * 1000.0;

    // ---- Params scaling: runtime generation vs artifact load ------------
    let scaling: Vec<ParamsMeasurement> = PARAMS_SCALING_K
        .iter()
        .copied()
        .map(measure_params)
        .collect();

    println!("{{");
    println!("  \"params_k8_new_ms\": {params_new_ms:.3},");
    println!("  \"params_k8_full_bytes\": {full_bytes},");
    println!("  \"params_k8_verifier_artifact_bytes\": {verifier_bytes},");
    println!("  \"params_k8_verifier_load_ms\": {verifier_load_ms:.3},");
    println!("  \"cubic_cold_ms\": {cubic_cold_ms:.3},");
    println!("  \"cubic_warm_ms\": {cubic_warm_ms:.3},");
    println!("  \"poseidon2_cold_ms\": {poseidon2_cold_ms:.3},");
    println!("  \"poseidon2_warm_ms\": {poseidon2_warm_ms:.3},");
    println!("  \"alternating_8_verifies_ms\": {alternating_8_verifies_ms:.3},");
    println!("  \"statuses\": [{cubic_cold}, {cubic_warm}, {poseidon2_cold}, {poseidon2_warm}],");
    println!("  \"params_scaling\": [");
    for (index, entry) in scaling.iter().enumerate() {
        let comma = if index + 1 == scaling.len() { "" } else { "," };
        println!(
            concat!(
                "    {{",
                "\"k\": {}, \"new_ms\": {:.3}, \"artifact_bytes\": {}, ",
                "\"load_ms\": {:.3}, \"embedded\": {}, ",
                "\"runtime_generation_avoided\": {}",
                "}}{}"
            ),
            entry.k,
            entry.new_ms,
            entry.artifact_bytes,
            entry.load_ms,
            entry.embedded,
            entry.runtime_generation_avoided,
            comma,
        );
    }
    println!("  ]");
    println!("}}");
}
