//! Test-only helper that reproduces the development proving key for the
//! committed Groth16/BLS12-381 fixture.
//!
//! The committed fixture intentionally contains a verifying key and proof but
//! no proving key. Node/browser smoke tests still need a proving key for the
//! exact fixture circuit. This example regenerates the development single-party
//! key with the same fixed seed used by
//! `rustcrypto-ffi/examples/groth16_bls12381_fixture.rs`, then asserts that the
//! resulting verifying key is byte-identical to the committed fixture.
//!
//! The witness is taken from an optional fixture `WITNESS=` line. When that
//! line is absent (the old square fixture) the known synthetic witness `3` is
//! used. The witness is written to `witness.bin` in the artifact directory so
//! the Node/browser smoke scripts can read it instead of hard-coding values.
//!
//! This is **not** a ceremony, an approved setup, or production key material.
//! The fixed seed is deliberately insecure and exists only so a smoke test can
//! exercise the proving path without storing a large PK in the repository.
//!
//! Run from `web/groth16-bls12381-prover`:
//! ```sh
//! cargo run --locked --release --example fixture_keygen -- \
//!   ../../tests/fixtures/groth16_bls12381_v1.hex /tmp/groth16-bls-artifacts
//! ```
#[path = "../../../rustcrypto-ffi/src/status.rs"]
mod status;
pub use status::*;
#[path = "../../../rustcrypto-ffi/src/aead_common.rs"]
mod aead_common;
#[path = "../../../rustcrypto-ffi/src/groth16_bls12381.rs"]
mod groth16_bls12381;
#[path = "../../../rustcrypto-ffi/src/groth16_bls12381_prover.rs"]
mod groth16_bls12381_prover;
#[path = "../../../rustcrypto-ffi/src/groth16_circuit.rs"]
mod groth16_circuit;
#[path = "../../../rustcrypto-ffi/src/groth16_bls12381_codec.rs"]
mod groth16_bls12381_codec;
#[path = "../../../rustcrypto-ffi/src/groth16_bls12381_rng.rs"]
mod groth16_bls12381_rng;
#[allow(dead_code)]
#[path = "../../../rustcrypto-ffi/src/groth16_bls12381_hash.rs"]
mod groth16_bls12381_hash;

use groth16_bls12381_prover::{ProverRng, setup, verify};
use groth16_circuit::Circuit;
use std::path::{Path, PathBuf};

fn decode_hex(text: &str) -> Result<Vec<u8>, String> {
    let text = text.trim();
    if !text.len().is_multiple_of(2) {
        return Err(format!("hex string has odd length: {text}"));
    }
    text.as_bytes()
        .chunks_exact(2)
        .map(|pair| {
            let pair = std::str::from_utf8(pair).map_err(|_| "hex is not UTF-8".to_string())?;
            u8::from_str_radix(pair, 16).map_err(|_| format!("invalid hex pair: {pair}"))
        })
        .collect()
}

fn fixture_field<'a>(text: &'a str, key: &str) -> Result<&'a str, String> {
    fixture_field_opt(text, key).ok_or_else(|| format!("fixture is missing {key}="))
}

fn fixture_field_opt<'a>(text: &'a str, key: &str) -> Option<&'a str> {
    let prefix = format!("{key}=");
    text.lines()
        .find_map(|line| line.strip_prefix(&prefix))
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let mut args = std::env::args().skip(1);
    let fixture_path = PathBuf::from(
        args.next()
            .ok_or("usage: fixture_keygen <fixture.hex> <output-dir>")?,
    );
    let output_dir = PathBuf::from(
        args.next()
            .ok_or("usage: fixture_keygen <fixture.hex> <output-dir>")?,
    );
    if args.next().is_some() {
        return Err("too many arguments".into());
    }

    let text = std::fs::read_to_string(&fixture_path)?;
    let profile = fixture_field_opt(&text, "PROFILE")
        .unwrap_or("groth16-bls12381-rccirb2-rcg16b2");
    let circuit_bytes = decode_hex(fixture_field(&text, "CIRCUIT")?)?;
    let fixture_vk = decode_hex(fixture_field(&text, "VK")?)?;
    let fixture_proof = decode_hex(fixture_field(&text, "PROOF")?)?;
    let public_inputs = decode_hex(fixture_field(&text, "INPUTS")?)?;
    // Fixtures with a `WITNESS=` line (e.g. the T10/H3 PRF composite) carry the
    // exact test witness. The older committed square fixture has no WITNESS
    // line, so use its known synthetic witness `3`. Either way the value is
    // test-only and is not secret.
    let witness = match fixture_field_opt(&text, "WITNESS") {
        Some(hex) => decode_hex(hex)?,
        None => decode_hex(&format!("{}03", "00".repeat(31)))?,
    };
    if public_inputs.len() % 32 != 0 {
        return Err(format!(
            "fixture INPUTS length {} is not a multiple of 32",
            public_inputs.len()
        )
        .into());
    }
    if witness.len() % 32 != 0 {
        return Err(format!(
            "fixture WITNESS length {} is not a multiple of 32",
            witness.len()
        )
        .into());
    }
    let public_count = public_inputs.len() / 32;

    let circuit = Circuit::from_bytes(&circuit_bytes).map_err(|e| format!("circuit: {e}"))?;
    if circuit.to_bytes() != circuit_bytes {
        return Err("fixture circuit is not in canonical RCCIRB2 form".into());
    }

    // Same fixed seed as rustcrypto-ffi/examples/groth16_bls12381_fixture.rs.
    // This reproduces the committed development VK; it is not secret material.
    let mut setup_rng = ProverRng::from_entropy(&[0x42; 32]);
    let (proving_key, generated_vk) =
        setup(&circuit, &mut setup_rng).map_err(|e| format!("setup: {e}"))?;
    if generated_vk != fixture_vk {
        return Err(
            "regenerated development VK does not match the committed fixture; refusing to \
             produce a smoke-test proving key"
                .into(),
        );
    }
    if verify(&circuit, &fixture_vk, &fixture_proof, &public_inputs) != RUSTCRYPTO_OK {
        return Err("committed fixture proof does not verify under the committed VK".into());
    }

    std::fs::create_dir_all(&output_dir)?;
    let write = |name: &str, bytes: &[u8]| -> Result<(), Box<dyn std::error::Error>> {
        std::fs::write(Path::new(&output_dir).join(name), bytes)?;
        Ok(())
    };
    write("circuit.bin", &circuit_bytes)?;
    write("proving-key.bin", &proving_key)?;
    write("verifying-key.bin", &fixture_vk)?;
    write("proof.bin", &fixture_proof)?;
    write("public-inputs.bin", &public_inputs)?;
    write("witness.bin", &witness)?;
    write(
        "fixture-keygen.txt",
        format!(
            "profile={profile}\n\
             setup=test-only-regenerated-fixed-seed-NOT-PRODUCTION\n\
             source={}\n\
             vk_matches_committed_fixture=true\n\
             proving_key_bytes={}\n\
             verifying_key_bytes={}\n\
             circuit_bytes={}\n\
             proof_bytes={}\n\
             public_inputs={}\n\
             witness_bytes={}\n",
            fixture_path.display(),
            proving_key.len(),
            fixture_vk.len(),
            circuit_bytes.len(),
            fixture_proof.len(),
            public_count,
            witness.len()
        )
        .as_bytes(),
    )?;
    println!(
        "fixture_keygen: regenerated test-only PK ({} bytes), matched committed VK ({} bytes), \
         public inputs {}, witness {} bytes",
        proving_key.len(),
        fixture_vk.len(),
        public_count,
        witness.len()
    );
    Ok(())
}
