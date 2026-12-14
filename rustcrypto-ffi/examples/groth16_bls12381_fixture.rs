//! Generates the committed experimental Groth16/BLS12-381 v2 fixture.
//!
//! The fixture uses a fixed seed and is **test-only**. It is not a production
//! setup, not a ceremony transcript, and must never be used for real assets.
//!
//! Run from `rustcrypto-ffi`:
//! ```sh
//! cargo run --locked --release --no-default-features \
//!   --features groth16-bls12381-prover --example groth16_bls12381_fixture -- \
//!   ../tests/fixtures/groth16_bls12381_v1.hex
//! ```
use rust_crypto_ffi::groth16_bls12381::{PROOF_LEN, VK_MAX_LEN};
use rust_crypto_ffi::groth16_bls12381_prover::{ProverRng, field_bytes, prove, setup, verify};
use rust_crypto_ffi::groth16_circuit::Circuit;
use std::fmt::Write as _;

fn hex(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        write!(&mut out, "{byte:02x}").unwrap();
    }
    out
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let path = std::env::args()
        .nth(1)
        .ok_or("output fixture path required")?;
    // Square commitment: public[0] = private[0]^2. This is a hash-free
    // statement built with the canonical RCCIRB2 arithmetic opcodes.
    let mut circuit = Circuit::new(1, 1).map_err(|e| format!("circuit: {e}"))?;
    let secret = circuit.private(0).map_err(|e| format!("circuit: {e}"))?;
    let square = circuit
        .mul(secret, secret)
        .map_err(|e| format!("circuit: {e}"))?;
    circuit
        .equal(
            square,
            circuit.public(0).map_err(|e| format!("circuit: {e}"))?,
        )
        .map_err(|e| format!("circuit: {e}"))?;

    // Fixed test seed. `ProverRng` is a CSPRNG construction, but a fixed seed
    // is deliberately insecure and exists only to make this fixture stable.
    let mut setup_rng = ProverRng::from_entropy(&[0x42; 32]);
    let (pk, vk) = setup(&circuit, &mut setup_rng).map_err(|e| format!("setup: {e}"))?;
    assert!(vk.len() <= VK_MAX_LEN);
    let public = [field_bytes(&ark_bls12_381::Fr::from(9u64))];
    let witness = [field_bytes(&ark_bls12_381::Fr::from(3u64))];
    let mut prove_rng = ProverRng::from_entropy(&[0x24; 32]);
    let proof = prove(
        &circuit,
        &pk,
        &public.concat(),
        &witness.concat(),
        &mut prove_rng,
    )
    .map_err(|e| format!("prove: {e}"))?;
    assert_eq!(proof.len(), PROOF_LEN);
    assert_eq!(verify(&circuit, &vk, &proof, &public.concat()), 0);

    let text = format!(
        "PROFILE=groth16-bls12381-rccirb2-rcg16b2\n\
         SETUP=development-fixed-seed-NOT-PRODUCTION\n\
         CIRCUIT={}\n\
         VK={}\n\
         PROOF={}\n\
         INPUTS={}\n",
        hex(&circuit.to_bytes()),
        hex(&vk),
        hex(&proof),
        hex(&public.concat()),
    );
    std::fs::write(path, text)?;
    Ok(())
}
