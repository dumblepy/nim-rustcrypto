//! Generates the experimental H3/T10 cross-runtime PRF fixture.
//!
//! The statement is the T10 composite in a single `RCCIRB2` circuit:
//!
//! * 2 real fixed-depth-32 Merkle memberships (leaf + 32 siblings + 32
//!   directions each) against 2 public roots;
//! * 2 H3 keyed-sponge PRF outputs against 2 public digests;
//! * u128 range and 2-in/2-out conservation via two `bounded_sum` operations
//!   bound to one public total.
//!
//! Everything uses a fixed seed and is **test-only**. It is not a production
//! setup, not a ceremony transcript, and must never be used for real assets.
//! The emitted WITNESS contains test-only secret values; do not reuse it.
//!
//! Run from `rustcrypto-ffi`:
//! ```sh
//! cargo run --locked --release --no-default-features \
//!   --features groth16-bls12381-prover --example groth16_bls12381_prf_fixture -- \
//!   /tmp/opencode/h3_prf_fixture.hex
//! ```
use rust_crypto_ffi::groth16_bls12381::{PROOF_LEN, VK_MAX_LEN};
use rust_crypto_ffi::groth16_bls12381_hash::{native_merkle_root32, native_prf, MERKLE_DEPTH};
use rust_crypto_ffi::groth16_bls12381_prover::{
    ProverRng, circuit_constraint_count, field_bytes, prove, setup, verify,
};
use rust_crypto_ffi::groth16_circuit::{Circuit, MAX_CONSTRAINTS, Wire};
use std::fmt::Write as _;

fn hex(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        write!(&mut out, "{byte:02x}").unwrap();
    }
    out
}

fn fr(value: u64) -> ark_bls12_381::Fr {
    ark_bls12_381::Fr::from(value)
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let path = std::env::args()
        .nth(1)
        .ok_or("output fixture path required")?;

    // public: root0, root1, prf0, prf1, total
    // private: 65 * 2 Merkle + 3 * 2 PRF + 4 amounts = 140
    let mut circuit = Circuit::new(5, 140).map_err(|e| format!("circuit: {e}"))?;

    let leaf0 = circuit.private(0).map_err(err)?;
    let siblings0: Vec<Wire> = (1..33)
        .map(|i| circuit.private(i).map_err(err))
        .collect::<Result<_, _>>()?;
    let directions0: Vec<Wire> = (33..65)
        .map(|i| circuit.private(i).map_err(err))
        .collect::<Result<_, _>>()?;

    let leaf1 = circuit.private(65).map_err(err)?;
    let siblings1: Vec<Wire> = (66..98)
        .map(|i| circuit.private(i).map_err(err))
        .collect::<Result<_, _>>()?;
    let directions1: Vec<Wire> = (98..130)
        .map(|i| circuit.private(i).map_err(err))
        .collect::<Result<_, _>>()?;

    let prf0_domain = circuit.private(130).map_err(err)?;
    let prf0_key = circuit.private(131).map_err(err)?;
    let prf0_context = circuit.private(132).map_err(err)?;
    let prf1_domain = circuit.private(133).map_err(err)?;
    let prf1_key = circuit.private(134).map_err(err)?;
    let prf1_context = circuit.private(135).map_err(err)?;

    let a0 = circuit.private(136).map_err(err)?;
    let a1 = circuit.private(137).map_err(err)?;
    let b0 = circuit.private(138).map_err(err)?;
    let b1 = circuit.private(139).map_err(err)?;

    let root0 = circuit
        .merkle_root32(leaf0, &siblings0, &directions0)
        .map_err(err)?;
    circuit
        .equal(root0, circuit.public(0).map_err(err)?)
        .map_err(err)?;
    let root1 = circuit
        .merkle_root32(leaf1, &siblings1, &directions1)
        .map_err(err)?;
    circuit
        .equal(root1, circuit.public(1).map_err(err)?)
        .map_err(err)?;

    let prf0 = circuit
        .prf(prf0_domain, prf0_key, prf0_context)
        .map_err(err)?;
    circuit
        .equal(prf0, circuit.public(2).map_err(err)?)
        .map_err(err)?;
    let prf1 = circuit
        .prf(prf1_domain, prf1_key, prf1_context)
        .map_err(err)?;
    circuit
        .equal(prf1, circuit.public(3).map_err(err)?)
        .map_err(err)?;

    let input_sum = circuit.bounded_sum(&[a0, a1], 128).map_err(err)?;
    let output_sum = circuit.bounded_sum(&[b0, b1], 128).map_err(err)?;
    circuit
        .equal(input_sum, circuit.public(4).map_err(err)?)
        .map_err(err)?;
    circuit
        .equal(output_sum, circuit.public(4).map_err(err)?)
        .map_err(err)?;

    // Deterministic test values.
    let leaf0_value = fr(7);
    let siblings0_values: [ark_bls12_381::Fr; MERKLE_DEPTH] =
        core::array::from_fn(|i| fr(100 + i as u64));
    let directions0_bits: [bool; MERKLE_DEPTH] = core::array::from_fn(|i| i % 3 == 0);
    let leaf1_value = fr(9);
    let siblings1_values: [ark_bls12_381::Fr; MERKLE_DEPTH] =
        core::array::from_fn(|i| fr(200 + i as u64));
    let directions1_bits: [bool; MERKLE_DEPTH] = core::array::from_fn(|i| i % 2 == 0);

    let root0_value = native_merkle_root32(leaf0_value, &siblings0_values, &directions0_bits);
    let root1_value = native_merkle_root32(leaf1_value, &siblings1_values, &directions1_bits);

    let prf0_values = (fr(0x2222), fr(0x1111), fr(0x3333));
    let prf1_values = (fr(0x5555), fr(0x4444), fr(0x6666));
    let prf0_output = native_prf(prf0_values.1, prf0_values.0, prf0_values.2);
    let prf1_output = native_prf(prf1_values.1, prf1_values.0, prf1_values.2);

    let amounts = [fr(1000), fr(2000), fr(1500), fr(1500)];
    let total = fr(3000);

    let public_values = [root0_value, root1_value, prf0_output, prf1_output, total];

    let mut witness_values = Vec::with_capacity(140);
    for (leaf, siblings, bits) in [
        (leaf0_value, siblings0_values, directions0_bits),
        (leaf1_value, siblings1_values, directions1_bits),
    ] {
        witness_values.push(leaf);
        witness_values.extend_from_slice(&siblings);
        witness_values.extend(bits.iter().map(|bit| if *bit { fr(1) } else { fr(0) }));
    }
    witness_values.extend([prf0_values.0, prf0_values.1, prf0_values.2]);
    witness_values.extend([prf1_values.0, prf1_values.1, prf1_values.2]);
    witness_values.extend_from_slice(&amounts);

    let public: Vec<u8> = public_values
        .iter()
        .flat_map(|value| field_bytes(value))
        .collect();
    let witness: Vec<u8> = witness_values
        .iter()
        .flat_map(|value| field_bytes(value))
        .collect();

    // Record the builder estimate and the actual synthesis count. The actual
    // count is frozen to the T10 measurement; update deliberately if the
    // synthesis changes. This does not generate a proof or touch key material.
    let estimated_constraints = circuit.estimated_constraints();
    let actual_constraints = circuit_constraint_count(&circuit, &public, &witness)
        .map_err(|e| format!("constraint count: {e}"))?;
    assert!(estimated_constraints <= MAX_CONSTRAINTS);
    assert!(actual_constraints <= MAX_CONSTRAINTS);
    assert_eq!(actual_constraints, 21212);

    // Fixed test seed. Deliberately insecure; only for a stable fixture.
    let mut setup_rng = ProverRng::from_entropy(&[0x42; 32]);
    let (pk, vk) = setup(&circuit, &mut setup_rng).map_err(|e| format!("setup: {e}"))?;
    assert!(vk.len() <= VK_MAX_LEN);
    let mut prove_rng = ProverRng::from_entropy(&[0x24; 32]);
    let proof = prove(&circuit, &pk, &public, &witness, &mut prove_rng)
        .map_err(|e| format!("prove: {e}"))?;
    assert_eq!(proof.len(), PROOF_LEN);
    assert_eq!(verify(&circuit, &vk, &proof, &public), 0);

    let text = format!(
        "# WITNESS is test-only fixture data. Do not reuse any value.\n\
         PROFILE=rccirb2-h3-poseidon-keyed-sponge-prf\n\
         SETUP=development-fixed-seed-NOT-PRODUCTION\n\
         ESTIMATED_CONSTRAINTS={}\n\
         CONSTRAINTS_ESTIMATED={}\n\
         CONSTRAINTS_ACTUAL={}\n\
         PK_BYTES={}\n\
         CIRCUIT={}\n\
         VK={}\n\
         PROOF={}\n\
         INPUTS={}\n\
         WITNESS={}\n",
        estimated_constraints,
        estimated_constraints,
        actual_constraints,
        pk.len(),
        hex(&circuit.to_bytes()),
        hex(&vk),
        hex(&proof),
        hex(&public),
        hex(&witness),
    );
    std::fs::write(path, text)?;
    Ok(())
}

fn err(code: i32) -> String {
    format!("circuit op rejected with status {code}")
}
