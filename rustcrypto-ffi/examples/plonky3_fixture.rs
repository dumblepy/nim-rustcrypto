//! Emits the committed Plonky3 fixture as hex key/value lines.
//!
//! `cargo run --release --features plonky3 --example plonky3_fixture`

use rust_crypto_ffi::plonky3::fixtures::{preimage_fixture, u128_fixture};
use rust_crypto_ffi::plonky3::profile::{
    AIR_POSEIDON2_PREIMAGE, AIR_U128_GADGET, PROFILE_REVISION,
};
use rust_crypto_ffi::plonky3::registry::prove_with_seed;

fn hex(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        out.push_str(&format!("{byte:02x}"));
    }
    out
}

fn main() {
    let (witness, public) = preimage_fixture();
    let proof = prove_with_seed(
        AIR_POSEIDON2_PREIMAGE,
        PROFILE_REVISION,
        &witness,
        &public,
        1,
    )
    .expect("prove preimage");
    println!("P0_WITNESS={}", hex(&witness));
    println!("P0_PUBLIC={}", hex(&public));
    println!("P0_PROOF={}", hex(&proof));

    let (witness, public) = u128_fixture();
    let proof = prove_with_seed(AIR_U128_GADGET, PROFILE_REVISION, &witness, &public, 2)
        .expect("prove u128");
    println!("P1_WITNESS={}", hex(&witness));
    println!("P1_PUBLIC={}", hex(&public));
    println!("P1_PROOF={}", hex(&proof));
}
