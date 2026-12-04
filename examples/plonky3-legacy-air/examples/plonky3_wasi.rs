//! wasm32-wasip1 verifier smoke for the Plonky3 profile.
//!
//! `cargo build --release --manifest-path examples/plonky3-legacy-air/Cargo.toml --target wasm32-wasip1 \
//!   --example plonky3_wasi`
//!
//! Run it with a WASI runtime, passing the fixture path as the first argument.
//! The verifier path must not request OS entropy.

use std::fs;

use plonky3_legacy_air::profile::{AIR_POSEIDON2_PREIMAGE, PROFILE_REVISION};
use plonky3_legacy_air::registry::{validate_proof_bytes, verify_proof};

fn hex_byte(pair: &[u8]) -> u8 {
    fn nibble(ch: u8) -> u8 {
        match ch {
            b'0'..=b'9' => ch - b'0',
            b'a'..=b'f' => ch - b'a' + 10,
            b'A'..=b'F' => ch - b'A' + 10,
            _ => panic!("invalid hex"),
        }
    }
    (nibble(pair[0]) << 4) | nibble(pair[1])
}

fn decode_hex(value: &str) -> Vec<u8> {
    let bytes = value.as_bytes();
    assert!(bytes.len() % 2 == 0, "odd hex length");
    bytes.chunks_exact(2).map(hex_byte).collect::<Vec<_>>()
}

fn fixture_value(text: &str, name: &str) -> Option<String> {
    for line in text.lines() {
        if let Some((key, value)) = line.split_once('=')
            && key == name
        {
            return Some(value.to_string());
        }
    }
    None
}

fn main() {
    let path = std::env::args()
        .nth(1)
        .unwrap_or_else(|| "/data/plonky3_v1.hex".to_string());
    let text = fs::read_to_string(&path).expect("read fixture");
    let proof = decode_hex(&fixture_value(&text, "P0_PROOF").expect("P0_PROOF"));
    let public = decode_hex(&fixture_value(&text, "P0_PUBLIC").expect("P0_PUBLIC"));
    validate_proof_bytes(AIR_POSEIDON2_PREIMAGE, PROFILE_REVISION, &proof)
        .expect("structural validation");
    match verify_proof(AIR_POSEIDON2_PREIMAGE, PROFILE_REVISION, &proof, &public) {
        Ok(()) => println!("plonky3 wasi verify: true"),
        Err(err) => {
            println!("plonky3 wasi verify: false ({err:?})");
            std::process::exit(1);
        }
    }
}
