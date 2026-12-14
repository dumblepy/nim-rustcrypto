//! Poseidon1/BN254 smoke test for native and `wasm32-wasip1` runtimes.
//!
//! Calls the same C ABI entry point that the Nim wrapper links against, so a
//! successful run exercises the archived implementation instead of only
//! compiling it.
//!
//! Usage: `cargo run --locked --release --features bn254-field-only --example poseidon1_smoke`
//! (field-only profile: add `--no-default-features`).

use rust_crypto_ffi::poseidon::rustcrypto_poseidon_bn254_hash;

/// Circom-compatible `bn254_x5` KAT for `[Fr(1), Fr(2)]`.
const HASH_N2_KAT: &str = "0d54e1938f8a8c1c7deb5e0355f26319207b84fe9ca2ce1b26e735c829821990";

fn decode_hex32(hex: &str) -> Result<[u8; 32], String> {
    if hex.len() != 64 {
        return Err(format!("expected 64 hex characters, got {}", hex.len()));
    }
    let mut out = [0u8; 32];
    for (i, chunk) in hex.as_bytes().chunks_exact(2).enumerate() {
        let hi = (chunk[0] as char)
            .to_digit(16)
            .ok_or_else(|| format!("invalid hex digit in {hex}"))?;
        let lo = (chunk[1] as char)
            .to_digit(16)
            .ok_or_else(|| format!("invalid hex digit in {hex}"))?;
        out[i] = ((hi << 4) | lo) as u8;
    }
    Ok(out)
}

fn check() -> Result<(), String> {
    // Fr(1), Fr(2) as canonical 32-byte big-endian values.
    let mut inputs = [0u8; 64];
    inputs[..32].fill(1);
    inputs[32..].fill(2);
    let mut digest = [0u8; 32];
    let status = rustcrypto_poseidon_bn254_hash(
        inputs.as_ptr(),
        inputs.len(),
        2,
        digest.as_mut_ptr(),
        digest.len(),
    );
    if status != 0 {
        return Err(format!("hash returned status {status}"));
    }
    if digest != decode_hex32(HASH_N2_KAT)? {
        return Err(format!(
            "hash n=2 KAT mismatch: got {}",
            digest
                .iter()
                .map(|byte| format!("{byte:02x}"))
                .collect::<String>()
        ));
    }

    // Non-canonical Fr(all-ff) must be rejected, never reduced.
    let bad = [0xffu8; 32];
    let mut rejected = [0u8; 32];
    let status = rustcrypto_poseidon_bn254_hash(
        bad.as_ptr(),
        bad.len(),
        1,
        rejected.as_mut_ptr(),
        rejected.len(),
    );
    if status == 0 {
        return Err("non-canonical Fr input was accepted".to_string());
    }

    Ok(())
}

fn main() {
    match check() {
        Ok(()) => println!("poseidon1 smoke: ok"),
        Err(message) => {
            eprintln!("poseidon1 smoke: {message}");
            std::process::exit(1);
        }
    }
}
