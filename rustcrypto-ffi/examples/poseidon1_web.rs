//! `wasm32-unknown-unknown` cdylib smoke test for the Poseidon1/BN254 C ABI.
//!
//! Built directly with `rustc` against the staging staticlib, like
//! `poseidon2_web.rs`, and called from `ci/poseidon2_wasm_smoke.mjs` with the
//! `poseidon1_smoke` export name.
//!
//! Returns 0 on success, or a bit mask describing the failed check.

#[cfg(target_arch = "wasm32")]
unsafe extern "C" {
    fn rustcrypto_poseidon_bn254_hash(
        inputs: *const u8,
        inputs_len: usize,
        input_count: usize,
        output: *mut u8,
        output_len: usize,
    ) -> i32;
}

#[cfg(target_arch = "wasm32")]
/// Circom-compatible `bn254_x5` KAT for `[Fr(1), Fr(2)]`.
const HASH_N2_KAT: &str = "0d54e1938f8a8c1c7deb5e0355f26319207b84fe9ca2ce1b26e735c829821990";

#[cfg(target_arch = "wasm32")]
const fn hex_digit(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}

#[cfg(target_arch = "wasm32")]
const fn decode_hex32(hex: &str) -> Option<[u8; 32]> {
    let bytes = hex.as_bytes();
    if bytes.len() != 64 {
        return None;
    }
    let mut out = [0u8; 32];
    let mut i = 0;
    while i < 32 {
        let hi = hex_digit(bytes[2 * i]);
        let lo = hex_digit(bytes[2 * i + 1]);
        match (hi, lo) {
            (Some(hi), Some(lo)) => out[i] = (hi << 4) | lo,
            _ => return None,
        }
        i += 1;
    }
    Some(out)
}

#[cfg(target_arch = "wasm32")]
fn check() -> i32 {
    let mut failures = 0;

    let mut inputs = [0u8; 64];
    inputs[..32].fill(1);
    inputs[32..].fill(2);
    let mut digest = [0u8; 32];
    // SAFETY: `inputs` is 64 bytes (2 * 32) and `digest` is 32 bytes.
    let status = unsafe {
        rustcrypto_poseidon_bn254_hash(
            inputs.as_ptr(),
            inputs.len(),
            2,
            digest.as_mut_ptr(),
            digest.len(),
        )
    };
    if status != 0 {
        failures |= 1;
    } else if decode_hex32(HASH_N2_KAT) != Some(digest) {
        failures |= 2;
    }

    let bad = [0xffu8; 32];
    let mut rejected = [0u8; 32];
    // SAFETY: `bad` is 32 bytes and `rejected` is 32 bytes.
    let status = unsafe {
        rustcrypto_poseidon_bn254_hash(
            bad.as_ptr(),
            bad.len(),
            1,
            rejected.as_mut_ptr(),
            rejected.len(),
        )
    };
    if status == 0 {
        failures |= 4;
    }

    failures
}

#[cfg(target_arch = "wasm32")]
#[unsafe(no_mangle)]
pub extern "C" fn poseidon1_smoke() -> i32 {
    check()
}

#[cfg(not(target_arch = "wasm32"))]
fn main() {}
