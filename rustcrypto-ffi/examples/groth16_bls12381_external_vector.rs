//! Builds an experimental Groth16/BLS12-381 envelope from a snarkjs/Circom
//! BLS12-381 vector, then verifies it with the RustCrypto wrapper.
//!
//! This is a **cross-implementation test-vector tool**, not a production
//! setup. The input interchange file is produced by
//! `tools/groth16_bls12381_snarkjs_convert.cjs` from snarkjs
//! `verification_key.json`, `proof.json` and `public.json`.
//!
//! Usage:
//! ```sh
//! cargo run --locked --release --no-default-features \
//!   --features groth16-bls12381 --example groth16_bls12381_external_vector -- \
//!   /tmp/interchange.txt /tmp/out.hex <64-hex circuit digest>
//! ```
use ark_bls12_381::{Bls12_381, Fq, Fq2, Fr, G1Affine, G2Affine};
use ark_ec::AffineRepr;
use ark_ff::{BigInteger, PrimeField};
use ark_groth16::{Proof, VerifyingKey};
use rust_crypto_ffi::groth16_bls12381::{encode_proof, encode_public_inputs, encode_vk, vk_digest};
use std::collections::BTreeMap;
use std::fmt::Write as _;

fn decode_hex(text: &str) -> Result<Vec<u8>, String> {
    if text.len() % 2 != 0 {
        return Err("odd-length hex".into());
    }
    let mut out = Vec::with_capacity(text.len() / 2);
    for pair in text.as_bytes().chunks_exact(2) {
        let hi = (pair[0] as char).to_digit(16).ok_or("invalid hex")?;
        let lo = (pair[1] as char).to_digit(16).ok_or("invalid hex")?;
        out.push(((hi << 4) | lo) as u8);
    }
    Ok(out)
}

fn fq(hex: &str) -> Result<Fq, String> {
    let bytes = decode_hex(hex)?;
    if bytes.len() != 48 {
        return Err("Fq coordinate must be 48 bytes".into());
    }
    let value = Fq::from_be_bytes_mod_order(&bytes);
    let mut canonical = value.into_bigint().to_bytes_be();
    canonical.resize(48, 0);
    if canonical != bytes {
        return Err("non-canonical Fq coordinate".into());
    }
    Ok(value)
}

fn fr(hex: &str) -> Result<Fr, String> {
    let bytes = decode_hex(hex)?;
    if bytes.len() != 32 {
        return Err("Fr input must be 32 bytes".into());
    }
    let value = Fr::from_be_bytes_mod_order(&bytes);
    let mut canonical = value.into_bigint().to_bytes_be();
    canonical.resize(32, 0);
    if canonical != bytes {
        return Err("non-canonical Fr input".into());
    }
    Ok(value)
}

fn g1(fields: &[&str]) -> Result<G1Affine, String> {
    if fields.len() != 2 {
        return Err("G1 needs x,y".into());
    }
    let point = G1Affine::new_unchecked(fq(fields[0])?, fq(fields[1])?);
    if !point.is_on_curve() || !point.is_in_correct_subgroup_assuming_on_curve() {
        return Err("invalid G1 point".into());
    }
    Ok(point)
}

fn g2(fields: &[&str]) -> Result<G2Affine, String> {
    if fields.len() != 4 {
        return Err("G2 needs x0,x1,y0,y1".into());
    }
    let x = Fq2::new(fq(fields[0])?, fq(fields[1])?);
    let y = Fq2::new(fq(fields[2])?, fq(fields[3])?);
    let point = G2Affine::new_unchecked(x, y);
    if !point.is_on_curve() || !point.is_in_correct_subgroup_assuming_on_curve() {
        return Err("invalid G2 point".into());
    }
    Ok(point)
}

fn hex(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        write!(&mut out, "{byte:02x}").unwrap();
    }
    out
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let mut args = std::env::args().skip(1);
    let input_path = args.next().ok_or("interchange file required")?;
    let output_path = args.next().ok_or("output fixture path required")?;
    let digest_hex = args.next().ok_or("32-byte circuit digest hex required")?;
    let digest_bytes = decode_hex(&digest_hex)?;
    let circuit_digest: [u8; 32] = digest_bytes
        .try_into()
        .map_err(|_| "circuit digest must be 32 bytes")?;

    let text = std::fs::read_to_string(input_path)?;
    let mut values: BTreeMap<String, String> = BTreeMap::new();
    for line in text.lines() {
        let Some((key, value)) = line.split_once('=') else {
            continue;
        };
        values.insert(key.trim().to_string(), value.trim().to_string());
    }
    let get = |key: &str| -> Result<&str, String> {
        values
            .get(key)
            .map(String::as_str)
            .ok_or_else(|| format!("missing {key}"))
    };
    let parts = |key: &str| -> Result<Vec<&str>, String> { Ok(get(key)?.split(',').collect()) };

    let ic_count: usize = get("IC_COUNT")?.parse()?;
    let mut gamma_abc_g1 = Vec::with_capacity(ic_count);
    for index in 0..ic_count {
        gamma_abc_g1.push(g1(&parts(&format!("IC_{index}"))?)?);
    }
    let vk = VerifyingKey::<Bls12_381> {
        alpha_g1: g1(&parts("VK_ALPHA")?)?,
        beta_g2: g2(&parts("VK_BETA")?)?,
        gamma_g2: g2(&parts("VK_GAMMA")?)?,
        delta_g2: g2(&parts("VK_DELTA")?)?,
        gamma_abc_g1,
    };
    let proof = Proof::<Bls12_381> {
        a: g1(&parts("PROOF_A")?)?,
        b: g2(&parts("PROOF_B")?)?,
        c: g1(&parts("PROOF_C")?)?,
    };
    let public_count = ic_count - 1;
    let mut public = Vec::with_capacity(public_count);
    for index in 0..public_count {
        public.push(fr(get(&format!("PUBLIC_{index}"))?)?);
    }

    let vk_bytes = encode_vk(&vk, &circuit_digest);
    let proof_bytes = encode_proof(&proof, &circuit_digest, &vk_digest(&vk_bytes));
    let input_bytes = encode_public_inputs(&public);
    let status = rust_crypto_ffi::groth16_bls12381::rustcrypto_groth16_bls12381_verify(
        vk_bytes.as_ptr(),
        vk_bytes.len(),
        proof_bytes.as_ptr(),
        proof_bytes.len(),
        input_bytes.as_ptr(),
        input_bytes.len(),
        public.len(),
    );
    if status != 0 {
        return Err(format!("cross-implementation verification failed: {status}").into());
    }

    let output = format!(
        "PROFILE=groth16-bls12381-external-snarkjs-circom\n\
         SOURCE=snarkjs-0.7.6+circom-2.2.3+bls12381\n\
         CIRCUIT_DIGEST={digest_hex}\n\
         VK={}\n\
         PROOF={}\n\
         INPUTS={}\n\
         PUBLIC={}\n",
        hex(&vk_bytes),
        hex(&proof_bytes),
        hex(&input_bytes),
        values
            .iter()
            .filter(|(key, _)| key.starts_with("PUBLIC_"))
            .map(|(_, value)| value.as_str())
            .collect::<Vec<_>>()
            .join(","),
    );
    std::fs::write(output_path, output)?;
    Ok(())
}
