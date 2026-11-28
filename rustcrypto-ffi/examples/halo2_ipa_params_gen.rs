//! Deterministic public `ParamsIPA` artifact generator (BN254 / IPA).
//!
//! Usage:
//! ```text
//! cargo run --locked --release --example halo2_ipa_params_gen -- [out-dir]
//! ```
//!
//! The default output directory is `artifacts` relative to the current
//! directory. The generated files are:
//!
//! * `halo2_ipa_bn254_k8_prover.bin` — full upstream `ParamsIPA::write` payload.
//! * `halo2_ipa_bn254_k8_verifier.bin` — verifier build artifact. It carries
//!   the same `g || g_lagrange || w || u` point set as the full payload
//!   because the IPA verifier commits public instances in the Lagrange basis.
//! * `halo2_ipa_bn254_k8.manifest.json` — pinned metadata, lengths and digests.
//!
//! This never runs a trusted setup. Everything is derived deterministically
//! from `k` by the vendored `halo2-axiom 0.5.3`.

use std::fs;
use std::path::PathBuf;

use halo2_axiom::halo2curves::bn256::G1Affine;
use halo2_axiom::poly::commitment::{Params, ParamsProver};
use halo2_axiom::poly::ipa::commitment::ParamsIPA;
use rust_crypto_ffi::halo2_ipa_params::{
    HALO2_IPA_PARAMS_CODEC_VERSION, HALO2_IPA_PARAMS_DERIVATION_REVISION,
    HALO2_IPA_PARAMS_PROFILE_ID, ParamsArtifactKind, generate, parse_and_validate,
};

const K: u32 = 8;

fn hex(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        out.push_str(&format!("{byte:02x}"));
    }
    out
}

fn main() {
    let out_dir: PathBuf = std::env::args()
        .nth(1)
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("artifacts"));
    fs::create_dir_all(&out_dir).expect("create output directory");

    let prover = generate(K, ParamsArtifactKind::ProverFull).expect("generate prover artifact");
    let verifier =
        generate(K, ParamsArtifactKind::Verifier).expect("generate verifier artifact");

    // Independent regeneration must be byte-identical.
    let prover_again =
        generate(K, ParamsArtifactKind::ProverFull).expect("regenerate prover artifact");
    let verifier_again =
        generate(K, ParamsArtifactKind::Verifier).expect("regenerate verifier artifact");
    assert_eq!(prover, prover_again, "prover artifact is not deterministic");
    assert_eq!(
        verifier, verifier_again,
        "verifier artifact is not deterministic"
    );

    let prover_parsed = parse_and_validate(&prover, None).expect("validate prover artifact");
    let verifier_parsed = parse_and_validate(&verifier, None).expect("validate verifier artifact");

    // The full payload must equal a fresh ParamsIPA::new(8) encoding.
    let reference = ParamsIPA::<G1Affine>::new(K);
    let mut reference_bytes = Vec::new();
    reference
        .write(&mut reference_bytes)
        .expect("serialize reference params");
    let payload_len = prover_parsed.manifest.payload_len as usize;
    assert_eq!(
        &prover[32..32 + payload_len],
        reference_bytes.as_slice(),
        "prover payload differs from ParamsIPA::new(8)"
    );

    let prover_path = out_dir.join("halo2_ipa_bn254_k8_prover.bin");
    let verifier_path = out_dir.join("halo2_ipa_bn254_k8_verifier.bin");
    let manifest_path = out_dir.join("halo2_ipa_bn254_k8.manifest.json");

    fs::write(&prover_path, &prover).expect("write prover artifact");
    fs::write(&verifier_path, &verifier).expect("write verifier artifact");

    let manifest = format!(
        concat!(
            "{{\n",
            "  \"curve\": \"bn254\",\n",
            "  \"profile\": \"ipa/halo2-axiom-0.5.3\",\n",
            "  \"profile_id\": {profile_id},\n",
            "  \"derivation_revision\": {derivation_revision},\n",
            "  \"codec_version\": {codec_version},\n",
            "  \"k\": {k},\n",
            "  \"artifacts\": {{\n",
            "    \"prover\": {{\n",
            "      \"kind\": \"prover-full\",\n",
            "      \"file\": \"halo2_ipa_bn254_k8_prover.bin\",\n",
            "      \"payload_len\": {prover_payload_len},\n",
            "      \"encoded_len\": {prover_encoded_len},\n",
            "      \"payload_sha256\": \"{prover_digest}\"\n",
            "    }},\n",
            "    \"verifier\": {{\n",
            "      \"kind\": \"verifier\",\n",
            "      \"file\": \"halo2_ipa_bn254_k8_verifier.bin\",\n",
            "      \"payload_len\": {verifier_payload_len},\n",
            "      \"encoded_len\": {verifier_encoded_len},\n",
            "      \"payload_sha256\": \"{verifier_digest}\"\n",
            "    }}\n",
            "  }}\n",
            "}}\n"
        ),
        profile_id = HALO2_IPA_PARAMS_PROFILE_ID,
        derivation_revision = HALO2_IPA_PARAMS_DERIVATION_REVISION,
        codec_version = HALO2_IPA_PARAMS_CODEC_VERSION,
        k = K,
        prover_payload_len = prover_parsed.manifest.payload_len,
        prover_encoded_len = prover_parsed.manifest.encoded_len,
        prover_digest = hex(&prover_parsed.manifest.payload_sha256),
        verifier_payload_len = verifier_parsed.manifest.payload_len,
        verifier_encoded_len = verifier_parsed.manifest.encoded_len,
        verifier_digest = hex(&verifier_parsed.manifest.payload_sha256),
    );
    fs::write(&manifest_path, manifest).expect("write manifest");

    println!("prover:   {}", prover_path.display());
    println!(
        "  payload_len={} encoded_len={} sha256={}",
        prover_parsed.manifest.payload_len,
        prover_parsed.manifest.encoded_len,
        hex(&prover_parsed.manifest.payload_sha256)
    );
    println!("verifier: {}", verifier_path.display());
    println!(
        "  payload_len={} encoded_len={} sha256={}",
        verifier_parsed.manifest.payload_len,
        verifier_parsed.manifest.encoded_len,
        hex(&verifier_parsed.manifest.payload_sha256)
    );
    println!("manifest: {}", manifest_path.display());
}
