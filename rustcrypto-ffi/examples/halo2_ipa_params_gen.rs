//! Deterministic public `ParamsIPA` artifact generator (BN254 / IPA).
//!
//! Usage:
//! ```text
//! cargo run --locked --release --example halo2_ipa_params_gen -- [out-dir]
//! ```
//!
//! The default output directory is `artifacts` relative to the current
//! directory. For every `k` in `8..=15` the generated files are:
//!
//! * `halo2_ipa_bn254_k{k}_prover.bin` — full upstream `ParamsIPA::write`
//!   payload wrapped in the `RCH2PAR1` container.
//! * `halo2_ipa_bn254_k{k}_verifier.bin` — verifier build artifact. It carries
//!   the same `g || g_lagrange || w || u` point set as the full payload
//!   because the IPA verifier commits public instances in the Lagrange basis.
//! * `halo2_ipa_bn254_k{k}.manifest.json` — pinned metadata, lengths and
//!   digests for that `k`.
//!
//! In addition `halo2_ipa_bn254.manifest.json` lists every `k` / kind entry.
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
    HALO2_IPA_PARAMS_PROFILE_ID, ParamsArtifactKind, embedded_payload_sha256, generate,
    parse_and_validate,
};

const K_FIRST: u32 = 8;
const K_LAST: u32 = 15;

fn hex(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        out.push_str(&format!("{byte:02x}"));
    }
    out
}

fn prover_file(k: u32) -> String {
    format!("halo2_ipa_bn254_k{k}_prover.bin")
}

fn verifier_file(k: u32) -> String {
    format!("halo2_ipa_bn254_k{k}_verifier.bin")
}

struct Generated {
    k: u32,
    kind: ParamsArtifactKind,
    file: String,
    payload_len: u32,
    encoded_len: usize,
    digest: String,
}

fn write_k(out_dir: &PathBuf, k: u32) -> Vec<Generated> {
    let prover = generate(k, ParamsArtifactKind::ProverFull).expect("generate prover artifact");
    let verifier = generate(k, ParamsArtifactKind::Verifier).expect("generate verifier artifact");

    // Independent regeneration must be byte-identical.
    let prover_again =
        generate(k, ParamsArtifactKind::ProverFull).expect("regenerate prover artifact");
    let verifier_again =
        generate(k, ParamsArtifactKind::Verifier).expect("regenerate verifier artifact");
    assert_eq!(prover, prover_again, "prover artifact is not deterministic");
    assert_eq!(
        verifier, verifier_again,
        "verifier artifact is not deterministic"
    );

    let prover_parsed = parse_and_validate(&prover, None).expect("validate prover artifact");
    let verifier_parsed = parse_and_validate(&verifier, None).expect("validate verifier artifact");

    // The artifact files are not committed. The source code pins the approved
    // payload digest per `k`/kind, so a regenerated artifact must match it.
    for (kind, parsed) in [
        (ParamsArtifactKind::ProverFull, &prover_parsed),
        (ParamsArtifactKind::Verifier, &verifier_parsed),
    ] {
        let pinned = embedded_payload_sha256(k, kind)
            .unwrap_or_else(|| panic!("no pinned digest for k={k}, kind={kind:?}"));
        assert_eq!(
            parsed.manifest.payload_sha256, pinned,
            "regenerated artifact digest mismatch for k={k}, kind={kind:?}"
        );
    }

    // The full payload must equal a fresh ParamsIPA::new(k) encoding.
    let reference = ParamsIPA::<G1Affine>::new(k);
    let mut reference_bytes = Vec::new();
    reference
        .write(&mut reference_bytes)
        .expect("serialize reference params");
    let payload_len = prover_parsed.manifest.payload_len as usize;
    assert_eq!(
        &prover[32..32 + payload_len],
        reference_bytes.as_slice(),
        "prover payload differs from ParamsIPA::new(k)"
    );
    assert_eq!(
        prover[32..32 + payload_len],
        verifier[32..32 + payload_len],
        "verifier payload must retain the full point set"
    );

    let prover_path = out_dir.join(prover_file(k));
    let verifier_path = out_dir.join(verifier_file(k));
    let manifest_path = out_dir.join(format!("halo2_ipa_bn254_k{k}.manifest.json"));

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
            "      \"file\": \"{prover_file}\",\n",
            "      \"payload_len\": {prover_payload_len},\n",
            "      \"encoded_len\": {prover_encoded_len},\n",
            "      \"payload_sha256\": \"{prover_digest}\"\n",
            "    }},\n",
            "    \"verifier\": {{\n",
            "      \"kind\": \"verifier\",\n",
            "      \"file\": \"{verifier_file}\",\n",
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
        k = k,
        prover_file = prover_file(k),
        verifier_file = verifier_file(k),
        prover_payload_len = prover_parsed.manifest.payload_len,
        prover_encoded_len = prover_parsed.manifest.encoded_len,
        prover_digest = hex(&prover_parsed.manifest.payload_sha256),
        verifier_payload_len = verifier_parsed.manifest.payload_len,
        verifier_encoded_len = verifier_parsed.manifest.encoded_len,
        verifier_digest = hex(&verifier_parsed.manifest.payload_sha256),
    );
    fs::write(&manifest_path, manifest).expect("write manifest");

    println!("k={k} prover: {}", prover_path.display());
    println!(
        "  payload_len={} encoded_len={} sha256={}",
        prover_parsed.manifest.payload_len,
        prover_parsed.manifest.encoded_len,
        hex(&prover_parsed.manifest.payload_sha256)
    );
    println!("k={k} verifier: {}", verifier_path.display());
    println!(
        "  payload_len={} encoded_len={} sha256={}",
        verifier_parsed.manifest.payload_len,
        verifier_parsed.manifest.encoded_len,
        hex(&verifier_parsed.manifest.payload_sha256)
    );
    println!("k={k} manifest: {}", manifest_path.display());

    vec![
        Generated {
            k,
            kind: ParamsArtifactKind::ProverFull,
            file: prover_file(k),
            payload_len: prover_parsed.manifest.payload_len,
            encoded_len: prover_parsed.manifest.encoded_len,
            digest: hex(&prover_parsed.manifest.payload_sha256),
        },
        Generated {
            k,
            kind: ParamsArtifactKind::Verifier,
            file: verifier_file(k),
            payload_len: verifier_parsed.manifest.payload_len,
            encoded_len: verifier_parsed.manifest.encoded_len,
            digest: hex(&verifier_parsed.manifest.payload_sha256),
        },
    ]
}

fn main() {
    let out_dir: PathBuf = std::env::args()
        .nth(1)
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("artifacts"));
    fs::create_dir_all(&out_dir).expect("create output directory");

    let mut entries = Vec::new();
    for k in K_FIRST..=K_LAST {
        entries.extend(write_k(&out_dir, k));
    }

    let mut manifest = String::new();
    manifest.push_str("{\n");
    manifest.push_str("  \"curve\": \"bn254\",\n");
    manifest.push_str("  \"profile\": \"ipa/halo2-axiom-0.5.3\",\n");
    manifest.push_str(&format!(
        "  \"profile_id\": {},\n",
        HALO2_IPA_PARAMS_PROFILE_ID
    ));
    manifest.push_str(&format!(
        "  \"derivation_revision\": {},\n",
        HALO2_IPA_PARAMS_DERIVATION_REVISION
    ));
    manifest.push_str(&format!(
        "  \"codec_version\": {},\n",
        HALO2_IPA_PARAMS_CODEC_VERSION
    ));
    manifest.push_str(&format!(
        "  \"k_first\": {K_FIRST},\n  \"k_last\": {K_LAST},\n"
    ));
    manifest.push_str("  \"artifacts\": [\n");
    for (index, entry) in entries.iter().enumerate() {
        let comma = if index + 1 == entries.len() { "" } else { "," };
        manifest.push_str(&format!(
            concat!(
                "    {{\n",
                "      \"k\": {},\n",
                "      \"kind\": \"{}\",\n",
                "      \"file\": \"{}\",\n",
                "      \"payload_len\": {},\n",
                "      \"encoded_len\": {},\n",
                "      \"payload_sha256\": \"{}\"\n",
                "    }}{}\n"
            ),
            entry.k,
            entry.kind.as_str(),
            entry.file,
            entry.payload_len,
            entry.encoded_len,
            entry.digest,
            comma,
        ));
    }
    manifest.push_str("  ]\n}\n");

    let manifest_path = out_dir.join("halo2_ipa_bn254.manifest.json");
    fs::write(&manifest_path, manifest).expect("write aggregate manifest");
    println!("aggregate manifest: {}", manifest_path.display());
}
