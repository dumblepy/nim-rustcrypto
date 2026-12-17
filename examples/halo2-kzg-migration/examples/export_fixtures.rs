//! Exports the checked-in public fixtures for the two migrated Pasta/IPA
//! circuits `0x2_1001` (single instance) and `0x2_1002` (multi instance).
//!
//! Only public proof / public-instance / digest / manifest artifacts are
//! written.  The synthetic witnesses (`x = 42` and `start = 1`) are constructed
//! in memory here and are **never** written to disk or printed.  No witness,
//! proving key, secret, or legacy BN254 bytes are exported.
//!
//! Usage:
//!
//! ```text
//! cargo run --locked --release --example export_fixtures -- [out-dir]
//! ```
//!
//! Without an output path the destination defaults to
//! `<CARGO_MANIFEST_DIR>/../../tests/fixtures/halo2_kzg_migration`.

use std::path::{Path, PathBuf};

use halo2_proofs::pasta::Fp;
use rust_crypto_ffi::zakura::codec::{encode_field, sha256};
use rust_crypto_ffi::zakura::external::{
    ApprovedCircuit, encode_external_instances, prepare_external, prove_external,
};
use rust_crypto_ffi::zakura::profile::DIGEST_LEN;
use rust_crypto_ffi::zakura::registry::{self, DigestKind};

use halo2_kzg_migration::multi::{
    CIRCUIT_DIGEST as MULTI_DIGEST, CIRCUIT_ID as MULTI_ID, MultiInstanceCircuit,
    WITNESS_LEN as MULTI_WITNESS_LEN,
};
use halo2_kzg_migration::single::{
    CIRCUIT_DIGEST as SINGLE_DIGEST, CIRCUIT_ID as SINGLE_ID, SingleInstanceCircuit,
    WITNESS_LEN as SINGLE_WITNESS_LEN,
};

fn hex_lower(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        out.push_str(&format!("{byte:02x}"));
    }
    out
}

fn write_digest(path: &Path, bytes: &[u8; DIGEST_LEN]) -> Vec<u8> {
    let mut text = String::with_capacity(65);
    text.push_str(&hex_lower(bytes));
    text.push('\n');
    let text_bytes = text.into_bytes();
    std::fs::write(path, &text_bytes).expect("write digest fixture");
    text_bytes
}

struct FileEntry {
    bytes: usize,
    file: String,
    sha256: String,
    hex: Option<String>,
}

impl FileEntry {
    fn new(file: &str, bytes: &[u8], digest_hex: Option<&[u8; DIGEST_LEN]>) -> Self {
        Self {
            bytes: bytes.len(),
            file: file.to_string(),
            sha256: hex_lower(&sha256(bytes)),
            hex: digest_hex.map(|digest| hex_lower(digest)),
        }
    }

    fn render(&self, indent: &str) -> String {
        let mut out = String::new();
        out.push_str("{\n");
        out.push_str(&format!("{indent}  \"bytes\": {},\n", self.bytes));
        if let Some(hex) = &self.hex {
            out.push_str(&format!("{indent}  \"hex\": \"{hex}\",\n"));
        }
        out.push_str(&format!("{indent}  \"file\": \"{}\",\n", self.file));
        out.push_str(&format!("{indent}  \"sha256\": \"{}\"\n", self.sha256));
        out.push_str(&format!("{indent}}}"));
        out
    }
}

struct Exported {
    proof: FileEntry,
    instances: FileEntry,
    vk_digest: FileEntry,
    params_digest: FileEntry,
}

fn export<C: ApprovedCircuit>(
    out_dir: &Path,
    stem: &str,
    k: u32,
    witness: &[u8],
    instance_columns: &[Vec<Fp>],
) -> Exported
where
    C::Config: Send,
{
    let profile = C::PROFILE;
    let encoded_instances =
        encode_external_instances::<C>(k, instance_columns).expect("encode fixture instances");
    assert_eq!(witness.len(), profile.witness_len);

    let handle = prepare_external::<C>(k).expect("prepare external circuit");
    let proof = prove_external::<C>(handle, witness, &encoded_instances)
        .expect("prove external circuit");
    assert!(
        registry::verify(handle, &proof, &encoded_instances).expect("verify honest proof"),
        "{stem}: honest proof must verify"
    );
    let params_digest =
        registry::digest_for_handle(handle, DigestKind::Params).expect("params digest");
    let vk_digest =
        registry::digest_for_handle(handle, DigestKind::VerifyingKey).expect("vk digest");
    registry::release(handle).expect("release external handle");

    let proof_name = format!("{stem}.proof");
    let instances_name = format!("{stem}.instances");
    let vk_name = format!("{stem}.vk_digest");
    let params_name = format!("{stem}.params_digest");

    std::fs::write(out_dir.join(&proof_name), &proof).expect("write proof fixture");
    std::fs::write(out_dir.join(&instances_name), &encoded_instances)
        .expect("write instances fixture");
    let vk_bytes = write_digest(&out_dir.join(&vk_name), &vk_digest);
    let params_bytes = write_digest(&out_dir.join(&params_name), &params_digest);

    println!(
        "exported=0x{:x} stem={stem} k={k} witness_bytes={} public_bytes={} \
         proof_bytes={} verified=true",
        profile.circuit_id,
        witness.len(),
        encoded_instances.len(),
        proof.len(),
    );

    Exported {
        proof: FileEntry::new(&proof_name, &proof, None),
        instances: FileEntry::new(&instances_name, &encoded_instances, None),
        vk_digest: FileEntry::new(&vk_name, &vk_bytes, Some(&vk_digest)),
        params_digest: FileEntry::new(&params_name, &params_bytes, Some(&params_digest)),
    }
}

fn render_circuit(
    indent: &str,
    description: &str,
    key: &str,
    profile_name: &str,
    circuit_id: u32,
    digest: &[u8; DIGEST_LEN],
    k: u32,
    min_k: u32,
    max_k: u32,
    witness_len: usize,
    instance_columns: &[usize],
    public_value_columns: &[Vec<u64>],
    exported: &Exported,
) -> String {
    let total_public: usize = instance_columns.iter().sum();
    let columns_json = instance_columns
        .iter()
        .map(|value| value.to_string())
        .collect::<Vec<_>>()
        .join(", ");
    let public_columns_json = public_value_columns
        .iter()
        .map(|column| {
            let values = column
                .iter()
                .map(|value| format!("\"{}\"", hex_lower(&encode_field(Fp::from(*value)))))
                .collect::<Vec<_>>()
                .join(", ");
            format!("[{values}]")
        })
        .collect::<Vec<_>>()
        .join(", ");
    format!(
        "{indent}\"{key}\": {{\n\
         {indent}  \"description\": \"{description}\",\n\
         {indent}  \"circuit_digest\": \"{}\",\n\
         {indent}  \"circuit_id\": {circuit_id},\n\
         {indent}  \"circuit_version\": 1,\n\
         {indent}  \"fixture_k\": {k},\n\
         {indent}  \"instance_columns\": [{columns_json}],\n\
         {indent}  \"instances\": {},\n\
         {indent}  \"k_max\": {max_k},\n\
         {indent}  \"k_min\": {min_k},\n\
         {indent}  \"name\": \"{profile_name}\",\n\
         {indent}  \"params_digest\": {},\n\
         {indent}  \"proof\": {},\n\
         {indent}  \"public_values\": {total_public},\n\
         {indent}  \"public_value_columns_be_hex\": [{public_columns_json}],\n\
         {indent}  \"vk_digest\": {},\n\
         {indent}  \"witness_len\": {witness_len}\n\
         {indent}}}",
        hex_lower(digest),
        exported.instances.render(&format!("{indent}  ")),
        exported.params_digest.render(&format!("{indent}  ")),
        exported.proof.render(&format!("{indent}  ")),
        exported.vk_digest.render(&format!("{indent}  ")),
    )
}

fn main() {
    let out_dir: PathBuf = match std::env::args().nth(1) {
        Some(arg) => PathBuf::from(arg),
        None => Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../tests/fixtures/halo2_kzg_migration"),
    };
    std::fs::create_dir_all(&out_dir).expect("create fixture output directory");

    let single_value = Fp::from(42u64);
    let single_witness = encode_field(single_value);
    let single_columns = vec![vec![single_value]];
    let single = export::<SingleInstanceCircuit>(
        &out_dir,
        "single",
        8,
        &single_witness,
        &single_columns,
    );
    assert_eq!(single_witness.len(), SINGLE_WITNESS_LEN);

    let multi_start = Fp::from(1u64);
    let multi_witness = encode_field(multi_start);
    let multi_columns = vec![
        vec![Fp::from(1u64), Fp::from(2u64)],
        vec![Fp::from(2u64), Fp::from(4u64)],
    ];
    let multi =
        export::<MultiInstanceCircuit>(&out_dir, "multi", 10, &multi_witness, &multi_columns);
    assert_eq!(multi_witness.len(), MULTI_WITNESS_LEN);

    let single_block = render_circuit(
        "    ",
        "Single advice cell constrained to one public instance value (migrated from legacy Halo2 KZG/BN254 single fixture).",
        "single",
        halo2_kzg_migration::single::NAME,
        SINGLE_ID,
        &SINGLE_DIGEST,
        8,
        8,
        10,
        SINGLE_WITNESS_LEN,
        &[1],
        &[vec![42]],
        &single,
    );
    let multi_block = render_circuit(
        "    ",
        "256-row two-advice/two-instance circuit with advice1 = 2*advice0 and next-row arithmetic progression over Pasta Fp (migrated from legacy Halo2 KZG/BN254 multi fixture).",
        "multi",
        halo2_kzg_migration::multi::NAME,
        MULTI_ID,
        &MULTI_DIGEST,
        10,
        10,
        12,
        MULTI_WITNESS_LEN,
        &[2, 2],
        &[vec![1, 2], vec![2, 4]],
        &multi,
    );

    let manifest = format!(
        "{{\n\
         \x20 \"circuits\": {{\n{single_block},\n{multi_block}\n  }},\n\
         \x20 \"description\": \"Public proof/instances/vk_digest/params_digest fixtures for the experimental Pasta/IPA migration of the legacy Halo2 KZG/BN254 single and multi instance statements. No witness, proving key, secret, or legacy BN254 bytes are stored here.\",\n\
         \x20 \"generator\": \"cargo run --locked --release --example export_fixtures -- [out-dir] (from examples/halo2-kzg-migration)\",\n\
         \x20 \"revision\": \"halo2-kzg-migration-pasta-ipa-fixtures-v1\",\n\
         \x20 \"schemaVersion\": 1,\n\
         \x20 \"statement_descriptions\": {{\n\
         \x20   \"single\": \"k=8 witness x=42 (canonical Fp), public instance column 0 = [42], advice cell equal to instance 0.\",\n\
         \x20   \"multi\": \"k=10 witness start=1 (canonical Fp), 256 rows advice0[r]=start+r, advice1[r]=2*advice0[r], public instance column 0 = [1,2], column 1 = [2,4].\"\n\
         \x20 }},\n\
         \x20 \"witness_policy\": \"No witness or secret material is written to fixture files, manifest, logs, or provenance. Witness values listed in statement_descriptions are deterministic test-only synthetic statements and are never stored in fixtures.\"\n\
         }}\n"
    );
    std::fs::write(out_dir.join("manifest.json"), manifest).expect("write manifest fixture");

    println!("halo2_kzg_migration_fixture_export=ok out={}", out_dir.display());
}
