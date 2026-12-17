//! Exports the checked-in public fixtures for the migrated Pasta/IPA circuits:
//! `0x2_1001` version 1 (single instance, unchanged) and `0x2_1002` version 2
//! (multi instance common statement with 16-bit range constraints).
//!
//! Only public proof / public-instance / digest / manifest artifacts are
//! written.  The synthetic witnesses (`x = 42` and `s = 1`) are constructed in
//! memory here and are **never** written to disk or printed.  No witness,
//! proving key, secret, or legacy BN254 bytes are exported.
//!
//! The existing `single_v1.*` fixture is preserved byte-for-byte when it is
//! present and still verifies for the unchanged single circuit.  Historical
//! multi v1 bytes under `history/multi_v1.*` are preserved (copied from the
//! checked-in history when exporting to a fresh directory) and recorded as
//! historical in the manifest; they are never accepted as current fixtures.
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
    CIRCUIT_DIGEST as MULTI_DIGEST, CIRCUIT_ID as MULTI_ID, CIRCUIT_VERSION as MULTI_VERSION,
    MultiInstanceCircuit, WITNESS_LEN as MULTI_WITNESS_LEN,
};
use halo2_kzg_migration::single::{
    CIRCUIT_DIGEST as SINGLE_DIGEST, CIRCUIT_ID as SINGLE_ID,
    CIRCUIT_VERSION as SINGLE_VERSION, SingleInstanceCircuit,
    WITNESS_LEN as SINGLE_WITNESS_LEN,
};

const FIXTURE_REVISION: &str = "halo2-kzg-migration-pasta-ipa-fixtures-v2";
const HISTORY_FILES: [&str; 4] = [
    "history/multi_v1.proof",
    "history/multi_v1.instances",
    "history/multi_v1.vk_digest",
    "history/multi_v1.params_digest",
];

fn hex_lower(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        out.push_str(&format!("{byte:02x}"));
    }
    out
}

fn canonical_digest_text(bytes: &[u8; DIGEST_LEN]) -> Vec<u8> {
    format!("{}\n", hex_lower(bytes)).into_bytes()
}

fn write_digest(path: &Path, bytes: &[u8; DIGEST_LEN]) -> Vec<u8> {
    let text_bytes = canonical_digest_text(bytes);
    std::fs::write(path, &text_bytes).expect("write digest fixture");
    text_bytes
}

fn digest_text_hex(bytes: &[u8]) -> String {
    let text = std::str::from_utf8(bytes).expect("digest fixture utf8");
    assert_eq!(text.len(), 65, "digest fixture must be 64 hex + newline");
    assert!(text.ends_with('\n'));
    let hex = &text[..64];
    assert!(hex.bytes().all(|byte| byte.is_ascii_hexdigit()));
    assert_eq!(hex, hex.to_ascii_lowercase());
    hex.to_string()
}

struct FileEntry {
    bytes: usize,
    file: String,
    sha256: String,
    hex: Option<String>,
}

impl FileEntry {
    fn new(file: &str, bytes: &[u8], digest_hex: Option<&str>) -> Self {
        Self {
            bytes: bytes.len(),
            file: file.to_string(),
            sha256: hex_lower(&sha256(bytes)),
            hex: digest_hex.map(str::to_string),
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

fn write_exported(
    out_dir: &Path,
    stem: &str,
    proof: Vec<u8>,
    instances: Vec<u8>,
    vk_digest: &[u8; DIGEST_LEN],
    params_digest: &[u8; DIGEST_LEN],
) -> Exported {
    let proof_name = format!("{stem}.proof");
    let instances_name = format!("{stem}.instances");
    let vk_name = format!("{stem}.vk_digest");
    let params_name = format!("{stem}.params_digest");

    std::fs::write(out_dir.join(&proof_name), &proof).expect("write proof fixture");
    std::fs::write(out_dir.join(&instances_name), &instances).expect("write instances fixture");
    let vk_bytes = write_digest(&out_dir.join(&vk_name), vk_digest);
    let params_bytes = write_digest(&out_dir.join(&params_name), params_digest);

    let vk_hex = hex_lower(vk_digest);
    let params_hex = hex_lower(params_digest);
    Exported {
        proof: FileEntry::new(&proof_name, &proof, None),
        instances: FileEntry::new(&instances_name, &instances, None),
        vk_digest: FileEntry::new(&vk_name, &vk_bytes, Some(&vk_hex)),
        params_digest: FileEntry::new(&params_name, &params_bytes, Some(&params_hex)),
    }
}

fn export_fresh<C: ApprovedCircuit>(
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

    println!(
        "exported=0x{:x} version={} stem={stem} k={k} witness_bytes={} public_bytes={} \
         proof_bytes={} verified=true fresh=true",
        profile.circuit_id,
        profile.circuit_version,
        witness.len(),
        encoded_instances.len(),
        proof.len(),
    );

    write_exported(
        out_dir,
        stem,
        proof,
        encoded_instances,
        &vk_digest,
        &params_digest,
    )
}

/// Preserve an existing unchanged single fixture when it still verifies;
/// otherwise generate a fresh public proof for a new output directory.
fn export_single_preserving(
    out_dir: &Path,
    stem: &str,
    k: u32,
    witness: &[u8],
    instance_columns: &[Vec<Fp>],
) -> Exported {
    let encoded_instances = encode_external_instances::<SingleInstanceCircuit>(k, instance_columns)
        .expect("encode single fixture instances");
    assert_eq!(witness.len(), SINGLE_WITNESS_LEN);
    let handle = prepare_external::<SingleInstanceCircuit>(k).expect("prepare single");
    let params_digest =
        registry::digest_for_handle(handle, DigestKind::Params).expect("params digest");
    let vk_digest =
        registry::digest_for_handle(handle, DigestKind::VerifyingKey).expect("vk digest");

    let proof_path = out_dir.join(format!("{stem}.proof"));
    let instances_path = out_dir.join(format!("{stem}.instances"));
    let vk_path = out_dir.join(format!("{stem}.vk_digest"));
    let params_path = out_dir.join(format!("{stem}.params_digest"));

    let existing = (|| -> Option<(Vec<u8>, Vec<u8>, Vec<u8>, Vec<u8>)> {
        let proof = std::fs::read(&proof_path).ok()?;
        let instances = std::fs::read(&instances_path).ok()?;
        let vk_bytes = std::fs::read(&vk_path).ok()?;
        let params_bytes = std::fs::read(&params_path).ok()?;
        if instances != encoded_instances {
            return None;
        }
        if digest_text_hex(&vk_bytes) != hex_lower(&vk_digest)
            || digest_text_hex(&params_bytes) != hex_lower(&params_digest)
        {
            return None;
        }
        if !registry::verify_pinned(handle, &vk_digest, &proof, &instances).ok()? {
            return None;
        }
        Some((proof, instances, vk_bytes, params_bytes))
    })();

    let exported = match existing {
        Some((proof, instances, vk_bytes, params_bytes)) => {
            let vk_hex = hex_lower(&vk_digest);
            let params_hex = hex_lower(&params_digest);
            let proof_name = format!("{stem}.proof");
            let instances_name = format!("{stem}.instances");
            let vk_name = format!("{stem}.vk_digest");
            let params_name = format!("{stem}.params_digest");
            let exported = Exported {
                proof: FileEntry::new(&proof_name, &proof, None),
                instances: FileEntry::new(&instances_name, &instances, None),
                vk_digest: FileEntry::new(&vk_name, &vk_bytes, Some(&vk_hex)),
                params_digest: FileEntry::new(&params_name, &params_bytes, Some(&params_hex)),
            };
            println!(
                "exported=0x{:x} version={} stem={stem} k={k} witness_bytes={} public_bytes={} \
                 proof_bytes={} verified=true fresh=false preserved=true",
                SINGLE_ID,
                SINGLE_VERSION,
                witness.len(),
                instances.len(),
                proof.len(),
            );
            exported
        }
        None => {
            let proof = prove_external::<SingleInstanceCircuit>(handle, witness, &encoded_instances)
                .expect("prove single");
            assert!(
                registry::verify(handle, &proof, &encoded_instances).expect("verify single proof"),
                "{stem}: honest proof must verify"
            );
            println!(
                "exported=0x{:x} version={} stem={stem} k={k} witness_bytes={} public_bytes={} \
                 proof_bytes={} verified=true fresh=true",
                SINGLE_ID,
                SINGLE_VERSION,
                witness.len(),
                encoded_instances.len(),
                proof.len(),
            );
            write_exported(
                out_dir,
                stem,
                proof,
                encoded_instances,
                &vk_digest,
                &params_digest,
            )
        }
    };
    registry::release(handle).expect("release single handle");
    exported
}

fn ensure_history(out_dir: &Path) {
    let history_dir = out_dir.join("history");
    let source_history = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../tests/fixtures/halo2_kzg_migration/history");
    std::fs::create_dir_all(&history_dir).expect("create history directory");
    for file in HISTORY_FILES {
        let name = file.strip_prefix("history/").expect("history prefix");
        let dest = history_dir.join(name);
        if !dest.exists() {
            let src = source_history.join(name);
            std::fs::copy(&src, &dest).unwrap_or_else(|error| {
                panic!(
                    "missing historical fixture {} and copy from {} failed: {error}",
                    dest.display(),
                    src.display()
                )
            });
        }
    }
}

fn render_history_block(
    out_dir: &Path,
    indent: &str,
) -> String {
    let mut entries = Vec::new();
    for file in HISTORY_FILES {
        let path = out_dir.join(file);
        let bytes = std::fs::read(&path)
            .unwrap_or_else(|error| panic!("read historical fixture {}: {error}", path.display()));
        let digest_hex = if file.ends_with(".vk_digest") || file.ends_with(".params_digest") {
            Some(digest_text_hex(&bytes))
        } else {
            None
        };
        entries.push(FileEntry::new(file, &bytes, digest_hex.as_deref()));
    }
    let instances = entries[1].render(&format!("{indent}  "));
    let params_digest = entries[3].render(&format!("{indent}  "));
    let proof = entries[0].render(&format!("{indent}  "));
    let vk_digest = entries[2].render(&format!("{indent}  "));
    let value1 = hex_lower(&encode_field(Fp::from(1u64)));
    let value2 = hex_lower(&encode_field(Fp::from(2u64)));
    let value4 = hex_lower(&encode_field(Fp::from(4u64)));
    format!(
        "{indent}\"multi_v1\": {{\n\
         {indent}  \"status\": \"historical_superseded_rejected_by_v2\",\n\
         {indent}  \"note\": \"Historical multi v1 fixture preserved only for rejection/regression tests; not a current fixture and rejected by the 0x2_1002 version 2 profile.\",\n\
         {indent}  \"circuit_id\": 135170,\n\
         {indent}  \"circuit_version\": 1,\n\
         {indent}  \"fixture_k\": 10,\n\
         {indent}  \"instance_columns\": [2, 2],\n\
         {indent}  \"public_values\": 4,\n\
         {indent}  \"public_value_columns_be_hex\": [[\"{value1}\", \"{value2}\"], [\"{value2}\", \"{value4}\"]],\n\
         {indent}  \"name\": \"halo2-kzg-multi-ipa-migration\",\n\
         {indent}  \"circuit_digest\": \"{}\",\n\
         {indent}  \"instances\": {},\n\
         {indent}  \"params_digest\": {},\n\
         {indent}  \"proof\": {},\n\
         {indent}  \"vk_digest\": {}\n\
         {indent}}}",
        "b2".repeat(32),
        instances,
        params_digest,
        proof,
        vk_digest,
    )
}

fn render_circuit(
    indent: &str,
    description: &str,
    key: &str,
    profile_name: &str,
    circuit_id: u32,
    circuit_version: u32,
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
         {indent}  \"circuit_version\": {circuit_version},\n\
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
    ensure_history(&out_dir);

    let single_value = Fp::from(42u64);
    let single_witness = encode_field(single_value);
    let single_columns = vec![vec![single_value]];
    let single = export_single_preserving(
        &out_dir,
        "single_v1",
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
    let multi = export_fresh::<MultiInstanceCircuit>(
        &out_dir,
        "multi_v2",
        10,
        &multi_witness,
        &multi_columns,
    );
    assert_eq!(multi_witness.len(), MULTI_WITNESS_LEN);

    let single_block = render_circuit(
        "    ",
        "Single advice cell constrained to one public instance value (unchanged v1 Pasta/IPA migration circuit and fixture).",
        "single",
        halo2_kzg_migration::single::NAME,
        SINGLE_ID,
        SINGLE_VERSION,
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
        "256-row common multi statement over Pasta Fp: copy rows 0/1 to two instance columns, b[r] = 2*a[r] on all rows, a[r+1] = a[r] + 1 on rows 0..254 without row-255 wraparound, and a[r] 16-bit unsigned on all rows via 16 boolean bit columns plus recomposition (no lookup tables).",
        "multi",
        halo2_kzg_migration::multi::NAME,
        MULTI_ID,
        MULTI_VERSION,
        &MULTI_DIGEST,
        10,
        10,
        12,
        MULTI_WITNESS_LEN,
        &[2, 2],
        &[vec![1, 2], vec![2, 4]],
        &multi,
    );
    let history_block = render_history_block(&out_dir, "    ");

    let manifest = format!(
        "{{\n\
         \x20 \"circuits\": {{\n{single_block},\n{multi_block}\n  }},\n\
         \x20 \"description\": \"Versioned public proof/instances/vk_digest/params_digest fixtures for the experimental Pasta/IPA migration: current single v1 (0x2_1001) and current multi v2 common statement (0x2_1002 version 2), plus historical multi v1 metadata/files under history/. No witness, proving key, secret, or legacy BN254 bytes are stored here.\",\n\
         \x20 \"generator\": \"cargo run --locked --release --example export_fixtures -- [out-dir] (from examples/halo2-kzg-migration)\",\n\
         \x20 \"history\": {{\n{history_block}\n  }},\n\
         \x20 \"revision\": \"{FIXTURE_REVISION}\",\n\
         \x20 \"schemaVersion\": 1,\n\
         \x20 \"statement_descriptions\": {{\n\
         \x20   \"single\": \"k=8 witness x=42 (canonical Fp), public instance column 0 = [42], advice cell equal to instance 0 (v1 unchanged).\",\n\
         \x20   \"multi\": \"k=10 witness s=1 (canonical Fp), 256 rows a[r]=s+r, b[r]=2*a[r], copy a[0]/a[1] and b[0]/b[1] to public columns [1,2] and [2,4], progression a[r+1]=a[r]+1 for rows 0..254 with no row-255 wraparound, all rows a[r] 16-bit unsigned via 16 boolean bits + recomposition; b max integer 131070 (not 16-bit); boundary s=0 and s=65280 valid, s=65281 invalid.\"\n\
         \x20 }},\n\
         \x20 \"witness_policy\": \"No witness or secret material is written to fixture files, manifest, logs, or provenance. Witness values listed in statement_descriptions are deterministic test-only synthetic statements and are never stored in fixtures.\"\n\
         }}\n"
    );
    std::fs::write(out_dir.join("manifest.json"), manifest).expect("write manifest fixture");

    println!("halo2_kzg_migration_fixture_export=ok out={}", out_dir.display());
}
