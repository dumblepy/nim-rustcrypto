//! Exports the checked-in public fixtures for the three migrated Pasta/IPA
//! circuits:
//! - `0x2_2001` version 1 (`add`),
//! - `0x2_2002` version 1 (`mul_add`),
//! - `0x2_2003` version 1 (`u128` conservation).
//!
//! Only public proof / public-instance / digest / manifest artifacts are
//! written. The deterministic synthetic witnesses (`a=3,b=5`, `a=3,b=5`,
//! `in0=7,in1=11,out0=5,out1=13`) are constructed in memory here and are never
//! written to disk or printed. No witness, proving key, secret, or legacy
//! PLONK/BN254 bytes are exported.
//!
//! Usage:
//!
//! ```text
//! cargo run --locked --release --example export_fixtures -- [out-dir]
//! ```
//!
//! Without an output path the destination defaults to
//! `<CARGO_MANIFEST_DIR>/../../tests/fixtures/plonk_bn254_migration`.

use std::path::{Path, PathBuf};

use halo2_proofs::pasta::Fp;
use rust_crypto_ffi::zakura::codec::{encode_field, sha256};
use rust_crypto_ffi::zakura::external::{
    ApprovedCircuit, encode_external_instances, prepare_external, prove_external,
};
use rust_crypto_ffi::zakura::profile::DIGEST_LEN;
use rust_crypto_ffi::zakura::registry::{self, DigestKind};

use plonk_bn254_migration::add::{
    CIRCUIT_DIGEST as ADD_DIGEST, CIRCUIT_ID as ADD_ID, CIRCUIT_VERSION as ADD_VERSION,
    AddCircuit, INSTANCE_COLUMNS as ADD_INSTANCE_COLUMNS, MAX_K as ADD_MAX_K,
    MIN_K as ADD_MIN_K, WITNESS_LEN as ADD_WITNESS_LEN,
};
use plonk_bn254_migration::mul_add::{
    CIRCUIT_DIGEST as MUL_ADD_DIGEST, CIRCUIT_ID as MUL_ADD_ID,
    CIRCUIT_VERSION as MUL_ADD_VERSION, INSTANCE_COLUMNS as MUL_ADD_INSTANCE_COLUMNS,
    MAX_K as MUL_ADD_MAX_K, MIN_K as MUL_ADD_MIN_K, MulAddCircuit,
    WITNESS_LEN as MUL_ADD_WITNESS_LEN,
};
use plonk_bn254_migration::u128_conservation::{
    CIRCUIT_DIGEST as U128_DIGEST, CIRCUIT_ID as U128_ID, CIRCUIT_VERSION as U128_VERSION,
    INSTANCE_COLUMNS as U128_INSTANCE_COLUMNS, MAX_K as U128_MAX_K, MIN_K as U128_MIN_K,
    U128ConservationCircuit, WITNESS_LEN as U128_WITNESS_LEN,
};

const FIXTURE_REVISION: &str = "plonk-bn254-migration-pasta-ipa-fixtures-v1";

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

#[allow(clippy::too_many_arguments)]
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
    witness_schema: &str,
    public_schema: &str,
    gate_constraints: &str,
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
         {indent}  \"gate_constraints\": \"{gate_constraints}\",\n\
         {indent}  \"instance_columns\": [{columns_json}],\n\
         {indent}  \"instances\": {},\n\
         {indent}  \"k_max\": {max_k},\n\
         {indent}  \"k_min\": {min_k},\n\
         {indent}  \"name\": \"{profile_name}\",\n\
         {indent}  \"params_digest\": {},\n\
         {indent}  \"proof\": {},\n\
         {indent}  \"public_schema\": \"{public_schema}\",\n\
         {indent}  \"public_values\": {total_public},\n\
         {indent}  \"public_value_columns_be_hex\": [{public_columns_json}],\n\
         {indent}  \"vk_digest\": {},\n\
         {indent}  \"witness_len\": {witness_len},\n\
         {indent}  \"witness_schema\": \"{witness_schema}\"\n\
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
            .join("../../tests/fixtures/plonk_bn254_migration"),
    };
    std::fs::create_dir_all(&out_dir).expect("create fixture output directory");

    let add_witness = [
        encode_field(Fp::from(3u64)),
        encode_field(Fp::from(5u64)),
    ]
    .concat();
    let add = export_fresh::<AddCircuit>(
        &out_dir,
        "add_v1",
        8,
        &add_witness,
        &[vec![Fp::from(8u64)]],
    );
    assert_eq!(add_witness.len(), ADD_WITNESS_LEN);

    let mul_add_witness = [
        encode_field(Fp::from(3u64)),
        encode_field(Fp::from(5u64)),
    ]
    .concat();
    let mul_add = export_fresh::<MulAddCircuit>(
        &out_dir,
        "mul_add_v1",
        8,
        &mul_add_witness,
        &[vec![Fp::from(18u64)]],
    );
    assert_eq!(mul_add_witness.len(), MUL_ADD_WITNESS_LEN);

    let mut u128_witness = Vec::with_capacity(U128_WITNESS_LEN);
    for value in [7u128, 11, 5, 13] {
        u128_witness.extend_from_slice(&value.to_le_bytes());
    }
    let u128_export = export_fresh::<U128ConservationCircuit>(
        &out_dir,
        "u128_conservation_v1",
        9,
        &u128_witness,
        &[vec![Fp::from(18u64), Fp::from(18u64)]],
    );
    assert_eq!(u128_witness.len(), U128_WITNESS_LEN);

    let add_block = render_circuit(
        "    ",
        "Legacy PLONK/BN254 addition relation restated over Pasta Fp; fresh VK/params/proof.",
        "add",
        plonk_bn254_migration::add::NAME,
        ADD_ID,
        ADD_VERSION,
        &ADD_DIGEST,
        8,
        ADD_MIN_K,
        ADD_MAX_K,
        ADD_WITNESS_LEN,
        ADD_INSTANCE_COLUMNS,
        &[vec![8]],
        "64 bytes: canonical BE Fp a (32) || canonical BE Fp b (32); wrong length/noncanonical rejected",
        "one instance column [1] holding c (canonical BE Fp)",
        "row0 gate a+b-c=0; row0 cells a,b,c copied to row1 via constrain_equal; row1 reuse gate a_copy+b_copy-c_copy=0; public c",
        &add,
    );
    let mul_add_block = render_circuit(
        "    ",
        "Legacy PLONKish mul-add relation restated over Pasta Fp; fresh VK/params/proof.",
        "mul_add",
        plonk_bn254_migration::mul_add::NAME,
        MUL_ADD_ID,
        MUL_ADD_VERSION,
        &MUL_ADD_DIGEST,
        8,
        MUL_ADD_MIN_K,
        MUL_ADD_MAX_K,
        MUL_ADD_WITNESS_LEN,
        MUL_ADD_INSTANCE_COLUMNS,
        &[vec![18]],
        "64 bytes: canonical BE Fp a (32) || canonical BE Fp b (32); wrong length/noncanonical rejected",
        "one instance column [1] holding c (canonical BE Fp)",
        "row0 gate a*b-m=0; row1 copies a and m via constrain_equal; row1 gate m_copy+a_copy-c=0; public c",
        &mul_add,
    );
    let u128_block = render_circuit(
        "    ",
        "Legacy u128 2-in/2-out conservation relation restated over Pasta Fp with 16-bit limbs and checked carries.",
        "u128",
        plonk_bn254_migration::u128_conservation::NAME,
        U128_ID,
        U128_VERSION,
        &U128_DIGEST,
        9,
        U128_MIN_K,
        U128_MAX_K,
        U128_WITNESS_LEN,
        U128_INSTANCE_COLUMNS,
        &[vec![18, 18]],
        "64 bytes: four little-endian u128 values in0 || in1 || out0 || out1 (16 bytes each)",
        "one instance column [2] holding [total_in, total_out] (canonical BE Fp)",
        "four amounts and two totals decomposed into 8 x 16-bit limbs; 16 boolean bit columns plus recomposition gate per limb; assembled values; two checked 8-limb additions with boolean carries, carry[0]=0 and carry[8]=0 rejecting overflow; total_in == total_out via constrain_equal; both totals constrained to public instances",
        &u128_export,
    );

    let manifest = format!(
        "{{\n\
         \x20 \"circuits\": {{\n{add_block},\n{mul_add_block},\n{u128_block}\n  }},\n\
         \x20 \"description\": \"Versioned public proof/instances/vk_digest/params_digest fixtures for the experimental Pasta/Vesta Fp Zakura IPA migration of legacy PLONK/BN254 addition, mul-add, and 2-in/2-out u128 conservation statements. No witness, proving key, secret, or legacy BN254 bytes are stored here.\",\n\
         \x20 \"generator\": \"cargo run --locked --release --example export_fixtures -- [out-dir] (from examples/plonk-bn254-migration)\",\n\
         \x20 \"revision\": \"{FIXTURE_REVISION}\",\n\
         \x20 \"schemaVersion\": 1,\n\
         \x20 \"statement_descriptions\": {{\n\
         \x20   \"add\": \"k=8 synthetic witness a=3,b=5 (canonical Fp), public c=a+b=8; row0 addition gate plus row1 copied-cell reuse gate.\",\n\
         \x20   \"mul_add\": \"k=8 synthetic witness a=3,b=5 (canonical Fp), public c=a*b+a=18; product gate a*b=m plus copied a/m add gate m+a=c.\",\n\
         \x20   \"u128\": \"k=9 synthetic witness in0=7,in1=11,out0=5,out1=13 (four LE u128), public [total_in,total_out]=[18,18]; all limbs 16-bit range checked; carries boolean with carry[0]=carry[8]=0 rejecting u128 overflow; totals equal and range constrained; wrong public [18,19] or max+max overflow rejected.\"\n\
         \x20 }},\n\
         \x20 \"witness_policy\": \"No witness bytes, witness files, proving keys, secrets, or legacy BN254 proof/VK/input bytes are written to fixture files, manifest, logs, or provenance. The deterministic synthetic witness values listed in statement_descriptions are test-only statement metadata and are never stored as witness encodings.\"\n\
         }}\n"
    );
    std::fs::write(out_dir.join("manifest.json"), manifest).expect("write manifest fixture");

    println!(
        "plonk_bn254_migration_fixture_export=ok out={}",
        out_dir.display()
    );
}
