//! Export the public-only FRI migration fixtures for legacy PLONK/BN254 AIRs
//! 11 (addition), 12 (multiply-add) and 13 (u128 conservation).
//!
//! Only public proof / expected-public envelope / canonical descriptor
//! manifest / descriptor digest files are written under the migration FRI
//! fixture directory. The deterministic synthetic witnesses are constructed
//! in memory and never written, printed or included in the manifest. No
//! witness, proving key, secret, RNG state, or legacy RCPLK1 bytes are
//! exported.
//!
//! Usage:
//!
//! ```text
//! cargo run --locked --release --example export_plonk_bn254_migration_fixture -- [out-dir]
//! ```
//!
//! Without an output path the destination defaults to
//! `<CARGO_MANIFEST_DIR>/../../tests/fixtures/plonk_bn254_migration/fri`.

use std::fs;
use std::path::{Path, PathBuf};

#[cfg(not(feature = "verify-only"))]
use plonky3_external_air::plonk_bn254_migration::{
    PlonkBn254Add, PlonkBn254MulAdd, PlonkBn254U128, add_fixture, mul_add_fixture,
    u128_fixture,
};
#[cfg(not(feature = "verify-only"))]
use rust_crypto_ffi::plonky3::application::{self, ApprovedAir, ProverAir};
#[cfg(not(feature = "verify-only"))]
use sha2::{Digest, Sha256};

const FIXTURE_REVISION: &str = "plonk-bn254-migration-fri-fixtures-v1";
const PROFILE_ID: u32 = 0x5033_0003;
const PROFILE_REVISION: u32 = 1;
const AIR_REVISION: u32 = 1;

fn hex_lower(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        out.push_str(&format!("{byte:02x}"));
    }
    out
}

#[cfg(not(feature = "verify-only"))]
fn parse_u32(bytes: &[u8], offset: usize) -> u32 {
    u32::from_le_bytes(
        bytes[offset..offset + 4]
            .try_into()
            .expect("descriptor offset in range"),
    )
}

struct FileEntry {
    file: &'static str,
    bytes: usize,
    sha256: String,
    hex: Option<String>,
}

impl FileEntry {
    fn new(file: &'static str, bytes: &[u8], digest_hex: Option<&str>) -> Self {
        Self {
            file,
            bytes: bytes.len(),
            sha256: hex_lower(&sha2_digest(bytes)),
            hex: digest_hex.map(str::to_owned),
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

fn sha2_digest(bytes: &[u8]) -> [u8; 32] {
    use sha2::{Digest, Sha256};
    Sha256::digest(bytes).into()
}

struct AirFixture {
    name: &'static str,
    air_id: u32,
    public_values: usize,
    witness_bytes: usize,
    statement: &'static str,
    public_schema: &'static [&'static str],
    witness_schema: &'static [&'static str],
    proof: FileEntry,
    public: FileEntry,
    descriptor: FileEntry,
    descriptor_digest: FileEntry,
}

#[cfg(not(feature = "verify-only"))]
fn verify_descriptor<A: ApprovedAir>(
    air_id: u32,
    expected_public_bytes: usize,
    expected_witness_bytes: usize,
    bytes: &[u8],
    digest_text: &[u8],
) -> String {
    assert_eq!(A::descriptor().air_id, air_id, "descriptor AIR id");
    assert_eq!(
        A::descriptor().air_revision,
        AIR_REVISION,
        "descriptor AIR revision"
    );
    assert_eq!(&bytes[..8], b"RCP3AIR2", "descriptor manifest magic");
    assert_eq!(parse_u32(bytes, 8), PROFILE_ID, "descriptor profile id");
    assert_eq!(
        parse_u32(bytes, 12),
        PROFILE_REVISION,
        "descriptor profile revision"
    );
    assert_eq!(parse_u32(bytes, 16), air_id, "descriptor AIR id");
    assert_eq!(
        parse_u32(bytes, 20),
        AIR_REVISION,
        "descriptor AIR revision"
    );
    assert_eq!(
        A::descriptor().limits.public_bytes as usize,
        expected_public_bytes,
        "descriptor public limit"
    );
    assert_eq!(
        A::descriptor().limits.witness_bytes as usize,
        expected_witness_bytes,
        "descriptor witness limit"
    );
    let digest: [u8; 32] = Sha256::digest(bytes).into();
    let digest_hex = hex_lower(&digest);
    let expected_text = format!("{digest_hex}\n");
    assert_eq!(
        digest_text,
        expected_text.as_bytes(),
        "descriptor_digest must be 64 lowercase hex + newline"
    );
    digest_hex
}

#[cfg(not(feature = "verify-only"))]
fn export_air<A: ApprovedAir + ProverAir>(
    out_dir: &Path,
    name: &'static str,
    air_id: u32,
    statement: &'static str,
    public_values: usize,
    witness_bytes: usize,
    public_schema: &'static [&'static str],
    witness_schema: &'static [&'static str],
    fixture: (Vec<u8>, Vec<u8>),
) -> AirFixture {
    let (witness, public) = fixture;
    assert_eq!(witness.len(), witness_bytes, "{name} witness bytes");
    assert_eq!(public.len(), 62 + public_values * 8, "{name} public bytes");
    application::validate_public::<A>(&public).expect("canonical public");
    let proof =
        application::prove::<A>(&witness, &public).expect("prove honest synthetic statement");
    application::validate_proof::<A>(&proof).expect("valid proof envelope");
    application::verify::<A>(&proof, &public).expect("verify honest synthetic proof");

    let descriptor = A::descriptor()
        .manifest()
        .expect("canonical descriptor manifest");
    let digest = A::descriptor()
        .digest()
        .expect("descriptor digest");
    let digest_hex = hex_lower(&digest);
    let digest_text = format!("{digest_hex}\n");
    verify_descriptor::<A>(
        air_id,
        public.len(),
        witness.len(),
        &descriptor,
        digest_text.as_bytes(),
    );
    assert_eq!(&proof[..8], b"RCP3PRF2", "proof magic");
    assert_eq!(&public[..8], b"RCP3PUB2", "public magic");
    assert!(!proof.starts_with(b"RCPLK1"), "legacy magic is not emitted");
    assert!(
        proof.len() <= A::descriptor().limits.max_proof_bytes as usize,
        "proof within descriptor limit"
    );

    let proof_file: &'static str = match name {
        "add" => "add.proof",
        "mul_add" => "mul_add.proof",
        "u128" => "u128.proof",
        other => panic!("unexpected fixture name {other}"),
    };
    let public_file: &'static str = match name {
        "add" => "add.public",
        "mul_add" => "mul_add.public",
        "u128" => "u128.public",
        other => panic!("unexpected fixture name {other}"),
    };
    let descriptor_file: &'static str = match name {
        "add" => "add.descriptor",
        "mul_add" => "mul_add.descriptor",
        "u128" => "u128.descriptor",
        other => panic!("unexpected fixture name {other}"),
    };
    let digest_file: &'static str = match name {
        "add" => "add.descriptor.sha256",
        "mul_add" => "mul_add.descriptor.sha256",
        "u128" => "u128.descriptor.sha256",
        other => panic!("unexpected fixture name {other}"),
    };

    fs::write(out_dir.join(proof_file), &proof).expect("write proof");
    fs::write(out_dir.join(public_file), &public).expect("write public");
    fs::write(out_dir.join(descriptor_file), &descriptor).expect("write descriptor");
    fs::write(out_dir.join(digest_file), digest_text.as_bytes())
        .expect("write descriptor digest");

    println!(
        "exported {name}: air_id={air_id} air_revision={AIR_REVISION} proof_bytes={} \
         public_bytes={} descriptor_bytes={} descriptor_digest={digest_hex}",
        proof.len(),
        public.len(),
        descriptor.len()
    );

    AirFixture {
        name,
        air_id,
        public_values,
        witness_bytes,
        statement,
        public_schema,
        witness_schema,
        proof: FileEntry::new(proof_file, &proof, None),
        public: FileEntry::new(public_file, &public, None),
        descriptor: FileEntry::new(descriptor_file, &descriptor, None),
        descriptor_digest: FileEntry::new(digest_file, digest_text.as_bytes(), Some(&digest_hex)),
    }
}

fn render_string_array(items: &[&str]) -> String {
    let mut out = String::from("[");
    for (index, item) in items.iter().enumerate() {
        if index > 0 {
            out.push_str(", ");
        }
        out.push_str(&format!("\"{item}\""));
    }
    out.push(']');
    out
}

fn render_entry(indent: &str, fixture: &AirFixture) -> String {
    format!(
        "{{\n\
         {indent}  \"role\": \"current\",\n\
         {indent}  \"statement\": \"{}\",\n\
         {indent}  \"air_id\": {},\n\
         {indent}  \"air_revision\": {AIR_REVISION},\n\
         {indent}  \"public_values\": {},\n\
         {indent}  \"witness_bytes\": {},\n\
         {indent}  \"public_schema\": {},\n\
         {indent}  \"witness_schema\": {},\n\
         {indent}  \"proof\": {},\n\
         {indent}  \"public\": {},\n\
         {indent}  \"descriptor\": {},\n\
         {indent}  \"descriptor_digest\": {}\n\
         {indent}}}",
        fixture.statement,
        fixture.air_id,
        fixture.public_values,
        fixture.witness_bytes,
        render_string_array(fixture.public_schema),
        render_string_array(fixture.witness_schema),
        fixture.proof.render(&format!("{indent}  ")),
        fixture.public.render(&format!("{indent}  ")),
        fixture.descriptor.render(&format!("{indent}  ")),
        fixture.descriptor_digest.render(&format!("{indent}  ")),
    )
}

fn render_manifest(entries: &[AirFixture]) -> String {
    let mut rendered = Vec::new();
    for fixture in entries {
        rendered.push(format!(
            "    \"{}\": {}",
            fixture.name,
            render_entry("    ", fixture)
        ));
    }
    format!(
        "{{\n\
         \x20 \"schemaVersion\": 1,\n\
         \x20 \"revision\": \"{FIXTURE_REVISION}\",\n\
         \x20 \"description\": \"Public-only proof/public/descriptor fixtures for the legacy PLONK/BN254 statements restated as Plonky3 FRI external AIRs: (11,1) addition, (12,1) mul-add and (13,1) u128 conservation. Legacy BN254/KZG and Pasta/IPA wire formats are distinct and rejected.\",\n\
         \x20 \"profile\": {{\n\
         \x20   \"id\": {PROFILE_ID},\n\
         \x20   \"revision\": {PROFILE_REVISION}\n\
         \x20 }},\n\
         \x20 \"air_revision\": {AIR_REVISION},\n\
         \x20 \"generator\": \"cargo run --locked --release --example export_plonk_bn254_migration_fixture -- [out-dir] (from examples/plonky3-external-air)\",\n\
         \x20 \"witness_policy\": \"No witness, proving key, secret, RNG state, or legacy BN254/KZG bytes are written to fixture files, manifest, logs, or provenance. The synthetic test statements (add a=3,b=5,c=8; mul_add a=3,b=5,c=18; u128 in0=7,in1=11,out0=5,out1=13 with totals 18,18) are constructed in memory only and are never stored in fixtures.\",\n\
         \x20 \"entries\": {{\n\
         {}\n\
         \x20 }}\n\
         }}\n",
        rendered.join(",\n")
    )
}

#[cfg(not(feature = "verify-only"))]
fn main() {
    let out_dir = std::env::args()
        .nth(1)
        .map(PathBuf::from)
        .unwrap_or_else(|| {
            PathBuf::from(env!("CARGO_MANIFEST_DIR"))
                .join("../../tests/fixtures/plonk_bn254_migration/fri")
        });
    fs::create_dir_all(&out_dir).expect("create fri fixture directory");

    let add = export_air::<PlonkBn254Add>(
        &out_dir,
        "add",
        11,
        "a + b = c with copy-constrained reuse gate (a=3,b=5 => c=8)",
        1,
        16,
        &["c"],
        &["a", "b"],
        add_fixture(),
    );
    let mul_add = export_air::<PlonkBn254MulAdd>(
        &out_dir,
        "mul_add",
        12,
        "m = a*b, c = m + a with copy-constrained reuse gate (a=3,b=5 => c=18)",
        1,
        16,
        &["c"],
        &["a", "b"],
        mul_add_fixture(),
    );
    let u128 = export_air::<PlonkBn254U128>(
        &out_dir,
        "u128",
        13,
        "in0 + in1 = total_in = total_output = out0 + out1; public totals are two u128 values as 16 u16 limbs (in0=7,in1=11,out0=5,out1=13 => totals 18,18)",
        16,
        64,
        &["total_in", "total_output"],
        &["in0", "in1", "out0", "out1"],
        u128_fixture(),
    );

    let manifest = render_manifest(&[add, mul_add, u128]);
    fs::write(out_dir.join("manifest.json"), manifest).expect("write manifest");
    println!("wrote {}", out_dir.join("manifest.json").display());
}

#[cfg(feature = "verify-only")]
fn main() {
    eprintln!("skipping fixture export: verify-only build has no prover");
}
