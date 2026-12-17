//! Export the public-only FRI migration fixtures for AIR 10.
//!
//! The command regenerates the current revision 2 artifacts (`fri/v2/`) and
//! refreshes `fri/manifest.json`. The historical revision 1 artifacts
//! (`fri/v1/`) were exported before the rev2 source change and are preserved
//! unchanged as a frozen history fixture; this exporter only verifies and
//! records their metadata, never rewriting them.
//!
//! Only public proof / public envelope / canonical descriptor manifest /
//! descriptor digest files are written. The deterministic synthetic witness
//! (`advice0_start = 1`, redundant `advice1_start = 2`) is constructed in
//! memory and never written, printed or included in the manifest. No witness,
//! proving key, secret, or legacy BN254 bytes are exported.
//!
//! Usage:
//!
//! ```text
//! cargo run --locked --release --example export_halo2_kzg_migration_fixture -- [out-dir]
//! ```
//!
//! Without an output path the destination defaults to
//! `<CARGO_MANIFEST_DIR>/../../tests/fixtures/halo2_kzg_migration/fri`.

use std::fs;
use std::path::Path;
#[cfg(not(feature = "verify-only"))]
use std::path::PathBuf;

#[cfg(not(feature = "verify-only"))]
use plonky3_external_air::halo2_kzg_migration::{self, Halo2KzgMigration};
#[cfg(not(feature = "verify-only"))]
use rust_crypto_ffi::plonky3::application::{self, ApprovedAir};
use sha2::{Digest, Sha256};

fn hex_lower(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        out.push_str(&format!("{byte:02x}"));
    }
    out
}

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
            sha256: hex_lower(&Sha256::digest(bytes)),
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

struct Revision {
    air_revision: u32,
    proof: FileEntry,
    public: FileEntry,
    descriptor: FileEntry,
    descriptor_digest: FileEntry,
}

fn verify_descriptor(
    bytes: &[u8],
    digest_text: &[u8],
    expected_revision: u32,
) -> String {
    assert_eq!(&bytes[..8], b"RCP3AIR2", "descriptor manifest magic");
    assert_eq!(parse_u32(bytes, 16), 10, "descriptor AIR id");
    assert_eq!(
        parse_u32(bytes, 20),
        expected_revision,
        "descriptor AIR revision"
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

fn load_history(out_dir: &Path) -> Revision {
    let read = |name: &str| {
        fs::read(out_dir.join("v1").join(name))
            .unwrap_or_else(|error| panic!("failed to read historical v1/{name}: {error}"))
    };
    let proof = read("fixture.proof");
    let public = read("fixture.public");
    let descriptor = read("fixture.descriptor");
    let descriptor_digest = read("fixture.descriptor.sha256");

    assert_eq!(&proof[..8], b"RCP3PRF2", "v1 proof magic");
    assert_eq!(&public[..8], b"RCP3PUB2", "v1 public magic");
    assert_eq!(public.len(), 94, "v1 public envelope length");
    let digest_hex = verify_descriptor(&descriptor, &descriptor_digest, 1);

    Revision {
        air_revision: 1,
        proof: FileEntry::new("v1/fixture.proof", &proof, None),
        public: FileEntry::new("v1/fixture.public", &public, None),
        descriptor: FileEntry::new("v1/fixture.descriptor", &descriptor, None),
        descriptor_digest: FileEntry::new(
            "v1/fixture.descriptor.sha256",
            &descriptor_digest,
            Some(&digest_hex),
        ),
    }
}

#[cfg(not(feature = "verify-only"))]
fn export_current(out_dir: &Path) -> Revision {
    let directory = out_dir.join("v2");
    fs::create_dir_all(&directory).expect("create current fixture directory");
    let (witness, public) = halo2_kzg_migration::fixture();
    application::validate_public::<Halo2KzgMigration>(&public).expect("canonical public");
    let proof = application::prove::<Halo2KzgMigration>(&witness, &public).expect("prove");
    application::verify::<Halo2KzgMigration>(&proof, &public).expect("verify");

    let descriptor = Halo2KzgMigration::descriptor()
        .manifest()
        .expect("canonical descriptor manifest");
    let digest: [u8; 32] = Halo2KzgMigration::descriptor()
        .digest()
        .expect("descriptor digest");
    let digest_hex = hex_lower(&digest);
    let digest_text = format!("{digest_hex}\n");
    verify_descriptor(&descriptor, digest_text.as_bytes(), 2);
    assert_eq!(&proof[..8], b"RCP3PRF2", "v2 proof magic");
    assert_eq!(&public[..8], b"RCP3PUB2", "v2 public magic");

    fs::write(directory.join("fixture.proof"), &proof).expect("write proof");
    fs::write(directory.join("fixture.public"), &public).expect("write public");
    fs::write(directory.join("fixture.descriptor"), &descriptor).expect("write descriptor");
    fs::write(
        directory.join("fixture.descriptor.sha256"),
        digest_text.as_bytes(),
    )
    .expect("write descriptor digest");

    println!(
        "exported v2: air_id=10 air_revision=2 proof_bytes={} public_bytes={} \
         descriptor_bytes={} descriptor_digest={digest_hex}",
        proof.len(),
        public.len(),
        descriptor.len()
    );

    Revision {
        air_revision: 2,
        proof: FileEntry::new("v2/fixture.proof", &proof, None),
        public: FileEntry::new("v2/fixture.public", &public, None),
        descriptor: FileEntry::new("v2/fixture.descriptor", &descriptor, None),
        descriptor_digest: FileEntry::new(
            "v2/fixture.descriptor.sha256",
            digest_text.as_bytes(),
            Some(&digest_hex),
        ),
    }
}

fn render_entry(indent: &str, role: &str, revision: &Revision) -> String {
    format!(
        "{{\n\
         {indent}  \"role\": \"{role}\",\n\
         {indent}  \"air_id\": 10,\n\
         {indent}  \"air_revision\": {},\n\
         {indent}  \"public_values\": 4,\n\
         {indent}  \"witness_bytes\": 16,\n\
         {indent}  \"proof\": {},\n\
         {indent}  \"public\": {},\n\
         {indent}  \"descriptor\": {},\n\
         {indent}  \"descriptor_digest\": {}\n\
         {indent}}}",
        revision.air_revision,
        revision.proof.render(&format!("{indent}  ")),
        revision.public.render(&format!("{indent}  ")),
        revision.descriptor.render(&format!("{indent}  ")),
        revision.descriptor_digest.render(&format!("{indent}  ")),
    )
}

fn render_manifest(v1: &Revision, v2: &Revision) -> String {
    format!(
        "{{\n\
         \x20 \"schemaVersion\": 1,\n\
         \x20 \"revision\": \"halo2-kzg-migration-fri-fixtures-v1\",\n\
         \x20 \"description\": \"Public-only proof/public/descriptor fixtures for the Plonky3 FRI external AIR migration (AIR id 10). Revision 1 is the frozen historical 128-row fixture; revision 2 is the current 256-row common multi statement. All legacy BN254/KZG and current Pasta/IPA wire formats are distinct and rejected.\",\n\
         \x20 \"generator\": \"cargo run --locked --release --example export_halo2_kzg_migration_fixture -- [out-dir] (from examples/plonky3-external-air)\",\n\
         \x20 \"witness_policy\": \"No witness, proving key, secret, or legacy BN254 bytes are written to fixture files, manifest, logs, or provenance. The synthetic test statements (v2 witness advice0_start=1, redundant advice1_start=2; public values [1,2,2,4]) are constructed in memory only and are never stored in fixtures.\",\n\
         \x20 \"current_air_revision\": 2,\n\
         \x20 \"entries\": {{\n\
         \x20   \"v1\": {},\n\
         \x20   \"v2\": {}\n\
         \x20 }}\n\
         }}\n",
        render_entry("    ", "historical", v1),
        render_entry("    ", "current", v2),
    )
}

#[cfg(not(feature = "verify-only"))]
fn main() {
    let out_dir = std::env::args()
        .nth(1)
        .map(PathBuf::from)
        .unwrap_or_else(|| {
            PathBuf::from(env!("CARGO_MANIFEST_DIR"))
                .join("../../tests/fixtures/halo2_kzg_migration/fri")
        });
    fs::create_dir_all(&out_dir).expect("create fri fixture directory");

    let v1 = load_history(&out_dir);
    let v2 = export_current(&out_dir);
    fs::write(out_dir.join("manifest.json"), render_manifest(&v1, &v2))
        .expect("write manifest");
    println!("wrote {}", out_dir.join("manifest.json").display());
}

#[cfg(feature = "verify-only")]
fn main() {
    eprintln!("skipping fixture export: verify-only build has no prover");
}
