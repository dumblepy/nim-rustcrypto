//! K4 migration tests: common Halo2 KZG/BN254 multi-instance statement as a
//! Plonky3 external AIR revision 2.
//!
//! Structural tests (descriptor pinning, canonical public envelope, legacy
//! `RCH2*` / `RCZKUR*` artifact rejection, frozen rev1 and current rev2 public
//! fixture verification) compile and run in verify-only builds. Prover tests
//! (`application::prove`, trace construction and constraint-level negatives)
//! are gated with `#[cfg(not(feature = "verify-only"))]`, matching the rest of
//! this crate.

use std::fs;
use std::path::{Path, PathBuf};

use p3_field::PrimeField64;
use plonky3_external_air::{
    DEPENDENCY_DIGEST, SOURCE_DIGEST, Square,
    cubic::Cubic,
    deposit::DepositLike,
    deposit_v2::DepositV2,
    halo2_kzg_migration::{
        self, AIR_ID, AIR_REVISION, Halo2KzgMigration, Halo2KzgMigrationAir, MAX_ADVICE0_START,
        PUBLIC_COUNT, TRACE_ROWS, TRACE_WIDTH, WITNESS_BYTES, WITNESS_ADVICE0_START,
        WITNESS_ADVICE1_START,
    },
    halo2_kzg_migration_v1::Halo2KzgMigrationV1,
    prf_unit::PrfUnit,
    spend::Spend,
    spend_u128::SpendU128,
    spend_u128_prf::SpendU128Prf,
    spend_v2::SpendV2,
};
use rust_crypto_ffi::plonky3::{
    application::{self, ApprovedAir},
    config::Val,
    descriptor::{
        APPLICATION_HEADER_BYTES, APPLICATION_PROFILE_ID, APPLICATION_PROFILE_REVISION,
        AirDescriptor, AirLimits, AirShape, DescriptorError, SchemaField, ValueEncoding,
    },
    error::P3Error,
};
use sha2::{Digest, Sha256};

const AIR_ID_RANGE: std::ops::Range<usize> = 18..22;
const AIR_REVISION_RANGE: std::ops::Range<usize> = 22..26;
const DIGEST_RANGE: std::ops::Range<usize> = 26..58;

static ALT_PUBLIC_SCHEMA: [SchemaField; 4] = [
    SchemaField {
        name: "instance0_value0",
        encoding: ValueEncoding::Field,
    },
    SchemaField {
        name: "instance0_value1",
        encoding: ValueEncoding::Field,
    },
    SchemaField {
        name: "instance1_value0",
        encoding: ValueEncoding::Field,
    },
    SchemaField {
        name: "instance1_value1",
        encoding: ValueEncoding::Field,
    },
];
static ALT_WITNESS_SCHEMA: [SchemaField; 2] = [
    SchemaField {
        name: "advice0_start",
        encoding: ValueEncoding::Field,
    },
    SchemaField {
        name: "advice1_start",
        encoding: ValueEncoding::Field,
    },
];
static ALT_NEXT_ROW_COLUMNS: [u32; 3] = [
    halo2_kzg_migration::ADVICE0_COLUMN as u32,
    halo2_kzg_migration::COPY0_SELECTOR_COLUMN as u32,
    halo2_kzg_migration::COPY1_SELECTOR_COLUMN as u32,
];

/// Same relation, schema and shape as `Halo2KzgMigration` revision 2, but a
/// distinct wire identity. It is used only to test relabel rejection.
#[cfg(not(feature = "verify-only"))]
static ALTERNATE_DESCRIPTOR: AirDescriptor = AirDescriptor {
    air_id: 11,
    air_revision: 1,
    source_digest: SOURCE_DIGEST,
    layout_digest: *b"p3-halo2-kzg-mig-alt-layout-v2-0",
    dependency_digest: DEPENDENCY_DIGEST,
    context_digest: *b"rustcrypto-p3-halo2-kzg-mig-v2-0",
    public_schema: &ALT_PUBLIC_SCHEMA,
    witness_schema: &ALT_WITNESS_SCHEMA,
    shape: AirShape {
        trace_rows: TRACE_ROWS as u32,
        committed_degree_bits: 9,
        trace_width: TRACE_WIDTH as u32,
        public_count: PUBLIC_COUNT as u32,
        max_constraint_degree: 2,
        constraint_count_bound: 64,
        quotient_chunks: 4,
        next_row_columns: &ALT_NEXT_ROW_COLUMNS,
    },
    limits: AirLimits {
        witness_bytes: WITNESS_BYTES as u32,
        public_bytes: 62 + PUBLIC_COUNT as u32 * 8,
        max_proof_bytes: 1 << 18,
        max_decode_alloc_bytes: 2 << 20,
    },
};

#[cfg(not(feature = "verify-only"))]
struct AlternateMigration;

#[cfg(not(feature = "verify-only"))]
impl ApprovedAir for AlternateMigration {
    type Air = Halo2KzgMigrationAir;

    fn descriptor() -> &'static AirDescriptor {
        &ALTERNATE_DESCRIPTOR
    }

    fn air() -> Self::Air {
        Halo2KzgMigration::air()
    }
}

/// Descriptor whose trace width does not match the actual AIR. It is a valid
/// `AirDescriptor` on its own, so registration must reject the mismatch.
static WRONG_SHAPE_DESCRIPTOR: AirDescriptor = AirDescriptor {
    air_id: 12,
    air_revision: 1,
    source_digest: SOURCE_DIGEST,
    layout_digest: *b"p3-halo2-kzg-mig-wrong-shape-v20",
    dependency_digest: DEPENDENCY_DIGEST,
    context_digest: *b"rustcrypto-p3-halo2-kzg-mig-v2-0",
    public_schema: &ALT_PUBLIC_SCHEMA,
    witness_schema: &ALT_WITNESS_SCHEMA,
    shape: AirShape {
        trace_rows: TRACE_ROWS as u32,
        committed_degree_bits: 9,
        trace_width: TRACE_WIDTH as u32 + 1,
        public_count: PUBLIC_COUNT as u32,
        max_constraint_degree: 2,
        constraint_count_bound: 64,
        quotient_chunks: 4,
        next_row_columns: &ALT_NEXT_ROW_COLUMNS,
    },
    limits: AirLimits {
        witness_bytes: WITNESS_BYTES as u32,
        public_bytes: 62 + PUBLIC_COUNT as u32 * 8,
        max_proof_bytes: 1 << 18,
        max_decode_alloc_bytes: 2 << 20,
    },
};

struct WrongShapeMigration;

impl ApprovedAir for WrongShapeMigration {
    type Air = Halo2KzgMigrationAir;

    fn descriptor() -> &'static AirDescriptor {
        &WRONG_SHAPE_DESCRIPTOR
    }

    fn air() -> Self::Air {
        Halo2KzgMigration::air()
    }
}

fn encode_fixture_public() -> Vec<u8> {
    application::encode_public_values::<Halo2KzgMigration>(&[
        Val::new(1),
        Val::new(2),
        Val::new(2),
        Val::new(4),
    ])
    .expect("fixture public values fit the pinned schema")
}

fn hex_lower(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        out.push_str(&format!("{byte:02x}"));
    }
    out
}

fn decode_hex(hex: &str) -> Vec<u8> {
    assert_eq!(hex.len() % 2, 0, "hex string must have an even length");
    hex.as_bytes()
        .chunks_exact(2)
        .map(|pair| {
            let high = (pair[0] as char).to_digit(16).expect("hex digit");
            let low = (pair[1] as char).to_digit(16).expect("hex digit");
            ((high << 4) | low) as u8
        })
        .collect()
}

fn load_legacy_fixture(name: &str) -> Vec<(String, Vec<u8>)> {
    // Inert negative vectors under this example only; never linked or
    // interpreted as new-profile artifacts.
    let path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/inert_negative")
        .join(name);
    let text = fs::read_to_string(&path)
        .unwrap_or_else(|error| panic!("failed to read {}: {error}", path.display()));
    text.lines()
        .filter(|line| !line.trim().is_empty())
        .map(|line| {
            let (key, value) = line
                .split_once('=')
                .unwrap_or_else(|| panic!("malformed fixture line in {}: {line}", path.display()));
            (key.to_string(), decode_hex(value.trim()))
        })
        .collect()
}

fn fixture_field<'a>(entries: &'a [(String, Vec<u8>)], name: &str) -> &'a [u8] {
    entries
        .iter()
        .find(|(key, _)| key == name)
        .map(|(_, value)| value.as_slice())
        .unwrap_or_else(|| panic!("fixture field {name} is missing"))
}

fn descriptor_schema_names(descriptor: &AirDescriptor) -> Vec<&'static str> {
    descriptor
        .public_schema
        .iter()
        .map(|field| field.name)
        .collect()
}

fn fri_fixture_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../tests/fixtures/halo2_kzg_migration/fri")
}

fn read_fixture(path: &Path) -> Vec<u8> {
    fs::read(path).unwrap_or_else(|error| panic!("failed to read {}: {error}", path.display()))
}

fn descriptor_manifest_u32(bytes: &[u8], offset: usize) -> u32 {
    u32::from_le_bytes(bytes[offset..offset + 4].try_into().expect("manifest field"))
}

fn body_values(bytes: &[u8]) -> Vec<Val> {
    bytes[APPLICATION_HEADER_BYTES..]
        .chunks_exact(8)
        .map(|chunk| {
            Val::new(u64::from_le_bytes(chunk.try_into().expect("8-byte field")))
        })
        .collect()
}

fn assert_manifest_metadata(
    manifest: &str,
    relative_file: &str,
    bytes: &[u8],
    digest_hex: Option<&str>,
) {
    let path_pattern = format!("\"file\": \"{relative_file}\"");
    let position = manifest
        .find(&path_pattern)
        .unwrap_or_else(|| panic!("manifest missing {path_pattern}"));
    let block_start = position.saturating_sub(160);
    let block_end = manifest[position..]
        .find('}')
        .map(|offset| position + offset)
        .unwrap_or(manifest.len());
    let block = &manifest[block_start..block_end];
    let sha256 = hex_lower(&Sha256::digest(bytes));
    assert!(
        block.contains(&format!("\"bytes\": {}", bytes.len())),
        "manifest bytes mismatch for {relative_file}"
    );
    assert!(
        block.contains(&format!("\"sha256\": \"{sha256}\"")),
        "manifest sha256 mismatch for {relative_file}"
    );
    if let Some(digest_hex) = digest_hex {
        assert!(
            block.contains(&format!("\"hex\": \"{digest_hex}\"")),
            "manifest digest hex mismatch for {relative_file}"
        );
    }
}

#[test]
fn descriptor_pins_identity_schema_shape_and_digests() {
    let descriptor = Halo2KzgMigration::descriptor();
    descriptor.validate().expect("valid pinned descriptor");

    assert_eq!(AIR_ID, 10);
    assert_eq!(AIR_REVISION, 2);
    assert_eq!(descriptor.air_id, AIR_ID);
    assert_eq!(descriptor.air_revision, AIR_REVISION);
    assert_eq!(descriptor.source_digest, SOURCE_DIGEST);
    assert_eq!(descriptor.dependency_digest, DEPENDENCY_DIGEST);
    assert_eq!(
        descriptor.layout_digest,
        *b"p3-halo2-kzg-mig-layout-v2-00001"
    );
    assert_eq!(
        descriptor.context_digest,
        *b"rustcrypto-p3-halo2-kzg-mig-v2-0"
    );
    // The rev2 layout/context framing must not reuse the rev1 domain.
    let v1_descriptor = Halo2KzgMigrationV1::descriptor();
    assert_ne!(descriptor.layout_digest, v1_descriptor.layout_digest);
    assert_ne!(descriptor.context_digest, v1_descriptor.context_digest);

    // Flattened multi-instance public schema in the documented fixed order.
    assert_eq!(
        descriptor_schema_names(descriptor),
        [
            "instance0_value0",
            "instance0_value1",
            "instance1_value0",
            "instance1_value1",
        ]
    );
    assert!(
        descriptor
            .public_schema
            .iter()
            .all(|field| field.encoding == ValueEncoding::Field)
    );
    assert_eq!(PUBLIC_COUNT, 4);
    assert_eq!(descriptor.shape.public_count as usize, PUBLIC_COUNT);

    assert_eq!(
        descriptor
            .witness_schema
            .iter()
            .map(|field| field.name)
            .collect::<Vec<_>>(),
        ["advice0_start", "advice1_start"]
    );
    assert!(
        descriptor
            .witness_schema
            .iter()
            .all(|field| field.encoding == ValueEncoding::Field)
    );
    assert_eq!(descriptor.limits.witness_bytes as usize, WITNESS_BYTES);
    assert_eq!(WITNESS_BYTES, 16);
    assert_eq!(WITNESS_ADVICE0_START, 0);
    assert_eq!(WITNESS_ADVICE1_START, 8);
    assert_eq!(MAX_ADVICE0_START, 65_280);

    assert_eq!(descriptor.shape.trace_rows as usize, TRACE_ROWS);
    assert_eq!(TRACE_ROWS, 256);
    assert_eq!(descriptor.shape.trace_width as usize, TRACE_WIDTH);
    assert_eq!(TRACE_WIDTH, 21);
    assert_eq!(descriptor.shape.committed_degree_bits, 9);
    assert_eq!(descriptor.shape.max_constraint_degree, 2);
    assert_eq!(descriptor.shape.quotient_chunks, 4);
    assert_eq!(descriptor.shape.constraint_count_bound, 64);
    assert_eq!(descriptor.shape.next_row_columns, &[0, 3, 4]);
    assert_eq!(
        descriptor.limits.public_bytes as usize,
        APPLICATION_HEADER_BYTES + PUBLIC_COUNT * 8
    );
    assert_eq!(descriptor.limits.public_bytes, 94);
    assert_eq!(descriptor.limits.max_proof_bytes, 1 << 18);
    assert_eq!(descriptor.limits.max_decode_alloc_bytes, 2 << 20);

    // Descriptor digest is the SHA-256 of its canonical manifest and is
    // independent of any runtime input.
    let manifest = descriptor.manifest().expect("canonical manifest");
    assert_eq!(&manifest[..8], b"RCP3AIR2");
    let digest = descriptor.digest().expect("descriptor digest");
    assert_ne!(digest, [0u8; 32]);
    let manifest_digest: [u8; 32] = Sha256::digest(&manifest).into();
    assert_eq!(digest, manifest_digest);
    assert_eq!(digest, descriptor.digest().expect("stable digest"));

    let key = descriptor.key().expect("pinned key");
    assert_eq!((key.air_id, key.air_revision), (AIR_ID, AIR_REVISION));
    assert_eq!(key.profile_id, APPLICATION_PROFILE_ID);
    assert_eq!(key.profile_revision, APPLICATION_PROFILE_REVISION);
    assert_eq!(key.descriptor_digest, digest);

    let inspected = application::inspect::<Halo2KzgMigration>().expect("registered AIR");
    assert_eq!(inspected.air_id, AIR_ID);
    assert_eq!(inspected.air_revision, AIR_REVISION);
    assert_eq!(inspected.digest().unwrap(), digest);

    // Historical rev1 source module keeps its identity/layout/shape and is not
    // confused with rev2.
    v1_descriptor.validate().expect("valid historical v1 descriptor");
    assert_eq!((v1_descriptor.air_id, v1_descriptor.air_revision), (10, 1));
    assert_eq!(
        v1_descriptor.layout_digest,
        *b"p3-halo2-kzg-mig-layout-v1-00001"
    );
    assert_eq!(
        v1_descriptor.context_digest,
        *b"rustcrypto-p3-halo2-kzg-mig-v1-0"
    );
    assert_eq!(v1_descriptor.shape.trace_rows, 128);
    assert_eq!(v1_descriptor.shape.committed_degree_bits, 8);
    assert_eq!(v1_descriptor.shape.trace_width, 21);
    assert_eq!(v1_descriptor.shape.public_count, 4);
    assert_eq!(v1_descriptor.shape.max_constraint_degree, 2);
    assert_eq!(v1_descriptor.shape.constraint_count_bound, 64);
    assert_eq!(v1_descriptor.shape.quotient_chunks, 4);
    assert_eq!(v1_descriptor.shape.next_row_columns, &[3, 4]);
    assert_eq!(v1_descriptor.limits.witness_bytes, 16);
    assert_eq!(v1_descriptor.limits.public_bytes, 94);
    assert_eq!(v1_descriptor.limits.max_proof_bytes, 1 << 20);
    assert_ne!(
        (v1_descriptor.air_id, v1_descriptor.air_revision),
        (descriptor.air_id, descriptor.air_revision)
    );
    assert_ne!(
        v1_descriptor.digest().unwrap(),
        descriptor.digest().unwrap()
    );

    // No collision with any other example AIR identity or descriptor digest.
    for (name, other) in [
        ("square", Square::descriptor()),
        ("cubic", Cubic::descriptor()),
        ("deposit", DepositLike::descriptor()),
        ("deposit_v2", DepositV2::descriptor()),
        ("spend", Spend::descriptor()),
        ("spend_v2", SpendV2::descriptor()),
        ("spend_u128", SpendU128::descriptor()),
        ("spend_u128_prf", SpendU128Prf::descriptor()),
        ("prf_unit", PrfUnit::descriptor()),
        ("halo2_kzg_migration_v1", v1_descriptor),
    ] {
        assert_ne!(
            (descriptor.air_id, descriptor.air_revision),
            (other.air_id, other.air_revision),
            "AIR identity collides with {name}"
        );
        assert_ne!(
            descriptor.digest().unwrap(),
            other.digest().unwrap(),
            "descriptor digest collides with {name}"
        );
    }
}

#[test]
fn public_envelope_uses_current_profile_and_fixture_values() {
    let encoded = encode_fixture_public();
    assert_eq!(encoded.len(), 94);
    assert_eq!(&encoded[..8], b"RCP3PUB2");
    assert_eq!(&encoded[8..10], &2u16.to_le_bytes());
    assert_eq!(&encoded[10..14], &APPLICATION_PROFILE_ID.to_le_bytes());
    assert_eq!(
        &encoded[14..18],
        &APPLICATION_PROFILE_REVISION.to_le_bytes()
    );
    assert_eq!(&encoded[AIR_ID_RANGE], &AIR_ID.to_le_bytes());
    assert_eq!(&encoded[AIR_REVISION_RANGE], &AIR_REVISION.to_le_bytes());
    assert_eq!(
        &encoded[DIGEST_RANGE],
        &Halo2KzgMigration::descriptor().digest().unwrap()
    );
    assert_eq!(
        application::validate_public::<Halo2KzgMigration>(&encoded),
        Ok(())
    );

    let values = Halo2KzgMigration::descriptor()
        .decode_public_body(&encoded[APPLICATION_HEADER_BYTES..])
        .expect("canonical public body");
    assert_eq!(
        values,
        [Val::new(1), Val::new(2), Val::new(2), Val::new(4)]
    );

    // Non-canonical field encoding and wrong public count are rejected.
    let mut noncanonical = encoded.clone();
    noncanonical[APPLICATION_HEADER_BYTES..APPLICATION_HEADER_BYTES + 8]
        .copy_from_slice(&Val::ORDER_U64.to_le_bytes());
    assert_eq!(
        application::validate_public::<Halo2KzgMigration>(&noncanonical),
        Err(P3Error::InvalidPublicValues)
    );
    assert_eq!(
        application::encode_public_values::<Halo2KzgMigration>(&[Val::new(1)]),
        Err(P3Error::InvalidPublicValues)
    );
}

#[test]
fn descriptor_mutation_or_mismatched_air_is_rejected() {
    let descriptor = *Halo2KzgMigration::descriptor();

    // Schema/public count mismatch.
    let mut invalid = descriptor;
    invalid.shape.public_count = 3;
    assert_eq!(invalid.validate(), Err(DescriptorError::Schema));

    // Limits mismatch.
    let mut invalid = descriptor;
    invalid.limits.public_bytes += 8;
    assert_eq!(invalid.validate(), Err(DescriptorError::Limits));

    // Shape invariant mismatch.
    let mut invalid = descriptor;
    invalid.shape.max_constraint_degree = 0;
    assert_eq!(invalid.validate(), Err(DescriptorError::Shape));

    // A descriptor whose next-row columns are not strictly sorted/in range is
    // structurally rejected.
    let mut invalid = descriptor;
    invalid.shape.next_row_columns = &[3, 0, 4];
    assert_eq!(invalid.validate(), Err(DescriptorError::Shape));

    // A well-formed descriptor with a different shape than the actual AIR is
    // rejected at registration / inspect time.
    WRONG_SHAPE_DESCRIPTOR.validate().expect("valid wrong-shape descriptor");
    assert_eq!(
        application::inspect::<WrongShapeMigration>().err(),
        Some(P3Error::InvalidParameter)
    );

    // A tampered descriptor digest in a public envelope is rejected.
    let mut wrong_digest = encode_fixture_public();
    wrong_digest[DIGEST_RANGE.start] ^= 1;
    assert_eq!(
        application::validate_public::<Halo2KzgMigration>(&wrong_digest),
        Err(P3Error::InvalidParameter)
    );

    // A tampered AIR revision/profile field is rejected as a parameter mismatch.
    let mut wrong_revision = encode_fixture_public();
    wrong_revision[AIR_REVISION_RANGE].copy_from_slice(&1u32.to_le_bytes());
    assert_eq!(
        application::validate_public::<Halo2KzgMigration>(&wrong_revision),
        Err(P3Error::InvalidParameter)
    );
}

#[test]
fn legacy_halo2_kzg_fixture_bytes_are_rejected_by_new_plonky3_codec() {
    // Verify the multi-instance legacy fixture really encodes the same
    // flattened public values [1, 2, 2, 4] as the new schema.
    let multi = load_legacy_fixture("halo2_kzg_bn254_multi_v1.hex");
    let old_instances = fixture_field(&multi, "INSTANCES");
    assert_eq!(&old_instances[..8], b"RCH2I1\0\0");
    assert_eq!(
        u32::from_be_bytes(old_instances[8..12].try_into().unwrap()),
        2,
        "multi-instance fixture must have two instance columns"
    );
    let mut offset = 12;
    let mut flattened = Vec::new();
    for _column in 0..2 {
        let length = u32::from_be_bytes(old_instances[offset..offset + 4].try_into().unwrap());
        assert_eq!(length, 2);
        offset += 4;
        for _ in 0..length {
            let value_bytes = &old_instances[offset..offset + 32];
            assert!(
                value_bytes[..24].iter().all(|&byte| byte == 0),
                "legacy Fr values are small canonical field elements"
            );
            let value = u64::from_be_bytes(value_bytes[24..32].try_into().unwrap());
            flattened.push(value);
            offset += 32;
        }
    }
    assert_eq!(offset, old_instances.len());
    assert_eq!(flattened, [1, 2, 2, 4]);

    // Both legacy fixtures must fail structural parsing under the new
    // RCP3PRF2 / RCP3PUB2 application envelope.
    for name in [
        "halo2_kzg_bn254_v1.hex",
        "halo2_kzg_bn254_multi_v1.hex",
    ] {
        let fixture = load_legacy_fixture(name);
        let params = fixture_field(&fixture, "PARAMS");
        let vk = fixture_field(&fixture, "VK");
        let proof = fixture_field(&fixture, "PROOF");
        let instances = fixture_field(&fixture, "INSTANCES");

        assert_eq!(&params[..8], b"RCH2P1\0\0");
        assert_eq!(&vk[..8], b"RCH2V1\0\0");
        assert_eq!(&instances[..8], b"RCH2I1\0\0");
        assert!(!proof.starts_with(b"RCH2"));
        assert!(!proof.starts_with(b"RCP3PRF2"));

        for (label, bytes) in [
            ("PARAMS", params),
            ("VK", vk),
            ("PROOF", proof),
            ("INSTANCES", instances),
        ] {
            assert!(
                application::validate_proof::<Halo2KzgMigration>(bytes).is_err(),
                "{name} {label} bytes were accepted as a new Plonky3 proof"
            );
            assert!(
                application::validate_public::<Halo2KzgMigration>(bytes).is_err(),
                "{name} {label} bytes were accepted as new Plonky3 public values"
            );
        }
    }

    // The new wire magic is distinct from every legacy RCH2* wire identifier.
    let new_public = encode_fixture_public();
    assert_eq!(&new_public[..8], b"RCP3PUB2");
    for legacy_magic in [
        &b"RCH2P1\0\0"[..],
        &b"RCH2V1\0\0"[..],
        &b"RCH2I1\0\0"[..],
    ] {
        assert_ne!(&new_public[..8], legacy_magic);
    }
    assert_ne!(b"RCP3PUB2", b"RCH2PUB?");
    assert_ne!(b"RCP3PRF2", b"RCH2PRF?");
}

#[test]
fn old_ipa_rczkur_bytes_are_rejected_by_new_plonky3_codec() {
    // Old Pasta/IPA migration wire magics must never parse as the current
    // Plonky3 application envelope. Cover proofs, instances and the auxiliary
    // params/VK/PK/digest artifacts with representative byte payloads.
    for magic in [
        &b"RCZKURPF"[..],
        &b"RCZKURIN"[..],
        &b"RCZKURPS"[..],
        &b"RCZKURVK"[..],
        &b"RCZKURPK"[..],
        &b"RCZKURPA"[..],
    ] {
        let mut bytes = Vec::with_capacity(magic.len() + 128);
        bytes.extend_from_slice(magic);
        bytes.extend_from_slice(&[0x5au8; 128]);
        assert!(
            application::validate_proof::<Halo2KzgMigration>(&bytes).is_err(),
            "IPA wire magic {:?} was accepted as a Plonky3 proof",
            String::from_utf8_lossy(magic)
        );
        assert!(
            application::validate_public::<Halo2KzgMigration>(&bytes).is_err(),
            "IPA wire magic {:?} was accepted as Plonky3 public values",
            String::from_utf8_lossy(magic)
        );
    }
    assert_ne!(&encode_fixture_public()[..8], b"RCZKURIN");
    assert_ne!(b"RCP3PRF2", b"RCZKURPF");

    // Also reject any real Pasta/IPA RCZKUR* fixture bytes present in the
    // shared fixture directory (best-effort scan; names may evolve).
    let root = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../tests/fixtures/halo2_kzg_migration");
    if let Ok(entries) = fs::read_dir(&root) {
        for entry in entries.flatten() {
            let path = entry.path();
            if !path.is_file() {
                continue;
            }
            let bytes = read_fixture(&path);
            if bytes.starts_with(b"RCZKUR") {
                assert!(
                    application::validate_proof::<Halo2KzgMigration>(&bytes).is_err(),
                    "{} was accepted as a Plonky3 proof",
                    path.display()
                );
                assert!(
                    application::validate_public::<Halo2KzgMigration>(&bytes).is_err(),
                    "{} was accepted as Plonky3 public values",
                    path.display()
                );
            }
        }
    }
}

#[test]
fn historical_rev1_and_current_rev2_fixtures_have_verified_pins_and_reject_cross_revision() {
    let directory = fri_fixture_dir();
    let manifest =
        fs::read_to_string(directory.join("manifest.json")).expect("read fri fixture manifest");

    assert!(manifest.contains("\"schemaVersion\": 1"));
    assert!(manifest.contains("\"revision\": \"halo2-kzg-migration-fri-fixtures-v1\""));
    assert!(manifest.contains("\"current_air_revision\": 2"));
    assert!(manifest.contains("\"witness_policy\":"));
    assert!(manifest.contains("\"air_id\": 10"));
    assert!(manifest.contains("\"air_revision\": 1"));
    assert!(manifest.contains("\"air_revision\": 2"));
    assert!(manifest.contains("\"public_values\": 4"));
    assert!(manifest.contains("\"witness_bytes\": 16"));
    assert!(manifest.contains("\"role\": \"historical\""));
    assert!(manifest.contains("\"role\": \"current\""));

    // Only the four public artifacts are present per revision; no witness or
    // proving key file may exist.
    for revision_dir in ["v1", "v2"] {
        let mut names: Vec<String> = fs::read_dir(directory.join(revision_dir))
            .expect("read revision fixture directory")
            .map(|entry| {
                entry
                    .expect("fixture entry")
                    .file_name()
                    .into_string()
                    .expect("utf8 file name")
            })
            .collect();
        names.sort();
        assert_eq!(
            names,
            [
                "fixture.descriptor",
                "fixture.descriptor.sha256",
                "fixture.proof",
                "fixture.public",
            ],
            "unexpected files in fri/{revision_dir}"
        );
    }

    let load = |relative: &str| read_fixture(&directory.join(relative));

    let v1_proof = load("v1/fixture.proof");
    let v1_public = load("v1/fixture.public");
    let v1_descriptor = load("v1/fixture.descriptor");
    let v1_descriptor_digest = load("v1/fixture.descriptor.sha256");
    let v2_proof = load("v2/fixture.proof");
    let v2_public = load("v2/fixture.public");
    let v2_descriptor = load("v2/fixture.descriptor");
    let v2_descriptor_digest = load("v2/fixture.descriptor.sha256");

    // Frozen historical rev1 descriptor manifest.
    assert_eq!(&v1_descriptor[..8], b"RCP3AIR2");
    assert_eq!(
        descriptor_manifest_u32(&v1_descriptor, 8),
        APPLICATION_PROFILE_ID
    );
    assert_eq!(
        descriptor_manifest_u32(&v1_descriptor, 12),
        APPLICATION_PROFILE_REVISION
    );
    assert_eq!(descriptor_manifest_u32(&v1_descriptor, 16), 10);
    assert_eq!(descriptor_manifest_u32(&v1_descriptor, 20), 1);
    let v1_digest_bytes: [u8; 32] = Sha256::digest(&v1_descriptor).into();
    let v1_digest = hex_lower(&v1_digest_bytes);
    assert_eq!(
        v1_descriptor_digest,
        format!("{v1_digest}\n").into_bytes(),
        "v1 descriptor_digest must be 64 lowercase hex + newline"
    );
    assert_eq!(v1_descriptor_digest.len(), 65);
    assert_eq!(
        v1_descriptor_digest
            .iter()
            .all(|&byte| byte == b'\n' || byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte)),
        true
    );

    // Historical rev1 public and proof envelopes carry revision 1 and the
    // historical descriptor digest, and encode [1,2,2,4].
    assert_eq!(&v1_public[..8], b"RCP3PUB2");
    assert_eq!(&v1_public[AIR_ID_RANGE], &10u32.to_le_bytes());
    assert_eq!(&v1_public[AIR_REVISION_RANGE], &1u32.to_le_bytes());
    assert_eq!(&v1_public[DIGEST_RANGE], &v1_digest_bytes);
    assert_eq!(
        body_values(&v1_public),
        [Val::new(1), Val::new(2), Val::new(2), Val::new(4)]
    );
    assert_eq!(&v1_proof[..8], b"RCP3PRF2");
    assert_eq!(&v1_proof[AIR_ID_RANGE], &10u32.to_le_bytes());
    assert_eq!(&v1_proof[AIR_REVISION_RANGE], &1u32.to_le_bytes());
    assert_eq!(&v1_proof[DIGEST_RANGE], &v1_digest_bytes);

    // Current rev2 fixture matches the compiled descriptor, public encoding,
    // digest and canonical verification.
    let current_descriptor = Halo2KzgMigration::descriptor()
        .manifest()
        .expect("current descriptor manifest");
    let current_digest = Halo2KzgMigration::descriptor()
        .digest()
        .expect("current descriptor digest");
    let current_digest_hex = hex_lower(&current_digest);
    assert_eq!(v2_descriptor, current_descriptor);
    assert_eq!(
        v2_descriptor_digest,
        format!("{current_digest_hex}\n").into_bytes()
    );
    assert_eq!(v2_public, encode_fixture_public());
    assert_eq!(&v2_public[AIR_ID_RANGE], &10u32.to_le_bytes());
    assert_eq!(&v2_public[AIR_REVISION_RANGE], &2u32.to_le_bytes());
    assert_eq!(&v2_public[DIGEST_RANGE], &current_digest);
    assert_eq!(&v2_proof[..8], b"RCP3PRF2");
    assert_eq!(&v2_proof[AIR_ID_RANGE], &10u32.to_le_bytes());
    assert_eq!(&v2_proof[AIR_REVISION_RANGE], &2u32.to_le_bytes());
    assert_eq!(&v2_proof[DIGEST_RANGE], &current_digest);
    application::validate_proof::<Halo2KzgMigration>(&v2_proof)
        .expect("v2 fixture proof envelope is valid");
    application::verify::<Halo2KzgMigration>(&v2_proof, &v2_public)
        .expect("v2 fixture proof verifies");
    assert_ne!(v1_digest, current_digest_hex);
    assert_ne!(v1_proof, v2_proof);

    // Manifest metadata hashes/bytes/hex fields match the actual files.
    assert_manifest_metadata(&manifest, "v1/fixture.proof", &v1_proof, None);
    assert_manifest_metadata(&manifest, "v1/fixture.public", &v1_public, None);
    assert_manifest_metadata(&manifest, "v1/fixture.descriptor", &v1_descriptor, None);
    assert_manifest_metadata(
        &manifest,
        "v1/fixture.descriptor.sha256",
        &v1_descriptor_digest,
        Some(&v1_digest),
    );
    assert_manifest_metadata(&manifest, "v2/fixture.proof", &v2_proof, None);
    assert_manifest_metadata(&manifest, "v2/fixture.public", &v2_public, None);
    assert_manifest_metadata(&manifest, "v2/fixture.descriptor", &v2_descriptor, None);
    assert_manifest_metadata(
        &manifest,
        "v2/fixture.descriptor.sha256",
        &v2_descriptor_digest,
        Some(&current_digest_hex),
    );

    // Rev2 code must reject the old rev1 proof/public envelopes due to the AIR
    // revision / descriptor mismatch, never verify them as true.
    assert_eq!(
        application::validate_public::<Halo2KzgMigration>(&v1_public),
        Err(P3Error::InvalidParameter)
    );
    assert_eq!(
        application::validate_proof::<Halo2KzgMigration>(&v1_proof),
        Err(P3Error::InvalidParameter)
    );
    assert_eq!(
        application::verify::<Halo2KzgMigration>(&v1_proof, &v2_public),
        Err(P3Error::InvalidParameter)
    );
    assert_eq!(
        application::verify::<Halo2KzgMigration>(&v1_proof, &v1_public),
        Err(P3Error::InvalidParameter)
    );
    // The reverse direction is also rejected structurally by the historical
    // rev1 descriptor identity.
    assert_eq!(
        application::validate_proof::<Halo2KzgMigrationV1>(&v2_proof),
        Err(P3Error::InvalidParameter)
    );
    assert_eq!(
        application::validate_public::<Halo2KzgMigrationV1>(&v2_public),
        Err(P3Error::InvalidParameter)
    );
}

#[cfg(not(feature = "verify-only"))]
mod prover_tests {
    use super::*;

    use std::sync::OnceLock;

    use p3_air::{AirLayout, SymbolicExpr, check_all_constraints, get_symbolic_constraints};
    use p3_field::{PrimeCharacteristicRing, PrimeField64};
    use p3_matrix::Matrix;
    use rust_crypto_ffi::plonky3::application::ProverAir;

    use plonky3_external_air::halo2_kzg_migration::{
        ADVICE0_COLUMN, ADVICE1_COLUMN, COPY0_SELECTOR_COLUMN, COPY1_SELECTOR_COLUMN,
        GATE_SELECTOR_COLUMN, RANGE_BITS_COLUMN, witness_for,
    };

    struct Honest {
        witness: Vec<u8>,
        public: Vec<u8>,
        proof: Vec<u8>,
    }

    fn honest() -> &'static Honest {
        static HONEST: OnceLock<Honest> = OnceLock::new();
        HONEST.get_or_init(|| {
            let (witness, public) = halo2_kzg_migration::fixture();
            application::validate_public::<Halo2KzgMigration>(&public)
                .expect("canonical public envelope");
            let proof = application::prove::<Halo2KzgMigration>(&witness, &public)
                .expect("honest multi-instance proof");
            Honest {
                witness,
                public,
                proof,
            }
        })
    }

    fn decode_public<A: ApprovedAir>(encoded: &[u8]) -> Vec<Val> {
        A::descriptor()
            .decode_public_body(&encoded[APPLICATION_HEADER_BYTES..])
            .expect("canonical public body")
    }

    fn encode_public<A: ApprovedAir>(values: &[Val]) -> Vec<u8> {
        application::encode_public_values::<A>(values).expect("valid public values")
    }

    fn honest_trace(values: &[Val]) -> p3_matrix::dense::RowMajorMatrix<Val> {
        let honest = honest();
        let decoded = <Halo2KzgMigration as ProverAir>::decode_witness(&honest.witness)
            .expect("valid witness");
        <Halo2KzgMigration as ProverAir>::build_trace(&decoded, values)
            .expect("honest trace builds")
    }

    fn values_for_start(start: u64) -> Vec<Val> {
        vec![
            Val::new(start),
            Val::new(start + 1),
            Val::new(2 * start),
            Val::new(2 * (start + 1)),
        ]
    }

    fn trace_for_start(start: u64) -> (Vec<Val>, p3_matrix::dense::RowMajorMatrix<Val>) {
        let witness = witness_for(start, 2 * start);
        let decoded = <Halo2KzgMigration as ProverAir>::decode_witness(&witness)
            .expect("canonical boundary witness");
        let values = values_for_start(start);
        let trace = <Halo2KzgMigration as ProverAir>::build_trace(&decoded, &values)
            .expect("boundary trace builds");
        (values, trace)
    }

    fn all_constraints_ok(
        trace: &p3_matrix::dense::RowMajorMatrix<Val>,
        values: &[Val],
    ) -> bool {
        check_all_constraints(&Halo2KzgMigrationAir, trace, values, Some(1)).is_ok()
    }

    fn set_row_consistent(
        trace: &mut p3_matrix::dense::RowMajorMatrix<Val>,
        row: usize,
        advice0: u64,
        advice1: u64,
        with_bits: bool,
    ) {
        let base = row * TRACE_WIDTH;
        trace.values[base + ADVICE0_COLUMN] = Val::new(advice0);
        trace.values[base + ADVICE1_COLUMN] = Val::new(advice1);
        if with_bits {
            for bit in 0..16 {
                trace.values[base + RANGE_BITS_COLUMN + bit] =
                    Val::new((advice0 >> bit) & 1);
            }
        }
    }

    #[test]
    fn honest_multi_public_fixture_proves_verifies_and_satisfies_air() {
        let honest = honest();
        assert_eq!(honest.public.len(), 94);
        assert_eq!(&honest.public[..8], b"RCP3PUB2");
        assert_eq!(&honest.proof[..8], b"RCP3PRF2");
        assert!(!honest.public.starts_with(b"RCH2"));
        assert!(!honest.proof.starts_with(b"RCH2"));
        assert!(!honest.proof.starts_with(b"RCZKUR"));
        assert_eq!(&honest.public[AIR_ID_RANGE], &10u32.to_le_bytes());
        assert_eq!(&honest.public[AIR_REVISION_RANGE], &2u32.to_le_bytes());

        application::validate_public::<Halo2KzgMigration>(&honest.public)
            .expect("canonical public envelope");
        application::validate_proof::<Halo2KzgMigration>(&honest.proof)
            .expect("canonical proof envelope");
        application::verify::<Halo2KzgMigration>(&honest.proof, &honest.public)
            .expect("honest multi-instance statement verifies");

        let values = decode_public::<Halo2KzgMigration>(&honest.public);
        assert_eq!(
            values,
            [Val::new(1), Val::new(2), Val::new(2), Val::new(4)]
        );

        let trace = honest_trace(&values);
        assert_eq!(trace.height(), TRACE_ROWS);
        assert_eq!(trace.width(), TRACE_WIDTH);
        let report = check_all_constraints(&Halo2KzgMigrationAir, &trace, &values, Some(1));
        assert!(report.is_ok(), "honest trace failed: {:?}", report.failures);

        // Public copy binding rows 0 and 1.
        assert_eq!(trace.values[ADVICE0_COLUMN], Val::new(1));
        assert_eq!(trace.values[ADVICE1_COLUMN], Val::new(2));
        assert_eq!(trace.values[COPY0_SELECTOR_COLUMN], Val::ONE);
        assert_eq!(trace.values[COPY1_SELECTOR_COLUMN], Val::ZERO);
        assert_eq!(trace.values[TRACE_WIDTH + ADVICE0_COLUMN], Val::new(2));
        assert_eq!(trace.values[TRACE_WIDTH + ADVICE1_COLUMN], Val::new(4));
        assert_eq!(trace.values[TRACE_WIDTH + COPY0_SELECTOR_COLUMN], Val::ZERO);
        assert_eq!(trace.values[TRACE_WIDTH + COPY1_SELECTOR_COLUMN], Val::ONE);
        // Last row reaches 1 + 255 = 256 and does not wrap to row 0 (a=1).
        let last = (TRACE_ROWS - 1) * TRACE_WIDTH;
        assert_eq!(trace.values[last + ADVICE0_COLUMN], Val::new(256));
        assert_eq!(trace.values[last + ADVICE1_COLUMN], Val::new(512));

        let layout = AirLayout::from_air(&Halo2KzgMigrationAir);
        let constraints = get_symbolic_constraints(&Halo2KzgMigrationAir, layout);
        let degree = constraints
            .iter()
            .map(SymbolicExpr::degree_multiple)
            .max()
            .unwrap_or(0);
        assert_eq!(
            degree, 2,
            "descriptor must pin the exact symbolic maximum degree"
        );
        assert_eq!(
            degree,
            Halo2KzgMigration::descriptor().shape.max_constraint_degree as usize
        );
        assert!(!constraints.is_empty());
        assert!(
            constraints.len()
                <= Halo2KzgMigration::descriptor()
                    .shape
                    .constraint_count_bound as usize,
            "constraint count {} exceeds the descriptor bound",
            constraints.len()
        );

        assert!(
            honest.proof.len() <= Halo2KzgMigration::descriptor().limits.max_proof_bytes as usize
        );
        assert!(
            application::experimental_security_bits::<Halo2KzgMigration>().unwrap() >= 127
        );

        // Freshly generated public/descriptor match the checked-in v2 fixture,
        // and the fixture proof verifies against the fresh public values.
        let directory = fri_fixture_dir();
        let fixture_public = read_fixture(&directory.join("v2/fixture.public"));
        let fixture_descriptor = read_fixture(&directory.join("v2/fixture.descriptor"));
        let fixture_proof = read_fixture(&directory.join("v2/fixture.proof"));
        assert_eq!(honest.public, fixture_public);
        assert_eq!(
            Halo2KzgMigration::descriptor().manifest().unwrap(),
            fixture_descriptor
        );
        application::verify::<Halo2KzgMigration>(&fixture_proof, &honest.public)
            .expect("fixture v2 proof verifies against fresh independent public values");
        application::verify::<Halo2KzgMigration>(&honest.proof, &fixture_public)
            .expect("fresh proof verifies against fixture public values");

        eprintln!(
            "Halo2KzgMigration rev2 rows={TRACE_ROWS} width={TRACE_WIDTH} public={PUBLIC_COUNT} \
             witness_bytes={WITNESS_BYTES} proof_bytes={} constraints={} max_degree={degree} \
             security_bits={}",
            honest.proof.len(),
            constraints.len(),
            application::experimental_security_bits::<Halo2KzgMigration>().unwrap(),
        );
    }

    #[test]
    fn boundary_starts_zero_one_max_prove_and_65281_is_rejected() {
        assert_eq!(MAX_ADVICE0_START, 65_280);
        for start in [0u64, 1, 65_280] {
            let (values, trace) = trace_for_start(start);
            assert!(
                all_constraints_ok(&trace, &values),
                "start={start} honest boundary trace failed constraints"
            );
            // Public copy values on rows 0 and 1.
            assert_eq!(trace.values[ADVICE0_COLUMN], Val::new(start));
            assert_eq!(trace.values[ADVICE1_COLUMN], Val::new(2 * start));
            assert_eq!(
                trace.values[TRACE_WIDTH + ADVICE0_COLUMN],
                Val::new(start + 1)
            );
            assert_eq!(
                trace.values[TRACE_WIDTH + ADVICE1_COLUMN],
                Val::new(2 * (start + 1))
            );
            // Last row maximum checks.
            let last = (TRACE_ROWS - 1) * TRACE_WIDTH;
            assert_eq!(
                trace.values[last + ADVICE0_COLUMN],
                Val::new(start + 255)
            );
            assert_eq!(
                trace.values[last + ADVICE1_COLUMN],
                Val::new(2 * (start + 255))
            );
            if start == 65_280 {
                assert_eq!(
                    trace.values[last + ADVICE0_COLUMN],
                    Val::new(65_535)
                );
                assert_eq!(
                    trace.values[last + ADVICE1_COLUMN],
                    Val::new(131_070)
                );
                for bit in 0..16 {
                    assert_eq!(
                        trace.values[last + RANGE_BITS_COLUMN + bit],
                        Val::ONE,
                        "max boundary bit {bit} must be one"
                    );
                }
            }

            let public = encode_public::<Halo2KzgMigration>(&values);
            assert_eq!(
                application::validate_public::<Halo2KzgMigration>(&public),
                Ok(())
            );
            let witness = witness_for(start, 2 * start);
            let proof = application::prove::<Halo2KzgMigration>(&witness, &public)
                .expect("boundary statement proves");
            application::verify::<Halo2KzgMigration>(&proof, &public)
                .expect("boundary statement verifies");
            assert_eq!(&proof[..8], b"RCP3PRF2");
        }

        // One past the boundary: 65281 would push row 255 to 65536, outside the
        // 16-bit range. Reject at witness/trace construction time and prove.
        let overflow_witness = witness_for(65_281, 130_562);
        let overflow_values = values_for_start(65_281);
        let overflow_public = encode_public::<Halo2KzgMigration>(&overflow_values);
        assert_eq!(
            application::validate_public::<Halo2KzgMigration>(&overflow_public),
            Ok(())
        );
        let decoded = <Halo2KzgMigration as ProverAir>::decode_witness(&overflow_witness)
            .expect("canonical overflow witness");
        assert_eq!(
            <Halo2KzgMigration as ProverAir>::build_trace(&decoded, &overflow_values),
            Err(P3Error::InvalidWitness)
        );
        assert_eq!(
            application::prove::<Halo2KzgMigration>(&overflow_witness, &overflow_public),
            Err(P3Error::InvalidWitness)
        );

        // Constraint-level boundary proof: the max-start trace is valid, but
        // setting its last row to 65536 with gate-consistent advice1=131072 and
        // zero bits must fail the AIR constraints directly.
        let (max_values, mut max_trace) = trace_for_start(65_280);
        assert!(all_constraints_ok(&max_trace, &max_values));
        let last = (TRACE_ROWS - 1) * TRACE_WIDTH;
        set_row_consistent(&mut max_trace, TRACE_ROWS - 1, 65_537, 131_074, true);
        assert!(
            !all_constraints_ok(&max_trace, &max_values),
            "row 255 at 65537 with consistent bits was accepted"
        );
        set_row_consistent(&mut max_trace, TRACE_ROWS - 1, 65_536, 131_072, false);
        for bit in 0..16 {
            max_trace.values[last + RANGE_BITS_COLUMN + bit] = Val::ZERO;
        }
        assert!(
            !all_constraints_ok(&max_trace, &max_values),
            "row 255 at 65536 with zero bits was accepted"
        );
    }

    #[test]
    fn wrong_public_value_at_each_field_is_rejected_by_prove_and_verify() {
        let honest = honest();
        let values = decode_public::<Halo2KzgMigration>(&honest.public);

        for position in 0..PUBLIC_COUNT {
            let mut wrong_values = values.clone();
            wrong_values[position] += Val::ONE;
            let wrong_public = encode_public::<Halo2KzgMigration>(&wrong_values);

            assert_eq!(
                application::verify::<Halo2KzgMigration>(&honest.proof, &wrong_public),
                Err(P3Error::VerificationFailed),
                "public field {position} was not bound by the proof"
            );
            assert_eq!(
                application::prove::<Halo2KzgMigration>(&honest.witness, &wrong_public),
                Err(P3Error::InvalidWitness),
                "honest witness unexpectedly produced a proof for public field {position} mutation"
            );
            let decoded = <Halo2KzgMigration as ProverAir>::decode_witness(&honest.witness)
                .expect("valid witness");
            assert_eq!(
                <Halo2KzgMigration as ProverAir>::build_trace(&decoded, &wrong_values),
                Err(P3Error::InvalidWitness),
                "build_trace accepted wrong public field {position}"
            );
        }

        // Public field order mutation: swapping the two instance columns does
        // not preserve the statement.
        let mut swapped_values = values.clone();
        swapped_values.swap(0, 1);
        swapped_values.swap(2, 3);
        let swapped_public = encode_public::<Halo2KzgMigration>(&swapped_values);
        assert_eq!(
            application::verify::<Halo2KzgMigration>(&honest.proof, &swapped_public),
            Err(P3Error::VerificationFailed)
        );
        assert_eq!(
            application::prove::<Halo2KzgMigration>(&honest.witness, &swapped_public),
            Err(P3Error::InvalidWitness)
        );
        let trace = honest_trace(&values);
        assert!(
            !check_all_constraints(&Halo2KzgMigrationAir, &trace, &swapped_values, Some(1)).is_ok(),
            "constraint checker accepted a permuted public column order"
        );
    }

    #[test]
    fn wrong_witness_starts_and_redundant_b_start_are_rejected() {
        let honest = honest();
        let values = decode_public::<Halo2KzgMigration>(&honest.public);

        // Wrong public-matching starts and redundant b_start mismatch pairs.
        for (advice0_start, advice1_start) in [
            (2u64, 4u64),
            (1, 3),
            (1, 4),
            (0, 0),
            (0, 1),
            (2, 3),
            (65_280, 130_561),
            (65_280, 130_562),
        ] {
            let wrong_witness = witness_for(advice0_start, advice1_start);
            let decoded = <Halo2KzgMigration as ProverAir>::decode_witness(&wrong_witness)
                .expect("canonical wrong witness");
            assert_eq!(
                <Halo2KzgMigration as ProverAir>::build_trace(&decoded, &values),
                Err(P3Error::InvalidWitness),
                "build_trace accepted wrong starting values ({advice0_start}, {advice1_start})"
            );
            assert_eq!(
                application::prove::<Halo2KzgMigration>(&wrong_witness, &honest.public),
                Err(P3Error::InvalidWitness),
                "prove accepted wrong starting values ({advice0_start}, {advice1_start})"
            );
        }

        // Length and canonicality failures are distinguished from a false
        // statement.
        assert_eq!(
            <Halo2KzgMigration as ProverAir>::decode_witness(&honest.witness[..8]),
            Err(P3Error::InvalidLength)
        );
        let mut trailing = honest.witness.clone();
        trailing.push(0);
        assert_eq!(
            <Halo2KzgMigration as ProverAir>::decode_witness(&trailing),
            Err(P3Error::InvalidLength)
        );
        let mut noncanonical = honest.witness.clone();
        noncanonical[..8].copy_from_slice(&Val::ORDER_U64.to_le_bytes());
        assert_eq!(
            <Halo2KzgMigration as ProverAir>::decode_witness(&noncanonical),
            Err(P3Error::InvalidWitness)
        );
        assert_eq!(
            application::prove::<Halo2KzgMigration>(&noncanonical, &honest.public),
            Err(P3Error::InvalidWitness)
        );
        let mut noncanonical_b = honest.witness.clone();
        noncanonical_b[8..16].copy_from_slice(&Val::ORDER_U64.to_le_bytes());
        assert_eq!(
            <Halo2KzgMigration as ProverAir>::decode_witness(&noncanonical_b),
            Err(P3Error::InvalidWitness)
        );
        assert_eq!(
            application::prove::<Halo2KzgMigration>(&noncanonical_b, &honest.public),
            Err(P3Error::InvalidWitness)
        );

        // Wrong expected length is rejected by build_trace.
        let decoded = <Halo2KzgMigration as ProverAir>::decode_witness(&honest.witness).unwrap();
        assert_eq!(
            <Halo2KzgMigration as ProverAir>::build_trace(&decoded, &values[..3]),
            Err(P3Error::InvalidPublicValues)
        );
    }

    #[test]
    fn constraint_level_copy_gate_and_public_negatives_are_rejected() {
        let honest = honest();
        let values = decode_public::<Halo2KzgMigration>(&honest.public);
        let trace = honest_trace(&values);
        assert!(all_constraints_ok(&trace, &values));

        // Falsify the current-row gate on a non-copy intermediary row.
        let mut wrong_gate = trace.clone();
        wrong_gate.values[10 * TRACE_WIDTH + ADVICE1_COLUMN] += Val::ONE;
        assert!(
            !all_constraints_ok(&wrong_gate, &values),
            "advice1 != 2 * advice0 was accepted on row 10"
        );

        // Gate selector cannot be disabled on any row.
        let mut disabled_gate = trace.clone();
        disabled_gate.values[GATE_SELECTOR_COLUMN] = Val::ZERO;
        assert!(
            !all_constraints_ok(&disabled_gate, &values),
            "switching off the gate selector was accepted"
        );

        // Flip the copy selector schedule (row 2 claims row 1 copy slot).
        let mut wrong_schedule = trace.clone();
        wrong_schedule.values[2 * TRACE_WIDTH + COPY1_SELECTOR_COLUMN] = Val::ONE;
        assert!(
            !all_constraints_ok(&wrong_schedule, &values),
            "shifting the copy selector schedule was accepted"
        );

        // COPY0 must be scheduled only on row 0.
        let mut late_copy0 = trace.clone();
        late_copy0.values[TRACE_WIDTH + COPY0_SELECTOR_COLUMN] = Val::ONE;
        assert!(
            !all_constraints_ok(&late_copy0, &values),
            "a second row-0 copy selector was accepted"
        );

        // Disable or move the copy selectors away from rows 0/1.
        let mut disabled_copy0 = trace.clone();
        disabled_copy0.values[COPY0_SELECTOR_COLUMN] = Val::ZERO;
        assert!(
            !all_constraints_ok(&disabled_copy0, &values),
            "disabling the row-0 copy selector was accepted"
        );
        let mut disabled_copy1 = trace.clone();
        disabled_copy1.values[TRACE_WIDTH + COPY1_SELECTOR_COLUMN] = Val::ZERO;
        assert!(
            !all_constraints_ok(&disabled_copy1, &values),
            "disabling the row-1 copy selector was accepted"
        );

        // Keep gate and 16-bit range valid on row 0 but change advice0/advice1
        // away from the public copy binding (3, 6 with bits 0b11).
        let mut wrong_copy = trace.clone();
        set_row_consistent(&mut wrong_copy, 0, 3, 6, true);
        assert!(
            !all_constraints_ok(&wrong_copy, &values),
            "row 0 advice cells were not copy-bound to the public schema"
        );

        // Row 1 copy binding: 7, 14 with bits 0b111.
        let mut wrong_copy_row1 = trace.clone();
        set_row_consistent(&mut wrong_copy_row1, 1, 7, 14, true);
        assert!(
            !all_constraints_ok(&wrong_copy_row1, &values),
            "row 1 advice cells were not copy-bound to the public schema"
        );

        // Public value mutation in the constraint checker directly.
        for position in 0..PUBLIC_COUNT {
            let mut mutated_values = values.clone();
            mutated_values[position] += Val::ONE;
            assert!(
                !all_constraints_ok(&trace, &mutated_values),
                "constraint checker accepted mutated public field {position}"
            );
        }
    }

    #[test]
    fn constraint_level_progression_range_and_last_row_negatives_are_rejected() {
        let honest = honest();
        let values = decode_public::<Halo2KzgMigration>(&honest.public);
        let trace = honest_trace(&values);
        assert!(all_constraints_ok(&trace, &values));

        // Non-copy intermediate row: keep gate and 16 bits consistent, but
        // break the arithmetic progression (row 100 should be 101, not 102).
        let row = 100usize;
        assert_eq!(trace.values[row * TRACE_WIDTH + COPY0_SELECTOR_COLUMN], Val::ZERO);
        assert_eq!(trace.values[row * TRACE_WIDTH + COPY1_SELECTOR_COLUMN], Val::ZERO);
        let mut broken_progression = trace.clone();
        set_row_consistent(&mut broken_progression, row, 102, 204, true);
        assert!(
            !all_constraints_ok(&broken_progression, &values),
            "a gate/range-consistent intermediate row with broken progression was accepted"
        );

        // Last row mutation: row 255 itself is gate/range consistent, but the
        // transition from row 254 (a=255 -> a[255] must be 256) is broken.
        let mut last_row_mutation = trace.clone();
        set_row_consistent(&mut last_row_mutation, TRACE_ROWS - 1, 257, 514, true);
        assert!(
            !all_constraints_ok(&last_row_mutation, &values),
            "mutating the last row while keeping gate/range valid was accepted"
        );
        let mut last_row_gate = trace.clone();
        last_row_gate.values[(TRACE_ROWS - 1) * TRACE_WIDTH + ADVICE1_COLUMN] += Val::ONE;
        assert!(
            !all_constraints_ok(&last_row_gate, &values),
            "mutating the last row gate was accepted"
        );

        // Explicit no-wrap check: the last row is NOT forced to be followed by
        // row 0. The honest trace has a[255] = 256, a[0] = 1, so a[255] + 1 !=
        // a[0], yet all constraints accept it.
        let last_a = trace.values[(TRACE_ROWS - 1) * TRACE_WIDTH + ADVICE0_COLUMN]
            .as_canonical_u64();
        let first_a = trace.values[ADVICE0_COLUMN].as_canonical_u64();
        assert_eq!(last_a, 256);
        assert_eq!(first_a, 1);
        assert_ne!(last_a + 1, first_a, "test trace must exhibit no wrap");
        assert!(all_constraints_ok(&trace, &values));

        // Non-boolean bit in the 16-bit decomposition.
        let mut non_boolean = trace.clone();
        non_boolean.values[4 * TRACE_WIDTH + RANGE_BITS_COLUMN] = Val::new(2);
        assert!(
            !all_constraints_ok(&non_boolean, &values),
            "a non-boolean range bit was accepted"
        );

        // Boolean bit flip without matching recomposition.
        let mut wrong_recomposition = trace.clone();
        let bit_index = 6 * TRACE_WIDTH + RANGE_BITS_COLUMN + 1;
        wrong_recomposition.values[bit_index] =
            if wrong_recomposition.values[bit_index] == Val::ZERO {
                Val::ONE
            } else {
                Val::ZERO
            };
        assert!(
            !all_constraints_ok(&wrong_recomposition, &values),
            "range bits that do not recompose the limb were accepted"
        );

        // Out-of-16-bit-range advice0 on an intermediate row with the gate
        // still satisfied (70000, 140000) and zero bits. Only the range
        // recomposition constraint (and progression) can reject this
        // otherwise gate-valid row.
        let mut out_of_range = trace.clone();
        set_row_consistent(&mut out_of_range, 5, 70_000, 140_000, false);
        assert!(
            !all_constraints_ok(&out_of_range, &values),
            "an out-of-16-bit-range advice row was accepted"
        );

        // 65536 exactly is also unrepresentable by 16 boolean bits even with
        // all bits zero and gate-consistent advice1=131072.
        let mut wide = trace.clone();
        set_row_consistent(&mut wide, 7, 65_536, 131_072, false);
        assert!(
            !all_constraints_ok(&wide, &values),
            "a=65536 with zero bits and consistent gate was accepted"
        );
    }

    #[test]
    fn tampered_truncated_trailing_and_oversize_proofs_are_rejected() {
        let honest = honest();
        let max = Halo2KzgMigration::descriptor().limits.max_proof_bytes as usize;

        let mut tampered_payload = honest.proof.clone();
        let last = tampered_payload.len() - 1;
        tampered_payload[last] ^= 1;
        assert!(
            application::verify::<Halo2KzgMigration>(&tampered_payload, &honest.public).is_err(),
            "a tampered proof payload was accepted"
        );

        let mut tampered_magic = honest.proof.clone();
        tampered_magic[0] ^= 1;
        assert!(application::validate_proof::<Halo2KzgMigration>(&tampered_magic).is_err());
        assert!(application::verify::<Halo2KzgMigration>(&tampered_magic, &honest.public).is_err());

        let mut tampered_digest = honest.proof.clone();
        tampered_digest[DIGEST_RANGE.start] ^= 1;
        assert_eq!(
            application::validate_proof::<Halo2KzgMigration>(&tampered_digest),
            Err(P3Error::InvalidParameter)
        );
        assert_eq!(
            application::verify::<Halo2KzgMigration>(&tampered_digest, &honest.public),
            Err(P3Error::InvalidParameter)
        );

        let truncated = &honest.proof[..honest.proof.len() - 1];
        assert!(application::validate_proof::<Halo2KzgMigration>(truncated).is_err());
        assert!(application::verify::<Halo2KzgMigration>(truncated, &honest.public).is_err());

        let short = &honest.proof[..APPLICATION_HEADER_BYTES - 1];
        assert!(application::validate_proof::<Halo2KzgMigration>(short).is_err());

        let mut trailing = honest.proof.clone();
        trailing.push(0);
        assert_eq!(
            application::validate_proof::<Halo2KzgMigration>(&trailing),
            Err(P3Error::InvalidLength)
        );
        assert!(application::verify::<Halo2KzgMigration>(&trailing, &honest.public).is_err());

        let mut oversize = honest.proof.clone();
        oversize.resize(max + 1, 0);
        assert_eq!(
            application::validate_proof::<Halo2KzgMigration>(&oversize),
            Err(P3Error::InvalidLength)
        );
        assert_eq!(
            application::verify::<Halo2KzgMigration>(&oversize, &honest.public),
            Err(P3Error::InvalidLength)
        );

        // Empty proof is malformed, never true.
        assert!(application::validate_proof::<Halo2KzgMigration>(&[]).is_err());
        assert!(application::verify::<Halo2KzgMigration>(&[], &honest.public).is_err());
    }

    #[test]
    fn relabeled_proof_does_not_verify_under_another_identity() {
        let honest = honest();
        let values = decode_public::<Halo2KzgMigration>(&honest.public);
        let alternate_public = encode_public::<AlternateMigration>(&values);
        let alternate_digest = ALTERNATE_DESCRIPTOR.digest().unwrap();

        let mut relabeled = honest.proof.clone();
        relabeled[AIR_ID_RANGE].copy_from_slice(&ALTERNATE_DESCRIPTOR.air_id.to_le_bytes());
        relabeled[AIR_REVISION_RANGE]
            .copy_from_slice(&ALTERNATE_DESCRIPTOR.air_revision.to_le_bytes());
        relabeled[DIGEST_RANGE].copy_from_slice(&alternate_digest);

        // The alternate descriptor has the same shape, so the structure still
        // parses; the transcript-bound descriptor digest makes verification fail.
        application::validate_proof::<AlternateMigration>(&relabeled)
            .expect("same-shape relabel is structurally valid");
        assert_eq!(
            application::verify::<AlternateMigration>(&relabeled, &alternate_public),
            Err(P3Error::VerificationFailed),
            "a relabeled KZG-migration proof must not verify as another identity"
        );

        // The original descriptor no longer accepts the relabeled header.
        assert_eq!(
            application::validate_proof::<Halo2KzgMigration>(&relabeled),
            Err(P3Error::InvalidParameter)
        );

        // Relabeling to the historical rev1 descriptor is rejected as well.
        let v1_digest = Halo2KzgMigrationV1::descriptor().digest().unwrap();
        let mut rev1_relabel = honest.proof.clone();
        rev1_relabel[AIR_ID_RANGE].copy_from_slice(&10u32.to_le_bytes());
        rev1_relabel[AIR_REVISION_RANGE].copy_from_slice(&1u32.to_le_bytes());
        rev1_relabel[DIGEST_RANGE].copy_from_slice(&v1_digest);
        assert!(
            application::validate_proof::<Halo2KzgMigrationV1>(&rev1_relabel).is_err(),
            "a rev2 proof relabeled as the rev1 historical AIR must not validate"
        );

        // Relabeling to Square (different shape) is rejected as well.
        let square_public = application::encode_public_values::<Square>(&[Val::new(49)]).unwrap();
        let mut square_relabel = honest.proof.clone();
        square_relabel[AIR_ID_RANGE].copy_from_slice(&Square::descriptor().air_id.to_le_bytes());
        square_relabel[AIR_REVISION_RANGE]
            .copy_from_slice(&Square::descriptor().air_revision.to_le_bytes());
        square_relabel[DIGEST_RANGE].copy_from_slice(&Square::descriptor().digest().unwrap());
        assert!(
            application::verify::<Square>(&square_relabel, &square_public).is_err(),
            "a KZG-migration proof relabeled as Square must not verify"
        );
    }
}
