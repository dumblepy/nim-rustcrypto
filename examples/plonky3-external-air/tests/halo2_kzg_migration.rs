//! K4 migration tests: legacy Halo2 KZG/BN254 multi-instance statement as a
//! Plonky3 external AIR.
//!
//! Structural tests (descriptor pinning, canonical public envelope, legacy
//! `RCH2*` artifact rejection) compile and run in verify-only builds. Prover
//! tests (`application::prove`, trace construction and constraint negatives)
//! are gated with `#[cfg(not(feature = "verify-only"))]`, matching the rest of
//! this crate.

use std::fs;
use std::path::Path;

use p3_field::PrimeField64;
use plonky3_external_air::{
    DEPENDENCY_DIGEST, SOURCE_DIGEST, Square,
    cubic::Cubic,
    deposit::DepositLike,
    deposit_v2::DepositV2,
    halo2_kzg_migration::{
        self, AIR_ID, AIR_REVISION, Halo2KzgMigration, Halo2KzgMigrationAir, PUBLIC_COUNT,
        TRACE_ROWS, TRACE_WIDTH, WITNESS_BYTES, WITNESS_ADVICE0_START, WITNESS_ADVICE1_START,
    },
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
static ALT_NEXT_ROW_COLUMNS: [u32; 2] = [
    halo2_kzg_migration::COPY0_SELECTOR_COLUMN as u32,
    halo2_kzg_migration::COPY1_SELECTOR_COLUMN as u32,
];

/// Same relation, schema and shape as `Halo2KzgMigration`, but a distinct wire
/// identity. It is used only to test relabel rejection.
#[cfg(not(feature = "verify-only"))]
static ALTERNATE_DESCRIPTOR: AirDescriptor = AirDescriptor {
    air_id: 11,
    air_revision: 1,
    source_digest: SOURCE_DIGEST,
    layout_digest: *b"p3-halo2-kzg-mig-alt-layout-v1-0",
    dependency_digest: DEPENDENCY_DIGEST,
    context_digest: *b"rustcrypto-p3-halo2-kzg-mig-v1-0",
    public_schema: &ALT_PUBLIC_SCHEMA,
    witness_schema: &ALT_WITNESS_SCHEMA,
    shape: AirShape {
        trace_rows: TRACE_ROWS as u32,
        committed_degree_bits: 8,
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
        max_proof_bytes: 1 << 20,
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
    layout_digest: *b"p3-halo2-kzg-mig-wrong-shape-v10",
    dependency_digest: DEPENDENCY_DIGEST,
    context_digest: *b"rustcrypto-p3-halo2-kzg-mig-v1-0",
    public_schema: &ALT_PUBLIC_SCHEMA,
    witness_schema: &ALT_WITNESS_SCHEMA,
    shape: AirShape {
        trace_rows: TRACE_ROWS as u32,
        committed_degree_bits: 8,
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
        max_proof_bytes: 1 << 20,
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
    let path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../tests/fixtures")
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

#[test]
fn descriptor_pins_identity_schema_shape_and_digests() {
    let descriptor = Halo2KzgMigration::descriptor();
    descriptor.validate().expect("valid pinned descriptor");

    assert_eq!(AIR_ID, 10);
    assert_eq!(AIR_REVISION, 1);
    assert_eq!(descriptor.air_id, AIR_ID);
    assert_eq!(descriptor.air_revision, AIR_REVISION);
    assert_eq!(descriptor.source_digest, SOURCE_DIGEST);
    assert_eq!(descriptor.dependency_digest, DEPENDENCY_DIGEST);
    assert_eq!(
        descriptor.layout_digest,
        *b"p3-halo2-kzg-mig-layout-v1-00001"
    );
    assert_eq!(
        descriptor.context_digest,
        *b"rustcrypto-p3-halo2-kzg-mig-v1-0"
    );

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

    assert_eq!(descriptor.shape.trace_rows as usize, TRACE_ROWS);
    assert_eq!(TRACE_ROWS, 128);
    assert_eq!(descriptor.shape.trace_width as usize, TRACE_WIDTH);
    assert_eq!(TRACE_WIDTH, 21);
    assert_eq!(descriptor.shape.committed_degree_bits, 8);
    assert_eq!(descriptor.shape.max_constraint_degree, 2);
    assert_eq!(descriptor.shape.quotient_chunks, 4);
    assert_eq!(descriptor.shape.constraint_count_bound, 64);
    assert_eq!(descriptor.shape.next_row_columns, &[3, 4]);
    assert_eq!(
        descriptor.limits.public_bytes as usize,
        APPLICATION_HEADER_BYTES + PUBLIC_COUNT * 8
    );
    assert_eq!(descriptor.limits.public_bytes, 94);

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

    #[test]
    fn honest_multi_public_fixture_proves_verifies_and_satisfies_air() {
        let honest = honest();
        assert_eq!(honest.public.len(), 94);
        assert_eq!(&honest.public[..8], b"RCP3PUB2");
        assert_eq!(&honest.proof[..8], b"RCP3PRF2");
        assert!(!honest.public.starts_with(b"RCH2"));
        assert!(!honest.proof.starts_with(b"RCH2"));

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
        assert!(application::experimental_security_bits::<Halo2KzgMigration>().unwrap() >= 127);

        eprintln!(
            "Halo2KzgMigration rows={TRACE_ROWS} width={TRACE_WIDTH} public={PUBLIC_COUNT} \
             witness_bytes={WITNESS_BYTES} proof_bytes={} constraints={} max_degree={degree}",
            honest.proof.len(),
            constraints.len(),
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
    }

    #[test]
    fn wrong_witness_starting_values_are_rejected() {
        let honest = honest();
        let values = decode_public::<Halo2KzgMigration>(&honest.public);

        for (advice0_start, advice1_start) in [(2u64, 4u64), (1, 3), (0, 0)] {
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

        // Wrong expected length is rejected by build_trace.
        let decoded = <Halo2KzgMigration as ProverAir>::decode_witness(&honest.witness).unwrap();
        assert_eq!(
            <Halo2KzgMigration as ProverAir>::build_trace(&decoded, &values[..3]),
            Err(P3Error::InvalidPublicValues)
        );
    }

    #[test]
    fn tampered_proof_is_rejected() {
        let honest = honest();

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
    }

    #[test]
    fn copy_and_gate_relation_negatives_are_rejected_by_air() {
        let honest = honest();
        let values = decode_public::<Halo2KzgMigration>(&honest.public);
        let trace = honest_trace(&values);
        assert!(check_all_constraints(&Halo2KzgMigrationAir, &trace, &values, Some(1)).is_ok());

        // Falsify the current-row gate on a non-copy row.
        let mut wrong_gate = trace.clone();
        let row = 10usize;
        wrong_gate.values[row * TRACE_WIDTH + ADVICE1_COLUMN] += Val::ONE;
        assert!(
            !check_all_constraints(&Halo2KzgMigrationAir, &wrong_gate, &values, Some(1)).is_ok(),
            "advice1 != 2 * advice0 was accepted on row {row}"
        );

        // Flip the copy selector schedule (row 2 claims row 1 copy slot).
        let mut wrong_schedule = trace.clone();
        wrong_schedule.values[2 * TRACE_WIDTH + COPY1_SELECTOR_COLUMN] = Val::ONE;
        assert!(
            !check_all_constraints(&Halo2KzgMigrationAir, &wrong_schedule, &values, Some(1))
                .is_ok(),
            "shifting the copy selector schedule was accepted"
        );

        // Keep gate and 16-bit range valid on row 0 but change advice0/advice1
        // away from the public copy binding (3, 6 with bits 0b11).
        let mut wrong_copy = trace.clone();
        wrong_copy.values[ADVICE0_COLUMN] = Val::new(3);
        wrong_copy.values[ADVICE1_COLUMN] = Val::new(6);
        wrong_copy.values[RANGE_BITS_COLUMN] = Val::ONE;
        wrong_copy.values[RANGE_BITS_COLUMN + 1] = Val::ONE;
        assert!(
            !check_all_constraints(&Halo2KzgMigrationAir, &wrong_copy, &values, Some(1)).is_ok(),
            "row 0 advice cells were not copy-bound to the public schema"
        );

        // Row 1 copy binding: 7, 14 with bits 0b111.
        let mut wrong_copy_row1 = trace.clone();
        let base = TRACE_WIDTH;
        wrong_copy_row1.values[base + ADVICE0_COLUMN] = Val::new(7);
        wrong_copy_row1.values[base + ADVICE1_COLUMN] = Val::new(14);
        wrong_copy_row1.values[base + RANGE_BITS_COLUMN] = Val::ONE;
        wrong_copy_row1.values[base + RANGE_BITS_COLUMN + 1] = Val::ONE;
        wrong_copy_row1.values[base + RANGE_BITS_COLUMN + 2] = Val::ONE;
        assert!(
            !check_all_constraints(&Halo2KzgMigrationAir, &wrong_copy_row1, &values, Some(1))
                .is_ok(),
            "row 1 advice cells were not copy-bound to the public schema"
        );

        // Gate selectors cannot be disabled.
        let mut disabled_gate = trace.clone();
        disabled_gate.values[GATE_SELECTOR_COLUMN] = Val::ZERO;
        assert!(
            !check_all_constraints(&Halo2KzgMigrationAir, &disabled_gate, &values, Some(1))
                .is_ok(),
            "switching off the gate selector was accepted"
        );

        // COPY0 must be scheduled only on row 0.
        let mut late_copy0 = trace.clone();
        late_copy0.values[TRACE_WIDTH + COPY0_SELECTOR_COLUMN] = Val::ONE;
        assert!(
            !check_all_constraints(&Halo2KzgMigrationAir, &late_copy0, &values, Some(1)).is_ok(),
            "a second row-0 copy selector was accepted"
        );
    }

    #[test]
    fn range_decomposition_negatives_and_witness_range_mutation_are_rejected() {
        let honest = honest();
        let values = decode_public::<Halo2KzgMigration>(&honest.public);
        let trace = honest_trace(&values);
        assert!(check_all_constraints(&Halo2KzgMigrationAir, &trace, &values, Some(1)).is_ok());

        // Non-boolean bit column in the 16-bit decomposition.
        let mut non_boolean = trace.clone();
        non_boolean.values[4 * TRACE_WIDTH + RANGE_BITS_COLUMN] = Val::new(2);
        assert!(
            !check_all_constraints(&Halo2KzgMigrationAir, &non_boolean, &values, Some(1)).is_ok(),
            "a non-boolean range bit was accepted"
        );

        // Boolean bit flip without matching limb recomposition.
        let mut wrong_recomposition = trace.clone();
        let bit_index = 6 * TRACE_WIDTH + RANGE_BITS_COLUMN + 1;
        wrong_recomposition.values[bit_index] = if wrong_recomposition.values[bit_index] == Val::ZERO {
            Val::ONE
        } else {
            Val::ZERO
        };
        assert!(
            !check_all_constraints(
                &Halo2KzgMigrationAir,
                &wrong_recomposition,
                &values,
                Some(1)
            )
            .is_ok(),
            "range bits that do not recompose the limb were accepted"
        );

        // Out-of-range advice0 with the gate still satisfied (70000,
        // 140000). 16 boolean bits cannot represent 70000, so only the range
        // constraint can reject this otherwise gate-valid row.
        let mut out_of_range = trace.clone();
        out_of_range.values[5 * TRACE_WIDTH + ADVICE0_COLUMN] = Val::new(70_000);
        out_of_range.values[5 * TRACE_WIDTH + ADVICE1_COLUMN] = Val::new(140_000);
        for bit in 0..16 {
            out_of_range.values[5 * TRACE_WIDTH + RANGE_BITS_COLUMN + bit] = Val::ZERO;
        }
        assert!(
            !check_all_constraints(
                &Halo2KzgMigrationAir,
                &out_of_range,
                &values,
                Some(1)
            )
            .is_ok(),
            "an out-of-16-bit-range advice row was accepted"
        );

        // Boundary: start = 65408 keeps row 127 at 65535 and satisfies the AIR.
        let max_start_values = [
            Val::new(65_408),
            Val::new(65_409),
            Val::new(130_816),
            Val::new(130_818),
        ];
        let max_start_witness = witness_for(65_408, 130_816);
        let decoded = <Halo2KzgMigration as ProverAir>::decode_witness(&max_start_witness)
            .expect("canonical boundary witness");
        let max_start_trace =
            <Halo2KzgMigration as ProverAir>::build_trace(&decoded, &max_start_values)
                .expect("boundary start trace builds");
        assert!(
            check_all_constraints(
                &Halo2KzgMigrationAir,
                &max_start_trace,
                &max_start_values,
                Some(1)
            )
            .is_ok(),
            "the maximum in-range starting value was rejected"
        );

        // One step past the boundary makes row 127 equal to 65536, which is
        // out of the 16-bit range. Public values still match the witness, so
        // this isolates the range rejection from public-input mismatch.
        let overflow_values = [
            Val::new(65_409),
            Val::new(65_410),
            Val::new(130_818),
            Val::new(130_820),
        ];
        let overflow_witness = witness_for(65_409, 130_818);
        let decoded = <Halo2KzgMigration as ProverAir>::decode_witness(&overflow_witness)
            .expect("canonical overflow witness");
        assert_eq!(
            <Halo2KzgMigration as ProverAir>::build_trace(&decoded, &overflow_values),
            Err(P3Error::InvalidWitness),
            "an out-of-range starting value was accepted by build_trace"
        );
        let overflow_public = encode_public::<Halo2KzgMigration>(&overflow_values);
        assert_eq!(
            application::prove::<Halo2KzgMigration>(&overflow_witness, &overflow_public),
            Err(P3Error::InvalidWitness),
            "an out-of-range witness was accepted by prove"
        );

        // A starting value itself outside 16 bits is rejected even when the
        // public values match it exactly.
        let wide_values = [
            Val::new(65_536),
            Val::new(65_537),
            Val::new(131_072),
            Val::new(131_074),
        ];
        let wide_witness = witness_for(65_536, 131_072);
        let decoded = <Halo2KzgMigration as ProverAir>::decode_witness(&wide_witness)
            .expect("canonical wide witness");
        assert_eq!(
            <Halo2KzgMigration as ProverAir>::build_trace(&decoded, &wide_values),
            Err(P3Error::InvalidWitness),
            "an out-of-range starting value was accepted by build_trace"
        );
        let wide_public = encode_public::<Halo2KzgMigration>(&wide_values);
        assert_eq!(
            application::prove::<Halo2KzgMigration>(&wide_witness, &wide_public),
            Err(P3Error::InvalidWitness)
        );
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
