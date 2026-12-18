//! Migration tests for the legacy PLONK/BN254 (genshi) statements as Plonky3
//! external AIRs (11, 12 and 13, all revision 1).
//!
//! Structural descriptor/public/legacy-rejection and FFI inspection tests run
//! in every build. Honest proving, trace construction, constraint-level
//! negatives and FFI proving are gated to prover builds.

use std::fs;
use std::path::Path;

use p3_field::PrimeField64;
use plonky3_external_air::{
    ffi,
    plonk_bn254_migration::{
        ADD_AIR_ID, ADD_AIR_REVISION, ADD_PUBLIC_COUNT, ADD_TRACE_ROWS, ADD_TRACE_WIDTH,
        ADD_WITNESS_BYTES, MUL_ADD_AIR_ID, MUL_ADD_AIR_REVISION, MUL_ADD_PUBLIC_COUNT,
        MUL_ADD_TRACE_ROWS, MUL_ADD_TRACE_WIDTH, MUL_ADD_WITNESS_BYTES, PlonkBn254Add,
        PlonkBn254MulAdd, PlonkBn254U128, U128_AIR_ID, U128_AIR_REVISION, U128_PUBLIC_COUNT,
        U128_TRACE_ROWS, U128_TRACE_WIDTH, U128_WITNESS_BYTES,
    },
};
use rust_crypto_ffi::plonky3::{
    application::{self, ApprovedAir},
    application_uint::to_limbs,
    config::Val,
    descriptor::{APPLICATION_HEADER_BYTES, APPLICATION_PROFILE_ID, APPLICATION_PROFILE_REVISION},
    error::P3Error,
};
use sha2::{Digest, Sha256};

const AIR_ID_RANGE: std::ops::Range<usize> = 18..22;
const AIR_REVISION_RANGE: std::ops::Range<usize> = 22..26;
const DIGEST_RANGE: std::ops::Range<usize> = 26..58;

fn encode_u128_public(totals: [u128; 2]) -> Result<Vec<u8>, P3Error> {
    let mut values = Vec::with_capacity(U128_PUBLIC_COUNT);
    for total in totals {
        for limb in to_limbs::<8>(total) {
            values.push(Val::new(limb));
        }
    }
    application::encode_public_values::<PlonkBn254U128>(&values)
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

fn load_legacy_plonk_fixture() -> Vec<(String, Vec<u8>)> {
    // Inert negative vector under this example only; never linked or
    // interpreted as new-profile artifacts.
    let path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/inert_negative/plonk_bn254_v1.hex");
    let text = fs::read_to_string(&path)
        .unwrap_or_else(|error| panic!("failed to read {}: {error}", path.display()));
    text.lines()
        .filter(|line| !line.trim().is_empty())
        .map(|line| {
            let (key, value) = line
                .split_once('=')
                .unwrap_or_else(|| panic!("malformed fixture line: {line}"));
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

fn new_public_envelopes() -> Vec<(&'static str, Vec<u8>)> {
    vec![
        (
            "add",
            application::encode_public_values::<PlonkBn254Add>(&[Val::new(8)]).unwrap(),
        ),
        (
            "mul_add",
            application::encode_public_values::<PlonkBn254MulAdd>(&[Val::new(18)]).unwrap(),
        ),
        (
            "u128",
            encode_u128_public([18, 18]).expect("honest u128 public"),
        ),
    ]
}

#[test]
fn descriptors_pin_identity_schema_shape_and_digests() {
    let add = PlonkBn254Add::descriptor();
    add.validate().expect("valid add descriptor");
    assert_eq!((add.air_id, add.air_revision), (ADD_AIR_ID, ADD_AIR_REVISION));
    assert_eq!((add.air_id, add.air_revision), (11, 1));
    assert_eq!(add.public_schema.len(), 1);
    assert_eq!(add.public_schema[0].name, "c");
    assert_eq!(
        add.witness_schema.iter().map(|field| field.name).collect::<Vec<_>>(),
        ["a", "b"]
    );
    assert_eq!(ADD_PUBLIC_COUNT, 1);
    assert_eq!(add.shape.public_count as usize, ADD_PUBLIC_COUNT);
    assert_eq!(add.limits.witness_bytes as usize, ADD_WITNESS_BYTES);
    assert_eq!(ADD_WITNESS_BYTES, 16);
    assert_eq!(add.shape.trace_rows as usize, ADD_TRACE_ROWS);
    assert_eq!(ADD_TRACE_ROWS, 128);
    assert_eq!(add.shape.committed_degree_bits, 8);
    assert_eq!(add.shape.trace_width as usize, ADD_TRACE_WIDTH);
    assert_eq!(add.shape.max_constraint_degree, 2);
    assert_eq!(add.shape.quotient_chunks, 4);
    assert_eq!(add.shape.next_row_columns.len(), ADD_TRACE_WIDTH);
    assert_eq!(add.limits.public_bytes as usize, APPLICATION_HEADER_BYTES + 8);
    assert!(add.limits.max_proof_bytes <= 1 << 20);

    let mul_add = PlonkBn254MulAdd::descriptor();
    mul_add.validate().expect("valid mul_add descriptor");
    assert_eq!(
        (mul_add.air_id, mul_add.air_revision),
        (MUL_ADD_AIR_ID, MUL_ADD_AIR_REVISION)
    );
    assert_eq!((mul_add.air_id, mul_add.air_revision), (12, 1));
    assert_eq!(mul_add.public_schema[0].name, "c");
    assert_eq!(
        mul_add
            .witness_schema
            .iter()
            .map(|field| field.name)
            .collect::<Vec<_>>(),
        ["a", "b"]
    );
    assert_eq!(MUL_ADD_PUBLIC_COUNT, 1);
    assert_eq!(mul_add.shape.public_count as usize, MUL_ADD_PUBLIC_COUNT);
    assert_eq!(mul_add.limits.witness_bytes as usize, MUL_ADD_WITNESS_BYTES);
    assert_eq!(MUL_ADD_WITNESS_BYTES, 16);
    assert_eq!(mul_add.shape.trace_rows as usize, MUL_ADD_TRACE_ROWS);
    assert_eq!(MUL_ADD_TRACE_ROWS, 128);
    assert_eq!(mul_add.shape.committed_degree_bits, 8);
    assert_eq!(mul_add.shape.trace_width as usize, MUL_ADD_TRACE_WIDTH);
    assert_eq!(mul_add.shape.max_constraint_degree, 3);
    assert_eq!(mul_add.shape.quotient_chunks, 8);
    assert_eq!(mul_add.shape.next_row_columns.len(), MUL_ADD_TRACE_WIDTH);
    assert_eq!(
        mul_add.limits.public_bytes as usize,
        APPLICATION_HEADER_BYTES + 8
    );
    assert!(mul_add.limits.max_proof_bytes <= 1 << 20);

    let u128 = PlonkBn254U128::descriptor();
    u128.validate().expect("valid u128 descriptor");
    assert_eq!((u128.air_id, u128.air_revision), (U128_AIR_ID, U128_AIR_REVISION));
    assert_eq!((u128.air_id, u128.air_revision), (13, 1));
    assert_eq!(
        u128.public_schema
            .iter()
            .map(|field| field.name)
            .collect::<Vec<_>>(),
        ["total_in", "total_output"]
    );
    assert_eq!(
        u128.witness_schema
            .iter()
            .map(|field| field.name)
            .collect::<Vec<_>>(),
        ["in0", "in1", "out0", "out1"]
    );
    assert_eq!(U128_PUBLIC_COUNT, 16);
    assert_eq!(u128.shape.public_count as usize, U128_PUBLIC_COUNT);
    assert_eq!(u128.limits.witness_bytes as usize, U128_WITNESS_BYTES);
    assert_eq!(U128_WITNESS_BYTES, 64);
    assert_eq!(u128.shape.trace_rows as usize, U128_TRACE_ROWS);
    assert_eq!(U128_TRACE_ROWS, 128);
    assert_eq!(u128.shape.committed_degree_bits, 8);
    assert_eq!(u128.shape.trace_width as usize, U128_TRACE_WIDTH);
    assert_eq!(u128.shape.max_constraint_degree, 2);
    assert_eq!(u128.shape.quotient_chunks, 4);
    assert_eq!(u128.shape.next_row_columns.len(), U128_TRACE_WIDTH);
    assert_eq!(
        u128.limits.public_bytes as usize,
        APPLICATION_HEADER_BYTES + U128_PUBLIC_COUNT * 8
    );
    assert!(u128.limits.max_proof_bytes <= 1 << 20);

    for (name, descriptor, air_id, revision) in [
        ("add", add, ADD_AIR_ID, ADD_AIR_REVISION),
        ("mul_add", mul_add, MUL_ADD_AIR_ID, MUL_ADD_AIR_REVISION),
        ("u128", u128, U128_AIR_ID, U128_AIR_REVISION),
    ] {
        let manifest = descriptor.manifest().expect("canonical manifest");
        assert_eq!(&manifest[..8], b"RCP3AIR2");
        let digest = descriptor.digest().expect("descriptor digest");
        assert_eq!(digest, <[u8; 32]>::from(Sha256::digest(&manifest)));
        assert_eq!(
            descriptor.key().unwrap().descriptor_digest,
            digest,
            "{name} key digest"
        );
        assert_eq!(
            (descriptor.air_id, descriptor.air_revision),
            (air_id, revision)
        );
    }
    assert_ne!(add.digest().unwrap(), mul_add.digest().unwrap());
    assert_ne!(add.digest().unwrap(), u128.digest().unwrap());
    assert_ne!(mul_add.digest().unwrap(), u128.digest().unwrap());
    assert_ne!(add.layout_digest, mul_add.layout_digest);
    assert_ne!(add.layout_digest, u128.layout_digest);
    assert_ne!(mul_add.layout_digest, u128.layout_digest);
    assert_ne!(add.context_digest, mul_add.context_digest);
    assert_ne!(add.context_digest, u128.context_digest);

    // Registration validates symbolic degree and next-row references.
    assert_eq!(
        application::inspect::<PlonkBn254Add>().unwrap().digest().unwrap(),
        add.digest().unwrap()
    );
    assert_eq!(
        application::inspect::<PlonkBn254MulAdd>()
            .unwrap()
            .digest()
            .unwrap(),
        mul_add.digest().unwrap()
    );
    assert_eq!(
        application::inspect::<PlonkBn254U128>()
            .unwrap()
            .digest()
            .unwrap(),
        u128.digest().unwrap()
    );
}

#[test]
fn public_envelopes_are_bound_and_model_noncanonical_values_are_rejected() {
    for (name, public) in new_public_envelopes() {
        assert_eq!(&public[..8], b"RCP3PUB2", "{name} magic");
        assert_eq!(
            &public[10..14],
            &APPLICATION_PROFILE_ID.to_le_bytes(),
            "{name} profile id"
        );
        assert_eq!(
            &public[14..18],
            &APPLICATION_PROFILE_REVISION.to_le_bytes(),
            "{name} profile revision"
        );
        assert_eq!(&public[8..10], &2u16.to_le_bytes());
    }

    let add_public = application::encode_public_values::<PlonkBn254Add>(&[Val::new(8)]).unwrap();
    application::validate_public::<PlonkBn254Add>(&add_public).unwrap();
    let mut noncanonical = add_public.clone();
    noncanonical[APPLICATION_HEADER_BYTES..APPLICATION_HEADER_BYTES + 8]
        .copy_from_slice(&Val::ORDER_U64.to_le_bytes());
    assert_eq!(
        application::validate_public::<PlonkBn254Add>(&noncanonical),
        Err(P3Error::InvalidPublicValues)
    );
    assert_eq!(
        application::encode_public_values::<PlonkBn254Add>(&[]),
        Err(P3Error::InvalidPublicValues)
    );

    let mul_public =
        application::encode_public_values::<PlonkBn254MulAdd>(&[Val::new(18)]).unwrap();
    application::validate_public::<PlonkBn254MulAdd>(&mul_public).unwrap();
    assert_eq!(
        application::encode_public_values::<PlonkBn254MulAdd>(&[Val::new(1), Val::new(2)]),
        Err(P3Error::InvalidPublicValues)
    );

    let u128_public = encode_u128_public([18, 18]).unwrap();
    application::validate_public::<PlonkBn254U128>(&u128_public).unwrap();
    let out_of_range_u128 = [Val::new(65_536); U128_PUBLIC_COUNT];
    assert_eq!(
        application::encode_public_values::<PlonkBn254U128>(&out_of_range_u128),
        Err(P3Error::InvalidPublicValues)
    );
    let mut limb_too_large = u128_public.clone();
    limb_too_large[APPLICATION_HEADER_BYTES..APPLICATION_HEADER_BYTES + 8]
        .copy_from_slice(&65_536u64.to_le_bytes());
    assert_eq!(
        application::validate_public::<PlonkBn254U128>(&limb_too_large),
        Err(P3Error::InvalidPublicValues)
    );
    let mut noncanonical_u128 = u128_public.clone();
    noncanonical_u128[APPLICATION_HEADER_BYTES..APPLICATION_HEADER_BYTES + 8]
        .copy_from_slice(&Val::ORDER_U64.to_le_bytes());
    assert_eq!(
        application::validate_public::<PlonkBn254U128>(&noncanonical_u128),
        Err(P3Error::InvalidPublicValues)
    );

    // Tampered descriptor digests or AIR identities are structural errors.
    for (range, bytes) in [
        (DIGEST_RANGE, [1u8; 32].to_vec()),
        (AIR_ID_RANGE, 12u32.to_le_bytes().to_vec()),
        (AIR_REVISION_RANGE, 2u32.to_le_bytes().to_vec()),
    ] {
        let mut tampered = add_public.clone();
        tampered[range].copy_from_slice(&bytes);
        assert!(application::validate_public::<PlonkBn254Add>(&tampered).is_err());
    }
}

#[test]
fn legacy_plonk_bn254_fixture_bytes_are_never_accepted_as_new_envelopes() {
    let fixture = load_legacy_plonk_fixture();
    let vk = fixture_field(&fixture, "VK");
    let proof = fixture_field(&fixture, "PROOF");
    let inputs = fixture_field(&fixture, "INPUTS");

    assert_eq!(&vk[..8], b"RCPLK1\0\0");
    assert_eq!(vk.len(), 1148);
    assert_eq!(inputs.len(), 32);
    assert_eq!(inputs[31], 8, "legacy fixture public input value is 8");
    assert!(!proof.starts_with(b"RCPLK1"));
    assert!(!proof.starts_with(b"RCP3PRF2"));
    assert!(!vk.starts_with(b"RCP3PRF2"));
    assert!(!vk.starts_with(b"RCP3PUB2"));

    for (name, expected) in new_public_envelopes() {
        assert!(!expected.starts_with(b"RCPLK1"));
        assert_ne!(expected.len(), 32, "{name} is not a legacy 32-byte Fr");
        for (label, bytes) in [("VK", vk), ("PROOF", proof), ("INPUTS", inputs)] {
            match name {
                "add" => {
                    assert!(
                        application::validate_proof::<PlonkBn254Add>(bytes).is_err(),
                        "{label} accepted as add proof"
                    );
                    assert!(
                        application::validate_public::<PlonkBn254Add>(bytes).is_err(),
                        "{label} accepted as add public"
                    );
                    assert!(
                        application::verify::<PlonkBn254Add>(bytes, &expected).is_err(),
                        "{label} verified as add"
                    );
                }
                "mul_add" => {
                    assert!(
                        application::validate_proof::<PlonkBn254MulAdd>(bytes).is_err(),
                        "{label} accepted as mul_add proof"
                    );
                    assert!(
                        application::validate_public::<PlonkBn254MulAdd>(bytes).is_err(),
                        "{label} accepted as mul_add public"
                    );
                    assert!(
                        application::verify::<PlonkBn254MulAdd>(bytes, &expected).is_err(),
                        "{label} verified as mul_add"
                    );
                }
                "u128" => {
                    assert!(
                        application::validate_proof::<PlonkBn254U128>(bytes).is_err(),
                        "{label} accepted as u128 proof"
                    );
                    assert!(
                        application::validate_public::<PlonkBn254U128>(bytes).is_err(),
                        "{label} accepted as u128 public"
                    );
                    assert!(
                        application::verify::<PlonkBn254U128>(bytes, &expected).is_err(),
                        "{label} verified as u128"
                    );
                }
                other => panic!("unexpected fixture name {other}"),
            }
        }
    }
}

fn inspect(air: u32, revision: u32) -> (i32, usize, Vec<u8>) {
    use rust_crypto_ffi::RUSTCRYPTO_OK;

    let mut buffer = vec![0u8; 64 * 1024];
    let mut written = usize::MAX;
    let status = unsafe {
        ffi::rustcrypto_plonky3_app_inspect(
            air,
            revision,
            buffer.as_mut_ptr(),
            buffer.len(),
            &mut written,
        )
    };
    if status == RUSTCRYPTO_OK {
        assert!(written <= buffer.len());
        buffer.truncate(written);
        (status, written, buffer)
    } else {
        (status, written, Vec::new())
    }
}

#[test]
fn ffi_dispatch_inspect_accepts_new_airs_and_rejects_unknown_revisions() {
    use rust_crypto_ffi::{
        RUSTCRYPTO_ERR_INVALID_PARAMETER, RUSTCRYPTO_OK,
    };

    for (air, revision, descriptor) in [
        (ADD_AIR_ID, ADD_AIR_REVISION, PlonkBn254Add::descriptor()),
        (
            MUL_ADD_AIR_ID,
            MUL_ADD_AIR_REVISION,
            PlonkBn254MulAdd::descriptor(),
        ),
        (U128_AIR_ID, U128_AIR_REVISION, PlonkBn254U128::descriptor()),
    ] {
        let (status, written, manifest) = inspect(air, revision);
        assert_eq!(status, RUSTCRYPTO_OK, "inspect ({air}, {revision})");
        assert_eq!(written, descriptor.manifest().unwrap().len());
        assert_eq!(&manifest[..8], b"RCP3AIR2");
        assert_eq!(&manifest[16..20], &air.to_le_bytes());
        assert_eq!(&manifest[20..24], &revision.to_le_bytes());
    }

    let (_, _, add_public) = inspect(ADD_AIR_ID, ADD_AIR_REVISION);
    assert_eq!(&add_public[..8], b"RCP3AIR2");
    let encoded_add =
        application::encode_public_values::<PlonkBn254Add>(&[Val::new(8)]).unwrap();
    assert_eq!(
        unsafe {
            ffi::rustcrypto_plonky3_app_public_values_validate(
                ADD_AIR_ID,
                ADD_AIR_REVISION,
                encoded_add.as_ptr(),
                encoded_add.len(),
            )
        },
        RUSTCRYPTO_OK
    );

    for (air, revision) in [
        (ADD_AIR_ID, 0),
        (ADD_AIR_ID, 2),
        (MUL_ADD_AIR_ID, 0),
        (MUL_ADD_AIR_ID, 2),
        (U128_AIR_ID, 0),
        (U128_AIR_ID, 2),
        (10, 1),
        (11, 2),
        (12, 3),
    ] {
        let (status, written, _) = inspect(air, revision);
        assert_eq!(
            status, RUSTCRYPTO_ERR_INVALID_PARAMETER,
            "inspect ({air}, {revision}) must reject unknown pair"
        );
        assert_eq!(written, 0);
        assert_eq!(
            unsafe {
                ffi::rustcrypto_plonky3_app_proof_validate(
                    air,
                    revision,
                    core::ptr::null(),
                    0,
                )
            },
            RUSTCRYPTO_ERR_INVALID_PARAMETER
        );
        assert_eq!(
            unsafe {
                ffi::rustcrypto_plonky3_app_public_values_validate(
                    air,
                    revision,
                    core::ptr::null(),
                    0,
                )
            },
            RUSTCRYPTO_ERR_INVALID_PARAMETER
        );
        assert_eq!(
            unsafe {
                ffi::rustcrypto_plonky3_app_verify(
                    air,
                    revision,
                    core::ptr::null(),
                    0,
                    core::ptr::null(),
                    0,
                )
            },
            RUSTCRYPTO_ERR_INVALID_PARAMETER
        );
    }
}

#[cfg(not(feature = "verify-only"))]
mod prover_tests {
    use super::*;

    use p3_air::{
        AirLayout, SymbolicExpr, check_all_constraints, get_symbolic_constraints,
    };
    use p3_field::PrimeCharacteristicRing;
    use p3_matrix::Matrix;
    use plonky3_external_air::plonk_bn254_migration::{
        PlonkBn254AddAir, PlonkBn254MulAddAir, PlonkBn254U128Air,
        ADD_A_COLUMN, ADD_A_COPY_COLUMN, ADD_B_COPY_COLUMN, ADD_C_COPY_COLUMN,
        ADD_C_COLUMN, ADD_GATE0_COLUMN, ADD_GATE1_COLUMN, MUL_ADD_A_COPY_COLUMN,
        MUL_ADD_A_COLUMN, MUL_ADD_B_COLUMN, MUL_ADD_GATE0_COLUMN, MUL_ADD_GATE1_COLUMN,
        MUL_ADD_M_COLUMN, MUL_ADD_M_COPY_COLUMN, U128_CARRIES_COLUMN, U128_FIRST_COLUMN,
        U128_IN_0, U128_IN_1, U128_RANGE_BITS_COLUMN, U128_RANGE_LIMB_COLUMN,
        U128_RANGE_SEL_COLUMN, U128_TOTAL_IN, U128_TOTAL_OUT, U128_WITNESS_IN_0, U128_WITNESS_IN_1,
        add_fixture, mul_add_fixture, u128_amount_column, u128_carry_column, u128_fixture,
        u128_range_bit_column,
    };
    use rust_crypto_ffi::plonky3::{
        application::ProverAir,
        application_uint::fill_checked_add,
    };
    use rust_crypto_ffi::{
        RUSTCRYPTO_ERR_INVALID_LENGTH, RUSTCRYPTO_ERR_INVALID_PARAMETER,
        RUSTCRYPTO_ERR_INVALID_WITNESS, RUSTCRYPTO_ERR_VERIFICATION_FAILED, RUSTCRYPTO_OK,
    };

    fn decode_public<A: ApprovedAir>(encoded: &[u8]) -> Vec<Val> {
        A::descriptor()
            .decode_public_body(&encoded[APPLICATION_HEADER_BYTES..])
            .expect("canonical public body")
    }

    fn encode_public<A: ApprovedAir>(values: &[Val]) -> Vec<u8> {
        application::encode_public_values::<A>(values).expect("valid public values")
    }

    fn assert_symbolic_shape<A: ApprovedAir>() {
        let air = A::air();
        let layout = AirLayout::from_air(&air);
        let constraints = get_symbolic_constraints(&air, layout);
        let degree = constraints
            .iter()
            .map(SymbolicExpr::degree_multiple)
            .max()
            .unwrap_or(0);
        let descriptor = A::descriptor();
        assert_eq!(
            degree, descriptor.shape.max_constraint_degree as usize,
            "descriptor max_constraint_degree must match symbolic degree"
        );
        assert!(!constraints.is_empty());
        assert!(
            constraints.len() <= descriptor.shape.constraint_count_bound as usize,
            "constraint count {} exceeds bound {}",
            constraints.len(),
            descriptor.shape.constraint_count_bound
        );
    }

    #[test]
    fn honest_fixtures_prove_verify_and_satisfy_air_constraints() {
        assert_symbolic_shape::<PlonkBn254Add>();
        assert_symbolic_shape::<PlonkBn254MulAdd>();
        assert_symbolic_shape::<PlonkBn254U128>();

        // ---- AIR 11: 3 + 5 = 8 ------------------------------------------------
        {
            let (witness, public) = add_fixture();
            application::validate_public::<PlonkBn254Add>(&public).unwrap();
            let proof = application::prove::<PlonkBn254Add>(&witness, &public)
                .expect("honest add proof");
            application::validate_proof::<PlonkBn254Add>(&proof).unwrap();
            application::verify::<PlonkBn254Add>(&proof, &public).unwrap();
            assert_eq!(
                &proof[AIR_ID_RANGE],
                &ADD_AIR_ID.to_le_bytes()
            );
            assert_eq!(
                &proof[AIR_REVISION_RANGE],
                &ADD_AIR_REVISION.to_le_bytes()
            );
            assert!(
                proof.len()
                    <= PlonkBn254Add::descriptor().limits.max_proof_bytes as usize
            );

            let values = decode_public::<PlonkBn254Add>(&public);
            assert_eq!(values, [Val::new(8)]);
            let decoded = <PlonkBn254Add as ProverAir>::decode_witness(&witness).unwrap();
            let trace = <PlonkBn254Add as ProverAir>::build_trace(&decoded, &values).unwrap();
            assert_eq!(trace.height(), ADD_TRACE_ROWS);
            assert_eq!(trace.width(), ADD_TRACE_WIDTH);
            let report = check_all_constraints(&PlonkBn254AddAir, &trace, &values, Some(1));
            assert!(report.is_ok(), "honest add trace failed: {:?}", report.failures);
            assert_eq!(trace.values[ADD_A_COLUMN], Val::new(3));
            assert_eq!(trace.values[ADD_A_COPY_COLUMN], Val::ZERO);
            assert_eq!(
                trace.values[ADD_TRACE_WIDTH + ADD_A_COPY_COLUMN],
                Val::new(3)
            );
            assert_eq!(
                trace.values[ADD_TRACE_WIDTH + ADD_C_COPY_COLUMN],
                Val::new(8)
            );
        }

        // ---- AIR 12: 3 * 5 + 3 = 18 ------------------------------------------
        {
            let (witness, public) = mul_add_fixture();
            application::validate_public::<PlonkBn254MulAdd>(&public).unwrap();
            let proof = application::prove::<PlonkBn254MulAdd>(&witness, &public)
                .expect("honest mul_add proof");
            application::validate_proof::<PlonkBn254MulAdd>(&proof).unwrap();
            application::verify::<PlonkBn254MulAdd>(&proof, &public).unwrap();
            assert!(
                proof.len()
                    <= PlonkBn254MulAdd::descriptor().limits.max_proof_bytes as usize
            );

            let values = decode_public::<PlonkBn254MulAdd>(&public);
            assert_eq!(values, [Val::new(18)]);
            let decoded = <PlonkBn254MulAdd as ProverAir>::decode_witness(&witness).unwrap();
            let trace = <PlonkBn254MulAdd as ProverAir>::build_trace(&decoded, &values).unwrap();
            assert_eq!(trace.height(), MUL_ADD_TRACE_ROWS);
            assert_eq!(trace.width(), MUL_ADD_TRACE_WIDTH);
            let report = check_all_constraints(&PlonkBn254MulAddAir, &trace, &values, Some(1));
            assert!(
                report.is_ok(),
                "honest mul_add trace failed: {:?}",
                report.failures
            );
            assert_eq!(trace.values[MUL_ADD_A_COLUMN], Val::new(3));
            assert_eq!(trace.values[MUL_ADD_M_COLUMN], Val::new(15));
            assert_eq!(
                trace.values[MUL_ADD_TRACE_WIDTH + MUL_ADD_A_COPY_COLUMN],
                Val::new(3)
            );
            assert_eq!(
                trace.values[MUL_ADD_TRACE_WIDTH + MUL_ADD_M_COPY_COLUMN],
                Val::new(15)
            );
        }

        // ---- AIR 13: 7 + 11 = 5 + 13 = 18 ------------------------------------
        {
            let (witness, public) = u128_fixture();
            application::validate_public::<PlonkBn254U128>(&public).unwrap();
            let proof = application::prove::<PlonkBn254U128>(&witness, &public)
                .expect("honest u128 proof");
            application::validate_proof::<PlonkBn254U128>(&proof).unwrap();
            application::verify::<PlonkBn254U128>(&proof, &public).unwrap();
            assert!(
                proof.len()
                    <= PlonkBn254U128::descriptor().limits.max_proof_bytes as usize
            );

            let values = decode_public::<PlonkBn254U128>(&public);
            assert_eq!(values.len(), U128_PUBLIC_COUNT);
            assert_eq!(values[0], Val::new(18));
            assert_eq!(values[8], Val::new(18));
            let decoded = <PlonkBn254U128 as ProverAir>::decode_witness(&witness).unwrap();
            let trace = <PlonkBn254U128 as ProverAir>::build_trace(&decoded, &values).unwrap();
            assert_eq!(trace.height(), U128_TRACE_ROWS);
            assert_eq!(trace.width(), U128_TRACE_WIDTH);
            let report = check_all_constraints(&PlonkBn254U128Air, &trace, &values, Some(1));
            assert!(
                report.is_ok(),
                "honest u128 trace failed: {:?}",
                report.failures
            );
            assert_eq!(trace.values[U128_FIRST_COLUMN], Val::new(1));
            assert_eq!(
                trace.values[u128_amount_column(U128_TOTAL_IN, 0)],
                Val::new(18)
            );
            assert_eq!(
                trace.values[u128_amount_column(U128_TOTAL_OUT, 0)],
                Val::new(18)
            );
        }
    }

    #[test]
    fn wrong_statements_and_malformed_field_witnesses_are_rejected() {
        // ---- addition ---------------------------------------------------------
        {
            let (witness, public) = add_fixture();
            let values = decode_public::<PlonkBn254Add>(&public);
            let proof = application::prove::<PlonkBn254Add>(&witness, &public).unwrap();
            let decoded = <PlonkBn254Add as ProverAir>::decode_witness(&witness).unwrap();
            for wrong in [0u64, 7, 9, 100] {
                let wrong_public =
                    encode_public::<PlonkBn254Add>(&[Val::new(wrong)]);
                assert_eq!(
                    application::verify::<PlonkBn254Add>(&proof, &wrong_public),
                    Err(P3Error::VerificationFailed)
                );
                assert_eq!(
                    application::prove::<PlonkBn254Add>(&witness, &wrong_public),
                    Err(P3Error::InvalidWitness)
                );
                assert_eq!(
                    <PlonkBn254Add as ProverAir>::build_trace(
                        &decoded,
                        &[Val::new(wrong)]
                    ),
                    Err(P3Error::InvalidWitness)
                );
            }
            for (a, b) in [(3u64, 6u64), (4, 5), (0, 7), (3, 7)] {
                let mut wrong_witness = Vec::new();
                wrong_witness.extend_from_slice(&a.to_le_bytes());
                wrong_witness.extend_from_slice(&b.to_le_bytes());
                let decoded =
                    <PlonkBn254Add as ProverAir>::decode_witness(&wrong_witness).unwrap();
                assert_eq!(
                    <PlonkBn254Add as ProverAir>::build_trace(&decoded, &values),
                    Err(P3Error::InvalidWitness)
                );
                assert_eq!(
                    application::prove::<PlonkBn254Add>(&wrong_witness, &public),
                    Err(P3Error::InvalidWitness)
                );
            }
            assert_eq!(
                <PlonkBn254Add as ProverAir>::decode_witness(&witness[..8]),
                Err(P3Error::InvalidLength)
            );
            let mut trailing = witness.clone();
            trailing.push(0);
            assert_eq!(
                <PlonkBn254Add as ProverAir>::decode_witness(&trailing),
                Err(P3Error::InvalidLength)
            );
            for offset in [0usize, 8] {
                let mut noncanonical = witness.clone();
                noncanonical[offset..offset + 8]
                    .copy_from_slice(&Val::ORDER_U64.to_le_bytes());
                assert_eq!(
                    <PlonkBn254Add as ProverAir>::decode_witness(&noncanonical),
                    Err(P3Error::InvalidWitness)
                );
                assert_eq!(
                    application::prove::<PlonkBn254Add>(&noncanonical, &public),
                    Err(P3Error::InvalidWitness)
                );
            }
            assert_eq!(
                <PlonkBn254Add as ProverAir>::build_trace(&decoded, &[]),
                Err(P3Error::InvalidPublicValues)
            );
            assert_eq!(
                <PlonkBn254Add as ProverAir>::build_trace(&witness[..8].to_vec(), &values),
                Err(P3Error::InvalidLength)
            );
        }

        // ---- multiply/add -----------------------------------------------------
        {
            let (witness, public) = mul_add_fixture();
            let values = decode_public::<PlonkBn254MulAdd>(&public);
            let proof = application::prove::<PlonkBn254MulAdd>(&witness, &public).unwrap();
            let decoded = <PlonkBn254MulAdd as ProverAir>::decode_witness(&witness).unwrap();
            for wrong in [0u64, 17, 19, 100] {
                let wrong_public =
                    encode_public::<PlonkBn254MulAdd>(&[Val::new(wrong)]);
                assert_eq!(
                    application::verify::<PlonkBn254MulAdd>(&proof, &wrong_public),
                    Err(P3Error::VerificationFailed)
                );
                assert_eq!(
                    application::prove::<PlonkBn254MulAdd>(&witness, &wrong_public),
                    Err(P3Error::InvalidWitness)
                );
                assert_eq!(
                    <PlonkBn254MulAdd as ProverAir>::build_trace(
                        &decoded,
                        &[Val::new(wrong)]
                    ),
                    Err(P3Error::InvalidWitness)
                );
            }
            for (a, b) in [(3u64, 4u64), (2, 5), (0, 18), (5, 3)] {
                let mut wrong_witness = Vec::new();
                wrong_witness.extend_from_slice(&a.to_le_bytes());
                wrong_witness.extend_from_slice(&b.to_le_bytes());
                let decoded =
                    <PlonkBn254MulAdd as ProverAir>::decode_witness(&wrong_witness).unwrap();
                assert_eq!(
                    <PlonkBn254MulAdd as ProverAir>::build_trace(&decoded, &values),
                    Err(P3Error::InvalidWitness)
                );
                assert_eq!(
                    application::prove::<PlonkBn254MulAdd>(&wrong_witness, &public),
                    Err(P3Error::InvalidWitness)
                );
            }
            assert_eq!(
                <PlonkBn254MulAdd as ProverAir>::decode_witness(&witness[..15]),
                Err(P3Error::InvalidLength)
            );
            let mut noncanonical = witness.clone();
            noncanonical[8..16].copy_from_slice(&Val::ORDER_U64.to_le_bytes());
            assert_eq!(
                <PlonkBn254MulAdd as ProverAir>::decode_witness(&noncanonical),
                Err(P3Error::InvalidWitness)
            );
            assert_eq!(
                application::prove::<PlonkBn254MulAdd>(&noncanonical, &public),
                Err(P3Error::InvalidWitness)
            );
            assert_eq!(
                <PlonkBn254MulAdd as ProverAir>::build_trace(&decoded, &[Val::new(18), Val::new(1)]),
                Err(P3Error::InvalidPublicValues)
            );
        }
    }

    #[test]
    fn constraint_level_selector_copy_gate_and_padding_tampers_are_rejected() {
        // ---- AIR 11 -----------------------------------------------------------
        {
            let (witness, public) = add_fixture();
            let values = decode_public::<PlonkBn254Add>(&public);
            let decoded = <PlonkBn254Add as ProverAir>::decode_witness(&witness).unwrap();
            let trace = <PlonkBn254Add as ProverAir>::build_trace(&decoded, &values).unwrap();
            assert!(check_all_constraints(&PlonkBn254AddAir, &trace, &values, Some(1)).is_ok());

            let check = |mutated: &p3_matrix::dense::RowMajorMatrix<Val>| {
                !check_all_constraints(&PlonkBn254AddAir, mutated, &values, Some(1)).is_ok()
            };

            // Disabled row-0/row-1 gate selectors.
            let mut disabled_gate0 = trace.clone();
            disabled_gate0.values[ADD_GATE0_COLUMN] = Val::ZERO;
            assert!(check(&disabled_gate0));
            let mut disabled_gate1 = trace.clone();
            disabled_gate1.values[ADD_TRACE_WIDTH + ADD_GATE1_COLUMN] = Val::ZERO;
            assert!(check(&disabled_gate1));

            // Wrong row-0 relation and wrong public value.
            let mut bad_sum = trace.clone();
            bad_sum.values[ADD_C_COLUMN] = Val::new(9);
            assert!(check(&bad_sum));

            // Copy mismatch between row 0 and row 1.
            let mut copy_mismatch = trace.clone();
            copy_mismatch.values[ADD_TRACE_WIDTH + ADD_A_COPY_COLUMN] += Val::ONE;
            assert!(check(&copy_mismatch));
            let mut copy_mismatch_b = trace.clone();
            copy_mismatch_b.values[ADD_TRACE_WIDTH + ADD_B_COPY_COLUMN] += Val::ONE;
            assert!(check(&copy_mismatch_b));
            let mut copy_mismatch_c = trace.clone();
            copy_mismatch_c.values[ADD_TRACE_WIDTH + ADD_C_COPY_COLUMN] += Val::ONE;
            assert!(check(&copy_mismatch_c));

            // Inactive cells and padding rows are pinned to zero.
            let mut row0_copy = trace.clone();
            row0_copy.values[ADD_A_COPY_COLUMN] = Val::ONE;
            assert!(check(&row0_copy));
            let mut row1_original = trace.clone();
            row1_original.values[ADD_TRACE_WIDTH + ADD_A_COLUMN] = Val::ONE;
            assert!(check(&row1_original));
            let mut padding = trace.clone();
            padding.values[5 * ADD_TRACE_WIDTH + ADD_A_COLUMN] = Val::ONE;
            assert!(check(&padding));
        }

        // ---- AIR 12 -----------------------------------------------------------
        {
            let (witness, public) = mul_add_fixture();
            let values = decode_public::<PlonkBn254MulAdd>(&public);
            let decoded = <PlonkBn254MulAdd as ProverAir>::decode_witness(&witness).unwrap();
            let trace = <PlonkBn254MulAdd as ProverAir>::build_trace(&decoded, &values).unwrap();
            assert!(
                check_all_constraints(&PlonkBn254MulAddAir, &trace, &values, Some(1)).is_ok()
            );

            let check = |mutated: &p3_matrix::dense::RowMajorMatrix<Val>| {
                !check_all_constraints(&PlonkBn254MulAddAir, mutated, &values, Some(1)).is_ok()
            };

            let mut disabled_gate0 = trace.clone();
            disabled_gate0.values[MUL_ADD_GATE0_COLUMN] = Val::ZERO;
            assert!(check(&disabled_gate0));
            let mut disabled_gate1 = trace.clone();
            disabled_gate1.values[MUL_ADD_TRACE_WIDTH + MUL_ADD_GATE1_COLUMN] = Val::ZERO;
            assert!(check(&disabled_gate1));

            let mut wrong_product = trace.clone();
            wrong_product.values[MUL_ADD_M_COLUMN] += Val::ONE;
            assert!(check(&wrong_product));
            let mut wrong_b = trace.clone();
            wrong_b.values[MUL_ADD_B_COLUMN] += Val::ONE;
            assert!(check(&wrong_b));

            let mut copy_a = trace.clone();
            copy_a.values[MUL_ADD_TRACE_WIDTH + MUL_ADD_A_COPY_COLUMN] += Val::ONE;
            assert!(check(&copy_a));
            let mut copy_m = trace.clone();
            copy_m.values[MUL_ADD_TRACE_WIDTH + MUL_ADD_M_COPY_COLUMN] += Val::ONE;
            assert!(check(&copy_m));

            let mut row0_copy = trace.clone();
            row0_copy.values[MUL_ADD_A_COPY_COLUMN] = Val::ONE;
            assert!(check(&row0_copy));
            let mut row1_original = trace.clone();
            row1_original.values[MUL_ADD_TRACE_WIDTH + MUL_ADD_M_COLUMN] = Val::ONE;
            assert!(check(&row1_original));
            let mut padding = trace.clone();
            padding.values[9 * MUL_ADD_TRACE_WIDTH + MUL_ADD_B_COLUMN] = Val::new(2);
            assert!(check(&padding));
        }
    }

    fn set_amount_all_rows(
        trace: &mut p3_matrix::dense::RowMajorMatrix<Val>,
        group: usize,
        limbs: &[u16; 8],
    ) {
        for row in 0..U128_TRACE_ROWS {
            for (limb, value) in limbs.iter().enumerate() {
                trace.values[row * U128_TRACE_WIDTH + u128_amount_column(group, limb)] =
                    Val::from_u16(*value);
            }
        }
    }

    fn set_range_row(
        trace: &mut p3_matrix::dense::RowMajorMatrix<Val>,
        group: usize,
        limbs: &[u16; 8],
    ) {
        let row_index = 1 + group;
        let base = row_index * U128_TRACE_WIDTH;
        for (limb, value) in limbs.iter().enumerate() {
            trace.values[base + U128_RANGE_LIMB_COLUMN + limb] = Val::from_u16(*value);
            for bit in 0..16 {
                trace.values[base + u128_range_bit_column(limb, bit)] =
                    Val::new(u64::from((*value >> bit) & 1));
            }
        }
    }

    #[test]
    fn u128_wrong_totals_order_and_malformed_witness_are_rejected() {
        let (witness, public) = u128_fixture();
        let values = decode_public::<PlonkBn254U128>(&public);
        let proof = application::prove::<PlonkBn254U128>(&witness, &public).unwrap();

        // Wrong witness amounts break the checked additions.
        for (offset, replacement) in [(0usize, 6u16), (16, 10), (32, 4), (48, 12)] {
            let mut wrong_witness = witness.clone();
            wrong_witness[offset..offset + 2].copy_from_slice(&replacement.to_le_bytes());
            let decoded =
                <PlonkBn254U128 as ProverAir>::decode_witness(&wrong_witness).unwrap();
            assert_eq!(
                <PlonkBn254U128 as ProverAir>::build_trace(&decoded, &values),
                Err(P3Error::InvalidWitness)
            );
            assert_eq!(
                application::prove::<PlonkBn254U128>(&wrong_witness, &public),
                Err(P3Error::InvalidWitness)
            );
        }

        // Wrong public totals (individually or both) do not match the witness.
        for wrong_public in [
            encode_u128_public([17, 17]).unwrap(),
            encode_u128_public([18, 19]).unwrap(),
            encode_u128_public([19, 18]).unwrap(),
        ] {
            assert_eq!(
                application::verify::<PlonkBn254U128>(&proof, &wrong_public),
                Err(P3Error::VerificationFailed)
            );
            assert_eq!(
                application::prove::<PlonkBn254U128>(&witness, &wrong_public),
                Err(P3Error::InvalidWitness)
            );
        }

        // Public input order tamper: swap two limb positions inside total_in.
        // The envelope stays canonical but the statement changes.
        let mut swapped_values = values.clone();
        swapped_values.swap(0, 1);
        let swapped_public = encode_public::<PlonkBn254U128>(&swapped_values);
        application::validate_public::<PlonkBn254U128>(&swapped_public).unwrap();
        assert_eq!(
            application::verify::<PlonkBn254U128>(&proof, &swapped_public),
            Err(P3Error::VerificationFailed)
        );
        assert_eq!(
            application::prove::<PlonkBn254U128>(&witness, &swapped_public),
            Err(P3Error::InvalidWitness)
        );
        let decoded = <PlonkBn254U128 as ProverAir>::decode_witness(&witness).unwrap();
        assert_eq!(
            <PlonkBn254U128 as ProverAir>::build_trace(&decoded, &swapped_values),
            Err(P3Error::InvalidWitness)
        );
        let trace = <PlonkBn254U128 as ProverAir>::build_trace(&decoded, &values).unwrap();
        assert!(
            !check_all_constraints(&PlonkBn254U128Air, &trace, &swapped_values, Some(1))
                .is_ok()
        );

        // Malformed witness length and wrong expected public length.
        assert_eq!(
            <PlonkBn254U128 as ProverAir>::decode_witness(&witness[..63]),
            Err(P3Error::InvalidLength)
        );
        let mut trailing = witness.clone();
        trailing.push(0);
        assert_eq!(
            <PlonkBn254U128 as ProverAir>::decode_witness(&trailing),
            Err(P3Error::InvalidLength)
        );
        assert_eq!(
            application::prove::<PlonkBn254U128>(&witness[..63], &public),
            Err(P3Error::InvalidLength)
        );
        assert_eq!(
            <PlonkBn254U128 as ProverAir>::build_trace(&decoded, &values[..15]),
            Err(P3Error::InvalidPublicValues)
        );
        assert_eq!(
            <PlonkBn254U128 as ProverAir>::build_trace(&witness[..63].to_vec(), &values),
            Err(P3Error::InvalidLength)
        );
        let mut out_of_range_public = values.clone();
        out_of_range_public[0] = Val::new(65_536);
        assert_eq!(
            <PlonkBn254U128 as ProverAir>::build_trace(&decoded, &out_of_range_public),
            Err(P3Error::InvalidPublicValues)
        );

        // Overflowing in0 + in1 at witness/trace construction and proving.
        let mut overflow = witness.clone();
        overflow[U128_WITNESS_IN_0..U128_WITNESS_IN_0 + 16]
            .copy_from_slice(&u128::MAX.to_le_bytes());
        overflow[U128_WITNESS_IN_1..U128_WITNESS_IN_1 + 16]
            .copy_from_slice(&u128::MAX.to_le_bytes());
        let decoded_overflow =
            <PlonkBn254U128 as ProverAir>::decode_witness(&overflow).unwrap();
        assert_eq!(
            <PlonkBn254U128 as ProverAir>::build_trace(&decoded_overflow, &values),
            Err(P3Error::InvalidWitness)
        );
        assert_eq!(
            application::prove::<PlonkBn254U128>(&overflow, &public),
            Err(P3Error::InvalidWitness)
        );
        let wrapped = u128::MAX.wrapping_add(u128::MAX);
        let wrapped_public = encode_u128_public([wrapped, wrapped]).unwrap();
        assert_eq!(
            <PlonkBn254U128 as ProverAir>::build_trace(&decoded_overflow, &decode_public::<PlonkBn254U128>(&wrapped_public)),
            Err(P3Error::InvalidWitness)
        );
        assert_eq!(
            application::prove::<PlonkBn254U128>(&overflow, &wrapped_public),
            Err(P3Error::InvalidWitness)
        );
    }

    #[test]
    fn u128_constraint_level_range_carry_selector_and_overflow_tampers_are_rejected() {
        let (witness, public) = u128_fixture();
        let values = decode_public::<PlonkBn254U128>(&public);
        let decoded = <PlonkBn254U128 as ProverAir>::decode_witness(&witness).unwrap();
        let trace = <PlonkBn254U128 as ProverAir>::build_trace(&decoded, &values).unwrap();
        assert!(check_all_constraints(&PlonkBn254U128Air, &trace, &values, Some(1)).is_ok());

        let check = |mutated: &p3_matrix::dense::RowMajorMatrix<Val>,
                     public_values: &[Val]| {
            !check_all_constraints(&PlonkBn254U128Air, mutated, public_values, Some(1)).is_ok()
        };

        // Disabled first/range selectors.
        let mut disabled_first = trace.clone();
        disabled_first.values[U128_FIRST_COLUMN] = Val::ZERO;
        assert!(check(&disabled_first, &values));
        let mut disabled_range = trace.clone();
        disabled_range.values[U128_TRACE_WIDTH + U128_RANGE_SEL_COLUMN] = Val::ZERO;
        assert!(check(&disabled_range, &values));

        // Range rows: bit flip, non-boolean bit and limb tamper.
        let mut bit_flip = trace.clone();
        let bit_column = u128_range_bit_column(0, 0);
        bit_flip.values[U128_TRACE_WIDTH + bit_column] = Val::ZERO;
        assert!(check(&bit_flip, &values));
        let mut non_boolean_bit = trace.clone();
        non_boolean_bit.values[U128_TRACE_WIDTH + bit_column] = Val::new(2);
        assert!(check(&non_boolean_bit, &values));
        let mut limb_tamper = trace.clone();
        limb_tamper.values[U128_TRACE_WIDTH + U128_RANGE_LIMB_COLUMN] += Val::ONE;
        assert!(check(&limb_tamper, &values));
        let mut padding_bit = trace.clone();
        padding_bit.values[10 * U128_TRACE_WIDTH + U128_RANGE_BITS_COLUMN] = Val::ONE;
        assert!(check(&padding_bit, &values));

        // Carry chain tamper: first carry nonzero and a middle carry flip.
        let mut first_carry = trace.clone();
        first_carry.values[u128_carry_column(0, 0)] = Val::ONE;
        assert!(check(&first_carry, &values));
        let mut middle_carry = trace.clone();
        middle_carry.values[u128_carry_column(0, 1)] = Val::ONE;
        assert!(check(&middle_carry, &values));
        let mut out_carry = trace.clone();
        out_carry.values[u128_carry_column(1, 1)] = Val::ONE;
        assert!(check(&out_carry, &values));

        // Amount copy tamper and padding carry tamper.
        let mut amount_copy = trace.clone();
        amount_copy.values[3 * U128_TRACE_WIDTH + u128_amount_column(U128_IN_0, 0)] =
            Val::new(8);
        assert!(check(&amount_copy, &values));
        let mut padding_carry = trace.clone();
        padding_carry.values[12 * U128_TRACE_WIDTH + U128_CARRIES_COLUMN] = Val::ONE;
        assert!(check(&padding_carry, &values));
        let mut padding_range_limb = trace.clone();
        padding_range_limb.values[12 * U128_TRACE_WIDTH + U128_RANGE_LIMB_COLUMN] =
            Val::new(1);
        assert!(check(&padding_range_limb, &values));
        let mut padding_selector = trace.clone();
        padding_selector.values[12 * U128_TRACE_WIDTH + U128_RANGE_SEL_COLUMN] =
            Val::new(1);
        assert!(check(&padding_selector, &values));

        // Constraint-level overflow: in0 = u128::MAX, in1 = 19 wraps to 18,
        // matching the public total_in/total_out = 18 and every copy/range
        // constraint, but the carry chain ends with final carry 1.
        let in0_max = [u16::MAX; 8];
        let mut in1_19 = [0u16; 8];
        in1_19[0] = 19;
        let mut overflow_trace = trace.clone();
        set_amount_all_rows(&mut overflow_trace, U128_IN_0, &in0_max);
        set_amount_all_rows(&mut overflow_trace, U128_IN_1, &in1_19);
        set_range_row(&mut overflow_trace, U128_IN_0, &in0_max);
        set_range_row(&mut overflow_trace, U128_IN_1, &in1_19);
        let mut carries = [Val::ZERO; 9];
        let wrapped_sum = fill_checked_add(&in0_max, &in1_19, &mut carries);
        assert_eq!(wrapped_sum, None, "max + 19 must overflow");
        assert_eq!(carries[8], Val::ONE);
        // fill_checked_add writes the wrapped output limbs; keep public total
        // at 18 and verify the wrapped sum is 18.
        for (limb, expected) in [18u16, 0, 0, 0, 0, 0, 0, 0].into_iter().enumerate() {
            let out = overflow_trace
                .values[u128_amount_column(U128_TOTAL_IN, limb)]
                .as_canonical_u64() as u16;
            assert_eq!(out, expected);
        }
        for carry in 0..9 {
            overflow_trace.values[u128_carry_column(0, carry)] = carries[carry];
        }
        // Everything except the final-carry zero constraint holds.
        assert!(
            check(&overflow_trace, &values),
            "overflow trace with final carry 1 was accepted"
        );

        // Clearing the final carry to zero instead breaks the top-limb equation.
        let mut hidden_overlap = overflow_trace.clone();
        hidden_overlap.values[u128_carry_column(0, 8)] = Val::ZERO;
        assert!(check(&hidden_overlap, &values));
    }

    #[test]
    fn ffi_proves_verifies_and_rejects_new_air_bad_inputs_and_old_envelopes() {
        fn prove_ffi(air: u32, revision: u32, witness: &[u8], expected: &[u8]) -> (i32, Vec<u8>, usize) {
            let mut output = vec![0u8; ffi::rustcrypto_plonky3_app_max_proof_len()];
            let mut written = usize::MAX;
            let status = unsafe {
                ffi::rustcrypto_plonky3_app_prove(
                    air,
                    revision,
                    witness.as_ptr(),
                    witness.len(),
                    expected.as_ptr(),
                    expected.len(),
                    output.as_mut_ptr(),
                    output.len(),
                    &mut written,
                )
            };
            if status == RUSTCRYPTO_OK {
                assert!(written <= output.len());
                output.truncate(written);
            }
            (status, output, written)
        }

        fn looks_like_legacy_genshi_proof(bytes: &[u8]) -> bool {
            // Documented v1 structural envelope: min 1028 bytes and
            // len == 1028 + 64 * num_t_comms with the u32 LE num_t_comms at 320.
            if bytes.len() < 1028 {
                return false;
            }
            let num_t = u32::from_le_bytes(bytes[320..324].try_into().unwrap()) as usize;
            if num_t > 1024 {
                return false;
            }
            1028 + 64 * num_t == bytes.len()
        }

        for (name, air, revision, witness, expected, wrong_expected) in [
            (
                "add",
                ADD_AIR_ID,
                ADD_AIR_REVISION,
                add_fixture().0,
                add_fixture().1,
                encode_public::<PlonkBn254Add>(&[Val::new(9)]),
            ),
            (
                "mul_add",
                MUL_ADD_AIR_ID,
                MUL_ADD_AIR_REVISION,
                mul_add_fixture().0,
                mul_add_fixture().1,
                encode_public::<PlonkBn254MulAdd>(&[Val::new(19)]),
            ),
            (
                "u128",
                U128_AIR_ID,
                U128_AIR_REVISION,
                u128_fixture().0,
                u128_fixture().1,
                encode_u128_public([17, 17]).unwrap(),
            ),
        ] {
            let (status, proof, written) = prove_ffi(air, revision, &witness, &expected);
            assert_eq!(status, RUSTCRYPTO_OK, "{name} ffi prove");
            assert_eq!(written, proof.len());
            assert_eq!(&proof[..8], b"RCP3PRF2");
            assert_eq!(&proof[AIR_ID_RANGE], &air.to_le_bytes());
            assert_eq!(&proof[AIR_REVISION_RANGE], &revision.to_le_bytes());
            assert_ne!(&proof[..8], b"RCPLK1\0\0");
            assert!(!looks_like_legacy_genshi_proof(&proof));
            assert_ne!(&expected[..8], b"RCPLK1\0\0");
            assert_ne!(expected.len(), 32);

            assert_eq!(
                unsafe { ffi::rustcrypto_plonky3_app_proof_validate(air, revision, proof.as_ptr(), proof.len()) },
                RUSTCRYPTO_OK
            );
            assert_eq!(
                unsafe { ffi::rustcrypto_plonky3_app_public_values_validate(air, revision, expected.as_ptr(), expected.len()) },
                RUSTCRYPTO_OK
            );
            assert_eq!(
                unsafe {
                    ffi::rustcrypto_plonky3_app_verify(
                        air,
                        revision,
                        proof.as_ptr(),
                        proof.len(),
                        expected.as_ptr(),
                        expected.len(),
                    )
                },
                RUSTCRYPTO_OK
            );
            assert_eq!(
                unsafe {
                    ffi::rustcrypto_plonky3_app_verify(
                        air,
                        revision,
                        proof.as_ptr(),
                        proof.len(),
                        wrong_expected.as_ptr(),
                        wrong_expected.len(),
                    )
                },
                RUSTCRYPTO_ERR_VERIFICATION_FAILED
            );

            // Wrong-length witness is a distinct length error.
            let (status, _, written) = prove_ffi(air, revision, &witness[..witness.len() - 1], &expected);
            assert_eq!(status, RUSTCRYPTO_ERR_INVALID_LENGTH, "{name} short witness");
            assert_eq!(written, 0);

            // Unknown revisions are rejected before decoding.
            let (status, _, _) = prove_ffi(air, 2, &witness, &expected);
            assert_eq!(status, RUSTCRYPTO_ERR_INVALID_PARAMETER);
        }

        // Non-canonical field witness through FFI (add/mul_add).
        let (witness, public) = add_fixture();
        let mut noncanonical = witness.clone();
        noncanonical[..8].copy_from_slice(&Val::ORDER_U64.to_le_bytes());
        let (status, _, written) = prove_ffi(ADD_AIR_ID, ADD_AIR_REVISION, &noncanonical, &public);
        assert_eq!(status, RUSTCRYPTO_ERR_INVALID_WITNESS);
        assert_eq!(written, 0);

        // Overflow u128 witness through FFI.
        let (mut overflow, public) = u128_fixture();
        overflow[U128_WITNESS_IN_0..U128_WITNESS_IN_0 + 16]
            .copy_from_slice(&u128::MAX.to_le_bytes());
        overflow[U128_WITNESS_IN_1..U128_WITNESS_IN_1 + 16]
            .copy_from_slice(&u128::MAX.to_le_bytes());
        let (status, _, written) = prove_ffi(U128_AIR_ID, U128_AIR_REVISION, &overflow, &public);
        assert_eq!(status, RUSTCRYPTO_ERR_INVALID_WITNESS);
        assert_eq!(written, 0);
    }
}
