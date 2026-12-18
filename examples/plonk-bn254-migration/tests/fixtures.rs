//! Manifest/digest consistency and fixture verification for
//! `tests/fixtures/plonk_bn254_migration`.

use std::path::PathBuf;

use halo2_proofs::pasta::Fp;
use rust_crypto_ffi::zakura::ZakuraError;
use rust_crypto_ffi::zakura::codec::{
    INSTANCES_MAGIC, PROOF_MAGIC, parse_instances, parse_proof, sha256,
};
use rust_crypto_ffi::zakura::external::{ApprovedCircuit, prepare_external};
use rust_crypto_ffi::zakura::profile::DIGEST_LEN;
use rust_crypto_ffi::zakura::registry::{self, DigestKind};

use plonk_bn254_migration::add::{
    AddCircuit, CIRCUIT_DIGEST as ADD_DIGEST, CIRCUIT_ID as ADD_ID,
    CIRCUIT_VERSION as ADD_VERSION,
};
use plonk_bn254_migration::mul_add::{
    CIRCUIT_DIGEST as MUL_ADD_DIGEST, CIRCUIT_ID as MUL_ADD_ID,
    CIRCUIT_VERSION as MUL_ADD_VERSION, MulAddCircuit,
};
use plonk_bn254_migration::u128_conservation::{
    CIRCUIT_DIGEST as U128_DIGEST, CIRCUIT_ID as U128_ID, CIRCUIT_VERSION as U128_VERSION,
    U128ConservationCircuit,
};

fn fixture_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../tests/fixtures/plonk_bn254_migration")
}

fn hex_lower(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        out.push_str(&format!("{byte:02x}"));
    }
    out
}

fn decode_hex(text: &str) -> Vec<u8> {
    let bytes = text.trim().as_bytes();
    assert_eq!(bytes.len() % 2, 0);
    let mut out = Vec::with_capacity(bytes.len() / 2);
    for pair in bytes.chunks_exact(2) {
        let high = (pair[0] as char).to_digit(16).expect("hex high") as u8;
        let low = (pair[1] as char).to_digit(16).expect("hex low") as u8;
        out.push((high << 4) | low);
    }
    out
}

fn extract_object<'a>(text: &'a str, marker: &str) -> &'a str {
    let marker_pos = text
        .find(marker)
        .unwrap_or_else(|| panic!("manifest marker missing: {marker}"));
    let open = text[..marker_pos + marker.len()]
        .rfind('{')
        .expect("opening brace");
    let bytes = text.as_bytes();
    let mut depth = 0usize;
    let mut in_string = false;
    let mut escaped = false;
    for (index, byte) in bytes.iter().enumerate().skip(open) {
        if in_string {
            if escaped {
                escaped = false;
            } else if *byte == b'\\' {
                escaped = true;
            } else if *byte == b'"' {
                in_string = false;
            }
            continue;
        }
        match *byte {
            b'"' => in_string = true,
            b'{' => depth += 1,
            b'}' => {
                depth -= 1;
                if depth == 0 {
                    return &text[open..=index];
                }
            }
            _ => {}
        }
    }
    panic!("unterminated JSON object for {marker}");
}

fn string_field(block: &str, key: &str) -> String {
    let needle = format!("\"{key}\": \"");
    let start = block
        .find(&needle)
        .unwrap_or_else(|| panic!("missing string field {key} in {block}"))
        + needle.len();
    let end = block[start..].find('"').expect("closing quote") + start;
    block[start..end].to_string()
}

fn int_field(block: &str, key: &str) -> u64 {
    let needle = format!("\"{key}\": ");
    let start = block
        .find(&needle)
        .unwrap_or_else(|| panic!("missing integer field {key} in {block}"))
        + needle.len();
    let digits: String = block[start..]
        .chars()
        .take_while(|c| c.is_ascii_digit())
        .collect();
    digits.parse().expect("integer field")
}

fn usize_array_field(block: &str, key: &str) -> Vec<usize> {
    let needle = format!("\"{key}\": [");
    let start = block
        .find(&needle)
        .unwrap_or_else(|| panic!("missing array field {key}"))
        + needle.len();
    let end = block[start..].find(']').expect("closing bracket") + start;
    block[start..end]
        .split(',')
        .map(|value| value.trim().parse().expect("array integer"))
        .collect()
}

fn file_entry<'a>(manifest: &'a str, file_name: &str) -> &'a str {
    let marker = format!("\"file\": \"{file_name}\"");
    extract_object(manifest, &marker)
}

fn digest_text_hex(text: &str) -> String {
    assert_eq!(text.len(), 65, "digest file must be 64 hex + newline");
    assert!(text.ends_with('\n'));
    let hex = &text[..64];
    assert!(hex.bytes().all(|byte| byte.is_ascii_hexdigit()));
    assert_eq!(hex, hex.to_ascii_lowercase());
    hex.to_string()
}

fn validate_file(
    dir: &PathBuf,
    manifest: &str,
    file_name: &str,
    expected_circuit_id: u32,
    expected_version: u32,
    expected_k: u32,
) -> Vec<u8> {
    let bytes = std::fs::read(dir.join(file_name))
        .unwrap_or_else(|_| panic!("missing fixture {file_name}"));
    let entry = file_entry(manifest, file_name);
    assert_eq!(
        int_field(entry, "bytes") as usize,
        bytes.len(),
        "{file_name} byte count"
    );
    assert_eq!(
        string_field(entry, "sha256"),
        hex_lower(&sha256(&bytes)),
        "{file_name} sha256"
    );
    if file_name.ends_with(".vk_digest") || file_name.ends_with(".params_digest") {
        let text = std::str::from_utf8(&bytes).expect("digest utf8");
        let hex = digest_text_hex(text);
        assert_eq!(string_field(entry, "hex"), hex, "{file_name} hex");
        assert_eq!(decode_hex(&hex).len(), DIGEST_LEN);
    }
    if file_name.ends_with(".proof") {
        assert_eq!(&bytes[..8], PROOF_MAGIC, "{file_name} magic");
        let parsed = parse_proof(&bytes).expect("parse proof");
        assert_eq!(parsed.header.circuit_id, expected_circuit_id);
        assert_eq!(parsed.header.circuit_version, expected_version);
        assert_eq!(parsed.header.k, expected_k);
        assert_eq!(parsed.proof.len() + 32, bytes.len());
    }
    if file_name.ends_with(".instances") {
        assert_eq!(&bytes[..8], INSTANCES_MAGIC, "{file_name} magic");
        let parsed = parse_instances(&bytes).expect("parse instances");
        assert_eq!(parsed.header.circuit_id, expected_circuit_id);
        assert_eq!(parsed.header.circuit_version, expected_version);
        assert_eq!(parsed.header.k, expected_k);
    }
    bytes
}

#[test]
fn fixtures_manifest_and_checksums_are_consistent() {
    let dir = fixture_dir();
    let manifest = std::fs::read_to_string(dir.join("manifest.json")).expect("read manifest");
    assert_eq!(int_field(&manifest, "schemaVersion"), 1);
    assert_eq!(
        string_field(&manifest, "revision"),
        "plonk-bn254-migration-pasta-ipa-fixtures-v1"
    );
    assert!(manifest.contains("\"description\":"));
    assert!(manifest.contains("\"statement_descriptions\":"));
    assert!(manifest.contains("\"witness_policy\":"));
    assert!(manifest.contains("No witness bytes"));
    assert!(manifest.contains("\"generator\":"));

    let add = extract_object(&manifest, "\"add\": {");
    assert_eq!(
        string_field(&add, "name"),
        "plonk-bn254-add-ipa-migration"
    );
    assert_eq!(int_field(&add, "circuit_id"), ADD_ID as u64);
    assert_eq!(int_field(&add, "circuit_version"), ADD_VERSION as u64);
    assert_eq!(int_field(&add, "fixture_k"), 8);
    assert_eq!(int_field(&add, "k_min"), 8);
    assert_eq!(int_field(&add, "k_max"), 10);
    assert_eq!(int_field(&add, "witness_len"), 64);
    assert_eq!(usize_array_field(&add, "instance_columns"), vec![1]);
    assert_eq!(int_field(&add, "public_values"), 1);
    assert_eq!(
        string_field(&add, "circuit_digest"),
        hex_lower(&ADD_DIGEST)
    );
    assert!(string_field(&add, "witness_schema").contains("canonical BE Fp"));
    assert!(string_field(&add, "public_schema").contains("instance column"));
    assert!(string_field(&add, "gate_constraints").contains("a+b-c=0"));

    let mul_add = extract_object(&manifest, "\"mul_add\": {");
    assert_eq!(
        string_field(&mul_add, "name"),
        "plonk-bn254-muladd-ipa-migration"
    );
    assert_eq!(int_field(&mul_add, "circuit_id"), MUL_ADD_ID as u64);
    assert_eq!(
        int_field(&mul_add, "circuit_version"),
        MUL_ADD_VERSION as u64
    );
    assert_eq!(int_field(&mul_add, "fixture_k"), 8);
    assert_eq!(int_field(&mul_add, "k_min"), 8);
    assert_eq!(int_field(&mul_add, "k_max"), 10);
    assert_eq!(int_field(&mul_add, "witness_len"), 64);
    assert_eq!(usize_array_field(&mul_add, "instance_columns"), vec![1]);
    assert_eq!(int_field(&mul_add, "public_values"), 1);
    assert_eq!(
        string_field(&mul_add, "circuit_digest"),
        hex_lower(&MUL_ADD_DIGEST)
    );
    assert!(string_field(&mul_add, "gate_constraints").contains("a*b-m=0"));

    let u128 = extract_object(&manifest, "\"u128\": {");
    assert_eq!(
        string_field(&u128, "name"),
        "plonk-bn254-u128-conservation-ipa-migration"
    );
    assert_eq!(int_field(&u128, "circuit_id"), U128_ID as u64);
    assert_eq!(int_field(&u128, "circuit_version"), U128_VERSION as u64);
    assert_eq!(int_field(&u128, "fixture_k"), 9);
    assert_eq!(int_field(&u128, "k_min"), 9);
    assert_eq!(int_field(&u128, "k_max"), 11);
    assert_eq!(int_field(&u128, "witness_len"), 64);
    assert_eq!(usize_array_field(&u128, "instance_columns"), vec![2]);
    assert_eq!(int_field(&u128, "public_values"), 2);
    assert_eq!(
        string_field(&u128, "circuit_digest"),
        hex_lower(&U128_DIGEST)
    );
    assert!(string_field(&u128, "witness_schema").contains("little-endian u128"));
    assert!(string_field(&u128, "gate_constraints").contains("carry[8]=0"));

    for file_name in [
        "add_v1.proof",
        "add_v1.instances",
        "add_v1.vk_digest",
        "add_v1.params_digest",
    ] {
        validate_file(&dir, &manifest, file_name, ADD_ID, ADD_VERSION, 8);
    }
    for file_name in [
        "mul_add_v1.proof",
        "mul_add_v1.instances",
        "mul_add_v1.vk_digest",
        "mul_add_v1.params_digest",
    ] {
        validate_file(&dir, &manifest, file_name, MUL_ADD_ID, MUL_ADD_VERSION, 8);
    }
    for file_name in [
        "u128_conservation_v1.proof",
        "u128_conservation_v1.instances",
        "u128_conservation_v1.vk_digest",
        "u128_conservation_v1.params_digest",
    ] {
        validate_file(&dir, &manifest, file_name, U128_ID, U128_VERSION, 9);
    }

    // Only public artifacts + manifest are stored; no witness/PK/secret files.
    // The `fri/` subdirectory holds the separate Plonky3 FRI migration
    // public-only fixtures (AIRs 11/12/13) and is not part of the IPA fixture
    // set checked here.
    let mut entries: Vec<String> = std::fs::read_dir(&dir)
        .expect("read fixture dir")
        .filter_map(|entry| {
            let entry = entry.unwrap();
            let file_type = entry.file_type().unwrap();
            let name = entry.file_name().to_string_lossy().into_owned();
            if name == "fri" {
                assert!(file_type.is_dir(), "fri fixture entry must be a directory");
                None
            } else {
                assert!(file_type.is_file(), "unexpected non-file fixture entry: {name}");
                Some(name)
            }
        })
        .collect();
    entries.sort();
    assert_eq!(
        entries,
        vec![
            "add_v1.instances",
            "add_v1.params_digest",
            "add_v1.proof",
            "add_v1.vk_digest",
            "manifest.json",
            "mul_add_v1.instances",
            "mul_add_v1.params_digest",
            "mul_add_v1.proof",
            "mul_add_v1.vk_digest",
            "u128_conservation_v1.instances",
            "u128_conservation_v1.params_digest",
            "u128_conservation_v1.proof",
            "u128_conservation_v1.vk_digest",
        ]
    );
}

fn verify_fixture<C: ApprovedCircuit>(
    stem: &str,
    k: u32,
    expected_id: u32,
    expected_version: u32,
    expected_columns: &[Vec<Fp>],
) where
    C::Config: Send,
{
    let dir = fixture_dir();
    let instances = std::fs::read(dir.join(format!("{stem}.instances"))).unwrap();
    let proof = std::fs::read(dir.join(format!("{stem}.proof"))).unwrap();
    let vk_text = std::fs::read_to_string(dir.join(format!("{stem}.vk_digest"))).unwrap();
    let params_text =
        std::fs::read_to_string(dir.join(format!("{stem}.params_digest"))).unwrap();

    let parsed_instances = parse_instances(&instances).expect("parse fixture instances");
    assert_eq!(parsed_instances.header.circuit_id, expected_id);
    assert_eq!(parsed_instances.header.circuit_version, expected_version);
    assert_eq!(parsed_instances.header.k, k);
    assert_eq!(&parsed_instances.columns, expected_columns);
    let parsed_proof = parse_proof(&proof).expect("parse fixture proof");
    assert_eq!(parsed_proof.header.circuit_id, expected_id);
    assert_eq!(parsed_proof.header.circuit_version, expected_version);
    assert_eq!(parsed_proof.header.k, k);

    let vk_digest = decode_hex(&digest_text_hex(&vk_text));
    let params_digest = decode_hex(&digest_text_hex(&params_text));
    let handle = prepare_external::<C>(k).expect("prepare fixture handle");
    assert!(
        registry::verify(handle, &proof, &instances).expect("verify fixture proof"),
        "{stem}: fixture proof must verify"
    );
    assert!(
        registry::verify_pinned(handle, &vk_digest, &proof, &instances)
            .expect("verify pinned fixture proof"),
        "{stem}: pinned fixture proof must verify"
    );
    let actual_vk = registry::digest_for_handle(handle, DigestKind::VerifyingKey).unwrap();
    let actual_params = registry::digest_for_handle(handle, DigestKind::Params).unwrap();
    assert_eq!(actual_vk.as_slice(), vk_digest.as_slice());
    assert_eq!(actual_params.as_slice(), params_digest.as_slice());
    assert_eq!(vk_text, format!("{}\n", hex_lower(&actual_vk)));
    assert_eq!(
        params_text,
        format!("{}\n", hex_lower(&actual_params))
    );
    let artifact = registry::params_artifact(k).expect("params artifact");
    assert_eq!(
        registry::validate_params_artifact(&artifact).unwrap().as_slice(),
        params_digest.as_slice()
    );
    assert_eq!(
        registry::load_params_artifact(&artifact, &params_digest)
            .unwrap()
            .as_slice(),
        params_digest.as_slice()
    );
    registry::release(handle).unwrap();
}

#[test]
fn fixtures_verify_and_pin_exact_digests() {
    verify_fixture::<AddCircuit>(
        "add_v1",
        8,
        ADD_ID,
        ADD_VERSION,
        &[vec![Fp::from(8u64)]],
    );
    verify_fixture::<MulAddCircuit>(
        "mul_add_v1",
        8,
        MUL_ADD_ID,
        MUL_ADD_VERSION,
        &[vec![Fp::from(18u64)]],
    );
    verify_fixture::<U128ConservationCircuit>(
        "u128_conservation_v1",
        9,
        U128_ID,
        U128_VERSION,
        &[vec![Fp::from(18u64), Fp::from(18u64)]],
    );

    // Sanity: pinned digest mismatch is rejected for fixture artifacts.
    let handle = prepare_external::<AddCircuit>(8).unwrap();
    let mut wrong = registry::digest_for_handle(handle, DigestKind::VerifyingKey).unwrap();
    wrong[31] ^= 1;
    let proof = std::fs::read(fixture_dir().join("add_v1.proof")).unwrap();
    let instances = std::fs::read(fixture_dir().join("add_v1.instances")).unwrap();
    assert_eq!(
        registry::verify_pinned(handle, &wrong, &proof, &instances),
        Err(ZakuraError::VerifyingKeyMismatch)
    );
    registry::release(handle).unwrap();
}
