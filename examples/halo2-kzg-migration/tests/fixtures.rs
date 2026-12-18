//! Versioned fixture manifest/digest checks, historical v1 rejection, and
//! explicit cross-profile rejection of inert legacy Halo2 KZG/BN254 negative
//! vectors (never linked or decoded as new-profile artifacts).

use std::path::PathBuf;

use halo2_proofs::pasta::Fp;
use rust_crypto_ffi::zakura::ZakuraError;
use rust_crypto_ffi::zakura::codec::{
    INSTANCES_MAGIC, PROOF_MAGIC, parse_instances, parse_proof, sha256,
};
use rust_crypto_ffi::zakura::external::prepare_external;
use rust_crypto_ffi::zakura::profile::{
    DIGEST_LEN, PROFILE_VESTA_IPA, canonical_params_digest,
};
use rust_crypto_ffi::zakura::registry::{self, DigestKind};

use halo2_kzg_migration::multi::{
    CIRCUIT_DIGEST as MULTI_V2_DIGEST, MultiInstanceCircuit,
};
use halo2_kzg_migration::single::SingleInstanceCircuit;

// Inert negative vectors: example-owned copies of the retired BN254 fixture
// bytes, used only to assert rejection by the new Pasta/IPA profiles.
const LEGACY_SINGLE_HEX: &str = include_str!("inert_negative/halo2_kzg_bn254_v1.hex");
const LEGACY_MULTI_HEX: &str = include_str!("inert_negative/halo2_kzg_bn254_multi_v1.hex");

fn fixture_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../tests/fixtures/halo2_kzg_migration")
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
    assert_eq!(bytes.len() % 2, 0, "hex length must be even");
    let mut out = Vec::with_capacity(bytes.len() / 2);
    for pair in bytes.chunks_exact(2) {
        let high = (pair[0] as char).to_digit(16).expect("hex high nibble") as u8;
        let low = (pair[1] as char).to_digit(16).expect("hex low nibble") as u8;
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
        assert_eq!(parsed.header.profile, PROFILE_VESTA_IPA);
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
        "halo2-kzg-migration-pasta-ipa-fixtures-v2"
    );
    assert!(manifest.contains("\"description\":"));
    assert!(manifest.contains("\"statement_descriptions\":"));
    assert!(manifest.contains("\"witness_policy\":"));
    assert!(manifest.contains("\"generator\":"));
    assert!(manifest.contains("\"history\":"));

    let single = extract_object(&manifest, "\"single\": {");
    assert_eq!(
        string_field(single, "name"),
        "halo2-kzg-single-ipa-migration"
    );
    assert_eq!(int_field(single, "circuit_id"), 0x2_1001);
    assert_eq!(int_field(single, "circuit_version"), 1);
    assert_eq!(int_field(single, "fixture_k"), 8);
    assert_eq!(int_field(single, "k_min"), 8);
    assert_eq!(int_field(single, "k_max"), 10);
    assert_eq!(int_field(single, "witness_len"), 32);
    assert_eq!(usize_array_field(single, "instance_columns"), vec![1]);
    assert_eq!(int_field(single, "public_values"), 1);
    assert_eq!(
        string_field(single, "circuit_digest"),
        hex_lower(&[0xA1; 32])
    );
    assert!(manifest.contains("single_v1.proof"));
    assert!(!manifest.contains("\"file\": \"single.proof\""));

    let multi = extract_object(&manifest, "\"multi\": {");
    assert_eq!(
        string_field(multi, "name"),
        "halo2-kzg-multi-ipa-migration-v2"
    );
    assert_eq!(int_field(multi, "circuit_id"), 0x2_1002);
    assert_eq!(int_field(multi, "circuit_version"), 2);
    assert_eq!(int_field(multi, "fixture_k"), 10);
    assert_eq!(int_field(multi, "k_min"), 10);
    assert_eq!(int_field(multi, "k_max"), 12);
    assert_eq!(int_field(multi, "witness_len"), 32);
    assert_eq!(usize_array_field(multi, "instance_columns"), vec![2, 2]);
    assert_eq!(int_field(multi, "public_values"), 4);
    assert_eq!(
        string_field(multi, "circuit_digest"),
        hex_lower(&MULTI_V2_DIGEST)
    );
    assert_ne!(MULTI_V2_DIGEST, [0xB2; 32]);
    assert!(manifest.contains("multi_v2.proof"));
    assert!(!manifest.contains("\"file\": \"multi.proof\""));

    for file_name in [
        "single_v1.proof",
        "single_v1.instances",
        "single_v1.vk_digest",
        "single_v1.params_digest",
    ] {
        validate_file(&dir, &manifest, file_name, 0x2_1001, 1, 8);
    }
    for file_name in [
        "multi_v2.proof",
        "multi_v2.instances",
        "multi_v2.vk_digest",
        "multi_v2.params_digest",
    ] {
        validate_file(&dir, &manifest, file_name, 0x2_1002, 2, 10);
    }

    let history = extract_object(&manifest, "\"multi_v1\": {");
    assert_eq!(int_field(history, "circuit_id"), 0x2_1002);
    assert_eq!(int_field(history, "circuit_version"), 1);
    assert_eq!(
        string_field(history, "name"),
        "halo2-kzg-multi-ipa-migration"
    );
    assert_eq!(
        string_field(history, "circuit_digest"),
        hex_lower(&[0xB2; 32])
    );
    assert!(string_field(history, "status").contains("historical"));

    for file_name in [
        "history/multi_v1.proof",
        "history/multi_v1.instances",
        "history/multi_v1.vk_digest",
        "history/multi_v1.params_digest",
    ] {
        validate_file(&dir, &manifest, file_name, 0x2_1002, 1, 10);
    }
    let history_entries: Vec<String> = std::fs::read_dir(dir.join("history"))
        .expect("read history dir")
        .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    let mut history_entries = history_entries;
    history_entries.sort();
    assert_eq!(
        history_entries,
        vec![
            "multi_v1.instances",
            "multi_v1.params_digest",
            "multi_v1.proof",
            "multi_v1.vk_digest",
        ]
    );
    // Current fixture files must be the versioned names; the old unversioned
    // names must be gone (the optional FRI directory belongs to another
    // fixture family and is not part of this manifest).
    for legacy_name in [
        "single.proof",
        "single.instances",
        "single.vk_digest",
        "single.params_digest",
        "multi.proof",
        "multi.instances",
        "multi.vk_digest",
        "multi.params_digest",
    ] {
        assert!(
            !dir.join(legacy_name).exists(),
            "unversioned fixture should not exist: {legacy_name}"
        );
    }
}

fn assert_params_artifact_pins(k: u32, expected_digest: &[u8]) {
    let artifact = registry::params_artifact(k).expect("encode RCZKURPS params artifact");
    assert!(artifact.len() > 64);
    assert_eq!(&artifact[..8], b"RCZKURPS");
    let validated = registry::validate_params_artifact(&artifact).expect("validate artifact");
    assert_eq!(validated.as_slice(), expected_digest);
    let loaded = registry::load_params_artifact(&artifact, expected_digest).expect("load pinned");
    assert_eq!(loaded.as_slice(), expected_digest);

    let mut wrong_expected = expected_digest.to_vec();
    wrong_expected[0] ^= 1;
    assert_eq!(
        registry::load_params_artifact(&artifact, &wrong_expected),
        Err(ZakuraError::InvalidParameter)
    );

    let mut tampered = artifact;
    let last = tampered.len() - 1;
    tampered[last] ^= 1;
    assert_eq!(
        registry::validate_params_artifact(&tampered),
        Err(ZakuraError::InvalidCircuitData)
    );
    assert_eq!(
        registry::load_params_artifact(&tampered, expected_digest),
        Err(ZakuraError::InvalidCircuitData)
    );
    let truncated = &tampered[..tampered.len() - 1];
    assert_eq!(
        registry::validate_params_artifact(truncated),
        Err(ZakuraError::InvalidCircuitData)
    );
}

#[test]
fn fixtures_verify_and_pin_digests() {
    let dir = fixture_dir();

    // Single v1 fixture (unchanged).
    {
        let instances = std::fs::read(dir.join("single_v1.instances")).unwrap();
        let proof = std::fs::read(dir.join("single_v1.proof")).unwrap();
        let vk_text = std::fs::read_to_string(dir.join("single_v1.vk_digest")).unwrap();
        let params_text = std::fs::read_to_string(dir.join("single_v1.params_digest")).unwrap();
        let parsed_instances = parse_instances(&instances).unwrap();
        assert_eq!(parsed_instances.header.circuit_id, 0x2_1001);
        assert_eq!(parsed_instances.header.circuit_version, 1);
        assert_eq!(parsed_instances.header.k, 8);
        assert_eq!(parsed_instances.columns, vec![vec![Fp::from(42)]]);
        let parsed_proof = parse_proof(&proof).unwrap();
        assert_eq!(parsed_proof.header.circuit_id, 0x2_1001);
        assert_eq!(parsed_proof.header.circuit_version, 1);
        assert_eq!(parsed_proof.header.k, 8);

        let vk_digest = decode_hex(&digest_text_hex(&vk_text));
        let params_digest = decode_hex(&digest_text_hex(&params_text));
        let handle = prepare_external::<SingleInstanceCircuit>(8).expect("prepare single");
        assert!(registry::verify(handle, &proof, &instances).expect("verify single fixture"));
        assert!(
            registry::verify_pinned(handle, &vk_digest, &proof, &instances)
                .expect("verify pinned single fixture")
        );
        let actual_vk_digest = registry::digest_for_handle(handle, DigestKind::VerifyingKey).unwrap();
        let actual_params_digest = registry::digest_for_handle(handle, DigestKind::Params).unwrap();
        assert_eq!(&actual_vk_digest[..], vk_digest.as_slice());
        assert_eq!(&actual_params_digest[..], params_digest.as_slice());
        assert_eq!(vk_text, format!("{}\n", hex_lower(&actual_vk_digest)));
        assert_eq!(
            params_text,
            format!("{}\n", hex_lower(&actual_params_digest))
        );
        assert_params_artifact_pins(8, &params_digest);
        registry::release(handle).unwrap();
    }

    // Current multi v2 fixture.
    {
        let instances = std::fs::read(dir.join("multi_v2.instances")).unwrap();
        let proof = std::fs::read(dir.join("multi_v2.proof")).unwrap();
        let vk_text = std::fs::read_to_string(dir.join("multi_v2.vk_digest")).unwrap();
        let params_text = std::fs::read_to_string(dir.join("multi_v2.params_digest")).unwrap();
        let parsed_instances = parse_instances(&instances).unwrap();
        assert_eq!(parsed_instances.header.circuit_id, 0x2_1002);
        assert_eq!(parsed_instances.header.circuit_version, 2);
        assert_eq!(parsed_instances.header.k, 10);
        assert_eq!(
            parsed_instances.columns,
            vec![
                vec![Fp::from(1), Fp::from(2)],
                vec![Fp::from(2), Fp::from(4)],
            ]
        );
        let parsed_proof = parse_proof(&proof).unwrap();
        assert_eq!(parsed_proof.header.circuit_id, 0x2_1002);
        assert_eq!(parsed_proof.header.circuit_version, 2);
        assert_eq!(parsed_proof.header.k, 10);

        let vk_digest = decode_hex(&digest_text_hex(&vk_text));
        let params_digest = decode_hex(&digest_text_hex(&params_text));
        let handle = prepare_external::<MultiInstanceCircuit>(10).expect("prepare multi");
        assert!(registry::verify(handle, &proof, &instances).expect("verify multi fixture"));
        assert!(
            registry::verify_pinned(handle, &vk_digest, &proof, &instances)
                .expect("verify pinned multi fixture")
        );
        let actual_vk_digest = registry::digest_for_handle(handle, DigestKind::VerifyingKey).unwrap();
        let actual_params_digest = registry::digest_for_handle(handle, DigestKind::Params).unwrap();
        assert_eq!(&actual_vk_digest[..], vk_digest.as_slice());
        assert_eq!(&actual_params_digest[..], params_digest.as_slice());
        assert_eq!(vk_text, format!("{}\n", hex_lower(&actual_vk_digest)));
        assert_eq!(
            params_text,
            format!("{}\n", hex_lower(&actual_params_digest))
        );
        assert_params_artifact_pins(10, &params_digest);
        registry::release(handle).unwrap();
    }
}

#[test]
fn historical_multi_v1_and_old_version_headers_rejected_by_v2() {
    let dir = fixture_dir();
    let old_proof = std::fs::read(dir.join("history/multi_v1.proof")).unwrap();
    let old_instances = std::fs::read(dir.join("history/multi_v1.instances")).unwrap();
    let old_vk_text = std::fs::read_to_string(dir.join("history/multi_v1.vk_digest")).unwrap();
    let old_vk_digest = decode_hex(&digest_text_hex(&old_vk_text));
    let new_proof = std::fs::read(dir.join("multi_v2.proof")).unwrap();
    let new_instances = std::fs::read(dir.join("multi_v2.instances")).unwrap();

    let handle = prepare_external::<MultiInstanceCircuit>(10).expect("prepare multi v2");

    // Historical v1 artifacts parse as generic envelopes but fail the current
    // version-2 handle binding.
    assert_eq!(parse_proof(&old_proof).unwrap().header.circuit_version, 1);
    assert_eq!(
        parse_instances(&old_instances).unwrap().header.circuit_version,
        1
    );
    assert_eq!(
        registry::verify(handle, &old_proof, &new_instances),
        Err(ZakuraError::VersionMismatch)
    );
    assert_eq!(
        registry::verify(handle, &new_proof, &old_instances),
        Err(ZakuraError::VersionMismatch)
    );
    assert_eq!(
        registry::verify(handle, &old_proof, &old_instances),
        Err(ZakuraError::VersionMismatch)
    );
    assert_eq!(
        registry::verify_pinned(handle, &old_vk_digest, &new_proof, &new_instances),
        Err(ZakuraError::VerifyingKeyMismatch)
    );

    // The new v2 fixture with its header version mutated to 1 is rejected as
    // a version mismatch (proof and instances independently).
    const CIRCUIT_VERSION_OFFSET: usize = 20;
    let mut old_version_proof = new_proof.clone();
    old_version_proof[CIRCUIT_VERSION_OFFSET..CIRCUIT_VERSION_OFFSET + 4]
        .copy_from_slice(&1u32.to_be_bytes());
    assert_eq!(
        parse_proof(&old_version_proof).unwrap().header.circuit_version,
        1
    );
    assert_eq!(
        registry::verify(handle, &old_version_proof, &new_instances),
        Err(ZakuraError::VersionMismatch)
    );
    let mut old_version_instances = new_instances.clone();
    old_version_instances[CIRCUIT_VERSION_OFFSET..CIRCUIT_VERSION_OFFSET + 4]
        .copy_from_slice(&1u32.to_be_bytes());
    assert_eq!(
        parse_instances(&old_version_instances)
            .unwrap()
            .header
            .circuit_version,
        1
    );
    assert_eq!(
        registry::verify(handle, &new_proof, &old_version_instances),
        Err(ZakuraError::VersionMismatch)
    );
    // Version 0 wire headers are never accepted by any external profile.
    let mut zero_version_proof = new_proof.clone();
    zero_version_proof[CIRCUIT_VERSION_OFFSET..CIRCUIT_VERSION_OFFSET + 4]
        .copy_from_slice(&0u32.to_be_bytes());
    assert_eq!(
        registry::verify(handle, &zero_version_proof, &new_instances),
        Err(ZakuraError::VersionMismatch)
    );

    // Sanity: current v2 fixture still verifies.
    assert!(registry::verify(handle, &new_proof, &new_instances).unwrap());
    registry::release(handle).unwrap();
}

struct LegacyFixture {
    params: Vec<u8>,
    vk: Vec<u8>,
    proof: Vec<u8>,
    instances: Vec<u8>,
}

fn parse_legacy_fixture(text: &str) -> LegacyFixture {
    let mut params = None;
    let mut vk = None;
    let mut proof = None;
    let mut instances = None;
    for line in text.lines() {
        let Some((key, value)) = line.split_once('=') else {
            continue;
        };
        match key {
            "PARAMS" => params = Some(decode_hex(value)),
            "VK" => vk = Some(decode_hex(value)),
            "PROOF" => proof = Some(decode_hex(value)),
            "INSTANCES" => instances = Some(decode_hex(value)),
            _ => {}
        }
    }
    LegacyFixture {
        params: params.expect("PARAMS"),
        vk: vk.expect("VK"),
        proof: proof.expect("PROOF"),
        instances: instances.expect("INSTANCES"),
    }
}

#[test]
fn legacy_kzg_bn254_fixtures_are_rejected_by_new_profile() {
    assert_eq!(PROOF_MAGIC, b"RCZKURPF");
    assert_eq!(INSTANCES_MAGIC, b"RCZKURIN");

    let dir = fixture_dir();
    let new_proof = std::fs::read(dir.join("single_v1.proof")).unwrap();
    let new_instances = std::fs::read(dir.join("single_v1.instances")).unwrap();
    assert_eq!(&new_proof[..8], PROOF_MAGIC);
    assert_eq!(&new_instances[..8], INSTANCES_MAGIC);

    let handle = prepare_external::<SingleInstanceCircuit>(8).expect("prepare single");

    for (label, text) in [("single", LEGACY_SINGLE_HEX), ("multi", LEGACY_MULTI_HEX)] {
        let legacy = parse_legacy_fixture(text);
        assert!(
            legacy.params.starts_with(b"RCH2P1\0\0"),
            "{label}: legacy PARAMS magic"
        );
        assert!(
            legacy.vk.starts_with(b"RCH2V1\0\0"),
            "{label}: legacy VK magic"
        );
        assert!(
            legacy.instances.starts_with(b"RCH2I1\0\0"),
            "{label}: legacy INSTANCES magic"
        );
        assert!(!legacy.proof.starts_with(PROOF_MAGIC));
        assert!(!legacy.instances.starts_with(INSTANCES_MAGIC));

        // Legacy proof/instances/params/VK bytes are not parsed as new profile
        // artifacts (no conversion, reduction, or reinterpretation).
        assert_eq!(
            parse_proof(&legacy.proof),
            Err(ZakuraError::InvalidProofFormat),
            "{label}: legacy proof must not parse as RCZKURPF"
        );
        assert_eq!(
            parse_instances(&legacy.instances),
            Err(ZakuraError::InvalidPublicInputCount),
            "{label}: legacy instances must not parse as RCZKURIN"
        );
        assert_eq!(
            registry::validate_proof(&legacy.proof),
            Err(ZakuraError::InvalidProofFormat)
        );
        assert_eq!(
            registry::validate_instances(&legacy.instances),
            Err(ZakuraError::InvalidPublicInputCount)
        );
        assert_eq!(
            registry::validate_params_artifact(&legacy.params),
            Err(ZakuraError::InvalidCircuitData),
            "{label}: legacy KZG params must not parse as RCZKURPS"
        );
        assert_eq!(
            registry::validate_params_artifact(&legacy.vk),
            Err(ZakuraError::InvalidCircuitData),
            "{label}: legacy data-only VK must not parse as params artifact"
        );
        let expected_digest = canonical_params_digest(8).unwrap();
        assert_eq!(
            registry::load_params_artifact(&legacy.params, &expected_digest),
            Err(ZakuraError::InvalidCircuitData)
        );

        // Neither old proof nor old instances are accepted by a prepared new
        // profile handle, alone or mixed with new bytes.
        assert_eq!(
            registry::verify(handle, &legacy.proof, &new_instances),
            Err(ZakuraError::InvalidProofFormat)
        );
        assert_eq!(
            registry::verify(handle, &new_proof, &legacy.instances),
            Err(ZakuraError::InvalidPublicInputCount)
        );
        assert!(matches!(
            registry::verify(handle, &legacy.proof, &legacy.instances),
            Err(ZakuraError::InvalidProofFormat) | Err(ZakuraError::InvalidPublicInputCount)
        ));
        // Legacy VK bytes cannot be used as a pinned digest.
        assert_eq!(
            registry::validate_vk_pinned(handle, &legacy.vk),
            Err(ZakuraError::VerifyingKeyMismatch)
        );
        assert_eq!(
            registry::verify_pinned(handle, &legacy.vk, &new_proof, &new_instances),
            Err(ZakuraError::VerifyingKeyMismatch)
        );
    }

    // The new proof fixture itself is honest for the new profile.
    assert!(registry::verify(handle, &new_proof, &new_instances).unwrap());

    registry::release(handle).unwrap();
}
