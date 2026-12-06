//! Guards the descriptor provenance and application profile identity contract.
//!
//! `DEPENDENCY_DIGEST` must cover the shared `rustcrypto-ffi` AIR/gadget
//! sources, not only the dependency lockfile. Otherwise editing a path
//! dependency's AIR code would leave every descriptor digest unchanged.
//!
//! The profile identity is imported from `rustcrypto-ffi`; the external crate
//! must not duplicate it. Retired identities must fail structural validation
//! before any body decoding, and the release/dependency resolution must use the
//! same source version.

use std::fs;
use std::path::Path;

use sha2::{Digest, Sha256};

use plonky3_external_air::{DEPENDENCY_DIGEST, SOURCE_DIGEST, Square, ffi};
use rust_crypto_ffi::plonky3::{
    application,
    config::Val,
    descriptor::{APPLICATION_HEADER_BYTES, APPLICATION_PROFILE_ID, APPLICATION_PROFILE_REVISION},
};

/// Current application profile r1: the only accepted application identity.
const CURRENT_PROFILE_ID: u32 = 0x5033_0003;
const CURRENT_PROFILE_REVISION: u32 = 1;

/// (profile id, profile revision) pairs that were retired by the r1 cutover.
const RETIRED_PROFILES: [(u32, u32); 3] = [(0x5033_0002, 1), (0x5033_0002, 2), (0x5033_0003, 3)];

// Canonical 62-byte public/proof envelope header offsets: magic 0..8, envelope
// version 8..10, profile id 10..14, profile revision 14..18, AIR id 18..22,
// AIR revision 22..26, descriptor digest 26..58, body length 58..62.
const PROFILE_ID_RANGE: std::ops::Range<usize> = 10..14;
const PROFILE_REVISION_RANGE: std::ops::Range<usize> = 14..18;
const AIR_ID_RANGE: std::ops::Range<usize> = 18..22;
const AIR_REVISION_RANGE: std::ops::Range<usize> = 22..26;

#[test]
fn dependency_digest_is_not_a_lockfile_only_hash() {
    let manifest = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
    let lock = std::fs::read(manifest.join("Cargo.lock")).expect("read local lock");
    let lock_only: [u8; 32] = Sha256::digest(lock).into();
    assert_ne!(DEPENDENCY_DIGEST, [0u8; 32]);
    assert_ne!(
        DEPENDENCY_DIGEST, lock_only,
        "dependency digest must include shared AIR sources"
    );
    assert_ne!(
        SOURCE_DIGEST, DEPENDENCY_DIGEST,
        "relation sources and shared dependencies must be distinct"
    );
}

#[test]
fn shared_air_sources_are_present_and_hashed() {
    let manifest = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
    for relative in [
        "hash.rs",
        "poseidon2_constraints.rs",
        "profile.rs",
        "descriptor.rs",
        "application_hash.rs",
        "application_merkle.rs",
        "application_uint.rs",
        "codec.rs",
        "engine.rs",
    ] {
        let path = manifest
            .join("../../rustcrypto-ffi/src/plonky3")
            .join(relative);
        assert!(
            path.is_file(),
            "missing shared AIR source {}",
            path.display()
        );
    }
}

#[test]
fn profile_identity_is_the_current_application_r1() {
    // Imported constants are the source of truth; do not duplicate values in
    // the consumer implementation itself.
    assert_eq!(APPLICATION_PROFILE_ID, CURRENT_PROFILE_ID);
    assert_eq!(APPLICATION_PROFILE_REVISION, CURRENT_PROFILE_REVISION);
    assert_eq!(APPLICATION_HEADER_BYTES, 62);

    // The C ABI introspection used by Nim must report the same identity.
    assert_eq!(ffi::rustcrypto_plonky3_app_profile_id(), CURRENT_PROFILE_ID);
    assert_eq!(
        ffi::rustcrypto_plonky3_app_profile_revision(),
        CURRENT_PROFILE_REVISION
    );
    assert_eq!(
        ffi::rustcrypto_plonky3_app_header_len(),
        APPLICATION_HEADER_BYTES
    );
}

#[test]
fn retired_profile_identities_are_rejected_structurally() {
    // Square is an external AIR with a small public body, so this needs no
    // proof and also runs in verify-only builds.
    let valid = application::encode_public_values::<Square>(&[Val::new(49)])
        .expect("valid public envelope");
    assert_eq!(&valid[PROFILE_ID_RANGE], &CURRENT_PROFILE_ID.to_le_bytes());
    assert_eq!(
        &valid[PROFILE_REVISION_RANGE],
        &CURRENT_PROFILE_REVISION.to_le_bytes()
    );
    application::validate_public::<Square>(&valid).expect("baseline envelope is valid");

    let mut rejected = 0usize;
    for (profile_id, profile_revision) in RETIRED_PROFILES {
        // Mutate only the profile id, leaving revision (and the rest) untouched.
        let mut id_only = valid.clone();
        id_only[PROFILE_ID_RANGE].copy_from_slice(&profile_id.to_le_bytes());
        if id_only != valid {
            assert_eq!(&id_only[AIR_ID_RANGE], &valid[AIR_ID_RANGE]);
            assert_eq!(&id_only[AIR_REVISION_RANGE], &valid[AIR_REVISION_RANGE]);
            assert!(
                application::validate_public::<Square>(&id_only).is_err(),
                "retired profile id {profile_id:#010x} was accepted"
            );
            rejected += 1;
        }

        // Mutate only the profile revision, leaving the id (and the rest)
        // untouched. Revision 1 of the current id is the valid pair, so it
        // must not be reported as a rejected mutation.
        let mut revision_only = valid.clone();
        revision_only[PROFILE_REVISION_RANGE].copy_from_slice(&profile_revision.to_le_bytes());
        if revision_only != valid {
            assert_eq!(&revision_only[PROFILE_ID_RANGE], &valid[PROFILE_ID_RANGE]);
            assert_eq!(&revision_only[AIR_ID_RANGE], &valid[AIR_ID_RANGE]);
            assert_eq!(
                &revision_only[AIR_REVISION_RANGE],
                &valid[AIR_REVISION_RANGE]
            );
            assert!(
                application::validate_public::<Square>(&revision_only).is_err(),
                "retired profile revision {profile_revision} was accepted"
            );
            rejected += 1;
        }
    }

    // (id 0x50330002, revision 1/2) plus (id 0x50330003, revision 3): four
    // meaningful single-field mutations once no-ops are excluded.
    assert_eq!(rejected, 4, "retired identities must all be exercised");
}

#[test]
fn example_and_library_resolve_the_same_release_version() {
    let example = Path::new(env!("CARGO_MANIFEST_DIR"));
    let example_manifest =
        fs::read_to_string(example.join("Cargo.toml")).expect("read example manifest");
    let library_manifest = fs::read_to_string(example.join("../../rustcrypto-ffi/Cargo.toml"))
        .expect("read library manifest");

    let dependency = example_manifest
        .lines()
        .find(|line| line.trim_start().starts_with("rustcrypto-ffi ="))
        .expect("rustcrypto-ffi dependency in example manifest");
    assert!(
        dependency.contains("path = \"../../rustcrypto-ffi\""),
        "local tests must use the same source as the release: {dependency}"
    );
    assert!(
        dependency.contains("default-features = false"),
        "consumer must opt in to features explicitly: {dependency}"
    );
    assert!(
        dependency.contains("features = [\"plonky3\"]"),
        "example must select the plonky3 feature: {dependency}"
    );

    let dependency_version = quoted_version(dependency);
    let library_version = package_version(&library_manifest);
    assert_eq!(
        dependency_version, ">=0.3.0",
        "example dependency must declare the minimum supported release"
    );
    assert!(
        version_at_least(&library_version, "0.3.0"),
        "library version {library_version} must satisfy the example's >=0.3.0 requirement"
    );
}

#[test]
fn committed_locks_pin_the_release_version() {
    let example = Path::new(env!("CARGO_MANIFEST_DIR"));
    let library_manifest = fs::read_to_string(example.join("../../rustcrypto-ffi/Cargo.toml"))
        .expect("read library manifest");
    let library_version = package_version(&library_manifest);
    for (manifest, lock) in [
        (example.join("Cargo.toml"), example.join("Cargo.lock")),
        (
            example.join("../plonky3-external-air-wasm/Cargo.toml"),
            example.join("../plonky3-external-air-wasm/Cargo.lock"),
        ),
    ] {
        let manifest = fs::read_to_string(&manifest).expect("read manifest");
        let lock = fs::read_to_string(&lock).expect("read committed lock");
        let dependency = manifest
            .lines()
            .find(|line| line.trim_start().starts_with("rustcrypto-ffi ="))
            .expect("rustcrypto-ffi dependency in manifest");
        assert_eq!(quoted_version(dependency), ">=0.3.0");
        assert_eq!(
            locked_package_version(&lock, "rustcrypto-ffi").as_deref(),
            Some(library_version.as_str()),
            "committed Cargo.lock must pin the local rustcrypto-ffi version"
        );
    }
}

/// Whether `actual` satisfies a `>=minimum` release requirement.
fn version_at_least(actual: &str, minimum: &str) -> bool {
    fn components(version: &str) -> Vec<u64> {
        version
            .split(['.', '-', '+'])
            .take(3)
            .map(|part| part.parse().unwrap_or(0))
            .collect()
    }
    components(actual) >= components(minimum)
}

/// First quoted value on a `version = "..."` line (works for inline tables).
fn quoted_version(line: &str) -> String {
    let version_at = line.find("version").expect("version key");
    let rest = &line[version_at..];
    let open = rest.find('"').expect("opening quote");
    let rest = &rest[open + 1..];
    let close = rest.find('"').expect("closing quote");
    rest[..close].to_owned()
}

/// Package version from the `[package]` section, not a dependency version.
fn package_version(manifest: &str) -> String {
    let package = manifest.split("[package]").nth(1).expect("package section");
    let line = package
        .lines()
        .find(|line| line.trim_start().starts_with("version = "))
        .expect("package version");
    quoted_version(line)
}

/// Version of a named package in a Cargo.lock.
fn locked_package_version(lock: &str, name: &str) -> Option<String> {
    let needle = format!("name = \"{name}\"");
    let mut in_package = false;
    for line in lock.lines() {
        let line = line.trim();
        if line == needle {
            in_package = true;
        } else if in_package && line.starts_with("version = ") {
            return Some(quoted_version(line));
        }
    }
    None
}
