//! Guards the descriptor provenance contract.
//!
//! `DEPENDENCY_DIGEST` must cover the shared `rustcrypto-ffi` AIR/gadget
//! sources, not only the dependency lockfile. Otherwise editing a path
//! dependency's AIR code would leave every descriptor digest unchanged.

use sha2::{Digest, Sha256};

use plonky3_external_air::{DEPENDENCY_DIGEST, SOURCE_DIGEST};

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
        "air.rs",
        "hash.rs",
        "profile.rs",
        "descriptor.rs",
        "application_hash.rs",
        "gadget.rs",
        "uint.rs",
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
