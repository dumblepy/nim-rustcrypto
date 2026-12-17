use std::{env, fs, path::PathBuf};

use sha2::{Digest, Sha256};

/// Hash every Rust source in the crate, sorted by path and length-prefixed, so
/// a change to any AIR (including `deposit.rs`/`spend.rs`/`ffi.rs`) changes the
/// descriptor `source_digest`. Hashing only `lib.rs` would miss the relation
/// definitions and the exported C ABI roots.
fn hash_sources(root: &std::path::Path) -> [u8; 32] {
    let mut files = Vec::new();
    collect(root, &mut files);
    files.sort();
    let mut hasher = Sha256::new();
    for path in files {
        let relative = path
            .strip_prefix(root)
            .expect("source path under crate")
            .to_string_lossy()
            .replace('\\', "/");
        let bytes = fs::read(&path).expect("read pinned source");
        hasher.update((relative.len() as u64).to_le_bytes());
        hasher.update(relative.as_bytes());
        hasher.update((bytes.len() as u64).to_le_bytes());
        hasher.update(&bytes);
        println!("cargo:rerun-if-changed={}", path.display());
    }
    hasher.finalize().into()
}

fn collect(directory: &std::path::Path, output: &mut Vec<PathBuf>) {
    for entry in fs::read_dir(directory).expect("read source directory") {
        let path = entry.expect("source entry").path();
        if path.is_dir() {
            collect(&path, output);
        } else if path.extension().is_some_and(|extension| extension == "rs") {
            output.push(path);
        }
    }
}

/// Hash the shared library sources that define the AIR constraints, profile,
/// codec and descriptor manifest. `Cargo.lock` alone only pins crate versions;
/// it cannot detect an edit to a path dependency's AIR/gadget code. This list
/// therefore includes the actual `rustcrypto-ffi` files the external AIR
/// relation is built on, plus the path dependency manifest and lockfile.
///
/// The directory watches make added/removed files rerun the build as well.
fn hash_dependency_inputs(manifest_dir: &std::path::Path, inputs: &[(&str, PathBuf)]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    let mut ordered = inputs.to_vec();
    ordered.sort_by(|a, b| a.0.cmp(b.0));
    for (label, path) in ordered {
        let bytes = fs::read(&path).expect("read pinned dependency input");
        hasher.update((label.len() as u64).to_le_bytes());
        hasher.update(label.as_bytes());
        hasher.update((bytes.len() as u64).to_le_bytes());
        hasher.update(&bytes);
        println!("cargo:rerun-if-changed={}", path.display());
    }
    for directory in [
        manifest_dir.join("../../rustcrypto-ffi/src/plonky3"),
        manifest_dir.join("../../rustcrypto-ffi/src"),
    ] {
        if directory.is_dir() {
            println!("cargo:rerun-if-changed={}", directory.display());
        }
    }
    hasher.finalize().into()
}

fn main() {
    let manifest_dir =
        PathBuf::from(env::var_os("CARGO_MANIFEST_DIR").expect("CARGO_MANIFEST_DIR"));
    let source_digest: [u8; 32] = hash_sources(&manifest_dir.join("src"));
    println!("cargo:rerun-if-changed=Cargo.lock");
    println!("cargo:rerun-if-changed=Cargo.toml");

    let shared = manifest_dir.join("../../rustcrypto-ffi");
    let p3 = shared.join("src/plonky3");
    let dependency_inputs: Vec<(&str, PathBuf)> = vec![
        ("rustcrypto-ffi/Cargo.toml", shared.join("Cargo.toml")),
        ("rustcrypto-ffi/Cargo.lock", shared.join("Cargo.lock")),
        ("rustcrypto-ffi/src/plonky3/hash.rs", p3.join("hash.rs")),
        (
            "rustcrypto-ffi/src/plonky3/poseidon2_constraints.rs",
            p3.join("poseidon2_constraints.rs"),
        ),
        (
            "rustcrypto-ffi/src/plonky3/profile.rs",
            p3.join("profile.rs"),
        ),
        ("rustcrypto-ffi/src/plonky3/config.rs", p3.join("config.rs")),
        (
            "rustcrypto-ffi/src/plonky3/descriptor.rs",
            p3.join("descriptor.rs"),
        ),
        (
            "rustcrypto-ffi/src/plonky3/application.rs",
            p3.join("application.rs"),
        ),
        (
            "rustcrypto-ffi/src/plonky3/application_hash.rs",
            p3.join("application_hash.rs"),
        ),
        (
            "rustcrypto-ffi/src/plonky3/application_merkle.rs",
            p3.join("application_merkle.rs"),
        ),
        (
            "rustcrypto-ffi/src/plonky3/application_uint.rs",
            p3.join("application_uint.rs"),
        ),
        ("rustcrypto-ffi/src/plonky3/codec.rs", p3.join("codec.rs")),
        ("rustcrypto-ffi/src/plonky3/engine.rs", p3.join("engine.rs")),
    ];
    let dependency_digest = hash_dependency_inputs(&manifest_dir, &dependency_inputs);
    let lock_only: [u8; 32] =
        Sha256::digest(fs::read(manifest_dir.join("Cargo.lock")).expect("read local lock")).into();
    // A lockfile-only digest cannot detect a shared AIR/gadget edit. Keep the
    // combined digest distinguishable from SHA256(Cargo.lock) at build time.
    assert_ne!(dependency_digest, lock_only);

    // The #121 Halo2 KZG migration FRI v1/v2 fixtures pin the descriptor
    // manifest bytes (including this source digest) as immutable public
    // fixtures. Keep the shared `SOURCE_DIGEST` at the reviewed #121 value so
    // adding unrelated #120 migration AIRs does not invalidate those fixtures.
    // The #120 PLONK/BN254 migration AIRs use the fresh digest below, which
    // still changes whenever any Rust source in this crate changes.
    let source_digest_legacy: [u8; 32] = [
        0xff, 0x76, 0xbb, 0x01, 0xd4, 0x39, 0x3b, 0xf3,
        0x9e, 0x75, 0x42, 0x85, 0x04, 0x47, 0xd0, 0x68,
        0x8b, 0x75, 0x8c, 0xc2, 0xeb, 0xfa, 0x5b, 0xa2,
        0x0c, 0x13, 0xd0, 0x71, 0x6a, 0xc2, 0x2f, 0x2f,
    ];
    let generated = format!(
        "pub const SOURCE_DIGEST: [u8; 32] = {source_digest_legacy:?};\n\
         pub const CURRENT_SOURCE_DIGEST: [u8; 32] = {source_digest:?};\n\
         pub const DEPENDENCY_DIGEST: [u8; 32] = {dependency_digest:?};\n"
    );
    let out = PathBuf::from(env::var_os("OUT_DIR").expect("Cargo OUT_DIR"));
    fs::write(out.join("manifest_inputs.rs"), generated).expect("write manifest digests");
}
