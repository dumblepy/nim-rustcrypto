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

fn main() {
    let manifest_dir = PathBuf::from(env::var_os("CARGO_MANIFEST_DIR").expect("CARGO_MANIFEST_DIR"));
    let source_digest: [u8; 32] = hash_sources(&manifest_dir.join("src"));
    println!("cargo:rerun-if-changed=Cargo.lock");
    println!("cargo:rerun-if-changed=Cargo.toml");
    let dependency_digest: [u8; 32] = Sha256::digest(
        fs::read(manifest_dir.join("Cargo.lock")).expect("read pinned dependency lock"),
    )
    .into();

    let generated = format!(
        "const SOURCE_DIGEST: [u8; 32] = {source_digest:?};\n\
         const DEPENDENCY_DIGEST: [u8; 32] = {dependency_digest:?};\n"
    );
    let out = PathBuf::from(env::var_os("OUT_DIR").expect("Cargo OUT_DIR"));
    fs::write(out.join("manifest_inputs.rs"), generated).expect("write manifest digests");
}
