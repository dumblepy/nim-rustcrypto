# Per-algorithm archive tooling

`build_archives.py` turns the single Cargo staticlib into the distributed
per-algorithm archive set.

## Contract

| item | value |
| --- | --- |
| Algorithm ids / Rust provenance | `archives.json` |
| Staging staticlib | `<CARGO_TARGET_DIR>/<triple?>/<profile>/librust_crypto_ffi.a` |
| Output | `dist/<target>/<profile>/manifest.json` + `librust_crypto_ffi_<id>.a` + `librust_crypto_ffi_common.a` |
| Manifest schema | `1` |
| Symbol ownership | exactly one archive per `rustcrypto_*` C ABI symbol |

The Rust facade must be built with module-level codegen units:

```toml
[profile.release.package.rustcrypto-ffi]
codegen-units = 1024
```

This keeps unrelated algorithm modules out of the same object file. The tool
verifies the invariant and fails if an object defines roots of two algorithms
(in that case split the Rust module).

## Commands

```sh
# Build + split native
cd rustcrypto-ffi
cargo build --locked --release --lib
python3 tools/build_archives.py --target linux-x86_64
python3 tools/build_archives.py --target linux-x86_64 --verify

# Validate boundaries without writing (fast, uses the staging staticlib)
python3 tools/build_archives.py --target linux-x86_64 --check-only

# wasm (LLVM tools are required because GNU nm cannot inspect wasm objects)
NM=$(command -v llvm-nm) AR=$(command -v llvm-ar) \
  python3 tools/build_archives.py --target wasm32-wasip1

# macOS: Xcode's nm/ar may be older than rustc's LLVM and cannot read the
# staging objects.  Install the matching tools once; the script discovers them
# under the active rustup sysroot automatically.
rustup component add llvm-tools-preview
python3 tools/build_archives.py --target macos-arm64

# Independent BN254 standalone bundle (minimal,bn254)
cargo build --locked --release --lib --no-default-features --features minimal,bn254
# Split against a pruned {bn254, bn254_field, field_profile} config; the
# supported wrapper ci/build_test_archives.sh handles that setup.
bash ../ci/build_test_archives.sh --target linux-x86_64 \
  --no-default-features --features minimal,bn254 \
  --profile-label bn254 --policy bn254
```

Optional algorithms are omitted from the default `full` bundle when their
roots are absent. The independent BN254 surface is a separate opt-in bundle
(`bn254` / `bn254_field` / `field_profile` / `common`) built with Cargo
`--no-default-features --features minimal,bn254`, not part of `full`.
`field_profile` stays non-optional because it is a pure codec present in
every standard bundle. Retired BN254 proof/hash archive IDs are rejected by
the manifest validator and archive split contract.

## Ownership model

1. Every object that defines a `#[no_mangle]` root belongs to the algorithm
   that declares that root.
2. An object without roots belongs to the single algorithm that reaches it, or
   to `common` when several reach it.
3. Objects reached by no algorithm are not distributed.
4. Root symbols owned by an algorithm may be referenced from `common` or from
   shared generic objects; the manifest records the dependency closure and the
   Nim link layer wraps archives in a linker group. Final unused code is
   removed with `--gc-sections` / `-dead_strip`.
5. Archives are deterministic (`ar rcsD`) and written exactly once, so linking
   any combination cannot duplicate an object from this tool.

## Integrity checks

`--verify` rejects:

- a missing/empty archive, checksum or size mismatch,
- an object member present in two archives,
- a duplicate `rustcrypto_*` strong definition,
- a `symbolOwners` / real symbol table mismatch,
- a legacy aggregate `librust_crypto_ffi.a` in the output directory.
