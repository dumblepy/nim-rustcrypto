# Build、FFI、archive maintenance

Build and distribution contracts are defined by [project rules](../../.agent/rules/project.mdc) and [ADR-0097](../adr/ADR-0097-per-algorithm-ffi-archives.md). This page records their current implementation points and maintenance checks; API signatures are specified in the public headers and [low-level FFI guide](../ffi-low-level.md).

## Archive production and identity

- Run Cargo from `/application/rustcrypto-ffi`; run Nim/Nimble from `/application`.
- `tools/archives.json` is the source of algorithm IDs, Rust root files, forbidden symbol prefixes, optional status, and system link flags. `tools/build_archives.py` splits the single Cargo staging staticlib by object/symbol provenance into `librust_crypto_ffi_<id>.a` and `librust_crypto_ffi_common.a`. The staging `librust_crypto_ffi.a` is never distributed or linked by consumers.
- Each C ABI root must have exactly one archive owner. Split validation rejects missing/duplicate roots, duplicate object ownership, unexpected symbol prefixes, empty archives, a missing manifest, and the aggregate archive.
- `manifest.json` schema/target/profile, source revision, Cargo.lock, toolchain, features/policy, archive names, link order, and SHA-256 checksums form the artifact identity. Reuse only after validating the bundle and its identity; serialize shared archive builds with the CI lock contract.
- Standard profiles exclude BN254 backend archives. The independent `bn254` profile contains only standalone field codec and G1/G2 validation archives. Retired proof/hash backend IDs have no fallback.

## Nim link resolution

Each `ffi/<id>.nim` registers its archive through `linkRustCryptoArchive("<id>")`; `ffi/link.nim` resolves the manifest and supplies dependency-first link flags. Consumers must not specify archive paths or `--passL`. A missing or malformed manifest, target/profile mismatch, absent archive, checksum mismatch, stale identity, retired aggregate archive, or unresolved root is a migration/build error. Section garbage collection remains enabled (`--gc-sections` for ELF/Wasm and `-dead_strip` for macOS); do not use `--whole-archive` or duplicate-definition allowances as a default.

## FFI ownership and failure boundary

Rust exports fixed `extern "C"` roots using C ABI pointers, lengths, integers, and fixed buffers. Nim owns input and output buffers; Rust borrows inputs and writes outputs. No Rust-owned allocation crosses the boundary without an explicit paired release API. Invalid lengths/pointers return integer error codes, and panic must not unwind across FFI. Secret-copy cleanup guarantees cover only the Rust copies explicitly zeroized by implementation; caller, GC, allocator, OS, crash dump, and side-channel guarantees are not implied.

## Source of implementation detail

- Archive ownership and manifest validation: [`build_archives.py`](../../rustcrypto-ffi/tools/build_archives.py), [`archives.json`](../../rustcrypto-ffi/tools/archives.json), and `ci/build_test_archives.sh`.
- Release bundle staging and consumer validation: [`release-artifacts.md`](../release-artifacts.md).
- FFI contract and public C declarations: [`ffi-low-level.md`](../ffi-low-level.md) and the algorithm-specific headers.
- Native/WASI/Bare test gates and archive identity checks: [`testing.md`](testing.md) and [`capabilities.md`](capabilities.md).
