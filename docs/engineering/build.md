# Build、FFI、archive maintenance

Build and distribution contracts are defined by [project rules](../../.agent/rules/project.mdc) and [ADR-0097](../adr/ADR-0097-per-algorithm-ffi-archives.md). This page records their current implementation points and maintenance checks; API signatures are specified in the public headers and [low-level FFI guide](../ffi-low-level.md).

## Archive production and identity

- Run Cargo from `/application/rustcrypto-ffi`; run Nim/Nimble from `/application`.
- `tools/archives.json` is the source of algorithm IDs, Rust root files, forbidden symbol prefixes, optional status, and system link flags. `tools/build_archives.py` splits the single Cargo staging staticlib by object/symbol provenance into `librust_crypto_ffi_<id>.a` and `librust_crypto_ffi_common.a`. The staging `librust_crypto_ffi.a` is never distributed or linked by consumers.
- Each C ABI root must have exactly one archive owner. Split validation rejects missing/duplicate roots, duplicate object ownership, unexpected symbol prefixes, empty archives, a missing manifest, and the aggregate archive.
- `manifest.json` schema/target/profile, source revision, Cargo.lock, toolchain, features/policy, archive names, link order, and SHA-256 checksums form the artifact identity. Reuse only after validating the bundle and its identity; serialize shared archive builds with the CI lock contract.
- Standard profiles exclude BN254 backend archives. The independent `bn254` profile contains only standalone field codec and G1/G2 validation archives. Retired proof/hash backend IDs have no fallback.

## Release build and publish

`.github/workflows/release.yml` pins the tag/dispatch source to a commit contained in
`main`, then runs four independent target jobs in parallel. Each job uses
`ci/build_release_assets.sh --target ... --version ... --commit ... --output ...`;
the driver builds each allowed product once with locked Cargo inputs, splits the
staging staticlib through `tools/build_archives.py`, validates the product identity,
and stages its tarball and checksum. Product output and identity paths are isolated
under `dist/products/<product>/<target>/<profile>` and
`dist/.build-identity/products/<product>/<target>/<profile>.json`.

The build jobs do not run Nim, Wasmer, test drivers, or vendor sync. They upload the
same verified tar/checksum bytes and private identity records that the publish job
receives. `ci/collect_release_assets.py` rejects missing/extra target products,
identity or digest mismatches, malformed tar entries, and incomplete asset sets
before the single publish job creates a release. The publish job does not rebuild or
repackage archives; it creates a draft, checks the uploaded asset-name set, and
publishes only after that check. An existing tag/release is rejected rather than
overwritten; an interrupted draft must be inspected and removed before retrying.

The driver prints per-product `build_split_validate` and `stage_validate` seconds.
GitHub Actions step durations provide artifact upload/download timings. Local
build-only runs on 2026-12-19 used a warm Cargo target cache and measured seconds
(`build/split/validation`, then `stage/validation`):

| Target | standard | lean | Zakura | BN254 |
|---|---:|---:|---:|---:|
| `linux-x86_64` | 24 / 3 | 27 / 2 | 64 / 4 | 14 / 2 |
| `wasm32-unknown-unknown` | 36 / 2 | — | 56 / 2 | 13 / 1 |
| `wasm32-wasip1` | 43 / 1 | — | 52 / 2 | 11 / 1 |

Lean is Linux-only by contract. These are local cached build measurements, not a
clean release benchmark; hosted runner upload/download and end-to-end publication
durations were not measured. A release candidate requires a clean checkout because
prepared identity records from a dirty tree are rejected by the publish collector.

## Nim link resolution

Each `ffi/<id>.nim` registers its archive through `linkRustCryptoArchive("<id>")`; `ffi/link.nim` resolves the manifest and supplies dependency-first link flags. Consumers must not specify archive paths or `--passL`. A missing or malformed manifest, target/profile mismatch, absent archive, checksum mismatch, stale identity, retired aggregate archive, or unresolved root is a migration/build error. Section garbage collection remains enabled (`--gc-sections` for ELF/Wasm and `-dead_strip` for macOS); do not use `--whole-archive` or duplicate-definition allowances as a default.

## FFI ownership and failure boundary

Rust exports fixed `extern "C"` roots using C ABI pointers, lengths, integers, and fixed buffers. Nim owns input and output buffers; Rust borrows inputs and writes outputs. No Rust-owned allocation crosses the boundary without an explicit paired release API. Invalid lengths/pointers return integer error codes, and panic must not unwind across FFI. Secret-copy cleanup guarantees cover only the Rust copies explicitly zeroized by implementation; caller, GC, allocator, OS, crash dump, and side-channel guarantees are not implied.

## Source of implementation detail

- Archive ownership and manifest validation: [`build_archives.py`](../../rustcrypto-ffi/tools/build_archives.py), [`archives.json`](../../rustcrypto-ffi/tools/archives.json), and `ci/build_test_archives.sh`.
- Release bundle staging and consumer validation: [`release-artifacts.md`](../release-artifacts.md).
- FFI contract and public C declarations: [`ffi-low-level.md`](../ffi-low-level.md) and the algorithm-specific headers.
- Native/WASI/Bare test gates and archive identity checks: [`testing.md`](testing.md) and [`capabilities.md`](capabilities.md).
