# Halo2 KZG/BN254 → Pasta IPA migration example (experimental)

**Experimental, unaudited, non-production.** This consumer-owned example
restates the logical statements of the legacy Halo2 KZG/BN254 single and multi
fixtures over Pasta `Fp`/Vesta IPA using compile-time `ApprovedCircuit`
profiles. It is not a production approval, audit, or security/performance
claim, and it is not part of the core `rustcrypto-ffi` archive bundle.

Legacy BN254 `Fr`, SRS, verifying keys, proofs, and `RCH2P1`/`RCH2V1`/`RCH2I1`
bytes are **never converted, reduced, or reinterpreted** as new-profile
artifacts. Old and new proofs/keys/params are mutually rejected.

## Profiles and C ABI roots

| profile | id | k range | witness | public instance columns | fixture proof / instances |
|---|---|---|---|---|---|
| single | `0x2_1001` (`135169`) | `8..=10` | 32 B canonical BE `Fp` (`x=42`) | `[1]` → `[42]` | 1280 B / 68 B |
| multi | `0x2_1002` (`135170`) | `10..=12` | 32 B canonical BE `Fp` (`start=1`) | `[2,2]` → `[[1,2],[2,4]]` | 1920 B / 168 B |

Each profile exports five literal C ABI roots (10 total, consumer-owned):

- `zakura_halo2_kzg_single_{prepare,prove,verify,verify_pinned,instances}`
- `zakura_halo2_kzg_multi_{prepare,prove,verify,verify_pinned,instances}`

`..._prepare(k, handle_out)` returns a process-local `u64` handle; prepared
keys are not serialized. `..._instances(k, values, values_len, out, cap,
out_len)` packs canonical 32-byte big-endian `Fp` values into the `RCZKURIN`
envelope. `..._prove` writes the `RCZKURPF` envelope (fresh proving uses OS
entropy; no deterministic fallback). `..._verify`/`..._verify_pinned` return
`RUSTCRYPTO_OK` (0) for valid proofs, `RUSTCRYPTO_ERR_VERIFICATION_FAILED` (8)
for well-formed but invalid proofs, and negative error statuses for malformed
input, wrong pins (23), wrong k/profile bindings, or stale handles (15/32).
The shared release root is `rustcrypto_zakura_release`. The core archive
bundles contain none of these consumer-owned roots.

## Fixtures and Rust tests

Checked-in public fixtures live under
`tests/fixtures/halo2_kzg_migration/`: `manifest.json`,
`single.{proof,instances,vk_digest,params_digest}`, and
`multi.{proof,instances,vk_digest,params_digest}`. No witness, proving key,
secret, or legacy bytes are stored. Synthetic test witnesses (`x=42`,
`start=1`) are constructed in memory only and never written or logged.

```sh
cd /application/examples/halo2-kzg-migration
cargo test --locked --release -- --test-threads=1
cargo run --locked --release --example export_fixtures -- /tmp/opencode/out
```

## Nim wrappers and same-source Native/WASI consumer

`nim/` contains:

- `halo2_kzg_single.nim`, `halo2_kzg_multi.nim`: raw `importc` bindings plus
  type-first namespaces `Halo2KzgSingle.*` and `Halo2KzgMulti.*`
  (`prepare`, `prove`, `verify`, `verifyPinned`, `encodeInstances`,
  `release`, digest helpers, status-carrying exceptions) and constants.
- `halo2_kzg_migration_link.nim`: compile-time target selection
  (`linux-x86_64`, `wasm32-wasip1`, or verify-only `wasm32-unknown-unknown`)
  with manifest-derived `{.passL.}` only; consumers never pass `--passL`.
- `resolve_halo2_kzg_migration_manifest.py` and the example-local manifests
  `halo2_kzg_migration_manifest.json` (prover Native/WASI) and
  `halo2_kzg_migration_verifyonly_manifest.json` (verify-only Native/WASI/bare).
  The resolver is fail-closed on schema/target/archive/flag errors.
- `consumer.nim`: one source compiled for Native Linux x86_64 and
  wasm32-wasip1/Wasmer. It `staticRead`s the public fixtures/manifest, verifies
  fixture proofs with both `verify` and `verifyPinned`, pins VK/params digests,
  tests wrong public/pin/k, tampered/truncated/trailing/oversized proof and
  instances, profile isolation (status 32), instance shape/count/column-swap/
  order/length/count mutations, non-canonical scalars, release/stale handles,
  and legacy `RCH2*`/raw proof rejection. `--emit DIR` writes only fresh
  public `single-<target>.proof` / `multi-<target>.proof` files (never a
  witness); `--verify-dir DIR` verifies the other target's emitted proofs
  against instances re-derived from public values.

## Bare Wasm verify-only probe

`bare/verifyonly_probe.rs` (`#![no_std]`) references only the 8 verifier-side
roots (single/multi `prepare`, `verify`, `verify_pinned`, `instances`) plus
`rustcrypto_zakura_release`. The `--features verify-only` staticlibs under
`target/verifyonly/` retain the 10 literal ABI roots with 2 `_prove` stubs
(status 27) and contain no forbidden prover/PK/secret-RNG internals. The Bare
final Wasm is linked with `rust-lld` and validated statically with
`ci/wasm/validate_wasm.py` (zero imports, memory export, probe export, 8
non-prove roots, prove stubs GC'd). **Bare Wasm is link-only and is never
executed**; it is not a Browser/Node/ICP execution pass.

## Full gate

```sh
cd /application
WASI_SDK_PATH=/tmp/opencode/wasi-sdk \
WASMER=/tmp/opencode/wasmer-extract/bin/wasmer \
  bash ci/test_halo2_kzg_migration.sh
```

The gate is fail-closed (`set -euo pipefail`): it validates the pinned
toolchain and Rust targets, independently validates the fixture manifest with
Python, checks core Zakura archive isolation, runs the Rust tests, builds and
checks the exact 10-root Native/WASI prover staticlibs, compiles/runs the same
Nim consumer on Native and wasm32-wasip1/Wasmer (including Native↔WASI proof
exchange both directions and emitted-file/no-witness checks), builds/checks
the verify-only staticlibs for all three targets, and performs the Bare final
link validation. Zero checks, skipped checks, timeouts, missing tools/fixtures,
or unexpected symbols fail the gate. Temp files use `/tmp/opencode`.
