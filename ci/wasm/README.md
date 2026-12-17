# Bare Wasm (S3) link probe

This directory contains the Nim consumer/link probe and static validation
helpers used by `ci/build_wasm.sh`.

## Scope

S3 validates `wasm32-unknown-unknown` **build/link compatibility only**. The
generated `.wasm` is never executed in Browser, Node, Wasmer, PocketIC, or any
other runtime.

## Files

- `probe.nim` — exported Nim entrypoints calling public `sha256`, `ed25519`,
  and `bls` APIs so the manifest resolver emits the per-algorithm archive
  closure and the final module retains live FFI roots.
- `freestanding_include/`, `freestanding_support.c` — minimal freestanding C
  headers and local libc stubs needed to compile/run-link Nim's generated C
  units without importing WASI/libc/JS functions.
- `link_probe.py` — compiles all Nim C units and the support unit for
  `wasm32-unknown-unknown`, validates the Nim link closure against the resolved
  manifest bundle, and links with `rust-lld`/`wasm-ld` using `--no-entry`,
  `--gc-sections`, `--export-memory`, and explicit `--export` flags. It also
  accepts example-local schemaVersion 2 manifests: the IPA single-archive kind
  (`manifestKind: example-local-consumer-staticlib`) and the FRI multi-archive
  kind (`manifestKind: example-local-plonky3-bundle`, `plonky3_app` + `common`
  with explicit `linkOrder`, measured size/SHA-256, target/profile, root
  ownership and forbidden-flag checks). Standard core bundle manifests keep
  their existing validation path.
- `validate_wasm.py` — strict local Wasm parser/validator (no `wasm-tools`
  dependency) checking magic/version, wasm32 architecture, sections,
  imports/exports, required exports/symbols, import allowlist, and forbidden
  prover symbols.
- `import_allowlist.txt` — documented exact `module::name` allowlist. It is
  intentionally empty: the default probe must have zero external imports.
  Unexpected host/WASI/JS imports fail validation.
- `verify_only_forbidden_symbols.txt` — prover-root patterns rejected for
  verify-only profiles both in the manifest and final Wasm.

## Negative simulation

The validator supports injecting extra requirements without changing the build:

```bash
python3 ci/wasm/validate_wasm.py \
  --wasm build/wasm/wasm32-unknown-unknown/release/probe.wasm \
  --import-allowlist ci/wasm/import_allowlist.txt \
  --nm <llvm-nm> --require-symbol rustcrypto_does_not_exist
```

or a crafted/linked module containing an unallowlisted import causes a nonzero
exit.
