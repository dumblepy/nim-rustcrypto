# Zakura Udon PoC (`zakura-udon` 0.3.0)

> **Historical / superseded（ADR-0126）:** 本書は旧テスト基盤・旧ランタイム時点の記録である。
> 記載された Node / Node WASI / Chromium Worker / Playwright / wasm-bindgen /
> PocketIC のコマンド・実行結果・測定値は歴史的証跡として保持し、現在のテスト実行経路や
> 継続保証ではない。現在の手順は [test-platform-runbook.md](test-platform-runbook.md)、対応範囲は [wasi-capability-table](wasi-capability-table.md) を参照する。
> Wasmer/WASI は Browser / Web Crypto / ICP host API / PocketIC の実行を保証しない。


Status: **experimental comparison only** (2026-12-08). Udon is **not** wired into
`zakura-halo2-proofs`, the generic Zakura backend, the C ABI, or the Nim API.
Nothing here proves a speedup in native proving, WASM, the browser, or ICP.

## Scope and pinned inputs

- Udon: `zakura-udon = 0.3.0`, optional dependency, `default-features = false`,
  feature `portable`. The Cargo feature is `zakura-udon-experimental`; the
  example declares `required-features = ["zakura-udon-experimental"]`.
- Comparison vectors: `zakura-pasta-curves` 4.0.0 and
  `zakura-halo2-proofs` 4.0.0 (`best_fft`, `best_multiexp`), generated offline.
- PoC file: `rustcrypto-ffi/examples/zakura_udon_poc.rs`.
- Command:
  `cd rustcrypto-ffi && cargo run --locked --release --no-default-features --features zakura-udon-experimental --example zakura_udon_poc`

Udon is `no_std`, allocation-free in its kernels, variable-time, and uses
caller-owned tables, buffers, scratch, and execution. The example itself uses
`std` only for `Vec`, `Instant`, and process exit status.

## Why the upstream comparison is KAT-based

The prescribed build enables only `zakura-udon-experimental`. Under
`--no-default-features`, `pasta_curves` / `halo2_proofs` are not direct
dependencies of the example and cannot be imported. Adding them would require a
`Cargo.toml` change, which this PoC is not allowed to make. A direct
`extern crate pasta_curves` check fails with `unresolved import`.

Instead, deterministic expected bytes were generated once in a temporary
out-of-repo crate depending on:

- `zakura-pasta-curves` 4.0.0 (package `zakura-pasta-curves`, library
  `pasta_curves`), default features; and
- `zakura-halo2-proofs` 4.0.0 (library `halo2_proofs`), `default-features =
  false`, feature `batch`.

Those expected bytes are embedded in the example as KATs. This is equality
against upstream 4.0.0 outputs, not a runtime differential link. The generator
was not committed because it is not one of the allowed PoC files; this document
records the exact upstream crates, operations, and inputs so it can be
reproduced.

Upstream `zakura-pasta-curves` 4.0.0 has no public `fft` module. The FFT KATs
therefore use `halo2_proofs::arithmetic::best_fft` with
`omega = ROOT_OF_UNITY^(2^(32 - log_n))`. Udon's `Domain::root_of_unity` bytes
match those upstream roots exactly for `n = 8, 16, 64`.

KAT inputs:

- Field operands per field: `0`, `1`, `2`, `3`, `5`, `7`, `p-1`, `p-2`,
  `2^128`, and the canonical value with little-endian bytes
  `112233445566778899aabbccddeeff0013374242deadbeef0f1e2d3c4b5a6907`.
  Consecutive pairs `(0,1)`, `(1,2)`, ..., `(9,0)` were used for add/sub/mul;
  each `a` was squared and inverted. `p` is the respective Pasta modulus.
- FFT coefficients: `[1, 2, ..., n]` for `n = 8, 16, 64`, subgroup domain,
  natural evaluation order.
- MSM: the five cases in the table below, using Pallas points that are scalar
  multiples of the generator plus identity.

## Exact Udon APIs exercised

Field (`zakura_udon::field`):

- `Fp` / `Fq` (`PastaField<PallasBase>` / `PastaField<PallasScalar>`)
- `from_u64`, `from_bytes`, `to_bytes`
- `add`, `sub`, `mul`, `square`, `invert`
- `reduce` (`Loose` -> `Reduced`), `montgomery_limbs`
- `PrimeModulus::MODULUS`
- reduced equality (`PartialEq` only exists on `Reduced`)

FFT (`zakura_udon::fft`):

- `Domain::<PastaField<PallasBase>>::for_size(n)` and `.subgroup()`
- `Domain::root`, `CosetDomain::shift`, `CosetDomain::size`
- `TableRequirements::for_size`
- `TablesMut { forward, inverse, inverse_finish }.prepare(domain)`
- `Transform::scratch_requirements`
- `Transform::forward` and `Transform::inverse`
- `exec::ExecutionOptions::default()` and `exec::SerialExecutor`

MSM (`zakura_udon::msm` and `zakura_udon::curve`):

- `PallasPoint::from_bytes` (identity is all-zero bytes)
- `Input::new(Bases::Points(&points), &scalars)`
- `Input::requirements`
- `ScalarStorage::<Pallas>::ZERO`, `AffinePoint::<Pallas>::GENERATOR`,
  `ProjectivePoint::<Pallas>::IDENTITY`, `PastaField::<PallasBase>::ZERO`
- `Scratch::new(...)` with the six caller-owned buffers
- `Input::execute(options, &SerialExecutor, scratch)`
- `Scratch::reborrow`
- `ProjectivePoint::to_point`, `Point::to_bytes`

`Bases::Points` is used because the MSM cases include the identity. `Bases::Affine`
would require nonidentity points. Duplicate bases are passed as separate terms.

## Results (one run, 2026-12-08)

**539 equality checks, 0 failures.**

| item | comparison | result |
|---|---|---|
| `Fp` field | 49 add/sub/mul/square/invert results vs upstream 4.0.0 canonical bytes and reduced equality | all matched |
| `Fq` field | 49 add/sub/mul/square/invert results vs upstream 4.0.0 canonical bytes and reduced equality | all matched |
| `Fp` bytes | `from_bytes(to_bytes(x))`, `from_bytes(p)` rejected, `from_bytes(p-1)` accepted | all matched |
| FFT `n=8` | upstream `best_fft`, naive Horner, inverse roundtrip | all matched |
| FFT `n=16` | upstream `best_fft`, naive Horner, inverse roundtrip | all matched |
| FFT `n=64` | upstream `best_fft`, naive Horner, inverse roundtrip | all matched |
| MSM | 5 cases vs upstream `best_multiexp` and independent Udon accumulation | all matched |

Field representation differences: Udon arithmetic returns `Loose` values in
`[0, 2p)`. In this run, 12 `Fp` results and 13 `Fq` results had stored loose
limbs at or above `p`. Their canonical `to_bytes()` and `.reduce()` equality still
matched upstream. Direct Montgomery-limb comparison with upstream is therefore
not meaningful; only canonical bytes and reduced values are compared.

MSM cases:

| case | terms | features |
|---|---:|---|
| 1 | 1 | zero scalar |
| 2 | 2 | small scalars |
| 3 | 4 | zero scalar, duplicate base |
| 4 | 8 | zero scalars, identity base, duplicate base |
| 5 | 6 | identity base, zero scalar, 64-bit `0xffff_ffff_ffff_ffff` scalar |

## Observed timings

Single host, single thread, release profile, one run per case, warmup 2,
measured runs 7. These are **not** a benchmark, are not statistically robust,
and are not comparable across machines or to Halo2 proving. The MSM `n=6` case
is slower than `n=8` because its scalar values are much larger (the small-scalar
`n=8` case does less recoding work), not because of term count.

| case | n | min µs | median µs |
|---|---:|---:|---:|
| `Fp` mixed 4-op loop | 1000 iterations | 31.177 | 31.359 |
| `Fq` mixed 4-op loop | 1000 iterations | 31.298 | 31.408 |
| `Fp` FFT | 8 | 0.641 | 0.651 |
| `Fp` FFT | 16 | 1.152 | 1.152 |
| `Fp` FFT | 64 | 5.119 | 5.130 |
| Pallas MSM | 1 | 1.693 | 1.753 |
| Pallas MSM | 2 | 1.913 | 2.484 |
| Pallas MSM | 4 | 2.936 | 3.026 |
| Pallas MSM | 8 | 5.531 | 5.560 |
| Pallas MSM | 6 | 41.938 | 42.038 |

Host/toolchain:

- Linux x86_64 container, 8 vCPUs, AMD EPYC (KVM), little-endian.
- `rustc 1.99.1 (58cf8f9c3 2026-10-13)`.
- `cargo 1.99.1 (5f94df478 2026-08-27)`.
- Release profile. Udon built with `portable`, so the x86-64 BMI2/ADX assembly
  backend was not selected.
- No CPU pinning, isolation, frequency control, or repeated-session sampling.

The example also prints JSON lines with the schema
`zakura-udon-poc/v1`, `kind = "timing"`, `family`, `case`, `size`, `runs`,
`min_ns`, and `median_ns`.

## What is explicitly NOT proven

- No generic adapter. `zakura-halo2-proofs` 4.0.0 does not depend on Udon; the
  proof engine was not modified and does not use Udon FFT/MSM/field code.
- No transcript, challenge, commitment, or field-representation integration.
  Only standalone arithmetic and canonical bytes were compared. Udon's stored
  Montgomery limbs are not a transcript or wire representation.
- No C ABI, Nim API, archive, or feature wiring beyond the optional example.
- No WASM, browser Worker, SharedArrayBuffer/threads, or ICP/PocketIC execution.
  `portable` disables the x86-64 assembly backend; it does not demonstrate a
  WASM build or runtime.
- No Sensei, Orchard, or fixed-circuit comparison.
- No Bento embedded artifact, prepared MSM, orbit, or prepared zero-check.
- No constant-time claim. Udon is variable-time and is not safe for secret
  inputs under this PoC.
- No speedup claim. The timings are microbenchmarks of small standalone
  operations, not proving/verification measurements, and there is no runtime
  upstream comparison in the required feature set.
- No security review or production approval.

## Blockers and limitations

1. Upstream `pasta_curves` / `halo2_proofs` cannot be linked under the required
   feature set without changing `Cargo.toml`. KATs were generated offline and
   embedded instead; this is the main limitation of the equality evidence.
2. `zakura-pasta-curves` 4.0.0 has no public FFT module. FFT KATs use
   `zakura-halo2-proofs::arithmetic::best_fft`; the naive Horner oracle is the
   independent in-example check.
3. Udon FFT tables are trusted after `TablesMut::prepare`; this PoC uses
   Udon-generated tables and does not test corrupt/tampered tables.
4. Udon MSM scratch sizing is caller-owned; the example allocates exactly the
   reported requirement and reuses it, but does not test every planner layout or
   arbitrary memory ceilings.
5. The example is single-threaded (`SerialExecutor`) and does not exercise
   scoped fork/join, task budgets, or incremental execution.

## Verification

```sh
cd rustcrypto-ffi
cargo check --locked --no-default-features --features zakura-udon-experimental --example zakura_udon_poc
cargo run --locked --release --no-default-features --features zakura-udon-experimental --example zakura_udon_poc
rustfmt --edition 2024 --check examples/zakura_udon_poc.rs
```

The run exits nonzero if any equality check fails.
