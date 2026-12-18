# P1/P2 PRF real proof matrix (R04)

> **Historical / superseded（ADR-0126）:** 本書は旧テスト基盤・旧ランタイム時点の記録である。
> 記載された Node / Node WASI / Chromium Worker / Playwright / wasm-bindgen /
> PocketIC のコマンド・実行結果・測定値は歴史的証跡として保持し、現在のテスト実行経路や
> 継続保証ではない。現在の手順は [test-platform-runbook.md](test-platform-runbook.md)、対応範囲は [wasi-capability-table](wasi-capability-table.md) を参照する。
> Wasmer/WASI は Browser / Web Crypto / ICP host API / PocketIC の実行を保証しない。


Status: **experimental**. This is R04 evidence for the P1 Goldilocks
`SpendU128Prf` AIR and the P2 Pasta `TwoPathU128PrfCircuit`. It is not an
independent KAT, not an external audit and not a production approval. Gate D,
R08 cross-runtime and R11 formal performance measurement remain open.

- Date: 2026-12-12
- Branch HEAD at measurement: `df3e3dc9d2bf4fdcc74eeb7150997757808a11a9`
- Rust: `rustc 1.99.1 (58cf8f9c3 2026-10-13)`
- Host: `Linux 3e9abb3f33a6 7.0.0-42-generic #42~24.04.1-Ubuntu SMP PREEMPT_DYNAMIC Mon Oct 19 14:43:01 UTC 2 x86_64 GNU/Linux`
- Existing H5 benchmark: [p1-p2-composite-benchmark.md](https://github.com/dumblepy/nim-rustcrypto/blob/1709c0afd7adf5dcc7beb3611acc43e2327e95b7/docs/engineering/p1-p2-composite-benchmark.md)
  (not modified; this file only links to it)
- R02 detail: [goldilocks-spend-u128-prf.md](goldilocks-spend-u128-prf.md)
- R03 detail: [pasta-prf-composite.md](pasta-prf-composite.md)

## 1. What this evidence proves

Unlike the R02/R03 files, whose witness negatives are largely `MockProver` or
AIR-check only, this matrix runs:

- P1: `application::prove`, `application::verify`,
  `application::validate_proof`, plus direct `check_all_constraints` on the
  honest trace;
- P2: `prepare_external` (keygen/setup), `prove_external`, `registry::verify`,
  `registry::verify_pinned`, `registry::release`, plus `CircuitGates`
  metadata.

Both honest statements are real proofs. Every negative case is applied to the
real entry points. For P2, a halo2 `create_proof` call can still emit a proof for
an unsatisfied witness; therefore a negative case is counted as rejected only
when either proving fails or the resulting proof is rejected by the real
verifier. This is recorded explicitly because "real prove returned Ok" is not
the same as "the statement is accepted".

## 2. Commands

```sh
cd /application/examples/plonky3-external-air
cargo test --locked --test spend_u128_prf_matrix
cargo run --locked --release --example bench_spend_u128_prf
cargo test --locked --test spend_u128_prf

cd /application/examples/zakura-external-circuit
cargo test --locked --test two_path_u128_prf_matrix
cargo run --locked --release --example bench_two_path_u128_prf
cargo test --locked --test two_path_u128_prf

cd /application && git diff --check
```

The benchmark defaults in both new examples are `WARMUP=1`, `RUNS=3`, as
requested for R04. They are quick reference runs. **R11 owns the formal
`warmup >= 2`, `>= 20 samples` p95 measurement.** Three samples are not a p95
claim.

## 3. P1 `SpendU128Prf`

Source: `examples/plonky3-external-air/src/spend_u128_prf.rs` (AIR id `7`,
revision `1`). Matrix test:
`examples/plonky3-external-air/tests/spend_u128_prf_matrix.rs`.

### Statement and layout

Public values (33 fields, one column): `context`, 4-limb `root`,
8-limb `total_input`, 8-limb `total_output`, 4-limb `fee`, 4-limb `prf_0`,
4-limb `prf_1`.

Witness: `2256` bytes. Two 32-byte notes (`owner`, `rho`, u128 amount), two
16-byte output amounts, two ordered depth-32 paths (32 siblings x 4 limbs +
32 direction bytes each), and two 24-byte revision-2 `PrfKey`s (3 x canonical
LE Goldilocks limbs).

Trace: `128` rows x `657` columns. Rows `74..75` are the two PRF lanes.

| item | measured value |
|---|---|
| AIR id / revision | `7` / `1` |
| trace rows x width | `128` x `657` |
| public values | `33` |
| public bytes | `326` (`62` header + `264` body) |
| witness bytes | `2256` |
| symbolic base constraints | `2435` (`p3_air::get_symbolic_constraints`) |
| descriptor constraint bound | `8192` |
| max constraint degree | `8` |
| descriptor digest (this build) | `5e1a2818c5c4aa4b095f37965a931a9c6140166ebf19827dfc663d0b2f993543` |

There is no separate P1 keygen/setup artifact: the FRI configuration is built
inside `application::prove` from the pinned descriptor and OS entropy. P1
therefore has no PK/VK/handle to report; this is the Plonky3 path, not the
Groth16/BLS path.

### Measured real proof (release, warmup 1, runs 3)

```text
proof_bytes=523019  public_bytes=326  witness_bytes=2256
constraints=2435    rows=128  width=657
prove  p50/p95/mean = 3412.737 / 3734.552 / 3484.958 ms
verify p50/p95/mean =   29.692 /   33.627 /   30.886 ms
all 3 measured proofs verified = true
invalid (1 bit) rejection = 3.022 ms (1 sample)
```

`prove` includes trace build, constraint evaluation and FRI proof generation.

### Honest fixture / independent recomputation

The matrix test decodes the raw witness and independently recomputes, outside
`build_trace`:

- both leaves with `application_hash::sponge(LEAF_DOMAIN, context || owner || rho || amount)`;
- both PRF contexts with the fixed linear `CONTEXT_BASE` map;
- both outputs with `application_prf::prf_native` (revision-2 keyed sponge);
- both depth-32 paths with `application_hash::merkle_compress`.

All four results equal the public `root`, `prf_0` and `prf_1`. The honest trace
also passes `check_all_constraints` directly. These are independent native
recomputations of the **self-generated** fixture, not a third-party KAT.

### P1 negative matrix

| mutation | real entry point | observed rejection |
|---|---|---|
| each of the 33 public fields, one at a time | `application::verify` | `Err(VerificationFailed)` |
| public magic / version | `application::validate_public` | `Err(ProofEncoding)` |
| public profile id / profile revision / air id / air revision / descriptor digest | `application::validate_public` | `Err(InvalidParameter)` |
| public body length header | `application::validate_public` | `Err(InvalidLength)` |
| non-canonical public field | `application::validate_public` | `Err(InvalidPublicValues)` |
| relabelled descriptor identity / public envelope | `application::verify` | `Err(InvalidParameter)` |
| key0 and key1, each of 3 limbs | `application::prove` | `Err(InvalidWitness)` |
| key0/key1 swapped | `application::prove` | `Err(InvalidWitness)` |
| owner and rho, both lanes | `application::prove` | `Err(InvalidWitness)` |
| input 0/1 amount, output 0/1 amount | `application::prove` | `Err(InvalidWitness)` |
| path sibling limb, both lanes | `application::prove` | `Err(InvalidWitness)` |
| direction byte, both lanes | `application::prove` | `Err(InvalidWitness)` |
| in0 = u128::MAX, in1 = 1 (final carry) | `application::prove` | `Err(InvalidWitness)` |
| output total underflow | `application::prove` | `Err(InvalidWitness)` |
| swapped leaf preimages (note records) | `application::prove` | `Err(InvalidWitness)` |
| swapped ordered paths | `application::prove` | `Err(InvalidWitness)` |
| direct trace PRF key column / last key limb | `check_all_constraints` | constraint failure |
| direct trace PRF context columns, lane 0 and 1 | `check_all_constraints` | constraint failure |
| direct trace PRF lane step | `check_all_constraints` | constraint failure |
| direct trace PRF digest limb | `check_all_constraints` | constraint failure |
| direct trace Merkle direction (value 2) | `check_all_constraints` | constraint failure |
| tampered proof (last, middle, body byte) | `application::verify` | error |
| proof header magic / version | `application::validate_proof` | `Err(ProofEncoding)` |
| proof header profile/air id/revision/digest | `application::validate_proof` | `Err(InvalidParameter)` |
| proof body length header / truncated / extended | `application::validate_proof` | `Err(InvalidLength)` |

The direct trace cases are the unconstrained-witness check. The PRF key,
context and digest cells are written by the honest generator, but changing any
of them on the PRF row makes the AIR constraint system fail. In particular,
changing the digest lane while keeping everything else breaks the public PRF
binding, and changing the key/context breaks the keyed sponge constraints.

## 4. P2 `TwoPathU128PrfCircuit`

Source: `examples/zakura-external-circuit/src/two_path_u128_prf.rs`
(`CIRCUIT_ID = 0x2_0003`, version `1`). Matrix test:
`examples/zakura-external-circuit/tests/two_path_u128_prf_matrix.rs`.

### Statement and layout

Public instances (one column, 6 values):
`[root, total_in, total_out, fee, prf0, prf1]`.

Witness: `2320` bytes =
`path0 || path1 || in0 || in1 || out0 || out1 || sum_in_carries[8] ||
sum_out_carries[8] || key0[32] || key1[32]`.
Each path is `leaf[32] || sibling[32][32] || direction[32]`; keys are
canonical little-endian `Fp`.

| item | measured value |
|---|---|
| circuit id / version | `0x2_0003` / `1` |
| `k` | `14` |
| custom constraint polynomials | `42` (`halo2 CircuitGates`) |
| gates | `17` |
| public values | `6` |
| public (instance) bytes | `228` |
| witness bytes | `2320` |
| circuit digest | `9e` x 32 |
| VK digest (this setup) | `d121f1e7825509903a0ec18ee030795e956c7e9d74c80e73fa44290d79dafcb8` |

`k = 14` is the minimum for 66 Poseidon permutations (64 Merkle + 2 PRF) plus
the limb region. `prepare_external::<TwoPathU128PrfCircuit>(14)` performs
keygen/setup and inserts a prepared handle into the bounded registry.

### Measured real keygen/prepare/prove/verify (release, warmup 1, runs 3)

```text
prepare (keygen/setup, 1 sample) = 3903.915 ms
proof_bytes=7744  public_bytes=228  witness_bytes=2320  k=14
prove  p50/p95/mean = 2032.647 / 2124.706 / 2026.586 ms
verify p50/p95/mean =   37.664 /   52.481 /   42.381 ms
all 3 measured proofs verified = true
invalid (1 bit) rejection = 38.565 ms (1 sample)
```

`prepare_ms` is one sample and includes registry parameter preparation and
keygen. PK bytes, VK bytes and peak RSS are **NOT MEASURED** here; only the VK
digest above is recorded. `CircuitGates` counts are halo2's public cost view,
not `ConstraintSystem::num_constraints()`.

### Honest fixture / native equality

The honest `prf0`/`prf1` instances are computed with
`zakura_external_circuit::prf::prf_native` (the pinned upstream
`P128Pow5T3` keyed sponge, `CAPACITY_TAG`, fixed public `PRF_DOMAIN`). The real
proof verifies against those instances, so the in-circuit PRF outputs equal the
native reference. The leaves used as PRF contexts are the same leaf cells that
enter the Merkle paths. This is a self-generated regression fixture, not a
third-party KAT.

### P2 negative matrix

| mutation | real entry point | observed rejection |
|---|---|---|
| each of the 6 public instances, one at a time | `registry::verify` | `Ok(false)` |
| swap `prf0` and `prf1` | `registry::verify` | `Ok(false)` |
| `prf0` computed under `PRF_DOMAIN + 1` | `registry::verify` | `Ok(false)` |
| key0 / key1 changed | `prove_external` then `registry::verify` | proof error or `Ok(false)` |
| non-canonical key0/key1 bytes | `prove_external` | `Err(InvalidFieldElement)` |
| leaf0 changed, shared root recomputed, old PRF kept | `prove_external` then `registry::verify` | proof error or `Ok(false)` |
| leaf0 changed, PRF recomputed, old public root kept | `prove_external` then `registry::verify` | proof error or `Ok(false)` |
| two leaves swapped without updating paths | `prove_external` then `registry::verify` | proof error or `Ok(false)` |
| Merkle sibling changed | `prove_external` then `registry::verify` | proof error or `Ok(false)` |
| direction flipped | `prove_external` then `registry::verify` | proof error or `Ok(false)` |
| direction byte = 2 | `prove_external` | `Err(InvalidWitness)` (decode) |
| amount changed | `prove_external` then `registry::verify` | proof error or `Ok(false)` |
| carry changed | `prove_external` then `registry::verify` | proof error or `Ok(false)` |
| u128 overflow, instances match wrapping total | `prove_external` then `registry::verify` | proof error or `Ok(false)` |
| u128 underflow, instances match `total_in`/`total_out` | `prove_external` then `registry::verify` | proof error or `Ok(false)` |
| tampered proof (last, middle, header byte) | `registry::verify` | `Ok(false)` or error |
| wrong pinned VK digest | `registry::verify_pinned` | `Err(VerifyingKeyMismatch)` |
| handle of `TwoPathU128Circuit` (`0x2_0002`) | `registry::verify` / `prove_external` | `Err(VersionMismatch)` |
| released handle | `registry::verify` / `prove_external` | `Err(InvalidHandle)` |
| instances encoded with `k = 15` | `registry::verify` | `Err(VersionMismatch)` |
| instances of `TwoPathU128Circuit` (4 values) | `registry::verify` | `Err(VersionMismatch)` |
| truncated / extended instances | `registry::verify` | structural decode error |

The overflow/underflow cases deliberately use instances that agree with the
wrapping totals and keep the honest root/PRF values, so the rejection is from
the in-circuit carry/conservation constraints rather than from a public-instance
mismatch. The leaf-change cases likewise recompute a shared root when testing
the PRF-context binding, and use the old root when testing the Merkle binding.

`registry::verify` does not perform the external-circuit id check used by
`prove_external`'s `checked_external_handle`; it rejects a wrong handle through
the instance-envelope `check_header` (`VersionMismatch`). The matrix exercises
both behaviors.

## 5. Self-generated fixture vs independent reference

| item | status |
|---|---|
| P1 honest fixture | self-generated by the consumer AIR using pinned upstream sponge/PRF/compressor |
| P1 native recomputation | independent of `build_trace`: raw witness -> `sponge`, `merkle_compress`, `prf_native` |
| P2 honest fixture | self-generated from the pinned upstream `P128Pow5T3` reference `prf_native` |
| P2 native equality | real proof verifies against native-derived instances |
| third-party KAT | **not obtained** |
| external audit / cryptanalysis | **not performed** (Gate D open) |

This distinction is intentional: the matrix shows consistency between the
circuit/AIR and the pinned native helpers, not that the pinned construction has
been independently validated.

## 6. Regressions run

| command | result |
|---|---|
| `cargo test --locked --test spend_u128_prf_matrix` | 7 passed |
| `cargo test --locked --test spend_u128_prf` | 7 passed |
| `cargo test --locked --test two_path_u128_prf_matrix` | 7 passed |
| `cargo test --locked --test two_path_u128_prf` | 14 passed |
| `cargo run --locked --release --example bench_spend_u128_prf` | success, 3/3 proofs verified |
| `cargo run --locked --release --example bench_two_path_u128_prf` | success, 3/3 proofs verified |
| `git diff --check` | clean |

The P2 matrix takes several minutes in debug because it executes real
keygen/setup and real proving for the negative cases.

## 7. NOT MEASURED / open items

- R11 formal performance: `warmup >= 2`, `>= 20 samples`, per-sample verify,
  cold start, serial/parallel scaling. The numbers here are 3-sample references.
- P2 PK bytes, VK bytes, peak RSS / linear memory, prepare memory reservation.
- WASM / Browser Worker / Node / WASI / ICP PocketIC / mobile / macOS arm64 /
  mainnet. No cross-runtime claim is made (R08).
- Cross-runtime verify and archive/feature isolation for these new examples.
- Third-party KAT, independent cryptanalysis and external audit (Gate D).
- P1 has no separated keygen/setup/PK/VK artifact in this profile; only the
  in-prove FRI configuration is measured.
- Long-running stress, fuzz and resource-cap boundaries for these exact
  benchmarks.

## 8. Residual risks

- Experimental only; no production or real-asset use.
- P1 leaf-to-PRF-context map is a fixed linear compression of four Goldilocks
  limbs to one element; it is not an injective 256-to-64-bit binding. The leaf
  remains bound to the shared root by the Merkle path.
- P2 uses a single `Fp` PRF output; the generic bound is about `2^-127.5`, not
  strict 128-bit. A multi-element digest would require a separate ADR.
- The PRF assumption is the published keyed-sponge mode with a secret capacity;
  it is not implied by Merkle collision/preimage security.
- Gate D, R08 and R11 remain open; this file does not close them.

## 9. Changed files (R04)

- `examples/plonky3-external-air/tests/spend_u128_prf_matrix.rs` (new)
- `examples/plonky3-external-air/examples/bench_spend_u128_prf.rs` (new)
- `examples/zakura-external-circuit/tests/two_path_u128_prf_matrix.rs` (new)
- `examples/zakura-external-circuit/examples/bench_two_path_u128_prf.rs` (new)
- `docs/engineering/p1-p2-prf-real-proof-matrix.md` (this file)

Existing `src/*`, existing tests, `rustcrypto-ffi/*`, web, CI and the H5
benchmark document were not modified.
