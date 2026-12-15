# Zakura cold/warm/k and params-cache matrix

> **Historical / superseded（ADR-0126）:** 本書は旧テスト基盤・旧ランタイム時点の記録である。
> 記載された Node / Node WASI / Chromium Worker / Playwright / wasm-bindgen /
> PocketIC のコマンド・実行結果・測定値は歴史的証跡として保持し、現在のテスト実行経路や
> 継続保証ではない。現在の手順は [test-platform-runbook.md](test-platform-runbook.md)、対応範囲は [wasi-capability-table](wasi-capability-table.md) を参照する。
> Wasmer/WASI は Browser / Web Crypto / ICP host API / PocketIC の実行を保証しない。


Status: **measurement probe only** (2026-12-08). This is not a performance
acceptance gate, not a security evaluation, and not a cross-backend comparison.
The Branch 105 Phase 6 benchmark gate remains open.

This page complements [`zakura-performance.md`](./zakura-performance.md). The
older probe records one prepare plus warm prove/verify per circuit. This matrix
adds a `k` sweep, a deterministic params-cache interleave, explicit warm
repetition, two live handles, and a tampered-proof verify path.

## Method

- Command:

  ```bash
  cd /application
  bash ci/bench_zakura_matrix.sh
  # optional: do not write the default JSONL path
  ZAKURA_MATRIX_OUT=/tmp/zakura-matrix.jsonl bash ci/bench_zakura_matrix.sh
  ```

  The script runs:

  ```bash
  cd rustcrypto-ffi
  cargo run --locked --release --no-default-features --features zakura \
    --example zakura_matrix_bench
  ```

- Everything runs in **one native process**. "Prepare" below means
  *prepare within this process*, not a fresh OS process, cold page cache, or
  fresh allocator state. The example cannot reset the process-global params
  cache or handle table.
- Defaults:
  - `ZAKURA_MATRIX_RUNS=3` measured warm prove/verify iterations.
  - `ZAKURA_MATRIX_WARM_RUNS=5` explicit warm-repeat iterations.
  - `ZAKURA_MATRIX_KS=8,9,10,11,12` for cubic and range-u64.
  - `ZAKURA_MATRIX_MERKLE_KS=11` for fixed depth-32 Merkle. Set
    `ZAKURA_MATRIX_MERKLE_KS=11,12,13` to opt in to the slow cases. Opted-in
    Merkle `k>=12` rows use one measured iteration instead of `runs`.
  - `ZAKURA_MATRIX_ARB_MERKLE_KS=11` adds arbitrary-depth Merkle. Set
    `11,12,13` to opt in to the expensive cases. Arbitrary-depth `k>=12` also
    uses one measured iteration.
  - `ZAKURA_MATRIX_INTERLEAVE_KS=8,9,10,11,8`.
  - `ZAKURA_MATRIX_MAX_PREPARES=32`, a hard cap on `prepare` calls. Reaching
    the cap is reported as skipped and makes the process exit nonzero rather
    than silently truncating the matrix.
- Each circuit/`k` row does one untimed warm-up proof, then `runs` measured
  prove/verify iterations on the same handle. Table values are p50/min. JSONL
  also contains max and the run counts.
- Every handle is released. The multi-handle case prepares two handles for the
  same circuit/`k`, proves with both, releases handle A, re-verifies handle B's
  proof on handle B, then releases B.
- The invalid-proof case flips the last byte of a canonical proof envelope and
  times `verify` on the tampered proof. It is one invalid path, **not** a
  worst-case adversarial budget.
- JSONL schema is `zakura-matrix/v1` with `run`, `measurement`, and `summary`
  records. Measurement records always carry the same keys, using `null` for
  absent phases.

### Params-cache ordering and labels

The registry caches deterministic params for at most four `k` values
(`MAX_PARAMS_CACHE = 4`). The interleave probe runs **before** the sweeps, so
`8,9,10,11,8` fits in the four-entry cache and the final `8` is a real
in-process repeat.

`prepare_kind` has only two meanings:

- `first_for_k`: no `prepare` for this `k` had run earlier in this process.
- `repeat_for_k`: at least one earlier `prepare` for this `k` ran in this
  process.

`repeat_for_k` does **not** prove the params entry was still cached. After five
distinct `k` values, the four-entry cache may evict an entry, and the wrapper
does not expose a cache-hit probe. Observed timing is reported; no cache-hit
speedup beyond that observation is claimed. Consequently the sweep prepare
times for `k=8..11` are after the interleave already warmed those params, while
the `first_for_k` prepare times for those `k` values are the interleave rows.
`k=12` in the sweep is a genuine first prepare in this process.

## Host / toolchain

- Linux `7.0.0-42-generic` x86_64 container, AMD EPYC, 8 vCPU.
- `rustc 1.99.1 (58cf8f9c3 2026-10-13)`, `cargo 1.99.1`.
- Release profile, `--no-default-features --features zakura`, no CPU pinning,
  no isolation from other container work.
- This run: 22 `prepare` calls, 22 measurement rows, summary elapsed `12.13 s`.
  Across repeated runs the internal elapsed ranged from `7.4 s` to `17.2 s`
  under shared-container contention; the table below is from the latest run.
  Shell wall time also includes Cargo build/lock waits (about `9.6 s` warm up
  to roughly `35 s` when a rebuild was needed). Treat individual numbers as
  noisy.

## Observed run (2026-12-08)

Command used for this table:

```bash
ZAKURA_MATRIX_RUNS=5 ZAKURA_MATRIX_WARM_RUNS=5 bash ci/bench_zakura_matrix.sh
```

The run wrote 24 JSONL lines (1 `run`, 22 `measurement`, 1 `summary`) and
`docs/engineering/zakura-benchmark-matrix-latest.jsonl`.

| scenario | circuit | k | prepare_for_k | prepare ms | prove p50/min ms | verify p50/min ms | proof B | runs |
|---|---|---:|---|---:|---|---|---:|---:|
| params_interleave | cubic | 8 | first_for_k | 104.14 | - | - | - | 0 |
| params_interleave | cubic | 9 | first_for_k | 87.65 | - | - | - | 0 |
| params_interleave | cubic | 10 | first_for_k | 185.33 | - | - | - | 0 |
| params_interleave | cubic | 11 | first_for_k | 288.25 | - | - | - | 0 |
| params_interleave | cubic | 8 | repeat_for_k | 14.08 | - | - | - | 0 |
| k_sweep | cubic | 8 | repeat_for_k | 8.00 | 39.36 / 37.88 | 2.62 / 1.68 | 1440 | 5 |
| k_sweep | cubic | 9 | repeat_for_k | 10.46 | 44.96 / 42.15 | 2.61 / 2.53 | 1504 | 5 |
| k_sweep | cubic | 10 | repeat_for_k | 14.16 | 79.53 / 73.04 | 4.88 / 3.79 | 1568 | 5 |
| k_sweep | cubic | 11 | repeat_for_k | 37.74 | 116.68 / 95.60 | 9.42 / 5.55 | 1632 | 5 |
| k_sweep | cubic | 12 | first_for_k | 404.30 | 203.03 / 187.41 | 18.68 / 15.20 | 1696 | 5 |
| k_sweep | range-u64 | 8 | repeat_for_k | 13.17 | 34.73 / 30.88 | 2.28 / 1.74 | 1664 | 5 |
| k_sweep | range-u64 | 9 | repeat_for_k | 60.71 | 48.81 / 42.54 | 3.32 / 2.33 | 1728 | 5 |
| k_sweep | range-u64 | 10 | repeat_for_k | 28.73 | 62.79 / 51.37 | 5.47 / 3.42 | 1792 | 5 |
| k_sweep | range-u64 | 11 | repeat_for_k | 286.53 | 103.72 / 96.93 | 7.70 / 5.08 | 1856 | 5 |
| k_sweep | range-u64 | 12 | repeat_for_k | 77.49 | 193.88 / 159.52 | 20.39 / 10.37 | 1920 | 5 |
| k_sweep | merkle-membership-32 | 11 | repeat_for_k | 239.01 | 187.37 / 177.40 | 13.77 / 7.11 | 3072 | 5 |
| k_sweep | arbitrary-depth-merkle | 11 | repeat_for_k | 193.85 | 231.54 / 177.50 | 8.33 / 7.19 | 3744 | 5 |
| warm_repeat | cubic | 8 | repeat_for_k | 12.52 | 28.30 / 24.07 | 1.66 / 1.57 | 1440 | 5 |
| warm_repeat | range-u64 | 8 | repeat_for_k | 7.24 | 32.04 / 29.01 | 2.17 / 1.51 | 1664 | 5 |
| multi_handle | cubic | 8 | repeat_for_k | 5.96 | 43.46 / 31.14 | 3.98 / 1.63 | 1440 | 5 |
| multi_handle | cubic | 8 | repeat_for_k | 5.45 | 33.57 / 21.41 | 1.87 / 1.69 | 1440 | 5 |
| invalid_proof | cubic | 8 | repeat_for_k | 8.22 | - | 3.47 / 1.75 | 1440 | 0 |

Notes on the observed rows:

- The first four `params_interleave` rows are first prepares for those `k`
  values; the fifth row repeats `k=8` after `8,9,10,11`, when the four-entry
  cache contains exactly those four values. The observed repeat prepare was
  `7.50 ms` versus `70.59 ms` first. This is an observed within-process timing,
  not a general cache-hit guarantee.
- The `multi_handle` B row re-verified on the same handle after A was released;
  the observed post-release verify was `2.55 ms` and succeeded. Both handles
  were released.
- The `invalid_proof` row rejected the tampered proof on all 3 runs
  (`verify_observed_accepts = 0`). Its `verify` timing is an invalid-path
  observation, not a worst-case claim.
- Proof sizes are wrapper envelope bytes and include the canonical
  `RCZKURPF` header. They grow with `k` as expected.
- The `range-u64 k=8` and `k=12` prepare rows are visibly noisy (`13.16 ms`,
  `429.44 ms`). Other runs gave different individual values (for example cubic
  k=8 first prepare `82.55 ms`, cubic k=12 prepare `448.17 ms`, range-u64 k=8
  prepare `84.16 ms`). Do not treat single-run timings as stable.

## Caveats

- **Single process.** No fresh-process, cold OS page cache, cold allocator, or
  CPU-state isolation. The params cache and handle table persist across rows.
- **No cold artifact load.** Upstream `zakura-halo2-proofs` 4.0.0 has no public
  VK/PK serialization, so the wrapper has no canonical key artifact to load.
  Prepare timing is deterministic keygen in-process, not artifact decode.
- **No WASM/ICP/browser.** The matrix is native only. It makes no claim about
  `wasm32-*`, Worker ST/MT, SharedArrayBuffer, PocketIC, or canister
  instructions/cycles/upgrade memory.
- **Not the four-axis benchmark.** There is no upstream Zcash Halo2/Pasta
  comparison, no orbits/prepared-MSM/Udon/Bento ablation, no BN254 IPA
  comparison, and no Poseidon-vs-Sinsemilla circuit comparison.
- **Small sample.** Default 3 measured runs, one warm-up. No p95, no CPU
  pinning, no repeat-host statistics.
- **Limited invalid path.** One last-byte tamper on cubic. This is not a
  worst-case adversarial-proof budget.
- **Optional slow cases.** Fixed and arbitrary-depth Merkle are measured at
  `k=11` by default. `k=12/13` for either circuit is opt-in through environment
  variables because params/keygen dominate; opted-in `k>=12` rows use one
  measured iteration.
- **Cache labels are descriptive only.** `repeat_for_k` is not a cache-hit
  assertion; the registry exposes no runtime cache probe.
- **No memory measurements.** Peak RSS, params/PK/VK sizes, and per-`k` table
  sizes are not recorded.

## What is still missing for the Branch 105 Phase 6 gate

This matrix partially covers the rule's "cold/warm/upgrade, k interaction,
invalid proof budget" item, but the Phase 6 gate is not satisfied. Still needed:

1. **Four-axis benchmark matrix**
   - Upstream Zcash Halo2/Pasta vs Zakura Halo2/Pasta on the same logical
     circuit, parameters, statement, and security target.
   - Zakura baseline vs `orbits` / prepared MSM / Udon / Bento ablation, with
     reused prepared tables and final-MSM instrumentation.
   - Existing BN254 IPA comparison on the same logical witness.
   - Poseidon vs Sinsemilla circuit cost for the same membership statement.
2. **True cold/warm/upgrade measurement**
   - Fresh process and OS-cache isolation, cold artifact load/decode, bounded
     cache miss/eviction/upgrade sequences, peak RSS/linear memory.
   - Canonical VK/PK/params artifact sizes and load times; currently blocked by
     upstream key serialization.
3. **WASM / browser / ICP**
   - Browser Worker ST and MT (`wasm-bindgen-rayon`, COOP/COEP,
     SharedArrayBuffer 1/2/4/8 threads), mobile constraints.
   - ICP verifier instructions/cycles, update/install/upgrade memory,
     deterministic verify-only behavior in PocketIC or a real canister.
4. **Adversarial-proof budget**
   - Multiple tamper positions and malformed/edge-case proofs per circuit, not
     one last-byte flip.
   - Explicit worst-case versus median budget separation.
5. **Statistical strength**
   - Larger run counts (for example 20 per configuration), p50/p95, CPU
     pinning, multiple hosts/compilers, and stable reporting of variance.
6. **Security/review and adoption decision**
   - cargo-fuzz / WASM trap/DoS, cache pollution and stale-handle tests, full
     security review, and an explicit adopt/experimental/block decision.

Until those are done, the numbers here are feasibility and regression signals
only. They must not be used as production SLOs, to claim a speedup over the
existing BN254 Halo2 IPA profile, or to claim readiness for asset-bearing use.
