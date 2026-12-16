# Zakura native measurement probe

> **Historical / superseded（ADR-0126）:** 本書は旧テスト基盤・旧ランタイム時点の記録である。
> 記載された Node / Node WASI / Chromium Worker / Playwright / wasm-bindgen /
> PocketIC のコマンド・実行結果・測定値は歴史的証跡として保持し、現在のテスト実行経路や
> 継続保証ではない。現在の手順は [test-platform-runbook.md](test-platform-runbook.md)、対応範囲は [wasi-capability-table](wasi-capability-table.md) を参照する。
> Wasmer/WASI は Browser / Web Crypto / ICP host API / PocketIC の実行を保証しない。


Status: **measurement probe only** (2026-12-08). This is not a performance
acceptance gate, not a security evaluation, and not a cross-backend comparison.
The four-axis benchmark matrix defined by the Branch 105 rule is still open.

## Method

- Command: `bash ci/bench_zakura.sh` (`ZAKURA_BENCH_RUNS=5`)
- Host: Linux x86_64 container, `rustc 1.99.1`, release profile, no explicit
  CPU pinning or isolation.
- One deterministic `prepare` (keygen) per circuit, then 1 warmup proof, then
  5 measured prove/verify iterations. The table reports `prepare` and the
  prove/verify median/min.
- Each row includes proof size and the SHA-256 params/VK digests produced by the
  wrapper. No PK bytes are reported because upstream 4.0.0 has no public PK
  serialization.
- Raw output: `rustcrypto-ffi` example `zakura_bench`; JSONL is saved by
  `ci/bench_zakura.sh`.

## Observed values (single run, 2026-12-08)

| circuit | k | prepare ms | prove p50 ms | prove min ms | verify p50 ms | verify min ms | proof bytes |
|---|---:|---:|---:|---:|---:|---:|---:|
| cubic | 8 | 37.94 | 23.63 | 15.59 | 1.58 | 1.47 | 1440 |
| poseidon-preimage | 8 | 23.46 | 35.16 | 23.83 | 2.35 | 1.93 | 2240 |
| range-u64 | 8 | 11.81 | 31.89 | 26.63 | 2.28 | 1.92 | 1664 |
| range-u128 | 9 | 89.10 | 48.66 | 37.84 | 3.24 | 2.86 | 1728 |
| value-conservation | 9 | 29.97 | 52.84 | 49.57 | 3.24 | 2.32 | 2880 |
| merkle-membership-32 | 11 | 293.86 | 186.13 | 165.20 | 8.91 | 6.82 | 3072 |
| conditional-select | 8 | 9.41 | 29.01 | 17.47 | 3.04 | 1.67 | 1984 |
| equality-nonzero | 8 | 13.19 | 35.72 | 32.24 | 1.63 | 1.35 | 2432 |
| note-commitment | 8 | 19.68 | 38.84 | 32.57 | 2.14 | 1.80 | 2752 |
| nullifier | 8 | 21.22 | 40.64 | 31.60 | 2.24 | 1.77 | 2656 |
| arbitrary-depth-merkle | 11 | 215.43 | 199.06 | 196.12 | 7.20 | 5.40 | 3744 |

The JSONL in `docs/engineering/zakura-benchmark-latest.jsonl` is the matching
raw output. Values from different runs vary substantially (for example the
k=11 prepare time moved between ~160 and ~360 ms); do not treat individual
numbers as stable.

### `zakura-orbits-experimental` (measurement note, no speedup claim)

The same probe was run with the upstream Pasta orbit/MSM feature
(`--features zakura-orbits-experimental`, 5 runs, 2026-12-08). Examples:
cubic prove p50 ~32.0 ms (verify ~2.3 ms), merkle-32 prove p50 ~188.1 ms
(verify ~12.5 ms), arbitrary-depth Merkle prove p50 ~191.0 ms (verify
~9.3 ms). These are within run-to-run noise of the baseline above;
**no speedup is claimed**. The feature
only selects upstream GLV/orbit MSM; the wrapper does not yet implement
prepared zero-check instrumentation, prepared-table cache, or a differential
test against a reference backend. `orbits` remains experimental and opt-in.

These numbers are noisy (small run count, shared container). They must not be
used as production SLOs or to claim an improvement over the existing BN254
Halo2 IPA profile.

## Not measured

- Browser/WASM ST/MT (`wasm32-unknown-unknown`, Worker, SharedArrayBuffer).
- ICP canister instructions/cycles, install/upgrade memory, PocketIC.
- Cold artifact load (no canonical VK/PK artifact exists).
- `orbits` / prepared MSM / Udon / Bento ablation.
- Poseidon vs Sinsemilla circuit cost.
- Peak RSS/linear memory and adversarial-proof worst cases.
- Any comparison with upstream Zcash Halo2 or the existing BN254 IPA profile.

## Reproduction

```bash
cd /application
ZAKURA_BENCH_RUNS=3 bash ci/bench_zakura.sh
# optional custom output
ZAKURA_BENCH_OUT=/tmp/zakura.jsonl bash ci/bench_zakura.sh
```

The probe can be extended once Phase 3 key artifacts and Phase 4 Udon/Bento
adapters are implemented. Until then, treat these as baseline feasibility
numbers only.
