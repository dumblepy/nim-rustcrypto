# Zakura native measurement probe

Status: **measurement probe only** (2026-12-08). This is not a performance
acceptance gate, not a security evaluation, and not a cross-backend comparison.
The four-axis benchmark matrix defined by the Branch 105 rule is still open.

## Method

- Command: `bash ci/bench_zakura.sh` (`ZAKURA_BENCH_RUNS=3`)
- Host: Linux x86_64 container, `rustc 1.99.1`, release profile, no explicit
  CPU pinning or isolation.
- One deterministic `prepare` (keygen) per circuit, then 1 warmup proof, then
  3 measured prove/verify iterations. The table reports the median.
- Each row includes proof size and the SHA-256 params/VK digests produced by the
  wrapper. No PK bytes are reported because upstream 4.0.0 has no public PK
  serialization.
- Raw output: `rustcrypto-ffi` example `zakura_bench`; JSONL is saved by
  `ci/bench_zakura.sh`.

## Observed values (single run, 2026-12-08)

| circuit | k | prepare ms | prove p50 ms | verify p50 ms | proof bytes |
|---|---:|---:|---:|---:|---:|
| cubic | 8 | 39.95 | 26.09 | 2.09 | 1440 |
| poseidon-preimage | 8 | 13.56 | 46.78 | 6.82 | 2240 |
| range-u64 | 8 | 10.81 | 31.93 | 2.21 | 1664 |
| range-u128 | 9 | 62.40 | 38.77 | 2.38 | 1728 |
| value-conservation | 9 | 24.34 | 69.92 | 2.64 | 2880 |
| merkle-membership-32 | 11 | 326.48 | 162.34 | 11.80 | 3072 |
| conditional-select | 8 | 7.34 | 24.43 | 1.71 | 1984 |
| equality-nonzero | 8 | 14.83 | 43.56 | 2.05 | 2432 |
| note-commitment | 8 | 20.97 | 33.82 | 2.72 | 2752 |
| nullifier | 8 | 31.26 | 35.30 | 2.04 | 2656 |
| arbitrary-depth-merkle | 11 | 161.23 | 228.37 | 13.31 | 3744 |

The JSONL in `docs/engineering/zakura-benchmark-latest.jsonl` is the matching
raw output. Values from different runs vary substantially (for example the
k=11 prepare time moved between ~160 and ~360 ms); do not treat individual
numbers as stable.

### `zakura-orbits-experimental` (one noisy run)

The same probe was run once with the upstream Pasta orbit/MSM feature
(`--features zakura-orbits-experimental`, 3 runs). Examples: cubic prove p50
~34.7 ms (verify ~2.3 ms), merkle-32 prove p50 ~170.9 ms (verify ~6.2 ms),
arbitrary-depth Merkle prove p50 ~211.2 ms (verify ~11.4 ms). These are within
run-to-run noise of the baseline above; **no speedup is claimed**. The feature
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
