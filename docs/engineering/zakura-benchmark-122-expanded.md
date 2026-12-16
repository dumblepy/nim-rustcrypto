# Zakura/Pasta T08/T09 拡張性能計測（#122、12 built-in + 3 external + lifecycle）

Status: **ローカルコンテナ計測証跡（2026-12-16）**。本レポートは実験的
Zakura/Pasta profile の性能・メモリ・lifecycle 観測結果であり、受入 gate、
本番 SLO、独立監査、暗号学的安全性の証明ではない。Browser、browser Worker、
`wasm32-unknown-unknown` 実行、ICP/canister、mobile の性能を主張しない。
`experimental / production-blocked` を維持する。

- 対象: Issue #122 追加実装指示書 T08a–c / T09a–c
- 基準 HEAD: `efbaa2b72925fc1f0b57e94dd30e5a69a63e1424`
- `rustcrypto-ffi/Cargo.lock` SHA-256:
  `ce5294a24ee26542237bd73cee6ed75d74b672d1e7bba29a43df2a19ddc6f672`
- 履歴保全: 既存の
  [`zakura-benchmark-122.md`](zakura-benchmark-122.md) と
  [`zakura-benchmark-122.jsonl`](zakura-benchmark-122.jsonl)
  （4 built-in、8 records）は編集せず基準履歴として保持した。
  `docs/engineering/zakura-benchmark-latest.jsonl` も上書きしていない。
- 生データ:
  - [`zakura-benchmark-122-expanded.jsonl`](zakura-benchmark-122-expanded.jsonl):
    74 records（built-in Native/WASI 24 + lifecycle Native/WASI 44 +
    external Native/WASI 6、schema `zakura-bench-122-v2`）
  - [`zakura-benchmark-122-rust-expanded.jsonl`](zakura-benchmark-122-rust-expanded.jsonl):
    Rust FFI probe 12 records（Native-only、schema `zakura-bench-122-v1` 互換の
    既存フィールド + T08 metadata）
- メモリ / lifecycle 詳細:
  [`zakura-memory-lifecycle-measurement.md`](zakura-memory-lifecycle-measurement.md)

## 1. 手法・再現コマンド

同一の Nim source `tests/wasi/zakura_bench.nim` を Native Linux x86_64 と
`wasm32-wasip1`（固定 Wasmer 7.6.0）に compile し、全 12 built-in 回路を各
profile の最小 reviewed `k` で計測した。外部回路は別 driver
`examples/zakura-external-circuit/nim/external_bench.nim` を同一 source として
Native / WASI で実行し、consumer-owned の 3 profile（`0x2_0002` / `0x2_0003` /
`0x2_0004`）を計測した。Native は `RAYON_NUM_THREADS=1` で single-thread
control とし、archive 自体は upstream multicore feature を含む。WASI は
single-thread の serial build である。

再現コマンド:

```sh
cd /application
bash -n ci/bench_zakura_native_wasi.sh
WASI_SDK_PATH=/tmp/opencode/wasi-sdk \
WASMER=/tmp/opencode/wasmer-extract/bin/wasmer \
  bash ci/bench_zakura_native_wasi.sh
# 既定出力: docs/engineering/zakura-benchmark-122-expanded.jsonl
# 全 12 built-in + lifecycle の 68 records を検証して書き出す。

bash -n ci/bench_zakura_external_native_wasi.sh
WASI_SDK_PATH=/tmp/opencode/wasi-sdk \
WASMER=/tmp/opencode/wasmer-extract/bin/wasmer \
ZAKURA_EXTERNAL_BENCH_OUT=/tmp/zakura-external.jsonl \
  bash ci/bench_zakura_external_native_wasi.sh
# 3 external profile × 2 target の 6 records を検証して出力する。

ZAKURA_BENCH_OUT=docs/engineering/zakura-benchmark-122-rust-expanded.jsonl \
  bash ci/bench_zakura.sh
```

`zakura-benchmark-122-expanded.jsonl` は上記 built-in script の 68 records と
external script の 6 records を連結したもの（`cat` 相当、重複なし）。各 script
は fail-closed で、toolchain / archive / compile / run / timeout / 0 cases /
schema / 型 / digest / size / statement / Native-WASI 一致 / Wasmer wait4 RSS /
lifecycle 欠落を検査する。Node/JS fallback は存在しない。

計測規約:

- `runs >= 20`, `warmup >= 2`、percentile は nearest-rank
  (`rank = ceil(pct*n/100)`, `index = max(0, min(n-1, rank-1))`)。
- 各 measured proof は `verify` と `verifyPinned` の双方で検証し、1 件でも
  false/raise なら fail。warmup も同様。
- `invalid_proof_verify_*` は最後の valid proof の最終 byte を反転し、`runs`
  回 `verify` が false を返すことを確認したコスト。
- `prepare_ms` は fresh handle の deterministic prepare。`prepare_scope` で
  process 初回 / 同一 process 内 params miss / params hit keygen を区別した。
  params cache hit でも handle ごとの deterministic keygen は実行される。
  `params_hit_keygen` は「params 生成が cache hit」の意味であり、keygen の
  省略ではない。
- 未知の区間は推定しない。Nim 公開 API が回路 gate/constraint 数や used rows
  を公開しないため、Nim 側 JSONL の `constraints` / `used_rows` /
  `constraint_count` / `gate_count` は `null` と理由付きで記録した。
  Rust FFI probe は `halo2_CircuitGates` の custom constraint polynomial 数と
  gate 数を実測して記録した。canonical VK/PK wire artifact は upstream
  `zakura-halo2-proofs` 4.0.0 に存在しないためサイズは `null` + 理由である。

### 環境・provenance

- Host: Linux `7.0.0-42-generic` x86_64 container、AMD EPYC Processor (with IBPB)、
  8 logical CPUs。cgroup `cpu.max = max 100000`、`memory.max = max`（明示的な
  CPU pinning / 周波数固定 / メモリ上限なし。共有コンテナのため値は変動する）。
- Toolchain: Nim `2.2.12`、`rustc 1.99.1 (58cf8f9c3 2026-10-13)`、
  `cargo 1.99.1 (5f94df478 2026-08-27)`、host triple
  `x86_64-unknown-linux-gnu`、Wasmer `7.6.0`、WASI SDK `35.0+m`
  （LLVM/clang `23.1.6-wasi-sdk`）。
- Built-in features `full,zakura` / profile label `zakura` / policy `any`。
  External は example-local の method-specific consumer staticlib（Native
  `67,036,126` B、wasm32-wasip1 `23,725,204` B）。
- Fixture revision:
  - built-in: `zakura-bench-builtin-synthetic-v2`（source 内決定論的合成
    witness/statement、witness bytes は非出力）
  - external: `zakura-external-consumer-fixtures-v1`、manifest SHA-256
    `ea776f2f73259c025e840513512fe0eed1d10b0e87de10c916a4d267a0feddf8`
    （公開 instances/digest pin のみ、witness なし）
- 記録された `measurement_date_utc`: built-in `2026-12-16T09:03:33Z`、
  external `2026-12-16T10:19:56Z`。
- 成果物サイズ: built-in WASI wasm `5,696,586` B / Native binary
  `10,982,568` B。external WASI wasm `5,368,454` B / Native binary
  `24,220,360` B。

## 2. Built-in 12 回路結果（同一 Nim source Native/WASI）

全 12 回路で Native/WASI の statement、security fields、circuit id/version/k、
domain rows、witness/instance shape、proof/public/params artifact bytes、
params/VK/PK digest、prepare scope、invalid rejection が完全一致した。
全 proof は両 target で `verify` / `verifyPinned` に合格し、tampered proof は
20/20 で `false`（例外なし）だった。

### Native（`RAYON_NUM_THREADS=1`、ms、p50/p95）

| circuit | id | k | prepare_ms | prepare scope | prove p50/p95 | verify p50/p95 | verifyPinned p50 | invalid p50/p95 | proof B | public B | params B |
|---|---:|---:|---:|---|---:|---:|---:|---:|---:|---:|---:|
| `cubic` | 1 | 8 | 97.341 | process_cold_params_miss_keygen | 69.411 / 80.209 | 4.924 / 6.167 | 4.912 | 4.625 / 5.159 | 1440 | 68 | 16516 |
| `poseidon-preimage` | 2 | 8 | 51.926 | params_hit_keygen | 90.306 / 108.694 | 5.217 / 6.254 | 5.243 | 5.204 / 5.418 | 2240 | 68 | 16516 |
| `range-u64` | 3 | 8 | 16.105 | params_hit_keygen | 62.085 / 90.085 | 4.533 / 7.276 | 4.510 | 4.229 / 4.772 | 1664 | 68 | 16516 |
| `value-conservation` | 4 | 9 | 177.504 | params_miss_in_process_keygen | 139.389 / 150.974 | 7.119 / 8.194 | 7.186 | 7.537 / 9.866 | 2880 | 100 | 32900 |
| `merkle-membership-32` | 5 | 11 | 1091.907 | params_miss_in_process_keygen | 555.393 / 671.163 | 23.820 / 27.650 | 22.319 | 22.122 / 24.249 | 3072 | 68 | 131204 |
| `range-u128` | 6 | 9 | 28.604 | params_hit_keygen | 101.182 / 110.813 | 6.996 / 10.377 | 7.268 | 6.362 / 7.234 | 1728 | 68 | 32900 |
| `conditional-select` | 7 | 8 | 18.672 | params_hit_keygen | 63.606 / 72.279 | 4.731 / 5.742 | 4.413 | 4.244 / 8.019 | 1984 | 68 | 16516 |
| `equality-nonzero` | 8 | 8 | 34.893 | params_hit_keygen | 69.102 / 98.954 | 4.660 / 6.221 | 5.123 | 4.710 / 6.795 | 2432 | 100 | 16516 |
| `note-commitment` | 9 | 8 | 79.029 | params_hit_keygen | 98.078 / 112.021 | 5.127 / 9.284 | 5.232 | 4.329 / 4.838 | 2752 | 132 | 16516 |
| `nullifier` | 10 | 8 | 63.056 | params_hit_keygen | 96.919 / 106.200 | 4.982 / 5.602 | 5.119 | 5.435 / 5.788 | 2656 | 100 | 16516 |
| `arbitrary-depth-merkle` | 11 | 11 | 523.974 | params_hit_keygen | 615.545 / 689.040 | 20.461 / 23.447 | 20.689 | 21.133 / 27.047 | 3744 | 100 | 131204 |
| `u128-conservation` | 12 | 11 | 547.683 | params_hit_keygen | 653.156 / 731.567 | 22.234 / 41.329 | 21.189 | 21.310 / 22.790 | 3936 | 164 | 131204 |

### Wasmer/WASI（wasm32-wasip1、ms、p50/p95）

| circuit | id | k | prepare_ms | prepare scope | prove p50/p95 | verify p50/p95 | verifyPinned p50 | invalid p50/p95 | proof B | public B | params B | linear max sampled pages |
|---|---:|---:|---:|---|---:|---:|---:|---:|---:|---:|---:|---:|
| `cubic` | 1 | 8 | 383.770 | process_cold_params_miss_keygen | 338.622 / 352.409 | 24.368 / 28.218 | 24.292 | 27.074 / 35.407 | 1440 | 68 | 16516 | 53 |
| `poseidon-preimage` | 2 | 8 | 272.552 | params_hit_keygen | 452.967 / 579.152 | 26.191 / 35.510 | 27.087 | 30.350 / 39.238 | 2240 | 68 | 16516 | 80 |
| `range-u64` | 3 | 8 | 78.182 | params_hit_keygen | 298.538 / 331.716 | 24.044 / 32.550 | 24.224 | 26.746 / 28.800 | 1664 | 68 | 16516 | 80 |
| `value-conservation` | 4 | 9 | 1085.443 | params_miss_in_process_keygen | 727.990 / 817.619 | 38.502 / 43.280 | 39.647 | 41.877 / 51.260 | 2880 | 100 | 32900 | 82 |
| `merkle-membership-32` | 5 | 11 | 5728.982 | params_miss_in_process_keygen | 2925.314 / 3204.482 | 110.135 / 138.063 | 109.307 | 105.858 / 116.705 | 3072 | 68 | 131204 | 481 |
| `range-u128` | 6 | 9 | 118.936 | params_hit_keygen | 465.700 / 493.724 | 37.168 / 44.234 | 37.830 | 35.601 / 44.869 | 1728 | 68 | 32900 | 481 |
| `conditional-select` | 7 | 8 | 111.179 | params_hit_keygen | 314.315 / 328.544 | 23.261 / 31.215 | 23.464 | 30.060 / 32.346 | 1984 | 68 | 16516 | 481 |
| `equality-nonzero` | 8 | 8 | 196.230 | params_hit_keygen | 352.988 / 435.657 | 25.302 / 32.568 | 25.003 | 24.608 / 28.603 | 2432 | 100 | 16516 | 481 |
| `note-commitment` | 9 | 8 | 393.198 | params_hit_keygen | 536.588 / 556.834 | 29.192 / 30.190 | 29.458 | 23.462 / 26.438 | 2752 | 132 | 16516 | 481 |
| `nullifier` | 10 | 8 | 314.523 | params_hit_keygen | 591.773 / 638.284 | 29.918 / 40.320 | 28.994 | 29.738 / 46.648 | 2656 | 100 | 16516 | 481 |
| `arbitrary-depth-merkle` | 11 | 11 | 3554.778 | params_hit_keygen | 3531.482 / 3811.201 | 119.609 / 142.523 | 116.813 | 108.051 / 121.624 | 3744 | 100 | 131204 | 602 |
| `u128-conservation` | 12 | 11 | 2884.072 | params_hit_keygen | 3457.000 / 3702.472 | 122.539 / 135.682 | 114.675 | 117.160 / 156.421 | 3936 | 164 | 131204 | 628 |

`linear max sampled pages` は benchmark source 内の計測専用
`__builtin_wasm_memory_size(0)` で prepare/warmup/prove/verify/invalid 後に
サンプリングした最大 page 数であり、`pages * 65536` が guest linear memory
capacity である（allocator 使用量や host RSS ではない）。WASI 全体の
sampled max は `628 pages = 41,156,608 B`。詳細は
[`zakura-memory-lifecycle-measurement.md`](zakura-memory-lifecycle-measurement.md)。

## 3. External 3 profile 結果（同一 Nim source Native/WASI）

consumer-owned の compile-time approved 外部回路で、built-in ID には登録されて
いない。public fixture instances と vk/params digest pin は checked-in fixture
に一致し、deterministic synthetic witness はメモリ上のみで構築・非出力である。
全 proof を `verify` と `verifyPinned` で検証し、tampered proof 20/20 拒否、
double release 拒否を確認した。Native/WASI で statement、circuit
id/version/digest、witness/instances/proof/params bytes、params/VK/PK digest、
prepare scope が一致した。

| target | circuit | id | k | prepare_ms | prepare scope | prove p50/p95 | verify p50/p95 | verifyPinned p50 | invalid p50/p95 | proof B | public B | params B | linear max sampled pages |
|---|---|---|---:|---:|---|---:|---:|---:|---:|---:|---:|---:|---:|
| native | `two-path-u128` | `0x20002` | 14 | 13004.666 | process_cold_params_miss_keygen | 7121.877 / 7712.802 | 130.186 / 149.315 | 129.365 | 128.956 / 152.425 | 7232 | 164 | 1048708 | n/a |
| native | `two-path-u128-prf` | `0x20003` | 14 | 7877.168 | params_hit_keygen | 7767.475 / 8474.325 | 134.733 / 168.907 | 133.810 | 121.252 / 133.608 | 7744 | 228 | 1048708 | n/a |
| native | `prf` | `0x20004` | 8 | 146.633 | params_miss_in_process_keygen | 88.228 / 102.321 | 4.584 / 5.677 | 4.599 | 4.538 / 5.652 | 2848 | 68 | 16516 | n/a |
| wasi | `two-path-u128` | `0x20002` | 14 | 69209.028 | process_cold_params_miss_keygen | 36317.792 / 38013.503 | 641.629 / 731.594 | 634.577 | 648.933 / 761.645 | 7232 | 164 | 1048708 | 7764 |
| wasi | `two-path-u128-prf` | `0x20003` | 14 | 41550.031 | params_hit_keygen | 39372.652 / 41091.479 | 663.023 / 739.765 | 645.913 | 652.290 / 706.820 | 7744 | 228 | 1048708 | 8465 |
| wasi | `prf` | `0x20004` | 8 | 678.241 | params_miss_in_process_keygen | 484.062 / 554.207 | 25.389 / 31.976 | 25.730 | 24.830 / 30.789 | 2848 | 68 | 16516 | 8465 |

External fixture の `vk_digest` / `params_digest` は raw JSONL に全行記録した。
`0x2_0002` と `0x2_0003` の params digest は k=14 で同一
`252d5beb2333297f0c504c7e695a4f1f65d838515d4a08a5902c7581653952f5`、
`prf` は k=8 で
`d8f7f29d5d81a0195cbbb72ac40cad4bdd4e2a501d946635d2e986603c676f64`。
External の canonical VK/PK wire artifact は存在しないため `null`、params
artifact は既存 core C ABI sizing root 経由で実測した。

## 4. Rust FFI probe 12 回路（Native-only、別 probe）

`bash ci/bench_zakura.sh` を
`ZAKURA_BENCH_OUT=docs/engineering/zakura-benchmark-122-rust-expanded.jsonl`
で実行し、exit 0、12 records を検証した（`runs=20`, `warmup=2`）。これは
same-source Native/WASI 比較ではなく Native-only probe である。constraint
metadata は `halo2_CircuitGates` の custom constraint polynomials / gate 数で
あり、used rows そのものではない（`used_rows: null`）。

| circuit | id | k | prepare_ms | prove p50/p95 | verify p50/p95 | proof B | public B | constraints | gates | prepare scope |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---|
| `cubic` | 1 | 8 | 50.56 | 29.80 / 44.00 | 2.19 / 6.35 | 1440 | 68 | 1 | 1 | process_cold_params_miss_keygen |
| `poseidon-preimage` | 2 | 8 | 22.45 | 41.82 / 50.83 | 2.42 / 6.98 | 2240 | 68 | 10 | 3 | params_hit_keygen |
| `range-u64` | 3 | 8 | 6.85 | 32.54 / 77.26 | 2.53 / 7.17 | 1664 | 68 | 3 | 3 | params_hit_keygen |
| `range-u128` | 6 | 9 | 69.32 | 59.72 / 71.70 | 4.18 / 8.49 | 1728 | 68 | 3 | 3 | params_miss_in_process_keygen |
| `value-conservation` | 4 | 9 | 39.80 | 89.68 / 116.51 | 3.95 / 12.15 | 2880 | 100 | 5 | 5 | params_hit_keygen |
| `merkle-membership-32` | 5 | 11 | 430.33 | 204.34 / 297.99 | 8.88 / 16.46 | 3072 | 68 | 13 | 4 | params_miss_in_process_keygen |
| `conditional-select` | 7 | 8 | 10.74 | 32.08 / 55.85 | 2.85 / 7.59 | 1984 | 68 | 2 | 1 | params_hit_keygen |
| `equality-nonzero` | 8 | 8 | 12.84 | 42.93 / 66.55 | 2.34 / 7.89 | 2432 | 100 | 6 | 1 | params_hit_keygen |
| `note-commitment` | 9 | 8 | 39.96 | 46.73 / 94.64 | 2.81 / 8.32 | 2752 | 132 | 10 | 3 | params_hit_keygen |
| `nullifier` | 10 | 8 | 57.09 | 46.34 / 55.45 | 2.52 / 3.73 | 2656 | 100 | 10 | 3 | params_hit_keygen |
| `arbitrary-depth-merkle` | 11 | 11 | 238.62 | 227.15 / 282.46 | 8.21 / 18.40 | 3744 | 100 | 21 | 6 | params_hit_keygen |
| `u128-conservation` | 12 | 11 | 206.99 | 223.35 / 273.62 | 7.97 / 18.96 | 3936 | 164 | 16 | 7 | params_hit_keygen |

## 5. Memory / lifecycle 概要

- Built-in Native 単一 process（12 circuits + lifecycle）の peak RSS:
  `48,864 KiB`（fresh Python helper の `RUSAGE_CHILDREN.ru_maxrss`、Linux KiB）。
- Built-in Wasmer 単一 process（12 circuits + lifecycle）の peak RSS:
  `194,408 KiB`（isolated Python child が Wasmer のみを fork/exec し
  `wait4(2)` の `rusage.ru_maxrss` を取得。build/compiler 子 process は不含）。
- WASI guest linear memory sampled max: `628 pages = 41,156,608 B`
  （benchmark-only `memory.size` sampling、capacity であり allocator 使用量・
  host RSS ではない）。
- Lifecycle probe（main benchmark 後、同一 process）:
  - k=8/9 の 4 live handles を open→prove/verify→release。Native は
    `VmRSS 33,380 -> 33,404 -> 40,092 KiB`、`VmHWM 48,864 KiB`（main の peak
    が保持され、release で OS RSS は必須に減らない）。WASI は main 終了時の
    grow-only `628 pages` を維持し、release で縮まないことを確認。
  - params cache eviction exercise として cubic k=8,9,10,11,12 を prepare し
    k=8,9 を revisit。k=12 では Native prepare `1527.349 ms`、WASI
    `7538.969 ms`。cache は count 4 / 16 MiB serialized body bytes 上限で、
    5 個目の k で少なくとも 1 entry が evict される。内部 cache stats は Nim
    公開 API から観測できないため、eviction は文書化された LRU 方針に基づく
    sequence として記録し、実際の内部 entry 状態を捏造していない。
    T03 の 16 MiB は serialized params body の管理上限であり、RSS/PK/VK/Arc
    の実メモリ上限ではない。詳細と全 22×2 lifecycle records は
    [`zakura-memory-lifecycle-measurement.md`](zakura-memory-lifecycle-measurement.md)。
- External Native peak RSS `555,056 KiB`、Wasmer peak RSS `690,840 KiB`、
  WASI sampled linear max `8465 pages = 554,762,240 B`（k=14 の 2 profile が
  支配的）。k=14 の一時 allocation が大きく、host RSS と guest capacity は
  別指標である。

## 6. 5 s warm p95 参考目標の分析

Built-in 12 回路は Native/WASI とも warm prove/verify p95 が 5 s 未満で、
最大は WASI `u128-conservation` prove p95 `3702.472 ms` だった。これは参考目標
内だが、ローカル単発計測であり SLO ではない。

一方、**external k=14 の 2 profile は 5 s 参考目標を超過**した:

| target | circuit | prove p95 | verify p95 | 5s 超過 |
|---|---|---:|---:|---|
| native | `two-path-u128` | 7712.802 ms | 149.315 ms | prove |
| native | `two-path-u128-prf` | 8474.325 ms | 168.907 ms | prove |
| wasi | `two-path-u128` | 38013.503 ms | 731.594 ms | prove |
| wasi | `two-path-u128-prf` | 41091.479 ms | 739.765 ms | prove |

原因分析（実測ベース、推定値で穴埋めしない）:

- k=14 は domain rows `16,384` で、k=8 の 64 倍の domain。2 本の depth-32
  Poseidon Merkle path と u128 conservation を含み、composite はさらに 2 回の
  keyed PRF を同一 proof に含むため、keygen と prover の FFT/MSM/Poseidon
  assignment が支配的である。Native prepare も 13.0 s / 7.9 s、WASI prepare は
  69.2 s / 41.6 s を要した。
- 本計測は Native を `RAYON_NUM_THREADS=1` に固定した single-thread control
  であり、upstream multicore の並列速度を使っていない。WASI は従来どおり
  single-thread serial build である。よって Native/WASI 差は主に Wasmer の
  guest 実行オーバーヘッドと単一 thread 実行の差であり、Browser/ICP/別 runtime
  の性能を示さない。
- 制約・`k`・回路は性能のために弱めていない。T11 の最適化評価どおり
  `orbits` / Udon / Bento は既定採用せず、parallel 既定化もしていない。
- 5 s 参考目標超過への対応は、別途 ADR で k=14 external profile の位置づけ
  （重い opt-in profile として明示 / 将来の最適化採用判断）を記録する必要が
  ある。本担当の許可ファイル範囲は engineering docs と benchmark scripts に
  限定されるため、`docs/adr/` への新規 ADR は作成していない。これは未完了の
  フォローアップとして明記する。
  - **現行注記（2026-12-16、T18/T20c 追補）:** 上記の「ADR 未作成フォローアップ」は
    [`ADR-0129-zakura-highload-optin-profile.md`](../adr/ADR-0129-zakura-highload-optin-profile.md)
    および [`zakura-profiling-optimization-122.md`](zakura-profiling-optimization-122.md) /
    [`zakura-highload-profiling-122.jsonl`](zakura-highload-profiling-122.jsonl) の
    T18 profiling 記録で解消した。k=14 external 2 profile は重い opt-in profile として
    維持し、T18 formal candidate は Native default multicore で prove p50/p95
    1,396/1,849 ms・1,556/1,784 ms（本節の T08 single-worker baseline 7,122/7,713 ms・
    7,767/8,474 ms から短縮）、WASI/single-worker は 5s 参考目標を超過するが安全性・制約・
    k は弱めない。5s は SLO ではなく、本節の履歴数値は上書きしない。
  - **T19 after measurement ポインタ:** T19 weighted budget 実装後の lifecycle 計測は
    [`zakura-resource-admission.md`](zakura-resource-admission.md) に記録した（after Native
    peak 49,044 KiB / Wasmer 191,108 KiB / 629 pages、68 records exit 0）。before
    （本節/T09 の `efbaa2b` 計測）と after は scope が異なるため、RSS 差分として主張しない。
    budget units は RSS 保証ではない。

## 7. 検証結果

- `bash -n ci/bench_zakura.sh ci/bench_zakura_native_wasi.sh ci/bench_zakura_external_native_wasi.sh`: PASS
- built-in script: exit 0、68 records（Native/WASI 各 12 circuit + 22 lifecycle）、
  schema v2 / 型 / digest / size / statement / RSS / linear memory 検証 PASS。
- external script: exit 0、6 records（Native/WASI 各 3 external profile）、
  独立 fixture manifest pin / digest / size / statement 一致 / RSS / linear
  memory 検証 PASS。k=14 の実測は約 38 分を要したが、runs=20 / warmup=2 を
  維持して完走した。
- `bash ci/bench_zakura.sh`: exit 0、12 records、schema 互換 + 新 metadata 検証 PASS。
- 結合 raw JSONL `zakura-benchmark-122-expanded.jsonl`: 74 records、重複なし、
  JSON parse 可能。Rust raw JSONL: 12 records。

## 8. 限界・非主張

- 単一コンテナ・単発 session の測定で CPU pinning / 周波数固定 / 他負荷隔離は
  ない。数値は run-to-run で変動し、安定 SLA ではない。
- Native `peak_rss_kib` は 1 process 全体（12 circuits + lifecycle）の peak で
  あり per-circuit ではない。Wasmer `peak_rss_kib` も 1 Wasmer process 全体で
  あり per-circuit ではない。lifecycle の Native `VmRSS`/`VmHWM` は sample
  時点であり、release 後に OS RSS が減ることを必須としない（allocator reserve）。
- WASI linear memory は benchmark source 内の計測専用 `memory.size` で離散
  サンプリングした capacity であり、正確な allocator 使用量や瞬間的最大値では
  ない。grow-only なので release 後も page 数は減らない。計測 hook は製品 ABI
  に入っていない。
- Nim 側 `constraints` / `used_rows` は公開 API 非露出のため `null`。Rust probe
  の constraint/gate 数は custom constraint polynomials / gate 数であり、used
  rows や実行時間の内訳そのものではない。
- canonical VK/PK wire artifact は upstream blocker のまま `null`。
- Browser、browser Worker、Node/JS、`wasm32-unknown-unknown` 実行、ICP/canister、
  mobile、MT/JIT の性能主張は行わない。Bare Wasm は build-only の別 gate。
- 本証跡は独立監査・production approval ではない。experimental /
  production-blocked を維持する。
