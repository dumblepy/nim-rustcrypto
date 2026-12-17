# Halo2 KZG/BN254 → Pasta IPA migration Native/WASI benchmark（#121）

Status: **ローカルコンテナ計測証跡（2026-12-16）**。本レポートは実験的
`halo2-kzg-migration` profile（`single` / `multi`）の性能・サイズ・メモリ観測結果であり、
受入 gate の代替、本番 SLO、独立監査、暗号学的安全性の証明ではない。
**experimental / unaudited / production-blocked** を維持する。

- 生データ: [`halo2-kzg-migration-benchmark.jsonl`](halo2-kzg-migration-benchmark.jsonl)
  （4 records = 2 profiles × Native/WASI、schema `halo2-kzg-migration-bench-v1`）
- 同一 Nim source:
  [`examples/halo2-kzg-migration/nim/bench.nim`](../../examples/halo2-kzg-migration/nim/bench.nim)
- 再現 script（fail-closed、実行可能）:
  [`ci/bench_halo2_kzg_migration.sh`](../../ci/bench_halo2_kzg_migration.sh)
- 既存 fixture 相互運用 gate（本 benchmark では代替しない）:
  [`ci/test_halo2_kzg_migration.sh`](../../ci/test_halo2_kzg_migration.sh)

## 1. 実行コマンドと環境

```sh
cd /application
bash -n ci/bench_halo2_kzg_migration.sh
WASI_SDK_PATH=/tmp/opencode/wasi-sdk \
WASMER=/tmp/opencode/wasmer-extract/bin/wasmer \
HALO2_KZG_BENCH_RUNS=20 \
HALO2_KZG_BENCH_WARMUP=2 \
  bash ci/bench_halo2_kzg_migration.sh
```

結果: exit 0、`4` records を検証して
`docs/engineering/halo2-kzg-migration-benchmark.jsonl` に書き出し。

- Commit: `86323076fabc6a2166ce3fa290cf6baaa49d79f6`
- `rustcrypto-ffi/Cargo.lock` SHA-256:
  `ce5294a24ee26542237bd73cee6ed75d74b672d1e7bba29a43df2a19ddc6f672`
- `examples/halo2-kzg-migration/Cargo.lock` SHA-256:
  `ee11432b058040a602d2e152c4759ab63b436356f808eccf2f7c2eddf15368eb`
- Fixture revision: `halo2-kzg-migration-pasta-ipa-fixtures-v1`、manifest SHA-256:
  `1e62febae78ffb792c9e6c630113b6fc0f58f3db8638446500be83bdd0dcf92d`
- Host: Linux `7.0.0-42-generic` x86_64 container、CPU `AMD EPYC Processor (with IBPB)`、
  8 logical CPUs。cgroup `cpu.max = max 100000`、`memory.max = max`。
  `/proc/meminfo` の `MemTotal = 24,604,100 KiB`、計測時 `MemAvailable = 5,058,808 KiB`。
  共有コンテナであり CPU pinning / 周波数固定 / 他負荷隔離はない。
- Toolchain:
  - Nim `Nim Compiler Version 2.2.12 [Linux: amd64]`
  - Rust `rustc 1.99.1 (58cf8f9c3 2026-10-13)` / `cargo 1.99.1 (5f94df478 2026-08-27)`
  - host triple `x86_64-unknown-linux-gnu`
  - Wasmer `wasmer 7.6.0`
  - WASI SDK `35.0+m`（LLVM/clang `23.1.6-wasi-sdk`）
- Features: `halo2-kzg-migration` example の default prover（`rustcrypto-ffi` feature `zakura`）。
  Native は `zakura-halo2-proofs` の `batch,multicore` を compile しつつ
  `RAYON_NUM_THREADS=1` の single-worker control、WASI は `batch` のみの serial build。
- 計測日時（UTC）: `2026-12-16T23:41:23Z`

## 2. Schema・計測条件

- Schema: `halo2-kzg-migration-bench-v1`、record type
  `halo2-kzg-migration-profile`（既存 #122 external bench の規約を踏襲）。
- 測定: `runs = 20`、`warmup = 2`。percentile は nearest-rank
  （`rank = ceil(pct * n / 100)`、`index = max(0, min(n-1, rank-1))`）。
- 各 profile は fresh handle で prepare を 3 回実施:
  - 1 回目 = cold first prepare（`prepare_ms`、params cache miss、
    deterministic keygen。`single` は process 初回なので
    `process_cold_params_miss_keygen`、`multi` は先行 profile 後なので
    `params_miss_in_process_keygen`）。
  - 2・3 回目 = 同一 k の warm prepare（`prepare_warm_*`、params cache hit、
    ただし fresh handle ごとの deterministic keygen は実行）。cold/warm handle の
    params/VK/PK digest 一致を検証し、benchmark 本体は warm handle を使用。
  - 3 回の prepare 後に extra/cold handle を release し、double release 拒否を確認。
- warmup 2 回と measured 20 回の全 proof を `verify` と `verifyPinned` の双方で検証。
  proof 長（single 1280 B / multi 1920 B）と `RCZKURPF` magic を毎回確認。
- tampered proof: 最後の valid proof の最終 byte を反転し、20 回すべて
  `verify` が `false`（例外なし）を返すことを確認し、そのコストを計測。
  `verifyPinned` でも tampered proof が `false` になることを確認。
- 公開 instance / VK / params digest pin は checked-in fixture を `staticRead` で埋め込み、
  handle digest と一致を検証。synthetic witness（`x=42`, `start=1`）はメモリ上のみで
  構築し、ディスク・ログ・JSONL に出力しない。
- `params_artifact_bytes` は self-contained consumer staticlib 内に存在する既存 core C ABI
  `rustcrypto_zakura_params_artifact` の sizing で実測（single `16,516` B、
  multi `65,668` B、式 `64 + 4 + (((1 << k) * 2) + 2) * 32` と一致）。
  canonical VK/PK wire artifact は upstream `zakura-halo2-proofs` 4.0.0 に存在しないため
  `vk_artifact_bytes` / `pk_artifact_bytes` は `null` + 理由を記録。
- Native peak RSS は隔離 Python helper が direct child を fork/exec し
  `wait4(2)` の `rusage.ru_maxrss`（Linux KiB）で取得。Wasmer 側も同じ helper で取得。
  WASI guest linear memory は benchmark 専用 hook
  `__builtin_wasm_memory_size(0)` による離散サンプリング最大 page 数（capacity、
  allocator 使用量ではない、grow-only、製品 ABI ではない）。
- Security model: `classical-128-bit target; transparent Pasta IPA; not post-quantum;
  experimental/unaudited`。statement / rows は fixture manifest と回路 source に固定
  （single: 1 constrained advice cell、multi: 256 constrained rows、domain rows は
  `2^k`）。gate/constraint 詳細数は Nim 公開 API 非露出のため主張しない。

## 3. Profile 定義

| circuit | id | version | k | rows | domain rows | witness | public instance columns | public values | proof | instances |
|---|---:|---:|---:|---:|---:|---:|---|---:|---:|---:|
| `single` | `0x2_1001` (`135169`) | 1 | 8 | 1 | 256 | 32 B | `[1]` | 1 | 1,280 B | 68 B |
| `multi` | `0x2_1002` (`135170`) | 1 | 10 | 256 | 1,024 | 32 B | `[2,2]` | 4 | 1,920 B | 168 B |

- `single` statement: `k=8 witness x=42 (canonical Fp), public instance column 0 = [42],
  one constrained advice cell equal to instance 0`
- `multi` statement: `k=10 witness start=1 (canonical Fp), 256 rows advice0[r]=start+r
  and advice1[r]=2*advice0[r], public instance columns [1,2] and [2,4]`
- Circuit digests: single `a1…a1` (32 B)、multi `b2…b2` (32 B)。
- VK digests:
  - single `aed476d7fd21ed9053d6851f55f1e37d26bfe190fae29b29c624ea1c2b1bdf7d`
  - multi `73324097f2e73c3b139cdeb22e7aef77800b4bf4cb3f891e30c78c4663dbfb34`
- Params digests:
  - single `d8f7f29d5d81a0195cbbb72ac40cad4bdd4e2a501d946635d2e986603c676f64`
  - multi `a7615f171200a78c26b00f33b7a0a1e44ae9261d83dcaeb50c7d24749daaf64d`
- PK digests（handle digest kind 2、サイズは `null`）:
  - single `ac35de912e70e62375a08fe5db596233b80a0afe637b8442e9ac4fd0cd0e0b6c`
  - multi `88f722e12d3262064b460bcb877f534ed6871c994cf23af82fccce339b70f602`

## 4. 結果（ms、p50/p95、runs=20 / warmup=2）

### Native（Linux x86_64、`RAYON_NUM_THREADS=1`）

| circuit | k | rows | prepare cold | prepare warm mean (min/max) | prove p50/p95 | verify p50/p95 | verifyPinned p50/p95 | invalid verify p50/p95 | proof B | public B | params B |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| `single` | 8 | 1 | 73.648 | 9.073 (9.008 / 9.137) | 58.836 / 82.485 | 4.646 / 7.031 | 4.438 / 14.325 | 4.915 / 5.151 | 1,280 | 68 | 16,516 |
| `multi` | 10 | 256 | 307.031 | 50.137 (48.977 / 51.297) | 175.633 / 218.530 | 12.020 / 15.915 | 11.302 / 13.992 | 11.731 / 14.174 | 1,920 | 168 | 65,668 |

- Native process peak RSS: `16,908 KiB`（both profiles を含む単一 process 全体、wait4(2)）。
- Native linear memory pages/bytes: `null`（理由: Native host process に Wasm linear memory なし）。

### Wasmer/WASI（wasm32-wasip1、serial）

| circuit | k | rows | prepare cold | prepare warm mean (min/max) | prove p50/p95 | verify p50/p95 | verifyPinned p50/p95 | invalid verify p50/p95 | proof B | public B | params B | linear pages max sampled |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| `single` | 8 | 1 | 365.664 | 42.603 (41.254 / 43.952) | 281.398 / 342.900 | 22.921 / 27.338 | 21.790 / 36.135 | 22.285 / 25.855 | 1,280 | 68 | 16,516 | 50 (3,276,800 B) |
| `multi` | 10 | 256 | 1,850.764 | 297.099 (279.876 / 314.323) | 956.515 / 1,080.935 | 59.829 / 74.147 | 60.679 / 76.294 | 107.853 / 165.185 | 1,920 | 168 | 65,668 | 94 (6,160,384 B) |

- Wasmer host process peak RSS: `156,780 KiB`（both profiles を含む単一 Wasmer run subprocess、wait4(2)）。
- WASI guest linear memory sampled max: `94 pages = 6,160,384 B`
  （benchmark-only `memory.size` sampling、capacity であり allocator 使用量・host RSS ではない）。
- 参考: 全 4 records で warm prove/verify p95 は 5 s 未満（`warm_p95_over_5s_count=0`）。
  5 s は設計上の参考値であり SLO ではない。

### 成果物サイズ

| artifact | bytes |
|---|---:|
| WASI benchmark wasm (`bench.wasm`) | `5,015,453` |
| Native benchmark binary | `24,049,392` |
| Native migration consumer staticlib | `68,151,966` |
| wasm32-wasip1 migration consumer staticlib | `23,166,208` |

## 5. 検証結果・target 整合性

- Script fail-closed 検証 PASS: 必須 tool、`wasi_validate_toolchain`、fixture manifest の
  revision/schema/bytes/sha256/digest/magic、consumer staticlib 2 target build、
  manifest resolver の target 選択（linux-x86_64 / wasm32-wasip1、未対応 target 拒否、
  `--whole-archive` 不在）、WASI import の `wasi_snapshot_preview1` 限定と
  `undefined_weak:` 不在、helper の hard timeout / exit 0 / wait4 RSS、4 records の
  schema/型/runs/warmup/digest/size/statement/rows/linear-memory を検査。
- Native/WASI で schema、scheme/curve、profile/security fields、circuit id/version/digest、
  fixture revision、k/domain_rows/rows、statement、witness bytes、instance shape/values、
  proof bytes、public instances bytes、params artifact bytes、VK/params/PK digest、
  prepare scope/cache state、invalid rejection/double release flags が一致。
- 各 target の全 warmup + measured proof が `verify` / `verifyPinned` に合格し、
  tampered proof は 20/20 で拒否、pinned tampered rejection も確認、double release 拒否を確認。
- Native/WASI の生成 proof は各 target 内で生成・検証済み。両 target 間の fixture interop
  （`--emit` / `--verify-dir` による Native→WASI / WASI→Native 相互検証）は
  `ci/test_halo2_kzg_migration.sh` が担当しており、本 benchmark は代替しない。

## 6. 限界・非主張

- 単一コンテナ・単発 session の測定で CPU pinning / 周波数固定 / 他負荷隔離はなく、
  値は run-to-run で変動する。ローカル証跡であり SLO・性能保証ではない。
- Native peak RSS / Wasmer peak RSS はそれぞれ 2 profile を含む process 全体の peak で
  あり per-profile ではない。Native は `RAYON_NUM_THREADS=1` の single-worker control、
  WASI は serial build であり、upstream multicore Native 性能や別 runtime 性能ではない。
- WASI linear memory は離散サンプリングした capacity であり、正確な allocator 使用量や
  瞬間的最大値ではない。計測 hook は benchmark source 内のみで製品 ABI ではない。
- canonical VK/PK serialization は upstream `zakura-halo2-proofs` 4.0.0 に存在しないため
  VK/PK artifact size は `null`。params artifact は既存 core C ABI 経由の実測。
- 本 profile は experimental / unaudited / production-blocked であり、
  古典 128-bit target の透明 Pasta IPA（耐量子ではない）。
- Browser、browser Worker、Node/JS、`wasm32-unknown-unknown` 実行、ICP/canister、
  mobile、MT/JIT の実行・性能は主張しない。Bare Wasm は別 gate の build-only 検証。
