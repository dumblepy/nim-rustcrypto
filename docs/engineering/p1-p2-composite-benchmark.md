# P1 / P2 composite native benchmark (H5)

> **Historical / superseded（ADR-0126）:** 本書は旧テスト基盤・旧ランタイム時点の記録である。
> 記載された Node / Node WASI / Chromium Worker / Playwright / wasm-bindgen /
> PocketIC のコマンド・実行結果・測定値は歴史的証跡として保持し、現在のテスト実行経路や
> 継続保証ではない。現在の手順は [test-platform-runbook.md](test-platform-runbook.md)、対応範囲は [wasi-capability-table](wasi-capability-table.md) を参照する。
> Wasmer/WASI は Browser / Web Crypto / ICP host API / PocketIC の実行を保証しない。


P1 `SpendU128`（Goldilocks external AIR）と P2 `TwoPathU128Circuit`（Pasta/Zakura
external circuit）の native prove/verify 計測記録。H5 の「実測」に対する evidence
であり、性能目標の達成宣言や本番 SLA ではない。

- 対象は **example（consumer 側の複合回路）** であり、library の product API ではない。
- 本計測は `--release` のみを evidence とする。debug build の値は benchmark として扱わない。
- proof は毎回 OS CSPRNG を使う。witness と public statement は deterministic fixture。
- すべての measured sample の proof を prove 直後に verify し、20/20 成功した。
- 計測用に library source は変更していない。

## 実行環境

| 項目 | 値 |
|---|---|
| date (UTC) | 2026-12-11T01:03:21Z (P1), 2026-12-11T01:05:07Z (P2) |
| commit | `7226085fa168e6d2ca56b6207fb60835d7e892bc` |
| toolchain | `rustc 1.99.1 (58cf8f9c3 2026-10-13)` / `cargo 1.99.1 (5f94df478 2026-08-27)` |
| host (uname) | `Linux 3e9abb3f33a6 7.0.0-42-generic #42~24.04.1-Ubuntu SMP PREEMPT_DYNAMIC Mon Oct 19 14:43:01 UTC 2 x86_64 GNU/Linux` |
| CPU | AMD EPYC Processor (with IBPB), 8 vCPU (`nproc` = 8) |
| memory | 23 GiB total（計測時の peak RSS は未計測） |

## 実行コマンド

```sh
cd /application/examples/plonky3-external-air
cargo run --locked --release --example bench_spend_u128

cd /application/examples/zakura-external-circuit
cargo run --locked --release --example bench_two_path_u128
```

既定値は warm-up 2、measured runs 20。`WARMUP` / `RUNS` で変更できる
（warm-up は 2 未満に設定しても 2 に clamp される）。benchmark は 1 行の JSON
result（`kind":"result"`）と、stderr の人間向け要約を出力する。

## P1: Goldilocks `SpendU128`

- AIR: `air_id = 6`, `air_revision = 1`
- trace: 128 rows × 647 columns
- public values: 25
- symbolic base constraints: **2043**
  （`p3_air::get_symbolic_constraints`。descriptor の `constraint_count_bound` は 8192）
- proof bytes: **518,955**
- public bytes: **262**（`application::encode_public_values` の envelope）

| operation | p50 (ms) | p95 (ms) | mean (ms) |
|---|---:|---:|---:|
| prove | 3620.587 | 4125.132 | 3656.635 |
| verify | 30.249 | 32.461 | 30.490 |

- warm-up: 2, measured runs: 20
- all measured proofs verified: **true**
- invalid-proof rejection (最後の proof byte を 1 bit 反転した 1 sample): rejected,
  **1.994 ms**（単一 sample。分布ではない）

## P2: Pasta `TwoPathU128Circuit`

- circuit: `circuit_id = 131074` (`0x2_0002`), version 1, `k = 14`
- public instances: 4 values（`root`, `total_in`, `total_out`, `fee`）
- witness bytes: 2256
- constraint count: **41 custom constraint polynomials / 16 gates**
  - `halo2_proofs::dev::CircuitGates` の `Total custom constraint polynomials` と
    `Total gates`。halo2 の private な `ConstraintSystem` 内部値ではなく、公開 API から
    取得できる cost view。`num_constraints()` そのものではない。
- proof bytes: **7,232**
- public bytes: **164**（`encode_external_instances` の canonical instance envelope）

| operation | p50 (ms) | p95 (ms) | mean (ms) |
|---|---:|---:|---:|
| prove | 2063.554 | 2312.100 | 2072.622 |
| verify | 45.293 | 55.242 | 46.073 |

- warm-up: 2, measured runs: 20
- all measured proofs verified: **true**
- invalid-proof rejection (最後の proof byte を 1 bit 反転した 1 sample): rejected,
  **50.500 ms**（単一 sample。分布ではない）

## 計測上の注意

- 上記は単一 host・最終実行 series の数値であり、CPU 負荷、周波数、OS scheduler、
  allocator 状態で変動する。再現時は同じ `--release` と `--locked` を使う。
- prove は proof 生成ごとに CSPRNG を使うため、proof の内容や長さは run 間で
  同一とは限らない。
- P1 の constraint count は AIR の symbolic base constraints。P2 は halo2 の
  custom constraint polynomials であり、両者は定義が異なるため直接比較しない。
- invalid-proof rejection は「改ざん proof を拒否できること」の smoke であり、
  拒否コストの分布や worst-case を測ったものではない。
- 本結果は P1/P2 example の experimental composite の測定であり、product API、
  本番 SLA、security level、production readiness を意味しない。

## NOT MEASURED

以下は今回の harness では測定していない。未実行の値を推定・流用しない。

- WASM / Browser Worker
- ICP / PocketIC（instructions, heap, cycles, ingress）
- mobile 実端末
- peak RSS / linear memory
- cold load / keygen / setup 時間（P2 の `prepare_external` は prove timer 外）
- 並列実行・multi-thread scaling
- cross-runtime verify（Native 以外）
- 長期間・反復 stress、fuzz、resource cap 境界

## 変更ファイル

- `examples/plonky3-external-air/examples/bench_spend_u128.rs`（新規）
- `examples/zakura-external-circuit/examples/bench_two_path_u128.rs`（新規）
- `docs/engineering/p1-p2-composite-benchmark.md`（本ファイル）

既存の library source、AIR/circuit 定義、fixture は変更していない。
