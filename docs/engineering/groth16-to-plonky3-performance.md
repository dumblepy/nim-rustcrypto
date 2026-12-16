# Groth16/R1CS から Plonky3 external AIR への移行: 性能比較測定

> **Historical / superseded（ADR-0126）:** 本書は旧テスト基盤・旧ランタイム時点の記録である。
> 記載された Node / Node WASI / Chromium Worker / Playwright / wasm-bindgen /
> PocketIC のコマンド・実行結果・測定値は歴史的証跡として保持し、現在のテスト実行経路や
> 継続保証ではない。現在の手順は [test-platform-runbook.md](test-platform-runbook.md)、対応範囲は [wasi-capability-table](wasi-capability-table.md) を参照する。
> Wasmer/WASI は Browser / Web Crypto / ICP host API / PocketIC の実行を保証しない。


- 日付: 2026-12-09
- 対象 branch rule: #119 H2（Plonky3 性能比較）
- 位置づけ: **single-machine / development fixture の実測記録**。
  本番 SLA、性能承認、第三者監査、暗号学的 security 評価ではない。
- 実証用 crate: `examples/plonky3-external-air`
- ベンチマーク: `examples/plonky3-external-air/examples/bench.rs`

> 本測定は移行先 AIR の実装と API の挙動を確認するための開発計測である。
> 数値は同じマシン・同じ作業ツリー・同じ `Cargo.lock` での再現を目的とし、
> 他ハードウェア、本番負荷、モバイル、browser、ICP の性能を代表しない。

---

## 0. 測定条件

| 項目 | 値 |
|---|---|
| commit HEAD | `ad8f3f60b8bf4d37e0da3994bfef45a94f2daf6a` |
| working tree | dirty（H1 等、本タスクが所有しない進行中の変更を含む） |
| date | 2026-12-09 |
| toolchain | `rustc 1.99.1 (58cf8f9c3 2026-10-13)`, `cargo 1.99.1 (5f94df478 2026-08-27)` |
| host triple | `x86_64-unknown-linux-gnu` |
| OS / kernel | Linux 7.0.0-42-generic x86_64 |
| CPU（観測値） | AMD EPYC Processor (with IBPB), 8 vCPU |
| memory / CPU quota | NOT RECORDED |
| target profile | native `--release`（`x86_64-unknown-linux-gnu`） |
| example features | `default`（example の `full` により `rustcrypto-ffi/full` + `plonky3`） |
| verify-only | 無効（`--features verify-only` では bench は no-op） |
| `Cargo.lock` SHA-256 | `ecbc9627cc14bd07687c71bc1c14c75ec508b0202b39ef7b3e24d81bdf99ade3` |
| warm-up | 2 runs（測定から除外） |
| repetitions | 20 runs |
| RNG | prover は各 repetition で OS CSPRNG（fixture の witness/public のみ固定） |
| p50/p95 | nearest-rank。p50 は CSV の `median_ms` |

`proof_bytes` は `application::prove` が返す完全な wire bytes（62-byte
`RCP3PRF2` envelope を含む）。`public_bytes` は verifier に渡す完全な
public envelope（62-byte `RCP3PUB2` header + `8 * public_count`）である。
FRI の query 位置と deduplicated Merkle opening は run ごとに変わるため、
proof bytes は同一 fixture でも数 KB 程度変動しうる。本表は下記 1 回の run の値である。

測定対象 API:

- prove: `rust_crypto_ffi::plonky3::application::prove::<A>(witness, expected)`
- verify: `rust_crypto_ffi::plonky3::application::verify::<A>(proof, expected)`
- public envelope: `application::encode_public_values::<A>(&public)`

prove 時間は public envelope の encode を含まない（測定前に 1 回だけ構築）。
verify 時間は public envelope の decode、proof envelope の検査、FRI 検証を含む。
descriptor の registration は warm-up 中に完了するため、測定値は warm 状態である。

---

## 1. statement / descriptor

すべて `examples/plonky3-external-air` の trusted descriptor から取得した値である。
`constraint_count_bound` は descriptor が宣言する上限であり、実際の symbolically
derived constraint 数の実測値ではない。

| AIR | statement | air_id / rev | rows | width | public fields | max degree | constraint bound | quotient chunks |
|---|---|---|---:|---:|---:|---:|---:|---:|
| `cubic` | `y = x^3 + x + 5`（`x = 3`, `y = 35`） | 5 / 1 | 128 | 1 | 1 | 3 | 1 | 8 |
| `deposit_v2` | range u128（amount/key/nonce の 8×16-bit limb、commitment/receipt） | 3 / 2 | 128 | 488 | 17 | 8 | 8192 | 16 |
| `deposit` | 上と同じ revision-1 statement（比較用の旧 layout） | 3 / 1 | 128 | 1518 | 17 | 8 | 8192 | 16 |
| `spend` | Merkle32 membership + 2-in/2-out value conservation composite | 4 / 1 | 128 | 1684 | 27 | 8 | 8192 | 16 |
| `spend_v2` | 上と同じ statement の revision-2 layout | 4 / 2 | 128 | 570 | 27 | 8 | 3415 | 16 |

補足:

- `deposit_v2` は rev 1 と同一の公開 schema / 意味を保ち、sponge を固定 row
  schedule に置き換えた revision 2 である。`deposit` と `deposit_v2` の比較は
  「同一 statement・同一 profile・異なる layout」の比較として扱える。
- `spend_v2` も rev 1 と同じ 2-in/2-out composite statement の revision 2 layout である。
- `cubic` は他 4 行と statement が異なるため、時間・サイズを直接横比較しない。
- Merkle32（depth 32、2 path、shared root）は `spend` / `spend_v2` に含まれる。
  独立した `merkle_pair` 単体のベンチマーク行は追加していない。

---

## 2. 実測 CSV

実行コマンド:

```sh
cd examples/plonky3-external-air
cargo run --locked --release --example bench
```

stdout（実測値、そのまま）:

```csv
air,statement,proof_bytes,public_bytes,operation,min_ms,median_ms,p95_ms,max_ms,samples,warmup
cubic,cubic_y_eq_x3_plus_x_plus_5,166091,70,prove,668.915,1127.056,1750.257,2241.518,20,2
cubic,cubic_y_eq_x3_plus_x_plus_5,166091,70,verify,11.963,13.315,13.885,14.069,20,2
deposit,commitment_receipt_v1,920411,198,prove,6091.861,6541.556,7047.477,7628.414,20,2
deposit,commitment_receipt_v1,920411,198,verify,48.476,50.783,53.463,57.262,20,2
spend,merkle32_membership_2in2out_composite,999163,278,prove,6901.652,7319.814,7929.740,8186.271,20,2
spend,merkle32_membership_2in2out_composite,999163,278,verify,50.785,55.196,62.563,65.393,20,2
deposit_v2,range_u128,442011,198,prove,2701.209,3007.360,3796.252,4148.641,20,2
deposit_v2,range_u128,442011,198,verify,27.757,29.784,40.517,43.302,20,2
spend_v2,merkle32_membership_2in2out_composite_v2,479099,278,prove,2991.916,3655.736,4282.901,4400.564,20,2
spend_v2,merkle32_membership_2in2out_composite_v2,479099,278,verify,27.099,34.232,50.090,53.703,20,2
```

stderr の descriptor metadata（実測ログ）:

```text
measurement: warmup=2 repetitions=20
descriptor cubic: air_id=5 air_revision=1 rows=128 width=1 public_count=1 max_constraint_degree=3 constraint_count_bound=1 quotient_chunks=8
descriptor deposit: air_id=3 air_revision=1 rows=128 width=1518 public_count=17 max_constraint_degree=8 constraint_count_bound=8192 quotient_chunks=16
descriptor spend: air_id=4 air_revision=1 rows=128 width=1684 public_count=27 max_constraint_degree=8 constraint_count_bound=8192 quotient_chunks=16
descriptor deposit_v2: air_id=3 air_revision=2 rows=128 width=488 public_count=17 max_constraint_degree=8 constraint_count_bound=8192 quotient_chunks=16
descriptor spend_v2: air_id=4 air_revision=2 rows=128 width=570 public_count=27 max_constraint_degree=8 constraint_count_bound=3415 quotient_chunks=16
```

各 repetition の proof は `application::verify` で検証済みである。不正 proof や
verification failed のサンプルは 1 件も成功サンプルに含めていない。

---

## 3. 比較表

### 3.1 statement 別

| statement | AIR | proof bytes | public bytes | prove p50 (ms) | prove p95 (ms) | verify p50 (ms) | verify p95 (ms) |
|---|---|---:|---:|---:|---:|---:|---:|
| cubic `y = x^3 + x + 5` | `cubic` | 166,091 | 70 | 1,127.056 | 1,750.257 | 13.315 | 13.885 |
| range u128 | `deposit_v2` | 442,011 | 198 | 3,007.360 | 3,796.252 | 29.784 | 40.517 |
| Merkle32 + 2-in/2-out composite | `spend_v2` | 479,099 | 278 | 3,655.736 | 4,282.901 | 34.232 | 50.090 |
| 同 composite（rev 1 layout） | `spend` | 999,163 | 278 | 7,319.814 | 7,929.740 | 55.196 | 62.563 |
| 同 range u128（rev 1 layout） | `deposit` | 920,411 | 198 | 6,541.556 | 7,047.477 | 50.783 | 53.463 |

### 3.2 同一 statement の layout 比較（もっとも直接的な比較）

| statement | proof bytes 比 | prove p50 比 | verify p50 比 | 観察 |
|---|---:|---:|---:|---|
| range u128: `deposit_v2` / `deposit` | 0.480× | 0.460× | 0.587× | width 1518 → 488 で proof 約 48% 減、prove 約 54% 減 |
| 2-in/2-out composite: `spend_v2` / `spend` | 0.480× | 0.500× | 0.620× | width 1684 → 570 で proof 約 52% 減、prove 約 50% 減 |

---

## 4. 解釈

- **layout の効果は再現性のある形で現れた。** 同一 statement・同一 profile の
  `deposit` → `deposit_v2` と `spend` → `spend_v2` で、proof は約 48%、
  prove p50 は約 50–54% 短縮された。主因は trace width の削減
  （1518 → 488、1684 → 570）と、それに伴う opening / quotient の削減と
  考えられるが、本測定は要因分解（profile / memory / opening 数）を行っていない。
- **cubic は最小の statement だが、proof は 166,091 bytes ある。** 128 rows・
  width 1 でも FRI profile 由来の proof が支配的であり、statement の小ささが
  proof size に比例しない。cubic の prove は p50 約 1.13 s、p95 約 1.75 s で、
  これは単一マシンの warm 計測である。
- **verify は prove より 2 桁以上速い。** 本測定では verify p50 は 13–55 ms の
  範囲で、proof bytes と trace width の増加に概ね対応して増える。
- **参考目標との関係。** branch rule の desktop warm p95 <= 5 s に対し、
  `deposit_v2`（3.80 s）と `spend_v2`（4.28 s）は本マシンで下回ったが、
  `deposit`（7.05 s）と `spend`（7.93 s）は上回った。これは設計目標に対する
  単一マシンの観測であり、本番 SLA・モバイル・browser・ICP の達成を意味しない。
  また security / constraint を性能のために緩和していない。
- **Groth16 との同一条件比較は行っていない。** 既存の BLS12-381 benchmark
  （`docs/engineering/groth16-bls12381-benchmark.md`）とは circuit、backend、
  proof wire、測定条件が異なるため、数値を直接比較しない。本レポートの数値は
  Plonky3 external AIR の単独測定である。

---

## 5. #107 boundary の維持

本測定は `src/*`、descriptor、profile、wire codec を変更していない。
`examples/bench.rs` の拡張と本ドキュメント追加のみである。既存 boundary は
以下のテストで確認した（すべて PASS）。

- **descriptor / profile identity**
  - `APPLICATION_PROFILE_ID = 0x5033_0003`、`APPLICATION_PROFILE_REVISION = 1`、
    `APPLICATION_HEADER_BYTES = 62`。
  - `cargo test --locked --test descriptor_provenance` が 6 tests PASS。
    profile identity、C ABI introspection、descriptor dependency digest、
    committed lock、release version の一致を確認。
- **retired identity rejection**
  - 同テストが retires 済みの `(0x5033_0002, 1)`, `(0x5033_0002, 2)`,
    `(0x5033_0003, 3)` を構造的に拒否することを確認（body decode 前）。
- **proof envelope**
  - proof は `RCP3PRF2`、public は `RCP3PUB2`、共通 62-byte header。
  - 各測定 proof は `application::verify` で検証済み。envelope の magic、
    profile identity、AIR id/revision、descriptor digest、body length は
    `application::validate_proof` / `verify` の検査対象である。
- **旧 Groth16 proof の非認可**
  - 旧 Groth16 wire（例: `RCG16V1` / `RCG16B1P`）と Plonky3 application
    envelope は magic、profile、descriptor digest、body codec が異なる。
    wire 変換・再帰ラップ・silent fallback は実装していない。
  - したがって旧 Groth16 proof を AIR proof として受理する経路は存在しない。
    本測定では旧 proof を実際に投入する cross-wire テストは実行していない
    （NOT MEASURED）。既存の migration guide と descriptor provenance テストの
    境界を維持していることを確認した範囲での記録である。

参照: Branch 107 / [ADR-0108](../adr/ADR-0108-plonky3-air-framework-boundary.md)、
`examples/plonky3-external-air/tests/descriptor_provenance.rs`。

---

### 5.1 再実行によるばらつき（同一 HEAD・同条件）

本レポート作成後に同一 HEAD / 同条件でもう 1 回実行した。proof bytes は
run 間で数 % 変動し、prove 時間も変動した。単一 run の数値を絶対視しない。

| AIR | proof bytes | prove p50 (ms) | prove p95 (ms) | verify p50 (ms) | verify p95 (ms) |
|---|---:|---:|---:|---:|---:|
| cubic | 162,283 | 959.472 | 1,683.910 | 11.634 | 12.384 |
| deposit_v2 (range u128) | 445,243 | 3,264.059 | 3,733.565 | 32.267 | 40.630 |
| spend_v2 (Merkle32 + composite) | 480,699 | 3,494.642 | 3,900.211 | 32.349 | 34.128 |
| deposit (rev1) | 922,107 | 6,825.827 | 7,125.929 | 57.209 | 66.467 |
| spend (rev1) | 998,235 | 7,403.395 | 7,987.301 | 58.512 | 67.737 |

layout 比（v2/v1）の傾向は再実行でも同様だった。proof bytes の run 間変動は
本測定では要因分解していない（**NOT MEASURED**）。security / constraint の
評価には影響しないが、wire size の固定値を主張する場合は追加調査が必要。

## 6. NOT MEASURED

以下は本レポートの対象外であり、数値を捏造しない。

| 項目 | 状態 |
|---|---|
| cold start と warm の分離（本測定は warm-up 後のみ） | NOT MEASURED（本測定は warm のみ） |
| 他 hardware / macOS arm64 / モバイル実端末 | NOT MEASURED |
| browser（実 Chromium Worker）/ WASM / ICP | NOT MEASURED |
| Groth16/BLS12-381 との同一 statement・同一条件比較 | NOT MEASURED |
| 実際の symbolic constraint 数（descriptor bound ではない実数） | NOT MEASURED |
| peak memory / CPU 使用率 / 消費電力 | NOT MEASURED |
| proof size の要因分解（FRI opening、quotient、salt 等） | NOT MEASURED（別 example `breakdown` の領域） |
| 旧 Groth16 proof の cross-wire 投入試験 | NOT MEASURED |
| 第三者暗号監査 / 本番性能承認 | NOT PERFORMED |

---

## 7. 再現コマンド

```sh
cd examples/plonky3-external-air

# 既定: warm-up 2 / repetitions 20
cargo run --locked --release --example bench

# 明示指定（既定値と同じ）
P3_BENCH_WARMUP=2 P3_BENCH_REPS=20 \
  cargo run --locked --release --example bench

# boundary / equivalence tests
cargo test --locked --test descriptor_provenance
cargo test --locked --test cubic_air
cargo test --locked cubic --lib
```

環境情報の取得例:

```sh
git rev-parse HEAD
sha256sum examples/plonky3-external-air/Cargo.lock
rustc --version --verbose
cargo --version
uname -srm
nproc
```

注意:

- `P3_BENCH_REPS` は 1 以上に clamp される。`P3_BENCH_WARMUP=0` も指定可能。
- verify-only build（`--features verify-only`）では prover がないため bench は no-op。
- `proof_bytes` は 62-byte envelope を含む。`public_bytes` も 62-byte header を含む。
- 本測定は単一マシンの開発計測であり、production SLA でも監査完了でもない。

---

## 8. 参照

- `examples/plonky3-external-air/examples/bench.rs` — 本測定の実装
- `examples/plonky3-external-air/src/cubic.rs` — cubic AIR
- `examples/plonky3-external-air/src/deposit_v2.rs` — range u128 / revision 2
- `examples/plonky3-external-air/src/spend_v2.rs` — 2-in/2-out composite / revision 2
- `docs/engineering/groth16-to-plonky3-migration.md` — 移行ガイド
- `docs/engineering/groth16-bls12381-benchmark.md` — 別条件の Groth16/BLS12-381 測定

> 移行ガイド（`docs/engineering/groth16-to-plonky3-migration.md`）へのリンク追加は、
> 同ファイルが本タスクの所有外のため行っていない。lead が本レポートへのリンクを
> 追加することを推奨する。
