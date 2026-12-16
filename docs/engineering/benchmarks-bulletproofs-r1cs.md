# Bulletproofs R1CS benchmarks (Branch 95)

> **Historical / superseded（ADR-0126）:** 本書は旧テスト基盤・旧ランタイム時点の記録である。
> 記載された Node / Node WASI / Chromium Worker / Playwright / wasm-bindgen /
> PocketIC のコマンド・実行結果・測定値は歴史的証跡として保持し、現在のテスト実行経路や
> 継続保証ではない。現在の手順は [test-platform-runbook.md](test-platform-runbook.md)、対応範囲は [wasi-capability-table](wasi-capability-table.md) を参照する。
> Wasmer/WASI は Browser / Web Crypto / ICP host API / PocketIC の実行を保証しない。


このドキュメントは single Bulletproofs R1CS profile の**観測値**を記録する。
数値は採用保証ではない。測定環境、warmup、反復回数、測定点を併記する。
ICP canister は未測定であり、ICP 対応の完了根拠にしない。

## 測定方法

- 対象: `rustcrypto-ffi/examples/bulletproofs_r1cs_interop.rs` の `bench`、
  `rustcrypto-ffi/examples/bulletproofs_r1cs_sweep.rs`、`ci/test_bulletproofs_r1cs.sh`。
- native は warmup 1 回、測定 10 回の平均。生成器構築、proof の encode/decode を
  含む。proof は毎回 OS CSPRNG で生成するため byte equality は要求しない。
- capacity sweep は actual multiplication gates が
  2^11, 2^12, 2^13, 2^14, 2^15, 2^16 の synthetic circuit を段階的に測る。
- WASM は Node 24 / Chromium Worker / `wasm32-wasip1` の smoke と memory /
  binary size / SHA-256。WASI の instruction 数は Node ホストから取得しない。
- ICP は PocketIC / 実 canister がこの環境にないため `not_run`。理由を残す。

## 環境

2026-11-29、`ci/test_bulletproofs_r1cs.sh` 実行時の `environment.txt`。

| 項目 | 値 |
| --- | --- |
| OS | Linux x86_64 |
| CPU | AMD EPYC Processor (with IBPB) |
| Rust | 1.99.1 (58cf8f9c3 2026-10-13) |
| Nim | 2.2.12 |
| Node | v24.22.1 |
| wasm-bindgen | 0.2.129 |
| Chromium | 158.0.8127.18 |
| native warmup / iterations | 1 / 10 |
| wasm warmup / iterations | 0 / 1 |

## Gadget / composite

`bulletproofs_r1cs_interop bench` の実測。proof / circuit の byte 数は inspect
出力と一致する。時間は同一プロセス内の 10 回平均で、実行ごとに変動する。

| ケース | 制約 | linear | multiply | actual gates | padded | proof body | commitments | public | payload | generator | circuit | prover ms | verifier ms |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| range32 | 33 | 1 | 32 | 48 | 64 | 801 | 32 | 0 | 880 | 4,160 | 5,088 | 20.747 | 5.052 |
| range64 | 65 | 1 | 64 | 96 | 128 | 865 | 32 | 0 | 944 | 8,256 | 10,112 | 34.199 | 7.348 |
| range128 | 129 | 1 | 128 | 192 | 256 | 929 | 32 | 0 | 1,008 | 16,448 | 20,160 | 64.704 | 12.595 |
| sum32 | 100 | 4 | 96 | 145 | 256 | 929 | 64 | 0 | 1,040 | 16,448 | 15,331 | 59.450 | 12.919 |
| sum64 | 196 | 4 | 192 | 289 | 512 | 993 | 64 | 0 | 1,104 | 32,832 | 30,403 | 117.547 | 25.677 |
| sum128 | 388 | 4 | 384 | 577 | 1,024 | 1,057 | 64 | 0 | 1,168 | 65,600 | 60,547 | 246.135 | 48.885 |
| composite (4 x u128 + sum + 32-level synthetic path + ownership) | 649 | 72 | 577 | 899 | 1,024 | 1,057 | 160 | 96 | 1,360 | 65,600 | 98,280 | 260.047 | 46.116 |
| multiplication | 2 | 1 | 1 | 1 | 1 | 417 | 64 | 64 | 592 | 128 | 221 | 0.872 | 0.446 |

composite は 3 public inputs、648 witness、5 committed。金額には `2^64` を超える
値（input1 と output1）を含む。旧 `MAX_ROWS = 512` を constraints（649）と
actual gates（899）の両方で超える。membership path は固定ハッシュ未選定の
synthetic circuit であり、暗号学的 Merkle membership ではない。

native bench プロセスの peak RSS は 11,820 KiB。これは小さい circuit だけを回す
`bench` プロセスの値で、capacity sweep の peak とは別である。

## Capacity sweep

`synthetic_gates` で exactly `2^k` の乗算制約を作り、1 committed witness を
使う。actual gates = multiply constraints（allocation gate なし）。
`sweep 16` の実測。2^16 は約 20 秒の prover と 297 MB の peak RSS を要した。

| actual gates | padded | circuit bytes | proof body | proof envelope | build ms | parse/compile ms | generator ms | prove ms | verify ms | peak RSS KiB |
| ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| 2,048 | 2,048 | 247,831 | 1,121 | 1,200 | 6.790 | 4.820 | 80.824 | 666.962 | 99.751 | 11,656 |
| 4,096 | 4,096 | 495,639 | 1,185 | 1,264 | 6.389 | 4.016 | 114.833 | 1,279.527 | 183.161 | 21,136 |
| 8,192 | 8,192 | 991,255 | 1,249 | 1,328 | 10.972 | 7.183 | 254.591 | 2,475.251 | 401.600 | 41,524 |
| 16,384 | 16,384 | 1,982,487 | 1,313 | 1,392 | 22.016 | 16.285 | 487.389 | 4,850.425 | 752.657 | 95,796 |
| 32,768 | 32,768 | 3,964,951 | 1,377 | 1,456 | 51.081 | 29.816 | 1,011.081 | 9,889.929 | 1,525.807 | 150,044 |
| 65,536 | 65,536 | 7,929,879 | 1,441 | 1,520 | 99.834 | 57.810 | 1,938.271 | 19,651.296 | 3,391.334 | 297,452 |

- capacity sweep の CSV は `sweep-capacity-11.csv`（既定 CI）と
  `sweep-capacity-16.csv`（`BP_R1CS_FULL_SWEEP=1`）に保存する。
- 2^16 は profile の actual gate 上限と一致する。1 超過は parser の preflight で
  `Error::Limit` になる（Rust unit test）。
- prover はゲート数にほぼ比例、verifier も概ね線形に増える。proof envelope は
  1,200 → 1,520 bytes にしか増えないが、検証時間は約 100 ms → 3,391 ms に増える。
  proof の短さだけで採否を決めない。generator 導出だけで 2^16 では約 1.9 秒を要する。

## WASM / Worker / WASI

composite statement の smoke。Node と Chromium Worker は prove と verify、
WASI は native / Node / Worker が生成した proof の cross-verification。

| ホスト | prover ms | verifier ms | linear memory | proof bytes | binary bytes | SHA-256 |
| --- | ---: | ---: | ---: | ---: | ---: | --- |
| Node 24 | 936.569 | 120.648 | 8,716,288 | 1,264 | 11,783,961 (browser wasm) | `1f2408b8296d032d7b3b2a164429990070ef8244bcd14d2feb5c6c2dc9c2dbdf` |
| Chromium Worker | 793.400 | 150.100 | 8,716,288 | 1,264 | 11,783,961 | 同上 |
| Node WASI Preview 1 | — | 130.732 (startup+verify) | 6,094,848 | 1,264 | 9,532,956 (WASI wasm) | `9e372e861c2a3d5689cce14099e441055b3a58aaf14ddc084b7dda26aa13c1a7` |

- `web.bin` / `node.bin` / `nim.bin` は native verifier で受理された。
  proof は乱数により毎回異なるため byte equality は使わない。
- 例: `web.bin` SHA-256 `b2dee01b...`, `node.bin` `2d727614...`,
  `nim.bin` `167522bd...`（この run の値であり固定 vector ではない）。
- WASM memory ceiling と artifact / worker transfer の制限はホスト依存。
  アプリ側で上限を設ける。

## ICP feasibility

`not_run`。

- 理由: この作業環境に PocketIC / `dfx` / 実 ICP canister がない。
- 上流 Verifier は内部検証式の合成に `thread_rng` を使う。Node WASI の成功は
  canister の安全な entropy provider、初期化、同期検証、upgrade 後の挙動を
  保証しない。
- 固定 seed、予測可能な乱数、独自の安易な transcript randomization への置換は
  行わない。上流変更が必要なら soundness の分析・レビューを別 ADR とする。
- ICP で 1 update に収まらない場合も、制約の削除や部分検証成功による受理をしない。
- したがって **ICP 対応は未達**であり、完了扱いにしない。

## 制約・未測定

- generator cache を実装していないため cold/warm cache の比較は該当なし。
  各呼び出しで決定的に導出する。
- 時間は warmup 1 回 / 10 回平均で、median/p95 は未取得。
- mobile、macOS arm64、artifact 配布/ロード、ICP の `ic0_performance_counter` /
  total update instructions / cycles は未測定。
- ICP は `not_run`。Node WASI の成功を canister の RNG・命令数保証にしない。

## 再現手順

```sh
cd /application/rustcrypto-ffi
cargo run --locked --release --features bulletproofs-r1cs-poc \
  --example bulletproofs_r1cs_interop -- bench
cargo run --locked --release --features bulletproofs-r1cs-poc \
  --example bulletproofs_r1cs_sweep -- 11
cargo run --locked --release --features bulletproofs-r1cs-poc \
  --example bulletproofs_r1cs_sweep -- 16
```

統合試験はリポジトリルートから
`./ci/test_bulletproofs_r1cs.sh <artifacts>`。`BP_R1CS_FULL_SWEEP=1` で
2^11..2^16 の sweep を CI に含める。既定 CI は 2^11 のみ。
