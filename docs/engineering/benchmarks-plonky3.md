# Plonky3 transparent STARK benchmarks（Branch 91, native）

> **Historical / superseded（ADR-0126）:** 本書は旧テスト基盤・旧ランタイム時点の記録である。
> 記載された Node / Node WASI / Chromium Worker / Playwright / wasm-bindgen /
> PocketIC のコマンド・実行結果・測定値は歴史的証跡として保持し、現在のテスト実行経路や
> 継続保証ではない。現在の手順は [test-platform-runbook.md](test-platform-runbook.md)、対応範囲は [wasi-capability-table](wasi-capability-table.md) を参照する。
> Wasmer/WASI は Browser / Web Crypto / ICP host API / PocketIC の実行を保証しない。


- 測定日: 2026-11-29
- host: AMD EPYC Processor (with IBPB), 8 logical CPUs, Linux x86_64
- Rust: 1.99.1, `--release`
- profile: `0x50330001` revision 1（固定。sweep の他行は採用しない）
- FRI: log_blowup 5、48 queries、query/batch/OOD PoW 16 bits
- trace: 128 rows（committed degree 8）
- prover RNG: fixed seed（再現用）。本番は OS CSPRNG。
- sample: prove 5 回、verify 10 回。warmup は明示せず、初回を含む。
  prove seed は `1000..1004`、verify は最後の proof を再利用する。
- 出典: `./ci/test_plonky3.sh` の測定付き実行（`native-bench.csv`）。
  PR の CI ゲートでは測定を省く（`PLONKY3_RUN_BENCHMARKS=0`）ため、
  この表の再取得は `workflow_dispatch` 実行かローカルで
  `PLONKY3_RUN_BENCHMARKS=1 ./ci/test_plonky3.sh <out>` を実行する。

測定コマンド:

```sh
cd rustcrypto-ffi
cargo run --release --features plonky3 --example plonky3_bench
```

`proof_bytes` は 26-byte envelope header を含む。hiding PCS のため proof 長は
seed ごとに数 KB 変動する。同じ seed なら同一バイト列になる。

## 1. Native 実測（全 9 AIR）

| case | AIR | proof bytes | prove median ms | prove p95 ms | verify median ms | verify p95 ms | peak RSS KiB |
|---|---:|---:|---:|---:|---:|---:|---:|
| P0 preimage | 1 | 371,295 | 2,914.192 | 3,326.995 | 25.818 | 31.399 | 47,436 |
| P1 u128 | 5 | 442,095 | 3,334.729 | 4,212.778 | 28.006 | 30.138 | 93,340 |
| P1 u64 | 6 | 232,167 | 1,670.517 | 1,934.918 | 17.177 | 19.077 | 93,340 |
| P1 u80 | 7 | 255,159 | 1,562.074 | 1,988.796 | 16.900 | 19.891 | 93,340 |
| P1 u64 sub | 9 | 233,383 | 1,513.240 | 1,696.847 | 15.342 | 17.511 | 93,340 |
| P2 chain | 8 | 389,303 | 2,674.534 | 2,984.343 | 27.650 | 32.449 | 93,340 |
| P3 merkle1 | 2 | 395,175 | 2,585.750 | 2,809.644 | 28.126 | 32.183 | 93,340 |
| P4 merkle2 | 3 | 572,311 | 4,469.674 | 5,073.660 | 39.817 | 43.894 | 97,776 |
| P5 composite | 4 | 904,503 | 6,734.659 | 7,164.427 | 68.927 | 74.303 | 143,328 |

- `peak_rss_kib` は `/proc/self/status` の `VmHWM`（プロセスの high-water
  mark）で、単調増加する。行ごとの値は「その時点までの最大値」であり、
  case 単独の peak ではない。全体の最大は 143,328 KiB。
- 最小 proof は u64（232,167 B）、最大は composite（904,503 B）。
- Merkle1（id 2）は Merkle2（id 3）より proof が約 31% 小さく、prove も
  約 42% 短い。1 lane 分の permutation と opening を削減した効果。
- u64 は u128 の約半分の prove 時間。u64 sub が最も速い（1,513 ms）。
- verify は 15.3–68.9 ms。P5 の p95 は 74.303 ms で、median の約 1.08 倍。
- 同一 seed でも run 間で prove 時間は数 % 変動する（前回 run の P0 は
  2,707 ms）。1 回の比較で優劣を断定しない。
- 参考: commit 済み fixture の `P0_PROOF` は 376,095 B（別 seed の固定
  サンプル）。本表の 371,295 B と直接比較しない。

## 1.1 FRI parameter sweep（P0 preimage）

`cargo run --release --features plonky3 --example plonky3_param_sweep`。
測定専用のため PR ゲートでは実行せず、`workflow_dispatch` 実行か
`PLONKY3_RUN_BENCHMARKS=1 ./ci/test_plonky3.sh` のときだけ
`param-sweep.csv` に保存される（`ci/test_plonky3.sh` の
「FRI parameter sweep」ステップ）。

| log_blowup | queries | batch_pow | query_pow | ood_pow | proven_bits | proof bytes | prove ms | verify ms |
|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| **5** | **48** | **16** | **16** | **16** | **128** | **374,693** | **2,667.8** | **27.0** |
| 5 | 54 | 16 | 16 | 16 | 128 | 417,653 | 2,966.3 | 27.5 |
| 5 | 40 | 16 | 16 | 16 | 115 | 319,493 | 3,143.5 | 18.9 |
| 6 | 40 | 16 | 16 | 16 | 128 | 332,901 | 5,487.2 | 20.1 |
| 4 | 48 | 16 | 16 | 16 | 111 | 359,877 | 1,817.1 | 20.9 |

- 太字の 5/48/16/16/16 が固定 profile。他の行は sweep 専用で、verifier は
  受け付けない（`config.rs:51`–`60`、`profile.rs:57`–`64`）。
- sweep の `proof bytes` は bincode body のみ（envelope header を含まない）。
  prove/verify は各 1 サンプルで、median ではない。
- 5/54 は proof が増え、prove も遅く、security は 128-bit で頭打ち。
  5/40 は小さいが proven 115-bit。6/40 は 128-bit を保ち proof は 332,901 B と
  小さいが、prove は約 2 倍（5,487 ms）。4/48 は最速だが 111-bit。
  固定 profile を置き換える優越案はない。
- 5/48 の 128-bit は commitment collision cap ちょうどで余裕はない。
  複数 commitment/opening の厳密な union bound を足すと数 bit 下がり得る。

## 1.2 WASI / wasm32 runtime smoke

`ci/test_plonky3.sh` は fixture を実際に wasm で検証する
（`WASI verifier smoke` と `wasm32-unknown-unknown adapter smoke` の各ステップ）。

| host | target | 操作 | 時間 |
|---|---|---|---:|
| Node 24 WASI | `wasm32-wasip1` | P0 verify | 64–192 ms |
| Node 24 WebAssembly + wasm-bindgen | `wasm32-unknown-unknown` | P0 verify | 62–143 ms |
| Node 24 WebAssembly + wasm-bindgen | `wasm32-unknown-unknown` | P0 prove（entropy あり） | 4.1–4.2 s |

- これらは Node ホストでの wasm 実行であり、実ブラウザ・Worker・スマートフォン
  WebView の測定ではない。WASI は ICP 実測の代替にしない。
- prove は wasm-bindgen 経由の 1 回計測。sample 数・p95・RSS は未取得。
- 実行回により WASI verify 64–192 ms、wasm verify 62–143 ms の幅がある。
  Node/host/build 差を切り分けていないため、単一の比較に使わない。

## 2. Halo2 IPA（branch 88）との比較

branch 88 の値は `docs/engineering/benchmarks-branch88.md` と
`docs/engineering/ic-range-lookup-branch88.md` の記録（ICP instructions）で、
本測定とは環境・statement・security が異なる。参考値として分離する。

| 項目 | Halo2 IPA u128 Lookup k=8 | Halo2 IPA 2-path k=13 | Plonky3 P5 |
|---|---:|---:|---:|
| proof | 4,364 B | 7,072 B (packed) | 904,503 B |
| PK / 配布 | 550,202 B | 12,191,534 B | 0（透明） |
| ICP warm verify | 719,411,260 inst | 約7.3B inst | 未測定 |
| native prove | — | — | 6,734.7 ms |

- Plonky3 は PK/SRS 配布が不要で、proof に公開前処理を含まない。
- 一方で proof は約 207 倍大きく、ICP ingress（2,000 cycles/byte 参考）だけで
  P5 は約 1.81B cycles 相当になる。verify instructions 単独で採否を決めない。
- Halo2 IPA の proof は BN254、Plonky3 は Goldilocks/Poseidon2 で、
  同じバイト列・同じ proof の互換性はない。hash security は別に評価する。

## 3. Branch 91 の目標に対する結果

| 指標 | Deposit 目標 | Transfer/Withdraw 目標 | 本実測 | 判定 |
|---|---:|---:|---:|---|
| Browser prove median | ≤300 ms | ≤1 s | 未測定 | 未達/未測定 |
| ICP verify instructions | ≤200M | ≤500M | 未測定 | 未達/未測定 |
| raw proof 理想 | ≤32 KiB | ≤128 KiB | 232,167–904,503 B | 未達 |
| raw proof 暫定 | ≤128 KiB | ≤512 KiB | P4 572,311 B、P5 904,503 B が超過 | 未達 |
| 配布 | 秘密PK/SRS不要 | 同左 | 透明 | 達成 |

proof サイズの主因は、hiding FRI の query 数（48）と、hiding された trace の
全列 opening（P0 で約 372 列 × 48 query × 8 bytes）である。query を減らすと
proven security が 128-bit を下回るため、今回のパラメータでは 32/128 KiB は
達成できない。128-bit を維持したまま proof を小さくするには、より大きな
拡大体・別 PCS・recursive compression などの別設計が必要で、本 branch の
範囲外とする。

## 4. 再現性と制限

- 同じ seed の proof は同一バイト列になる。異なる seed の proof は異なるが、
  同じ public values で verify できる（native/Nim テスト）。
- proof 長は hiding randomness で変動する。表の値を fixture の固定長と
  同一視しない。
- warmup を行っていないため、初回の cold 要因を含む。branch rule が求める
  「warmup 10 回以上」の手順は未実装。
- `peak_rss_kib` はプロセス全体の `VmHWM` で、case ごとに分離していない。
  case 別の peak を知るには別プロセスで 1 case ずつ実行する必要がある。
- native の prove は run 間で数 % 変動する。表は 1 回の full CI run の値で
  あり、中央値の再現には同じ seed と sample 数が必要。
- 本測定は native のみ。WASI/Node wasm の smoke は §1.2 に記録する。
  実ブラウザ測定と PocketIC/ICP 環境固有計測は本 branch のスコープ外。
- 最大 trace 長の worst-case invalid proof、cold start、upgrade 時間、
  ICP cycles は未測定。
- 独立監査前の experimental 値であり、本番採用の判断資料ではない。
