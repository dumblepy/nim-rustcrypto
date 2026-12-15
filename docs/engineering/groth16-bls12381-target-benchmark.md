# Groth16 / BLS12-381 browser Worker + local PocketIC target benchmark

> **Historical / superseded（ADR-0126）:** 本書は旧テスト基盤・旧ランタイム時点の記録である。
> 記載された Node / Node WASI / Chromium Worker / Playwright / wasm-bindgen /
> PocketIC のコマンド・実行結果・測定値は歴史的証跡として保持し、現在のテスト実行経路や
> 継続保証ではない。現在の手順は [test-platform-runbook.md](test-platform-runbook.md)、対応範囲は [wasi-capability-table](wasi-capability-table.md) を参照する。
> Wasmer/WASI は Browser / Web Crypto / ICP host API / PocketIC の実行を保証しない。


状態: **development-only measurement**。production の性能承認ではない。
独立暗号レビュー・第三者監査・ceremony provenance は **NONE**。
単一マシンでの測定で、hardware model は **NOT RECORDED**。主表は 1 回の
run を記録し、再実行によるばらつきは 6.1 に記録する。

対象 profile: `groth16-bls12381-rccirb1-rcg16b1`
（codec v1、profile id 1、`RCCIRB1`、`RCG16B1P`/`RCG16B1V`）。

> この測定は `SETUP=development-fixed-seed-NOT-PRODUCTION` の committed
> fixture を使う。VK/PK は本番鍵ではなく ceremony の成果物でもない。
> 数値はこの環境の参考記録であり、他 machine / browser / circuit / network
> へ一般化しない。性能を理由に security/constraint 検査を緩和していない。

## 1. 実行日・環境・対象

| 項目 | 値 |
|---|---|
| 日付 (UTC) | 2026-12-09T23:15:53Z |
| HEAD | `ad8f3f60b8bf4d37e0da3994bfef45a94f2daf6a` |
| 作業ツリー | 本タスクの新規ファイルと並行作業の未コミット変更を含む |
| OS / CPU | Linux x86_64 / **NOT RECORDED**（hardware model 未記録） |
| Node | `v24.22.1` |
| Chromium | `158.0.8127.18`（Playwright headless、`--no-sandbox`） |
| PocketIC | `@dfinity/pic 0.25.0`（local PocketIC server） |
| rustc（記録のみ） | `rustc 1.99.1 (58cf8f9c3 2026-10-13)` |
| 対象 circuit | committed square fixture: `public[0] = private[0]^2`、public `9`、synthetic witness `3` |
| profile | `groth16-bls12381-rccirb1-rcg16b1` |
| proof envelope | `RCG16B1P` v1 / profile 1 / **276 bytes** |
| warmup | 2 |
| runs | 20 |
| cold/warm | 分離。cold は最初の 1 回、warm は cold と warmup の後 |
| p50/p95 算出 | 昇順 sort 後の nearest rank 間を線形補間（R-7）。cold は n=1 のため p50=p95=実測値 |

fixture:

- 入力: `tests/fixtures/groth16_bls12381_v1.hex`
- SHA-256: `8d76abab7873ea6f9c258fdd3f01417d64a6872fc8d3e5c4eba8f3261891285e`
- circuit: 42 bytes、SHA-256 `fb6aee0e44c15f460edba88b7cbda5676ccc892f837f5d98f1d0bdc4d6cafcea`
- public inputs: 32 bytes（値 9）
- witness: 32 bytes の synthetic test value 3（fixture には保存しない）

再利用した既存 artifact:

| artifact | SHA-256 |
|---|---|
| WASI verifier `groth16_bls12381_verify_stdin.wasm` | `8bc4df9084e4d407ea8e29ff3d9208bb8c613a838148248e7d242ad75c42789c` |
| ICP canister `groth16_bls12381_ic_verifier.wasm` | `62989904a31cb7d48cc8a80f6a433bde3bae175525480ffe756c83b9d3418cf6` |
| browser pkg JS | `1728d98c63e54dd8c7b0fc39cf4d09a67f2722c82738c553e020dfa698744b92` |
| browser pkg wasm | `5db1c6c8ca62eabcf23cd25dbf76167b5b5429e17df3c060ab11d89725ca76d5` |

browser pkg は測定時に存在した wasm-bindgen 出力を再利用し、この run では
再ビルドしていない。WASI verifier / ICP canister も既存の release wasm を
再利用し、evidence dir にコピーしてから実行した。

## 2. 再現コマンド

driver（推奨。Node smoke → browser → ICP の順に fail-closed で実行）:

```sh
cd /application
bash ci/bench_groth16_bls12381_targets.sh /tmp/opencode/groth16-bls12381-target-bench
```

個別実行（既に artifact がある場合）:

```sh
cd /application/web/groth16-bls12381-prover
BLS12381_BENCH_RUNS=20 BLS12381_BENCH_WARMUP=2 \
  node bench-worker.mjs \
  /tmp/opencode/groth16-bls12381-target-bench/artifacts \
  /tmp/opencode/groth16-bls12381-target-bench/wasm/groth16_bls12381_verify_stdin.wasm \
  /tmp/opencode/groth16-bls12381-target-bench/browser-worker-bench.json 20

BLS12381_BENCH_RUNS=20 BLS12381_BENCH_WARMUP=2 \
  node bench-ic.cjs \
  /tmp/opencode/groth16-bls12381-target-bench/artifacts \
  /tmp/opencode/groth16-bls12381-target-bench/wasm/groth16_bls12381_ic_verifier.wasm \
  /tmp/opencode/groth16-bls12381-target-bench/ic-bench.json 20
```

driver は `set -euo pipefail` で、必須 prerequisite の不足・Node smoke 失敗・
測定失敗を fail-closed にする。Playwright/Chromium または PocketIC が無い場合は
その target を **NOT MEASURED** と明示し、実行していない数値を主張しない。
evidence dir は削除せず、一時 build dir だけを cleanup する。

## 3. Browser single-thread Worker

条件:

- 実 Chromium の **single-thread module Worker**。wasm は Worker 内だけで import。
- COOP/COEP は設定しない。`crossOriginIsolated === false`、
  `SharedArrayBuffer` は未使用。**multi-thread / SAB の主張はしない**。
- cold は Worker 生成前から最初の proof 受信までを wall clock で測定し、
  Worker 起動・wasm fetch/compile/instantiate を 1 回だけ含む。
- warm は cold + warmup 2 回の後、20 回。各回 fresh Web Crypto entropy。
- 各 proof は Node の WASI verifier で検証し、verify 時間を記録。

結果:

```csv
metric,value,unit,notes
cold_wall_ms,206.5,ms,worker construction through first proof; includes wasm init
cold_worker_prove_ms,102.80000019073486,ms,Worker-reported prove only
cold_wasi_verify_ms,57.589002000000164,ms,pinned WASI verifier
warm_prove_p50_ms,48.65000009536743,ms,20 samples; cold/warmup excluded
warm_prove_p95_ms,53.10500009059906,ms,20 samples
warm_prove_mean_ms,48.9,ms,20 samples
warm_prove_min_ms,43.5,ms
warm_prove_max_ms,57,ms
warm_wall_p50_ms,49.299999952316284,ms,postMessage roundtrip
warm_wall_p95_ms,53.79999990463257,ms
warm_wasi_verify_p50_ms,24.493292500000052,ms,Node WASI; not ICP
warm_wasi_verify_p95_ms,27.741674199999625,ms
warm_wasm_memory_bytes,1310720,bytes,20 wasm pages; constant across 20 runs
proof_bytes,276,bytes,RCG16B1P
distinct_proofs,23/23,count,cold+warmup+warm all distinct
```

cold の p50/p95 は n=1 なので `206.5 ms`（wall）/ `102.8 ms`（prove）/
`57.589 ms`（WASI verify）。warm の p50/p95 は上表のとおり。

検証結果:

- 23/23 proof が WASI verifier で `status=0`。committed fixture proof も `status=0`。
- tampered proof は拒否（exit 1）。wrong public input も拒否（exit 1）。
- 各 run で Worker witness buffer の zeroize を確認した。bad witness 拒否と
  entropy failure の fail-closed は既存 `smoke.mjs` の責務で、本 bench は
  Worker を変更せず、その smoke を置き換えない（本 run では再実行していない）。

## 4. Local PocketIC verify-only canister

条件:

- 既存の verify-only canister wasm を local PocketIC に install。
- fixture の `PROOF` + 32-byte public input を `verify` update に送る。
- cold は install 後の最初の update。warmup 2、warm 20。
- 各 update で canister reply の status、verifier instructions、
  cycles debited、wasm memory pages を記録。
- tampered / wrong public input / truncated request は warm サンプルとは別に
  実行し、成功サンプルに混ぜない。

結果:

```csv
metric,value,unit,notes
cold_status,0,status,valid proof accepted
cold_instructions,261279817,instructions,performance_counter around verify
cold_cycles_debited,268838617,cycles,local PocketIC; includes ingress/execution fees
cold_memory_pages,20,pages,1310720 bytes
cold_wall_ms,63.59537199999977,ms,updateCall wall clock
warm_instructions_p50,261399467,instructions,constant across 20 runs
warm_instructions_p95,261399467,instructions,constant across 20 runs
warm_cycles_debited_p50,268797579,cycles,constant across 20 runs; includes fees
warm_cycles_debited_p95,268797579,cycles,constant across 20 runs
warm_memory_pages,20,pages,1310720 bytes; constant across 20 runs
warm_wall_p50_ms,56.59565049999992,ms,20 samples
warm_wall_p95_ms,71.81598209999997,ms,20 samples
warm_wall_mean_ms,58.52839084999996,ms
warm_wall_min_ms,46.69336300000032,ms
warm_wall_max_ms,75.24434399999973,ms
```

cold の p50/p95 は n=1 なので `261,279,817 instructions` /
`268,838,617 cycles` / `1,310,720 bytes`。warm は instructions と cycles が
20 回すべて同一値だった。これはこの fixture / canister / local runtime の
決定的な実行コストであり、mainnet quote ではない。

negative-result rejection（成功サンプルには含めない）:

```csv
case,status,instructions,cycles_debited,memory_bytes,wall_ms,rejected
tampered_proof,21,55806918,63205030,1310720,30.302024999999958,true
wrong_public_input,8,261365892,268764004,1310720,49.68483599999945,true
malformed_truncated,9,0,7234378,1310720,31.780847999999423,true
```

- tampered proof は proof body の byte を反転し、`status=21` で拒否。
- wrong public input は最後の public-input byte を反転し、`status=8` で拒否。
- truncated request は 1 byte 削除し、curve/pairing 前に `status=9` で拒否
  （verifier instructions は 0）。
- いずれも成功サンプルに含めていない。

## 5. Node WASM smoke（sanity）

browser / ICP の前に既存 Node smoke を実行し、pkg と WASI verifier の
整合性を確認した。

```csv
metric,value,unit,notes
node_prove_ms,95.924143,ms,single Node run; not a browser number
node_wasi_verify_ms,53.81402799999995,ms,Node WASI; not ICP
wasm_memory_bytes,1310720,bytes,high-water
proof_bytes,276,bytes,RCG16B1P
```

Node smoke は Node proof / committed fixture proof を受理し、tampered proof と
wrong public input を拒否した。**Node は browser ではない**ため、browser の
数値としては扱わない。

## 6. Evidence paths

driver の evidence は `/tmp/opencode/groth16-bls12381-target-bench` に保存した
（既定値）。主なファイル:

- `summary.json` — 全 target の status、HEAD、toolchain、artifact hash、caveat
- `browser-worker-bench.json` — cold/warm 統計、全 warm sample、WASI 検証結果
- `worker-samples.csv` — cold/warmup/warm の per-run CSV
- `ic-bench.json` — cold/warm 統計、instructions/cycles/memory、negative 結果
- `ic-samples.csv` — cold/warmup/warm の per-run CSV
- `fixture.hex` / `artifacts/` — committed fixture と fixture-derived circuit/PK/VK/proof
- `artifacts/node-measurements.json` — Node smoke の結果
- `wasm/groth16_bls12381_verify_stdin.wasm` — 実行した WASI verifier のコピー
- `wasm/groth16_bls12381_ic_verifier.wasm` — 実行した ICP canister のコピー
- `verify-input-worker.txt` / `artifacts/verify-input.txt` — WASI の stdin 入力

driver の最終出力は `PASS`（Node smoke / Browser Worker / ICP PocketIC の
3 target すべて実行・成功）。終了コードは 0。`NOT MEASURED` が 1 つでもある
場合は終了コード 2 で、理由を明示する。

### 6.1 再実行によるばらつき

スクリプト編集後の再検証として、別の evidence dir
`/tmp/opencode/groth16-bls12381-target-bench-final` にもう一度実行し、同じく
`PASS`（exit 0）を確認した。

```sh
cd /application
bash ci/bench_groth16_bls12381_targets.sh /tmp/opencode/groth16-bls12381-target-bench-final
```

browser は cold wall `212.3 ms`、warm prove
p50 `52.0 ms` / p95 `66.2 ms`、warm WASI verify p50 `28.26 ms` / p95
`36.22 ms` で、初回 run より遅い。ICP は instructions `261,399,467`、
cycles `268,797,579`、memory `1,310,720 bytes` で初回と同一だった。
browser の warm p95 は run 間で変動するため、単一 run の値を性能保証として
扱わない。主表は default evidence dir の初回 run を記録している。

## 7. 明示的な制約・非保証

- **development only**: fixed-seed single-party fixture。ceremony、承認済み鍵、
  独立監査、production-ready のいずれでもない。
- **hardware NOT RECORDED**: 単一マシンの単一実行。CPU/メモリ/電力/冷却条件は
  未記録で、再現性や他環境への一般化を保証しない。
- **browser claim の範囲**: single-thread module Worker、COOP/COEP なし、
  SharedArrayBuffer なし。multi-thread、cross-origin isolation、mobile、
  Safari/Firefox、実端末は測定していない。
- **WASI と ICP は別物**: Node WASI の verify 時間は ICP instructions/cycles
  ではない。ICP 数値は local PocketIC の update で、mainnet の料金・実行上限・
  混雑を反映しない。cycles は ingress/execution fee を含む。
- **security 非承認**: 性能を理由に subgroup/canonical/入力長/constraint 検査を
  緩和していない。この文書は暗号レビュー、FFI/codec 監査、実回路監査の代替では
  ない。
- **profile の位置づけ**: BLS12-381 は条件付きの古典暗号候補であり、耐量子・
  AI 耐性・strict 128-bit の無条件保証ではない。正式採用の判断は別 gate
  （design/legacy isolation、new profile/consumer/negative tests、real target
  performance、independent security review/release approval）に従う。
- **cold の解釈**: browser cold は Worker 起動と wasm init を含む 1 回限りの
  wall clock。ICP cold は install 後の最初の update で、local runtime の
  warm-up を含み得る。cold は n=1 であり分布推定ではない。
- **設計目標との関係**: `desktop warm p95 prove <= 5 s` は別 circuit（4-private
  synthetic）の native/H1 benchmark で評価する設計目標であり、本 square
  fixture の browser 数値で達成/未達を代替判定しない。
- **p50/p95**: 20 サンプルの記述統計。線形補間（R-7）で算出しており、
  母集団の保証区間ではない。
