# R11 performance matrix — BLS12-381 Groth16 / P1 / P2 / Browser / WASI / ICP

> **Historical / superseded（ADR-0126）:** 本書は旧テスト基盤・旧ランタイム時点の記録である。
> 記載された Node / Node WASI / Chromium Worker / Playwright / wasm-bindgen /
> PocketIC のコマンド・実行結果・測定値は歴史的証跡として保持し、現在のテスト実行経路や
> 継続保証ではない。現在の手順は [test-platform-runbook.md](test-platform-runbook.md)、対応範囲は [wasi-capability-table](wasi-capability-table.md) を参照する。
> Wasmer/WASI は Browser / Web Crypto / ICP host API / PocketIC の実行を保証しない。


状態: **experimental performance evidence（R11a–R11b）**。production の性能・
安全性承認ではなく、独立監査は **NONE**。単一 host・単一 working tree の記録で
あり、他 machine / target / circuit へ一般化しない。未達・未測定を達成として
表示しない。数値は本稿の実行結果と、出典を明記した既存 artifact の引用のみで
ある。

- 日付: 2026-12-12
- 対象 profile: `groth16-bls12381-rccirb2-rcg16b2`
  （`RCCIRB2`、PK `RCG16B2K`、proof `RCG16B2P` 276 B、VK `RCG16B2V`）
- ブランチルール: [R11a/R11b](../../.agent/rules/branch/124-security-設計実装-groth16-bls12-381-の-poseidonmerkle32prf-gadget-移植123-完了後.mdc)
- 既存 evidence（本稿は置き換えない）:
  [h3-prf-benchmarks](h3-prf-benchmarks.md) /
  [h5-v2-benchmarks](h5-v2-benchmarks.md) /
  [groth16-optimization](groth16-optimization.md) /
  [groth16-pk-decode-profiling](groth16-pk-decode-profiling.md) /
  [browser-pk-cache-profiling](browser-pk-cache-profiling.md) /
  [p1-p2-prf-real-proof-matrix](p1-p2-prf-real-proof-matrix.md) /
  [p1-p2-composite-benchmark](p1-p2-composite-benchmark.md)

> `SETUP=development-fixed-seed-NOT-PRODUCTION`。PK/VK/proof は本番鍵ではなく
> ceremony の成果物でもない。数値は性能保証ではない。

## 1. 測定環境

| 項目 | 値 |
|---|---|
| 日付 | 2026-12-12（UTC） |
| HEAD commit | `df3e3dc9d2bf4fdcc74eeb7150997757808a11a9` |
| working tree | **dirty**。R01–R11 の未コミット変更を含む（`git status --short` は本稿追加後 51 件、うち tracked modified 24 件）。測定はこの working tree |
| R08 の `ffi.rs` | `examples/plonky3-external-air/src/ffi.rs` は **modified**。SHA-256 `1207e0aef94103cbea09217d49425d1518d8a72435284b267dac32d19175ee46`、mtime `2026-12-12 08:44:34Z`。P1 計測前・計測後・最終確認で同一。計測中に変化なし |
| lockfile SHA-256 | `rustcrypto-ffi/Cargo.lock` `b65c4249ff2bd8cc451b35bc957dacb1db844551e62c6a07741df9063a8b7234` / P1 `211d40ec71c31f037cf6fc7b0c255d373f5fed4d62be47dc4c012b593c11a33a` / P2 `749c52118e32055ee50288897b7d9b4686f838bfca43841daa2dcb79bf6f0074` |
| toolchain | `rustc 1.99.1 (58cf8f9c3 2026-10-13)` / `cargo 1.99.1 (5f94df478 2026-08-27)` |
| Node | `v24.22.1` |
| Nim | `2.2.12`（本稿では BLS 計測に未使用） |
| Chromium | 既存 evidence の Google Chrome for Testing `158.0.8127.18`（R11 では再実行せず、既存 1 sample を引用） |
| target | `x86_64-unknown-linux-gnu`（native） |
| CPU | AMD EPYC Processor (with IBPB)、8 vCPU、1 thread/core、KVM guest |
| memory | `MemTotal` 24,604,100 kB（測定終了時 `MemAvailable` 約 6.44 GB） |
| OS | Linux `7.0.0-42-generic` x86_64（Ubuntu 24.04 base） |
| build | `--release`、`--locked`、`--no-default-features`。BLS は `groth16-bls12381-prover`（serial）または同 + `groth16-bls12381-parallel`（parallel） |
| setup | development fixed-seed single-party setup |
| security status | experimental、independent audit **NONE**、production 非承認 |

### 1.1 R08 `ffi.rs` 編集と P1 descriptor digest

P1 計測前に `git status --short examples/plonky3-external-air/src/ffi.rs` が
`M` であること、SHA-256 と mtime が上表のとおりであることを確認し、編集が
落ち着いている状態で bench を実行した。P1 計測後および最終確認でも SHA-256 は
同一であった。加えて `src/ffi.rs` / `src/spend_u128_prf.rs` / `src/lib.rs` の
SHA-256 を計測前後で比較し、いずれも一致した（`spend_u128_prf.rs`
`994967032483c26d20f9f646e452513502a8ea72a1ed460d54663715e8794697`、
`lib.rs` `88734bf6d4a2a70fe5977c3fe1f3d3735d988fa5bf12d7998d18a30994773ec5`）。
run 中に source が変わった sample はない。

P1 の descriptor digest は、上記編集後の build で次を実測した。

```text
descriptor_digest=5e1a2818c5c4aa4b095f37965a931a9c6140166ebf19827dfc663d0b2f993543
```

R04 の [p1-p2-prf-real-proof-matrix](p1-p2-prf-real-proof-matrix.md) に記録された
値と同じである。ただし本稿は R04 の数値を流用せず、R11 の build（上記 SHA-256 /
mtime の source）で `cargo test --locked --release --test spend_u128_prf --
--nocapture` を実行して再取得した値である。`ffi.rs` が再び変更された場合は
descriptor digest を再取得し、この値を流用しない。HEAD は同じ `df3e3dc9…` だが
working tree は dirty であり、上記 SHA-256 の source で測った。

## 2. 方法

- BLS native は `groth16_bls12381_pk_decode_bench`（R09）と
  `groth16_bls12381_opt_bench` を使用。PRF は **20 runs / warmup 2**、T10 も
  **20 runs / warmup 2**（cold は 1 sample）。
- P1 は `bench_spend_u128_prf`、P2 は `bench_two_path_u128_prf` を
  `RUNS=20 WARMUP=2` で実行。prove 直後に全 sample を verify。
- Browser の square は `bench-decode.mjs --runs 20`。1 sample = fresh Node child
  process + fresh WASM module。warmup は取らない。T10 は R10 の n=3 を引用し、
  R11 では再実行していない。
- p50/p95 の定義は harness ごとに異なる。BLS の 2 example は
  `round((n-1)*p)`、P1/P2 は `ceil(n*p)-1`、Browser は harness の p50（median）
  と、20 sample の値から本稿が nearest-rank で計算した p95。信頼区間ではない。
- 全 sample verify は native の JSON/bench assertion による。Browser の
  `bench-decode.mjs` は proof envelope を検査するが暗号学的 verify はしない
  （§5.1 に明記）。
- peak RSS は Linux `/proc/self/status` の `VmHWM`（BLS）または
  `process.resourceUsage().maxRSS`（Browser）。P1/P2 は harness が RSS を
  出力しないため **NOT MEASURED**。

## 3. BLS12-381 native

### 3.1 サイズ・制約（実測）

| case | circuit/IR bytes | public B | private/witness B | proof B | PK B | VK B | actual constraints | estimated constraints |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| `prf` | 84 | 32（導出） | 64（導出） | 276 | 69,956 | 484 | **235** | 240 |
| `t10` | 836 | 160（導出） | 4,480（導出） | 276 | 6,203,284 | 676 | **21,212** | 21,808 |

`actual` は bench が `circuit_constraint_count` で 1 回採取し、凍結値 235 /
21,212 と一致しなければ失敗する。public/private の生バイトは bench の出力項目
ではないため、`public_inputs × 32` / `private_inputs × 32` の導出値と明記する。

### 3.2 PRF — PK decode cold/warm・decode share（20 runs / warmup 2）

単位 ms。`cold` は 1 sample。`canonical` は毎回 PK を checked decode する
`prove`、`prepared` は `prove_prepared`。

| mode | cold | warm prepare p50 / p95 | canonical prove p50 / p95 | prepared prove p50 / p95 | decode share p50 / p95 | share ratio p50 | peak RSS |
|---|---:|---:|---:|---:|---:|---:|---:|
| serial | 177.380 | 204.260 / 225.694 | 252.332 / 291.806 | 88.963 / 104.323 | 162.890 / 189.523 | 0.648 | 5,700 KiB |
| parallel | 97.091 | 103.953 / 138.754 | 168.192 / 200.837 | 52.687 / 61.228 | 114.639 / 142.520 | 0.695 | 7,364 KiB |

- 全 20 sample の canonical / prepared proof が verify 成功
  （`all_canonical_proofs_verify=true`、`all_prepared_proofs_verify=true`）。
- 同一 seed の canonical と prepared の proof bytes は一致
  （`proofs_match_canonical_prove=true`）。
- `decode share` は同一 run の `prove - prove_prepared` であり、synthesis / MSM /
  FFT の内訳ではない。
- R05 memory estimate: reservation 370,292 B（parsed 150,216 B / scratch
  150,120 B / envelope 69,956 B）。これは accounting budget で RSS ではない。

### 3.3 PRF — setup / prepare / prove / verify（opt bench、20 runs / warmup 2）

| mode | setup p50 / p95 | prepare p50 / p95 | prove_parse p50 / p95 | prove_prepared p50 / p95 | verify(parse) p50 / p95 | verify(prepared) p50 / p95 | speedup p50 | peak RSS |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| serial | 101.437 / 111.576 | 169.638 / 219.297 | 263.410 / 308.666 | 100.445 / 109.022 | 7.086 / 8.664 | 8.310 / 9.219 | 2.62x | 5,860 KiB |
| parallel | 44.713 / 52.576 | 87.871 / 101.888 | 138.828 / 196.680 | 41.356 / 52.537 | 7.390 / 10.365 | 7.068 / 9.671 | 3.36x | 7,176 KiB |

- 全 20 sample の `prove_parse` / `prove_prepared` の honest proof が verify 成功。
- `prepare` の値は §3.2 の `prepare_warm_*` と別の位相で測った値であり、同一では
  ない。両方を併記し、片方を他方の代用にしない。
- setup も 20 sample。setup は証明鍵生成であり、本番 ceremony ではない。

### 3.4 T10 — PK decode cold/warm・decode share（20 runs / warmup 2）

単位 ms。n=20 のため **正式な 20 sample 系列**である（3 sample の p95 ではない）。

| mode | cold | warm prepare p50 / p95 | canonical prove p50 / p95 | prepared prove p50 / p95 | decode share p50 / p95 | share ratio p50 | peak RSS |
|---|---:|---:|---:|---:|---:|---:|---:|
| serial | 15,665.346 | 16,786.549 / 17,261.552 | 19,837.371 / 20,714.652 | 3,668.571 / 3,812.157 | 16,276.040 / 16,929.291 | 0.817 | 145,340 KiB |
| parallel | 7,707.293 | 7,839.771 / 8,265.418 | 8,962.006 / 9,510.615 | 1,179.295 / 1,248.079 | 7,795.921 / 8,307.541 | 0.872 | 164,104 KiB |

- 全 20 sample の canonical / prepared proof が verify 成功。proof bytes も一致。
- T10 では checked PK decode が canonical prove の約 82–87% を占める。
- cold は 1 sample であり、cold start の分布は **NOT MEASURED**。
- R05 memory estimate: reservation 33,077,284 B（parsed 13,437,048 B / scratch
  13,436,952 B / envelope 6,203,284 B）。RSS ではない。

### 3.5 T10 — setup / prepare / prove / verify（opt bench、20 runs / warmup 2）

| mode | setup p50 / p95 | prepare p50 / p95 | prove_parse p50 / p95 | prove_prepared p50 / p95 | verify(parse) p50 / p95 | verify(prepared) p50 / p95 | speedup p50 | peak RSS |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| serial | 4,263.038 / 4,378.196 | 15,724.900 / 16,285.508 | 19,276.523 / 20,099.410 | 3,679.700 / 3,880.758 | 8.510 / 10.480 | 9.819 / 11.393 | 5.24x | 148,596 KiB |
| parallel | 1,262.095 / 1,345.706 | 7,800.815 / 8,352.397 | 8,902.858 / 9,189.631 | 1,241.623 / 1,392.783 | 8.838 / 11.236 | 8.909 / 11.208 | 7.17x | 170,384 KiB |

- 全 20 sample の honest proof が verify 成功。
- `prepare` は §3.4 と別系列（opt bench は setup 後に prepare 20 回）。値は
  §3.4 の warm prepare より小さく、phase 間のばらつきを含む。
- `prove_prepared` の p95 は serial 3.881 s / parallel 1.393 s。後述の目標判定は
  この prepared 系列と canonical 系列を分けて行う。

### 3.6 serial / parallel の関係（derived）

| 指標 | serial | parallel | serial / parallel |
|---|---:|---:|---:|
| PRF warm prepare p50 | 204.260 | 103.953 | 1.97x |
| PRF prepared prove p50 | 88.963 | 52.687 | 1.69x |
| T10 warm prepare p50 | 16,786.549 | 7,839.771 | 2.14x |
| T10 prepared prove p50 | 3,668.571 | 1,179.295 | 3.11x |
| T10 decode share p50 | 16,276.040 | 7,795.921 | 2.09x |

比率は上表の p50 から計算した derived 値。decode 経路の parallel 化は
`ark-serialize` の batch check 側の効果であり、deserialize と check の個別分離は
**NOT MEASURED**（[R09](groth16-pk-decode-profiling.md) と同じ）。

## 4. P1 / P2（external composite）

### 4.1 構成・サイズ

| 項目 | P1 `SpendU128Prf` | P2 `TwoPathU128PrfCircuit` |
|---|---|---|
| AIR / circuit id | `7` / revision `1` | `0x2_0003`（131075） / version `1` |
| trace / rows | **128 rows × 657 columns** | `k=14`（`2^14 = 16,384` rows は k からの導出。直接採取ではない） |
| public | 33 values / **326 B** | 6 values / **228 B** |
| witness | **2,256 B** | **2,320 B** |
| proof | **521,963 B** | **7,744 B** |
| constraints | **2,435** symbolic base（bound 8,192、max degree 8） | **42 custom constraint polynomials / 17 gates** |
| PK / VK | 分離 keygen なし（FRI config は prove 内） | keygen/setup は `prepare_external`。PK/VK bytes は harness 未出力 |
| descriptor / digest | `5e1a2818c5c4aa4b095f37965a931a9c6140166ebf19827dfc663d0b2f993543` | circuit digest は `9e` × 32、VK digest `d121f1e7825509903a0ec18ee030795e956c7e9d74c80e73fa44290d79dafcb8` |
| `prepare` | — | **3,817.637 ms（1 sample）** |

P1 の descriptor digest は §1.1 のとおり、R08 の `ffi.rs` 編集後の build で
再取得した。P2 の `k=14` は 66 Poseidon permutations（64 Merkle + 2 PRF）と
limb 領域に対する最小値。

### 4.2 prove / verify（20 runs / warmup 2、全 sample verify）

| composite | prove p50 | prove p95 | prove mean | verify p50 | verify p95 | verify mean | invalid proof rejection（1 sample） |
|---|---:|---:|---:|---:|---:|---:|---:|
| P1 | 3,583.449 | **4,270.291** | 3,733.642 | 34.254 | 35.364 | 33.604 | 2.858 ms |
| P2 | 1,765.409 | **1,967.170** | 1,814.371 | 39.365 | 60.105 | 41.855 | 36.080 ms |

- 両方とも 20/20 sample の proof を prove 直後に verify し、全成功
  （`all_samples_verified=true`）。
- invalid proof rejection は最後の proof byte を 1 bit 反転した **1 sample
  smoke**。分布・worst-case ではない。
- P1 の proof 長は run ごとの FRI proof で変動し得る。本 run は 521,963 B。

### 4.3 P1 / P2 の peak RSS（1 sample smoke、20 sample 系列とは別）

20 sample の bench は RSS を出力しない。参考として、ビルド済み binary を直接
`RUNS=1 WARMUP=1` で実行し、Python `resource.getrusage(RUSAGE_CHILDREN)` で
子プロセスの `ru_maxrss` を 1 sample だけ採取した。**20 sample の分布ではなく、
prove/verify の性能表とも混ぜない。**

| composite | peak RSS（1 sample） | 条件 |
|---|---:|---|
| P1 | **66,272 KiB** | `bench_spend_u128_prf`、RSS smoke |
| P2 | **619,052 KiB** | `bench_two_path_u128_prf`、RSS smoke（keygen/prepare + prove を含む） |

P2 の値が大きいのは `prepare_external`（k=14 の keygen/setup）と prove の一時
領域を含むため。内訳は分離していない。linear memory は native では該当しない
（WASM の値を §5 に記載）。20 sample 系列の RSS は **NOT MEASURED**。

## 5. Browser / Node / WASM

### 5.1 square — Node WASM 20 sample（R11 実測）

`bench-decode.mjs --runs 20`。1 sample = fresh Node child process + fresh WASM
module。warmup なし。

| 項目 | min | p50 | p95（derived） | mean（derived） | max |
|---|---:|---:|---:|---:|---:|
| `prepare`（checked decode 1 回目） | 25.763 | 30.032 | 40.173 | 31.058 | 43.865 |
| `prepare` 2 回目（同じ key を再 decode） | 12.970 | 16.558 | 18.924 | 15.831 | 19.738 |
| `prepared_prove` first | 37.523 | 45.535 | 51.411 | 46.407 | 74.991 |
| `prepared_prove` cached | 25.186 | 28.732 | 35.968 | 29.914 | 36.392 |

- fixture: square `tests/fixtures/groth16_bls12381_v1.hex`（SHA-256
  `8861dcdb247bde79a189d53f43dbd2cc32bf71d39ab566a88a93894fe03a8737`）。
  circuit 44 B / PK 1,660 B / public 32 B / witness 32 B / proof 276 B。
- pkg wasm: **1,141,661 B**、SHA-256
  `692ea46c1390bc36dcbeca8fc4dbcdfa544f9f897655d57ded21bb82e4ecda3a`。
- WASM linear memory: cap 2 で 1,179,648 B、cached prove 後 1,310,720 B。
- process peak RSS: p50 70,680 KiB（min 70,148 / max 71,968）。
- prepared memory estimate: 6,124 B/key、cap 2 で 12,248 B、limit 67,108,864 B。
- JS→WASM copy: prepare 1,704 B、prove 入力 108 B、proof 276 B、1 sample 合計
  2,472 B。
- 負例は 20/20 で PASS（3 個目 prepare 拒否、double release、解放済み handle、
  handle 0、未知 handle、clear 後 handle、clear 後 release、memory 0 復帰）。
- **注意**: この harness は proof の envelope（`RCG16B2P` / version 2 / profile 2 /
  body 192 / 276 B）を検査するが、暗号学的 verify は行わない。20/20 で
  proof が異なること（entropy）は確認したが、20 sample の per-sample verify は
  **NOT MEASURED**。既存 CI の単発 verify は PASS している。

### 5.2 T10 — R10 の n=3 引用（R11 では再実行せず）

[Browser PK cache profiling §3](browser-pk-cache-profiling.md) の T10 n=3。

| 項目 | p50 | min–max |
|---|---:|---:|
| `prepare`（checked decode 1 回目） | 66,695.375 | 60,878.631–86,240.354 |
| `prepare` 2 回目 | 64,118.267 | 63,268.834–90,700.635 |
| `prepared_prove` first | 13,473.565 | 12,948.391–20,797.436 |
| `prepared_prove` cached | 12,885.672 | 12,826.957–18,857.785 |

- T10 fixture: CIRCUIT 836 B / PK 6,203,284 B / public 5 / witness 4,480 B /
  estimated constraints 21,808。pkg wasm は square と同じ 1,141,661 B。
- WASM linear memory: cap 2 で 86,835,200 B、cached prove 後 103,284,736 B。
  process peak RSS 172,088 KiB。
- **統計的 p95 は NOT MEASURED**（n=3 の中央値と min–max のみ。p95 を主張しない）。
- constraint count は browser では再採取していない。T10 は native 実測の
  21,212（estimated 21,808）を同じ fixture の値として引用する。square の
  constraint count は bench 出力に無く **NOT MEASURED**。

### 5.3 既存の PRF CI / Chromium Worker / WASI / ICP（単発、引用）

出典 artifact: `/tmp/opencode/h3-prf-web.0BkP07/h3-prf-web-evidence.json` と
`/tmp/opencode/square-final/*-measurements.json`。R11 では再実行していない。

| 経路 | 値 | sample |
|---|---|---:|
| Node WASM T10 prove（PRF fixture） | first 12,101.936 ms / cached 11,968.132 ms、prepare 57,791.432 ms | 1 |
| Node WASM T10 peak RSS / linear memory | 171,548 KiB / 103,284,736 B | 1 |
| Chromium 158 Worker T10 prove | first 12,170.5 ms / cached 12,428.7 ms、prepare 61,920.6 ms | 1 |
| Chromium 158 Worker T10 linear memory | 83,099,648 B | 1 |
| Node WASI verify（square） | 48.374 ms、linear memory 1,310,720 B | 1 |
| Node WASI verify（T10/PRF） | 63.084 ms、linear memory 1,310,720 B | 1 |
| PocketIC verify（square） | **261,282,746 instructions**、cycles debited **268,841,546**、linear memory 1,310,720 B | 1 |
| PocketIC verify（T10/PRF） | **326,856,387 instructions**、cycles debited **334,671,443**、linear memory 1,310,720 B | 1 |

- WASM bytes（PRF CI build）: browser prover 1,538,014 B / WASI verifier
  500,454 B / canister 428,456 B。§5.1 の pkg wasm 1,141,661 B とは別 build
  であり、混在させない。
- PocketIC は **local** の `@dfinity/pic 0.25.0`。mainnet ではない。
  `updateCyclesDebited` は ingress/execution fee を含み、verifier 単体の cycle
  tariff ではない。**ingress の分離値・IC heap は NOT MEASURED**。linear memory
  high-water のみ記録する。
- 既存 docs の square 261,272,556 / T10 326,844,556 instructions は別 run の
  値としてそのまま保持する。本稿は上表の artifact 値を引用し、両者を混ぜない。
- WASI / ICP の 20 sample 統計は **NOT MEASURED**。

## 6. Nim

- **BLS12-381 の Nim 経由 PRF bench（R12b 追補）**: `ci/groth16_bls12381_prf_bench.nim`
  を追加し、`RUNS=20 WARMUP=2` で canonical PRF circuit（`prf(domain,key,context)`、
  public = H3 KAT）を setup 1 回 + prove/verify 20 回実行した。
  - setup: **168.712 ms**（1 sample）
  - canonical prove（decode 込み）: p50 **278.844 ms** / p95 **300.626 ms**
  - 20/20 verify 成功。
  - 既存の `ci/groth16_prover_bench.nim` は BN254 legacy のままであり、BLS 用は
    この新規 script を使う。Nim binding の性能は Rust canonical prove
    （p50 283.681 ms 前後）と同程度で、Nim 側の追加 overhead は支配的でない。
- Nim の BLS verify 単体を分離した値は **NOT MEASURED**（上記 prove ループ内で
  毎回 verify しているが、verify 時間は分離していない）。

### 6.1 Merkle32 all-left / all-right / mixed（native microbench、R12b 追補）

`rustcrypto-ffi/examples/groth16_bls12381_hash_bench.rs` を追加し、pinned
Neptune/Filecoin Poseidon helper を `RUNS=20 WARMUP=2` で測定した。proof では
なく hash helper の native microbench であり、回路制約の証明時間ではない。

| 操作 | p50 (ms) | p95 (ms) |
|---|---:|---:|
| Poseidon（arity 2） | 0.020488 | 0.036618 |
| H3 keyed-sponge PRF | 0.031588 | 0.036098 |
| Merkle32 all-left | 0.669036 | 2.867620 |
| Merkle32 all-right | 0.657364 | 0.751819 |
| Merkle32 mixed | 0.626948 | 0.660600 |

all-left の p95 は単発の scheduler outlier を含む（p50 は他 2 系列と同程度）。
T10 の 2-path proof は mixed schedule の 2 本を含むが、proof 全体の p95 は
§3 の T10 系列を参照する。microbench は fixed fixture の native helper のみで、
回路の witness 生成・MSM・Fiat–Shamir は含まない。

## 7. invalid-proof rejection cost

| 対象 | 方法 | 結果 | sample |
|---|---|---|---:|
| P1 | 最後の proof byte を 1 bit 反転し `application::verify` | 拒否、**2.858 ms** | 1 |
| P2 | 最後の proof byte を 1 bit 反転し `registry::verify` | 拒否、**36.080 ms** | 1 |
| BLS `arithmetic` / `poseidon` / `merkle32` / `merkle32_x2` | H5 の tampered proof（末尾 1 B 反転） | p50 **2.375 / 1.846 / 1.836 / 1.739 ms**（全 20 回拒否） | 20（既存 H5、再実行せず） |
| 同上 wrong public | canonical のまま 1 B 反転、pairing まで到達 | p50 **8.696 / 9.266 / 7.782 / 8.108 ms**（全 20 回拒否） | 20（既存 H5、再実行せず） |
| BLS T10 / PRF | R11 の bench は正常系のみ | **NOT MEASURED**（拒否は integration test が確認済みだがコスト未採取） | — |
| Browser T10 | 既存 CI の tampered verify | 拒否 PASS、コストは **NOT MEASURED** | 1 |

tampered proof の BLS 拒否は point decode/validation 段階で起き、pairing まで
到達しない。したがって H5 の tampered 値は「不正 proof の decode 拒否コスト」
であり、full verify コストではない。wrong public の値が full verify に近い。

## 8. 目標判定

目標は **目標であり保証ではない**。本測定は単一 native host・fixed seed・
development fixture の結果である。

| 目標 | 判定 | 根拠 |
|---|---|---|
| desktop warm prove p95 <= 5 s（BLS prepared parallel） | **MET** | PRF 61.228 ms（pk_decode）/ 52.537 ms（opt）、T10 1,248.079 ms（pk_decode）/ 1,392.783 ms（opt） |
| desktop warm prove p95 <= 5 s（BLS prepared serial） | **MET** | PRF 104.323 / 109.022 ms、T10 3,812.157 / 3,880.758 ms |
| desktop warm prove p95 <= 5 s（BLS canonical T10 serial） | **NOT MET** | 20,714.652 ms（約 4.1 倍）。decode が支配（share ratio 0.817） |
| desktop warm prove p95 <= 5 s（BLS canonical T10 parallel） | **NOT MET** | 9,510.615 ms（約 1.9 倍）。decode が支配（share ratio 0.872） |
| desktop warm prove p95 <= 5 s（P1） | **MET（余裕小）** | 4,270.291 ms |
| desktop warm prove p95 <= 5 s（P2） | **MET** | 1,967.170 ms |
| desktop warm prove p95 <= 5 s（Browser square cached） | **MET（小回路）** | 35.968 ms |
| desktop warm prove p95 <= 5 s（Browser T10 cached） | **NOT MET** | R10 p50 12,885.672 ms（n=3、p95 は NOT MEASURED）。約 2.6 倍 |
| mobile <= 10 s | **NOT MEASURED** | 実端末・mobile 未実行 |
| IC verify <= 5B instructions | **MET（local PocketIC の 2 fixture、単発）** | square 261,282,746（0.261B）、T10/PRF 326,856,387（0.327B）。mainnet は NOT MEASURED |
| macOS arm64 / mainnet ICP | **NOT MEASURED** | 実機・mainnet 権限なし。PocketIC を mainnet と表示しない |

### 8.1 未達時の判断

- BLS T10 の canonical prove は serial / parallel とも desktop 目標を超える。
  主因は checked PK decode（decode share 0.817 / 0.872）であり、R11 の範囲では
  コード最適化を追加していない。目標を満たすには **prepared key を前提**とする
  必要がある。prepared 系列は serial 3.81 s / parallel 1.25 s で目標内だが、
  初回 decode 16.79 s / 7.84 s を別途支払う。
- Browser T10 は cached prove でも約 12.9 s で desktop 目標を超える。Node /
  Chromium Worker の既存単発値も約 12 s で同傾向。R11 では SIMD / Worker 並列 /
  WASM threads を採用せず（R10 の判断を維持）、browser T10 の目標達成は未了。
- P1 は 4.27 s で目標内だが余裕が小さい。host 競合や再実行で 5 s を超える可能性が
  あり、達成を一般化しない。
- 目標未達を理由に、制約・Merkle depth・range・canonical/subgroup 検査・cap を
  緩めていない。追加最適化は別作業（R11b の残課題 / R12）として扱う。

## 9. NOT MEASURED（明示）

- **macOS arm64**、**mobile 実端末**（iOS/Android）、**mainnet ICP**。
- BLS T10 / PRF の **invalid-proof rejection cost**、**cold start の分布**、
  **deserialize と batch check の個別時間**、**synthesis/FFT/MSM/serialize の
  個別時間**。
- BLS の **WASI / ICP の 20 sample 統計**、
  **Chromium Worker の 20 sample 統計**。
- Browser T10 の **統計的 p95**（n=3 の p50 と min–max のみ）、
  Browser square の **per-sample cryptographic verify**。
- P1/P2 の **20 sample 系列の peak RSS / linear memory / PK・VK bytes**
  （P2 は VK digest のみ。RSS は §4.3 の 1 sample smoke だけ）。
- P1/P2 の **WASM / Node / WASI / ICP** 性能。
- **IC heap**、**ingress の分離値**、**mainnet cycles**。
- 長時間運用・並行 prepare/prove・multi-thread scaling・allocator
  fragmentation。
- 第三者 KAT、独立 cryptanalysis、ceremony / key provenance、release 承認
  （Gate D）。

## 10. 再現コマンド

保存先は `/tmp/opencode/r11/`（リポジトリ未 commit）。

```sh
cd /application/rustcrypto-ffi

# BLS PRF: pk_decode serial / parallel（20 runs, warmup 2）
CARGO_TARGET_DIR=/tmp/opencode/target-r11 cargo run --locked --release \
  --no-default-features --features groth16-bls12381-prover \
  --example groth16_bls12381_pk_decode_bench -- \
  --case prf --runs 20 --warmup 2 --out /tmp/opencode/r11/pk_decode_prf_serial.json
CARGO_TARGET_DIR=/tmp/opencode/target-r11 cargo run --locked --release \
  --no-default-features --features groth16-bls12381-prover,groth16-bls12381-parallel \
  --example groth16_bls12381_pk_decode_bench -- \
  --case prf --runs 20 --warmup 2 --out /tmp/opencode/r11/pk_decode_prf_parallel.json

# BLS PRF: opt bench serial / parallel（20 runs, warmup 2）
CARGO_TARGET_DIR=/tmp/opencode/target-r11 cargo run --locked --release \
  --no-default-features --features groth16-bls12381-prover \
  --example groth16_bls12381_opt_bench -- \
  --case prf --runs 20 --warmup 2 --out /tmp/opencode/r11/opt_prf_serial.json
CARGO_TARGET_DIR=/tmp/opencode/target-r11 cargo run --locked --release \
  --no-default-features --features groth16-bls12381-prover,groth16-bls12381-parallel \
  --example groth16_bls12381_opt_bench -- \
  --case prf --runs 20 --warmup 2 --out /tmp/opencode/r11/opt_prf_parallel.json

# BLS T10: pk_decode serial / parallel（20 runs, warmup 2）
CARGO_TARGET_DIR=/tmp/opencode/target-r11 cargo run --locked --release \
  --no-default-features --features groth16-bls12381-prover \
  --example groth16_bls12381_pk_decode_bench -- \
  --case t10 --runs 20 --warmup 2 --out /tmp/opencode/r11/pk_decode_t10_serial.json
CARGO_TARGET_DIR=/tmp/opencode/target-r11 cargo run --locked --release \
  --no-default-features --features groth16-bls12381-prover,groth16-bls12381-parallel \
  --example groth16_bls12381_pk_decode_bench -- \
  --case t10 --runs 20 --warmup 2 --out /tmp/opencode/r11/pk_decode_t10_parallel.json

# BLS T10: opt bench serial / parallel（20 runs, warmup 2）
CARGO_TARGET_DIR=/tmp/opencode/target-r11 cargo run --locked --release \
  --no-default-features --features groth16-bls12381-prover \
  --example groth16_bls12381_opt_bench -- \
  --case t10 --runs 20 --warmup 2 --out /tmp/opencode/r11/opt_t10_serial.json
CARGO_TARGET_DIR=/tmp/opencode/target-r11 cargo run --locked --release \
  --no-default-features --features groth16-bls12381-prover,groth16-bls12381-parallel \
  --example groth16_bls12381_opt_bench -- \
  --case t10 --runs 20 --warmup 2 --out /tmp/opencode/r11/opt_t10_parallel.json

# P1 / P2（20 runs, warmup 2）
cd /application/examples/plonky3-external-air
RUNS=20 WARMUP=2 cargo run --locked --release --example bench_spend_u128_prf \
  > /tmp/opencode/r11/p1_bench.stdout.json 2> /tmp/opencode/r11/p1_bench.stderr.log
cd /application/examples/zakura-external-circuit
RUNS=20 WARMUP=2 cargo run --locked --release --example bench_two_path_u128_prf \
  > /tmp/opencode/r11/p2_bench.stdout.json 2> /tmp/opencode/r11/p2_bench.stderr.log

# P1 descriptor digest（R08 ffi.rs 編集後の build）
cd /application/examples/plonky3-external-air
cargo test --locked --release --test spend_u128_prf -- --nocapture

# Browser square 20 sample（既存 pkg を使用。T10 は R10 の n=3 を引用）
cd /application/web/groth16-bls12381-prover
node bench-decode.mjs --runs 20 \
  > /tmp/opencode/r11/browser_square_n20.json \
  2> /tmp/opencode/r11/browser_square_n20.stderr.log

cd /application && git diff --check
```

実測 sample 数:

| 系列 | runs | warmup | 備考 |
|---|---:|---:|---|
| BLS PRF / T10 `pk_decode` | 20 | 2 | cold は 1 sample |
| BLS PRF / T10 `opt` | 20 | 2 | setup も 20 |
| P1 / P2 | 20 | 2 | prove 直後に全 verify |
| Browser square | 20 | 0 | fresh process ごと |
| Browser T10 | 3 | 0 | R10 の引用。R11 では再実行せず |
| WASI / ICP / Chromium Worker | 1 | — | 既存 artifact の引用 |

## 11. 保存 artifact

- `/tmp/opencode/r11/pk_decode_prf_{serial,parallel}.json` と `.stdout.json` /
  `.stderr.log`
- `/tmp/opencode/r11/opt_prf_{serial,parallel}.json` と `.stdout.json` /
  `.stderr.log`
- `/tmp/opencode/r11/pk_decode_t10_{serial,parallel}.json` と `.stdout.json` /
  `.stderr.log`
- `/tmp/opencode/r11/opt_t10_{serial,parallel}.json` と `.stdout.json` /
  `.stderr.log`
- `/tmp/opencode/r11/p1_bench.{stdout.json,stderr.log}`、
  `/tmp/opencode/r11/p1_descriptor_test.{stdout.log,stderr.log}`
- `/tmp/opencode/r11/p2_bench.{stdout.json,stderr.log}`
- `/tmp/opencode/r11/{p1,p2}_rss_smoke.{json,stdout.json,stderr.log}`
- `/tmp/opencode/r11/browser_square_n20.json` / `.stderr.log`
- `/tmp/opencode/r11/source-state.txt`（HEAD / `ffi.rs` 状態 / source・lock SHA-256）
- 引用した既存 artifact:
  `/tmp/opencode/h3-prf-web.0BkP07/h3-prf-web-evidence.json`、
  `/tmp/opencode/square-final/{ic,node,browser}-measurements.json`

## 12. 非主張

- 本稿は production の性能・安全性承認ではない。fixed seed の development
  setup であり、本番鍵・ceremony の証拠ではない。
- 単一 host・単一 working tree の記録であり、他 machine / mobile / macOS arm64 /
  mainnet ICP の目標達成を保証しない。
- T10 の p95 は n=20 の nearest-rank であり、信頼区間ではない。Browser T10 は
  n=3 で p95 を主張しない。WASI/ICP/Worker は 1 sample である。
- PocketIC の instructions / cycles は local の単発値であり、mainnet の料金・
  上限・実行時間を保証しない。
- 暗号パラメータ、制約、Merkle depth、range、canonical/subgroup/infinity 検査、
  cap を性能のために弱めていない。
- 単一 `Fr` digest を strict 128-bit と表示しない。P1/P2 の外部 composite は
  ownership / ledger / nullifier の意味を提供しない。

## 13. S08 追補（2026-12-13）— 統計的不足の補完

本節は R11 の既存値を**置き換えず**、S08 で追加測定した系列と、R11 から
再利用した系列の条件を記録する。詳細・全 sample・判定は
[s08-statistical-gaps](https://github.com/dumblepy/nim-rustcrypto/blob/eb3cb10980fc580143a85f2a5448ec319ea4362c/docs/engineering/s08-statistical-gaps.md) を正とする。

- **再利用**: BLS native serial/parallel の PRF/T10（`pk_decode` / `opt`）は
  `rustcrypto-ffi/src/groth16_bls12381_prover.rs` SHA-256
  `aa1154bcf01654236d74a23a2ae473086d3e42978883295eb4293556465f6a6e` と
  `rustcrypto-ffi/Cargo.lock` `b65c4249ff2bd8cc451b35bc957dacb1db844551e62c6a07741df9063a8b7234`
  が R11/S06 と一致し、同じ host 種別（AMD EPYC 8 vCPU、Linux x86_64）であるため
  §3 の n=20 をそのまま参照する。再実行はしていない。
- **新規**: Nim BLS PRF の setup / cold+warm prepare / canonical prove /
  prepared prove / verify / 拒否コストを n=20 で分離（§6 の追補は本節の
  下に記載）。Browser square は `bench-decode.mjs --runs 20` で全 40 proof を
  wasm `verify` export で暗号学的に検証。T10 は fresh process 1 個で
  prepare 2 回 + prepared prove 20 回（proof 分布 n=20、prepare n=1）。
  Chromium module Worker square n=20 は WASI verifier で全 proof を検証。
  WASI square verify n=20、PocketIC square verify n=20。
- **P1/P2**: S01 で AIR 8（constraints 2,432）に変わったため、R11 の P1
  （AIR 7、2,435）は再利用せず再測定した。P1 native n=20 p50/p95
  3,529.703 / 3,913.083 ms、P2 native n=20 1,659.113 / 1,765.533 ms
  （いずれも全 20 sample verify）。詳細は S08 文書。
- **判定**: desktop 目標は BLS prepared・P1・P2 で **MET**、BLS T10 canonical
  と Browser T10 は **NOT MET**。mobile / mainnet / T10 の Worker・WASI・ICP
  n=20 は **NOT MEASURED**。R11 §8 の判定を変更しない。
