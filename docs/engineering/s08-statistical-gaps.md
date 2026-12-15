# S08 — R11 の統計的不足の補完（BLS Nim / Browser per-sample verify / P1・P2 / WASI・ICP）

> **Historical / superseded（ADR-0126）:** 本書は旧テスト基盤・旧ランタイム時点の記録である。
> 記載された Node / Node WASI / Chromium Worker / Playwright / wasm-bindgen /
> PocketIC のコマンド・実行結果・測定値は歴史的証跡として保持し、現在のテスト実行経路や
> 継続保証ではない。現在の手順は [test-platform-runbook.md](test-platform-runbook.md)、対応範囲は [wasi-capability-table](wasi-capability-table.md) を参照する。
> Wasmer/WASI は Browser / Web Crypto / ICP host API / PocketIC の実行を保証しない。


状態: **experimental statistical evidence（S08a/S08b）**。production の性能・
安全性承認ではなく、独立監査は **NONE**。単一 Linux x86_64 host・単一
working tree・記述統計であり、他 machine / target / circuit へ一般化しない。
未測定は **NOT MEASURED**、目標未達は **NOT MET** と明記する。本作業は
計測 harness と文書の追加が中心で、production の証明・検証経路、制約、
Merkle depth、range、canonical/subgroup 検査、cap、wire semantics を
変更していない。

- 日付: 2026-12-13（UTC、測定は 2026-12-12）
- HEAD commit: `b6a162ecae5affbf870b70861ffb197466aa0fdc`
- ブランチルール: [S08](../../.agent/rules/branch/124-security-設計実装-groth16-bls12-381-の-poseidonmerkle32prf-gadget-移植123-完了後.mdc)
- 既存 evidence（**本稿は置き換えない**）:
  [R11 matrix](r11-performance-matrix.md) /
  [S06 convergence](s06-performance-convergence.md) /
  [R09 pk decode](groth16-pk-decode-profiling.md) /
  [R10 browser cache](browser-pk-cache-profiling.md) /
  [S07 stress](groth16-prepared-key-stress.md) /
  [P1 runtime](p1-prf-target-runtime.md) /
  [P2 runtime](pasta-prf-target-runtime.md)
- 変更した計測 harness:
  `ci/groth16_bls12381_prf_bench.nim`、
  `web/groth16-bls12381-prover/{src/lib.rs,bench-decode.mjs}`、
  `examples/plonky3-external-air/examples/bench_spend_u128_prf.rs`、
  `examples/zakura-external-circuit/examples/bench_two_path_u128_prf.rs`、
  `ci/test_zakura_external_runtime.sh`（P2 bench の opt-in のみ）

> `SETUP=development-fixed-seed-NOT-PRODUCTION`。fixture の PK/VK/proof は
> 本番鍵ではなく ceremony の成果物でもない。数値は性能保証ではない。

## 1. 環境・source digest

| 項目 | 値 |
|---|---|
| HEAD | `b6a162ecae5affbf870b70861ffb197466aa0fdc` |
| working tree | **dirty**（S01–S07 と本 S08 の変更を含む） |
| `rustcrypto-ffi/src/groth16_bls12381_prover.rs` | SHA-256 `aa1154bcf01654236d74a23a2ae473086d3e42978883295eb4293556465f6a6e`（R11/S06 と同一） |
| `rustcrypto-ffi/Cargo.lock` | SHA-256 `b65c4249ff2bd8cc451b35bc957dacb1db844551e62c6a07741df9063a8b7234`（R11/S06 と同一） |
| `web/groth16-bls12381-prover/src/lib.rs` | SHA-256 `94fa22a4b4cf7392b88612bb0ac00a79afa4b5437c07610d30e478a744450e7e`（`verify` export 追加後） |
| pkg wasm（square/T10 共通） | **1,141,727 B**、SHA-256 `2d305a5cc1814295fffe9e05c380549382ee78676161729db2878de4ea9db599` |
| square fixture | `tests/fixtures/groth16_bls12381_v1.hex`、SHA-256 `8861dcdb247bde79a189d53f43dbd2cc32bf71d39ab566a88a93894fe03a8737` |
| T10 fixture | `/tmp/opencode/h3-prf-web.0BkP07/h3_prf_fixture.hex`、SHA-256 `aa5ed5f80890ddc10f6acf96aec1ba4484036792fe5371b06c60ed80c6ea4966` |
| toolchain | `rustc 1.99.1 (58cf8f9c3 2026-10-13)` / `cargo 1.99.1` / Nim 2.2.12 / Node `v24.22.1` |
| Chromium | Google Chrome for Testing `158.0.8127.18`（headless、`--no-sandbox`、COOP/COEP なし） |
| WASI verifier | `wasm32-wasip1` `groth16_bls12381_verify_stdin.wasm`（500,262 B） |
| ICP | local PocketIC（`@dfinity/pic` 0.25.0）、mainnet ではない |
| target | `x86_64-unknown-linux-gnu`（native）、`wasm32-unknown-unknown`、`wasm32-wasip1` |
| CPU | AMD EPYC Processor (with IBPB)、8 vCPU、1 thread/core、KVM guest |
| memory | `MemTotal` 24,604,100 kB |
| OS | Linux `7.0.0-42-generic` x86_64（Ubuntu 24.04 base） |
| setup | development fixed-seed single-party setup |

### 1.1 R11 を再利用した系列

R11 の BLS native serial/parallel（PRF/T10 の `pk_decode` と `opt`）は、
上表の `groth16_bls12381_prover.rs` と `Cargo.lock` の SHA-256 が R11/S06 と
一致し、同じ host 種別であるため **再実行せず参照**する。R11 の値は
[R11 §3](r11-performance-matrix.md) にそのまま残す。本稿の表には再掲するが、
「R11 n=20 の引用」と明記し、S08 の新規測定と混ぜない。

S01 で P1 の AIR が AIR 7（constraints 2,435）から AIR 8
（constraints 2,432）へ変わったため、**R11 の P1 値は再利用せず**、
本稿で native n=20 を再測定した。P2 は回路不変だが S03/S05 の Cargo 変更後
の binary で再測定した。

## 2. 方法

- 1 sample の定義は harness ごとに異なる。BLS Nim は 1 process 内の
  1 回の呼び出し。Browser `bench-decode.mjs` は **fresh Node child process +
  fresh WASM module**。`bench-decode` の `prepareMs` は各 fresh process の
  **最初の prepare（cold）**、`secondPrepareMs` は同じ process の 2 回目、
  `proveSeries` は同じ process 内の prepared prove である。
- BLS Nim は `RUNS=20 WARMUP=2`。setup 20、prepare cold 1 + warm 20、
  canonical prove 20、prepared prove 20、verify は各 20（prove 直後）、
  拒否コストは tampered/wrong-public 各 20。
- Browser square は `node bench-decode.mjs --runs 20`（20 child processes、
  各 2 prepare + 2 prepared prove）。全 40 proof を pkg の `verify` export で
  暗号学的に検証（envelope 検査だけにしない）。
- Browser T10 は `--runs 1 --prove-runs 20`。fresh process **1 個**で
  prepare 2 回 + prepared prove **20 回**。proof の分布は n=20 だが、
  prepare は n=1、sample は 20 個の fresh process ではない。
- Chromium Worker square は module Worker で prepare 1 回 + warmup 2 +
  prove 20。各 proof を Node 側 WASI verifier で暗号学的に検証。
- WASI は square proof を warmup 2 + verify 20。
- PocketIC は square proof を install 後 cold 1 + warmup 2 + verify 20。
- p50/p95 は sample を sort した linear interpolation（R-7）で計算した
  **記述統計**であり、信頼区間ではない。R11 の nearest-rank 値と計算方法が
  異なるため、R11 の値を本稿の値で上書きしない。
- peak RSS は Linux `/proc/self/status` の `VmHWM`（process 全体）。WASM
  linear memory は `instance.exports.memory.buffer.byteLength`（high-water）。
  prepared-memory 予算（ADR-0123）とは別物である。

## 3. BLS12-381 native（R11 n=20 の引用）

単位 ms。source/lock/host が一致するため R11 を参照する。本 S08 では
再実行していない。詳細な定義・decode share・split は
[R11 §3](r11-performance-matrix.md) と [S06](s06-performance-convergence.md)。

| 系列 | n | prepare warm p50 / p95 | canonical prove p50 / p95 | prepared prove p50 / p95 | verify p50 / p95 |
|---|---:|---:|---:|---:|---:|
| PRF serial | 20 | 204.260 / 225.694 | 252.332 / 291.806 | 88.963 / 104.323 | 7.086 / 8.664 |
| PRF parallel | 20 | 103.953 / 138.754 | 168.192 / 200.837 | 52.687 / 61.228 | 7.390 / 10.365 |
| T10 serial | 20 | 16,786.549 / 17,261.552 | 19,837.371 / 20,714.652 | 3,668.571 / 3,812.157 | 8.510 / 10.480 |
| T10 parallel | 20 | 7,839.771 / 8,265.418 | 8,962.006 / 9,510.615 | 1,179.295 / 1,248.079 | 8.838 / 11.236 |

- 全 20 sample の canonical / prepared proof が verify 成功。proof bytes は
  canonical と prepared で一致（R11）。
- sizes: PRF circuit 84 B / proof 276 B / VK 484 B / PK 69,956 B /
  constraints 235（estimated 240）。T10 circuit 836 B / proof 276 B /
  VK 676 B / PK 6,203,284 B / constraints 21,212（estimated 21,808）。
- T10 の cold は R11 で 1 sample。**cold 分布は NOT MEASURED**のまま。
- BLS の arithmetic / Poseidon / Merkle32 all-left/right/mixed / 2-path の
  real proof 系列は R11/H5 の既存 evidence を参照する。本 S08 では
  PRF/T10 以外の個別回路を再実行していない（source digest は一致）。
  hash helper の native microbench（R12b）は proof 計測ではないため、
  proof 時間の代用にしない。

## 4. BLS12-381 Nim（S08 新規、n=20）

`ci/groth16_bls12381_prf_bench.nim` を拡張し、setup / prepare（cold と warm）/
canonical prove / prepared prove / verify / 拒否コストを分離した。
`RUNS=20 WARMUP=2`。Nim の PRF circuit は `circuit(1,3)` で
domain/key/context をすべて private にした形状であり、Rust `prf` case
（domain を定数、private 2）とは **circuit/PK が一致しない**。したがって
Rust bench の PK 69,956 B と直接比較しない。

| 項目 | p50 | p95 | 備考 |
|---|---:|---:|---|
| setup（n=20） | 147.048 | 182.759 | development setup |
| prepare cold（1 sample） | **200.697** | — | この process の最初の decode |
| prepare warm（n=20） | 182.383 | 209.947 | 2 回目以降 |
| canonical prove（n=20） | 261.607 | 308.479 | decode 込み |
| prepared prove（n=20） | **103.012** | **130.779** | decode なし |
| verify（canonical、n=20） | 7.198 | 8.536 | prove 直後 |
| verify（prepared、n=20） | 8.209 | 9.591 | prove 直後 |
| tampered proof 拒否（n=20） | 1.896 | 2.285 | 20/20 拒否 |
| wrong public 拒否（n=20） | 6.836 | 8.171 | 20/20 拒否 |

- 全 40 honest proof（canonical 20 + prepared 20）が verify 成功
  （`all_canonical_proofs_verify=true`、`all_prepared_proofs_verify=true`）。
- proof 276 B / VK 484 B / PK 70,880 B / circuit 48 B /
  estimated constraints 239 / peak RSS 38,588 KiB。
- Nim の `prove` は毎回 OS CSPRNG を使うため、canonical と prepared の
  proof bytes は一致しない（`proofs_match_canonical_prove=false`）。
  Rust bench が固定 seed で一致するのとは前提が異なる。一致を性能・
  正しさの条件にしていない。
- prepare cold 200.697 ms は warm p50 182.383 ms より大きいが、cold は
  1 sample であり分布ではない。cold 分布は **NOT MEASURED**。
- Nim 経由の prepared prove p50 103.012 ms は、Rust native PRF prepared
  p50 88.963 ms（R11）と同じ桁で、Nim wrapper の追加 overhead は支配的で
  ない（回路形状が異なるため厳密な比較ではない）。

## 5. Browser / WASM（square と T10）

### 5.1 square — Node WASM、fresh process n=20、全 proof 暗号学的 verify

`node bench-decode.mjs --runs 20`。1 sample = fresh process + fresh module。
各 sample は prepare 2 回 + prepared prove 2 回。**40 proof すべて**を
pkg の `verify(circuit, vk, proof, public)` で検証した。

| 項目 | p50 | p95 | min | max |
|---|---:|---:|---:|---:|
| `prepare` cold（checked decode、fresh process の 1 回目） | 30.331 | 40.530 | 25.270 | 76.495 |
| `prepare` 2 回目（同じ key の再 decode） | 15.565 | 21.567 | 12.439 | 22.674 |
| `prepared_prove` first | 44.607 | 61.061 | 39.624 | 66.181 |
| `prepared_prove` cached | 29.048 | 39.744 | 24.396 | 52.808 |
| `prepared_prove` 全 40 proof | 39.789 | 56.247 | 23.700 | 66.181 |
| wasm `verify` 全 40 proof | 26.585 | 33.738 | 20.000 | 34.000 |
| process peak RSS（KiB） | 72,300 | 73,851 | 71,224 | 74,364 |
| process RSS after cached prove（B） | 72,992,768 | 74,458,112 | 71,610,368 | 75,100,160 |

- `prepare` の行は **20 個の fresh process の 1 回目**であり、cold の
  20 sample 分布である（同じ process の 2 回目が次行）。warm な連続 decode
  ではない。
- 全 40 proof が暗号学的に verify 成功（`allProofsVerified=true`）。
  2 proof が異なること（Web Crypto entropy）も確認。
- fixed-size: circuit 44 B / PK 1,660 B / VK 484 B / public 32 B /
  witness 32 B / proof 276 B。prepared memory estimate 6,124 B/key、
  cap 2 で 12,248 B、limit 67,108,864 B。
- WASM linear memory: cap 2 で **1,179,648 B**、cached prove 後
  **1,310,720 B**、clear 後も **1,310,720 B**（high-water は shrink しない）。
- JS→WASM copy: prepare 1,704 B、prove 入力 108 B、proof 276 B、
  1 sample 合計 2,472 B（既存 API の署名から算出）。
- 負例: 3 個目 prepare、double release、release 済み handle、handle 0、
  未知 handle、clear 後 handle、clear 後 release をすべて拒否。
  clear 後 count/bytes/memory は 0。
- 拒否コスト（wasm verifier、1 sample）: tampered proof は status 21 で
  **8.053 ms**、wrong public は status 8 で **26.849 ms**。分布ではない。

### 5.2 T10 — Node WASM、prove 分布 n=20（prepare は n=1）

`BLS12381_T10_FIXTURE=... node bench-decode.mjs --runs 1 --prove-runs 20`。
fresh process 1 個で prepare 2 回 + prepared prove 20 回。**20 proof すべて**
を wasm `verify` で検証した。

| 項目 | p50 | p95 | min | max | n |
|---|---:|---:|---:|---:|---:|
| `prepare` cold（checked decode） | 60,058.1 | — | — | — | 1 |
| `prepare` 2 回目 | 58,339.3 | — | — | — | 1 |
| `prepared_prove` | **11,877.164** | **12,517.677** | 11,247.2 | 12,727.6 | 20 |
| wasm `verify` | 28.792 | 35.083 | — | — | 20 |
| process peak RSS（KiB） | 172,356 | — | — | — | 1 |

- 全 20 proof が暗号学的に verify 成功（`allProofsVerified=true`）。
- fixed-size: circuit 836 B / PK 6,203,284 B / VK 676 B / public 160 B /
  witness 4,480 B / proof 276 B。prepared memory estimate 33,077,188 B/key、
  cap 2 で 66,154,376 B、limit 67,108,864 B。
- WASM linear memory: cached prove 後 **103,284,736 B**、clear 後も同じ
  （high-water 非 shrink）。
- 拒否コスト（1 sample）: tampered status 21 / **11.577 ms**、
  wrong public status 8 / **41.370 ms**。
- この表は P1/P2 bench と重ならない単独実行の値である。先に P1/P2 native と
  同時刻に実行した系列では prove p50 13,490.636 ms / p95 26,648.813 ms、
  prepare 91.0 s だった。同じ source でも host 競合で p95 が約 2 倍になり得る
  ため、**単独実行の上表を採用**し、競合系列は再現性の注意として残す。
  それでも p95 12.52 s は 5 s 目標を超える。
- T10 の **cold 分布（fresh process 20 個）は NOT MEASURED**。prepare を
  20 process で繰り返すと 1 回約 90 s × 2 × 20 となり、本作業の時間内に
  収まらない。n=1 の cold 値のみ記録する。

### 5.3 Chromium module Worker — square n=20、全 proof WASI verify

`worker_n20.mjs`（一時 harness、repo 外）で、既存 `worker.mjs` を
single-thread module Worker として起動し、prepare 1 回 + warmup 2 + prove 20。
COOP/COEP なし、`crossOriginIsolated=false`、SharedArrayBuffer 不使用。

| 項目 | n | p50 | p95 | min | max |
|---|---:|---:|---:|---:|---:|
| prepare | 1 | 44 | — | — | — |
| cold wall（Worker 生成→最初の proof） | 1 | 207.600 | — | — | — |
| prove（warm） | 20 | **33.150** | **42.745** | 26.800 | 45.500 |
| WASI verify（warm） | 20 | 28.654 | 34.141 | 23.496 | 39.151 |

- cold + warmup 2 + warm 20 の **23 proof すべて**を WASI verifier で
  暗号学的に検証（`allProofsVerified=true`）。
- 23 proof はすべて異なる（`distinctProofs=23`）。WASM linear memory
  high-water 1,310,720 B。release 後 prepared count 0。
- tampered proof は status 21、wrong public は status 8 で拒否。
- **T10 の Chromium Worker n=20 は NOT MEASURED**。既存
  `bench-worker.mjs` は square fixture 専用で、T10 の prepare/prove を
  20 sample 回す harness は本作業では追加していない（変更可能ファイルの
  制約）。R11 の Worker T10 単発値（§5.3）を参照。

### 5.4 WASI verify — square n=20

`wasm32-wasip1` verifier を Node `node:wasi` preview1 で warmup 2 +
verify 20。fixture は square の committed proof。

| 項目 | n | p50 | p95 | min | max |
|---|---:|---:|---:|---:|---:|
| verify ms | 20 | **25.020** | **33.002** | 20.486 | 36.848 |
| linear memory（B） | 20 | 1,310,720 | 1,310,720 | 1,310,720 | 1,310,720 |

- 全 20 verify 成功。WASI は verify-only で prover を含まない。
- BLS T10/PRF の WASI verify n=20 は **NOT MEASURED**（square のみ）。
  R11 の T10/PRF WASI 単発値（48.374 / 63.084 ms）を参照。

### 5.5 PocketIC verify — square n=20

`bench-ic.cjs` で local PocketIC に verify-only canister を install し、
cold 1 + warmup 2 + verify 20。canister は square fixture の VK を
build-time pin したもの。

| 項目 | n | p50 | p95 | min | max |
|---|---:|---:|---:|---:|---:|
| verifier instructions | 20 | **261,399,467** | 261,399,467 | 261,399,467 | 261,399,467 |
| cycles debited（ingress/execution 含む） | 20 | **268,797,579** | 268,797,579 | 268,797,579 | 268,797,579 |
| wasm linear memory（B） | 20 | 1,310,720 | 1,310,720 | 1,310,720 | 1,310,720 |
| wall ms | 20 | 58.612 | 68.294 | 41.257 | 70.648 |

- cold は 261,279,817 instructions / 268,838,617 cycles。全 20 verify 成功。
- 負例: tampered status 21 / **55,806,918 instructions**、wrong public
  status 8 / **261,365,892 instructions**、truncated status 9 /
  **0 instructions**（decode 前に拒否）。
- 5B instructions 目標に対して 0.261B で **MET**（local PocketIC、square）。
- **IC heap と ingress copy の分離は NOT MEASURED**。PocketIC が返すのは
  Wasm linear memory pages と update の instructions/cycles であり、
  allocator heap と Candid ingress のコピーを API 上分離できない。
  `updateCyclesDebited` は ingress fee と execution fee を含み、verifier
  単体の cycle tariff ではない。
- **T10 の PocketIC verify n=20 は NOT MEASURED**。T10 VK を pin した
  canister の 20 反復は本作業では実行していない。R11 の単発値
  （326,856,387 instructions）を参照。mainnet は NOT MEASURED。

## 6. P1 / P2（external composite）

### 6.1 native n=20（全 sample verify）

`RUNS=20 WARMUP=2 cargo run --locked --release --example ...`。
P1 は S01 後の AIR 8、P2 は S05 後の binary。R11 の P1 値（AIR 7）は
circuit が変わったため再利用しない。

| composite | n | prove p50 | prove p95 | prove mean | verify p50 | verify p95 | verify mean | invalid proof 拒否（1 sample） |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| P1 `SpendU128Prf`（AIR 8） | 20 | **3,529.703** | **3,913.083** | 3,596.351 | 30.411 | 34.726 | 31.199 | **2.495 ms** |
| P2 `TwoPathU128PrfCircuit` | 20 | **1,659.113** | **1,765.533** | 1,666.736 | 34.961 | 43.663 | 35.775 | **29.914 ms** |

- 両方とも 20/20 sample の proof を prove 直後に verify し、全成功
  （`all_samples_verified=true`）。
- sizes / 制約:
  - P1: AIR 8 / revision 1、trace **128 rows × 655 columns**、symbolic
    constraints **2,432**（bound 8,192、max degree 8）、public 33 values /
    **326 B**、witness **2,256 B**、proof 522,411 B、peak RSS
    **66,400 KiB**。
  - P2: circuit id `0x2_0003`（131075）、version 1、k=14、custom constraints
    **42** / gates **17**、public 6 values / **228 B**、witness **2,320 B**、
    proof **7,744 B**、prepare **3,476.981 ms**（1 sample）、peak RSS
    **621,248 KiB**。
- P1 の proof 長は FRI proof で run ごとに変動する。本 run は 522,411 B。
- peak RSS は process 全体の `VmHWM` であり、prepare/prove の一時領域を
  含む。20 sample それぞれの RSS 分布ではなく、bench process 1 回の値。
- 参考: 最初の P1 実行は Browser T10 の prepare と同時刻で p95 7,175.883 ms
  だった。T10 終了後に再実行した上表を採用する。host 競合で p95 が
  2 倍近く変動することを示すため、初回値は破棄せずここに記録する。

### 6.2 P1 Node WASM / Chromium Worker n=20

`p1_node_n20.mjs` / `p1_worker_n20.mjs`（一時 harness、repo 外）。
`wasm32-unknown-unknown` の `test-fixtures` build を wasm-bindgen した
pkg を使用し、AIR 6 と AIR 8 を各 warmup 2 + prove/verify 20。

| target | AIR | n | prove p50 | prove p95 | verify p50 | verify p95 | 全 sample verify |
|---|---|---:|---:|---:|---:|---:|---|
| Node WASM | 6 | 20 | 4,748.889 | 5,498.814 | 44.283 | 55.223 | true |
| Node WASM | 8 | 20 | 5,028.801 | 5,554.094 | 41.266 | 47.461 | true |
| Chromium Worker | 6 | 20 | 5,225.100 | 6,719.275 | 46.650 | 54.860 | true |
| Chromium Worker | 8 | 20 | 5,074.450 | 5,669.620 | 46.000 | 52.210 | true |

- Node WASM は全 20 sample の proof を同じ Node instance の `verify` で
  検証し、全成功。wrong public / tampered proof も拒否。
  WASM linear memory high-water は **64,749,568 B**。
- Node WASM の prove p95 は AIR 6 が **5,498.814 ms**、AIR 8 が
  **5,554.094 ms** で、desktop 5 s 目標をわずかに超える。native P1 の
  p95 3,913.083 ms とは差があり、Node/WASM を native の代用にできない
  ことを示す。
- proof bytes: AIR 6 516,427 B、AIR 8 521,579 B（run ごとに変動）。
- Chromium 158 の単一 module Worker（COOP/COEP なし）でも各 20 proof を
  Worker の `verify` で検証し、全成功。wrong public は拒否。WASM linear
  memory high-water は AIR 6 **64,225,280 B** / AIR 8 **64,749,568 B**。
- Worker の prove p95 は AIR 6 **6,719.275 ms**、AIR 8 **5,669.620 ms** で
  desktop 5 s 目標を超える。Node と同様、native の p95 3,913.083 ms を
  Browser の代用にできない。
- 一時 harness は `/tmp/opencode/s08/p1_node_n20.mjs` /
  `p1_worker_n20.mjs`（repo 外）と `test-fixtures` wasm を使用した。
  Worker の tampered proof は本 harness では測っていない（既存 smoke の
  単発負例が PASS）。

### 6.3 P2 Node / Chromium Worker（n=10、時間制約）

P2 は 1 prepare 約 58–61 s + 1 prove 約 31–33 s のため、Node と Worker を
各 **warmup 2 + prove/verify 10** で実行した。**n=10 であり 20 sample では
ない**。p95 は最大付近の参考値であり、統計的 p95 を主張しない。全 10 sample
の proof を同じ runtime の `verify` で検証し、wrong public / tampered proof
も拒否した。

| target | n | prepare（1 sample） | prove p50 | prove max | verify p50 | verify max | linear memory |
|---|---:|---:|---:|---:|---:|---:|---:|
| Node WASM | 10 | 58,206.392 | **31,569.715** | 33,629.529 | 529.621 | 614.823 | **555,155,456 B** |
| Chromium Worker | 10 | 60,882.100 | **32,747.950** | 33,646.900 | 540.000 | 612.000 | **555,155,456 B** |

- proof 7,744 B / public 228 B / k=14 / witness 2,320 B。
- Node / Worker とも `allVerified=true`、`wrongPublicRejected=true`、
  `tamperedRejected=true`。Worker は release 後に handle を解放。
- P2 の Browser prove は約 33 s で、desktop 5 s 目標は **NOT MET**
  （native 1.766 s を Browser に一般化しない）。
- 一時 harness は `/tmp/opencode/s08/p2_node_harness.mjs` /
  `p2_worker_harness.mjs`（repo 外）。既存 pkg
  （SHA-256 `7e9e94cb…`、4,591,922 B、2026-12-12 17:16 build）を使用した。
  この pkg は S09a が追加した PRF 単体 circuit `0x2_0004` より前の build
  であり、その単体 circuit は含まない。本節が測った composite
  `TwoPathU128PrfCircuit`（`0x2_0003`）と fixture は S05 以降不変である。
  PRF 単体は §6.4 のとおり S09a の責務で **NOT MEASURED**。

### 6.4 P1/P2 PRF 単体

P1/P2 の **PRF 単体 real proof**（composite ではない）は S09a の責務で
あり、本 S08 では採取していない。**NOT MEASURED**。composite 内の PRF は
§6.1 の単一 proof に含まれる。

## 7. 拒否コスト（invalid / wrong public）

| 対象 | 方法 | 結果 | sample |
|---|---|---|---:|
| BLS Nim PRF | canonical proof の末尾 1 bit 反転 → verify | 拒否、p50 **1.896 ms** / p95 2.285 ms | 20 |
| BLS Nim PRF | public input を別値に変更 → verify | 拒否、p50 **6.836 ms** / p95 8.171 ms | 20 |
| Browser square（wasm verify） | 末尾 1 bit 反転 | 拒否 status 21、**8.053 ms** | 1 |
| Browser square（wasm verify） | public 末尾 1 bit 反転 | 拒否 status 8、**26.849 ms** | 1 |
| Browser T10（wasm verify） | 末尾 1 bit 反転 | 拒否 status 21、**7.686 ms** | 1 |
| Browser T10（wasm verify） | public 末尾 1 bit 反転 | 拒否 status 8、**29.425 ms** | 1 |
| P1 native | 末尾 1 bit 反転 → `application::verify` | 拒否、**2.495 ms** | 1 |
| P2 native | 末尾 1 bit 反転 → `registry::verify` | 拒否、**29.914 ms** | 1 |
| PocketIC square | proof offset 100 反転 | 拒否 status 21、**55,806,918 instructions** | 1 |
| PocketIC square | public 末尾 1 bit 反転 | 拒否 status 8、**261,365,892 instructions** | 1 |
| PocketIC square | 1 B truncate | 拒否 status 9、**0 instructions** | 1 |

- 既存 H5 の BLS arithmetic/Poseidon/Merkle32/PRF の 20 sample 拒否値
  （[R11 §7](r11-performance-matrix.md)）は再実行せず参照する。
- tampered proof は point decode/validation で落ちるため、full verify より
  安い。wrong public は pairing まで到達するため full verify に近い。
- T10/PRF の **BLS native 拒否コスト**は本 S08 では測っていない
  （Nim の PRF は測ったが native Rust T10 は NOT MEASURED）。

## 8. 目標判定（MET / NOT MET / NOT MEASURED）

5 s / 10 s は最適化目標であり絶対 SLA ではない。単一 host・fixed seed の
記述値である。

| 目標 | 判定 | 根拠 |
|---|---|---|
| desktop warm prove p95 <= 5 s（BLS PRF prepared serial/parallel） | **MET** | R11 n=20: 104.323 / 61.228 ms |
| desktop warm prove p95 <= 5 s（BLS T10 prepared serial） | **MET** | R11 n=20: 3,812.157 ms |
| desktop warm prove p95 <= 5 s（BLS T10 prepared parallel） | **MET** | R11 n=20: 1,248.079 ms |
| desktop warm prove p95 <= 5 s（BLS T10 canonical serial） | **NOT MET** | R11 n=20: 20,714.652 ms（decode share 0.817） |
| desktop warm prove p95 <= 5 s（BLS T10 canonical parallel） | **NOT MET** | R11 n=20: 9,510.615 ms（decode share 0.872） |
| desktop warm prove p95 <= 5 s（P1 native） | **MET（余裕小）** | 3,913.083 ms |
| desktop warm prove p95 <= 5 s（P1 Node WASM） | **NOT MET（わずか）** | AIR 6 5,498.814 ms / AIR 8 5,554.094 ms |
| desktop warm prove p95 <= 5 s（P1 Chromium Worker） | **NOT MET** | AIR 6 6,719.275 ms / AIR 8 5,669.620 ms |
| desktop warm prove p95 <= 5 s（P2 native） | **MET** | 1,765.533 ms |
| desktop warm prove p95 <= 5 s（P2 Node / Worker） | **NOT MET（n=10）** | Node p50 31,569.715 ms / Worker p50 32,747.950 ms。p95 は主張しない |
| desktop warm prove p95 <= 5 s（Browser square cached） | **MET（小回路）** | p95 39.744 ms |
| desktop warm prove p95 <= 5 s（Browser T10 cached） | **NOT MET** | p50 11,877.164 ms / p95 12,517.677 ms（n=20）。R10 p50 12.886 s も未達 |
| desktop warm prepare（Browser T10）<= 5 s | **NOT MET** | cold 60,058.1 ms（n=1） |
| IC verify <= 5B instructions | **MET（local PocketIC、square n=20）** | 261,399,467 instructions（0.261B）。T10/mainnet は NOT MEASURED |
| mobile <= 10 s | **NOT MEASURED** | 実端末なし |
| macOS arm64 / mainnet ICP | **NOT MEASURED** | 実機・権限なし |

## 9. S06 の prepared 推奨との整合

- native BLS は **prepared key を推奨**する S06 の判断を維持する。T10 の
  prepared p95 は serial 3.812 s / parallel 1.248 s で 5 s 以内、canonical は
  decode が約 8 割を占めて未達。Nim でも prepared p50 103.012 ms が
  canonical 261.607 ms より小さく、同じ傾向である。
- Browser も **prepared cache を推奨**する。square は cached p95 39.744 ms で
  目標内、T10 は cached p50 11.88 s で目標未達。cache なしの初回 prepare は
  60.06 s（本測定）で、毎回 decode する経路よりは良いが目標達成ではない。
- P1/P2 は native では prepare/keygen を 1 回払えば prove は目標内
  （P1 3.913 s、P2 1.766 s）。P1 は余裕が小さく、host 競合で 5 s を超え得る。
  **Browser の P1 は Node 5.499–5.554 s / Worker 5.670–6.719 s（p95）で
  目標未達**であり、native の値を Browser に一般化しない。
- 性能のために制約・Merkle depth・range・canonical/subgroup 検査・cap・
  digest binding を緩めていない。

## 10. 後続改善

1. **BLS T10 の canonical decode**: deserialize（点復元）が支配的
   （S06: parallel split の約 66%）。`blst` decompression 等の安全な高速化を
   canonical/infinity/subgroup 検査と error status を維持して評価する。
2. **Browser T10 の cold 分布**: fresh process 20 個の prepare 分布は
   未測定。CI で回すには 1 回約 90 s × 2 × 20 の予算設計が必要。
3. **T10 の Chromium Worker / WASI / PocketIC n=20**: square は取得済み。
   T10 VK を pin した canister と Worker harness を追加し、prepare と
   prove/verify を分離する。
4. **IC heap / ingress 分離**: PocketIC の公開 API では不可能。
   canister 側で ingress を固定長 buffer にコピーする前後の memory を
   別計測する等、API 追加なしで可能な方法を検討する。
5. **P2 Node/Worker の n=20**: prepare 約 70 s + prove 約 40 s のため
   1 target 約 14 分。CI では opt-in とし、nightly / 手動に分離する。
6. **P1 Node/Worker の CI 統合**: 一時 harness を恒久 CI に移す場合は、
   test-fixtures wasm の build と 6 case の既存 smoke を再利用する。

## 11. CI / 再現

- `bench-decode.mjs` は `rustcrypto.nimble` の `benchBrowserPrepared`
  （`node bench-decode.mjs --runs 20`）で既に実行される。今回から
  **全 proof の wasm `verify`** と tampered / wrong-public 拒否を含む。
- `ci/groth16_bls12381_prf_bench.nim` は `benchGroth16Bls12381NimHash`
  （`RUNS=20 WARMUP=2 nim r ...`）で実行される。
- `bench_spend_u128_prf` / `bench_two_path_u128_prf` は
  `benchP1P2PrfComposites`（`RUNS=20 WARMUP=2`）で実行される。
- `ci/test_zakura_external_runtime.sh` に **opt-in** の P2 n=20 bench を追加:
  `ZAKURA_EXTERNAL_RUN_BENCH=1 bash ci/test_zakura_external_runtime.sh`。
  既定は SKIPPED（runtime matrix を重くしない）。
- Browser T10 / Worker / WASI / PocketIC の n=20 は一時 harness と既存
  script の手動実行であり、恒久 CI への統合は S10 に残す。

再現コマンド（保存先は `/tmp/opencode/s08/`、repo 未 commit）:

```sh
cd /application
RUNS=20 WARMUP=2 nim r --hints:off --warnings:off --path:src \
  ci/groth16_bls12381_prf_bench.nim

cd /application/web/groth16-bls12381-prover
node bench-decode.mjs --runs 20
BLS12381_T10_FIXTURE=/tmp/opencode/h3-prf-web.0BkP07/h3_prf_fixture.hex \
  node bench-decode.mjs --runs 1 --prove-runs 20 \
  --t10-artifacts /tmp/opencode/h3-prf-web.0BkP07/artifacts

cd /application/examples/plonky3-external-air
RUNS=20 WARMUP=2 cargo run --locked --release --example bench_spend_u128_prf
cd /application/examples/zakura-external-circuit
RUNS=20 WARMUP=2 cargo run --locked --release --example bench_two_path_u128_prf

cd /application && git diff --check
```

保存した raw result（すべて repo 未 commit）:

| 系列 | path |
|---|---|
| BLS Nim PRF n=20 | `/tmp/opencode/s08/nim_bls_prf_n20.json` |
| Browser square n=20（全 proof verify） | `/tmp/opencode/s08/browser_square_n20.json` |
| Browser T10 prove n=20（prepare n=1） | `/tmp/opencode/s08/browser_t10_n20prove*.json` |
| Chromium Worker square n=20 | `/tmp/opencode/s08/worker_square_n20.json` |
| WASI square n=20 | `/tmp/opencode/s08/wasi_square_n20.json` |
| PocketIC square n=20 | `/tmp/opencode/s08/ic_square_n20.json` |
| P1 native n=20 | `/tmp/opencode/s08/p1_bench_n20_clean.json` |
| P2 native n=20 | `/tmp/opencode/s08/p2_bench_n20_clean.json` |
| P1 Node WASM n=20 | `/tmp/opencode/s08/p1_node_n20.json` |
| P1 Chromium Worker n=20 | `/tmp/opencode/s08/p1_worker_n20.json` |
| P2 Node / Worker | `/tmp/opencode/s08/p2_*`（実行した n を本稿に記録） |

補助 wasm の SHA-256:

- P1 `test-fixtures` pkg: **3,139,397 B**、`b7c363c73407236eb85b6e715593cbedece43a4b4183d074e5a4d445dda2dcbf`
- P2 pkg: **4,591,922 B**、`7e9e94cb3391217dbecf66cc11479bd4afd31a36d64d24312e916f1d3dc1d41d`
- WASI verifier: 500,262 B、`7a441ce8b19977732c761f750de87baa0aeb854acff89a94dbe53c7317c13096`
- PocketIC canister（square VK pin）: 428,264 B、`d85f89f1e5029e425de5928ea10536793c6331009d6931eb260c253d7cabfd6f`

## 12. NOT MEASURED / 非主張

- **NOT MEASURED**: BLS T10 の cold 分布、Browser T10 の fresh-process
  cold 分布、T10 の Chromium Worker / WASI / PocketIC n=20。
- **NOT MEASURED**: BLS native Rust T10/PRF の拒否コスト（Nim PRF は測定）。
- **NOT MEASURED**: IC heap / ingress copy の分離、mainnet ICP。
- **NOT MEASURED**: P1/P2 の PRF 単体 real proof（S09a）。
- **NOT MEASURED**: P2 Node/Worker の n=20（時間制約により n=10。
  §6.3 に実際の n を記録。p95 は主張しない）。
- **NOT MEASURED**: P1 Chromium Worker の tampered-proof 拒否コスト
  （wrong public は測定。既存 smoke の tampered 単発は PASS）。
- **NOT MEASURED**: mobile 実端末、macOS arm64、mainnet、第三者 KAT、
  独立 cryptanalysis、ceremony / key provenance（Gate D）。
- 本稿は production の性能・安全性承認ではない。fixed seed の development
  setup であり、本番鍵・ceremony の証拠ではない。
- p50/p95 は単一 host・単一 run の記述統計であり、信頼区間・再現保証では
  ない。R11 の nearest-rank 値と計算方法が異なる。
- 暗号パラメータ、制約、Merkle depth、range、canonical/subgroup/infinity
  検査、cap、status、digest binding を性能のために弱めていない。
- 単一 `Fr` digest を strict 128-bit と表示しない。
- `git add` / `git commit` は実行していない。
