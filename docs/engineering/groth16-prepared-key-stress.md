# Groth16 / BLS12-381 prepared-key の実メモリ・並行 stress（S07）

> **Historical / superseded（ADR-0126）:** 本書は旧テスト基盤・旧ランタイム時点の記録である。
> 記載された Node / Node WASI / Chromium Worker / Playwright / wasm-bindgen /
> PocketIC のコマンド・実行結果・測定値は歴史的証跡として保持し、現在のテスト実行経路や
> 継続保証ではない。現在の手順は [test-platform-runbook.md](test-platform-runbook.md)、対応範囲は [wasi-capability-table](wasi-capability-table.md) を参照する。
> Wasmer/WASI は Browser / Web Crypto / ICP host API / PocketIC の実行を保証しない。


状態: **experimental stress evidence**。production の性能・安全性承認ではない。独立
監査は **NONE**。単一 Linux x86_64 マシン・単一 working tree・単一 run の記録で、
他 machine / target / circuit へ一般化しない。未測定は **NOT MEASURED** と明記する。
本作業は stress harness と文書の追加だけを行い、cap・検証・暗号仕様・wire
semantics を変更していない。

- 日付: 2026-12-12
- 対象: `rustcrypto-ffi` の v2 native prepared registry、
  `web/groth16-bls12381-prover` の Browser/WASM cache
- profile: `RCCIRB2` circuit / `RCG16B2K` PK / `RCG16B2P` proof（276 B）/
  `RCG16B2V` VK。profile id 2、codec version 2
- 正本: [ADR-0123](../adr/ADR-0123-groth16-prepared-key-memory-budget.md)
- 関連: [prepared-key memory](groth16-prepared-key-memory.md) /
  [prepared-key FFI](groth16-prepared-key-ffi.md) /
  [browser PK cache](https://github.com/dumblepy/nim-rustcrypto/blob/1709c0afd7adf5dcc7beb3611acc43e2327e95b7/docs/engineering/browser-pk-cache.md) /
  [browser PK cache profiling](https://github.com/dumblepy/nim-rustcrypto/blob/1709c0afd7adf5dcc7beb3611acc43e2327e95b7/docs/engineering/browser-pk-cache-profiling.md)
- harness（本作業で追加）:
  `rustcrypto-ffi/tests/groth16_bls12381_prepared_stress.rs`、
  `web/groth16-bls12381-prover/stress-cache.mjs`
- 実装: `rustcrypto-ffi/src/groth16_bls12381_prover.rs`、
  `web/groth16-bls12381-prover/src/lib.rs`（**本作業では未変更**）

> `SETUP=development-fixed-seed-NOT-PRODUCTION`。以下の鍵・proof・witness は
> test-only であり、ceremony・本番鍵・独立監査の証拠ではない。

## 1. 目的とスコープ

ADR-0123 の予約予算（native 8 handle / 64 MiB envelope / 384 MiB estimated
memory、Browser 2 handle / 16 MiB envelope / 64 MiB estimated memory）について、
S07 は次を自動で stress する。

- native/C ABI の decoded key・decode 一時領域・in-flight `Arc`・release/clear
  競合・失敗 path・反復 lifecycle の会計回復。
- Browser/WASM の per-module cache、複数 Worker の独立 cache、WASM linear
  memory と process RSS の増分。
- 代表 T10 大鍵（PK 6,203,284 B、21,212 constraints）の保持と、
  handle cap / envelope cap / memory reservation の上限付近。
- allocator の保留・fragmentation と「会計上のリーク」の区別。
- WASM linear memory が shrink しない前提の記録。

ADR-0123 の数値が**実 RSS の上限ではない**ことを、予約値と実測値の差として
再確認する。

## 2. 環境

| 項目 | 値 |
|---|---|
| HEAD commit | `b6a162ecae5affbf870b70861ffb197466aa0fdc` |
| working tree | **dirty**（本作業の新規 harness と、既存の他所変更を含む） |
| OS / arch | Linux x86_64 |
| CPU / nproc | AMD EPYC Processor (with IBPB) / 8 |
| メモリ | 23 GiB（本 run 時点の空き約 5 GiB） |
| Rust | `rustcrypto-ffi` release、`--no-default-features --features groth16-bls12381-prover` |
| Node | `v24.22.1` |
| pkg wasm | 1,141,661 B、SHA-256 `692ea46c1390bc36dcbeca8fc4dbcdfa544f9f897655d57ded21bb82e4ecda3a` |
| square fixture | `tests/fixtures/groth16_bls12381_v1.hex`、SHA-256 `8861dcdb247bde79a189d53f43dbd2cc32bf71d39ab566a88a93894fe03a8737` |
| T10/H3 PRF fixture | `h3_prf_fixture.hex`、SHA-256 `aa5ed5f80890ddc10f6acf96aec1ba4484036792fe5371b06c60ed80c6ea4966` |
| T10 fixture の出所 | `ci/test_groth16_bls12381_prf_web.sh` の生成物を再利用（本 harness では生成しない） |

T10 fixture は PK 6,203,284 B / circuit 836 B / 5 public / 140 private /
21,212 constraints。native 側は同じ T10 composite を test 内で 1 回だけ setup し、
PK 長が 6,203,284 B であることを assert して共有する（fixed seed 0x42）。

## 3. native / C ABI stress

実行コマンド:

```sh
cd /application/rustcrypto-ffi
CARGO_TARGET_DIR=/tmp/opencode/target-s07 \
  cargo test --locked --release --no-default-features \
  --features groth16-bls12381-prover \
  --test groth16_bls12381_prepared_stress -- --nocapture --test-threads=1
```

結果: **5 passed / 0 failed / 0 ignored、52.85 s**（T10 setup/decode を含む）。

### 3.1 反復 lifecycle（120 cycles）

- square circuit（PK 1,660 B）で `prepare -> prepared_prove -> verify ->
  release|clear` を **120 回**。3 回に 1 回は `clear`、残りは `release`。
- 各回で `prepared_memory_bytes()` / `prepared_count()` /
  `prepared_bytes()` が **0 に戻る**ことを assert。予約は 1 key あたり
  **6,220 B**（native の `size_of::<usize>() = 8`、Vec header 24 B を含む）。
- 各回の proof は C ABI verifier で検証。release 後の prove / double release /
  handle 0 は `INVALID_PARAMETER`、失敗時に部分 proof を書かないことも assert。
- 120 cycles の所要は約 **2.59 s**。プロセス RSS は 5,764 KiB で推移し、
  cycle 0/30/60/90 後も同じ（square は小さく、allocator の増分が観測できない）。

### 3.2 同時 prepare/prove/release/clear（6 threads × 40）

- **6 threads** × 40 iterations = **240 lifecycle**。main thread は barrier 後
  に 40 回の `clear` を 2 ms 間隔で競合させる。
- 結果: 完了 240、prepared proof 成功 **240**（全 proof を verify）、
  concurrent clear により handle が先に消えた初回 release が **25** 回
  `INVALID_PARAMETER`。double release は常に拒否。deadlock・panic・
  accounting 不整合なし。所要約 **1.37 s**。
- 終了後に `clear` し、memory / bytes / count がすべて 0。

### 3.3 in-flight proof と release/clear

- 1 key を prepare し、**乱数 callback 内で block する proof** を thread で開始。
  callback 到達を確認してから main が `release` と `clear` を実行する。
- release/clear 後、`prepared_count()` と `prepared_bytes()` は 0 だが、
  `prepared_memory_bytes()` は **6,220 B のまま**（in-flight `Arc` が予約を保持）。
  callback を開いて proof を完了すると verify 成功し、memory は 0 に戻る。
- これは UAF がないこと（解放後も in-flight proof が自分の `Arc` で安全に完了）と、
  in-flight 中は予約が解放されないことの直接確認である。

### 3.4 失敗 path

square に対し、次をすべて確認。各失敗の前後で count / bytes / memory は 0。

| 入力 | status | 会計 |
|---|---|---|
| 別回路 + 正しい PK | `VERSION_MISMATCH` | 0 |
| magic 改変 | `INVALID_CIRCUIT_DATA` | 0 |
| codec version 1 | `VERSION_MISMATCH` | 0 |
| hash profile 改変 | `UNSUPPORTED_PROFILE` | 0 |
| VK 点の非canonical/非部分群 | `INVALID_CURVE_POINT` | 0 |
| 末尾 1 B 切り詰め | 非 OK | 0 |
| entropy callback `None` / 失敗 | `RANDOM_FAILED` | handle は有効なまま、会計不変 |

- **panic containment**: `extern "C"` callback が panic すると Rust は
  non-unwinding panic として **process を abort** する（本 harness で実際に
  SIGABRT を確認）。したがって「callback panic を `catch_unwind` で回復する」
  経路は C ABI 契約外であり、fail-stop である。Rust 本体の panic を FFI 内で
  注入する test-only 経路はなく、`PreparedReservation` の panic rollback は
  設計（RAII guard）と全 error path の rollback で担保する。**この一点は
  NOT MEASURED（直接注入不可）**。

### 3.5 T10 大鍵と native cap

| 項目 | 実測 |
|---|---:|
| T10 PK envelope | 6,203,284 B |
| constraints | 21,212 |
| 予約 / key（native） | **33,077,284 B** |
| 予約 / key（Browser、参考） | **33,077,188 B** |
| 2 T10 の予約 | 66,154,568 B |
| 2 T10 保持時の `prepared_bytes` | 12,406,568 B |
| T10 prepared prove | 成功、C ABI verify 成功 |

- native と Browser の予約差 **96 B** は、8 本の Vec header の
  `3 * size_of::<usize>()` が native 24 B / wasm32 12 B であることによる
  （8 × 12 = 96）。予約式自体は同一。
- 2 T10 に synthetic 大 envelope（15,730,276 B、全 query 点が infinity の
  decode-only key）を追加。**3 個**まで格納でき、4 個目は
  `RESOURCE_LIMIT`（64 MiB envelope cap）。この時点の予約は
  **317,818,292 B**（2 T10 + 3 synthetic）。
- さらに square key を 3 個追加して **8 handle** に到達。9 個目は
  `RESOURCE_LIMIT`（handle cap）で handle を書かず、会計も不変。8 handle
  時点の予約は **317,836,952 B**（384 MiB の約 79%）。
- 1 個 release すると予約がちょうど 6,220 B 減り、prepare が再び成功する。
  `clear` 後は memory / bytes / count がすべて 0。
- **memory cap の直接到達は不可**: 現行見積もりは envelope の約
  5.333 倍（2 × 104/48 + 1）で、64 MiB envelope cap に対応する予約上限は
  約 341.3 MiB < 384 MiB。したがって通常運用では envelope cap / handle cap が
  先に効き、384 MiB は backstop である。本 test は「予約が常に limit 以下」
  と 8 handle 時の約 79% 到達を確認するが、memory cap 超過 status 自体は
  現行定数では再現しない（**NOT MEASURED**。予算式を変えたら再確認が必要）。

### 3.6 RSS と予約値の差（native）

`/proc/self/status` の `VmRSS` / `VmHWM`（KiB）。**予約値ではなくプロセス全体**
であり、T10 setup の一時領域、fixture buffer、prove 時 MSM/FFT を含む。

| 時点 | VmRSS | VmHWM |
|---|---:|---:|
| square の 120 cycles 後 | 5,764 | 5,764 |
| T10 baseline（setup 後） | 74,700 | 75,440 |
| T10 1 個 prepare 後 | 74,700 | 83,580 |
| T10 1 回 prepared prove 後 | 109,724 | 109,724 |
| T10 2 個 prepare 後 | 118,936 | 118,936 |
| 2 T10 + 3 synthetic envelope | 281,276 | 281,276 |
| 8 handle（cap） | 281,276 | 281,276 |
| `clear` 後 | 145,060 | 280,828（観測値） |

- **予約 317.8 MB に対し RSS 281.3 MB**。予約は parsed key と decode 中の
  二重点ベクトルの**上界**であり、decode 終了後に一時領域が解放されるため、
  保持中の実 RSS は予約より小さくなり得る。
- 逆に T10 1 個保持 + 1 回 prove では RSS 109,724 KiB（約 107 MiB）に対し
  予約 33.1 MB。RSS は setup 済み fixture と prove の MSM/FFT、allocator を
  含むため、予約より大きくなる。**予約値と実 RSS は比較可能な同一量ではない**。
- `clear` 後、会計は 0 だが RSS / HWM は縮まない。square の 120 cycles は
  RSS が安定しており、持続的な単調増加は観測していない。T10 の反復 decode は
  1 回のみで、長時間の fragmentation は測っていない。

## 4. Browser / Worker stress

実行コマンド（T10 を含む）:

```sh
cd /application/web/groth16-bls12381-prover
node stress-cache.mjs \
  --t10-fixture /tmp/opencode/h3-prf-web.0BkP07/h3_prf_fixture.hex \
  --t10-artifacts /tmp/opencode/h3_prf_artifacts
```

square のみ（T10 なし）は `node stress-cache.mjs`。どちらも exit 0。

> `pkg/` が無い場合は `ci/test_groth16_bls12381_web.sh` の build 手順
> （`cargo build --locked --release --target wasm32-unknown-unknown` →
> `wasm-bindgen … --target web --out-dir pkg`）で生成する。square artifact は
> 無ければ harness が `fixture_keygen` で生成する。

### 4.1 square 2 Workers × 120 cycles

- **2 `worker_threads`** が各自の WASM module instance（独立 cache、独立
  linear memory、SharedArrayBuffer 不使用）を instantiate。
- 各 Worker で **120 cycles** の `prepare -> prepared_prove -> release|clear`。
  合計 **240 proves**、160 release + 80 clear。全 proof の envelope を検査し、
  2 proof が異なること（Web Crypto entropy）を assert。
- 各 cycle 後、count / bytes / memory が **0 に戻る**。cap 状態では 2 個まで
  保持でき、**3 個目は decode 前に拒否**され、会計不変。double release、
  released handle、handle 0、未知 handle、clear 後 handle、clear 後 release を
  すべて拒否。
- 跨 Worker 独立性: 両 Worker が同時に 1 handle を保持し、Worker 0 が先に
  release した後も Worker 1 の handle で prove が成功することを assert。
- 所要は **5.98 s**（T10 を含む run）/ 9.46 s（square のみ run）で、マシン負荷で
  変動する。

| 項目 | 実測 |
|---|---:|
| 予約 / square key | 6,124 B（wasm32 の Vec header 12 B） |
| 予約 @cap 2 | 12,248 B |
| limit | 67,108,864 B |
| WASM linear memory（2 module 合計、開始） | 2,359,296 B |
| WASM linear memory（合計、peak / clear 後） | **2,621,440 B / 2,621,440 B** |
| 1 module（開始 → peak / clear 後） | 1,179,648 → 1,310,720 / 1,310,720 B |
| process RSS（workers 前 → 後） | 53,411,840 → 104,009,728 B（**+50,597,888 B**） |

- `clear_prepared` 後、**cache 会計は 0**だが linear memory は **shrink しない**。
  harness は `after-clear >= peak` を assert する。RSS も戻らない。
- `worker_threads` は 1 process を共有するため、**per-Worker RSS は存在しない**。
  表の RSS は process 全体、per-Worker の量は WASM linear memory である。

### 4.2 T10 1 key（任意）

T10 decode が支配的なため、1 回 prepare + 2 回 prove + release のみ。

| 項目 | 実測 |
|---|---:|
| PK | 6,203,284 B |
| 予約 | 33,077,188 B |
| `prepare` | **62,719 ms** |
| 1 回目 prove | 14,378 ms |
| 2 回目 prove | 13,922 ms |
| WASM linear memory（開始→prepare 後→2 prove 後→release 後） | 1,114,112 → 59,899,904 → 83,099,648 → **83,099,648 B** |
| process RSS（T10 前 → 後） | 100,814,848 → 191,279,104 B（**+90,464,256 B**） |
| release 後の count / bytes / memory | 0 / 0 / 0 |

- T10 の 1 key 予約 33.1 MB に対し、2 prove 後の linear memory は 79.3 MB、
  process RSS 増分は約 86.3 MiB。prove の MSM/FFT、V8 heap、事前の square
  Workers を含むため、**予約は linear memory / RSS の上限ではない**。
- T10 の RSS は square Workers を実行した同一 process で測っており、独立した
  baseline ではない。Node の固定費・Worker 終了後の保留も含む。
- release 後も linear memory は 83,099,648 B のまま（high-water 非 shrink）。

## 5. allocator 保留 / fragmentation とリークの区別

本稿で「リークなし」と言う根拠は、**会計と所有権の不変条件**である。

- native / Browser とも、全 cycle・全失敗 path・release/clear 後に
  `prepared_memory_bytes` / `prepared_count` / `prepared_bytes` が厳密に 0。
- in-flight proof は `Arc` を保持し、予約は最後の `Arc` の drop まで維持される
  （release/clear 直後でも 0 にならないことを直接確認）。UAF なし。
- 120 native cycles、240 Browser cycles で会計の単調増加・handle の再利用・
  cap の回避はない。double release / stale handle は拒否される。
- 一方、RSS と WASM linear memory は **解放後も縮まない**。これは allocator /
  instance の high-water・保留であり、会計上のリークではない。本 harness は
  RSS の単調増加をリーク判定に使わない。
- **NOT MEASURED**: glibc malloc arena / fragmentation の内訳、`malloc_trim`
  相当、V8 の GC 後返却、数時間の soak。T10 decode の反復は 1 回のみ。

## 6. ADR-0123 の予算は実 RSS 上限ではない（再確認）

- native 8 handle 時: 予約 317,836,952 B（303.1 MiB）に対し RSS 281,276 KiB
  （274.7 MiB）。予約 > RSS。
- T10 1 key + prove: 予約 33.1 MB に対し RSS 109,724 KiB（約 107 MiB）。
  予約 < RSS。
- Browser T10: 予約 33.1 MB に対し linear memory 83.1 MB、RSS 増分 86.3 MiB。
  予約 < linear memory。
- Browser square 2 Workers: 予約 12.2 KB に対し linear memory 2.62 MB、RSS 増分
  48.3 MiB。予約 << 実メモリ（Node/V8 の固定費が支配的）。
- 予約は parsed key + decode 一時領域の**保守的上界**であり、prove 時
  MSM/FFT、caller buffer、allocator、V8、WASM instance を含まない。ADR-0123 の
  384 MiB / 64 MiB は **backstop** であって RSS / linear memory の上限ではない。
  native memory cap は現行見積もりでは envelope cap より先に到達しない。

## 7. 修正の有無

stress で leak・deadlock・UAF・会計不整合は検出されなかった。したがって
`rustcrypto-ffi/src/groth16_bls12381_prover.rs` と
`web/groth16-bls12381-prover/src/lib.rs` は**変更していない**。C ABI・header・
archives・Nim wrapper・wire semantics も不変。

## 8. CI

`ci/test_groth16_bls12381.sh` に native stress を追加した（prepared-memory の
直後、`--release` で実行）。

```sh
cargo test --locked --release --no-default-features \
  --features groth16-bls12381-prover --test groth16_bls12381_prepared_stress
```

summary 行: `Rust prepared-key stress: 120 cycles, 6 threads, T10 caps,
rollback/concurrency (S07)`。

Browser stress は pkg build と T10 decode（約 60 s）を含み重いため、本 CI
script には追加していない。手動再現は §4 のコマンドによる。

## 9. NOT MEASURED / 非主張

- **NOT MEASURED**: 数時間〜長時間の soak、反復 T10 decode/prove の RSS
  単調増加、allocator fragmentation、GC 後の返却。
- **NOT MEASURED**: macOS arm64、iOS/Android 実機、Firefox/Safari、実 Chromium
  Worker（本 harness は Node `worker_threads`）、WASI、PocketIC/mainnet。
- **NOT MEASURED**: per-Worker RSS（worker_threads は process RSS を共有）。
- **NOT MEASURED**: FFI 本体 panic の直接注入。`extern "C"` callback の panic は
  Rust が abort するため catch 不能（fail-stop）。予約 guard の panic rollback は
  設計と全 error path の rollback で担保。
- **NOT MEASURED**: native 384 MiB memory cap の実超過。現行見積もりでは
  envelope cap が先に効き、再現しない。
- 本稿は production の性能・安全性承認ではない。第三者 KAT、独立
  cryptanalysis、ceremony / key provenance、release 承認（Gate D）は未完了。
- `prepared_memory_bytes()` は予算であり、RSS / linear memory の上限でも保証でも
  ない。暗号パラメータ・制約・Merkle depth・range・canonical/subgroup 検査・cap を
  性能やメモリのために弱めていない。

## 10. 再現コマンド一覧

```sh
cd /application/rustcrypto-ffi
CARGO_TARGET_DIR=/tmp/opencode/target-s07 \
  cargo test --locked --release --no-default-features \
  --features groth16-bls12381-prover \
  --test groth16_bls12381_prepared_stress -- --nocapture --test-threads=1
CARGO_TARGET_DIR=/tmp/opencode/target-s07 \
  cargo test --locked --release --no-default-features \
  --features groth16-bls12381-prover --test groth16_bls12381_prepared_memory
CARGO_TARGET_DIR=/tmp/opencode/target-s07 \
  cargo test --locked --release --no-default-features \
  --features groth16-bls12381-prover --test groth16_bls12381_ffi

cd /application/web/groth16-bls12381-prover
node stress-cache.mjs
node stress-cache.mjs --t10-fixture <h3_prf_fixture.hex> --t10-artifacts <dir>

cd /application
bash -n ci/test_groth16_bls12381.sh
git diff --check
```
