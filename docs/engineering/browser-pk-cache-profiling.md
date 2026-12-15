# Browser / WASM prepared-key cache の profiling（R10）— prepare / cached prove / コピー / linear memory

> **Historical / superseded（ADR-0126）:** 本書は旧テスト基盤・旧ランタイム時点の記録である。
> 記載された Node / Node WASI / Chromium Worker / Playwright / wasm-bindgen /
> PocketIC のコマンド・実行結果・測定値は歴史的証跡として保持し、現在のテスト実行経路や
> 継続保証ではない。現在の手順は [test-platform-runbook.md](test-platform-runbook.md)、対応範囲は [wasi-capability-table](wasi-capability-table.md) を参照する。
> Wasmer/WASI は Browser / Web Crypto / ICP host API / PocketIC の実行を保証しない。


状態: **experimental profiling evidence**。production の性能・安全性承認ではない。
独立監査は **NONE**。単一マシン・少数サンプルの記述統計であり、他 machine /
target / circuit へ一般化しない。未測定は **NOT MEASURED** と明記する。
本計測は **cap・検証・暗号仕様を緩めていない**。既存 API の semantics は不変で
ある。

- 日付: 2026-12-12
- 対象: `web/groth16-bls12381-prover`（wasm32-unknown-unknown、wasm-bindgen）
- profile: `RCCIRB2` circuit / `RCG16B2K` PK / `RCG16B2P` proof（276 B）/
  `RCG16B2V` VK。profile id 2、codec version 2
- 正本（API・cache 契約）: [browser-pk-cache.md](browser-pk-cache.md)、
  [ADR-0120](../adr/ADR-0120-groth16-prepared-key-cache.md)、
  [ADR-0123](../adr/ADR-0123-groth16-prepared-key-memory-budget.md)
- 実メモリ予算の実装 evidence: [groth16-prepared-key-memory.md](groth16-prepared-key-memory.md)
- 実装: `web/groth16-bls12381-prover/src/lib.rs`、`worker.mjs`、`page.mjs`、
  `node-prove.cjs`、`smoke.mjs`、`ci/test_groth16_bls12381_web.sh`、
  `ci/test_groth16_bls12381_prf_web.sh`
- 計測 harness（本作業で追加）: `web/groth16-bls12381-prover/bench-decode.mjs`

> `SETUP=development-fixed-seed-NOT-PRODUCTION`。fixture の PK/VK/proof は本番鍵
> ではなく ceremony の成果物でもない。以下の数値はこの環境の参考記録である。

## 1. 目的とスコープ

R05 で prepared key の**見積もり**予算（`MAX_BROWSER_PREPARED_MEMORY_BYTES =
64 MiB`）と cap 会計が入った。R10 では、Browser cache 実装後に残る

- `prepare`（checked decode）1 回、
- `prepared_prove` の first / cached、
- JS → WASM の入力コピー量、
- WASM linear memory と process RSS、

を分離して記録し、**SIMD / Worker 並列化 / WASM threads** を target・依存・
COOP/COEP・メモリ・entropy の観点で採用可否判断する。未対応環境の扱い
（安全な拒否 or 同じ暗号仕様の serial 経路）も現状を確認する。

本稿は最適化の実装ではない。**cap や canonical/subgroup 検証を性能のために
緩めていない**し、本作業でも変更していない。API・handle 型・cap・エラー契約・
proof/PK の wire semantics は [browser-pk-cache.md](browser-pk-cache.md) のまま。

## 2. 計測方法

### 2.1 sample の単位

1 sample = **fresh Node child process + fresh WASM module instance**。
1 sample 内で既存 API を次の順に呼ぶ（API 追加・変更なし）。

1. instantiate 直後: `prepared_count()` / `prepared_bytes()` /
   `prepared_memory_bytes()` が 0 であることを assert。
2. `prepare(circuit, key)` 1 回 → 非ゼロ `u32` handle（`prepareMs`）。
3. `prepare` 2 回目 → 2 個目の handle（`secondPrepareMs`。**cap 検査ではなく
   本物の checked decode**）。
4. `prepare` 3 回目 → 件数 cap（2）で decode 前に拒否されることを assert。
   拒否後も count / bytes / memory が不変であることを assert。
5. `prepared_prove(handle, …)` 1 回目（`firstProveMs`）。
6. `prepared_prove(handle, …)` 2 回目（`cachedProveMs`）。276 B proof の
   magic/version/profile/body length を検査し、2 proof が異なること（entropy）
   を assert。
7. `release_prepared(handle)` → double release / 解放済み handle / handle 0 /
   未知 handle を拒否 assert。
8. `clear_prepared()` → count / bytes / **memory が 0** であることを assert
   （in-flight なし）。clear 後の旧 handle の prove / release を拒否 assert。

各段階で `process.memoryUsage()`（rss / heapTotal / heapUsed / external /
arrayBuffers）と `wasm.memory.buffer.byteLength` を記録する。

### 2.2 統計

sample 数 **3**（`--runs 3`）。warmup は取らず、各 sample は独立 process なので
前 sample の linear memory / allocator 状態を引き継がない。集計は
`min` / `p50`（3 値の中央値）/ `max` と sample 数だけで、p95 や信頼区間は主張
しない。T10 の `max` が大きいのは同一マシン上の一時的な負荷ばらつきで、優劣の
assertion はしない。

### 2.3 fixture と artifact

| fixture | path | SHA-256（fixture 全体） | circuit | PK | public | witness |
|---|---|---|---:|---:|---:|---:|
| square | `tests/fixtures/groth16_bls12381_v1.hex` | `8861dcdb247bde79a189d53f43dbd2cc32bf71d39ab566a88a93894fe03a8737` | 44 B | 1,660 B | 1 | 32 B |
| T10 / H3 PRF | `/tmp/opencode/h3-prf-web.0BkP07/h3_prf_fixture.hex`（`ci/test_groth16_bls12381_prf_web.sh` が生成） | `aa5ed5f80890ddc10f6acf96aec1ba4484036792fe5371b06c60ed80c6ea4966` | 836 B | 6,203,284 B | 5 | 4,480 B |

- T10 fixture の SHA-256 は [browser-pk-cache.md](browser-pk-cache.md) §8 と
  同じ fixture。`PROFILE=rccirb2-h3-poseidon-keyed-sponge-prf`、2 real
  Merkle32 + 2 PRF + u128 range / 2-in/2-out、21,212 constraints。
- 両 fixture とも `circuit.bin` / `proving-key.bin` / `witness.bin` /
  `public-inputs.bin` を `examples/fixture_keygen.rs` で再生成し、regenerated
  VK が fixture の VK と一致することを helper が assert した（square 484 B、
  T10 676 B）。PK は commit しない test-only 鍵。
- T10 fixture 自体は本 harness では生成しない（固定 seed の composite setup が
  重いため）。`ci/test_groth16_bls12381_prf_web.sh` の生成物を
  `BLS12381_T10_FIXTURE` / `--t10-fixture` で渡す。渡さない場合は square のみ
  計測し、JSON と stderr に `T10: NOT MEASURED` を残す。

### 2.4 環境

| 項目 | 値 |
|---|---|
| HEAD commit | `df3e3dc9d2bf4fdcc74eeb7150997757808a11a9` |
| working tree | **dirty**（R01–R05 の未コミット変更を含む。測定はこの working tree） |
| OS / arch | Linux x86_64 |
| CPU / nproc | AMD EPYC Processor (with IBPB) / 8 |
| Node | `v24.22.1` |
| Chromium（インストール済み） | Google Chrome for Testing `158.0.8127.18`（本 profiling では**未実行**） |
| Playwright | `1.65.0` |
| build | `--release`、wasm32-unknown-unknown、wasm-bindgen 0.2.129 |
| pkg wasm | 1,141,661 B、SHA-256 `692ea46c1390bc36dcbeca8fc4dbcdfa544f9f897655d57ded21bb82e4ecda3a` |
| pkg 初期化 | `wasmInitMs`（各 bench の 1 sample 目の値）square 56.4 / T10 36.3（fresh instance の compile/instantiate を含む） |

`pkg/` は R05 の memory budget 反映後の build（`prepare_memory_bytes` /
`prepared_memory_limit` を export）。両 fixture で同じ wasm SHA-256。

### 2.5 wasm target features（実測）

wasm の `target_features` custom section を読んだ結果:

```text
bulk-memory, bulk-memory-opt, call-indirect-overlong, multivalue,
mutable-globals, nontrapping-fptoint, reference-types, sign-ext
```

- **simd128 なし**、**threads / atomics / shared-memory なし**。
- `web/groth16-bls12381-prover/Cargo.toml` に `-C target-feature` 設定はなく、
  CI も wasm-opt / SIMD 有効化を行わない。rustc の wasm32 既定 feature のみ。
- `rustcrypto-ffi` の parallel（rayon）は `groth16-bls12381-parallel` の
  **native opt-in** で、wasm では有効化されない（`Cargo.toml` のコメントどおり
  atomics なしでは rayon threads は使えない）。`wasm-bindgen-rayon` 依存はない。

## 3. 結果

### 3.1 時刻（単位 ms、n=3）

| 項目 | square p50 | square min–max | T10 p50 | T10 min–max |
|---|---:|---:|---:|---:|
| `prepare`（checked decode 1 回目） | 30.592 | 24.525–38.168 | **66,695.375** | 60,878.631–86,240.354 |
| `prepare` 2 回目（別 key の decode） | 15.307 | 12.256–19.166 | **64,118.267** | 63,268.834–90,700.635 |
| `prepared_prove` first | 49.020 | 45.356–65.270 | **13,473.565** | 12,948.391–20,797.436 |
| `prepared_prove` cached | 32.143 | 30.394–32.510 | **12,885.672** | 12,826.957–18,857.785 |

- T10 では `prepare` が 1 回あたり約 60–90 s。2 回目の `prepare` も cap 検査では
  なく実際の decode なので、ほぼ同じコストがかかる。3 回目だけが件数 cap で
  **decode 前に**拒否される（§5 の負例で assert）。
- `cachedProveMs` は decode を含まない。T10 で first と cached の差は約 0.6 s
  （4–5%）で、初回だけの固定費ではない。run 間のばらつきの方が大きい。
- 参考計算（同一 sample の p50 をそのまま合算しただけの目安）: T10 で
  「prepare 1 + prove 2」は約 93.1 s。cache なしで 3 回 prove すると各回に decode
  が入るため約 240.6 s（3 × (66.7 + 13.5)）。**約 2.6x** の差だが、これは
  timing assertion ではなく単一マシンの記述値。
- square は回路が小さく、decode も prove も数十 ms。cache の有無による絶対差は
  小さい。
- 同じ square を後刻に `node bench-decode.mjs`（検証コマンド、n=3）で再実行
  したところ `prepare` p50 172 ms / 2 個目 67 ms / first prove 158 ms /
  cached prove 91 ms だった。同時刻のマシン負荷により上表の約 5 倍で、**同一
  マシンでも実行時期で数倍変動する**ことを示す。どちらも単一実行の参考値で
  あり、優劣の assertion はしない。T10 の数値は上表を取得した run のもので、
  この再実行では T10 を測っていない（`T10: NOT MEASURED`）。

### 3.2 メモリ（n=3）

値は B。`prepared_memory_bytes()` は**見積もり予算**（ADR-0123）であり、RSS でも
linear memory でもない。

| 項目 | square p50 | T10 p50 |
|---|---:|---:|
| 見積もり / key（`prepared_memory_bytes` @1 個） | 6,124 | **33,077,188** |
| 見積もり @cap 2 | 12,248 | **66,154,376** |
| 見積もり limit | 67,108,864 | 67,108,864 |
| WASM linear memory（instantiate 直後） | 1,114,112 | 1,114,112 |
| WASM linear memory（cap 2 = 2 個保持） | 1,179,648 | **86,835,200** |
| WASM linear memory（cached prove 後） | 1,310,720 | **103,284,736** |
| WASM linear memory（clear 後） | 1,310,720 | 103,284,736 |
| process RSS（instantiate 直後） | 64,176,128 | 70,590,464 |
| process RSS（1 個 prepare 後） | 71,524,352 | 127,049,728 |
| process RSS（cap 2） | 71,421,952 | 146,055,168 |
| process RSS（first prove 後） | 71,274,496 | 175,087,616 |
| process RSS（cached prove 後） | 71,557,120 | 175,366,144 |
| process RSS（clear 後） | 71,688,192 | 175,366,144 |
| process peak RSS（`maxRSS`） | 70,724 KiB | **172,088 KiB** |
| external / arrayBuffers（cached prove 後） | 6,622,916 / 1,289,096 | 114,796,086 / 7,492,344 |
| heapUsed（clear 後） | 8,804,864 | 6,105,296 |

- T10 の 2 key 見積もり 66,154,376 B は limit 67,108,864 B に収まる（余裕
  **954,488 B ≈ 0.91 MiB**）。[groth16-prepared-key-memory.md](groth16-prepared-key-memory.md)
  §1.1 の上界 33,080,820 B/個は「実 T10 定義より短い定義での保守的上界」で、
  実 T10 circuit 定義（836 B）での実測は 33,077,188 B/個と小さい。**既存文書の
  上界値は履歴として維持**し、本稿は実測を別行として記録する。
- `clear_prepared` 後、**cache 会計（count / bytes / memory）は 0 に戻る**が、
  WASM linear memory と RSS は**縮まない**（allocator / instance の high
  water）。memory budget が 0 に戻ることは「linear memory が OS に返る」ことを
  意味しない。
- T10 の linear memory 103,284,736 B と peak RSS 172,088 KiB は、2 key の
  見積もり 66 MB を大きく超える。内訳は parsed key + decode scratch だけでなく、
  prove 時の MSM/FFT/synthesis 一時領域と V8/Node の heap を含む。ADR-0123 の
  予算は**parsed key と decode scratch 用の backstop**であり、RSS/linear memory
  の上限ではない（本測定でその差が定量化された）。
- square は Node のベースライン（instantiate 約 64 MB）が支配的で、cache 分は
  数 MB。
- **NOT MEASURED**: 反復 prove を増やしたときの linear memory の単調増加、
  長時間 RSS、GC 後の返却、allocator fragmentation、V8 の外部メモリ会計の内訳。

### 3.3 JS → WASM のコピー量（実測サイズから算出）

wasm-bindgen の生成 glue は `&[u8]` / `Vec<u8>` 引数を
`passArray8ToWasm0` で **WASM メモリへコピー**する（zero-copy / view 渡しは
実装していない）。よって呼び出しごとのコピー量は次で決まる。

| 呼び出し | square | T10 |
|---|---:|---:|
| `prepare` 1 回（circuit + key） | 1,704 B | 6,204,120 B |
| `prepared_prove` 1 回の入力（circuit + public + witness） | 108 B | 5,476 B |
| `prepared_prove` 1 回の出力（proof envelope） | 276 B | 276 B |
| 1 sample 合計（prepare 2 回 + prove 2 回 + proof 2 個） | 2,472 B | **6,215,624 B** |

- T10 で最大のコピーは `prepare` の PK 6,203,284 B。ただし 1 回あたり
  **約 60 s** の decode に対して 6.2 MB の memcpy は相対的にごく小さく、
  `prepare` 時間の支配要因ではない（コピー時間そのものは分離測定していない）。
- `prepared_prove` の入力は 5.5 KB、出力は 276 B。約 13 s の証明に対して
  コピーは無視できる規模。**コピー削減を目的に API（借用/共有メモリ）を変える
  必要は、少なくとも本測定では確認できない**。
- **NOT MEASURED**: copy に要した時間そのもの、ゼロコピー化した場合の gain、
  witness の JS/WASM コピー残存（既存の zeroize 範囲の議論は不変）。

## 4. SIMD / Worker 並列化 / WASM threads の評価

### 4.1 評価表

| 選択肢 | 現行 build / 契約 | 判定 | 主な理由 | 再開条件 |
|---|---|---|---|---|
| wasm SIMD（`simd128`） | target features に**なし**。既定 build のまま | **不採用** | 有効化は全依存の再ビルドと target feature 変更が必要で、arkworks/blstrs の点復元・subgroup check・MSM/FFT が自動で SIMD 化される保証がない。simd128 非対応 runtime で instantiate 不能になり、未対応環境向けの別 artifact / fallback 設計が必要。暗号演算の再現性・例外・定数時間性の再評価も要る | R11 で engine 側の SIMD 対応と実測 gain、非対応環境向け配信（別 wasm / feature detection）を設計できるとき。cap/検証は不変 |
| Worker 並列化（複数 Worker で複数 proof） | 1 Worker = 1 module instance。cache 非共有は設計済み | **adapter には実装しない**（呼び出し側の任意） | 単一 proof の時間は短縮されない。Worker ごとに PK decode（T10 約 60 s）とメモリ（cap 2 で RSS 約 146 MB、peak 172,088 KiB）が線形に増える。handle / 共有メモリを Worker 間に渡す API はなく、entropy は各 instance が Web Crypto から取得する | アプリが複数 proof を並行生成し、N instance 分のメモリ予算と UI を明示できるとき（R11b） |
| WASM threads（SAB + atomics + COOP/COEP） | threads / atomics / shared-memory なし。smoke は COOP/COEP を付けず `crossOriginIsolated === false` を assert | **不採用** | COOP/COEP を全 embedder に強制し、未対応環境を排除する。rayon は native opt-in のみで wasm では無効。cache は `AtomicUsize` / `AtomicU32` を `Ordering::Relaxed` で使い**単一スレッド前提**であり、threads 化は handle 割当・cap 会計・in-flight 予約の意味を変える。shared memory の伸長と zeroize 範囲も再設計が必要 | COOP/COEP を配信できる deployment、wasm threads 対応 engine、共有メモリでの cap/zeroize/entropy 設計、実測 gain が揃ったとき |
| 現行の serial 経路 | 全環境で同一の暗号仕様・同一 wasm | **維持** | cap・検証・wire semantics を変えず、全 wasm32 で動く。環境差による別 profile / 別回路への fallback はしない | — |

### 4.2 未対応環境の扱い（現状）

- **entropy 不在**: `prepared_prove` は毎回 `getrandom`（wasm は `js` backend →
  Web Crypto `crypto.getRandomValues`）から 32 B seed を取得する。失敗時は
  proof を作らず `JsValue` error を返す。seed 引数・決定的 fallback・seed 固定
  mode はない。CI の `entropyFailure` がこの拒否を検査する。
- **cap 超過**: 3 個目の `prepare`、16 MiB 超の PK、64 MiB 超の見積もりで
  error を返し handle を返さない。本測定でも 2 個目まで・3 個目拒否を確認した。
- **wasm 機能不足**: 現行 wasm は bulk-memory 等を要求する。これを満たさない
  runtime では module の instantiate 自体が失敗する（fail closed）。SIMD /
  threads を要求しないため、対応範囲は狭めていない。
- 環境を検出して別の暗号仕様・別回路・弱い検証に切り替える経路は**存在しない**。
  最適化のための cap/検証緩和も行っていない。

### 4.3 結論

- 現時点のボトルネックは T10 で **PK checked decode（prepare）約 60–90 s** と
  **prove 約 13 s** であり、コピー量（最大 6.2 MB）は支配要因ではない。
- SIMD / WASM threads は、target feature・依存（rayon/atomics）・COOP/COEP・
  cap 会計（単一スレッド前提の Relaxed atomics）・メモリ・entropy のいずれかを
  同時に変える必要があり、**「最適化だけ」の範囲では採用しない**。
- Worker 並列化は adapter の API を変えずに呼び出し側で可能だが、単一 proof の
  短縮にはならず、Worker ごとの decode とメモリが増える。本作業では実装しない。
- したがって**同じ暗号仕様の serial 経路**を維持する。将来の採用は R11 の再計測
  と上表の再開条件を満たすことを前提とする。

## 5. 安全な負例の再確認（既存 API のまま）

`bench-decode.mjs` は各 sample で次を assert した。square / T10 の 3 sample
すべてで **true**（cache の状態を変える操作の後も会計が一致）。

| ケース | 期待 | 結果 |
|---|---|---|
| 3 個目の `prepare`（MAX=2 到達後） | error、handle を返さない、decode 前に拒否 | PASS（count / bytes / memory も不変） |
| `release_prepared` の double release | error | PASS |
| 解放済み handle で `prepared_prove` | error | PASS |
| `handle = 0` で `prepared_prove` | error | PASS |
| 未知 handle（`0xffffffff`）で `prepared_prove` | error | PASS |
| `clear_prepared` 後の旧 handle で `prepared_prove` | error | PASS |
| `clear_prepared` 後の旧 handle で `release_prepared` | error | PASS |
| `clear_prepared` 後 | count 0 / bytes 0 / **`prepared_memory_bytes` 0** | PASS（in-flight なし） |
| 2 proof の一致 | 一致しない（毎回 Web Crypto entropy） | PASS（`proofsDiffer: true`） |
| 2 proof の envelope | `RCG16B2P` / version 2 / profile 2 / body 192 / 276 B | PASS |

- `release_prepared` で 2 個 → 1 個にしたとき、`prepared_memory_bytes` は
  残った 1 個分（T10 33,077,188 B）に減ることも assert した。
- **NOT MEASURED**: in-flight の `prepared_prove` 中に `release_prepared` /
  `clear_prepared` を競合させる browser 実験。single-thread のため本 harness では
  再現できず、既存の Rust 側 test（`Arc` の所有権で安全）と設計で担保している。

## 6. 再現コマンド

```sh
cd /application/web/groth16-bls12381-prover

# square のみ（3 sample）。artifact が無ければ fixture_keygen で生成する。
node bench-decode.mjs

# T10/H3 PRF fixture も計測する場合。fixture は PRF CI の生成物を指す。
BLS12381_T10_FIXTURE=/path/to/h3_prf_fixture.hex \
  node bench-decode.mjs --runs 3 --t10-artifacts /path/to/t10-artifacts

# 本稿の測定（T10 fixture は ci/test_groth16_bls12381_prf_web.sh の生成物）
node bench-decode.mjs --runs 3 \
  --t10-fixture /tmp/opencode/h3-prf-web.0BkP07/h3_prf_fixture.hex \
  --t10-artifacts /tmp/opencode/bench-decode/t10
```

- `pkg/` が無い場合は `ci/test_groth16_bls12381_web.sh` の build 手順
  （`cargo build --locked --release --target wasm32-unknown-unknown` →
  `wasm-bindgen … --target web --out-dir pkg`）で生成してから実行する。
- artifact 生成は CI と同じ
  `cargo run --locked --release --manifest-path web/groth16-bls12381-prover/Cargo.toml --example fixture_keygen -- <fixture> <dir>`。
  既定の artifact 出力先は `<tmpdir>/opencode/bench-decode/<label>`
  （square / t10）。
- 出力は stdout の **JSON 1 行**と stderr の人間向け要約。JSON は
  `schema = groth16-bls12381-browser-decode-profile/v1`、各 metric の
  `samples / min / p50 / max / values`、fixture/wasm の SHA-256、
  target features、負例、phase ごとの memory snapshot を含む。
- 実行時間の目安（本環境）: square 3 sample は artifact 生成後数秒、T10 は
  1 sample あたり約 2.5–3.6 分（prepare 2 回 + prove 2 回）。

## 7. NOT MEASURED

- **NOT MEASURED**: 実 Chromium Worker での再計測。Chromium
  `158.0.8127.18` はインストール済みだが本 profiling では実行していない。
  過去の Worker 測定は [browser-pk-cache.md](browser-pk-cache.md) §8.2。
- **NOT MEASURED**: mobile 実端末（iOS/Android）、Firefox/Safari、非 Chromium。
- **NOT MEASURED**: SharedArrayBuffer / WASM threads / 並列 Worker 実行。
  COOP/COEP 配信、共有メモリ、thread 間の cap 会計は未実装・未測定。
- **NOT MEASURED**: wasm SIMD を有効化した build の性能・互換性・再現性。
- **NOT MEASURED**: 統計的 p95・信頼区間・warmup 分布・複数 CPU での再現。
- **NOT MEASURED**: 反復 prove 回数に対する linear memory / RSS の長期推移、
  GC 後の返却、fragmentation。
- **NOT MEASURED**: 入力コピー（memcpy）時間そのもの、ゼロコピー化の gain。
- **NOT MEASURED**: in-flight 中の release / clear 競合（single-thread）。
- **NOT MEASURED**: T10 native serial / parallel との比較（R09/R11 の範囲）。
- **NOT MEASURED**: 第三者 KAT、独立 cryptanalysis、ceremony / key provenance、
  release 承認（Gate D）。

## 8. 非主張

- 本稿は production の性能・安全性承認ではない。fixed seed の development
  setup であり、本番鍵・ceremony の証拠ではない。
- `p50` は 3 sample の中央値であり、p95 や性能保証ではない。数値は単一
  マシン・単一 working tree の記録で、他環境へ一般化しない。
- `prepared_memory_bytes()` は**見積もり予算**であり、RSS / linear memory の
  上限でも保証でもない（本稿で差を実測した）。
- SIMD / Worker 並列 / WASM threads を**採用していない**。採用していないことを
  「未実装の欠陥」とも「将来必ず採用する」とも主張しない。再開条件は §4.1。
- 暗号パラメータ、制約、Merkle depth、range、canonical/subgroup 検査、cap を
  性能のために弱めていない。本作業は harness と文書の追加のみで、`src/lib.rs`、
  `worker.mjs`、`node-prove.cjs`、`page.mjs`、`smoke.mjs`、CI script は変更して
  いない。
- 単一 `Fr` digest を strict 128-bit と表示しない。T10 は合成 fixture であり、
  所有権・台帳・nullifier の意味を提供しない。
