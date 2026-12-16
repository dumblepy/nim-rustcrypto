# Zakura resource admission / weighted budget（#122 T19）

Status: **ローカル実装・計測証跡（2026-12-16）**。本ドキュメントは Zakura/Pasta
namespace の T19（resource admission / memory cost budget）の設計・境界・
再現コマンド・実測を記録する。性能 SLO・RSS 保証・独立監査・本番承認ではない。
`experimental / production-blocked` を維持する。

- 対象: Issue #122 T19a–T19e
- 実装: `rustcrypto-ffi/src/zakura/registry.rs`、
  `rustcrypto-ffi/src/zakura/external.rs`
- 関連: [`zakura-memory-lifecycle-measurement.md`](zakura-memory-lifecycle-measurement.md)、
  [`zakura-benchmark-122-expanded.md`](zakura-benchmark-122-expanded.md)、
  `docs/adr/ADR-0105-zakura.md`、`docs/adr/ADR-0128-zakura-hardening-and-u128-conservation.md`

## 1. T19a: 高価な処理の棚卸しと軽量検査の先行

| 処理 | 先行する軽量検査 | 予算・admission | cache / 失敗時 |
|---|---|---|---|
| `prepare` built-in | circuit id/version、`profile_for`、`validate_k`、handle slot 予約 | prepared key cost を params generation/keygen **前**に取得。成功時のみ `PreparedKeys` に移譲、失敗/unwind は RAII 解放 | `params_for_entry` の cache hit は transient params cost なし |
| `prepare_external` | `ExternalCircuitProfile::validate_binding(k)`、compile-time profile 登録、handle slot 予約 | built-in と同じ prepared key cost を params/keygen 前に取得 | 同一 handle table / budget を共有 |
| params generation (`params_for_entry`) | `canonical_params_digest(k)`、cache hit、inflight marker | cache miss の leader のみ transient params work cost 1x を生成/シリアライズ中に保持。`MAX_CONCURRENT_KEYGEN=1` と独立 | 失敗/panic は inflight marker と permit を RAII 解放して waiter を起こす。budget 満杯は待機せず即 `ResourceLimit` |
| params decode (`validate_params_artifact` / `load_params_artifact`) | artifact header/version/k/length/body SHA-256、canonical digest pin、呼び出し元 expected digest pin | cache miss の checked decode のみ transient params work cost 1x。budget 拒否時は `Params::read` を実行しない | header/pin 検査後に同一 canonical identity が params cache にあれば重複 decode を省略。失敗時 cache 非変更。strict validation 維持 |
| params serialize (`params_artifact`) | artifact 生成前の canonical digest/k 検証、`params_for_entry` の cache/generation | body write と artifact 構築中に transient params work cost 1x を RAII 取得 | cache hit でも serialize 作業は計上。失敗/panic は permit 解放 |
| keygen (`keygen_for`) | prepare 側で予約済みの prepared key cost の下で実行。`MAX_CONCURRENT_KEYGEN=1` | 追加の二重予約なし | 失敗は `InvalidCircuitData`、予約は prepare の RAII で解放 |
| prepared zero-check | 既存 handle 解決、params 共有 | 独立 cost を二重計上しない。prepare 内は prepared key 予約、公開 API は既存 handle の params 共有操作として扱う | params 内容は weighted budget に含めない |
| `prove` built-in / external | handle 解決、descriptor/handle pin、witness length、instances parse/header/shape、pk/kind 存在 | 軽量検査通過後に in-flight prove cost 2x を RAII 取得 | error/panic/早期 return は `Drop`。handle snapshot の key cost は別途保持 |
| `verify` / `verifyPinned` / snapshot / external | proof envelope parse、header、`validate_instance_shape`、VK digest pin | 軽量検査通過後に in-flight verify cost 1x を RAII 取得 | 同上。T14 の transcript 完全消費 (`CountingReader`) は維持 |

`MAX_HANDLES=64`（live+pending の RAII `HandleReservation`）と
`MAX_PARAMS_CACHE=4` / `MAX_PARAMS_CACHE_BYTES=16 MiB`（serialized body bytes）
は別上限として維持する。weighted budget はこれらを置き換えない。

### lock order / deadlock 禁止

- `resource_budget()` の mutex は permit の取得・解放の短い区間だけ保持し、
  params generation、decode、keygen、prove、verify などの暗号処理中は保持しない。
- budget mutex を保持したまま handle table、params cache、keygen admission の
  lock を取得しない。handle table の lock は snapshot を drop する前に解放する。
- budget 取得は待機しない（満杯なら即 `ResourceLimit`、status 28）。
- params single-flight の condvar 待機は同一 identity の生成完了待ちのみ。
  leader の budget 拒否/panic は inflight guard が解消して notify する。
- WASI は single-thread build であり、keygen admission は他 thread を待たない。
  Native の複数 caller と rayon 内部並列は「1 call = 1 permit」であり、
  rayon 内部 worker ごとに予算を追加取得しない（handle / in-flight call 単位の
  外部同時実行を制御する）。

## 2. T19b: deterministic weighted budget

単位は **budget units** であり、RSS bytes、linear memory bytes、allocator 使用量、
PK/VK の実バイト数とは同一視しない。すべての計算は checked arithmetic で、
overflow は `ResourceLimit`（status 28）に写像する。

```
k_weight(k) = 1 << (k - 8)        # k = 8..=15（profile の MIN_K..=MAX_K）
```

| k | k_weight | prepared prover (VK+PK) 4x | prepared verify-only (VK) 1x | transient params 1x | in-flight prove 2x | in-flight verify 1x |
|---:|---:|---:|---:|---:|---:|---:|
| 8 | 1 | 4 | 1 | 1 | 2 | 1 |
| 9 | 2 | 8 | 2 | 2 | 4 | 2 |
| 10 | 4 | 16 | 4 | 4 | 8 | 4 |
| 11 | 8 | 32 | 8 | 8 | 16 | 8 |
| 12 | 16 | 64 | 16 | 16 | 32 | 16 |
| 13 | 32 | 128 | 32 | 32 | 64 | 32 |
| 14 | 64 | 256 | 64 | 64 | 128 | 64 |
| 15 | 128 | 512 | 128 | 128 | 256 | 128 |

- **既定上限**: `DEFAULT_RESOURCE_BUDGET_UNITS = 1024` units（process 単位、
  compiled constant）。
- **根拠**: 既存の実測（[`zakura-memory-lifecycle-measurement.md`](zakura-memory-lifecycle-measurement.md)）
  では k=8 の prepare/prove が小さく、k=14 external の keys/prove 一時領域と
  guest linear memory が支配的（Native peak RSS 555,056 KiB / Wasmer 690,840 KiB /
  WASI sampled 8,465 pages）である。domain rows と curve MSM/FFT の相対コストは
  k に対して約 2 倍ずつ増えるため、絶対バイト推定ではなく相対 weight を採用する。
  これは実メモリの保証値ではない。
- **低 k 64 handles**: k=8 の prover handle は 4 units × 64 = 256 units、
  verify-only は 1 × 64 = 64 units で既定予算内。`MAX_HANDLES=64` は別上限として
  残り、65 件目は従来どおり `ResourceLimit`。
- **高 k 単発**: k=14 prover の key 256 + transient params 64 + prove 128 +
  verify 64 = 512 units、k=15 でも 512 + 128 + 256 + 128 = 1024 units（同時
  最大保持でも既定上限内）で単発 prepare→prove→verify が実行可能。高 k の
  同時保有・同時 prove/verify は予算超過時に早期 `ResourceLimit` となる。
  例: k=14 prover key 4 本で 1024 units ちょうど、5 本目は準備前に拒否。
- **共有 params cache と二重計上/無計上**: params cache が保持する serialized
  bytes / decoded `Arc<Params>` 内容は weighted budget に含めない。cache miss の
  transient params generation/decode/validate/load/serialize 作業だけを 1x で計上する。
  cache hit は 0、prepared key cost は key の保持期間（最後の
  `Arc<PreparedKeys>` が消えるまで）計上する。
- **exception / 非計上**: proof/instances envelope validate、artifact header/SHA-256/
  pin 検査、handle lookup、容量 4 / 16 MiB の params cache 内容、caller 所有の
  入力/出力 buffer、OS 内部コピー。
- **信頼境界**: 上限と cost model はコンパイル時定数（source/build の trusted
  config）であり、Nim/C ABI/環境変数/外部入力から変更する API を追加しない。
  外部プロセスや別 module instance はそれぞれ独立した予算を持つ。変更には
  レビューと再計測を要する。局所 `ResourceBudget` と injected cost model は
  `cfg(test)` 内の内部 helper 用で、production FFI/ABI には露出しない。

## 3. T19c: 予約・移譲・解放と in-flight accounting

- `prepare` / `prepare_external` は handle slot と prepared-key budget permit を
  params generation と keygen の前に取得する。成功時は `PreparedKeys` に permit を
  移譲して handle table に commit する。budget 拒否、keygen/params 失敗、panic
  unwind では未 commit の handle reservation と permit が RAII で解放される。
- `release(handle)` は handle table の lookup を無効化するが、`Arc<PreparedKeys>`
  を保持する snapshot（実行中の prove/verify 等）が残る間は key cost を解放しない。
  最後の `Arc` drop で `BudgetPermit` が drop され units が戻る。
- `PreparedKeys` の Drop は handle table lock 解放後に起こり、`BudgetPermit::drop`
  が budget mutex を取得する。lock order は固定で循環しない。
- prove/verify の in-flight permit は local RAII guard で、成功・エラー・早期 return・
  panic unwind のすべてで解放される。
- budget mutex が poison した場合は fail closed で `InternalError` を返し、
  取得済み permit の drop は課金を減らさない（安全側に残す）。
- cache hit の重複 decode 省略は artifact header/SHA-256 と canonical generator
  digest pin（`validate`）、および caller の expected digest pin（`load`）通過後に
  限る。pin 不一致は `InvalidCircuitData` / `InvalidParameter` のまま cache に
  触れず返る。budget 拒否は decode 前に `ResourceLimit` を返し cache を変更しない。

## 4. T19d: テスト

`registry.rs` の `cfg(test)` に以下を追加し、local `ResourceBudget` / injected
`ResourceCostModel` で production の global budget と独立に境界を検証する:

- cost table の weight/乗数、`MIN_K-1`、checked overflow -> `ResourceLimit`、
  status 28。
- local budget の exact boundary / max+1 / RAII release / panic unwind /
  並列 acquire-release / poison fail-closed。
- decode budget 拒否時に `InvalidCircuitData` ではなく `ResourceLimit` が返り
  curve decode が起動しないこと、decode 失敗で permit が戻ること。
- local `ParamsCache` で miss の budget 拒否が cache 非変更、warm cache hit は
  header/pin 検査後に decode なしで成功、bad header/pin/expected pin は cache
  非変更で strict error のまま。
- `PreparedKeys` の local budget permit が `Arc` 最後の参照まで保持され、最後の
  drop で解放されること。
- 低負荷 real API concurrency（cubic k=8、複数 thread の prepare/prove/verify/
  release）と、高 k 単発（built-in k=13 の prepare/prove/verify が既定 budget で
  成功）。
- 既存の 64 handle reservation、params cache、single-flight、entropy/params panic、
  T14 transcript 完全消費、verify-only の prepare/prove 拒否・fixture 検証を回帰。
- k=14 external は既存 `examples/zakura-external-circuit` の単発回路 test で
  既定 budget 成功を確認（意図的 OS OOM は起こさない）。

## 5. T19e: Native/WASI lifecycle 前後比較と限界

### 5.1 before（T09 記録、admission 前）

出典: [`zakura-memory-lifecycle-measurement.md`](zakura-memory-lifecycle-measurement.md)。
before は `efbaa2b` 時点の T09 計測であり、本変更の budget は存在しない。

| 指標 | before Native | before WASI |
|---|---:|---:|
| built-in process peak RSS（12 circuits + lifecycle） | 48,864 KiB | 194,408 KiB（Wasmer process） |
| lifecycle 4 handles open/prove/verify 後 VmRSS / pages | 33,404 KiB | 628 pages = 41,156,608 B |
| release 後 snapshot VmRSS / pages | 33,404 KiB | 628 pages（grow-only、減少なし） |
| k=12 cache_prepare 後 VmRSS / pages | 40,092 KiB | 628 pages |
| external k=14 process peak RSS / sampled pages | 555,056 KiB | 690,840 KiB / 8,465 pages = 554,762,240 B |

### 5.2 after（本変更、admission 後）

実行コマンド（既存 `ci/bench_zakura_native_wasi.sh` を変更せず、出力先だけ
一時ファイルへ分離）:

```sh
cd /application
WASI_SDK_PATH=/tmp/opencode/wasi-sdk \
WASMER=/tmp/opencode/wasmer-extract/bin/wasmer \
NIM=/root/.nimble/bin/nim \
ZAKURA_BENCH_122_OUT=/tmp/opencode/t19-builtin-after.jsonl \
  bash ci/bench_zakura_native_wasi.sh
```

高負荷 profile の単発実行（既定 budget、意図的 OOM なし）:

| 計測 | 実行 | 結果 | 時間 | peak RSS (KiB, Linux) | 備考 |
|---|---|---|---:|---:|---|
| built-in k=13 single prepare/prove/verify | release lib test binary を fresh Python child で直接実行 | 1 passed / exit 0 | 1.065 s | 60,560 | `high_k_single_prepare_prove_verify_fits_default_budget`（new process） |
| external k=14 single prepare/prove/verify | `target/release/deps/two_path_u128-*` の `honest_prepare_prove_verify_roundtrip --exact` を fresh Python child で直接実行 | 1 passed / exit 0 | 5.655 s | 564,456 | `wait4(2)` `ru_maxrss`、fixture init で k=14 external を prepare→prove→verify |

- 上記 k=14 external は 1 proof の単発確認であり、T18 の 3 external profile ×
  runs>=20 の正式比較ではない。before の external Native 555,056 KiB は 3
  profile を同一 process で実行した値、after の 564,456 KiB は k=14 単発
  test binary の値であり scope が異なるため、同一指標として差分を主張しない。
- 高 k 同時超過（k=14 prover key 4 本で 1024 units、5 本目拒否、追加
  prove/verify 拒否）は global budget を汚染しない local `ResourceBudget` で
  検証し、`ResourceLimit`（status 28）を確認した。

| 指標 | before Native | after Native | before WASI | after WASI |
|---|---:|---:|---:|---:|
| built-in process peak RSS（12 circuits + lifecycle） | 48,864 KiB | 49,044 KiB | 194,408 KiB（Wasmer） | 191,108 KiB（Wasmer） |
| lifecycle initial VmRSS / pages | 33,380 KiB | 31,704 KiB | 628 pages | 629 pages |
| 4 handles open/prove/verify 後 VmRSS / pages | 33,404 KiB | 31,708 KiB | 628 pages | 629 pages |
| release 後 VmRSS / pages | 33,404 KiB | 31,708 KiB | 628 pages | 629 pages |
| k=12 cache_prepare 後 VmRSS / pages | 40,092 KiB | 33,408 KiB | 628 pages | 629 pages |
| WASI sampled linear capacity（process max） | - | - | 628 pages = 41,156,608 B | 629 pages = 41,222,144 B |
| JSONL records / exit | 68 / 0（T09） | 68 / 0 | - | - |

- after の実行結果: `EXIT:0`、68 records（circuit 24 + lifecycle 44、Native/WASI 各 12 circuit + 22 lifecycle）、`prepared-bundle` / archive build 成功。リポジトリ外の一時出力へ書き出し、既存
  `docs/engineering/zakura-benchmark-122-expanded.*` と T09 記録は上書きしていない。
- lifecycle の 4-handle open / prove / verify / release、cache exercise k=8..12、revisit k=8,9、
  final snapshot はすべて既定 budget で成功した。4 handles（k=8×3, k=9×1 prover key 合計 16 units）
  は 1024 units 内、k=12 cache exercise は key 64 + params transient 16 で予算内。
- after は before と同一の Nim source / 12 circuit / k を実行した単発計測であり、
  RSS/page の差は allocator/OS/WASM build のばらつき範囲で、budget が RSS を削減した
  証拠ではない。WASI pages は grow-only のため release で減らない。

#### lifecycle 詳細（after、Native / WASI 同一 process 内）

| step | operation | circuit | k | live handles | Native prepare_ms | Native prove_ms | Native verify_ms | Native VmRSS KiB | Native VmHWM KiB | WASI pages | WASI capacity B |
|---|---|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| initial_snapshot | snapshot | none | 0 | 0 | - | - | - | 31704 | 49044 | 629 | 41222144 |
| open_handle_1 | prepare | cubic | 8 | 1 | 15.181 | - | - | 31704 | 49044 | 629 | 41222144 |
| prove_verify_handle_1 | prove_verify | cubic | 8 | 1 | - | 58.689 | 3.750 | 31708 | 49044 | 629 | 41222144 |
| open_handle_2 | prepare | cubic | 8 | 2 | 13.863 | - | - | 31708 | 49044 | 629 | 41222144 |
| prove_verify_handle_2 | prove_verify | cubic | 8 | 2 | - | 55.735 | 4.342 | 31708 | 49044 | 629 | 41222144 |
| open_handle_3 | prepare | range-u64 | 8 | 3 | 15.094 | - | - | 31708 | 49044 | 629 | 41222144 |
| prove_verify_handle_3 | prove_verify | range-u64 | 8 | 3 | - | 55.458 | 4.652 | 31708 | 49044 | 629 | 41222144 |
| open_handle_4 | prepare | value-conservation | 9 | 4 | 60.239 | - | - | 31708 | 49044 | 629 | 41222144 |
| prove_verify_handle_4 | prove_verify | value-conservation | 9 | 4 | - | 125.025 | 7.102 | 31708 | 49044 | 629 | 41222144 |
| release_handle_4 | release | value-conservation | 9 | 3 | - | - | - | 31708 | 49044 | 629 | 41222144 |
| release_handle_3 | release | range-u64 | 8 | 2 | - | - | - | 31708 | 49044 | 629 | 41222144 |
| release_handle_2 | release | cubic | 8 | 1 | - | - | - | 31708 | 49044 | 629 | 41222144 |
| release_handle_1 | release | cubic | 8 | 0 | - | - | - | 31708 | 49044 | 629 | 41222144 |
| after_release_snapshot | snapshot | none | 0 | 0 | - | - | - | 31708 | 49044 | 629 | 41222144 |
| cache_prepare_k8 | cache_prepare | cubic | 8 | 0 | 13.227 | - | - | 31708 | 49044 | 629 | 41222144 |
| cache_prepare_k9 | cache_prepare | cubic | 9 | 0 | 23.547 | - | - | 31708 | 49044 | 629 | 41222144 |
| cache_prepare_k10 | cache_prepare | cubic | 10 | 0 | 308.140 | - | - | 31708 | 49044 | 629 | 41222144 |
| cache_prepare_k11 | cache_prepare | cubic | 11 | 0 | 82.866 | - | - | 31764 | 49044 | 629 | 41222144 |
| cache_prepare_k12 | cache_prepare | cubic | 12 | 0 | 1452.501 | - | - | 33408 | 49044 | 629 | 41222144 |
| cache_revisit_k8 | cache_revisit | cubic | 8 | 0 | 84.933 | - | - | 33408 | 49044 | 629 | 41222144 |
| cache_revisit_k9 | cache_revisit | cubic | 9 | 0 | 158.193 | - | - | 33408 | 49044 | 629 | 41222144 |
| final_snapshot | snapshot | none | 0 | 0 | - | - | - | 33408 | 49044 | 629 | 41222144 |

- after benchmark の archive は T19 実装（T19a–T19e の admission）を含む build で取得した。
  計測開始後に `params_artifact` serialize の transient permit 計上（1 行の accounting 追加）を
  最終化したため、その追加行は最終 unit/integration tests で検証し、本 lifecycle 計測は
  追加行の直前 build の値である。serialize permit は allocation を変更しない。

### 5.3 OOM / allocator / guest memory の限界（非主張）

- weighted budget は相対的な admission 制御であり、実 RSS、PK/VK の実バイト数、
  allocator footprint、rayon/OS thread stack、一時 MSM/FFT allocation を厳密に
  保証しない。budget 内でも個別処理の一時 allocation は success するとは限らない。
- Rust allocator abort、OS OOM killer、Wasm guest の grow 失敗（trap）は
  upstream/allocator の領域であり、本 budget は捕捉を主張しない。
- WASI linear memory は grow-only で、release 後も page 数は減らない。
- Native `VmRSS`/`VmHWM` は sample 値であり、release 後に OS RSS が減ることは
  必須でない。host process peak は per-circuit/per-proof の attribution ではない。
- 公開 C ABI/status/ownership/wire は従来どおり。新規の予算設定 API や環境変数は
  追加しない。実メモリ保証・本番 SLO・独立監査済みという主張は行わない。
