# Zakura T09 WASI メモリ / lifecycle 計測（#122）

Status: **ローカルコンテナ計測証跡（2026-12-16）**。本ドキュメントは
T09a（Wasmer subprocess peak RSS）、T09b（guest linear memory page sampling）、
T09c（cold/warm・複数 handle・release・cache eviction lifecycle）の測定方法・
scope・実測値・限界を記録する。性能保証・SLO・独立監査・本番承認ではない。
`experimental / production-blocked` を維持する。

- 対象: Issue #122 追加実装指示書 T09a–c
- 基準 HEAD: `efbaa2b72925fc1f0b57e94dd30e5a69a63e1424`
- 関連:
  [`zakura-benchmark-122-expanded.md`](zakura-benchmark-122-expanded.md)、
  [`zakura-benchmark-122-expanded.jsonl`](zakura-benchmark-122-expanded.jsonl)
- 実行環境: Ubuntu Linux x86_64 container、kernel `7.0.0-42-generic`、
  AMD EPYC Processor (with IBPB)、8 logical CPUs、cgroup `cpu.max=max 100000` /
  `memory.max=max`。Nim 2.2.12、Rust/Cargo 1.99.1、WASI SDK 35.0+m、
  Wasmer 7.6.0、Python 3。

## 1. T09a: 実際の Wasmer subprocess peak RSS

### 方法

`ci/bench_zakura_native_wasi.sh` は通常 `ci/test_wasi.sh` に Wasmer 実行を
委譲する。`test_wasi.sh` 自体は変更せず、実行時だけ `WASMER` 環境変数に
work 領域内の wrapper script を渡した。

- wrapper は `run` 以外（`--version`, `validate`, `inspect`）では固定 Wasmer
  binary へそのまま `exec` する。
- `run` のときだけ、fresh Python helper を起動し、その helper が
  `os.fork` + `os.execv(real_wasmer, ...)` で **Wasmer プロセスだけ**を直接
  child として起動し、`os.wait4(pid, 0)` の `rusage.ru_maxrss` を取得する。
- helper は build/compiler や以前の child process を reap していないため、
  `RUSAGE_CHILDREN` の累積最大値混入はない。記録 JSON は
  `peak_rss_kib`（Linux KiB）、`source`、`scope` を持つ。
- `test_wasi.sh` の `timeout` は wrapper を包む。timeout/異常終了なら RSS JSON
  が欠落または不正となり script は fail closed する。

Native 側は `/usr/bin/time -v` が使えない環境では fresh Python helper が
Native benchmark binary を起動し、その helper 自身の
`resource.getrusage(RUSAGE_CHILDREN).ru_maxrss`（Linux KiB）を記録する。
どちらも build/compiler の RSS を含めない。

External script（`ci/bench_zakura_external_native_wasi.sh`）は Native binary と
Wasmer の双方を、コマンドごとに新規起動する isolated Python helper
（`os.fork`/`execvpe` + `wait4(2)` + hard timeout）で直接実行し、
`ru_maxrss` を記録する。

### 実測値と scope/units

| 計測対象 | process / scope | peak RSS (KiB, Linux KiB) | source |
|---|---|---:|---|
| built-in Native | 単一 Native process、12 built-in circuit + lifecycle probe | 48,864 | fresh Python helper の `RUSAGE_CHILDREN.ru_maxrss` |
| built-in WASI | 単一 Wasmer process（benchmark source 全体、12 circuit + lifecycle） | 194,408 | Wasmer 直接 child の `wait4(2)` `rusage.ru_maxrss` |
| external Native | 単一 Native process、3 external profile | 555,056 | isolated helper が Native binary を直接 child 実行し `wait4(2)` |
| external WASI | 単一 Wasmer process、3 external profile | 690,840 | isolated helper が Wasmer を直接 child 実行し `wait4(2)` |

- これらは **process-wide peak** であり per-circuit / per-proof ではない。
  各 JSONL record には `peak_rss_kib`、`peak_rss_source`、`peak_rss_scope`、
  `memory_scope` を付与した。
- `/usr/bin/time` はこのコンテナに存在しないため built-in Native は Python
  helper fallback を使用した（旧 benchmark と同じ fallback 経路だが、helper
  process を新規に起動することを明示）。
- Native の `peak_rss_kib` は host process RSS であり、guest linear memory や
  allocator 使用量とは別指標である。

## 2. T09b: guest linear memory 最大 page 数の sampling hook

### 方法

製品 ABI ではなく benchmark 専用 source `tests/wasi/zakura_bench.nim`
（および external driver `external_bench.nim`）の `when defined(wasm32)` 内で、
clang builtin を inline C emit で呼ぶ hook を実装した:

```nim
proc wasmMemoryPages(): uint32 {.inline.} =
  when defined(wasm32):
    var pages: uint32
    {.emit: [pages, " = (unsigned int)__builtin_wasm_memory_size(0);"].}
    pages
  else:
    0'u32
```

- prepare 後、digest/artifact 取得後、warmup の prove/verify/verifyPinned 後、
  各 measured prove/verify/verifyPinned 後、invalid verify 後、最終確認後に
  page 数を読み、最大値を記録した。
- `linear_memory_pages_max_sampled` と
  `linear_memory_bytes_capacity_max_sampled = pages * 65536` を JSONL に記録。
  `linear_memory_page_size_bytes = 65536`、`linear_memory_sampling_scope` に
  sampled capacity であり allocator 使用量ではないことを明記した。
- WASI は `pages * 65536` の linear memory capacity。Native は該当なしとして
  `null` + `not-applicable` reason を記録した。
- `memory.size` は離散サンプリングであり、サンプル間の一時的 grow や瞬間最大
  を保証しない。Wasm linear memory は grow-only なので release 後も page 数は
  減らない。この hook は product archive / C ABI / exports に含まれない。

### 実測値

- Built-in WASI（12 circuits、single process、grow-only）:
  - per-circuit 最大 sampled pages: `cubic 53`、`poseidon-preimage 80`、
    `range-u64 80`、`value-conservation 82`、`merkle-membership-32 481`、
    `range-u128 481`、`conditional-select 481`、`equality-nonzero 481`、
    `note-commitment 481`、`nullifier 481`、`arbitrary-depth-merkle 602`、
    `u128-conservation 628`。
  - process 全体の sampled max: `628 pages = 41,156,608 B`（約 39.25 MiB）。
- External WASI（3 profiles、single process、grow-only）:
  - `two-path-u128`: `7764 pages = 508,821,504 B`
  - `two-path-u128-prf`: `8465 pages = 554,762,240 B`（process max）
  - `prf`: 前 profile の grow-only memory を維持し `8465 pages` を観測
  - process 全体の sampled max: `8465 pages = 554,762,240 B`（約 529.0 MiB）。

WASM module bytes（別指標）: built-in `5,696,586` B、external `5,368,454` B。
これらは linear memory 容量ではなく module の静的な大きさである。

## 3. T09c: lifecycle / 複数 handle / release / cache eviction

### 実装と実行

`tests/wasi/zakura_bench.nim` は環境変数 `ZAKURA_BENCH_LIFECYCLE=1` のとき、
main の 12 built-in benchmark 完了後に同一 process で lifecycle probe を実行し、
`record: "lifecycle"` の JSONL records を stdout に追加する（Native/WASI 各
22 records）。両 script はこの mode を有効にして実行する。順序:

1. `initial_snapshot`: main 後、live handle 0。
2. `open_handle_1..4` と `prove_verify_handle_1..4`:
   - slot 1: `cubic` k=8
   - slot 2: `cubic` k=8（同じ circuit/k の別 handle）
   - slot 3: `range-u64` k=8
   - slot 4: `value-conservation` k=9
   - 4 handles を同時 live にし（安全な件数、上限 64 に対し 4）、各 handle で
     deterministic synthetic witness による prove/verify を 1 回ずつ実施。
3. `release_handle_4..1`: 逆順に release。release ごとに `live_handles` を
   減算。`after_release_snapshot` で live 0 を確認。
4. cache eviction exercise:
   - `cache_prepare_k8`, `k9`, `k10`, `k11`, `k12`: 各 k で fresh cubic handle
     を prepare → prove → verify → release（prepare_ms を記録）。
   - `cache_revisit_k8`, `k9`: eviction 後に k=8,9 を再 prepare →
     prove → verify → release。
   - `final_snapshot`。
5. 各 step で Native は `/proc/self/status` の `VmRSS` / `VmHWM`（KiB）を
   実測し、WASI は上記 `memory.size` で page 数を記録。lifecycle の WASI host
   RSS は guest から取得できないため `null` + 理由（process 全体の Wasmer
   RSS は T09a の wait4 値）。Native の linear memory も `null` + 理由。

### 計測上の注意（cache 内部状態）

Nim 公開 API は params cache の内部 entry 数・bytes・evicted k を公開しない。
そのため JSONL では `cache_state_note` に「文書化された LRU count 4 /
16 MiB policy に基づく exercise であり、内部 stats は非観測」と明記し、
実際に観測した値のみ（`prepare_ms`、`live_handles`、artifact bytes、RSS/page）を
記録した。`params_hit`/`params_miss` の分類は main benchmark で同一 process 内
に現れた k の初出/再出（distinct k <= 3 で cache cap 4 未満）に基づく。
lifecycle の eviction/revisit は timing を記録するが、evicted された具体的 k を
推測して断定しない。

### Native lifecycle 実測（ms / KiB）

| step | operation | circuit | k | live handles | prepare_ms | prove_ms | verify_ms | VmRSS KiB | VmHWM KiB | params_artifact B |
|---|---|---|---:|---:|---:|---:|---:|---:|---:|---:|
| initial_snapshot | snapshot | none | 0 | 0 | - | - | - | 33380 | 48864 | - |
| open_handle_1 | prepare | cubic | 8 | 1 | 17.218 | - | - | 33380 | 48864 | 16516 |
| prove_verify_handle_1 | prove_verify | cubic | 8 | 1 | - | 64.752 | 5.121 | 33380 | 48864 | 16516 |
| open_handle_2 | prepare | cubic | 8 | 2 | 13.890 | - | - | 33380 | 48864 | 16516 |
| prove_verify_handle_2 | prove_verify | cubic | 8 | 2 | - | 74.350 | 4.398 | 33380 | 48864 | 16516 |
| open_handle_3 | prepare | range-u64 | 8 | 3 | 16.378 | - | - | 33380 | 48864 | 16516 |
| prove_verify_handle_3 | prove_verify | range-u64 | 8 | 3 | - | 58.190 | 5.267 | 33380 | 48864 | 16516 |
| open_handle_4 | prepare | value-conservation | 9 | 4 | 58.562 | - | - | 33380 | 48864 | 32900 |
| prove_verify_handle_4 | prove_verify | value-conservation | 9 | 4 | - | 144.146 | 6.364 | 33404 | 48864 | 32900 |
| release_handle_4 | release | value-conservation | 9 | 3 | - | - | - | 33404 | 48864 | - |
| release_handle_3 | release | range-u64 | 8 | 2 | - | - | - | 33404 | 48864 | - |
| release_handle_2 | release | cubic | 8 | 1 | - | - | - | 33404 | 48864 | - |
| release_handle_1 | release | cubic | 8 | 0 | - | - | - | 33404 | 48864 | - |
| after_release_snapshot | snapshot | none | 0 | 0 | - | - | - | 33404 | 48864 | - |
| cache_prepare_k8 | cache_prepare | cubic | 8 | 0 | 14.324 | - | - | 33404 | 48864 | 16516 |
| cache_prepare_k9 | cache_prepare | cubic | 9 | 0 | 28.115 | - | - | 33404 | 48864 | 32900 |
| cache_prepare_k10 | cache_prepare | cubic | 10 | 0 | 328.378 | - | - | 34224 | 48864 | 65668 |
| cache_prepare_k11 | cache_prepare | cubic | 11 | 0 | 84.759 | - | - | 36244 | 48864 | 131204 |
| cache_prepare_k12 | cache_prepare | cubic | 12 | 0 | 1527.349 | - | - | 40092 | 48864 | 262276 |
| cache_revisit_k8 | cache_revisit | cubic | 8 | 0 | 76.850 | - | - | 40092 | 48864 | 16516 |
| cache_revisit_k9 | cache_revisit | cubic | 9 | 0 | 159.755 | - | - | 40092 | 48864 | 32900 |
| final_snapshot | snapshot | none | 0 | 0 | - | - | - | 40092 | 48864 | - |

Native では main benchmark の `VmHWM`（48,864 KiB）が lifecycle 中保持され、
4 handle の release 後も `VmRSS` は 33,404 KiB から増える必要がない一方、OS に
allocator reserve が返らないことを前提に **RSS 減少を必須としない**。k=12 の
prepare と revisit で RSS が 40,092 KiB まで増加したが、これは release 後の
減少を要求しない設計と整合する。

### WASI lifecycle 実測（ms / pages / bytes）

WASI は main 終了時点で guest linear memory が `628 pages`（41,156,608 B）に
grow 済みで、lifecycle 中は grow-only のため一貫して 628 pages だった
（`memory.size` sampling、capacity）。Native host RSS に相当する guest 内の
RSS は存在しないため `null`。process 全体の Wasmer host peak RSS は
`194,408 KiB`（T09a）。

| step | operation | circuit | k | live handles | prepare_ms | prove_ms | verify_ms | pages sampled | capacity bytes | params_artifact B |
|---|---|---|---:|---:|---:|---:|---:|---:|---:|---:|
| initial_snapshot | snapshot | none | 0 | 0 | - | - | - | 628 | 41156608 | - |
| open_handle_1 | prepare | cubic | 8 | 1 | 68.826 | - | - | 628 | 41156608 | 16516 |
| prove_verify_handle_1 | prove_verify | cubic | 8 | 1 | - | 330.876 | 23.552 | 628 | 41156608 | 16516 |
| open_handle_2 | prepare | cubic | 8 | 2 | 67.461 | - | - | 628 | 41156608 | 16516 |
| prove_verify_handle_2 | prove_verify | cubic | 8 | 2 | - | 334.142 | 24.124 | 628 | 41156608 | 16516 |
| open_handle_3 | prepare | range-u64 | 8 | 3 | 75.708 | - | - | 628 | 41156608 | 16516 |
| prove_verify_handle_3 | prove_verify | range-u64 | 8 | 3 | - | 313.127 | 22.555 | 628 | 41156608 | 16516 |
| open_handle_4 | prepare | value-conservation | 9 | 4 | 349.278 | - | - | 628 | 41156608 | 32900 |
| prove_verify_handle_4 | prove_verify | value-conservation | 9 | 4 | - | 737.539 | 51.857 | 628 | 41156608 | 32900 |
| release_handle_4 | release | value-conservation | 9 | 3 | - | - | - | 628 | 41156608 | - |
| release_handle_3 | release | range-u64 | 8 | 2 | - | - | - | 628 | 41156608 | - |
| release_handle_2 | release | cubic | 8 | 1 | - | - | - | 628 | 41156608 | - |
| release_handle_1 | release | cubic | 8 | 0 | - | - | - | 628 | 41156608 | - |
| after_release_snapshot | snapshot | none | 0 | 0 | - | - | - | 628 | 41156608 | - |
| cache_prepare_k8 | cache_prepare | cubic | 8 | 0 | 92.394 | - | - | 628 | 41156608 | 16516 |
| cache_prepare_k9 | cache_prepare | cubic | 9 | 0 | 137.632 | - | - | 628 | 41156608 | 32900 |
| cache_prepare_k10 | cache_prepare | cubic | 10 | 0 | 1810.804 | - | - | 628 | 41156608 | 65668 |
| cache_prepare_k11 | cache_prepare | cubic | 11 | 0 | 409.497 | - | - | 628 | 41156608 | 131204 |
| cache_prepare_k12 | cache_prepare | cubic | 12 | 0 | 7538.969 | - | - | 628 | 41156608 | 262276 |
| cache_revisit_k8 | cache_revisit | cubic | 8 | 0 | 389.179 | - | - | 628 | 41156608 | 16516 |
| cache_revisit_k9 | cache_revisit | cubic | 9 | 0 | 878.261 | - | - | 628 | 41156608 | 32900 |
| final_snapshot | snapshot | none | 0 | 0 | - | - | - | 628 | 41156608 | - |

`prove_verify` の verify は `verify` のみを記録し、main benchmark 回路の
`verifyPinned` は既に検証済みである。

## 4. JSONL schema validation と欠落 metrics の区別

`ci/bench_zakura_native_wasi.sh` と
`ci/bench_zakura_external_native_wasi.sh` の validation は fail closed で、
以下を検査する:

- schema `zakura-bench-122-v2`、record 種別、target、circuit id/version/k、
  domain rows、runs >= 20 / warmup >= 2、summary line 1 回ずつ。
- 全 timing の型（bool を int と認めない）、size > 0、64 hex digest、
  params artifact byte 数（built-in は実測 >64、external は k ごとの
  期待長 `64 + 4 + (((1<<k)*2)+2)*32` と一致）。
- Native と WASI で statement/security/circuit shape/size/digest/prepare scope/
  fixture fields が一致。lifecycle は step 列と observability 以外の共通 field が
  一致し、22 records と必須 step の存在を要求。
- target 別欠落の区別:
  - Native: `linear_memory_pages_max_sampled` /
    `linear_memory_bytes_capacity_max_sampled` は `null` +
    `not-applicable` reason、Native `VmRSS`/`VmHWM` は lifecycle で正の整数。
  - WASI: guest linear memory pages は正の整数で capacity = pages×65536、
    lifecycle の guest 内 Native RSS field は `null` +
    `not-applicable` reason、host Wasmer peak RSS は wait4 JSON から正の整数。
- Wasmer wait4 RSS JSON の欠落・不正型・source に `wait4` がない場合、
  `timed_out` が false でない場合、0 cases、JSON parse 失敗はすべて非 zero。

## 5. T03 budget との照合

T03 の params cache budget は **count 4 entries / 16 MiB (16,777,216 B) の
serialized params body bytes** であり、RSS や PK/VK/decoded circuit/
live-handle `Arc`/一時 allocation の上限ではない。本計測では:

- 観測した params artifact 長: k=8 `16,516 B`、k=9 `32,900 B`、
  k=10 `65,668 B`、k=11 `131,204 B`、k=12 `262,276 B`、
  k=14 `1,048,708 B`。lifecycle の k=8..12 をすべて同時 cache しても
  serialized bytes は約 508 KiB で 16 MiB 未満だが、count cap 4 により
  5 個目の異なる k で LRU eviction が発生する。
- 実際の Native `VmHWM` 48,864 KiB（built-in）、555,056 KiB（external）や
  Wasmer RSS 194,408 KiB / 690,840 KiB、WASI linear memory 41.2 MB / 554.8 MB は
  上記 16 MiB serialized budget には含まれない。特に k=14 external は
  params artifact 1.05 MB の一方で linear memory 554.8 MB / host RSS 674.6 MiB
  を要しており、serialized cache cap は RSS 上限ではないことを実測が示す。
- handle 上限 64 に対し lifecycle は安全な 4 handle のみを同時保持し、OOM を
  誘発する高 k 並列 keygen は行っていない。

## 6. 限界・非主張

- Wasmer peak RSS は単一 process 全体の peak であり、per-circuit / per-run の
  memory attribution ではない。lifecycle の Wasmer per-step host RSS は取得して
  おらず、`null` ではなく「process 全体は T09a、step は guest linear memory と
  Native のみ」と scope を明記した。
- Native `/proc/self/status` の `VmRSS`/`VmHWM` は sample 時点の値であり、
  瞬間最大や allocator 内部状態ではない。release 後に OS RSS が減ることは
  必須でない（allocator reserve / glibc arena）。
- WASI linear memory は `memory.size` の離散 sampling による capacity であり、
  allocator 使用量・fragmentation・host RSS とは別指標。正確な最大値は保証
  しない（sampled peak）。grow-only のため release で縮まない。
- 内部 params cache stats は Nim 公開 API 非露出のため実測せず、eviction は
  文書化された policy に基づく exercise として記録した。値を捏造していない。
- Node/JS、Browser、ICP、mobile、MT/JIT の実行・性能検証は含まれない。
- 本計測はローカル単発の参考値であり、本番 SLO・独立監査・production approval
  ではない。`experimental / production-blocked` を維持する。

## 7. T19 after measurement への現行ポインタ（2026-12-16）

本ドキュメント §1–§6 は T09（基準 `efbaa2b`）の before 計測として履歴保持する。
T19 weighted resource admission 実装後の after lifecycle 計測は
[`zakura-resource-admission.md`](zakura-resource-admission.md) §5 に記録した。

- after（T19、Native/WASI 各 12 circuit + 22 lifecycle、68 records、exit 0）:
  Native process peak **49,044 KiB**、Wasmer process peak **191,108 KiB**、
  WASI sampled linear capacity **629 pages**（41,222,144 B）。lifecycle の Native
  VmRSS は 31,704→31,708/33,408 KiB、release 後は 628→629 pages の grow-only。
  既存 `docs/engineering/zakura-benchmark-122-expanded.*` と本 T09 記録は上書きしていない。
- **scope 差の明記:** before の built-in Native 48,864 KiB / Wasmer 194,408 KiB /
  628 pages は `efbaa2b` 時点、after の 49,044 KiB / 191,108 KiB / 629 pages は T19 実装後
  の別ビルド・単発計測である。差分は allocator/OS/Wasm build のばらつき範囲であり、
  budget が RSS を削減した証拠ではない。external の before 555,056 KiB は 3 profile 同一
  process、after の k=14 単発 test 564,456 KiB は k=14 単発 test binary で scope が異なる
  ため同一指標として比較しない（数値を捏造・補間しない）。
- T19 budget は `DEFAULT_RESOURCE_BUDGET_UNITS=1024` units（prepared prover 4x /
  verify-only 1x、transient params 1x、prove 2x / verify 1x、超過 status 28）であり、
  64 handles 上限・params cache 4 entries / 16 MiB serialized-body cap は別上限のまま。
  budget units は RSS/PK/VK/allocator の実メモリ上限ではなく、allocator abort / OS OOM /
  guest grow 失敗を捕捉する保証ではない。詳細と k=13 built-in / k=14 external 単発成功の
  記録は [`zakura-resource-admission.md`](zakura-resource-admission.md) を参照する。
