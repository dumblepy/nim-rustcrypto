# Zakura T18 高負荷回路 profiling / 最適化評価（#122）

Status: **ローカル計測・評価完了（2026-12-16）**。本ドキュメントは Issue #122
T18a–e（高負荷 external 2 profile の profiling、安全な最適化の比較・採否）の
一次記録である。本番 SLO・性能保証・独立監査・production approval ではない。
`experimental / production-blocked` を維持し、5 s warm p95 は参考目標であって
合否条件ではない。既存の benchmark/evidence JSONL・ADR-0128 は履歴として
変更していない。採否の正式決定は
[`ADR-0129-zakura-highload-optin-profile.md`](../adr/ADR-0129-zakura-highload-optin-profile.md)。

- 対象: Issue #122 T18a–e
- 基準 HEAD: `30c23ed3d85c3e6c33d94f682d031e6547e59e5d`（作業ツリーには
  T13–T17/T19 の並行変更を含む。本 T18 は既存変更・既存証跡を上書きしていない）
- 追加・変更ファイル（本 T18）:
  - [`examples/zakura-external-circuit/examples/profile_highload.rs`](../../examples/zakura-external-circuit/examples/profile_highload.rs)
    （profiling 専用 example。製品 ABI / 回路構造 / ID / digest を変更しない）
  - [`ci/bench_zakura_highload_profiling.sh`](../../ci/bench_zakura_highload_profiling.sh)
  - [`docs/engineering/zakura-highload-profiling-122.jsonl`](zakura-highload-profiling-122.jsonl)
    （83 records、SHA-256 `b840b0879a68d942f060cec2b256a6cdcf81108ff61726e0ce001f8cda0350d5`）
  - [`docs/adr/ADR-0129-zakura-highload-optin-profile.md`](../adr/ADR-0129-zakura-highload-optin-profile.md)
  - 本ドキュメント、branch rule の T18 進捗のみ
- 固定 toolchain（`ci/toolchain.env`）: Rust/Cargo `1.99.1`、Nim `2.2.12`、
  WASI SDK `35`、Wasmer `7.6.0`
- `rustcrypto-ffi/Cargo.lock` SHA-256:
  `ce5294a24ee26542237bd73cee6ed75d74b672d1e7bba29a43df2a19ddc6f672`
  （未変更。`rustcrypto-ffi/Cargo.toml` `9801c2ca...`、
  `examples/zakura-external-circuit/Cargo.toml` `a2e00526...` も未変更）
- external fixture manifest SHA-256:
  `ea776f2f73259c025e840513512fe0eed1d10b0e87de10c916a4d267a0feddf8`
- 参照 baseline（変更せず履歴として引用）:
  - `docs/engineering/zakura-benchmark-122-expanded.jsonl`
    （SHA-256 `b5bd7027fee2914d35f6d631f9da92ff1eaaca99127a419fc32956edaab6af5f`、
    T08 external Native/WASI runs=20/warmup=2）
  - `docs/engineering/zakura-native-execution-modes.jsonl`
    （SHA-256 `87db66af58156f21142cca0fea13f9703ff178627f5d59de34be79974699bd20`、T17）
  - `docs/engineering/zakura-optimization-evaluation.jsonl`
    （SHA-256 `1032a52f73ec210c618dea54e7864080e7a40b981f2c1de3a898e760f787b23e`、T11）
  - `docs/engineering/zakura-resource-admission.md`（T19、既定 budget 1024 units）
- 環境: Linux `7.0.0-42-generic` x86_64、AMD EPYC コンテナ、8 logical CPU、
  cgroup `cpu.max = max 100000`、`memory.max = max`、`cpuset = 0-7`。
  CPU pinning・周波数固定・他負荷隔離なし。peak RSS は wait4(2) `ru_maxrss`
  （Linux KiB）および `/proc/self/status` `VmHWM`。

## 再現コマンド

```sh
cd /application
bash -n ci/bench_zakura_highload_profiling.sh
bash ci/bench_zakura_highload_profiling.sh
# 出力: docs/engineering/zakura-highload-profiling-122.jsonl（83 records）
# 既定: formal runs=20/warmup=2、T18c matrix smoke runs=3/warmup=1、
# 各 subprocess は別 process / bounded timeout。既存 JSONL は上書きしない。
```

`bash ci/bench_zakura_highload_profiling.sh` は exit 0 で完走した
（records: `run_context` 1、`circuit_metadata` 2、`phase` 10、
`formal_candidate` 2、`t18c_zero_check_raw` 14、`t18c_matrix_raw` 54）。
raw JSONL は各 record に schema / circuit / k / digest / toolchain / commit /
Cargo.lock hash / target / feature と、subprocess の wall / wait4 peak RSS /
exit code / `RAYON_NUM_THREADS` を保持する。

## 1. T18a: 高負荷 2 profile の phase breakdown

対象は `0x2_0002` two-path-u128 と `0x2_0003` two-path-u128-prf、k=14。
同一 synthetic statement / security target（classical-128-bit target、
transparent Pasta IPA、experimental）/ feature `zakura` / toolchain で、Native
single-worker control（`RAYON_NUM_THREADS=1`）の fresh process を phase ごとに
分離して計測した。witness はメモリ上で生成し、ディスク・ログへ書いていない。
params artifact は一時ディレクトリへ生成し、終了時に削除した。

| phase（Native、`RAYON_NUM_THREADS=1`） | two-path-u128 | two-path-u128-prf | 備考 |
|---|---:|---:|---|
| process cold `prepare_external`（params miss + keygen + digests） | 13,064.065 ms | 14,921.073 ms | probe process 内。process wall 27,097.891 / 30,946.639 ms（warmup 1 + proof 1 含む） |
| params generation（`params_for(k=14)` fresh） | 5,918.304 ms | 6,377.100 ms | params digest 両者 `252d5beb...` |
| params cache hit（2 回目 `params_for`） | 0.001 ms | 0.001 ms | 同一 process、entry 1 / body 1,048,644 B |
| params artifact encode（`params_artifact`、params cache warm） | 3.438 ms | 4.055 ms | artifact 1,048,708 B。body write + header + hash 含む |
| params validate cold decode（`validate_params_artifact`） | 246.747 ms | 345.343 ms | 再実行も decode（validate は cache に insert しない）236.731 / 280.086 ms |
| params load cold decode（`load_params_artifact`） | 247.055 ms | 305.424 ms | canonical pin + `Params::read` + canonical 再 serialize + cache insert |
| params load cache hit | 1.964 ms | 1.915 ms | header/SHA/canonical pin 後の cache lookup（decode 省略） |
| params validate cache hit（load 後） | 1.485 ms | 1.516 ms | 同上 |
| keygen VK（upstream `keygen_vk`） | 4,240.498 ms | 5,411.929 ms | profiling example が public upstream API を直接呼ぶ。製品 ABI 不変 |
| keygen PK（upstream `keygen_pk`） | 2,597.482 ms | 3,335.452 ms | VK/PK 合計 6,837.980 / 8,747.381 ms |
| `prepare_external`（params cache hit、keygen + digests + admission） | 7,027.174 ms | 8,156.518 ms | keygen split と同じ process の後半 |
| witness decode（`ApprovedCircuit::from_witness`） | 0.006 ms | 0.018 ms | 注意: witness decode であり証人 assignment ではない |
| witness assignment | `null` | `null` | 公開 API/seam が `create_proof` 内の circuit synthesis/assignment を分離できない。推測しない |
| upstream FFT / MSM / Poseidon 区間 | `null` | `null` | pinned upstream 4.0.0 に区間計測/tracing seam がなく、製品 ABI に instrumentation を追加しない。推測しない |
| proof（1 warmup 後の単発、`prove_external`） | 6,563.884 ms | 7,181.834 ms | decode + assignment + FFT/MSM/Poseidon + transcript + envelope を含む |
| verify | 137.237 ms | 134.743 ms | 独立 expected instances |
| verifyPinned | 128.400 ms | 124.367 ms | VK digest pin |
| invalid rejection（tampered last byte） | 126.464 ms | 122.920 ms | 拒否成功。wrong instances / wrong pin も拒否 |
| proof bytes / public bytes / params artifact bytes | 7,232 / 164 / 1,048,708 | 7,744 / 228 / 1,048,708 | 既存 T08 と一致 |
| probe process peak RSS (wait4/KiB) | 514,292 | 549,232 | process-wide、per-proof attribution ではない |
| `prepared_zero_checks`（baseline feature） | false | false | orbits feature off の documented no-op |

- `witness_assignment_ms` / `upstream_fft_ms` / `upstream_msm_ms` /
  `upstream_poseidon_ms` は raw JSONL に `null` + 具体的理由を記録した。単体演算値や
  推測値で hole を埋めていない。
- T18a で追加した Native phase probe は上記のとおり。WASI の新規 phase probe は
  高負荷（WASI warm prove p95 38.014 / 41.091 s）のため再実行せず、既存 T08 WASI
  formal baseline（同一 source、runs=20/warmup=2）を履歴として引用する:
  prepare 69,209.028 / 41,550.031 ms、prove p50/p95 36,317.792 / 38,013.503 ms と
  39,372.652 / 41,091.479 ms、verify p50/p95 641.629 / 731.594 ms と
  663.023 / 739.765 ms、invalid p50/p95 648.933 / 761.645 ms と
  652.290 / 706.820 ms、sampled linear memory max 7,764 / 8,465 pages。
  WASI の区間内訳は未実施であり、Native の phase 値を WASI のものとして扱わない。

## 2. T18b: used rows / gate / constraints / minimum feasible k と候補評価

public `halo2_proofs::dev::{CircuitGates, CircuitCost, MockProver}` を profiling
example から呼び、製品 ABI を変更せずに計測した。

| 項目 | two-path-u128 | two-path-u128-prf |
|---|---:|---:|
| circuit id / version / k contract | `0x2_0002` / 1 / `14..=15` | `0x2_0003` / 1 / `14..=15` |
| domain rows (`2^k`, k=14) | 16,384 | 16,384 |
| CircuitGates total gates | 16 | 17 |
| custom constraint polynomials (`constraint_count`) | 41 | 42 |
| negations / additions / multiplications | 49 / 205 / 190 | 51 / 207 / 191 |
| CircuitCost max_rows / max_advice_rows | 2,624 / 2,624 | 2,706 / 2,706 |
| CircuitCost max_fixed_rows | 2,623 | 2,705 |
| advice / fixed / instance / total columns | 30 / 14 / 1 / 45 | 34 / 14 / 1 / 49 |
| max_deg / permutation_cols / point_sets / lookups | 6 / 33 / 7 / 0 | 6 / 37 / 7 / 0 |
| MockProver k=14 | satisfied (`ok`) | satisfied (`ok`) |
| MockProver k=13 / k=12 | satisfied / satisfied | satisfied / satisfied |
| MockProver k=11 | `NotEnoughRowsAvailable { current_k: 11 }` | 同左 |
| MockProver k=14 wrong instance（先頭 public 値 +1） | 2 constraint failures | 2 constraint failures |
| 観測した minimum feasible k | 12 | 12 |
| 既存 profile `min_k=14` の k=13 prepare | `InvalidParameter` | `InvalidParameter` |

- 実測では `max_rows` 2,624 / 2,706 で MockProver は k=12/13 でも成立し、k=11 は
  row 不足で失敗した。既存回路ソースのコメントは「more than 2^13 rows」としているが、
  実測 fit 境界は k=12 であり、コメントと実測の不整合は T20/別作業で整理する
  （本 T18 では回路ソース・既存 ID/statement/k を変更しない）。
- 既存 profile は `min_k=14` 契約、params/VK/PK digest、fixture pin、proof envelope の
  k=14 に固定されている。k を下げるには新 revision/ID/digest/fixture 分離が必要で、
  旧 proof 互換性を守れないため本タスクでは採否対象として実装しない。k=12 の real proof
  は未実施であり、MockProver fit のみを real proof 成功と主張しない。

### 最適化候補と意味保存の評価（本タスクでは回路変更を実装しない）

| 候補 | statement の意味・range/carry・PRF/domain・path depth・public binding・zero knowledge の保存 | 評価・採否 |
|---|---|---|
| Merkle path の cell 配置 / region 統合 / chip 再利用 | depth 32・左右順序・boolean 拘束・Poseidon `ConstantLength<2>` を維持可能。ただし cell/row 配置と assignment が変わり VK/PK/proof/digest が変わる。 | 新 revision/ID/fixture が必要。本タスクでは不採用（既存回路不変）。 |
| equality / selector 整理 | 意味保存は可能だが selector/gate layout と column 配置が変わり identity が変わる。制約-level 正負の再確認が必要。 | 同上。本タスクでは不採用。 |
| 重複 assignment 削減 | witness 値・公開値の意味は維持可能だが synth layout/identity が変わる。PRF の leaf context 等の binding を壊さない再検証が必要。 | 同上。本タスクでは不採用。 |
| hash gadget / chip reuse | arity/domain/capacity/round を固定した `P128Pow5T3` の再利用は意味を変えないが、呼び出し構造の変更で回路 identity と row profile が変わる。 | 同上。本タスクでは不採用。 |
| range lookup gadget（T10 の経験） | T10 で boolean decomposition に対する opt-in prototype は k=9 同一比較で prove 遅延・proof 1856 vs 1696 B となり不採用。既存 u128 limb/carry 仕様を変えない。 | 不採用（既存 boolean decomposition 維持）。 |
| k を 14→12/13 | fit は k=12 で成立。range/carry・PRF/domain・public binding・zero knowledge は概念的には維持可能だが、k は params/VK/PK/proof/fixture identity の一部であり既存契約変更。 | 本タスクでは不採用。新 revision/ID/digest/fixture の将来課題。 |
| path depth 短縮 / PRF 省略 / public binding 緩和 | statement の意味・セキュリティ・互換性を壊す。 | 不採用（安全性・制約を弱めない）。 |

## 3. T18c: k=11–14 orbits / worker control 比較

### 既存証跡

- T11 formal（Native、k=8、runs=20/warmup=2）: `zakura-orbits-experimental` は
  cubic / range-u64 k=8 で baseline に対する一貫した短縮なし。prepared zero-check は
  orbits で k<=12 armed、k>=13 declined。Udon/Bento は PoC 隔離で E2E 採用せず。
- T17 formal（Native、k=8、runs=20/warmup=2）: `RAYON_NUM_THREADS=1/2/4/default` の
  観測 threads 2/3/5/9、cubic prove p50 `59.216 / 43.148 / 23.832 / 25.500 ms`、
  range-u64 `56.834 / 40.676 / 23.263 / 24.352 ms`。WASI は serial build で worker
  control 対象外。

### T18c 追加実測（profiling smoke、`runs=3/warmup=1`。formal ではない）

`zakura_matrix_bench` を baseline `zakura` と `zakura-orbits-experimental` の別 binary、
別 process で実行し、raw JSONL に `t18c_matrix_raw` として 54 records を保持した
（cubic / range-u64、k=11/12/13、worker 1/2/4/default、orbits 1/default）。

- prepared zero-check capability probe（`t18c_zero_check_raw`、runs=1/warmup=1、
  k=11..14）:
  - baseline `zakura`: k=11/12/13/14 すべて `false`（feature off）。
  - orbits `zakura-orbits-experimental`: k=11 `true`、k=12 `true`、k=13 `false`、
    k=14 `false`（T11 の k<=12 arm / k>=13 decline と一致）。
- 代表値（ms、prove p50/p95、profiling smoke、別 process）:

| feature / threads | k=11 cubic | k=12 cubic | k=13 cubic | k=11 range | k=12 range | k=13 range |
|---|---:|---:|---:|---:|---:|---:|
| baseline 1t | 279.930 / 285.524 | 591.508 / 632.856 | 1074.187 / 1086.154 | 313.738 / 386.879 | 552.557 / 587.278 | 956.670 / 1037.454 |
| baseline default (8 workers) | 73.941 / 105.598 | 131.784 / 151.645 | 273.280 / 304.330 | 74.815 / 75.196 | 118.193 / 119.575 | 223.395 / 224.484 |
| orbits 1t | 289.506 / 293.563 | 562.510 / 608.137 | 1008.052 / 1041.313 | 234.770 / 243.627 | 479.601 / 480.000 | 892.133 / 979.887 |
| orbits default (8 workers) | 79.127 / 92.689 | 128.807 / 138.583 | 231.656 / 236.789 | 68.626 / 108.453 | 116.146 / 122.470 | 214.634 / 223.662 |

- 1t 条件では orbits が一部 circuit/k で小差の短縮を示したが、smoke 3 サンプルで
  交絡があり、k=12 の orbits armed でも一貫した利益ではない。T11 formal の不採用判断を
  覆す根拠にならないため、**orbits は opt-in のまま既定採用しない**。proof bytes は
  全 mode で同一（cubic k11/12/13 1632/1696/1760 B、range 1856/1920/1984 B）。
- worker control は k=11–13 でも threads 増加とともに短縮傾向を確認したが、
  本 T18c は runs=3 の profiling smoke であり、正式比較は T17 と本 T18d の
  Native default candidate を参照する。
- k=14 external の orbits on/off は、external example の Cargo feature が
  `rustcrypto-ffi` の `zakura` 固定（orbits forwarding なし）であり、かつ upstream
  capability が k>=13 で decline（k=14 false）のため E2E 適用対象外。新しい feature
  forwarding は追加していない。高負荷 k=14 の worker control は次節の formal
  candidate（T08 single-worker baseline と同一 statement/k/feature）で実測した。
- Udon/Bento は既存 PoC 隔離を維持し、単体演算値を E2E 改善としない（既定不採用）。

## 4. T18d: formal baseline / candidate 比較（runs=20、warmup=2）

- **formal baseline**: 既存 T08 external Native JSONL（`zakura-benchmark-122-expanded.jsonl`、
  runs=20/warmup=2、Native `RAYON_NUM_THREADS=1` single-worker control、commit
  `efbaa2b`）。本 T18 で再計測・上書きしていない。
- **formal candidate**: 本 T18 の Native default multicore（`RAYON_NUM_THREADS` unset、
  upstream multicore / rayon global pool、既存 archive と同じ feature `zakura`・同じ
  circuit/fixture・同じ Cargo.lock/toolchain）。別 process・別 profile で runs=20/warmup=2。
  `formal_candidate` 2 records。WASI candidate は設定変更がないため未実行（scope 明記）。
- 両者の circuit id/version/digest、params/VK/PK digest、proof/public/params bytes は一致。
  全 measured proof（20/20）を `verify` と `verifyPinned` の双方で検証し、tampered
  proof 20/20 reject、wrong instance reject、wrong VK pin reject を確認した。

| 項目（Native、ms は p50/p95、runs=20/warmup=2） | baseline `two-path-u128` (1 worker) | candidate `two-path-u128` (default) | baseline `two-path-u128-prf` (1 worker) | candidate `two-path-u128-prf` (default) |
|---|---:|---:|---:|---:|
| prepare_ms（scope） | 13,004.666 (process cold) | 2,985.255 (process cold) | 7,877.168 (params hit keygen) | 3,460.903 (process cold) |
| prove p50 / p95 | 7,121.877 / 7,712.802 | 1,396.341 / 1,848.713 | 7,767.475 / 8,474.325 | 1,555.843 / 1,783.714 |
| prove min / max | 6592.806 / 7863.374 | 1,264.784 / 1,882.720 | 7373.949 / 8675.341 | 1,460.467 / 1,831.045 |
| verify p50 / p95 | 130.186 / 149.315 | 38.703 / 53.159 | 134.733 / 168.907 | 37.816 / 47.184 |
| invalid verify p50 / p95 | 128.956 / 152.425 | 33.964 / 39.394 | 121.252 / 133.608 | 37.398 / 45.538 |
| proof bytes / public bytes / params artifact bytes | 7,232 / 164 / 1,048,708 | 7,232 / 164 / 1,048,708 | 7,744 / 228 / 1,048,708 | 7,744 / 228 / 1,048,708 |
| all proof verify / verifyPinned | true（T08） | true / true (20/20) | true（T08） | true / true (20/20) |
| tampered / wrong instance / wrong pin | reject | 20/20 / reject / reject | reject | 20/20 / reject / reject |
| process peak RSS (scope) | 555,056 KiB（3 profiles 同一 process） | 575,044 KiB（単一 profile process） | 同左 | 621,884 KiB（単一 profile process） |
| WASI sampled linear pages | 7,764（T08 Wasmer） | n/a（Native） | 8,465（T08 Wasmer） | n/a（Native） |
| observed max OS threads | 2（T17/T08 control） | 10（main + 8 worker + sampler） | 2 | 10（main + 8 worker + sampler） |
| target / feature / lock hash | native / `zakura` / `ce5294a2...` | native / `zakura` / `ce5294a2...` | 同 | 同 |
| circuit id / digest | `0x20002` / `7c7c...` | 同 | `0x20003` / `9e9e...` | 同 |

- candidate の `rayon_num_threads` は null（unset default）、`available_parallelism=8`、
  cgroup `cpu.max = max 100000`、`memory.max = max`、`cpuset = 0-7`、
  CPU affinity `0-7`。CPU/メモリの明示的 quota・pinning はない。
- candidate の peak RSS は単一 profile process、baseline の 555,056 KiB は 3 profiles
  を含む同一 process の値であり scope が異なる。RSS 削減の主張はせず、同一指標として
  差分を主張しない。WASI guest pages は Native に存在しないため `n/a`、WASI baseline
  の pages は T08 の履歴値である。
- candidate は既存 Native default multicore を測ったもので、新規 feature/profile/
  code 変更はない。verify-only / archive closure は製品コード・feature を変更していない
  ことに加え、本 T18 で固定環境
  `WASI_SDK_PATH=/tmp/opencode/wasi-sdk WASMER=/tmp/opencode/wasmer-extract/bin/wasmer
  bash ci/test_zakura_verifyonly.sh` を実行し exit 0（Native/WASI consumer 63 checks
  failed=0、Bare final link only、禁止 prover/PK/secret-RNG symbol 不在、core
  verify-only isolation 3 target PASS）を確認した。
- **採否**: Native default multicore は T17 の既存既定を維持し、重い opt-in profile では
  formal candidate が baseline single-worker より大幅に短縮したため、heavy profile の
  推奨実行構成は現行 default（multicore）とする。single-worker control は再現用に残す。
  orbits 既定化・k 契約変更・回路構造変更・Udon/Bento 採用は不採用。WASI は serial の
  まま。5 s 参考目標は Native default candidate では下回るが WASI / single-worker
  では超過し、SLO とは主張しない。

## 5. T18e: ADR 記録と非主張

- k=14 external 2 profile の重い opt-in 位置付け、5 s 超過の実測理由、上記採否、
  将来課題は [`ADR-0129-zakura-highload-optin-profile.md`](../adr/ADR-0129-zakura-highload-optin-profile.md)
  に記録した。ADR-0128 は T20 の統合担当のため変更していない。
- 過去 benchmark JSONL（`zakura-benchmark-122-expanded.jsonl` 等）は revision/date 付き
  履歴として保持し、production SLO と主張しない。既存 baseline は上書きしていない。
- 非主張・限界:
  - 単一コンテナ・単発 session、CPU pinning/周波数固定/他負荷隔離なし。値は変動する。
  - upstream FFT/MSM/Poseidon と witness assignment の分離、WASI 新規 phase probe、
    k=12 の real proof/新 revision closure は未実施。`null` + 理由で記録し推測しない。
  - RSS は process scope であり per-proof/per-key の厳密値ではない。T19 weighted budget
    は相対 admission 単位で RSS 保証ではない。
  - T18c matrix は profiling smoke（runs=3/warmup=1）であり formal 採用判断には T11/T17
    と本 T18d の formal 値を使った。
  - 独立監査・第三者 KAT・Browser/JS/ICP/mobile runtime・production approval は対象外。
    `experimental / production-blocked` を維持する。

## 6. 検証コマンドと結果

```sh
cd /application
bash -n ci/bench_zakura_highload_profiling.sh                    # exit 0
bash ci/bench_zakura_highload_profiling.sh                       # exit 0, 83 records
# profile_highload example build（script 内）                   # exit 0
WASI_SDK_PATH=/tmp/opencode/wasi-sdk \
WASMER=/tmp/opencode/wasmer-extract/bin/wasmer \
  bash ci/test_zakura_verifyonly.sh                              # exit 0
git diff --check                                                 # exit 0
```

実測値・件数・制限は raw JSONL `docs/engineering/zakura-highload-profiling-122.jsonl`
（83 records、SHA-256 `b840b0879a68d942f060cec2b256a6cdcf81108ff61726e0ce001f8cda0350d5`）、
`docs/engineering/zakura-benchmark-122-expanded.jsonl`（履歴 baseline）、
`docs/engineering/zakura-native-execution-modes.jsonl`（T17）、
`docs/engineering/zakura-optimization-evaluation.jsonl`（T11）に基づく。
