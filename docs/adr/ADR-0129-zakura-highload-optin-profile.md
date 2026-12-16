# ADR-0129: Zakura k=14 external 2 profile の重い opt-in 位置付けと最適化採否

- Status: Accepted（ローカル測定・評価完了、experimental / production-blocked 継続）
- Date: 2026-12-16
- Related: Issue #122 T18a–e、[ADR-0105](ADR-0105-zakura.md)、
  [ADR-0127](ADR-0127-zakura-pasta-migration.md)、
  [ADR-0128](ADR-0128-zakura-hardening-and-u128-conservation.md)、
  [zakura-profiling-optimization-122.md](../engineering/zakura-profiling-optimization-122.md)、
  [zakura-highload-profiling-122.jsonl](../engineering/zakura-highload-profiling-122.jsonl)
- 注: 本 ADR は ADR-0128 を変更しない。T20 が履歴・現行仕様との統合を行う。

## Context

`0x2_0002` two-path-u128 と `0x2_0003` two-path-u128-prf は、consumer-owned の
compile-time external circuit（`examples/zakura-external-circuit`）で、k=14 の
domain rows 16,384、2 本の depth-32 Poseidon Merkle path、u128 2-in/2-out
conservation、profile `0x2_0003` では追加で 2 回の keyed-sponge PRF を持つ。
既存 T08 正式計測（Native `RAYON_NUM_THREADS=1`、WASI serial、runs=20/warmup=2）では
warm prove p95 が Native 7,712.802 / 8,474.325 ms、WASI 38,013.503 / 41,091.479 ms で、
設計上の参考目標 5 s を Warm prove で超過した。5 s は合否条件ではなく、安全性・制約・
k を弱める理由にならない。

T18 では同一 statement / security target / k=14 / feature / toolchain で phase 分解、
回路コスト、orbits / worker control 比較、Native candidate の正式比較を実施した。
生データは [`zakura-highload-profiling-122.jsonl`](../engineering/zakura-highload-profiling-122.jsonl)
（83 records）、詳細は
[`zakura-profiling-optimization-122.md`](../engineering/zakura-profiling-optimization-122.md)。

## Decision

### 1. k=14 external 2 profile は「重い opt-in profile」として維持する

- 両 profile の既存 circuit ID / version / digest / statement / public schema /
  statement / `min_k=14` / `max_k=15` / VK・params pin / fixture は変更しない。
- 両 profile は既定の built-in 経路や軽量 profile の代替として宣伝せず、明示的に
  opt-in 選択された重い external profile と位置付ける。`experimental /
  production-blocked` を維持し、過去の benchmark 値は revision/date 付きの履歴で
  あり production SLO ではない。
- Native の現行既定（upstream multicore / rayon global pool、T17）は維持する。
  本 T18 の正式 Native candidate 比較では、runs=20/warmup=2 で prove p50/p95 が
  `0x2_0002` 1,396.341 / 1,848.713 ms、`0x2_0003` 1,555.843 / 1,783.714 ms となり、
  single-worker baseline（T08: 7,121.877 / 7,712.802、7,767.475 / 8,474.325 ms）から
  短縮した。ただしこれは既存の multicore 既定を測ったものであり、新規 parallel API /
  feature / 暗号変更の採用ではない。single-worker control は再現用 baseline として残す。
- WASI は serial build / Wasmer 実行のままであり、Native の改善値を WASI の改善と
  混同しない。WASI の 5 s 超過は現状の guest 実行オーバーヘッドと serial 実行に
  よる参考観測であり、WASI threads/JS を新設せず、性能のために制約・k を緩めない。

### 2. 5 s 超過・処理時間の実測理由（推測で埋めない）

T18a の Native single-worker phase 実測（fresh process、両 profile の params digest は
共通の `252d5beb...`）:

- params generation 5,918 / 6,377 ms、params artifact encode 3.438 / 4.055 ms、
  params validate cold decode 246.747 / 345.343 ms、load cold decode
  247.055 / 305.424 ms、cache hit は約 1.5–2.0 ms。
- prepared keygen は VK 4,240.498 / 5,411.929 ms + PK 2,597.482 / 3,335.452 ms
  （合計 6,837.98 / 8,747.381 ms）。process-cold `prepare_external` は
  13,064.065 / 14,921.073 ms。
- 単発 proof 6,563.884 / 7,181.834 ms、verify 137.237 / 134.743 ms、
  invalid rejection 126.464 / 122.920 ms、witness decode は 0.006 / 0.018 ms。
  witness assignment と upstream FFT/MSM/Poseidon の分離は公開 API/seam がないため
  `null` + 理由として記録し、推測値で埋めていない。
- 原因は実測可能な範囲では、k=14 の domain 16,384 rows、2 本の depth-32 Poseidon
  Merkle path（64 permutations）と u128 limb/range/carry、PRF profile の追加
  Poseidon PRF 2 回、さらに single-worker control では upstream multicore が
  実質 1 worker に制限されること、WASI では serial + Wasmer guest オーバーヘッドが
  加わることである。製品 ABI に計測 instrumentation を追加していない。

### 3. 最適化候補の採否

| 候補 | 評価・安全性・互換性 | 採否 |
|---|---|---|
| Native 既定 multicore (既存 upstream feature) | 同一 statement/k/feature/archive で formal candidate が大幅短縮。全 proof を verify / verifyPinned、tampered / wrong instance / wrong pin reject。verify-only closure gate も PASS。新規コードなし。 | **維持（既存既定の確認）**。single-worker は control として維持。 |
| `zakura-orbits-experimental` 既定化 | capability は k=11/12 armed、k=13/14 declined。T11 formal k=8 は改善なし、T18c smoke k=11–13 でも一貫した改善なし。opt-in のまま。 | **不採用（opt-in 維持）** |
| k を 14 から 12/13 へ下げる | CircuitCost max_rows 2,624 / 2,706、MockProver は k=12/13 で satisfied、k=11 は NotEnoughRowsAvailable。fit 上は k=12 が最小候補。しかし既存 profile は `min_k=14` 契約、VK/params/proof/fixture pin が k=14 に固定されており、既存 ID/鍵を無断変更すると旧 proof 互換・承認済み identity を壊す。k=12 の real proof / 独立 verify / negative / 新 fixture / closure は未実施。 | **本タスクでは不採用**。将来は新 revision/ID/digest/fixture 分離と正式比較を必要条件とする。 |
| 回路構造変更（Merkle cell 配置・chip reuse・equality/selector 整理・重複 assignment 削減・hash gadget reuse・range lookup 等） | 意味（range/carry、PRF/domain、path depth 32、public binding、zero knowledge）を保存するには再設計と制約-level 正負が必要。回路構造が変われば VK/PK/proof identity と app-owned circuit digest/fixture の更新が必要で、既存 proof 互換を壊す。T10 lookup は既に遅延・proof 増のため不採用。 | **本タスクでは不採用**。新 revision/ID の別作業とする。 |
| Udon / Bento | 既存 PoC 隔離を維持。単体フィールド/FFT/MSM/Pod layout の smoke であり E2E proof 速度向上ではない。 | **不採用（隔離維持）** |

### 4. 将来課題

1. k=12 の新 external circuit revision / 新 ID / 新 digest / 新 fixture を作る場合の
   適合性・negative test・real proof・独立 verify/pin・archive/verify-only closure の
   正式評価。既存 k=14 profile の proof/鍵/ID は変更しない。
2. Merkle path の chip/region 再利用や cell/equality/selector 整理を新 revision として
   実装する場合の制約-level 正負、意味保存、digest/fixture 分離、旧 proof 互換性の確認。
3. WASI serial のコスト要因分析と、Native multi-worker の memory admission との
   相互作用の継続評価（本 T18 では WASI 新規 phase probe は未実施。T08 WASI formal
   baseline を履歴として引用）。
4. k=14 external の RSS / guest pages は process scope の観測であり、per-proof の
   厳密保証・production SLO ではない。resource budget と RSS の区別を維持する。

## Consequences

- 既存 circuit ID 1–12、external `0x2_0002` / `0x2_0003` の ID/version/digest/k=14
  contract、fixture pin、old proof 互換性、公開 ABI/status は不変。
- 新しい Cargo feature / profile / product code 変更は行わず、profiling 専用 example と
  reproduction script / evidence docs のみを追加した。
- 5 s 参考目標は達成条件ではなく、Native default multicore では formal candidate が
  5 s 未満、WASI と single-worker control では超過する事実を revision 付き履歴として
  保持する。性能のために k・制約・セキュリティを弱めない。
