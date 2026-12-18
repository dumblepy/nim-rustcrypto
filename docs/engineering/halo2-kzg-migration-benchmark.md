# Halo2 KZG/BN254 → Pasta IPA / Plonky3 FRI migration Native/WASI benchmark（#121）

Status: **ローカルコンテナ計測証跡（2026-12-17、T07a/T07b baseline + T10 追補。正式 T12 committed clean checkout は commit `c98b6cb` で PASS、benchmark 未再実行）**。本レポートは実験的
`halo2-kzg-migration` profile の IPA 新 revision（multi v2、および互換確認の single v1）
と、同一共通 multi statement を持つ Plonky3 external AIR FRI `(10, 2)` revision 2 の
性能・サイズ・メモリ観測結果である。T10 追補（単発 prove / bounded allocation）の
before/after は §T10 追補に記録し、§1–§6 の T07 baseline 値は履歴として保持する。
受入 gate の代替、本番 SLO、独立監査、暗号学的安全性の証明ではない。
**experimental / unaudited / production-blocked** を維持する。

> **T12 provenance note（2026-12-17、最終）:** T10 の before/after 16 records は commit
> `f842131a4896d30fb245b27fb11009a17904e395` + dirty worktree（`dirty_path_count=30`）で
> 計測した性能証跡であり、clean commit の性能証明ではない。**正式 committed clean checkout
> 検証は commit `c98b6cbe95fb03f001ca570d99e1407b01b89d22` で PASS**（T12a–T12d / T12 完了、
> #121 最終ローカル受入完了、Gate A–D 最終ローカル完了。experimental / 未監査 /
> production-blocked を維持）。正式 T12 では benchmark は再実行しておらず、16 records の
> 性能値は引き続き上記 dirty-worktree 計測の参考値で、JSONL は変更しない。正式 T12 で PASS
> したのは correctness / closure 等の必須 gate であり、IPA Bare final **1,301,875 B** sha256
> `4c98dc1c828e11f538ab39a44b571ca2f8edc20ca8f43785edaae3a8688ab8d1`、FRI Bare final
> **1,921,975 B** sha256 `c4a3bec24a1936df190f5c8bd68ed5241410ce9a6fb56fb41dbd00d9cbcda3ff`
> （ともに link-only・未実行）、S3 の verify_report / policy / audit_summary 全 PASS（IPA
> archive 17,450,842 B `47de5a10...` / FRI app 3,901,316 B `7b5ade40...`・common 11,724,928 B
> `9bf322b7...`）、helper / local distribution 13 gates 全 exit 0、source/fixture 不変（baseline
> 1,288 files・FRI 9 paths）・lock 正常。詳細は
> [evidence §10](halo2-kzg-migration-evidence.md) と
> [ADR-0130 §8](../adr/ADR-0130-halo2-kzg-shplonk-abolition-pasta-fri-migration.md) を参照。
> §9 の候補 snapshot 検証値（IPA Bare 1,301,945 B / FRI Bare 1,922,114 B 等）は履歴であり、
> 正式値に置き換えない。候補 snapshot 検証 PASS と正式 clean checkout PASS の区別は解消済み。

> **履歴保全（2026-12-17）**: `halo2-kzg-migration-benchmark.jsonl` の先頭 4 records は
> **IPA v1 時点の履歴実測**（fixture revision `halo2-kzg-migration-pasta-ipa-fixtures-v1`、
> multi circuit `0x2_1002` version 1、multi proof 1,920 B、schema
> `halo2-kzg-migration-bench-v1`）であり、byte-for-byte で保持し削除・上書きしない
> （`git show HEAD:...` の先頭 4 行と `cmp` 済み）。T07 v2 baseline（IPA single v1 /
> IPA multi v2 / FRI rev2 × Native / WASI の 6 records、schema
> `halo2-kzg-migration-bench-v2`）も先頭 10 行の一部として byte-for-byte 保持する。
> T10 追補の 6 records は末尾に追記し、`benchmark_revision="t10-single-call-prove-v1"` /
> `measurement_phase="t10-post-single-call-prove"` で区別する。旧 v1 の数値は新 revision に
> 流用しない。

- 生データ（履歴 4 v1 + T07 v2 6 を保持 + T10 追補 v2 6 = **16 records**）:
  [`halo2-kzg-migration-benchmark.jsonl`](halo2-kzg-migration-benchmark.jsonl)
- IPA benchmark driver（schema v2 出力、`HALO2_KZG_BENCH_CASE=single|multi` で 1 process 1 profile）:
  [`examples/halo2-kzg-migration/nim/bench.nim`](../../examples/halo2-kzg-migration/nim/bench.nim)
- FRI benchmark driver（同じ計測境界・percentile・JSONL schema v2、既存 typed API 使用）:
  [`examples/plonky3-external-air/nim/halo2_kzg_migration_fri_bench.nim`](../../examples/plonky3-external-air/nim/halo2_kzg_migration_fri_bench.nim)
- 再現 script（fail-closed、実行可能）:
  [`ci/bench_halo2_kzg_migration.sh`](../../ci/bench_halo2_kzg_migration.sh)
- 既存 fixture 相互運用 gate（本 benchmark では代替しない）:
  [`ci/test_halo2_kzg_migration.sh`](../../ci/test_halo2_kzg_migration.sh) /
  [`ci/test_halo2_kzg_migration_fri.sh`](../../ci/test_halo2_kzg_migration_fri.sh)

## T10 追補：FRI prove 単発化・bounded allocation 後の再測定（2026-12-17）

**位置づけ**: §1–§6 は T07 baseline（2026-12-17 時点の IPA v2 / FRI rev2 実測）の履歴であり
上書きしない。本追補は T10b の generic adapter 変更（`Plonky3Backend.prove` が検証済み
`info.maxProofLen` を一度だけ確保し `providerProve` を 1 回だけ呼ぶ）後の同一条件再測定で
ある。生データは先頭 10 行（旧 v1 4 + T07 v2 6）を `cmp` で byte-for-byte 一致確認し、
末尾 6 行（T10 v2 新規）を追記した **16 records**。T10 新規 record は schema
`halo2-kzg-migration-bench-v2` のまま `benchmark_revision="t10-single-call-prove-v1"`、
`measurement_phase="t10-post-single-call-prove"`、`baseline_reference`、
`initial_buffer_capacity_*`、`prove_calls_per_invocation=1`、`invocation_count_evidence`
を追加し、validator が旧 10 行と新 6 行を区別・検証する。

### 実行・環境・記録

```sh
cd /application
WASI_SDK_PATH=/tmp/opencode/wasi-sdk \
WASMER=/tmp/opencode/wasmer-extract/bin/wasmer \
HALO2_KZG_BENCH_RUNS=20 \
HALO2_KZG_BENCH_WARMUP=2 \
  bash ci/bench_halo2_kzg_migration.sh
```

- 結果: full run **exit 0**（log `/tmp/opencode/t10/bench_full.log`）、`runs=20`、`warmup=2`、
  6 新規 T10 records を検証して追記。`HALO2_KZG_BENCH_RUNS=19` / `HALO2_KZG_BENCH_WARMUP=1`
  は **exit 1**（fail-closed 維持）。
- 計測日時（UTC）: `2026-12-17T07:34:07Z`
- Commit / dirty: `f842131a4896d30fb245b27fb11009a17904e395`、`dirty = true`、
  `dirty_path_count = 30`（T10 変更および同時作業ツリーの未コミット変更を含む意図的
  dirty 状態。clean commit の証跡とは主張しない）。
- Toolchain / host: §1 と同一（Nim 2.2.12、rustc/cargo 1.99.1、Wasmer 7.6.0、WASI SDK
  35.0+m、Linux 7.0.0-42-generic x86_64、AMD EPYC Processor (with IBPB)、cgroup
  `cpu.max = max 100000` / `memory.max = max`）。共有コンテナであり CPU pinning /
  周波数固定 / 他負荷隔離はない。
- Lock / fixture: Cargo.lock 3 種の SHA-256 は §1 と同一。IPA fixture manifest SHA-256
  `95fe6e0851076ec0c0ff809c4b9409bb407f4912564590823570022d71be5c51`、FRI fixture manifest
  SHA-256 `904fda45438770859002391a40f120f6846d8171b7fbaf43112661dfdbab8759`。
  FRI descriptor 334 B / digest pin `614a7cb760bfb3b5c5f579ed7057bf8ddea1864ab8945aaa38c8aadbc0d06eed`、
  source/layout/dependency/context digest は T07 baseline と同一で不変。
- 独立検証: 全 warmup + measured proof を独立構築 expected public [1,2,2,4] で
  `verify` / `verifyPinned` に合格、tampered proof 20/20 拒否 + pinned tamper 拒否。
  proof 長は hiding randomness で変動（min/max 記録、固定値に丸めない）。
  `warm_p95_over_5s_count = 0`（5 s は設計参考値であり SLO / 保証ではない）。

### FRI AIR `(10,2)` rev2 before/after（ms、p50/p95、Native/WASI 同一条件）

| target | 指標 | T07 baseline（先頭 10 行に保持） | T10 後（末尾 6 行） | 同条件比 |
|---|---|---:|---:|---:|
| Native | prove p50 | 10,329.503 | **1,501.219** | 約 6.88x |
| Native | prove p95 | 11,713.828 | **1,835.291** | 約 6.38x |
| Native | verify p50/p95 | 14.036 / 16.661 | 14.702 / 16.339 | 参考（不変境界） |
| Native | verifyPinned p50/p95 | 13.854 / 17.442 | 14.270 / 15.703 | 参考（不変境界） |
| Native | invalid verify p50/p95 | 0.276 / 0.329 | 0.296 / 0.343 | 参考（不変境界） |
| Native | prove min/max | 9,327.677 / 12,144.974 | 1,027.861 / 2,194.791 | — |
| Native | setup cold / warm mean | 0.013 / 0.004 | 0.008 / 0.006 | — |
| Native | proof B (min–max) | 161,395–173,779 | 162,515–171,219 | 乱数差 |
| Native | peak RSS KiB (wait4) | 26,276 | 27,192 | +916 KiB |
| WASI | prove p50 | 15,879.491 | **2,079.302** | 約 7.64x |
| WASI | prove p95 | 18,959.847 | **3,001.274** | 約 6.32x |
| WASI | verify p50/p95 | 18.794 / 22.044 | 18.817 / 20.731 | 参考（不変境界） |
| WASI | verifyPinned p50/p95 | 18.883 / 22.180 | 19.210 / 21.662 | 参考（不変境界） |
| WASI | invalid verify p50/p95 | 0.272 / 0.361 | 0.280 / 0.363 | 参考（不変境界） |
| WASI | prove min/max | 13,095.760 / 20,439.055 | 1,570.047 / 3,288.012 | — |
| WASI | setup cold / warm mean | 0.009 / 0.004 | 0.013 / 0.006 | — |
| WASI | proof B (min–max) | 163,539–171,539 | 161,779–171,667 | 乱数差 |
| WASI | host peak RSS KiB (wait4) | 275,424 | 275,772 | +348 KiB |
| WASI | linear memory max sampled | 331 pages = 21,692,416 B | 344 pages = 22,544,384 B | +851,968 B（sampled capacity） |

- 性能比は同一 statement / security target / parameters / toolchain / 計測境界 / cold-warm
  定義の実測から算出した参考値であり、7 倍を保証値としない（共有コンテナ・単発 session）。
- **warm p95 5 s 設計参考値**: T07 baseline は Native / WASI とも超過（`warm_p95_over_5s=true`）
  だったが、T10 後は両 target とも下回り `warm_p95_over_5s=false`（参考値であり blocker /
  保証ではない）。

### T10 後 capacity / invocation / memory 開示

- 実装変更は generic adapter のみ: 検証済み `info.maxProofLen` を一度だけ確保し
  `providerProve` を 1 回呼ぶ。status `OK` は `written != 0 && written <= capacity` を検証し
  論理長 `int(written)` の proof を返す（padding なし）。宣言 cap で
  `OUTPUT_TOO_SHORT` は再試行・部分返却なしで既存 `ValueError`、その他 status は既存
  `raiseRustCryptoStatus`。C ABI / Rust prove / descriptor / security parameter / entropy /
  blinding / pin / wire format は不変。
- T10 新規 FRI record: `provider_max_proof_len_bytes = 1048576`、
  `initial_buffer_capacity_bytes = 1048576`、`prove_calls_per_invocation = 1`、
  `initial_buffer_capacity_rule = validated provider maxProofLen allocated once ... no grow retry`。
  旧 T07 は 4096 B から倍々 grow し ~165 KiB proof あたり 7 回の full proving が走っていた。
- **メモリ増加の明示**: 新しい初期出力 buffer は最大 1 MiB（1,048,576 B、global cap 以下）で、
  ~165 KiB proof fit 時の旧 256 KiB と比べ最大 +786,432 B の一時 allocation 増。
  実測でも Native peak RSS +916 KiB、WASI host RSS +348 KiB、WASI sampled linear memory
  +851,968 B（344 vs 331 pages）。これは bounded（<= 1 MiB）であり隠さず記録する。
  constraints / blinding / security は弱めていない。
- **invocation count の根拠**: synthetic provider suite
  `tests/algorithm/test_plonky3_app_provider.nim` の `plonky3_app_provider.010`–`017`
  （Native / WASI 共通 17 cases、`ScriptedProveProvider` の test-only call counter /
  requested capacity / written / status）が 165 KiB proof で call count=1、初期 capacity=
  validated maxProofLen、exact-cap、OUTPUT_TOO_SHORT 再試行なし、malformed written fail-closed、
  invalid metadata/input で provider call=0 を検証する。製品 FFI へ telemetry / fault hook は
  追加していない。
- IPA は T10 の影響を受けず、比較対照として同一 script で 6 records を再測定した
  （Native single 62.847/71.029、multi 232.404/270.916、WASI single 287.011/320.046、
  multi 1,221.165/1,334.192 ms、boundary 不変）。T10 後成果物サイズ: FRI wasm 5,360,076 B、
  Native binary 7,922,520 B、Native app/common archive 9,950,140 / 27,019,184 B、
  WASI app/common archive 6,651,828 / 13,379,786 B。IPA wasm 5,074,769 B、Native binary
  24,077,720 B、Native archive 68,161,290 B、WASI archive 23,230,644 B。
- 本追補はローカル計測証跡のみであり、`experimental / unaudited / production-blocked`、
  外部監査・本番承認・公開 release の非主張を変更しない。T11 は実装・検証完了、T12 は
  候補 snapshot 検証（履歴、evidence §9）に続き commit `c98b6cb` の正式 committed clean
  checkout 検証が **PASS** した（T12a–T12d / T12 完了、#121 最終ローカル受入完了、Gate A–D
  最終ローカル完了。T12 正式検証でも benchmark は未再実行で、性能値は引き続き dirty-worktree
  参考値）。正式 T12 の key values（IPA/FRI Bare final、S3 hashes/audit、helper 13 gates、
  source integrity/lock）と証跡は [evidence §10](halo2-kzg-migration-evidence.md)、
  [ADR-0130 §8](../adr/ADR-0130-halo2-kzg-shplonk-abolition-pasta-fri-migration.md) を
  参照する。

## 1. 実行コマンド・結果・環境（2026-12-17）

```sh
cd /application
bash -n ci/bench_halo2_kzg_migration.sh
WASI_SDK_PATH=/tmp/opencode/wasi-sdk \
WASMER=/tmp/opencode/wasmer-extract/bin/wasmer \
HALO2_KZG_BENCH_RUNS=20 \
HALO2_KZG_BENCH_WARMUP=2 \
  bash ci/bench_halo2_kzg_migration.sh
```

- 結果: full run **exit 0**（`/tmp/opencode/bench-full.log`）、`runs = 20`、`warmup = 2`、
  新規 6 records を検証して書き出し。全 warmup + measured proof を独立構築した expected
  public で `verify` / `verifyPinned` 検証し、改ざん proof は全 20/20 + pinned で拒否。
- Fail-closed 境界確認: `HALO2_KZG_BENCH_RUNS=19` → exit 1（最小 20 拒否）、
  `HALO2_KZG_BENCH_WARMUP=1` → exit 1（最小 2 拒否）。
- Record 件数: 実行前 4（v1 履歴）→ 実行後 **10**（v1 履歴 4 を byte-for-byte 保持 + v2 新規 6）。
- 計測日時（UTC）: `2026-12-17T02:45:12Z`
- Commit / dirty: `2b7bdb8fd91edc1b82c7deabfe0952dc218fe6ff`、`dirty = true`、
  `dirty_path_count = 90`（作業ツリーは未コミット変更を含む意図的 dirty 状態。
  clean commit の証跡とは主張しない）。
- Cargo.lock SHA-256:
  - `rustcrypto-ffi/Cargo.lock`: `ce5294a24ee26542237bd73cee6ed75d74b672d1e7bba29a43df2a19ddc6f672`
  - `examples/halo2-kzg-migration/Cargo.lock`: `ee11432b058040a602d2e152c4759ab63b436356f808eccf2f7c2eddf15368eb`
  - `examples/plonky3-external-air/Cargo.lock`: `340acda92684921067aa055efe634c78a3e3c83a6883fa4c22c140f5f7354ff1`
- Fixture manifest:
  - IPA: revision `halo2-kzg-migration-pasta-ipa-fixtures-v2`、manifest SHA-256
    `95fe6e0851076ec0c0ff809c4b9409bb407f4912564590823570022d71be5c51`
    （single v1 + multi v2）
  - FRI: revision `halo2-kzg-migration-fri-fixtures-v1`、current_air_revision `2`、
    fixture set `fri/v2`、manifest SHA-256
    `b658aaf9a10b296441492015731b0859f1d850bcefecd9e9eab06f284be485a7`
- Host: Linux `7.0.0-42-generic` x86_64 container、CPU `AMD EPYC Processor (with IBPB)`、
  8 logical CPUs。cgroup `cpu.max = max 100000`、`memory.max = max`。
  `/proc/meminfo` の `MemTotal = 24,604,100 KiB`、計測時 `MemAvailable = 4,944,572 KiB`。
  共有コンテナであり CPU pinning / 周波数固定 / 他負荷隔離はない。
- Toolchain:
  - Nim `Nim Compiler Version 2.2.12 [Linux: amd64]`
  - Rust `rustc 1.99.1 (58cf8f9c3 2026-10-13)` / `cargo 1.99.1 (5f94df478 2026-08-27)`
  - host triple `x86_64-unknown-linux-gnu`
  - Wasmer `wasmer 7.6.0`
  - WASI SDK `35.0+m`（LLVM/clang `23.1.6-wasi-sdk`）
- Threads / process isolation: Native は `RAYON_NUM_THREADS=1` の single-worker control、
  WASI は `--threads:off` の serial wasm32-wasip1。**profile ごとに別の fresh process**
  （Native 3 process + Wasmer 3 process）を隔離実行し、各 record の peak RSS はその
  単一 profile process のもの。旧 v1 は single/multi を 1 process で連続実行していたため、
  新 v2 の cold prepare 定義は全 profile で「その process 最初の fresh-handle prepare
  （params miss + deterministic keygen）」に統一している（旧履歴の定義・値は変更しない）。

## 2. Schema v2 と revision / 実装の区別

- 新規 record: schema `halo2-kzg-migration-bench-v2`、record type
  `halo2-kzg-migration-profile`。runs >= 20 / warmup >= 2 を script と Nim の双方で
  fail-closed 強制（環境変数 override も >= 20 / >= 2）。
- 実装区別: `implementation = halo2-kzg-migration-pasta-ipa`（`scheme=zakura-vesta-ipa`,
  `curve_field=vesta-fp/pasta-fp`）と
  `implementation = plonky3-external-air-fri`（`scheme=plonky3-hiding-fri-goldilocks`,
  `curve_field=goldilocks64/320-bit-challenge`）。
- revision / statement 区別: IPA は `circuit_id` / `circuit_version` / `circuit_digest` /
  `fixture_revision`、FRI は `air_id=10` / `air_revision=2` / `application_profile_id=0x50330003`
  / `application_profile_revision=1` / `descriptor_digest` / `fixture_revision` / `fixture_set`。
  `comparison_group = common-multi-v2` と `comparison_role` で IPA multi v2 と FRI rev2 が
  同一共通 statement 比較であることを明示し、single は `single-v1` / `ipa_single_v1_unchanged`。
- 計測境界: 両実装とも typed consumer Nim API を同一 release flags、同一 nearest-rank
  percentile（`rank = ceil(pct * n / 100)`）、同一 wait4(2) helper、同一 JSONL schema で測る。
  IPA は `Halo2KzgSingle`/`Halo2KzgMulti` の prepare/prove/verify/verifyPinned、FRI は
  `Halo2KzgMigrationFri` の inspect/prove/verify/verifyPinned。
  - IPA `prove` は nil output で proof 長を問い合わせてから 1 回の proving call。
  - FRI `prove` は既存 `Plonky3Backend.prove` が 4096 B から buffer を倍々に grow し、
    C ABI prove entry が `OUTPUT_TOO_SHORT` でも full proof を再計算するため、~165 KiB の
    proof で **~7 回分の full proving が実行される**（この benchmark では既存 API を変更しない）。
    この差は `prove_boundary_note` に毎 record 記録し、比較時の重要な限界とする。
- Independent expected public: 全 warmup + measured proof を、proof 埋め込み metadata ではなく
  独立構築した expected public で検証する。
  - IPA: 固定 statement から `encodeInstances` で独立に構築した public instances
    （single `[42]`、multi `[1,2,2,4]`）を checked-in fixture pin と比較一致させて使用。
  - FRI: 固定 4 fields `[1,2,2,4]` から `expectedPublicValues` で独立構築し、
    checked-in public fixture と一致させて使用。
  - synthetic witness（IPA `x=42` / `s=1`、FRI 16 B `advice0_start=1, advice1_start=2`）は
    メモリ上のみで構築し、ディスク・ログ・JSONL に出力しない。
- proof size: IPA は固定長（single 1,280 B / multi 3,008 B、`proof_bytes_min=max=proof_bytes`）。
  FRI は hiding randomness により fresh proof 長が変動するため、`proof_bytes` は観測最大値
  （`proof_bytes_max`）、`proof_bytes_min` / `proof_bytes_max` と `proof_bytes_variable=true`
  を記録（0 や固定値に丸めない）。

## 3. 新 revision 結果（ms、p50/p95、runs=20 / warmup=2）

### Native（Linux x86_64、`RAYON_NUM_THREADS=1`、1 profile 1 process）

| implementation / circuit | rev | rows | setup/prepare cold | warm mean (min/max) | prove p50/p95 | verify p50/p95 | verifyPinned p50/p95 | invalid verify p50/p95 | proof B | public B | params B |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| IPA `single` | 1 | 1 | prepare 95.573 | 10.877 (10.584 / 11.170) | 59.288 / 71.139 | 4.232 / 5.948 | 4.441 / 5.345 | 4.345 / 4.793 | 1,280 | 68 | 16,516 |
| IPA `multi` (v2 common) | 2 | 256 | prepare 383.035 | 61.871 (54.716 / 69.026) | 233.580 / 265.494 | 12.544 / 21.817 | 12.673 / 17.026 | 11.080 / 12.937 | 3,008 | 168 | 65,668 |
| FRI `fri` (rev2 common) | 2 | 256 | setup 0.013 | 0.004 (0.002 / 0.006) | 10,329.503 / 11,713.828 | 14.036 / 16.661 | 13.854 / 17.442 | 0.276 / 0.329 | 161,395–173,779 (max 173,779) | 94 | null |

- Native peak RSS（各単一 profile process、wait4(2) Linux KiB）:
  IPA single `12,808`、IPA multi `18,212`、FRI `26,276`。Native linear memory は `null`
  （Native host process に Wasm linear memory なし）。
- IPA prepare は cold first prepare（params miss + deterministic keygen）、warm は同一 process の
  追加 fresh handle 2 回（params hit + deterministic keygen）。FRI は SRS/keygen/prepare が
  存在しないため `setup` = cold descriptor inspect + pin/schema/limit validation、warm は
  同 process で inspect 2 回。`prepare_ms` / `keygen_ms` は `null` + 理由。

### Wasmer/WASI（wasm32-wasip1、serial、1 profile 1 process）

| implementation / circuit | rev | rows | setup/prepare cold | warm mean (min/max) | prove p50/p95 | verify p50/p95 | verifyPinned p50/p95 | invalid verify p50/p95 | proof B | public B | params B | linear pages max sampled |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| IPA `single` | 1 | 1 | prepare 375.671 | 44.421 (44.420 / 44.421) | 279.568 / 294.077 | 22.842 / 26.727 | 22.894 / 28.078 | 23.012 / 28.647 | 1,280 | 68 | 16,516 | 50 (3,276,800 B) |
| IPA `multi` (v2 common) | 2 | 256 | prepare 1,839.244 | 284.442 (275.420 / 293.464) | 1,179.405 / 1,460.031 | 62.360 / 81.923 | 65.483 / 77.448 | 58.333 / 62.370 | 3,008 | 168 | 65,668 | 123 (8,060,928 B) |
| FRI `fri` (rev2 common) | 2 | 256 | setup 0.009 | 0.004 (0.004 / 0.004) | 15,879.491 / 18,959.847 | 18.794 / 22.044 | 18.883 / 22.180 | 0.272 / 0.361 | 163,539–171,539 (max 171,539) | 94 | null | 331 (21,692,416 B) |

- Wasmer host process peak RSS（各単一 profile process、wait4(2) Linux KiB）:
  IPA single `157,256`、IPA multi `161,424`、FRI `275,424`。
- WASI guest linear memory sampled max: single `50 pages = 3,276,800 B`、
  multi `123 pages = 8,060,928 B`、FRI `331 pages = 21,692,416 B`
  （benchmark-only `__builtin_wasm_memory_size(0)` 離散サンプリングの capacity。
  allocator 使用量・瞬間的最大値・host RSS ではない。grow-only。）
- FRI の改ざん proof 拒否は全 20/20 で `false`（例外 0）。IPA も全 20/20 で `false`。
  pinned tampered 拒否も各 profile で確認。double release 拒否は IPA で確認、FRI は
  stateless で handle/release lifecycle が存在しないため `null` + 理由。

### 成果物サイズ（新規ビルド、bytes）

| artifact | bytes |
|---|---:|
| IPA benchmark WASI wasm (`bench_ipa.wasm`) | `5,074,769` |
| IPA benchmark Native binary | `24,077,720` |
| IPA Native consumer staticlib `libhalo2_kzg_migration.a` | `68,161,290` |
| IPA wasm32-wasip1 consumer staticlib `libhalo2_kzg_migration.a` | `23,230,644` |
| FRI benchmark WASI wasm (`bench_fri.wasm`) | `5,359,634` |
| FRI benchmark Native binary | `7,922,104` |
| FRI Native `librust_crypto_ffi_plonky3_app.a` | `9,950,140` |
| FRI Native `librust_crypto_ffi_common.a` | `27,019,184` |
| FRI wasm32-wasip1 `librust_crypto_ffi_plonky3_app.a` | `6,651,828` |
| FRI wasm32-wasip1 `librust_crypto_ffi_common.a` | `13,379,786` |

Bare Wasm（wasm32-unknown-unknown）は T06 の build-only 証跡で扱い、本 benchmark は
実行もサイズ計測も行わない（Bare runtime PASS とは主張しない）。

## 4. IPA multi v2 と FRI rev2 の同一共通 statement 比較（参考）

共通 relation: 256 logical rows、public `[a0,a1,b0,b1] = [1,2,2,4]`（fixture `s=1`）、
全行 `b=2a`、`a[r+1]=a[r]+1`（r=0..254、終端 wrap なし）、全行 `a` は 16-bit unsigned
（16 boolean bits + recomposition、lookup 不使用。`b` 最大 131,070 であり 16-bit と誤記しない）。

- Native prove p50/p95: IPA multi v2 `233.580 / 265.494 ms` に対し FRI rev2
  `10,329.503 / 11,713.828 ms`（p50 約 44 倍）。verify は IPA `12.544 / 21.817 ms`、
  FRI `14.036 / 16.661 ms` で同程度。proof size は IPA 3,008 B に対し FRI
  161,395–173,779 B（約 54 倍）。public は IPA 168 B（2 columns × 2）、FRI 94 B（4 flattened fields）。
- WASI prove p50/p95: IPA multi v2 `1,179.405 / 1,460.031 ms` に対し FRI rev2
  `15,879.491 / 18,959.847 ms`（p50 約 13.5 倍）。verify は IPA `62.360 / 81.923 ms`、
  FRI `18.794 / 22.044 ms`（FRI の方が軽い）。WASI linear memory capacity は
  IPA 8,060,928 B に対し FRI 21,692,416 B（約 2.7 倍）。
- 両者は暗号方式・field・proof system・soundness/ZK parameter が異なるため、数値は
  同一 statement/同一環境/同一計測境界での**参考比較**であり、優劣や SLO の主張ではない。
- Security target / model:
  - IPA: transparent Pasta IPA（Pasta/Vesta Fp）、古典 128-bit target、trusted setup/SRS なし、
    not post-quantum、experimental/unaudited。
  - FRI: transparent HidingFRI over Goldilocks64、challenge field は degree-5 binomial
    extension（320-bit）、Poseidon2 width 12 / rate 8 / capacity 4、
    `log_blowup=5`（32x）、`num_queries=48`、`log_final_poly_len=0`、`max_log_arity=1`、
    `batch_proof_of_work_bits=16`、`query_proof_of_work_bits=16`、
    `ood_proof_of_work_bits=16`、`commit_proof_of_work_bits=0`、
    `hiding_random_codewords=5`、`hiding_salt_elems=4`、`mmcs_cap_height=0`。
    application security floor 127 bits、proven security report 127 bits
    （Rust test 実測）、classical 128-bit target は**目標であり検証済み保証ではない**。
    `full_zk=true`（HidingFRI / hiding MMCS）を維持し、制約・blinding・security parameter は
    性能計測のために弱めていない。
- **warm p95 >= 5 s の記録**: FRI rev2 は Native prove p95 `11,713.828 ms`、WASI prove p95
  `18,959.847 ms` で 5 s 設計参考値を超過した（`warm_p95_over_5s_count = 2`）。原因は
  主に上記 typed consumer 境界の buffer doubling による繰り返し full proving（~7 回分）と、
  Native single-thread / WASI serial 実行である。ADR-0130 / evidence への follow-up 記録が
  必要（本 T07 では API/制約/blinding/security を変更しない）。5 s は SLO ではないが、
  原因と数値は隠さず記録する。

## 5. Null metrics と理由（0 と混同しない）

| metric | 対象 | 値 | 理由 |
|---|---|---|---|
| `params_artifact_bytes` / `params_digest` | FRI | `null` | transparent HidingFRI に SRS/params artifact なし（static descriptor のみ） |
| `vk_digest` / `vk_artifact_bytes` | FRI | `null` | transparent FRI に VK artifact なし（descriptor + fixed profile から verifier 構成） |
| `pk_digest` / `pk_artifact_bytes` | FRI | `null` | transparent FRI に PK/SRS artifact なし（prover は OS entropy 使用） |
| `srs_artifact_bytes` | FRI / IPA | `null` | 両方とも transparent で trusted setup/SRS なし |
| `prepare_ms` / `prepare_warm_*` | FRI | `null` | stateless で SRS/keygen/prepared handle なし（descriptor inspect は `setup_ms`） |
| `keygen_ms` | IPA / FRI | `null` | IPA は `prepare_ms` に params 初期化 + keygen を包含し分離 API なし。FRI は keygen なし |
| `setup_ms` | IPA | `null` | IPA の setup は `prepare_ms` に包含され分離境界なし |
| `vk_artifact_bytes` / `pk_artifact_bytes` | IPA | `null` | upstream `zakura-halo2-proofs` 4.0.0 に canonical VK/PK wire format なし（process-local handle） |
| `double_release_rejected` | FRI | `null` | stateless FRI に prepared handle / release lifecycle なし |
| `instance_columns` | FRI | `null` | FRI descriptor は 4 flattened fields の public schema（logical 2×2 を固定順序で flatten） |
| `k` / `circuit_id` / `circuit_version` / `circuit_digest` | FRI | `null` | AIR identity は `air_id=10` / `air_revision=2` / descriptor digest。`committed_degree_bits=9`（domain 512）を別記録 |
| `linear_memory_pages_max_sampled` / capacity | Native | `null` | Native host process に Wasm linear memory なし |
| descriptor fields | IPA | `null` | IPA は circuit_digest + VK/params digest で識別、Plonky3 descriptor manifest なし |

各 `null` には JSONL の `*_unavailable_reason` / `descriptor_fields_note` 等で理由を記録する。

## 6. Pins・security metadata（JSONL 記録要点）

- IPA single v1: circuit `0x2_1001` version 1、k=8、domain 256、circuit digest `a1…a1`、
  VK `aed476d7…`、params `d8f7f29d…`、PK digest `ac35de91…`、params artifact 16,516 B。
- IPA multi v2: circuit `0x2_1002` version 2、k=10、domain 1,024、256 logical rows、
  circuit digest `9972b56b2a9939f1b8847483a682450a03b50badd63c8d4f10fe2b01dbca8eb2`、
  VK `1f55b797f9fcfcd7ec07c28aae18f1c3801f896ed9f3e7bd3f16171e85c9f3d7`、
  params `a7615f171200a78c26b00f33b7a0a1e44ae9261d83dcaeb50c7d24749daaf64d`、
  PK digest `76d6ef61b6e24c761ace3819764c0b69e622ecfa9fcd90b0e3b619dde29d5662`、
  params artifact 65,668 B（式 `64 + 4 + (((1 << k) * 2) + 2) * 32` と一致）。
- FRI `(10,2)` rev2:
  - descriptor digest `614a7cb760bfb3b5c5f579ed7057bf8ddea1864ab8945aaa38c8aadbc0d06eed`
    （334 B、checked-in `fri/v2/fixture.descriptor` と link 時 inspect が一致）
  - source digest `ff76bb01d4393bf39e7542850447d0688b758cc2ebfa5ba20c13d0716ac22f2f`
  - layout digest hex `70332d68616c6f322d6b7a672d6d69672d6c61796f75742d76322d3030303031`
  - dependency digest `bbccb8e0c812486ba98dcc2650e2f701523e4aa91f870c08db422790e711e733`
  - context digest hex `7275737463727970746f2d70332d68616c6f322d6b7a672d6d69672d76322d30`
  - shape/limits: rows 256、committed_degree_bits 9、trace_width 21、
    max_constraint_degree 2、constraint_count_bound 64、quotient_chunks 4、
    next_row_columns `[0,3,4]`、witness_bytes 16、public_field_count 4、
    public_bytes 94、max_proof_bytes 262,144、max_decode_alloc_bytes 2,097,152。
  - public schema `instance0_value0,instance0_value1,instance1_value0,instance1_value1`、
    witness schema `advice0_start,advice1_start`。
  - descriptor の shape/limits/schema/digest は Rust descriptor manifest と script の
    独立検査（byte offset、fixture sha256、public values `[1,2,2,4]`、proof envelope）で検証。
- 共通 metadata: toolchain、host OS/kernel/arch/CPU、cgroup CPU/mem limit、RAM、
  Native/WASI target triple、Cargo.lock 3 種 hash、commit + dirty 状態、fixture manifest hash、
  thread counts、`runs>=20, warmup>=2`、timeout、security target/model/full_zk を各 record に付与。

## 7. 検証結果・限界・非主張

- Script fail-closed 検証 PASS: toolchain pin（Nim 2.2.12 / Rust 1.99.1 / Wasmer 7.6.0 /
  WASI SDK 35）、IPA/FRI fixture manifest の revision/bytes/sha256/digest/descriptor offset/
  public values/proof envelope、IPA staticlib 2 target build、FRI prover bundle 2 target build、
  manifest resolver target selection と `--whole-archive` 不在、WASI imports の
  `wasi_snapshot_preview1` 限定と `undefined_weak:` 不在、isolated helper の hard timeout /
  exit 0 / wait4 RSS、6 process の schema v2 / 型 / runs / warmup / pins / sizes / statement /
  rows / parity / zero-case 拒否 / tamper 拒否 / linear memory を検査。
- Native/WASI で implementation/scheme、revision/identity、descriptor/circuit/VK/params pin、
  fixture revision/set、statement、rows、witness/public bytes、security metadata、
  prepare/setup scope、invalid rejection flags/counts、artifact metadata の一致を検査
  （FRI proof 長は hiding randomness のため一致を要求せず範囲妥当性のみ）。
- 生成 proof は各 target 内で独立 expected public に対し全件検証。Native↔WASI 相互検証は
  T04 の interop gate が担当し、本 benchmark は代替しない。
- 限界: 単一コンテナ・単発 session、CPU pinning / 周波数固定 / 他負荷隔離なし。
  per-record peak RSS は単一 profile process の peak で per-operation ではない。
  WASI linear memory は離散サンプリング capacity であり allocator 使用量ではない。
  FRI prove は既存 typed API の録り返し proving の影響を強く受ける（上記）。
  `profile_id=1` は benchmark security profile 番号であり、FRI の application profile は
  別フィールド `application_profile_id=0x50330003` / revision 1。
- 非主張: 本 profile は experimental / unaudited / production-blocked、古典 128-bit target は
  目標であり検証済み保証ではない。Browser/Node/JS/`wasm32-unknown-unknown` 実行/ICP/mobile/
  MT/JIT の性能は主張しない。Bare Wasm は T06 の build-only 証跡で実行しない。

## 8. 履歴（historical、現行 PASS 証跡ではない）: IPA v1 実測（2026-12-16）

以下は JSONL 先頭 4 records（schema `halo2-kzg-migration-bench-v1`、fixture revision
`halo2-kzg-migration-pasta-ipa-fixtures-v1`、multi circuit version 1、proof 1,920 B）の
当時記録を履歴として保全したものである。新 revision / FRI の PASS 証跡には流用しない。

- 生データ: [`halo2-kzg-migration-benchmark.jsonl`](halo2-kzg-migration-benchmark.jsonl)
  （4 records = 2 profiles × Native/WASI、schema `halo2-kzg-migration-bench-v1`）
- 同一 Nim source:
  [`examples/halo2-kzg-migration/nim/bench.nim`](../../examples/halo2-kzg-migration/nim/bench.nim)
- 再現 script（fail-closed、実行可能）:
  [`ci/bench_halo2_kzg_migration.sh`](../../ci/bench_halo2_kzg_migration.sh)
- 既存 fixture 相互運用 gate（本 benchmark では代替しない）:
  [`ci/test_halo2_kzg_migration.sh`](../../ci/test_halo2_kzg_migration.sh)

### 1. 実行コマンドと環境

```sh
cd /application
bash -n ci/bench_halo2_kzg_migration.sh
WASI_SDK_PATH=/tmp/opencode/wasi-sdk \
WASMER=/tmp/opencode/wasmer-extract/bin/wasmer \
HALO2_KZG_BENCH_RUNS=20 \
HALO2_KZG_BENCH_WARMUP=2 \
  bash ci/bench_halo2_kzg_migration.sh
```

結果: exit 0、`4` records を検証して
`docs/engineering/halo2-kzg-migration-benchmark.jsonl` に書き出し。

- Commit: `86323076fabc6a2166ce3fa290cf6baaa49d79f6`
- `rustcrypto-ffi/Cargo.lock` SHA-256:
  `ce5294a24ee26542237bd73cee6ed75d74b672d1e7bba29a43df2a19ddc6f672`
- `examples/halo2-kzg-migration/Cargo.lock` SHA-256:
  `ee11432b058040a602d2e152c4759ab63b436356f808eccf2f7c2eddf15368eb`
- Fixture revision: `halo2-kzg-migration-pasta-ipa-fixtures-v1`、manifest SHA-256:
  `1e62febae78ffb792c9e6c630113b6fc0f58f3db8638446500be83bdd0dcf92d`
- Host: Linux `7.0.0-42-generic` x86_64 container、CPU `AMD EPYC Processor (with IBPB)`、
  8 logical CPUs。cgroup `cpu.max = max 100000`、`memory.max = max`。
  `/proc/meminfo` の `MemTotal = 24,604,100 KiB`、計測時 `MemAvailable = 5,058,808 KiB`。
  共有コンテナであり CPU pinning / 周波数固定 / 他負荷隔離はない。
- Toolchain:
  - Nim `Nim Compiler Version 2.2.12 [Linux: amd64]`
  - Rust `rustc 1.99.1 (58cf8f9c3 2026-10-13)` / `cargo 1.99.1 (5f94df478 2026-08-27)`
  - host triple `x86_64-unknown-linux-gnu`
  - Wasmer `wasmer 7.6.0`
  - WASI SDK `35.0+m`（LLVM/clang `23.1.6-wasi-sdk`）
- Features: `halo2-kzg-migration` example の default prover（`rustcrypto-ffi` feature `zakura`）。
  Native は `zakura-halo2-proofs` の `batch,multicore` を compile しつつ
  `RAYON_NUM_THREADS=1` の single-worker control、WASI は `batch` のみの serial build。
- 計測日時（UTC）: `2026-12-16T23:41:23Z`

### 2. Schema・計測条件

- Schema: `halo2-kzg-migration-bench-v1`、record type
  `halo2-kzg-migration-profile`（既存 #122 external bench の規約を踏襲）。
- 測定: `runs = 20`、`warmup = 2`。percentile は nearest-rank
  （`rank = ceil(pct * n / 100)`、`index = max(0, min(n-1, rank-1))`）。
- 各 profile は fresh handle で prepare を 3 回実施:
  - 1 回目 = cold first prepare（`prepare_ms`、params cache miss、
    deterministic keygen。`single` は process 初回なので
    `process_cold_params_miss_keygen`、`multi` は先行 profile 後なので
    `params_miss_in_process_keygen`）。
  - 2・3 回目 = 同一 k の warm prepare（`prepare_warm_*`、params cache hit、
    ただし fresh handle ごとの deterministic keygen は実行）。cold/warm handle の
    params/VK/PK digest 一致を検証し、benchmark 本体は warm handle を使用。
  - 3 回の prepare 後に extra/cold handle を release し、double release 拒否を確認。
- warmup 2 回と measured 20 回の全 proof を `verify` と `verifyPinned` の双方で検証。
  proof 長（single 1280 B / multi 1920 B）と `RCZKURPF` magic を毎回確認。
- tampered proof: 最後の valid proof の最終 byte を反転し、20 回すべて
  `verify` が `false`（例外なし）を返すことを確認し、そのコストを計測。
  `verifyPinned` でも tampered proof が `false` になることを確認。
- 公開 instance / VK / params digest pin は checked-in fixture を `staticRead` で埋め込み、
  handle digest と一致を検証。synthetic witness（`x=42`, `start=1`）はメモリ上のみで
  構築し、ディスク・ログ・JSONL に出力しない。
- `params_artifact_bytes` は self-contained consumer staticlib 内に存在する既存 core C ABI
  `rustcrypto_zakura_params_artifact` の sizing で実測（single `16,516` B、
  multi `65,668` B、式 `64 + 4 + (((1 << k) * 2) + 2) * 32` と一致）。
  canonical VK/PK wire artifact は upstream `zakura-halo2-proofs` 4.0.0 に存在しないため
  `vk_artifact_bytes` / `pk_artifact_bytes` は `null` + 理由を記録。
- Native peak RSS は隔離 Python helper が direct child を fork/exec し
  `wait4(2)` の `rusage.ru_maxrss`（Linux KiB）で取得。Wasmer 側も同じ helper で取得。
  WASI guest linear memory は benchmark 専用 hook
  `__builtin_wasm_memory_size(0)` による離散サンプリング最大 page 数（capacity、
  allocator 使用量ではない、grow-only、製品 ABI ではない）。
- Security model: `classical-128-bit target; transparent Pasta IPA; not post-quantum;
  experimental/unaudited`。statement / rows は fixture manifest と回路 source に固定
  （single: 1 constrained advice cell、multi: 256 constrained rows、domain rows は
  `2^k`）。gate/constraint 詳細数は Nim 公開 API 非露出のため主張しない。

### 3. Profile 定義

| circuit | id | version | k | rows | domain rows | witness | public instance columns | public values | proof | instances |
|---|---:|---:|---:|---:|---:|---:|---|---:|---:|---:|
| `single` | `0x2_1001` (`135169`) | 1 | 8 | 1 | 256 | 32 B | `[1]` | 1 | 1,280 B | 68 B |
| `multi` | `0x2_1002` (`135170`) | 1 | 10 | 256 | 1,024 | 32 B | `[2,2]` | 4 | 1,920 B | 168 B |

- `single` statement: `k=8 witness x=42 (canonical Fp), public instance column 0 = [42],
  one constrained advice cell equal to instance 0`
- `multi` statement: `k=10 witness start=1 (canonical Fp), 256 rows advice0[r]=start+r
  and advice1[r]=2*advice0[r], public instance columns [1,2] and [2,4]`
- Circuit digests: single `a1…a1` (32 B)、multi `b2…b2` (32 B)。
- VK digests:
  - single `aed476d7fd21ed9053d6851f55f1e37d26bfe190fae29b29c624ea1c2b1bdf7d`
  - multi `73324097f2e73c3b139cdeb22e7aef77800b4bf4cb3f891e30c78c4663dbfb34`
- Params digests:
  - single `d8f7f29d5d81a0195cbbb72ac40cad4bdd4e2a501d946635d2e986603c676f64`
  - multi `a7615f171200a78c26b00f33b7a0a1e44ae9261d83dcaeb50c7d24749daaf64d`
- PK digests（handle digest kind 2、サイズは `null`）:
  - single `ac35de912e70e62375a08fe5db596233b80a0afe637b8442e9ac4fd0cd0e0b6c`
  - multi `88f722e12d3262064b460bcb877f534ed6871c994cf23af82fccce339b70f602`

### 4. 結果（ms、p50/p95、runs=20 / warmup=2）

### Native（Linux x86_64、`RAYON_NUM_THREADS=1`）

| circuit | k | rows | prepare cold | prepare warm mean (min/max) | prove p50/p95 | verify p50/p95 | verifyPinned p50/p95 | invalid verify p50/p95 | proof B | public B | params B |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| `single` | 8 | 1 | 73.648 | 9.073 (9.008 / 9.137) | 58.836 / 82.485 | 4.646 / 7.031 | 4.438 / 14.325 | 4.915 / 5.151 | 1,280 | 68 | 16,516 |
| `multi` | 10 | 256 | 307.031 | 50.137 (48.977 / 51.297) | 175.633 / 218.530 | 12.020 / 15.915 | 11.302 / 13.992 | 11.731 / 14.174 | 1,920 | 168 | 65,668 |

- Native process peak RSS: `16,908 KiB`（both profiles を含む単一 process 全体、wait4(2)）。
- Native linear memory pages/bytes: `null`（理由: Native host process に Wasm linear memory なし）。

### Wasmer/WASI（wasm32-wasip1、serial）

| circuit | k | rows | prepare cold | prepare warm mean (min/max) | prove p50/p95 | verify p50/p95 | verifyPinned p50/p95 | invalid verify p50/p95 | proof B | public B | params B | linear pages max sampled |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| `single` | 8 | 1 | 365.664 | 42.603 (41.254 / 43.952) | 281.398 / 342.900 | 22.921 / 27.338 | 21.790 / 36.135 | 22.285 / 25.855 | 1,280 | 68 | 16,516 | 50 (3,276,800 B) |
| `multi` | 10 | 256 | 1,850.764 | 297.099 (279.876 / 314.323) | 956.515 / 1,080.935 | 59.829 / 74.147 | 60.679 / 76.294 | 107.853 / 165.185 | 1,920 | 168 | 65,668 | 94 (6,160,384 B) |

- Wasmer host process peak RSS: `156,780 KiB`（both profiles を含む単一 Wasmer run subprocess、wait4(2)）。
- WASI guest linear memory sampled max: `94 pages = 6,160,384 B`
  （benchmark-only `memory.size` sampling、capacity であり allocator 使用量・host RSS ではない）。
- 参考: 全 4 records で warm prove/verify p95 は 5 s 未満（`warm_p95_over_5s_count=0`）。
  5 s は設計上の参考値であり SLO ではない。

### 成果物サイズ

| artifact | bytes |
|---|---:|
| WASI benchmark wasm (`bench.wasm`) | `5,015,453` |
| Native benchmark binary | `24,049,392` |
| Native migration consumer staticlib | `68,151,966` |
| wasm32-wasip1 migration consumer staticlib | `23,166,208` |

### 5. 検証結果・target 整合性

- Script fail-closed 検証 PASS: 必須 tool、`wasi_validate_toolchain`、fixture manifest の
  revision/schema/bytes/sha256/digest/magic、consumer staticlib 2 target build、
  manifest resolver の target 選択（linux-x86_64 / wasm32-wasip1、未対応 target 拒否、
  `--whole-archive` 不在）、WASI import の `wasi_snapshot_preview1` 限定と
  `undefined_weak:` 不在、helper の hard timeout / exit 0 / wait4 RSS、4 records の
  schema/型/runs/warmup/digest/size/statement/rows/linear-memory を検査。
- Native/WASI で schema、scheme/curve、profile/security fields、circuit id/version/digest、
  fixture revision、k/domain_rows/rows、statement、witness bytes、instance shape/values、
  proof bytes、public instances bytes、params artifact bytes、VK/params/PK digest、
  prepare scope/cache state、invalid rejection/double release flags が一致。
- 各 target の全 warmup + measured proof が `verify` / `verifyPinned` に合格し、
  tampered proof は 20/20 で拒否、pinned tampered rejection も確認、double release 拒否を確認。
- Native/WASI の生成 proof は各 target 内で生成・検証済み。両 target 間の fixture interop
  （`--emit` / `--verify-dir` による Native→WASI / WASI→Native 相互検証）は
  `ci/test_halo2_kzg_migration.sh` が担当しており、本 benchmark は代替しない。

### 6. 限界・非主張

- 単一コンテナ・単発 session の測定で CPU pinning / 周波数固定 / 他負荷隔離はなく、
  値は run-to-run で変動する。ローカル証跡であり SLO・性能保証ではない。
- Native peak RSS / Wasmer peak RSS はそれぞれ 2 profile を含む process 全体の peak で
  あり per-profile ではない。Native は `RAYON_NUM_THREADS=1` の single-worker control、
  WASI は serial build であり、upstream multicore Native 性能や別 runtime 性能ではない。
- WASI linear memory は離散サンプリングした capacity であり、正確な allocator 使用量や
  瞬間的最大値ではない。計測 hook は benchmark source 内のみで製品 ABI ではない。
- canonical VK/PK serialization は upstream `zakura-halo2-proofs` 4.0.0 に存在しないため
  VK/PK artifact size は `null`。params artifact は既存 core C ABI 経由の実測。
- 本 profile は experimental / unaudited / production-blocked であり、
  古典 128-bit target の透明 Pasta IPA（耐量子ではない）。
- Browser、browser Worker、Node/JS、`wasm32-unknown-unknown` 実行、ICP/canister、
  mobile、MT/JIT の実行・性能は主張しない。Bare Wasm は別 gate の build-only 検証。


> **0.4.0 Stage D 追記（2026-12-18、#129）:** 退役依存削除に伴う `DEPENDENCY_DIGEST`
> 更新で現行 FRI rev2 descriptor digest は `35ef1898...`、fixture manifest sha256 は
> `a9848fa6...` になった。本文の旧 digest / manifest hash / JSONL 測定記録は当時の
> historical benchmark 証跡であり、現行 fixture を表さない。現行 gate は更新済み pin で
> 検証する。
