# Zakura Native multicore / serial baseline 設計・実測（T17）

> **0.4.0 追補（#129）— Historical / superseded:** 本文中の旧 `bn254-legacy` 系
> feature は REMOVED された。現行の Zakura/Pasta IPA は HP-3 正規移行先（experimental /
> 未監査 / production-blocked）であり、BN254 proof/hash fallback はない。

Status: **T17 実装・検証完了（2026-12-16）**。本ドキュメントは #122 の T17a–d
（Native multicore / serial baseline の設計・実行構成統一）の一次記録であり、
本番性能保証・独立監査・production approval ではない。`experimental / production-blocked`
を維持する。既存の `zakura-optimization-evaluation.*` / `zakura-benchmark-122-expanded.*` /
`docs/adr/ADR-0128*` / `docs/zakura.md` / evidence は履歴として変更せず、ADR/README への
統合は T20 が担当する。

- 対象: Issue #122、branch rule §22 T17a–d
- 基準 HEAD: `30c23ed3d85c3e6c33d94f682d031e6547e59e5d`（作業ツリーには T13–T16/T19 の
  並行変更あり。本 T17 では既存変更を上書きしていない）
- 固定 toolchain（`ci/toolchain.env` / `rust-toolchain.toml`）: Rust `1.99.1`
  （`rustc 1.99.1 (58cf8f9c3 2026-10-13)` / `cargo 1.99.1 (5f94df478 2026-08-27)`）、
  Nim `2.2.12`、WASI SDK `35`（`35.0+m`）、Wasmer `7.6.0`
- `rustcrypto-ffi/Cargo.lock` SHA-256: `ce5294a24ee26542237bd73cee6ed75d74b672d1e7bba29a43df2a19ddc6f672`
- `rustcrypto-ffi/Cargo.toml` SHA-256: `9801c2ca61149451430658f28f4464f5f54123b1b9eb21308a6aca224f5816fd`
  （本 T17 で未変更）
- 生データ（JSONL、34 records）: [`zakura-native-execution-modes.jsonl`](zakura-native-execution-modes.jsonl)
  SHA-256 `87db66af58156f21142cca0fea13f9703ff178627f5d59de34be79974699bd20`
- 再現 script: [`ci/bench_zakura_execution_modes.sh`](../../ci/bench_zakura_execution_modes.sh)

## 1. 結論（設計決定）

1. **Native default は現行どおり upstream multicore 有効を維持する。**
   `--no-default-features --features zakura` の Native archive は target 条件付き依存で
   `zakura-halo2-proofs/batch,multicore` と `zakura-pasta-curves/multicore` を有効化し、
   `maybe-rayon/threads` → `rayon v1.12.0` の global pool で並列実行される。
   worker 数の既定値は利用可能 CPU 数（本コンテナは 8）で、main + 8 worker = 観測最大
   9 OS threads。
2. **single-worker control は `RAYON_NUM_THREADS=1` であり、strict serial build ではない。**
   archive 自体は multicore feature を含んだまま、rayon global pool を 1 worker に制限する
   （観測最大 2 OS threads = main + 1 worker）。再現時は rayon pool 初期化前（プロセス起動前）
   に環境変数を設定し、mode ごとに別 process で実行する。
3. **strict serial Native build は CLI のみでは選択できない。** 現行 `Cargo.toml` の
   Native target 依存が `zakura-halo2-proofs` の `multicore` を無条件に有効化しており、
   wrapper 側に無効化用の feature/profile はない。恒久 manifest 変更・新 profile 分離は
   採用しない（T17b）。一時的な out-of-tree 実験（後述）では native target の `multicore` を
   外すと upstream serial path は compile/build/実行でき、観測最大 OS threads は 1 だったが、
   この構成は製品・再現経路として提供しない。
4. **WASI は serial build、Bare は build/link-only。** `wasm32-wasip1` と
   `wasm32-unknown-unknown` の feature tree は `zakura-halo2-proofs [batch]` かつ
   `maybe-rayon v0.1.1 []` / rayon なしで、`multicore`・`threads` を含まない。
   WASI は Wasmer 上で serial 実行、Bare は final link/validation のみで実行しない。
5. **新 feature/profile・manifest/resolver/archive cache 変更・upstream fork・unsafe patch・
   JS threads は導入しない。** `Cargo.toml` / `Cargo.lock` は未変更のままとする。

## 2. T17a: target 別 feature unification と実行モデル

### 2.1 確認コマンド

`ci/bench_zakura_execution_modes.sh` 内および手動で以下を実行した（repo root は
`/application/rustcrypto-ffi`）:

```sh
cargo tree --locked -e features -f "{p} [{f}]" --prefix none \
  --no-default-features --features zakura
cargo tree --locked -e features -f "{p} [{f}]" --prefix none \
  --no-default-features --features zakura-verify-only
cargo tree --locked -e features -f "{p} [{f}]" --prefix none \
  --no-default-features --features minimal,zakura
cargo tree --locked -e features -f "{p} [{f}]" --prefix none \
  --no-default-features --features zakura --target wasm32-wasip1
cargo tree --locked -e features -f "{p} [{f}]" --prefix none \
  --no-default-features --features zakura-verify-only --target wasm32-wasip1
cargo tree --locked -e features -f "{p} [{f}]" --prefix none \
  --no-default-features --features zakura --target wasm32-unknown-unknown
```

### 2.2 実測 feature tree 要点

| target / build | `zakura-halo2-proofs` | `zakura-pasta-curves` | `maybe-rayon` | `rayon` | 実行モデル |
|---|---|---|---|---|---|
| Native `--features zakura` | `[batch,multicore]` | `[...glv,multicore...]` | `[rayon,threads]` | `v1.12.0` | upstream multicore、rayon global pool |
| Native `--features zakura-verify-only` | `[batch,multicore]` | `[...glv,multicore...]` | `[rayon,threads]` | `v1.12.0` | 同上（prover root は持たない） |
| Native `--features minimal,zakura` | `[batch,multicore]` | `[...glv,multicore...]` | `[rayon,threads]` | `v1.12.0` | 同上 |
| wasm32-wasip1 `--features zakura` | `[batch]` | `[...glv...]`（multicore なし） | `[]` | なし | serial build、Wasmer 実行 |
| wasm32-wasip1 `--features zakura-verify-only` | `[batch]` | `[...glv...]`（multicore なし） | `[]` | なし | serial build、Wasmer 実行 |
| wasm32-unknown-unknown `--features zakura` | `[batch]` | `[...glv...]`（multicore なし） | `[]` | なし | serial build/link のみ（実行しない） |

- `halo2-axiom` は `zakura` / `zakura-verify-only` / `minimal,zakura` では有効化されない
  （`bn254-legacy` 系の別 feature）。`zakura` 系の multicore/rayon は
  `zakura-halo2-proofs/multicore` → `zakura-pasta-curves/multicore` と
  `zakura-halo2-proofs/multicore` → `maybe-rayon/threads` の unification による。
- Native の multicore は wrapper 独自 pool ではなく upstream の rayon global pool。
  同期公開 API のまま内部 MSM/FFT 等が並列化される。
- verify-only の feature graph・build 回帰は `--features zakura-verify-only` の Native /
  wasm32-wasip1 / wasm32-unknown-unknown で `cargo check --locked --release ... --lib` が
  すべて exit 0。

### 2.3 実行構成の表

| mode | build feature | 再現設定 | 観測最大 OS threads | 位置付け |
|---|---|---|---:|---|
| Native default | multicore 有効 | `RAYON_NUM_THREADS` unset | 9（main + 8 worker） | 現行 Native default（rayon global pool、worker 数は利用可能 CPU 数） |
| Native 1-worker control | multicore 有効 | `RAYON_NUM_THREADS=1` | 2（main + 1 worker） | 既定の single-worker 再現 control |
| Native 2-worker control | multicore 有効 | `RAYON_NUM_THREADS=2` | 3（main + 2 worker） | thread scaling 比較 |
| Native 4-worker control | multicore 有効 | `RAYON_NUM_THREADS=4` | 5（main + 4 worker） | thread scaling 比較 |
| strict serial Native（一時検証のみ） | 一時的に multicore 除去 | 恒久提供なし | 1 | CLI 選択不可。製品経路にしない |
| WASI | serial | Wasmer、threads なし | N/A（Wasm serial） | `wasm32-wasip1` 実行（既存 gate） |
| Bare Wasm | serial | なし | N/A（未実行） | `wasm32-unknown-unknown` build/link only |

### 2.4 実測環境（コンテナ制限）

- Host: Linux `7.0.0-42-generic` x86_64、AMD EPYC Processor、glibc 2.43
- `nproc=8` / `os.cpu_count()=8` / CPU affinity `[0,1,2,3,4,5,6,7]`
- cgroup v2 `cpu.max= max 100000`（CPU quota 制限なし）、`cpuset.cpus.effective=0-7`、
  `memory.max=max`
- 観測最大 OS threads は Linux `/proc/<pid>/task` を 10 ms 間隔でサンプルした値。
  mode ごとに独立プロセスで、rayon pool 初期化前に `RAYON_NUM_THREADS` を設定した。

### 2.5 strict serial Native build の調査（一時検証、作業ツリー復元済み）

CLI のみの手段は存在しない。調査として `rustcrypto-ffi/Cargo.toml` と `Cargo.lock` を
バックアップし、Native target の `zakura-halo2-proofs` を
`features = ["batch", "multicore"]` から `features = ["batch"]` に一時変更して検証し、
EXIT trap で両ファイルを復元した（復元後 SHA-256 は上記の未変更値と一致）。

```sh
# 一時変更あり（--locked は manifest 変更により lock 更新要求で失敗したため --offline を使用）
cargo check --offline --release --no-default-features --features zakura --lib
cargo build --offline --release --no-default-features --features zakura \
  --example zakura_matrix_bench
env -u RAYON_NUM_THREADS \
  ZAKURA_MATRIX_RUNS=20 ZAKURA_MATRIX_WARMUP=2 ZAKURA_MATRIX_WARM_RUNS=1 \
  ZAKURA_MATRIX_KS=8 ZAKURA_MATRIX_MERKLE_KS= ZAKURA_MATRIX_ARB_MERKLE_KS= \
  ZAKURA_MATRIX_INTERLEAVE_KS=8 ZAKURA_MATRIX_MAX_PREPARES=128 \
  ZAKURA_MATRIX_SKIP_AUX=1 ZAKURA_MATRIX_JSONL=/tmp/opencode/t17-strict-serial-matrix.jsonl \
  target/release/examples/zakura_matrix_bench
```

実測結果:
- `cargo check --offline ... --lib`: exit 0（13.00s、compile error なし）
- `cargo build --offline ... --example zakura_matrix_bench`: exit 0（43.20s）
- matrix 実行: exit 0、観測最大 OS threads **1**、summary `ok=true` / failures 0 /
  unexpected_accepts 0 / skipped 0
  - cubic k=8: prove p50/p95 `54.456 / 57.530 ms`、verify p50/p95 `4.527 / 5.366 ms`、proof 1440 B
  - range-u64 k=8: prove p50/p95 `47.936 / 54.317 ms`、verify p50/p95 `4.178 / 4.719 ms`、proof 1664 B
- 変更した manifest で `--locked` を付けると
  `error: cannot update the lock file .../Cargo.lock because --locked was passed to prevent this`
  となったため、一時検証は `--offline` で行い、終了後に Cargo.toml / Cargo.lock を復元した。
- upstream serial path はこの構成で compile error にならず動作したが、CLI から選択できないため
  恒久 profile は追加しない（理由は §3）。

## 3. T17b: 既定構成の維持と Cargo 変更不要の判断

**決定: 現行 Native default（multicore 有効、rayon global pool）を維持し、
single-worker control は `RAYON_NUM_THREADS=1` とする。新 feature/profile 分離は追加しない。**

理由:

1. 既存 consumer・配布 archive・manifest/resolver・archive cache path との互換性を優先する。
   別 profile を追加すると feature 集合ごとに archive/manifest/cache を分離する契約追加が必要で、
   異なる feature が同じ path を無断共有しないための新規設計・検証範囲が拡大する。
2. single-worker 再現は既存環境変数 `RAYON_NUM_THREADS=1` + 別プロセスで十分であり、
   T17c の測定・正負検証・interop も成立した。strict serial は製品機能として要求されておらず、
   CLI のみで選択できない。
3. `Cargo.toml` の恒久変更を行わず、`Cargo.lock` も未変更（固定 hash 一致）。
   依存追加・version 変更・lockfile 変更なし。
4. upstream fork、unsafe patch、JS/Browser threads、WASI threads は導入しない。
   `maybe-rayon` の既存 Native feature のみを利用する。

## 4. T17c: worker control 実測と検証

### 4.1 実行コマンド

```sh
cd /application
bash -n ci/bench_zakura_execution_modes.sh
bash ci/bench_zakura_execution_modes.sh
```

script は `cargo build --locked --release --no-default-features --features zakura
--example zakura_matrix_bench --example zakura_identity_probe` の後、
runs=20 / warmup=2、`ZAKURA_MATRIX_RUNS=20 ZAKURA_MATRIX_WARMUP=2 ZAKURA_MATRIX_WARM_RUNS=1
ZAKURA_MATRIX_KS=8 ZAKURA_MATRIX_MERKLE_KS= ZAKURA_MATRIX_ARB_MERKLE_KS=
ZAKURA_MATRIX_INTERLEAVE_KS=8 ZAKURA_MATRIX_MAX_PREPARES=128 ZAKURA_MATRIX_SKIP_AUX=1`
で `RAYON_NUM_THREADS=1/2/4/unset` を各別プロセス実行し、tampered proof の reject、
digest/proof bytes 同一性、resource probe、cross-mode interop、verify-only の
feature graph/check を検証して 34 records の JSONL を出力した（exit 0）。

### 4.2 worker control 測定結果（Native `--features zakura`、runs=20 / warmup=2）

同一 statement（cubic k=8 / range-u64 k=8）、pinned params artifact / VK digest を使用。
全 mode で params digest `d8f7f29d5d81a0195cbbb72ac40cad4bdd4e2a501d946635d2e986603c676f64`、
vk digest（cubic）`0b2bc6d0df84f81d43119bac6dffcbd04ce591bce171bafaccf7ad6fc39bfcd9`、
vk digest（range-u64）`75174196b3959cb31afc3e732524f92669f7a3efeb30e2057b2b2b3f343e1a1b`、
proof bytes `1440` / `1664` が全 mode で一致。

| mode | `RAYON_NUM_THREADS` | 観測最大 threads | circuit | prove p50 / p95 (ms) | verify p50 / p95 (ms) | proof B |
|---|---:|---:|---|---:|---:|---:|
| native_1worker | 1 | 2 | cubic | 59.216 / 67.195 | 4.758 / 6.032 | 1440 |
| native_1worker | 1 | 2 | range-u64 | 56.834 / 61.461 | 4.761 / 6.174 | 1664 |
| native_2worker | 2 | 3 | cubic | 43.148 / 70.197 | 3.174 / 3.830 | 1440 |
| native_2worker | 2 | 3 | range-u64 | 40.676 / 49.786 | 3.377 / 4.873 | 1664 |
| native_4worker | 4 | 5 | cubic | 23.832 / 29.930 | 2.415 / 2.862 | 1440 |
| native_4worker | 4 | 5 | range-u64 | 23.263 / 27.300 | 2.032 / 2.740 | 1664 |
| native_default | unset (8) | 9 | cubic | 25.500 / 31.997 | 2.209 / 4.438 | 1440 |
| native_default | unset (8) | 9 | range-u64 | 24.352 / 30.678 | 2.331 / 3.034 | 1664 |

注: 共有コンテナ上の単発 session 計測であり、p50/p95 は参考値。特に default と 4-worker の
差は小さく、SLA や厳密な scaling 保証ではない。§4.5 の resource probe（runs=1）は
timing を主張しない。

### 4.3 cross-mode proof interop / negative / pinned VK・params

既存の公開 `zakura_identity_probe` を別プロセスで実行し、`RAYON_NUM_THREADS=1` で生成した
proof を default mode が検証、その逆（default で生成 → 1-worker で検証）を確認した
（JSONL の `record: cross_mode_interop` 2 records、いずれも `verify_exit=0`）。

- `emit 1 -> verify default`: exit 0（cubic / range-u64 とも verify ok、proof 1440/1664 B、
  params artifact 16516 B、pinned digest 上記と一致）
- `emit default -> verify 1`: exit 0（同上）
- identity probe の fresh verify process 内で、tampered proof 拒否、tampered params artifact 拒否、
  wrong expected params digest 拒否、VK/params digest pin 不一致拒否を確認。
- 通常 gate `bash ci/test_zakura_identity.sh`: exit 0（emit/verify 各 cubic・range-u64 ok、
  public artifact 10 files、witness/secret file なし）。

### 4.4 負例・tamper 拒否

- matrix example の `invalid_proof`（cubic k=8、最後の proof byte を反転、runs=20）は全 mode で
  `verify_observed_accepts=0 / 20`（reject 成功）。
- `cargo test --locked --release --no-default-features --features zakura --lib`:
  **146 passed / 0 failed / 1 ignored**（exit 0、4.50s）。該当する
  `tampered_proof_is_rejected`、`internal_transcript_trailing_bytes_are_rejected`、
  `tampered_instance_is_rejected`、`wrong_circuit_metadata_is_rejected` を含む。
- `cargo test --locked --release --no-default-features --features zakura-verify-only --lib`:
  **122 passed / 0 failed / 0 ignored**（exit 0、1.72s）。

### 4.5 entropy failure / resource limit（T19 admission との区別）

- entropy failure（Native Rust test-only injection、既存実装を活用）:
  上記 146 passed に `zakura::registry::tests::entropy_failure_returns_random_failed_without_fallback`、
  `zakura::external::tests::external_entropy_failure_is_fail_closed`、
  `zakura::ffi::tests::c_abi_entropy_failure_returns_random_failed` が含まれ、すべて ok。
- resource probe（`ZAKURA_MATRIX_RESOURCE_PROBE=1`、default mode、runs=1/warmup=1 の probe）:
  `witness_cap=1048576 oversized_rejected=ResourceLimit`、
  `handle_cap=64 extra_rejected=ResourceLimit`、`released_all=64`、`ok=true`。
- weighted budget / 並行 admission: 上記 146 passed に
  `local_resource_budget_boundary_max_plus_one_and_raii`、
  `local_resource_budget_parallel_acquire_release_and_poison_fail_closed`、
  `resource_cost_model_weights_and_checked_overflow`、
  `prepared_key_budget_permit_lives_until_last_arc_snapshot_drops`、
  `high_k_single_prepare_prove_verify_fits_default_budget` が含まれ ok。
- T19 の admission budget units（handle 数・weighted deterministic budget）は wrapper の
  リソース制御であり、rayon の内部 worker 数（`RAYON_NUM_THREADS`）とは別物として扱う。
- verify-only closure 回帰:
  `WASI_SDK_PATH=/tmp/opencode/wasi-sdk WASMER=/tmp/opencode/wasmer-extract/bin/wasmer bash ci/test_zakura_verifyonly.sh`
  が exit 0（Native/WASI consumer 各 63 checks・failed 0・prove stub 27、Bare final link only、
  禁止 prover/PK/secret-RNG symbol 不在）。備考: この gate は固定 WASI SDK/Wasmer の
  環境変数または container 既定が必要。

## 5. T17d: benchmark metadata と文書同期方針

既存の履歴 benchmark 記録を確認（変更・上書きなし）:

- `ci/bench_zakura_native_wasi.sh` は `native_rayon_num_threads: 1` と
  `native_execution_mode`（`single-thread baseline via RAYON_NUM_THREADS=1; the Native archive
  still compiles the upstream multicore feature but the global pool is limited to 1`）を
  全 Native record に付与する。`docs/engineering/zakura-benchmark-122-expanded.jsonl` の
  Native record（34 件）および既存 metadata に両 field が存在することを確認した。
- `ci/bench_zakura_external_native_wasi.sh` も `native_rayon_num_threads` /
  `native_execution_mode` を付与する（外部 consumer staticlib の説明付き）。
- 新規 `docs/engineering/zakura-native-execution-modes.jsonl` は上記に加え、`meta.record` に
  target（native） / features（zakura） / mode 定義 / `ci/toolchain.env` 固定値 /
  cgroup `cpu.max` / affinity / 観測 threads を、各生 record に
  `execution_mode_label`、`execution_features`、`target`、`rayon_num_threads`（default は null）、
  `observed_max_process_threads`、`thread_observation` を付与する。cross-mode interop は
  `record: cross_mode_interop` に public proof/params metadata と negative check 種別を記録する。
- 既定構成は変更なし（Native default = upstream multicore、1-worker control = env）、
  WASI = serial build/Wasmer 実行、Bare = build/link-only（実行 PASS を主張しない）。
  既存 `docs/zakura.md` / ADR-0128 / README / evidence への統合は T20 の担当であり、
  本 T17 では履歴ファイルを変更していない。

## 6. 検証コマンド一覧と結果

```sh
# 実測 + feature graph + interop + resource probe（本 T17 の主証跡）
bash -n ci/bench_zakura_execution_modes.sh                          # exit 0
bash ci/bench_zakura_execution_modes.sh                             # exit 0, 34 records
# cross-process identity gate
bash ci/test_zakura_identity.sh                                    # exit 0
# Rust 内部不変条件・tamper・entropy・resource
cd rustcrypto-ffi
cargo test --locked --release --no-default-features --features zakura --lib
# 146 passed; 0 failed; 1 ignored; exit 0
cargo test --locked --release --no-default-features --features zakura-verify-only --lib
# 122 passed; 0 failed; 0 ignored; exit 0
# verify-only closure gate（固定 toolchain 環境を指定）
WASI_SDK_PATH=/tmp/opencode/wasi-sdk \
WASMER=/tmp/opencode/wasmer-extract/bin/wasmer \
  bash ci/test_zakura_verifyonly.sh                                 # exit 0
# 作業ツリー整合
git diff --check                                                   # exit 0
sha256sum rustcrypto-ffi/Cargo.toml rustcrypto-ffi/Cargo.lock
# Cargo.toml / Cargo.lock は本 T17 開始時と同一（未変更）
```

未実施・非主張: T18 の高負荷 k=14 profiling/最適化評価、WASI 上での worker control
（WASI は serial build であり worker control 対象外）、Bare の実行 PASS、Browser/JS/ICP runtime、
本番 SLO。T18 は本ドキュメントの `zakura-native-execution-modes.jsonl` の worker control
p50/p95・digest・proof bytes を参照できる。
