# CI 検証契約

現行の実行入口は [runbook](test-platform-runbook.md) と
[対応範囲](wasi-capability-table.md) を参照する。

## 配布物と再利用


- release Linux job は同一 job 内で生成・検証した S1/S2/S3 standard dist 3 target を
  isolated consumer に再利用する。`ci/test_release_consumer.sh --no-prepare-archives`
  は `ci/lib/prepared_bundle.py` により source revision、target、profile、features、
  policy、package version、manifest/archive checksum を厳格検証し、欠落・stale・
  wrong-profile・tamper は fallback なしで失敗する。既定 CLI（引数なし）は従来どおり
  source build。
- S2 は profile ごとの wasm32-wasip1 bundle を一度だけ build/split/validate し、
  `RUSTCRYPTO_REUSE_PREPARED_BUNDLES=1` / `RUSTCRYPTO_REQUIRE_PREPARED_IDENTITY=1`
  で interop・Plonky3 application・Bulletproofs R1CS が再利用する。Plonky3 fixtures/
  witnesses と Bulletproofs fixtures は一度だけ生成し、consumer は private copy を使う。
- isolated Nimble install は `rustcrypto.nimble` と `src/` だけを一時ディレクトリへ
  ステージして実行し、作業ツリー側の `target/` ビルド成果物を Nimble の buildtemp へ
  コピーさせない（`.gitignore` にも `target/` を追加）。install 後は fallback なしの
  `nimble c --offline` consumer build を必須とし、`--no-prepare-archives` の strict
  identity 再利用、standard 3 target の実 staging、tarball hash 一致まで実測 PASS。
- release の最終 tarball は検証した dist archive と同一であることを hash で確認する。
  `ci/verify_release_dist_identity.sh --dist rustcrypto-ffi/dist --version <version>
  --targets "linux-x86_64 wasm32-unknown-unknown wasm32-wasip1"` を release workflow の
  `Stage release archives` 後・`Upload GitHub Release asset` 前に実行し、identity
  sidecar、dist 検証、tarball checksum、tarball 内の regular file 集合と各 SHA-256 が
  pre-staging bundle と完全一致しない場合は fail closed とする。macOS arm64 release job
  でも `Stage macOS arm64 release archive` 後・upload 前に `--targets "macos-arm64"` で
  同じ検証を行う。tar 名・manifest schema・checksum 形式は変更しない。
- 上記の prepared-bundle identity sidecar による tarball hash 検証の対象は標準 3 target
  （Linux）と macOS arm64 の standard bundle である。lean / Zakura / BN254 standalone の opt-in tarball は従来どおり、直前に build・validate した bundle に対する
  `ci/stage_rustcrypto_ffi_release.sh` の manifest/listing/checksum 検証を維持する
  （別 sidecar 形式は新設しない）。
- 負例（missing/stale/wrong-profile/tamper）は Contract/Consumer の既存 validator と
  prepared-bundle contract で fail closed を維持する。

### 5.2 R10.7 Contract 最終整理

`ci/test_contract.sh` は fail-closed（`set -euo pipefail`、`|| true` / `set +e` なし）で
次の固定順序を実行する。

1. `ci/test_archive_split.sh`
2. `ci/test_field_profiles.sh`
3. `ci/test_field_profiles_c_header.sh`
4. `ci/test_feature_contract.sh`（full mode）
5. `ci/test_bn254_legacy_optin.sh`（直前の厳格検証済み field-only bundle を
   `RUSTCRYPTO_BN254_OPTIN_REUSE_FIELD_ONLY=1` で再利用。欠落/不正は失敗し
   fallback build しない）
6. `ci/check_halo2_axiom_warnings.sh`
7. `ci/test_plonky3_framework_boundary_compat.sh "$CONTRACT_ARTIFACT_DIR/plonky3-boundary-compat"`（`PLONKY3_BOUNDARY_BASH` と Bash identity ログを保持。Plonky3 の full boundary/removed API は S1 `test_plonky3_application.sh` が担当し重複させない）
8. `ci/test_release_consumer.sh`（`RUSTCRYPTO_CONTRACT_REUSE_STANDARD=1` のときのみ `--no-prepare-archives`）
9. `ci/test_release_archive_staging.sh`（`RUSTCRYPTO_STAGE_REAL_TARGETS` に
   `linux-x86_64 wasm32-unknown-unknown wasm32-wasip1` を必須包含、
   `RUSTCRYPTO_STAGE_REQUIRE_REAL=1`、`RUSTCRYPTO_STAGE_POLICY=standard`）

共通環境:
- `CONTRACT_ARTIFACT_DIR`（既定 `build/ci-contract`）を作成し compat 出力先に使用。
- `CARGO_TARGET_DIR` が未設定なら `rustcrypto-ffi/target` を設定・export し、
  各 script が同一 target を共有する。
- `test_archive_split.sh` / `test_field_profiles.sh` /
  `test_field_profiles_c_header.sh` / `test_bn254_legacy_optin.sh` は Linux x86_64
  以外を skip PASS せず失敗させ、必要 tool（cargo/rustc/python3/nim/nm 等）を事前確認する。
  nm 失敗を `|| true` で握り潰さず、`assert_has_symbol` / `assert_no_symbol` /
  `assert_no_prefix` は nm 出力を取得してから判定する（nm 失敗は即失敗）。
- bench/fuzz の長大実行、benchmark 計測、JS/Node runtime は Contract に含めない。
  `zkp-benchmarks` は手動専用、Plonky3 の benchmark は `PLONKY3_RUN_BENCHMARKS=0`
  で日常 gate から分離する。

staging 合成 regression の整理:
- `ci/test_release_archive_staging.sh` は既定で従来の全合成 case・negative policy
  case・引数検証を実行し、OS に応じた synthetic target（Linux: `linux-x86_64`、
  macOS arm64: `macos-arm64`、`RUSTCRYPTO_STAGE_SYNTHETIC_TARGET` で明示変更可）を
  使う。
- `RUSTCRYPTO_STAGE_SKIP_SYNTHETIC=1` は
  `RUSTCRYPTO_STAGE_REQUIRE_REAL=1` かつ非空の `RUSTCRYPTO_STAGE_REAL_TARGETS` が
  ある場合のみ許可し、その場合は合成 case を実行せず、requested target の実 bundle
  staging/validation を一度ずつ実行する。不正な組合せ・不正値は staging 前に
  non-zero 終了する。
- 実行ログに `synthetic=skipped` / `synthetic=executed`、各実 target の
  `staging real: target=...`、`staging summary: ...` を明示する。
- `RUSTCRYPTO_STAGE_REAL_DIST_ROOT` は実 bundle 探索 root の明示上書き
  （既定 `rustcrypto-ffi/dist`）で、欠落時は `REQUIRE_REAL=1` により失敗する。


## Contract

`ci/test_contract.sh` が archive、feature、field profile、退役 BN254 拒否、
release consumer、staging の契約を検証する。
`ci/test_migration_priority.sh` は BN254 standalone と他方式の依存境界を検証する。
共有 archive のロックと再利用 identity の検査を維持する。
欠落、stale、wrong-profile、checksum 不一致は失敗とする。

旧 job 対応表は [整理前の記録](https://github.com/dumblepy/nim-rustcrypto/blob/eb3cb10980fc580143a85f2a5448ec319ea4362c/docs/engineering/ci-consolidation-ledger.md) を参照する。
