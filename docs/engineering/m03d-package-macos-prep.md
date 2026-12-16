# M03d: Linux ローカル package 代替検証・macOS/Bash 3.2 準備

> **Historical / superseded（ADR-0126）:** 本書の `test.sh` 実行記録は旧テスト
> 基盤時点の証跡である。現在のローカル/CI 入口は
> [test-platform-runbook.md](test-platform-runbook.md) を参照する。

状態: **M03d は未完了（Docker / macOS 実機が未実行のため完了扱いにしない）**。
本ドキュメントは M03d の Linux ローカル代替検証と macOS/Bash 3.2 の準備結果を
記録するものであり、Docker package gate、macOS arm64 native gate、
macOS staging の PASS ではない。`git add` / `git commit` は実行していない。

- 日付: 2026-12-14（UTC）
- ブランチ: `124-security-設計実装-groth16-bls12-381-の-poseidonmerkle32prf-gadget-移植123-完了後`
- HEAD: `183898be6de0da7274715d1d1fe0f80a8906a1d3`
- 関連: `.agent/rules/branch/124-...mdc` §0 / §3 M03d / §4 M05d / §6 G2、
  [M02/M03](m02-m03-feature-contracts.md)、[M04](m04-ci-contract.md)、
  [M05](m05-local-regression.md)、[PR #127 merge verification](pr127-merge-verification.md)

## 1. 環境と実行範囲

| 項目 | 実測値 |
|---|---|
| host | Linux 7.0.0-42-generic x86_64、8 vCPU |
| Docker | **`docker` command not found**（使用不可） |
| macOS / Apple Silicon | **無し**（Linux x86_64 host） |
| Bash（ホスト） | GNU bash 5.3.9(1)-release |
| Bash 3.2（Linux ビルド） | `/tmp/opencode/bash32/install/bin/bash` = 3.2.57(2)-release（x86_64-unknown-linux-gnu）。macOS 標準 `/bin/bash` ではない |
| rustc / cargo | rustc 1.99.1 (58cf8f9c3 2026-10-13) / cargo 1.99.1 (5f94df478 2026-08-27) |
| Nim / nimble | Nim 2.2.12 / nimble 0.24.1 |
| Python | 3.14.4 |
| raw log | `/tmp/opencode/m03d/`（`test-sh.log`、`staging/`、`compat/`、`identity.txt`） |

実施したのは次の範囲で、Docker コンテナ実行と macOS 実機実行は実施できていない。

1. CI package step と同じ `bash test.sh` を Linux host で実行
2. Linux の 3 target bundle に対する release archive staging 検証
3. Bash 3.2 互換の静的監査、`bash -n`、既存 compat harness（Bash 5.3.9 と
   Linux ビルド Bash 3.2.57 の両方）
4. 静的検査（diff/YAML/secret/generated artifact）

## 2. `test.sh` 実行結果（Linux host）

コマンド: `cd /application && bash test.sh`

- 結果: **exit 0 / 所要 469 秒**
- raw log: `/tmp/opencode/m03d/test-sh.log`
- 実行 phase は CI の `Linux x86_64 (Docker)` job の
  `docker compose exec -T app bash -lc '/application/test.sh'` と同じ
  `test.sh` だが、Docker コンテナ内ではなく Linux host 上での実行である。

| phase | コマンド | 結果 |
|---|---|---|
| Rust tests | `cargo test --locked` | exit 0。20 result 行、**369 passed / 0 failed / 1 ignored**（doc test 1 件のみ ignored）。内訳: lib 327、field_profile 9、groth16_prover 6、halo2_ipa_codec_robustness 14、halo2_multi_fixture 1、halo2_robustness 12。他 13 の条件付き integration test target は 0 tests |
| native archive staging + split | `cargo build --locked --release --lib` → `build_archives.py --target linux-x86_64` → `--verify` | exit 0。**34 archives + manifest.json**。verify: **658 unique objects / 159 C ABI roots / 54,535,172 bytes** |
| wasm32-unknown-unknown archive staging + split | `cargo build --locked --release --lib --target wasm32-unknown-unknown` → `build_archives.py` | exit 0。**34 archives + manifest.json**。manifest: 33 algorithms、159 symbolOwners、objectCount 合計 616、size 合計 31,573,106 bytes。staging object 数 1,203 |
| wasm32-wasip1 archive staging + split | 同上（target `wasm32-wasip1`、`NM`/`AR` は llvm-nm/llvm-ar） | exit 0。**34 archives + manifest.json**。manifest: 33 algorithms、159 symbolOwners、objectCount 合計 602、size 合計 31,411,444 bytes。staging object 数 1,094 |
| vendor sync | `sync_bundle`（3 target） | 3 target とも `src/rustcrypto/vendor/rustcrypto-ffi/<target>/release` に 34 archives + manifest（計 35 file）。旧集約 `librust_crypto_ffi.a`・target 名付き旧 archive なし。manifest は 34 archives / 159 roots / version 0.3.2 |
| Nim tests | `nimble test -y` | exit 0。**6 test binary をコンパイル、45 suites、330 `[OK]`**、`Success: All tests passed`。内訳: `test_algorithm` 310 `[OK]`/41 suites、`test_bitcoin` 6/1、`test_ethereum` 7/1、`test_jwt` 2/1、`test_lightning` 5/1。`test_bulletproofs_r1cs` はコンパイル・実行成功だが既定構成では出力 `[OK]` 0 件（`rustcryptoBulletproofsR1csPoc` 条件付き） |
| Nim exec smoke | `nim r --hints:off --warnings:off --path:src ci/rustcrypto_exec_smoke.nim` | exit 0（出力なし、SHA-256 `abc` KAT の doAssert 成功） |
| opt-in lean | `RUSTCRYPTO_LEAN=1` 時のみ | 今回未設定のため未実行（M05 の lean gate 証跡は別途維持） |

補足:

- 出力された warning は既存のもの（legacy Groth16/BN254 deprecated warning、
  `groth16_fixture` の unused import、wasm lib の unused imports/function）で、
  FAIL ではない。
- 3 target とも既定 build のため opt-in の `groth16_bls12381` /
  `groth16_bls12381_prover` / `bulletproofs_r1cs` / lean / `zakura` archive は
  含まれない（ログに "optional algorithm ... not present in this build"）。

## 3. staging 実 target

コマンド:

```sh
RUSTCRYPTO_STAGE_REAL_TARGETS="linux-x86_64 wasm32-unknown-unknown wasm32-wasip1" \
RUSTCRYPTO_STAGE_REQUIRE_REAL=1 \
bash ci/test_release_archive_staging.sh
```

- 結果: **exit 0 / 所要 23 秒 / 19 case PASS**
- raw log: `/tmp/opencode/m03d/staging/release-staging.log`
- `PASS`: manifest-first-many-entries、manifest-last、missing-manifest、
  old-aggregate-archive、lookalike-manifest-name、truncated-tarball、
  grep-inspection-failure、manifest-grep-failure、
  target-named-legacy-archive、symlink-member-rejected、
  missing-declared-archive、checksum-mismatch、extra-entry、
  duplicate-entry、checksum-generation-failure、stale-outputs-removed、
  successful-staging、real-bundle-smoke、invalid-arguments。
- `RUSTCRYPTO_STAGE_REQUIRE_REAL=1` のため 3 target の
  `<target>/release/manifest.json` が存在しない場合は fail する。今回の
  `real-bundle-smoke` は `test.sh` が生成した 3 target を実際にコピーし、
  tarball staging・checksum 検証・展開後 validator・manifest 検証まで
  `PASS` した（Linux staging の 3 target 確認）。
- 同一性: M05 gate 39 は同じ script を `RUSTCRYPTO_STAGE_REAL_TARGETS=linux-x86_64`
  で実行し 19 case PASS。今回は同じ script/19 case のまま Linux Linux bundle
  3 target に拡張した。M05 gate 26（archive split 34/34/34、各 159 roots）および
  M05d の package/feature regression と矛盾しない。

## 4. Bash 3.2 boundary 監査

### 4.1 静的構文監査

対象: `test.sh` と `ci/*.sh` 全 69 本（合計 70 本）。

検査した Bash 4+ 専用構文:

- `mapfile` / `readarray`
- `${var,,}` / `${var^^}`（大文字小文字変換）
- `declare -A`（連想配列）、`local -n` / nameref
- `wait -n`
- `;;&`
- `coproc`
- 負の配列 index（`${arr[-1]}` 等）
- `shopt -s globstar` 前提
- 追加で `&>>`、`|&`、`${var@Q}` 等

結果:

- 実コードでの該当構文は **0 件**。ヒットしたのは
  `ci/test_plonky3_framework_boundary_compat.sh` のコメント行（L20–21、
  「これらを使わない」という説明）のみで、誤検出として除外した。
- `bash -n`（Bash 5.3.9）: 70/70 OK。
- `bash -n`（Linux ビルド Bash 3.2.57）: `test.sh`・
  `ci/test_plonky3_framework_boundary.sh`・
  `ci/test_plonky3_framework_boundary_compat.sh`・
  `ci/test_release_archive_staging.sh`・
  `ci/check_release_archive_listing.sh`・
  `ci/stage_rustcrypto_ffi_release.sh`・
  `ci/validate_rustcrypto_ffi_bundle.sh` を含む全 `ci/*.sh` + `test.sh`
  が OK（失敗 0）。
- 実際の非互換は見つからなかったため、`test.sh` / `ci/*.sh` の修正は
  **行っていない**。

### 4.2 compat harness 実行

1. `bash ci/test_plonky3_framework_boundary_compat.sh`（Bash 5.3.9）
   - exit 0、summary **pass=15 fail=0 skip=0**、`ok:` 165、所要 950 秒。
   - raw log: `/tmp/opencode/m03d/compat/compat-bash5.log`。
   - 初回は Bash 3.2 検証と並列実行したため、両者の nimble が共有
     `~/.nimble/buildtemp` を競合し、T02 の `nim-install-inventory` が
     環境要因で SKIP した（harness 自体は PASS）。T02 を逐次再実行し、
     `PASS nim-install-inventory`、summary pass=9 fail=0 skip=2 を確認
     （`/tmp/opencode/m03d/compat/t02-bash5-rerun.log`、61 秒）。
2. Linux ビルド Bash 3.2.57 での実行（クリーン単独実行）
   - コマンド:
     `PLONKY3_BOUNDARY_BASH=/tmp/opencode/bash32/install/bin/bash PLONKY3_BOUNDARY_REQUIRE_BASH32=1 /tmp/opencode/bash32/install/bin/bash ci/test_plonky3_framework_boundary_compat.sh /tmp/opencode/m03d/compat/bash32-clean`
   - 結果: **exit 0 / 所要 897 秒 / summary pass=15 fail=0 skip=0 / `ok:` 165**。
   - `selected_bash_version=3.2.57(2)-release`、
     `harness_bash_version=3.2.57(2)-release`、`require_bash32=1` を満たす。
   - 全 15 case（T01–T12、SMOKE）で `nim-install-inventory` も `PASS`。
   - raw log: `/tmp/opencode/m03d/compat/compat-bash32-clean.log`、
     report: `/tmp/opencode/m03d/compat/bash32-clean/`。

### 4.3 未実行・限界

- **macOS 標準 `/bin/bash`（Apple 提供 Bash 3.2.57）は未実行**。
  今回動いたのは Linux x86_64 向けにビルドされた Bash 3.2.57 であり、
  Darwin / macOS の filesystem・toolchain・locale・Apple Bash 実機そのもの
  ではない。よって「macOS Bash 3.2 実機 PASS」とは表示しない。
- `test.sh` 本体を Bash 3.2 で実行することはしていない（3.2 での `bash -n` の
  み）。macOS arm64 の `./test.sh` は M06 の macOS runner で確認する。
- macOS 固有の `rustup component add llvm-tools-preview`、
  `find_llvm_tool` による Mach-O 用 llvm-nm/llvm-ar 解決、macos-arm64
  archive split、Apple Silicon Nim リンク・exec smoke、macos-arm64
  staging はすべて未実行。

## 5. Docker / macOS 実機が M06 CI で必要な理由と再開条件

### 5.1 未実行の gate

- **Linux Docker package**: 本環境に `docker` がないため、
  `docker compose build app` / `docker compose up -d app` /
  `docker compose exec -T app bash -lc '/application/test.sh'` は実行できない。
  host 上の `bash test.sh` は CI と同じスクリプトを動かした代替証跡だが、
  Dockerfile、コンテナ内ツールチェーン、bind mount 所有者、コンテナ内 clang の
  wasm クロスビルドを検証したことにはならない。
- **macOS arm64**: runner 自体が無い。F04 の共通原因（example の
  `required-features`）は M03 で修正済みだが、Apple Silicon native
  `./test.sh`、system Bash 3.2 boundary、macos-arm64 staging は M06 の
  `macos-15` job でしか確認できない。

### 5.2 再開条件

M06 で以下がすべて成功し、run URL / job / step / ログを記録するまで
M03d を完了にしない。

1. maintainer が M01–M05 の変更を commit/push し、PR #127 の新しい
   `pull_request` workflow を起動する（`git add` / `git commit` は本サブ
   エージェントでは禁止のため未実行）。
2. `Linux x86_64 (Docker)` job:
   - `docker compose build app`、`docker compose up -d app`
   - `docker compose exec -T app bash -lc '/application/test.sh'` の全 phase
     （Rust tests、native/wasm32-unknown/wasip1 archive split、vendor sync、
     Nim tests、exec smoke）
   - 3 target の `RUSTCRYPTO_STAGE_REAL_TARGETS` + `RUSTCRYPTO_STAGE_REQUIRE_REAL=1`
     staging
3. `macOS arm64 (Apple Silicon)` job:
   - `./test.sh`（F04 解消、Apple Silicon native Rust/Nim）
   - `/bin/bash ci/test_plonky3_framework_boundary_compat.sh` with
     `PLONKY3_BOUNDARY_BASH=/bin/bash`、
     `PLONKY3_BOUNDARY_REQUIRE_BASH32=1`
   - `RUSTCRYPTO_STAGE_REAL_TARGETS=macos-arm64` +
     `RUSTCRYPTO_STAGE_REQUIRE_REAL=1` staging

## 6. 静的検査と変更

| 検査 | 結果 |
|---|---|
| `git diff --check` | exit 0 |
| `bash -n` | Bash 5.3.9 で 70/70 OK、Bash 3.2.57 でも全対象 OK |
| YAML parse | `.github/workflows/test.yml` / `.github/workflows/release.yml` OK |
| secret / generated artifact | tracked への新規混入なし（既存 fixture `rustcrypto-ffi/tests/fixtures/rsa2048-cert.pem` は既存 test 用証明書）。作業ツリーに `target/`・`dist/`・`vendor/` の tracked 変更なし |
| 作業ツリー | 本作業で追加したのは `docs/engineering/m03d-package-macos-prep.md` のみ。 `test.sh` / `ci/*.sh` / `src/*` / tests / examples / `Cargo.toml` / docs/README / `.agent/rules` は未変更。親セッションによる `docs/engineering/pr127-merge-verification.md` の既存差分は触っていない |

修正の有無: **Bash 3.2 非互換は検出されず、test.sh / ci/*.sh の修正は無し**。
残課題は Docker コンテナ実機、macOS arm64 実機、Apple system Bash 3.2、
macOS staging の M06 CI 確認である。

## Bash 3.2.57 での `test.sh` 実行（追加、2026-12-14）

Linux x86_64 向けにビルドした GNU bash 3.2.57(2) で `test.sh` 全体を実行した。

```sh
/tmp/opencode/bash32/install/bin/bash test.sh
# BASH32_TEST_SH_EXIT=0
```

- `cargo test --locked`: 327 + 9 + 6 + 14 + 1 + 12 = 369 passed / 0 failed / 1 ignored。
- native / wasm32-unknown-unknown / wasm32-wasip1 の archive split、vendor sync、
  `nimble test -y`（All tests passed）、exec smoke まで exit 0。
- FAIL / error / panic は検出されず。Bash 3.2 の `bash -n` だけでなく実 script 実行でも
  互換性を確認した。
- ただしこれは **Linux ビルドの Bash 3.2** であり、macOS 標準 `/bin/bash` 実機の
  PASS ではない。Docker/macOS 実機 gate は M06 の CI で確認する。
