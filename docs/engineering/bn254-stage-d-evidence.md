# BN254 Stage D evidence（Branch 129 / 0.4.0）

> 状態: **完了（最終監査 PASS、2026-12-18）**。
> 本書は Branch 129 / Issue #129 の T07 成果物であり、コンテナ内 Ubuntu
> (`linux-x86_64`) で実行した検証の command・toolchain・結果・成果物 hash・
> 未実行/制約を記録する。実装仕様は
> [bn254-stage-d-inventory.md](bn254-stage-d-inventory.md) を参照する。

## 1. 基準環境

| 項目 | 値 |
|---|---|
| リポジトリ | `/application` |
| 初回実装基準 HEAD | `7820b38dd55051408be3069b6d07c0876b9a4db2` |
| 再監査開始 HEAD | `2a03b07656fa7fed77af28a88c9618bad14ed4ab` |
| R03 最終検証 HEAD | `7cb6643021e43acedd27c8c08aff69f42336c3e0`（再監査 R01〜R03 の修正・文書同期を含む。prepared-bundle identity の revision と一致） |
| 最終監査更新差分 | 本書・ブランチルール・`docs/engineering/bn254-cargo-closure-matrix.md` の最終記録のみ（コード・fixture・過去 artifact は不変） |
| 最終検証時刻 | 2026-12-18 12:59〜15:01 UTC（Ubuntu x86_64 Docker コンテナ内） |
| OS / arch | Linux x86_64（開発用 Docker コンテナ内） |
| Rust | `rustc 1.99.1 (58cf8f9c3 2026-10-13)` / `cargo 1.99.1 (5f94df478 2026-08-27)` |
| Nim | `Nim Compiler Version 2.2.12 [Linux: amd64]` |
| Nimble | `v0.24.1` |
| WASI SDK | 35.0+m (LLVM 23.1.6) at `/tmp/opencode/wasi-sdk` |
| Wasmer | 7.6.0 at `/tmp/opencode/wasmer-extract/bin/wasmer` |
| host clang / LLVM / wasm-ld | clang 21.1.8 / LLVM 21.1.8 / wasm-ld 23.1.1 |

## 2. 実装サマリ

- 独立 BN254: Cargo feature `bn254`（`minimal,bn254` 最小）、Nim define
  `rustcryptoBn254`、module `bn254` / `bn254_field`、archive `bn254` /
  `bn254_field`（+ 共有 `field_profile` / `common` の 4 archive）、bundle
  `rustcrypto-ffi-bn254-v0.4.0-<target>.tar.gz` + `.sha256`、Nimble
  `fetchRustFfiBn254` / `buildRustFfiBn254` / `testBn254`。
- 退役: Groth16/BN254、PLONK/BN254、Halo2 KZG/BN254、Halo2 IPA/BN254、
  Poseidon/BN254、Poseidon2/BN254 の Rust/Nim/C ABI/feature/define/example/
  test/fixture/archive/asset/backends を完全削除。退役 7 archive ID と退役
  feature/define/asset は fail closed で拒否する。動作する legacy shim はない。
- 非 BN254 正規 API（#119/#122/#120/#121/#124 の統合済み実装）を再利用:
  Goldilocks/Plonky3 application AIR、Pasta/Zakura、Groth16/BLS12-381 v2、
  HP-3/HP-4 hash。`field_profile` ID=1 は BN254 backend 非依存の pure codec
  として標準 bundle に維持。
- 退役 BN254 backend の Cargo 依存・feature 削除で `rustcrypto-ffi/Cargo.toml` /
  `Cargo.lock` が変わり、`examples/plonky3-external-air/build.rs` の
  `DEPENDENCY_DIGEST` が更新された。影響する現行 FRI fixture / reviewed pin は
  exporter で再生成・独立検証した（PLONK migration FRI manifest sha256
  `4de8ccbf742dbe9d0c73ba7df9cd519f982c6283045eb336976f0bc0d431b8ea`、add
  descriptor `ad5dcba0...` / mul_add `7fff79ca...` / u128 `cd3a0658...`、
  HALO2 KZG migration FRI v2 manifest sha256 `a9848fa6...` / descriptor
  `35ef1898...`）。historical fixture / benchmark JSONL は改変せず、依存は
  変更前の記録であることを各文書に明記した。

初回検証・一時成果物の詳細は [整理前の記録](https://github.com/dumblepy/nim-rustcrypto/blob/129c1ddc1e2452efe2ff759bfdbbc36b8484af47/docs/engineering/bn254-stage-d-evidence.md) を参照する。

## 5. 未実行・制約・非主張

- **macOS arm64 / 別アーキテクチャ実機**: 本 Linux x86_64 コンテナでは未実行。
  release workflow は同一 policy 検証を設定済みだが、本書は実機 PASS を主張しない。
- **GitHub Actions / 公開 release / tag / asset upload / PR / 外部監査**:
  本 Issue の完了条件外であり未実行。workflow はローカルで編集・静的検証のみ。
- **Browser / Node / npm / npx / Playwright / Chromium / Node WASI / JS test /
  wasm-bindgen CLI / PocketIC 実行**: 使用・実行しない（SYW-TEST-005）。
- **Bare Wasm (`wasm32-unknown-unknown`)**: final link / static validation のみで
  あり実行 PASS ではない。
- **性能・監査・PQC**: 本変更は性能を主張せず、独立監査・128-bit security・
  PQ-safe・production 採用を主張しない。BN254 は安全性保証ではなく、独立 opt-in
  の単体 codec / curve validation のみを提供する。

## 6. 再監査 R01〜R03 の最終検証（最終 tree `7cb6643`）

固定 toolchain は Rust/Cargo 1.99.1、Nim 2.2.12、Nimble v0.24.1、Wasmer 7.6.0、
WASI SDK 35.0+m（clang 23.1.6-wasi-sdk、`/tmp/opencode/wasi-sdk`）、Python 3.14.4。
HOST は Linux x86_64。WASI を使うコマンドは
`WASI_SDK_PATH=/tmp/opencode/wasi-sdk` と
`WASMER=/tmp/opencode/wasmer-extract/bin/wasmer` を明示した。以下はすべて最終変更状態で
実行した結果であり、`/tmp/r03-verify/`・`/tmp/r03-verify2/`・`/tmp/r03-extra/` の
ローカル一時ログ（配布 artifact ではない）に基づく。時刻は UTC。

| 実行 | 時刻（start→end） | exit | 結果・件数・ログ |
| --- | --- | ---: | --- |
| `bash ci/test_native_profiles.sh core` | 12:59:36→13:00:36 | 0 | **PASS**。standard release 240 cases（modules 5 / suites 32 / failed 0）、独立 BN254 35 cases（delta inventory 35）。`native-core.log` |
| `bash ci/test_native_profiles.sh zkp-a` | 13:00:36→13:07:17 | 0 | **PASS**。lean（Nim SPHINCS 11 / XMSS 13 / VM 3、Rust 42）、Zakura（Rust prover 146 passed / verify-only 97 passed、Nim 13、isolation、verify-only Nim 9、C header smoke、standalone consumer、release tarball）。`native-zkpa.log` |
| `bash ci/test_native_profiles.sh zkp-b` | 14:12:47→14:40:24 | 0 | **PASS**。Plonky3 fixed（Rust 86 / verify-only 53）、Plonky3 application（boundary、Rust 60+13+10 等、Nim 26/13/17/3/2 と AIR smoke 3、fresh consumer、bundle tamper、fresh AIR consumer。外部 Git consumer のみ明示 SKIP = §4 対象外）、Bulletproofs（Rust 9 / integration 17、Nim 12）、migration priority（108 graph cells・self-test 53 checks+Cargo closure 7・逆依存・standalone/standard consumer、preferred KAT Goldilocks 59 / Pasta 121 / BLS 33 の3 suite非0）、BLSハッシュ/HMAC PoC、Groth16/BLS12-381（summary 17項目 PASS、Nim verifier 15 / prover 21）。`native-zkpb.log` |
| `bash ci/test_contract.sh`（既定 source-build） | 14:40:24→14:56:11 | 0 | **PASS**（全9 phase）。phase1 standard manifest（24 algorithms + common、25 archives / 129 roots）、phase2 field_profile、phase3 C header、phase4 feature contract 36 checks、phase5 runtimeなし contract-only BN254（Native 35、4 archives / 8 roots、tarball、consumer）、phase6 退役拒否＋validator synthetic全件、phase7 Plonky3 boundary compat（T01–T12+SMOKE、15 pass / 0 fail / 0 skip）、phase8 release consumer（standard 3 target 25/129、独立 BN254 3 target 4/8、standard-only/coexistence isolated install・consumer）、phase9 staging（synthetic 18 cases + real 3 target staged）。`contract.log` |
| `bash ci/test_wasi_profiles.sh` | 13:14:23→13:42:28 | 0 | **PASS**。release algorithm 220 / roots 20、BN254 35、BLS verifier 15 / prover 21、Zakura 13 / verify-only 9、Plonky3 app 26/13/17/3/2/3、Bulletproofs 12、外部Zakura consumer Native 56 / WASI 59 / reverse 50・verify-only 63 各、T15 entropy Native/WASI 各3+3（verify-only 3+3）と製品/verify-only archive symbol分離。proof interop は `--profile all` で implemented=5/5 directions=8（BLS 4×両方向、Zakura 12×両方向、Plonky3-app 3×両方向、Bulletproofs 2×両方向、PLONK-FRI 9×両方向）PASS。`wasi-profiles.log` |
| `bash ci/build_bare_wasm_profiles.sh` | 13:42:28→14:06:51 | 0 | **PASS**（build/link/static validation のみ、実行しない）。release 145,382 B / sha256 `07ff7109...`、plonky3-app 25,976 B、plonky3-app-verify-only 25,682 B、bulletproofs_r1cs 239,101 B、bn254 109,944 B / `46357ad3...`、bls-verifier 455,558 B、zakura 75,288 B、zakura-verify-only 1,819,567 B、すべて imports 0・verify_report OK。archive coverage: release 25/25、bn254 4/4、bls-verifier/bulletproofs_r1cs/plonky3-app/plonky3-app-verify-only/zakura 各26/26。`bare-profiles.log` |
| `bash ci/test_bn254_standalone.sh` | 14:06:51→14:07:33 | 0 | **PASS**（full scope）。Native 35 cases、WASI 35 cases、Bare final link 109,944 B / sha256 `46357ad30f6d7fd61103d93d290498183233cb717955e5fb51bda74d8e258d97`・imports 0、4 archives / 8 roots、native tarball/checksum、direct/umbrella consumer。`standalone.log` |
| `nimble test -y` | 14:07:33→14:07:58 | 0 | **PASS**（240 `[OK]`、All tests passed）。`nimble-test.log` |
| `nimble testWasi` | 14:07:58→14:08:51 | 0 | **PASS**（algorithm 220 / roots 20、Wasmer exit 0、inventory PASS）。`nimble-testwasi.log` |
| `nimble buildWasm` | 14:08:51→14:09:00 | 0 | **PASS**（release probe.wasm 145,382 B / sha256 `07ff71093a1fc701eeb9c9e6d15327ebfad185a7ab18cb2367fea91ece4672c3`、imports 0）。`nimble-buildwasm.log` |
| `python3 ci/test_shared_archive_concurrency.py` | 14:56:11→14:56:56 | 0 | **PASS**（14 tests OK）。`shared-lock.log` |
| `python3 ci/test_ci_consolidation.py` | 14:56:56→14:56:57 | 0 | **PASS**（15 tests OK）。`ci-consolidation.log` |
| `python3 ci/test_contract_cleanup.py` | 14:56:57→14:56:57 | 0 | **PASS**（7 tests OK）。`contract-cleanup.log` |
| `python3 ci/test_cargo_closure.py` | 14:56:57→14:56:58 | 0 | **PASS**（7 tests OK）。`cargo-closure.log` |
| `python3 ci/audit_test_entrypoints.py` | 14:09:49→14:09:49 | 0 | **PASS**（`modules=58 cases=484 entries=28`）。`audit-entrypoints.log` |
| `bash ci/test_toolchain_contract.sh` | 14:56:58→14:57:05 | 0 | **PASS**（ALL TOOLCHAIN CONTRACT TESTS PASSED）。`toolchain-contract.log` |
| `bash ci/test_fail_closed_contract.sh` | 14:57:53→15:00:07 | 0 | **PASS**（ALL FAIL-CLOSED CONTRACT TESTS PASSED）。`/tmp/r03-extra/fail-closed.log` |
| `bash ci/test_prepared_bundle_contract.sh` | 15:00:07→15:00:26 | 0 | **PASS**（30 cases）。`prepared.log` |
| `bash ci/test_proof_interop_contract.sh` | 15:00:26→15:00:27 | 0 | **PASS**。`proof-contract.log` |
| `bash ci/test_wasi_artifacts.sh` | 15:00:27→15:00:34 | 0 | **PASS**（WASI artifact contract・trap/status/no-stale）。`wasi-artifacts.log` |
| `python3 ci/test_validate_test_cases.py` / `ci/test_audit_test_entrypoints.py` / `ci/test_check_toolchain.py` | 15:00:34→15:00:35 | 0 | **PASS**（各10 / 5 / 14 tests OK）。`validate-tests.log` / `audit-unit.log` / `toolchain-unit.log` |
| `cd ci/wasm && python3 -m unittest` | 15:00:35→15:00:48 | 0 | **PASS**（77 tests OK）。`wasm-unit.log` |
| `ci/stage_rustcrypto_ffi_release.sh`（standard/bn254、3 targets）+ `ci/verify_release_dist_identity.sh --policy standard` | 15:00:48→15:00:56 | 0 | **PASS**（prepared identity revision `7cb6643`、standard 25 archives / 129 roots、byte-for-byte identity OK）。§4 の final hash参照。 |
| `ci/stage_rustcrypto_ffi_release.sh`（bn254、3 targets）+ `ci/verify_release_dist_identity.sh --policy bn254` | 15:00:56→15:01:00 | 0 | **PASS**（profile `bn254`、4 archives / 8 roots、byte-for-byte identity OK）。§4 の final hash参照。 |

補足:
- 外部 Git consumer のみ `PLONKY3_EXTERNAL_GIT_SHA` 未指定の明示 SKIP（ローカル source/fixture
  の path-based fresh consumer と fresh AIR consumer は実行 PASS）。§4 の対象外として明示する。
- R02 の Cargo closure matrix は `build/ci-cargo-closure/` に 108 cells（18 profiles × 3 targets ×
  2 edge sets）のログを保持し、逆依存 graph も `ark-bn254` と root のみを確認した。追加の
  `cargo check` 6 組（host/WASI/Bare × `minimal,bn254`/`full,bn254`）と host
  `cargo test --locked --no-default-features --features full,bn254 --lib`（168 passed / 0 failed /
  0 ignored）は Rust source 不変の R02 実行証跡（`/tmp/r129-checks/`）を参照し、最終 tree でも
  source/fixture は不変。
- 上記 final table 以外の R01/R02 修正後の同一最終変更状態の gate（`ci/test_plonk_bn254_migration.sh`、
  `ci/test_halo2_kzg_migration.sh`、`ci/test_groth16_bls12381.sh` 等）は変更前後で
  source/fixture に差分がなく、既存 PASS 証跡（旧セッション・HEAD `4c58a10` 相当の同一 source）を
  明示参照する（過去結果を最終実行の新規結果として扱わない）。
