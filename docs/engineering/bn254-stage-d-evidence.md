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

## 3. 初回実装時点の検証結果（履歴・再監査前）

> 本節は初回実装・R01〜R03 再監査前の記録であり、最終変更状態の結果として流用しない。
> 最終変更状態の検証は §6、再監査の修正内容は §7 を参照する。Rust source と fixture は
> `38d2592..7cb6643` で変更していないため、本節の Rust 内部 KAT/negative のうち
> 最終 tree で再実行していない項目は同一 source の既存証跡として扱う。

| ID | 検証 | command | 結果 |
|---|---|---|---|
| V01 | 境界 inventory / gate | `bash ci/test_migration_priority.sh` / `--self-test` | **PASS**（self-test 53 checks / 0 failures、boundary + closure + source audit） |
| V02 | synthetic negative self-test | `bash ci/test_migration_priority.sh --self-test`、`bash ci/test_retired_bn254_rejection.sh` | **PASS**（混入・退役・validator synthetic rejection） |
| V03 | Cargo dependency closure / feature contract | `bash ci/test_feature_contract.sh`、`cargo metadata --locked`、`cargo tree --locked` | **PASS**（36 checks、default/full/minimal/plonky3/zakura/BLS に `ark-bn254` なし、`minimal,bn254` は ark-bn254/ff/ec のみ、退役 feature 8 種 unknown feature 失敗） |
| V04 | Rust crate check/test | `cargo check --locked --lib` 各 profile、`cargo test --locked --lib`、`cargo test --locked --lib --no-default-features --features minimal,bn254`、`field_profile_boundaries` | **PASS**（default live 157 passed / bn254 36 passed / field_profile 7+10 passed） |
| V05 | archive / manifest / policy | `bash ci/test_archive_split.sh`、`bash ci/validate_rustcrypto_ffi_bundle.sh`、`bash ci/check_release_archive_listing.sh`、`bash ci/test_release_archive_staging.sh` | **PASS**（standard 25 archives / 129 roots、独立 bn254 4 archives / 8 roots、退役 ID/root/profile 拒否） |
| V06 | standalone BN254 positive S1/S2/S3 | `bash ci/test_bn254_standalone.sh` | **PASS**（native bundle/consumer、`tests/wasi/bn254_suite.nim` 35 cases Native + WASI、Bare Wasm final link 109,944 bytes / sha256 `46357ad30f6d7fd61103d93d290498183233cb717955e5fb51bda74d8e258d97`） |
| V07 | retired API/feature/define/module rejection | `bash ci/test_retired_bn254_rejection.sh` | **PASS**（retired Cargo features unknown-feature、旧 define warning+compile error alone/combined、旧 module removed diagnostic、validator synthetic rejection、assets/workflows scan） |
| V08 | local distribution / fresh consumer / stale cache | `bash ci/test_release_consumer.sh`（source build）および `--no-prepare-archives --with-bn254`、`ci/stage_rustcrypto_ffi_release.sh` + `ci/verify_release_dist_identity.sh` | **PASS**（standard-only install の BN254 fail-closed、standard+bn254 共存 install、resolver 分離、consumer compile/run、stale legacy cache 未使用、standard/BN254 3 target staging identity OK） |
| — | S1 Native standard | `bash ci/test_native.sh`（`nimble test -y` 経由） | **PASS**（release: modules=5 suites=32 passed=240 failed=0 / inventory 240） |
| — | S1 Native bn254 delta | `RUSTCRYPTO_TEST_PROFILE=bn254 bash ci/test_native.sh` | **PASS**（bn254: 35 passed / failed=0） |
| — | S2 WASI standard | `WASI_SDK_PATH=... WASMER=... nimble testWasi` | **PASS**（algorithm 220 / roots 20、Wasmer exit 0、inventory PASS） |
| — | S2 WASI bn254 | `bash ci/test_bn254_standalone.sh` section 6 | **PASS**（35 cases、Wasmer exit 0、inventory PASS） |
| — | S2 WASI 全プロファイル | `WASI_SDK_PATH=... WASMER=... bash ci/test_wasi_profiles.sh` | **PASS**（bn254 / BLS verifier+prover / Zakura+verify-only / Bulletproofs / Plonky3 app+verify-only / FRI migration / Native↔WASI proof interop 全方向 / T15 entropy fault） |
| — | S3 Bare Wasm standard | `nimble buildWasm` | **PASS**（probe.wasm 145,382 bytes / sha256 `07ff71093a1fc701eeb9c9e6d15327ebfad185a7ab18cb2367fea91ece4672c3`、imports 0） |
| — | S3 Bare Wasm 全プロファイル | `bash ci/build_bare_wasm_profiles.sh` | **PASS**（standard / bn254 / BLS verifier / bulletproofs / plonky3-app / plonky3-app-verify-only / zakura / zakura-verify-only の final link・static validation・archive coverage 全適用 profile PASS、build/link-only） |
| — | field_profile pure codec / C ABI | `bash ci/test_field_profiles.sh`、`bash ci/test_field_profiles_c_header.sh` | **PASS**（ID=1 pure codec、標準符号境界、C header smoke） |
| — | fail-closed / prepared bundle / contracts | `bash ci/test_fail_closed_contract.sh`、`bash ci/test_prepared_bundle_contract.sh`、`bash ci/test_proof_interop_contract.sh`、`python3 ci/test_ci_consolidation.py`、`python3 ci/test_contract_cleanup.py`、`python3 ci/audit_test_entrypoints.py`、`python3 ci/test_validate_test_cases.py`、`python3 ci/test_shared_archive_concurrency.py`、`bash ci/test_toolchain_contract.sh`、`bash ci/test_wasi_artifacts.sh` | **PASS** |
| — | Plonky3 boundary compat | `bash ci/test_plonky3_framework_boundary_compat.sh` | **PASS**（summary pass=15 fail=0 skip=0） |
| — | 新方式 API: Zakura/Pasta IPA | `bash ci/test_zakura.sh --native-only` | **PASS**（Native Rust/Nim/external-circuit canister link、verify-only canister build PASS） |
| — | 新方式 API: Groth16/BLS12-381 v2 | `bash ci/test_groth16_bls12381.sh` | **PASS**（verifier/prover/hash gadget/prepared key/C ABI/v1 reject/fuzz/Nim、wasm archive closure） |
| — | 新方式 API: PLONK → FRI/Ipa migration | `bash ci/test_plonk_bn254_migration.sh` | **PASS**（Native↔WASI fresh proof exchange 9×両方向、FRI verify-only Native/WASI 9 cases ×2、Bare verify-only 2,491,693 B / sha256 `0ef2bf69a61e5334125266eea239712a1b9caf933ceb88cfc4d83f8e0fee5033` link-only、FRI fixture pin 再生成後） |
| — | 新方式 API: Halo2 KZG → FRI/Ipa migration | `bash ci/test_halo2_kzg_migration.sh` | **PASS**（Rust prover 20 / verify-only 14、Native/WASI consumer emit/verify、Native↔WASI interop、Bare verify-only 1,276,884 B / sha256 `14b82c774db84613922533b959bbdbf49f9227b1c15662e7add42b91b59e6376` link-only） |
| — | Nimble task | `nimble buildRustFfiBn254` | **PASS**（native/wasm32-unknown-unknown/wasm32-wasip1 の bn254 bundle を生成・validate・sync） |
| V09 | docs / coverage / branch rule | 実装・docs・inventory・branch rule の整合監査、`git diff --check`、`ci/test_migration_priority.sh --static-only`、`ci/validate_test_cases.py` / validator tests | **PASS**（62 allowlist entries、retired token scan、inventory 58 modules / 484 cases、最終差分監査） |

## 4. 生成成果物（ローカル、staged）

`rustcrypto-ffi/dist/` / `src/rustcrypto/vendor/rustcrypto-ffi/` のローカル
生成物は再現可能な staging 出力であり、公開 release ではない。
最終検証 HEAD `7cb6643` の状態で 2026-12-18 15:00:48〜15:01:00 UTC に
`bash ci/stage_rustcrypto_ffi_release.sh rustcrypto-ffi/dist <target> 0.4.0
standard|bn254` を3 targetずつ実行し、`bash ci/verify_release_dist_identity.sh
--dist rustcrypto-ffi/dist --version 0.4.0 --targets
"linux-x86_64 wasm32-unknown-unknown wasm32-wasip1" --policy standard|bn254`
が両 policy で **PASS** した（exit 0、prepared-bundle identity revision
`7cb6643021e43acedd27c8c08aff69f42336c3e0`）。ローカル staged tarball の
最終 SHA-256（`/tmp/r03-extra/hashes.log`）:

- standard:
  - `rustcrypto-ffi-v0.4.0-linux-x86_64.tar.gz`: `1f9254a91a44825d6886f190c04edd81b18fdaaab59c1d47fdbbc773efe5c7f7`
  - `rustcrypto-ffi-v0.4.0-wasm32-unknown-unknown.tar.gz`: `8e0bf01cfa8af047790f4fd6fc9402cef038f7011e598e0f67b6bb52538bdc64`
  - `rustcrypto-ffi-v0.4.0-wasm32-wasip1.tar.gz`: `1b9e70c5b83260842dfd8be2b5e2cc1be883c60a6ff3103b24e4a4e78a882611`
- independent BN254（profile `bn254`、4 archives / 8 roots）:
  - `rustcrypto-ffi-bn254-v0.4.0-linux-x86_64.tar.gz`: `dd972dda63a6755f7bb244724a4763699d418fa57364f7b5a40a6aa843432593`
  - `rustcrypto-ffi-bn254-v0.4.0-wasm32-unknown-unknown.tar.gz`: `2708f04813919cc34679cf3087213fd51528357c3fa80002a89dbf007de2520a`
  - `rustcrypto-ffi-bn254-v0.4.0-wasm32-wasip1.tar.gz`: `5840163261e84de787304e4619f687ec71fb67da43d083a3dc016a97ee09a03d`
- standard bundle: 25 archives / 129 roots。独立 BN254 bundle: 4 archives / 8 roots。
- 各 tarball は manifest/archive の byte-for-byte identity を準備済み identity
  sidecar（`rustcrypto-ffi/dist/.build-identity/<target>/<profile>.json`）で検証済み。
  初回実装時点の旧 staged hash は履歴であり、最終 tree の値として扱わない。

## 4.1 過去 release / 履歴保持

- tracked の過去 release asset（tarball/sha256）は存在せず、既存 git tags
  `v0.1.2`〜`v0.3.2` は変更していない。`docs/releases/v0.4.0.md` のみ #129 の
  現行 0.4.0 仕様へ同期した。
- 退役 backend の実装・generator/verifier・archive/C ABI は現行 tree に戻していない。
  拒否テスト用の最小 inert negative vector は `examples/*/tests/inert_negative/` に
  分離保持し、機能 fixture と混在させていない。
- dependency cleanup により更新された FRI migration fixture/pin は現行 revision の
  再生成物として同期し、旧 benchmark JSONL は履歴として未改変で保持した。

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

## 7. 再監査中の失敗と修正（履歴）

- **R01**: Contract に WASI runtime が混入していたため `ci/test_bn254_standalone.sh --contract-only`
  を導入し、Contract と standalone/retired gate を共有 archive lock で保護。cleanup が共有
  BN254 bundle/vendor/identity を削除しないよう修正した（旧 session 記録・HEAD `4c58a10`）。
- **R02**: Cargo closure を 18 profiles × 3 targets × 2 edge sets の 108 cells、逆依存・
  retired package 禁止、`ci/test_cargo_closure.py` 7 tests まで拡張した（HEAD `4c58a10`）。
- **R03 初回実行（12:59〜13:14）**: `core` / `zkp-a` は PASS。`zkp-b` は path-based fresh consumer
  の出力先が既定で repo 内 `build/ci-native-profiles` になっていたため FAIL
  （`/tmp/r03-verify/native-zkpb.log`、`/tmp/r03-verify/status`）。`ci/test_native_profiles.sh`
  の既定先を repo 外 `${TMPDIR:-/tmp}/opencode/ci-native-profiles` に変更した。
- **R03 修正後初回（14:12）**: `zkp-b` は fresh consumer を通過したが、bundle tamper が
  複製先 manifest の profile 不一致を checksum より先に診断し FAIL。複製 manifest の
  profile のみを一時 profile 名へ合わせる修正を入れ、再実行で PASS。Contract は source-build
  mode で zkp-a が残した `dist/linux-x86_64/release`（full+zakura）を標準として検証し FAIL
  （`/tmp/r03-verify/contract.log`）。Contract の source-build mode で phase1 の標準 release
  bundle を明示再構築し、`RUSTCRYPTO_CONTRACT_REUSE_STANDARD=1` では release 再利用を維持する
  よう修正。さらに compat harness の再利用出力ディレクトリで T12 の旧 symlink が残る問題と、
  `test_migration_priority.sh` cleanup が共有 BN254 bundle/vendor/identity を削除する問題を修正した。
- 上記修正後の最終実行は 14:12:47〜14:57:05（加えて 14:57:53〜15:01:00 の追加 contract /
  identity 検証）で全件 exit 0。R03.1〜R03.3・T06/T07・§7 DoD・最終終了条件を満たし、
  未完了・未検証項目は 0。branch rule と本 evidence、inventory、capability table、release notes、
  最終差分監査を同期した。
