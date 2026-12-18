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
| 基準 HEAD | `7820b38dd55051408be3069b6d07c0876b9a4db2` |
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

## 3. 検証結果（実行済み）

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
`bash ci/stage_rustcrypto_ffi_release.sh rustcrypto-ffi/dist <target> 0.4.0
standard|bn254` の後、`bash ci/verify_release_dist_identity.sh --dist
rustcrypto-ffi/dist --version 0.4.0 --targets "linux-x86_64
wasm32-unknown-unknown wasm32-wasip1" --policy standard|bn254` が両 policy で
**PASS** した。ローカル staged tarball の SHA-256:

- standard:
  - `rustcrypto-ffi-v0.4.0-linux-x86_64.tar.gz`: `66a6f803633cb8cf9caee583270f8337436aa2f7da5cb7cb9aea547a7ecabff0`
  - `rustcrypto-ffi-v0.4.0-wasm32-unknown-unknown.tar.gz`: `c708b9ad1d1f3c25b8bd87b349fe04ced9ca541ec5fe0a1f5f6059d1865988cb`
  - `rustcrypto-ffi-v0.4.0-wasm32-wasip1.tar.gz`: `77ab5b2aec297ce47da868c5cf415ee2235cc1e771949172aa778d9adedfe316`
- independent BN254（profile `bn254`、4 archives / 8 roots）:
  - `rustcrypto-ffi-bn254-v0.4.0-linux-x86_64.tar.gz`: `b132edcbe044f3da184ed22ffdc2832268e5d29288fcc708f87be349cc5c332e`
  - `rustcrypto-ffi-bn254-v0.4.0-wasm32-unknown-unknown.tar.gz`: `2bbdc42be75fc203c8aa7fdeb28e7ef9342b2e524a721c129cf1c77bb29b9531`
  - `rustcrypto-ffi-bn254-v0.4.0-wasm32-wasip1.tar.gz`: `feea6fff0c0cd72dc9497e60c3494d00164ecfb5c83de4d001a9d3e47a9e52ff`
- standard bundle: 25 archives / 129 roots。独立 BN254 bundle: 4 archives / 8 roots。
- 各 tarball は manifest/archive の byte-for-byte identity を準備済み identity
  sidecar（`rustcrypto-ffi/dist/.build-identity/<target>/<profile>.json`）で検証済み。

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
