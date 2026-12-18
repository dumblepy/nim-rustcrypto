# テスト実行経路 生棚卸し（T01）

> **0.4.0 breaking cutover（#129、2026-12-18）追記 — Historical / superseded:**
> 本書は #128 T01 test execution inventory である。本文中の BN254 `bn254-legacy` / `bn254-field-only`、
> `rustcryptoBn254Legacy` / `rustcryptoBn254FieldOnly`、旧 modules / C ABI / archives /
> fixtures / test counts、"BN254 legacy remains" 等の記述は、0.4.0 で退役 backend が
> 完全削除されたため現行仕様ではない。現行契約・実行結果は
> [bn254-stage-d-inventory.md](bn254-stage-d-inventory.md) /
> [bn254-stage-d-evidence.md](bn254-stage-d-evidence.md) と
> [v0.4.0 release notes](../releases/v0.4.0.md) を参照する。

本書は `docs/engineering/test-migration.md` の根拠となる生の棚卸し結果である。
T01 は文書化・棚卸しのみであり、ここに記載したテストを実行した結果ではない。
件数は 2026-12-15 時点の作業ツリーを `find` / `grep` で機械的に確認したもの。

> **注意:** 本書は T01 作成時点のスナップショットである。T07/T08 の JS/ICP 撤去と
> CI 再構成により、workflow job 数・Nimble task 数・ci/web のファイル数は現在
> 異なる。最新の変更と保持理由は
> [`js-test-removal-report.md`](https://github.com/dumblepy/nim-rustcrypto/blob/eb3cb10980fc580143a85f2a5448ec319ea4362c/docs/engineering/js-test-removal-report.md) を参照する。

## 1. 機械カウント

| 対象 | 件数 | 確認方法 |
|---|---|---|
| GitHub workflow ファイル | 2 | `.github/workflows/test.yml`, `.github/workflows/release.yml` |
| workflow job | 20 | `test.yml` 18 + `release.yml` 2 |
| `rustcrypto.nimble` の宣言 task | 41 | `grep -cE '^task ' rustcrypto.nimble` |
| うち `test*` / `bench*` task | 33 | `grep -oE '^task [A-Za-z0-9_]+'` の結果から test/bench 接頭辞を抽出 |
| うち build/fetch 系 task | 8 | 上記以外 |
| `ci/` 直下ファイル | 88（T01開始時点） / 92（現在） | `find ci -maxdepth 1 -type f` の結果。並行タスクの未コミット追加 4 ファイルを含む（§4.3） |
| `ci/test_*.sh` | 53（T01開始時点） / 54（現在） | `ls ci/test_*.sh` の結果。並行追加 `ci/test_wasi.sh` を含む |
| `ci/bench*.sh` | 8 | `ls ci/bench*.sh` の結果 |
| `ci/*.mjs` / `ci/*.cjs` | 6 | `find ci -maxdepth 1 -name '*.mjs' -o -name '*.cjs'` |
| `ci/*.nim` | 5 | `bench_lean.nim`, `groth16_bls12381_prf_bench.nim`, `groth16_prover_bench.nim`, `lean_umbrella_smoke.nim`, `rustcrypto_exec_smoke.nim` |
| `tests/test_*.nim` | 58 | `find tests -name 'test_*.nim'`（`tests/test_algorithm.nim` と `tests/algorithm/test_*.nim` を含む） |
| `tests/fixtures/` ファイル | 14 | `find tests/fixtures -type f` |
| `rustcrypto-ffi/tests/*.rs` | 18 | `find rustcrypto-ffi/tests -maxdepth 1 -name '*.rs'`（補助 fixture 4 ファイルを別に含む） |
| `rustcrypto-ffi/src` の `#[cfg(test)]`/`#[test]` ファイル | 72 | `grep -RIlE` で両パターンを個別検索 |
| `examples/*/tests/*.rs` | 27 | `find examples -path '*/target' -prune -o -path '*/tests/*.rs' -print` |
| `web/*/package.json` | 5 | `find web -maxdepth 2 -name package.json` |
| `web/*/package-lock.json` | 3 | `groth16-bls12381-prover`, `groth16-prover`, `hpke-interop` |
| `web/` の JS/TS 実行ファイル（`node_modules`/`target` 除外） | 48 | `.js`/`.mjs`/`.cjs`。`*.d.ts` は型宣言のみ |
| `examples/` の JS（`node_modules`/`target` 除外） | 2 | `zakura-external-circuit-wasi/run.mjs`, `zakura-external-circuit-ic-verifier-prf/smoke.cjs` |
| `rustcrypto-ffi/tools/*.cjs` | 1 | `groth16_bls12381_snarkjs_convert.cjs` |
| リポジトリ全体の JS/TS 実行ファイル（`node_modules`/`target` 除外） | 57 | `web` 48 + `ci` 6 + `examples` 2 + `rustcrypto-ffi/tools` 1 |
| テスト/CI/JS/ICP 関連語を含む `README.md` + `docs/**/*.md`（T01 追加文書を除く） | 126 | `grep -RlE` で関連語を検索 |
| `test.yml` / `release.yml` / nimble / 他 ci script から参照されない `ci/test_*.sh` | 6 | 下記 §8 |

## 2. Workflow job 一覧

### .github/workflows/test.yml（18 jobs）

| job ID | 実行 step / script |
|---|---|
| `archive-split-native` | `cargo build --locked --release --lib`; `build_archives.py`; `ci/test_archive_split.sh`; `ci/test_field_profiles.sh`; `ci/test_field_profiles_c_header.sh`; `ci/test_feature_contract.sh`; `ci/test_bn254_legacy_optin.sh`; `ci/test_release_archive_staging.sh`（standard, linux-x86_64） |
| `lean-pq` | `ci/test_lean.sh` |
| `zakura` | Node/npm/Playwright/wasm-bindgen install; `ci/test_zakura.sh`; `examples/zakura-external-circuit` `cargo test`; `ci/test_zakura_isolation.sh`; `ci/test_zakura_verifyonly.sh`; `ci/test_zakura_c_header.sh`; `ci/test_zakura_consumer.sh`; `ci/test_zakura_release_tarball.sh`; `ci/test_zakura_wasm_archive.sh`（unknown-unknown と wasip1） |
| `ci-strict-gate-contract` | Node/wasm-bindgen/npm install; `ci/test_strict_gate_contract.sh` |
| `zkp-halo2` | `ci/test_halo2_wasm.sh`; `ci/test_halo2_ipa_wasm.sh` |
| `zkp-poseidon2` | `ci/test_poseidon2_wasm.sh`; `ci/test_poseidon1_wasm.sh`; `ci/test_poseidon2_halo2_wasm.sh` |
| `zkp-plonky3` | `ci/test_plonky3_framework_boundary.sh`; `ci/test_plonky3_framework_boundary_compat.sh`; `ci/test_plonky3_removed_nim_api.sh`; 任意 `ci/test_plonky3_external_git_consumer.sh`; `ci/test_plonky3.sh`; web smoke 非 skip 検査 |
| `zkp-plonky3-application` | `ci/test_plonky3_application.sh`; 必須 runtime 非 skip 検査; `ci/test_plonky3_removed_nim_api.sh` |
| `zkp-plonky3-application-ic` | 例 fixture 生成; `ci/build_plonky3_application_bundle.sh wasm32-unknown-unknown verify-only`; `ci/test_plonky3_application_ic.sh` |
| `zkp-bulletproofs` | `ci/test_bulletproofs_r1cs.sh` |
| `zkp-groth16` | `ci/test_groth16_web.sh` |
| `zkp-groth16-bls12381` | `RUN_PROFILE_TESTS=1 ci/test_migration_priority.sh`（3 suite の非 0 passed 検査付き）; `examples/bls12381-hash-poc` `cargo test`; `examples/hmac-sha256-poc` `cargo test`; `ci/test_groth16_bls12381.sh` |
| `zkp-groth16-bls12381-web` | `ci/test_groth16_bls12381_web.sh`; `ci/test_groth16_bls12381_prf_web.sh` |
| `zkp-halo2-ipa-web` | `ci/test_halo2_ipa_web.sh` |
| `zkp-halo2-axiom-lint` | `ci/check_halo2_axiom_warnings.sh` |
| `zkp-benchmarks` | `workflow_dispatch` 専用; `ci/benchmarks_branch85.sh` |
| `linux-x86_64-docker-compose` | docker compose build/up; container 内 `test.sh`; container 内 `ci/test_release_archive_staging.sh`（linux-x86_64, wasm32-unknown-unknown, wasm32-wasip1） |
| `macos-arm64-smoke` | `test.sh`; `/bin/bash ci/test_plonky3_framework_boundary_compat.sh`; `ci/test_release_archive_staging.sh`（macos-arm64） |

### .github/workflows/release.yml（2 jobs）

| job ID | 実行 step / script |
|---|---|
| `build-release-asset-linux` | `cargo test --locked`; boundary audit; removed Nim API; external Git consumer; Node/Playwright/wasm-bindgen install; `ci/test_plonky3_fresh_consumer_web.sh`; `ci/test_plonky3.sh`; Rust staticlib 3 target build; per-algorithm archives; standard inventory; opt-in lean/Zakura/BN254 archive build; bundle validation; `ci/test_archive_split.sh`; vendor sync; `nimble test -y`; isolated Nimble consumer install; native static libs 出力; release tarball stage; GitHub Release upload |
| `build-release-macos-arm64` | `cargo test --locked`; LLVM tools install; macOS staging staticlib; macos-arm64 archive build; boundary audit; removed Nim API; manifest validate; archive verify; vendor sync; `nimble test -y`; isolated Nimble consumer install; native static libs; BN254 opt-in builds/tarballs; archive stage; GitHub Release upload |

## 3. Nimble task 全件（41）

### test*/bench* tasks（33）

`testPlonky3ApplicationWeb`, `testPlonky3ApplicationIc`, `testLean`, `testZakura`, `testZakuraExternalCircuit`, `testStrictGateContract`, `testFeatureContract`, `testZakuraExternalRuntime`, `testZakuraExternalRuntimeDev`, `testZakuraIsolation`, `testZakuraVerifyOnly`, `testZakuraWasmArchive`, `testZakuraOrbits`, `testZakuraWeb`, `testZakuraReleaseTarball`, `testZakuraConsumer`, `testZakuraCHeader`, `testZakuraBrowser`, `benchZakuraMatrix`, `testZakuraBento`, `testGroth16Bls12381`, `testGroth16Bls12381Web`, `testGroth16Bls12381PrfWeb`, `testGroth16Bls12381Fuzz`, `benchGroth16Bls12381Opt`, `benchGroth16Bls12381PkDecode`, `testBls12381HashPoc`, `testHmacSha256Poc`, `benchP1P2Composites`, `benchP1P2PrfComposites`, `benchBrowserPrepared`, `benchGroth16Bls12381NimHash`, `testMigrationPriority`

### build/fetch tasks（8）

`fetchRustFfi`, `fetchRustFfiZakura`, `fetchRustFfiBn254Legacy`, `fetchRustFfiBn254FieldOnly`, `buildRustFfiArchives`, `buildRustFfiLocal`, `buildPlonky3ExampleBundle`, `buildRustFfiGroth16Bls12381`

### 未定義の入口（T08 対象）

- `nimble test` は明示 task ではなく Nimble 標準機能に依存している。
- `testWasi` と `buildWasm` task は未定義。
- `before install` で `fetchRustFfi` が走る（Linux x86_64 / macOS arm64）。

## 4. `ci/` 全ファイル分類

### 4.1 `ci/test_*.sh`（T01開始時点 53 + 並行追加 1 = 現在 54）

JS/ICP 実行を含むもの（Node / Playwright / PocketIC / wasm-bindgen / Node WASI）:

- `ci/test_bulletproofs_r1cs.sh`
- `ci/test_groth16_bls12381_prf_web.sh`
- `ci/test_groth16_bls12381_web.sh`
- `ci/test_groth16_web.sh`
- `ci/test_halo2_ipa_external_ic.sh`
- `ci/test_halo2_ipa_external_wasm.sh`
- `ci/test_halo2_ipa_msm_wasm.sh`
- `ci/test_halo2_ipa_wasm.sh`
- `ci/test_halo2_ipa_web.sh`
- `ci/test_halo2_lookup_probe.sh`
- `ci/test_halo2_wasm.sh`
- `ci/test_hpke_web.sh`
- `ci/test_ic_branch85.sh`
- `ci/test_ic_branch88_composite.sh`
- `ci/test_plonky3.sh`（WASI smoke, Node adapter smoke; 一部 Rust/Nim）
- `ci/test_plonky3_application.sh`（親; JS/ICP 子 script を呼ぶ）
- `ci/test_plonky3_application_ic.sh`
- `ci/test_plonky3_application_web.sh`
- `ci/test_plonky3_fresh_consumer_web.sh`
- `ci/test_plonky3_minimal_deps.sh`
- `ci/test_poseidon1_wasm.sh`
- `ci/test_poseidon2_halo2_wasm.sh`
- `ci/test_poseidon2_wasm.sh`
- `ci/test_strict_gate_contract.sh`（Node heredoc で JSON 操作）
- `ci/test_zakura.sh`（`test_zakura_external_runtime.sh` 経由で JS/ICP）
- `ci/test_zakura_browser.sh`
- `ci/test_zakura_external_runtime.sh`
- `ci/test_zakura_web.sh`

JS/ICP 実行を含まないもの（Rust/Nim/build gate/shell）:

- `ci/test_archive_split.sh`
- `ci/test_bn254_legacy_optin.sh`
- `ci/test_feature_contract.sh`
- `ci/test_field_profiles.sh`
- `ci/test_field_profiles_c_header.sh`
- `ci/test_groth16_bls12381.sh`
- `ci/test_groth16_bls12381_fuzz.sh`
- `ci/test_halo2_ipa_codec_robustness.sh`
- `ci/test_lean.sh`
- `ci/test_migration_priority.sh`（静的検査と任意 profiler KAT; JS なし）
- `ci/test_plonky3_bundle_tamper.sh`
- `ci/test_plonky3_external_git_consumer.sh`（Rust/Nim/Python; network 使用）
- `ci/test_plonky3_framework_boundary.sh`
- `ci/test_plonky3_framework_boundary_compat.sh`
- `ci/test_plonky3_fresh_air_consumer.sh`
- `ci/test_plonky3_fresh_consumer.sh`
- `ci/test_plonky3_removed_nim_api.sh`
- `ci/test_release_archive_staging.sh`
- `ci/test_release_consumer.sh`
- `ci/test_zakura_c_header.sh`
- `ci/test_zakura_consumer.sh`
- `ci/test_zakura_isolation.sh`
- `ci/test_zakura_release_tarball.sh`
- `ci/test_zakura_verifyonly.sh`
- `ci/test_zakura_wasm_archive.sh`（build-only）
- `ci/test_wasi.sh`（T01 作業中に並行タスクが追加した未コミット Wasmer/WASI runner。T01 では実行・検証していない）

### 4.2 `ci/bench*.sh`（8）

- `ci/bench_groth16_bls12381.sh`（Rust native）
- `ci/bench_groth16_bls12381_targets.sh`（Node/Chromium/PocketIC 含む）
- `ci/bench_zakura.sh`（Rust native）
- `ci/bench_zakura_matrix.sh`（Rust native）
- `ci/benchmarks_branch85.sh`（Rust native）
- `ci/benchmarks_branch88.sh`（Rust native）
- `ci/benchmarks_halo2_range_lookup.sh`（Rust native + 任意 Node WASI）
- `ci/benchmarks_halo2_range_lookup_sweep.sh`（Rust native + 任意 Node WASI）

### 4.3 その他 `ci/` ファイル

- JS: `halo2_ipa_wasm_smoke.mjs`, `halo2_wasm_smoke.mjs`, `plonky3_wasi_smoke.mjs`, `plonky3_web_smoke.cjs`, `poseidon2_halo2_wasm_smoke.mjs`, `poseidon2_wasm_smoke.mjs`
- Nim: `bench_lean.nim`, `groth16_bls12381_prf_bench.nim`, `groth16_prover_bench.nim`, `lean_umbrella_smoke.nim`, `rustcrypto_exec_smoke.nim`
- Python: `measure_process.py`, `parse_zakura_external_log.py`
- C: `field_profiles_smoke.c`
- build/validate/stage helper: `build_plonky3_application_bundle.sh`, `build_plonky3_example_bundle.sh`, `build_plonky3_fresh_consumer_bundle.sh`, `check_halo2_axiom_warnings.sh`, `check_release_archive_listing.sh`, `stage_rustcrypto_ffi_release.sh`, `validate_rustcrypto_ffi_bundle.sh`, `halo2_ipa_params_artifacts.sh`, `fix_halo2_axiom_warnings.sh`
- データ/allowlist: `bn254_legacy_files.txt`, `plonky3_framework_boundary_allowlist.txt`
- コンパイル済みバイナリ: `lean_umbrella_smoke`, `rustcrypto_exec_smoke`（同名 `.nim` のビルド成果物）
- T01 作業中に並行タスクが追加した未コミットのファイル/ディレクトリ
  （T01 変更ではない）: `ci/build_test_archives.sh`（T03 系 build helper）、
  `ci/build_wasm.sh`（T06 系 S3 gate）、
  `ci/wasi_smoke_fail.nim`、`ci/wasi/sha256_smoke.nim`、
  `ci/lib/wasi_toolchain.sh`、`ci/wasm/{README.md,probe.nim,link_probe.py,validate_wasm.py,freestanding_support.c,freestanding_include/*,import_allowlist.txt,verify_only_forbidden_symbols.txt}`、
  `build/` 生成物。これらは T01 の棚卸し開始時点には存在せず、T01 では内容を
  変更・検証していない。

## 5. `tests/` 棚卸し

### 5.1 Nim テストファイルと suite

| ファイル | suite |
|---|---|
| `tests/test_algorithm.nim` | suite なし（条件 import 集約） |
| `tests/test_bitcoin.nim` | `bitcoin` |
| `tests/optin/test_bulletproofs_r1cs.nim`（旧 `tests/test_bulletproofs_r1cs.nim`） | `Bulletproofs R1CS inspect`, `Bulletproofs R1CS proof envelopes` |
| `tests/test_ethereum.nim` | `ethereum` |
| `tests/test_jwt.nim` | `jwt` |
| `tests/test_lightning.nim` | `lightning` |
| `tests/hpke_interop.nim` | 外部 interop vector 用（suite 宣言なし） |
| `tests/algorithm/test_aesgcm.nim` | `aes-gcm` |
| `tests/algorithm/test_aesgcmsiv.nim` | `aes-gcm-siv` |
| `tests/algorithm/test_argon2.nim` | `argon2` |
| `tests/algorithm/test_bcrypt.nim` | `bcrypt` |
| `tests/algorithm/test_blake2.nim` | `blake2` |
| `tests/algorithm/test_bls.nim` | `bls12-381` |
| `tests/algorithm/test_bn254.nim` | `bn254` |
| `tests/algorithm/test_bn254_field.nim` | `bn254 field-only` |
| `tests/algorithm/test_chacha20poly1305.nim` | `chacha20poly1305` |
| `tests/algorithm/test_ed25519.nim` | `ed25519` |
| `tests/algorithm/test_field_profile.nim` | `field profile codec` |
| `tests/algorithm/test_groth16.nim` | `groth16 bn254` |
| `tests/algorithm/test_groth16_bls12381.nim` | `groth16 bls12-381 verifier` |
| `tests/algorithm/test_groth16_bls12381_prover.nim` | `Groth16 BLS12-381 canonical prover`, `Groth16 BLS12-381 prepared proving key` |
| `tests/algorithm/test_groth16_prover.nim` | `Groth16 prover` |
| `tests/algorithm/test_halo2.nim` | `halo2 kzg bn254 (blake2b, shplonk)` |
| `tests/algorithm/test_halo2_ipa.nim` | `halo2 ipa bn254 (transparent, no trusted setup)` |
| `tests/algorithm/test_halo2_ipa_umbrella.nim` | `halo2 ipa through the rustcrypto umbrella module` |
| `tests/algorithm/test_halo2_multi.nim` | `halo2 kzg bn254 multi-instance-column fixture (blake2b, shplonk)` |
| `tests/algorithm/test_halo2_umbrella.nim` | `halo2 through the rustcrypto umbrella module` |
| `tests/algorithm/test_hkdf.nim` | `hkdf` |
| `tests/algorithm/test_hmac.nim` | `hmac` |
| `tests/algorithm/test_hpke.nim` | `RFC 9180 HPKE Base` |
| `tests/algorithm/test_lean_sphincs.nim` | `leanSPHINCS` |
| `tests/algorithm/test_lean_vm.nim` | `leanVM recursive aggregation` |
| `tests/algorithm/test_lean_xmss.nim` | `leanXMSS ABI sizes`, `leanXMSS durable state`, `leanXMSS cross-process reservation`, `leanXMSS rollback limitations` |
| `tests/algorithm/test_p256.nim` | `p256` |
| `tests/algorithm/test_p384.nim` | `p384` |
| `tests/algorithm/test_passwordhash.nim` | `password-hash` |
| `tests/algorithm/test_pbkdf2.nim` | `pbkdf2` |
| `tests/algorithm/test_pem.nim` | `pem-rfc7468` |
| `tests/algorithm/test_pkcs8.nim` | `pkcs8` |
| `tests/algorithm/test_plonk.nim` | `plonk bn254 (genshi-core profile)` |
| `tests/algorithm/test_plonky2.nim` | `plonky2 goldilocks` |
| `tests/algorithm/test_plonky3_app.nim` | `application profile constants`, `application hash fixed digests`, `generic AIR identity handling`, `unknown AIR, revision and non-canonical inputs`, `structural envelope validation`, `RCP3PUB2 public-value encoding`, `descriptor inspection`, `fixture-backed verification` |
| `tests/algorithm/test_plonky3_app_coexistence.nim` | `generic and example modules coexist` |
| `tests/algorithm/test_plonky3_app_provider.nim` | `generic provider positive operations`, `provider cap and identity mismatches`, `optional provider capabilities` |
| `tests/algorithm/test_plonky3_app_typed.nim` | `typed status contract and constants`, `typed constructors validate canonical shape`, `typed envelopes delegate without skipping checks` |
| `tests/algorithm/test_plonky3_app_verify_only.nim` | `verify-only example provider` |
| `tests/algorithm/test_poseidon.nim` | `poseidon bn254` |
| `tests/algorithm/test_poseidon2.nim` | `poseidon2 bn254` |
| `tests/algorithm/test_poseidon2_umbrella.nim` | `poseidon2 through the rustcrypto umbrella module` |
| `tests/algorithm/test_rsa.nim` | `rsa` |
| `tests/algorithm/test_schnorr.nim` | `schnorr` |
| `tests/algorithm/test_scrypt.nim` | `scrypt` |
| `tests/algorithm/test_secp256k1.nim` | `secp256k1` |
| `tests/algorithm/test_secp256k1_ecdsa_der.nim` | `secp256k1 ecdsa der` |
| `tests/algorithm/test_sha256.nim` | `sha256` |
| `tests/algorithm/test_sha3.nim` | `sha3 and keccak` |
| `tests/algorithm/test_x509.nim` | `x509` |
| `tests/algorithm/test_zakura.nim` | `Zakura` |
| `tests/algorithm/test_zkp_scheme_separation.nim` | `zkp scheme separation` |
| `tests/algorithm/utils.nim`, `tests/utils.nim` | ヘルパー |
| `tests/config.nims` | `--path:../src` |

`tests/algorithm/test_plonky3.nim` は存在しない。`ci/test_plonky3.sh` は
`examples/plonky3-legacy-air/nim/test_plonky3.nim` へフォールバックする。

### 5.2 fixtures（14）

`tests/fixtures/groth16_bls12381_rccirb1_legacy.hex`,
`tests/fixtures/groth16_bls12381_snarkjs_v1.hex`,
`tests/fixtures/groth16_bls12381_v1.hex`,
`tests/fixtures/groth16_bn254_v1.hex`,
`tests/fixtures/halo2_ipa_bn254.hex`,
`tests/fixtures/halo2_ipa_external_chain.hex`,
`tests/fixtures/halo2_ipa_poseidon2.hex`,
`tests/fixtures/halo2_ipa_poseidon2_arity12.hex`,
`tests/fixtures/halo2_kzg_bn254_multi_v1.hex`,
`tests/fixtures/halo2_kzg_bn254_v1.hex`,
`tests/fixtures/hpke/base.json`,
`tests/fixtures/plonk_bn254_v1.hex`,
`tests/fixtures/plonky2_v1.hex`,
`tests/fixtures/plonky3_v1.hex`

Rust 側追加 fixture: `rustcrypto-ffi/tests/fixtures/rsa2048-cert.{der,pem}`,
`rsa2048-private-key.der`, `rsa2048-public-key.der`。
生成器候補: `rustcrypto-ffi/examples/*_fixture.rs`,
`examples/plonky3-external-air/examples/fixtures.rs`,
`examples/plonky3-fresh-consumer/examples/fixtures.rs`,
`examples/zakura-external-circuit/examples/gen_prf_unit_fixture.rs`,
`examples/halo2-ipa-external-circuit/examples/generate_fixture.rs`,
`web/groth16-bls12381-prover/examples/fixture_keygen.rs`,
`rustcrypto-ffi/tools/groth16_bls12381_snarkjs_convert.cjs`。

## 6. Rust / examples テスト棚卸し

### 6.1 `rustcrypto-ffi/tests/`（18 rs + 補助 fixture 4）

`bulletproofs_r1cs.rs`, `field_profile_boundaries.rs`,
`groth16_bls12381_ffi.rs`, `groth16_bls12381_fuzz.rs`,
`groth16_bls12381_hash.rs`, `groth16_bls12381_pk_decode_negative.rs`,
`groth16_bls12381_prepared_memory.rs`, `groth16_bls12381_prepared_stress.rs`,
`groth16_bls12381_prover.rs`, `groth16_bls12381_reject.rs`,
`groth16_prover.rs`, `halo2_ipa_codec_robustness.rs`,
`halo2_multi_fixture.rs`, `halo2_robustness.rs`, `plonky3_prf.rs`,
`plonky3_prf_independent_kat.rs`, `zakura_application.rs`,
`zakura_codec_props.rs`。補助 fixture は `rustcrypto-ffi/tests/fixtures/` の
`rsa2048-cert.der`, `rsa2048-cert.pem`, `rsa2048-private-key.der`,
`rsa2048-public-key.der`。

### 6.2 `rustcrypto-ffi/src` の `#[cfg(test)]` / `#[test]`（72）

`aead_common.rs`, `aes_gcm.rs`, `aes_gcm_siv.rs`, `argon2/derive.rs`,
`argon2/phc.rs`, `bcrypt.rs`, `bcrypt_wasm.rs`, `blake2.rs`, `bls.rs`,
`bn254.rs`, `bn254_field.rs`, `bulletproofs_r1cs.rs`,
`bulletproofs_r1cs_ffi.rs`, `ed25519/ops.rs`, `ed25519/pem.rs`,
`ed25519/pkcs8.rs`, `field_profile.rs`, `groth16.rs`,
`groth16_bls12381.rs`, `groth16_bls12381_hash.rs`,
`groth16_bls12381_prover.rs`, `groth16_circuit.rs`, `halo2.rs`,
`halo2_ipa.rs`, `halo2_ipa_params.rs`, `halo2_ipa_registry.rs`,
`halo2_range_lookup.rs`, `hash/sha256.rs`, `hash/sha3.rs`, `hkdf.rs`,
`hmac.rs`, `hpke.rs`, `hpke_tests.rs`, `lean_sphincs.rs`,
`lean_vm/ffi.rs`, `lean_xmss.rs`, `oid.rs`, `p256.rs`, `p384.rs`,
`password_hash.rs`, `pbkdf2.rs`, `plonk_bn254.rs`, `plonky2.rs`,
`plonky3/application.rs`, `plonky3/application_ffi.rs`,
`plonky3/application_hash.rs`, `plonky3/application_merkle.rs`,
`plonky3/application_prf.rs`, `plonky3/application_uint.rs`,
`plonky3/descriptor.rs`, `plonky3/engine.rs`, `plonky3/hash.rs`,
`plonky3/poseidon2_constraints.rs`, `plonky3/security.rs`,
`poseidon.rs`, `poseidon1_halo2.rs`, `poseidon2.rs`,
`poseidon2_chip.rs`, `poseidon2_gadget.rs`, `poseidon2_halo2.rs`,
`rsa.rs`, `schnorr.rs`, `scrypt.rs`, `secp256k1.rs`, `x509.rs`,
`zakura/circuits.rs`, `zakura/codec.rs`, `zakura/external.rs`,
`zakura/ffi.rs`, `zakura/gadget_circuits.rs`, `zakura/registry.rs`

### 6.3 examples のテスト crate / ファイル（全 27）

- `examples/bls12381-hash-poc/tests/bridge_lifecycle.rs`
- `examples/bls12381-hash-poc/tests/neptune_poc.rs`
- `examples/bls12381-hash-poc/tests/reference_kat.rs`
- `examples/halo2-ipa-external-circuit/tests/adapter.rs`
- `examples/hmac-sha256-poc/tests/native_kat.rs`
- `examples/hmac-sha256-poc/tests/r1cs_prf.rs`
- `examples/plonky3-external-air/tests/cubic_air.rs`
- `examples/plonky3-external-air/tests/descriptor_provenance.rs`
- `examples/plonky3-external-air/tests/hash_bearing_composite.rs`
- `examples/plonky3-external-air/tests/prf.rs`
- `examples/plonky3-external-air/tests/prf_unit_real.rs`
- `examples/plonky3-external-air/tests/spend_u128.rs`
- `examples/plonky3-external-air/tests/spend_u128_prf.rs`
- `examples/plonky3-external-air/tests/spend_u128_prf_ffi.rs`
- `examples/plonky3-external-air/tests/spend_u128_prf_matrix.rs`
- `examples/plonky3-fresh-consumer/tests/descriptor_contract.rs`
- `examples/plonky3-fresh-consumer/tests/ffi_contract.rs`
- `examples/plonky3-fresh-consumer/tests/prover_contract.rs`
- `examples/plonky3-fresh-consumer/tests/verify_only.rs`
- `examples/zakura-external-circuit/tests/external_circuit.rs`
- `examples/zakura-external-circuit/tests/ffi.rs`
- `examples/zakura-external-circuit/tests/prf.rs`
- `examples/zakura-external-circuit/tests/prf_independent_kat.rs`
- `examples/zakura-external-circuit/tests/prf_real.rs`
- `examples/zakura-external-circuit/tests/two_path_u128.rs`
- `examples/zakura-external-circuit/tests/two_path_u128_prf.rs`
- `examples/zakura-external-circuit/tests/two_path_u128_prf_matrix.rs`

- `examples/plonky3-legacy-air/src/`: inline `#[cfg(test)]`（`codec_fixture_tests.rs`, `codec_fuzz_tests.rs`, `constraint_tests.rs`, `e2e_tests.rs`, `upstream_refactor_tests.rs` 等）

### 6.4 examples の JS / external consumer / ICP 関連

- `examples/zakura-external-circuit-wasi/run.mjs`（外部 WASI example を Node WASI で実行）
- `examples/zakura-external-circuit-ic-verifier-prf/smoke.cjs`（PocketIC smoke）
- ICP canister example crate:
  `examples/groth16-ic-verifier`, `examples/groth16-bls12381-ic-verifier`,
  `examples/halo2-ipa-ic-verifier`, `examples/halo2-ipa-composite-ic-verifier`,
  `examples/halo2-ipa-poseidon2-ic-verifier`,
  `examples/halo2-ipa-external-circuit-ic-verifier`,
  `examples/plonky3-external-air-ic-verifier`,
  `examples/poseidon2-ic-hash`,
  `examples/zakura-external-circuit-ic-verifier`,
  `examples/zakura-external-circuit-ic-verifier-prf`
- wasm example crate:
  `examples/halo2-ipa-external-circuit-wasm`,
  `examples/plonky3-external-air-wasm`,
  `examples/plonky3-fresh-consumer-wasm`,
  `examples/zakura-external-circuit-wasm`
- non-JS reference / external consumer:
  `examples/plonky3-nim-ic-verifier/`（Nim→C→Wasm link の参考実装）、
  `examples/lean-pq/lean_pq.nim`

## 7. JS / web 実行ファイル全件（57）

### 7.1 `ci/`（6）

`ci/halo2_ipa_wasm_smoke.mjs`, `ci/halo2_wasm_smoke.mjs`,
`ci/plonky3_wasi_smoke.mjs`, `ci/plonky3_web_smoke.cjs`,
`ci/poseidon2_halo2_wasm_smoke.mjs`, `ci/poseidon2_wasm_smoke.mjs`

### 7.2 `web/`（48）

| web dir | JS/TS 実行ファイル | manifest / lock / 備考 |
|---|---|---|
| `web/bulletproofs-r1cs` | `smoke.mjs`, `worker.mjs` | package.json なし |
| `web/groth16-bls12381-prover` | `bench-decode.mjs`, `bench-ic.cjs`, `bench-worker.mjs`, `ic-matrix.cjs`, `ic-smoke.cjs`, `node-prove.cjs`, `node-smoke.cjs`, `page.mjs`, `pkg/groth16_bls12381_browser.js`, `smoke.mjs`, `stress-cache.mjs`, `worker.mjs` | `package.json`, `package-lock.json`（`@dfinity/pic`, `playwright`）; `src/lib.rs`, `Cargo.toml`, `examples/fixture_keygen.rs`, `README.md`, `index.html`, `pkg/*` |
| `web/groth16-prover` | `ic-smoke.cjs`, `node-prove.cjs`, `pkg/groth16_browser.js`, `smoke.cjs` | `package.json`, `package-lock.json`（`@dfinity/pic`, `playwright`）; `src/lib.rs`, `Cargo.toml`, `index.html`, `pkg/*` |
| `web/halo2-ipa-external-circuit` | `page.mjs`, `pkg/halo2_ipa_external_circuit_wasm.js`, `smoke.mjs`, `worker.mjs` | `package.json`（lock なし）; `index.html`, `pkg/*` |
| `web/halo2-ipa-prover` | `page.mjs`, `pkg/halo2_ipa_prover.js`, `smoke.mjs`, `worker.mjs` | `package.json`（lock なし）; `src/lib.rs`, `Cargo.toml`, `index.html`, `pkg/*` |
| `web/hpke-interop` | `browser.js`, `smoke.cjs` | `package.json`, `package-lock.json`（`playwright`, `esbuild`, `hpke-js`） |
| `web/ic-branch85` | `extract-fixture.cjs`, `ic-smoke.cjs` | package.json なし |
| `web/ic-branch88-composite` | `ic-smoke.cjs` | package.json なし |
| `web/ic-external-circuit` | `extract-fixture.cjs`, `ic-smoke.cjs` | package.json なし |
| `web/plonky3-external-air` | `client.mjs`, `entropy-failure-worker.mjs`, `smoke.mjs`, `worker.mjs` | package.json なし; `README.md` |
| `web/plonky3-fresh-consumer` | `smoke.mjs` | package.json なし |
| `web/plonky3-ic` | `smoke.cjs` | package.json なし |
| `web/zakura-external-circuit` | `client.mjs`, `entropy-failure-worker.mjs`, `ic-smoke.cjs`, `pkg/zakura_external_circuit_wasm.js`, `smoke.mjs`, `worker.mjs` | package.json なし; `pkg/*` |
| `web/zakura-prover` | `page.mjs`, `smoke.mjs`, `worker.mjs` | package.json なし; `index.html` |

`package.json` 全 5:
`web/groth16-bls12381-prover/package.json`,
`web/groth16-prover/package.json`,
`web/halo2-ipa-external-circuit/package.json`,
`web/halo2-ipa-prover/package.json`,
`web/hpke-interop/package.json`。
`package-lock.json` 全 3:
`web/groth16-bls12381-prover/package-lock.json`,
`web/groth16-prover/package-lock.json`,
`web/hpke-interop/package-lock.json`。
`node_modules` は上記 3 dir に存在（`groth16-bls12381-prover`,
`groth16-prover`, `hpke-interop`）。

### 7.3 `examples/` + tools（3）

`examples/zakura-external-circuit-wasi/run.mjs`,
`examples/zakura-external-circuit-ic-verifier-prf/smoke.cjs`,
`rustcrypto-ffi/tools/groth16_bls12381_snarkjs_convert.cjs`

## 8. 参照関係の欠落（T01 時点）

- workflow / nimble / `test.sh` / 他 ci script から直接参照がない `ci/test_*.sh`:
  `test_halo2_ipa_external_ic.sh`, `test_halo2_ipa_external_wasm.sh`,
  `test_hpke_web.sh`, `test_ic_branch85.sh`, `test_ic_branch88_composite.sh`,
  `test_release_consumer.sh`（README には記載があるが CI job には未接続）。
- `ci/test_halo2_ipa_external_wasm.sh`, `test_halo2_ipa_external_ic.sh`,
  `test_hpke_web.sh`, `test_ic_branch85.sh`, `test_ic_branch88_composite.sh` は
  JS/ICP 依存の未接続 gate。
- `ci/test_strict_gate_contract.sh` は Node heredoc で JSON を操作している。
- `tests/algorithm/test_plonky3.nim` が存在しない。
- `docs/engineering/wasi-capability-table.md`（ADR-0126 参照）は T01 時点では未作成だった
  （現在は [`wasi-capability-table.md`](wasi-capability-table.md) として存在する。この行は
  T01 スナップショット時点の記録）。
- `rustcrypto.nimble` に `testWasi`, `buildWasm` がない。

## 9. docs / ADR / README 参照

`README.md` と `docs/**/*.md` のうち、テスト実行経路・runtime・fixture・ICP/JS に
言及するファイルは T01 着手時点で 126 件（機械カウント。T01 で追加する
`test-migration.md` / 本書を除く）。主な参照先:

- 方針/サポート: `README.md`, `docs/README.md`,
  `docs/release-artifacts.md`, `docs/ffi-low-level.md`, `docs/zkp-dependencies.md`
- ADR: `docs/adr/ADR-0126-nim-centered-test-platform.md`（新方針、Accepted）,
  `docs/adr/ADR-0125-p2-icp-verify-only-scope.md`,
  `docs/adr/ADR-0114-migration-priority.md`,
  `docs/adr/0097`〜`0124` の各方式 ADR,
  `docs/adr/0106-lean-pq-signatures.md`
- 検証記録/harness: `docs/engineering/t01-cross-runtime-kat.md`,
  `docs/engineering/h3-cross-runtime-matrix.md`,
  `docs/engineering/m04-ci-contract.md`,
  `docs/engineering/s10c-ci-fail-closed.md`,
  `docs/engineering/s10c-test-integration.md`,
  `docs/engineering/browser-pk-cache.md`,
  `docs/engineering/browser-pk-cache-profiling.md`,
  `docs/engineering/prf-secret-handling.md`,
  `docs/engineering/h3-fuzz-robustness.md`,
  `docs/engineering/groth16-bls12381-security-review.md`,
  `docs/engineering/ic-performance.md`
- 各方式ドキュメントの runtime 記述:
  `docs/sha256.md`, `docs/halo2-ipa.md`, `docs/halo2-kzg.md`,
  `docs/poseidon-bn254.md`, `docs/poseidon2-bn254.md`, `docs/groth16-bn254.md`,
  `docs/groth16-prover.md`, `docs/groth16-bls12381.md`,
  `docs/groth16-bls12381-prover.md`, `docs/plonk-bn254.md`, `docs/plonky2.md`,
  `docs/plonky3.md`, `docs/bulletproofs-r1cs.md`, `docs/zakura.md`,
  `docs/lean-sphincs.md`, `docs/lean-xmss.md`, `docs/lean-vm.md`,
  `docs/hpke.md`, `docs/bls12-381.md`, `docs/release-artifacts.md`

T09 でこれらを新方針（Native/WASI/Bare、JS 実行保証廃止、サポート範囲）へ同期する。
旧 ADR は改変せず superseded / historical 扱いとする。

## 10. #122 T13–T20 追加スクリプト / ドキュメント参照（2026-12-16）

本書 §1–§9 は T01 時点のスナップショット（件数・ファイル一覧は当時の履歴）である。
現行の T13–T20 検証入口と関連文書は以下を参照する（旧件数を現行値として扱わない）。

### 10.1 新規・追加スクリプト

- [`ci/test_zakura_entropy_fault.sh`](../../ci/test_zakura_entropy_fault.sh) —
  T15 Native/WASI entropy failure 実行検証と 3 target 製品/verify-only archive の
  test-only hook symbol 不在検査
- [`ci/test_parse_zakura_external_log.py`](../../ci/test_parse_zakura_external_log.py) —
  T13 `external` / `core-prover` / `core-verify-only` cargo log parser（回帰21 tests）
- [`ci/test_zakura_external_verifyonly.sh`](../../ci/test_zakura_external_verifyonly.sh) —
  T16 external 3 profile verify-only consumer（Native/WASI 63 checks 各）と Bare link-only
- [`ci/generate_zakura_verifyonly_fixtures.sh`](../../ci/generate_zakura_verifyonly_fixtures.sh) —
  T16 全12 built-in verify-only public fixture 再生成
- [`ci/validate_zakura_verifyonly_fixtures.py`](../../ci/validate_zakura_verifyonly_fixtures.py) —
  T16 fixture manifest 独立 pin validator（`circuits=12 files=60`）
- [`ci/bench_zakura_execution_modes.sh`](../../ci/bench_zakura_execution_modes.sh) —
  T17 Native worker control / cross-mode interop 計測（34 records）
- [`ci/bench_zakura_highload_profiling.sh`](../../ci/bench_zakura_highload_profiling.sh) —
  T18 k=14 external profiling（83 records）
- 既存更新: [`ci/test_zakura.sh`](../../ci/test_zakura.sh)（T13/T15）、
  [`ci/test_zakura_verifyonly.sh`](../../ci/test_zakura_verifyonly.sh)（T16）、
  [`ci/test_zakura_verifyonly_wasm.sh`](../../ci/test_zakura_verifyonly_wasm.sh)（T16 19 roots）、
  [`ci/test_ci_consolidation.py`](../../ci/test_ci_consolidation.py)（13 tests）、
  [`tests/wasi/inventory.nim`](../../tests/wasi/inventory.nim)（Zakura capability 説明文字列）

### 10.2 新規ドキュメント / ADR と現行件数

- [`docs/adr/ADR-0129-zakura-highload-optin-profile.md`](../adr/ADR-0129-zakura-highload-optin-profile.md) —
  T18 heavy k=14 external opt-in 位置付け・採否
- [`docs/engineering/zakura-resource-admission.md`](zakura-resource-admission.md) —
  T19 weighted budget 1024 units・after lifecycle 計測
- [`docs/engineering/zakura-verifyonly-coverage-122.md`](zakura-verifyonly-coverage-122.md) —
  T16 全12 fixture / external verify-only / Bare 19 roots
- [`docs/engineering/zakura-native-execution-modes.md`](zakura-native-execution-modes.md) /
  [`zakura-native-execution-modes.jsonl`](zakura-native-execution-modes.jsonl) — T17
- [`docs/engineering/zakura-profiling-optimization-122.md`](zakura-profiling-optimization-122.md) /
  [`zakura-highload-profiling-122.jsonl`](zakura-highload-profiling-122.jsonl) — T18
- [`docs/engineering/zakura-evidence-122.md`](zakura-evidence-122.md) §10 —
  T13–T20 現行証跡、[`docs/engineering/README.md`](README.md) と
  [`docs/README.md`](../README.md) に index 更新
- 現行件数（T20 時点）: Rust lib 146 passed / 1 ignored、verify-only lib 122 passed、
  Nim prover suite 13 cases、verify-only suite 9 cases、inventory 66 modules / 514 cases /
  entries 25、external parser 9 required targets（21 regression tests）、
  CI consolidation 13 tests。旧 11 prover / 6 verify-only / inventory 510 等は履歴である。
