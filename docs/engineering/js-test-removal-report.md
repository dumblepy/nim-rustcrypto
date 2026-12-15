# JavaScript テスト基盤撤去レポート（T07 / T08）

- 対象ブランチ: #128 Nim 中心のテスト基盤再設計
- 実装日: 2026-12-15
- 関連文書: `docs/adr/ADR-0126-nim-centered-test-platform.md`、
  `docs/engineering/test-migration.md`、`docs/engineering/wasi-capability-table.md`、
  `docs/engineering/test-platform-runbook.md`
- 対象環境: Nim 2.2.12 / Rust 1.99.1 / Python 3.14.4 /
  WASI SDK 35 (`/tmp/opencode/wasi-sdk`) / Wasmer 7.6.0
  (`/tmp/opencode/wasmer-extract/bin/wasmer`)

## 1. 結論

- PR/release/manual workflow、`rustcrypto.nimble`、`test.sh`、`ci/` の実行経路から
  Node.js、npm/npx、Playwright、Chromium、wasm-bindgen CLI、Node WASI、PocketIC の
  実行を撤去した。別 workflow への退避は行っていない。
- テスト専用 JS/Web/ICP harness・package manifest/lock・generated JS glue を削除し、
  外部 consumer 向けサンプル 4 ファイルと手動 fixture 変換ツール 1 ファイルだけを
  テスト実行経路外として保持した。
- 旧 `ci-strict-gate-contract` は `ci/test_fail_closed_contract.sh` に置換した。
- `nimble testWasi` は wasm32-wasip1 archive を 1 回だけ準備し、
  `algorithm`（220 tests）と `roots`（20 tests）を順に実行する。
- `test.sh` は S1 Native ゲートとして `ci/test_native.sh` を呼ぶ。
- CI/release は S1 Native / S2 WASI / S3 Bare Wasm を中心に再構成し、
  archive/feature/release staging/release consumer/security contracts を維持した。

## 2. 削除したファイル（94 ファイル）

### 2.1 `ci/`（22 ファイル）

テスト専用 JS wrapper（6）:

- `ci/halo2_ipa_wasm_smoke.mjs`
- `ci/halo2_wasm_smoke.mjs`
- `ci/plonky3_wasi_smoke.mjs`
- `ci/plonky3_web_smoke.cjs`
- `ci/poseidon2_halo2_wasm_smoke.mjs`
- `ci/poseidon2_wasm_smoke.mjs`

純粋な JS/Web/ICP ゲート（16）:

- `ci/bench_groth16_bls12381_targets.sh`
- `ci/test_groth16_bls12381_prf_web.sh`
- `ci/test_groth16_bls12381_web.sh`
- `ci/test_groth16_web.sh`
- `ci/test_halo2_ipa_external_ic.sh`
- `ci/test_halo2_ipa_external_wasm.sh`
- `ci/test_halo2_ipa_web.sh`
- `ci/test_hpke_web.sh`
- `ci/test_ic_branch85.sh`
- `ci/test_ic_branch88_composite.sh`
- `ci/test_plonky3_application_ic.sh`
- `ci/test_plonky3_application_web.sh`
- `ci/test_plonky3_fresh_consumer_web.sh`
- `ci/test_strict_gate_contract.sh`（`ci/test_fail_closed_contract.sh` に置換）
- `ci/test_zakura_browser.sh`
- `ci/test_zakura_web.sh`

### 2.2 `examples/`（2 ファイル）

- `examples/zakura-external-circuit-ic-verifier-prf/smoke.cjs`
- `examples/zakura-external-circuit-wasi/run.mjs`

### 2.3 `web/`（70 ファイル）

`web/` の以下のディレクトリを削除した（tracked file 70、untracked の
`node_modules/`・`target/`・`pkg/` も作業ツリーから除去）。

- `web/bulletproofs-r1cs/`
- `web/groth16-bls12381-prover/`
- `web/groth16-prover/`
- `web/halo2-ipa-external-circuit/`
- `web/halo2-ipa-prover/`
- `web/hpke-interop/`
- `web/ic-branch85/`
- `web/ic-branch88-composite/`
- `web/ic-external-circuit/`
- `web/plonky3-fresh-consumer/`
- `web/plonky3-ic/`
- `web/zakura-prover/`

削除理由: すべてテスト専用の Browser Worker / Node / PocketIC harness、その
package.json・package-lock.json、wasm-bindgen 生成 JS glue、fixture 抽出器、
またはテスト用 Rust adapter だった。リポジトリ内に `package.json`、
`package-lock.json`、`node_modules` は残っていない。

### 2.4 混合 `ci/` script の JS/ICP 部分を削除

以下の混合 script はファイル自体は維持し、JS/ICP 実行部分だけを削除した。

| script | 維持した検証 | 削除した JS/ICP 部分 |
|---|---|---|
| `ci/test_bulletproofs_r1cs.sh` | Rust unit/integration、native fixture、capacity sweep、親子 archive bundle、Nim interop、`native.bin`/`nim.bin` verify、native bench | Node/wasm-bindgen/WebAssembly smoke、`web.bin`/`node.bin` |
| `ci/test_halo2_wasm.sh` | wasm32 archive build/split、Halo2 C ABI symbol 検証、native fixture smoke | Node WASI / WebAssembly runtime smoke |
| `ci/test_halo2_ipa_wasm.sh` | wasm32 archive build/split、Halo2 IPA C ABI symbol 検証、native fixture smoke | Node WASI / WebAssembly runtime smoke |
| `ci/test_halo2_ipa_msm_wasm.sh` | native MSM/arithmetic probe、wasm32-wasip1 build | Node WASI 実行と Node JSON 検証 |
| `ci/test_halo2_lookup_probe.sh` | native lookup probe、native JSON 検証、wasm32-wasip1 build | Node WASI import/memory 監査と実行 |
| `ci/test_poseidon1_wasm.sh` | native Poseidon1 smoke、wasm32-wasip1/unknown-unknown build | Node WASI / WebAssembly 実行 |
| `ci/test_poseidon2_wasm.sh` | wasm32 archive build/split、Poseidon2 C ABI symbol 検証、native smoke | Node WASI / WebAssembly 実行 |
| `ci/test_poseidon2_halo2_wasm.sh` | wasm32-wasip1 build、native prove/verify smoke、native report 検証 | Node WASI 実行と Node report 生成 |
| `ci/test_plonky3.sh` | legacy package Rust tests、native archive/symbol、wasm32 build、Nim legacy wrapper、任意 native bench | Node WASI smoke、wasm-bindgen Node adapter smoke |
| `ci/test_plonky3_application.sh` | framework boundary、Rust/Nim application API/bundles/consumer/tamper/fresh AIR native gates | web Worker / PocketIC / fresh-consumer web 呼び出し |
| `ci/test_plonky3_minimal_deps.sh` | minimal dependency tree 監査、wasm32-unknown-unknown build と 4 MiB size 制限 | wasm-bindgen web/node package 生成、Node smoke |
| `ci/test_zakura_external_runtime.sh` | native C ABI staticlib/symbol、core archive isolation、native 0x2_0004 fixture、verify-only canister build/link closure、任意 native bench | wasm-bindgen adapter、Node/Chromium Worker、Node WASI、PocketIC、JS fixture 依存の Nim smoke |
| `ci/benchmarks_halo2_range_lookup.sh` | native full benchmark、JSON 検証、wall/RSS 記録 | optional Node WASI smoke |
| `ci/benchmarks_halo2_range_lookup_sweep.sh` | native sweep benchmark、JSON 検証、wall/RSS 記録 | optional Node WASI smoke |
| `ci/test_migration_priority.sh` | ADR-0114 boundary/feature/bundle/consumer 検証 | 削除 script 参照の除去、PocketIC 文言の整理 |

### 2.5 削除した JS/ICP ゲートの代替カバレッジ対応

| 削除した旧ゲート | 代替として維持する検証 |
|---|---|
| `ci/test_groth16_web.sh` | Nim `tests/algorithm/test_groth16.nim`・`test_groth16_prover.nim`、Rust `groth16_prover.rs`、`ci/test_bn254_legacy_optin.sh`、`ci/test_migration_priority.sh` |
| `ci/test_groth16_bls12381_web.sh` / `_prf_web.sh` | Nim `test_groth16_bls12381.nim`・`test_groth16_bls12381_prover.nim`、Rust `groth16_bls12381_*` tests、`ci/test_groth16_bls12381.sh`、`testGroth16Bls12381` / `testGroth16Bls12381Fuzz` |
| `ci/test_halo2_ipa_web.sh` / `_external_wasm.sh` / `_external_ic.sh` / `test_ic_branch85.sh` / `test_ic_branch88_composite.sh` | Nim `test_halo2*.nim`、Rust `halo2_*_robustness.rs`、`examples/halo2-ipa-external-circuit/tests/adapter.rs`、`ci/test_halo2_wasm.sh` / `test_halo2_ipa_wasm.sh` の archive/symbol/native smoke。ICP runtime 保証は ADR-0126 で対象外 |
| `ci/test_hpke_web.sh` | Nim `tests/algorithm/test_hpke.nim`（RFC 9180 Base）と `tests/hpke_interop.nim`、`tests/fixtures/hpke/base.json` |
| `ci/test_plonky3_application_web.sh` / `_ic.sh` / `test_plonky3_fresh_consumer_web.sh` | Nim `test_plonky3_app*.nim`、Rust `plonky3_prf*.rs`、`examples/plonky3-external-air` / `fresh-consumer`／`fresh-air-consumer` tests、`ci/test_plonky3_application.sh` / `test_plonky3_fresh_air_consumer.sh` |
| `ci/test_zakura_web.sh` / `test_zakura_browser.sh` | Nim `tests/algorithm/test_zakura.nim`、`examples/zakura-external-circuit` Rust tests、`ci/test_zakura.sh` の native/isolation/verify-only/consumer/C-header/tarball/wasm archive gates |
| `ci/test_strict_gate_contract.sh` | `ci/test_fail_closed_contract.sh`（実 Wasmer の正常 KAT、故意 failure、timeout、missing tool/fixture/archive、0 tests、S3 負例、hygiene） |
| `ci/bench_groth16_bls12381_targets.sh` | native bench tasks `benchGroth16Bls12381Opt`・`benchGroth16Bls12381PkDecode`・`benchGroth16Bls12381NimHash`、`ci/bench_groth16_bls12381.sh`、`ci/benchmarks_branch85.sh` |

注意: Browser Worker、Web Crypto、Node WASI、PocketIC の旧実行保証は Nim/WASI/Bare の
実行で「代替した」とは主張しない。2026-12-15 追記時点の opt-in profile は
`docs/engineering/wasi-capability-table.md` を参照。Plonky3 application（WASI 26/13/9/3/2/3
tests PASS、Bare prover/verify-only final link PASS）、Groth16/BLS12-381 prover
（WASI 21 tests PASS、Bare Unsupported）、Bulletproofs R1CS（WASI 12 tests PASS、
Bare final link PASS）を検証済み。BN254 legacy（Bare Build-only PASS、217,884 bytes、
imports 0）、BN254 field-only（Bare Build-only PASS、30,436 bytes、imports 0）、
Groth16/BLS12-381 verifier（Bare Build-only PASS、455,558 bytes、imports 0、必須 5 symbols、
forbidden 0）、Zakura（Bare Build-only PASS、75,210 bytes、imports 0、必須 7 symbols）も
検証済みで、Bare はすべて実行しない build/link 検証である。

## 3. 保持したファイルと理由

### 3.1 外部サンプル（テスト実行経路外）

- `web/plonky3-external-air/{README.md,client.mjs,worker.mjs}`
  - 外部 consumer 向け Worker サンプル。テスト基盤から分離し、未検証サンプルであること、
    `pkg/` をテスト基盤では生成しないことを README に明記した。
- `web/zakura-external-circuit/{README.md,client.mjs,worker.mjs}`
  - 外部 consumer 向け Worker サンプル。README を追加し、未検証サンプルであること、
    wasm-bindgen 出力をテスト基盤でビルドしないことを明記した。

### 3.2 手動 fixture 変換ツール（テスト実行経路外）

- `rustcrypto-ffi/tools/groth16_bls12381_snarkjs_convert.cjs`
  - 既存の外部 snarkjs JSON を hex test vector へ変換する手動ツール。
    `docs/engineering/groth16-bls12381-snarkjs-vector.md` の再生成手順が参照しており、
    workflow / nimble / test.sh / ci script からは実行されない。外部 Node が必要な
    手動専用ツールとして保持する。

### 3.3 その他

- Rust canister / wasm example crate（`examples/*-ic-verifier`、`examples/*-wasm`、
  `examples/plonky3-nim-ic-verifier` など）と `examples/zakura-external-circuit-wasi`
  の Rust source は、テスト実行経路から分離された外部 consumer / build 参考として残した。
  それらの JS runner / PocketIC smoke だけを削除した。

## 4. Workflow job マッピング

### 4.1 `.github/workflows/test.yml`（旧 18 job → 新 17 job）

| 旧 job | 新 job / 扱い |
|---|---|
| （新規） | `s1-native-linux`: matrix `release` / `field-only` で `ci/test_native.sh` |
| （新規） | `s2-wasi`: 固定 WASI SDK 35 + Wasmer 7.6.0、`algorithm` + `roots` + `ci/test_fail_closed_contract.sh`、artifact upload |
| （新規） | `s3-bare-wasm`: `wasm32-unknown-unknown` archive 生成、`ci/build_wasm.sh`、report/import/export 検証、artifact upload |
| `macos-arm64-smoke` | 維持。`./test.sh` が `ci/test_native.sh` を呼ぶ S1 ゲートに変更 |
| `linux-x86_64-docker-compose` | 維持。S1 (`test.sh`) → S2 (`nimble testWasi`) → S3 (`nimble buildWasm`) → fail-closed contract → staging に変更 |
| `archive-split-native` | 維持（archive split、field profiles、C header、feature contract、BN254 opt-in、release staging） |
| （新規） | `release-consumer`: `ci/test_release_consumer.sh` を必須 CI に接続 |
| `lean-pq` | 維持 |
| `zakura` | 維持（Node/wasm-bindgen/Playwright setup を削除し native + wasm build のみ） |
| `ci-strict-gate-contract` | `s2-wasi` 内の `ci/test_fail_closed_contract.sh` に置換。旧 job 削除 |
| `zkp-halo2` | 維持（Node setup 削除、archive/symbol/native smoke のみ） |
| `zkp-poseidon2` | 維持（Node setup 削除、archive/symbol/native smoke/wasm build のみ） |
| `zkp-plonky3` | 維持（Node/wasm-bindgen setup と web skip 検査を削除） |
| `zkp-plonky3-application` | 維持（Node/Playwright/wasm-bindgen setup、web/ICP/fresh-web 期待処理を削除） |
| `zkp-plonky3-application-ic` | 削除（PocketIC 実行保証を対象外化、native Nim/Rust は `zkp-plonky3-application` で維持） |
| `zkp-bulletproofs` | 維持（Node/wasm-bindgen/Playwright setup を削除、native 検証のみ） |
| `zkp-groth16` | 削除（JS/Web/ICP 専用。native BN254 は `archive-split-native` の opt-in gate と migration priority で維持） |
| `zkp-groth16-bls12381` | 維持（native Rust/Nim と migration priority） |
| `zkp-groth16-bls12381-web` | 削除（Node/Chromium/WASI/ICP 専用） |
| `zkp-halo2-ipa-web` | 削除（Chromium Worker 専用） |
| `zkp-halo2-axiom-lint` | 維持 |
| `zkp-benchmarks` | 維持（workflow_dispatch 限定 native benchmark） |

### 4.2 `.github/workflows/release.yml`（2 job 維持）

| job | 変更 |
|---|---|
| `build-release-asset-linux` | Node/npm/Playwright/wasm-bindgen/Chromium/fresh-AIR web 手順を削除。固定 WASI SDK 35 + Wasmer 7.6.0 を導入し、S1 (`ci/test_native.sh`)、S2 (`algorithm` + `roots`)、S3 (`build_test_archives.sh` + `ci/build_wasm.sh`)、fail-closed contract、feature contract、framework boundary、archive staging、隔離 `ci/test_release_consumer.sh` を publish 前に実行。既存の lean/Zakura/BN254 opt-in bundle と Linux x86_64 / wasm32-unknown-unknown / wasm32-wasip1 の tarball・checksum・manifest 名、release upload を維持 |
| `build-release-macos-arm64` | JS 手順なしを維持。Rust tests と `ci/test_native.sh` による S1、framework boundary/removed API、manifest validation/verify、archive staging、隔離 consumer、native static libs、BN254 opt-in bundle、macOS arm64 tarball/checksum/upload を維持 |

## 5. Nimble / test.sh

- `rustcrypto.nimble`:
  - `testWasi`: `bash ci/test_wasi.sh --suite algorithm` の後、
    `bash ci/test_wasi.sh --suite roots --no-prepare-archives` を実行。
    再帰的な同名 task 呼び出しなし。
  - `buildWasm`: `bash ci/build_wasm.sh` を維持。
  - `nimble test -y` の native 挙動は未変更。
  - 削除 task: `testPlonky3ApplicationWeb`、`testPlonky3ApplicationIc`、
    `testStrictGateContract`、`testZakuraExternalRuntime`、
    `testZakuraExternalRuntimeDev`、`testZakuraWeb`、`testZakuraBrowser`、
    `testGroth16Bls12381Web`、`testGroth16Bls12381PrfWeb`、`benchBrowserPrepared`。
  - 現在の宣言 task 数は 33。
- `test.sh`:
  - macOS の LLVM tools 準備と opt-in env (`RUSTCRYPTO_LEAN`,
    `RUSTCRYPTO_BN254_OPTIN`) を維持しつつ、S1 本体は `ci/test_native.sh` に委譲。
  - native exec smoke (`ci/rustcrypto_exec_smoke.nim`) も維持。

## 6. 監査結果

### 6.1 実行経路の forbidden 実行

- `.github/workflows/*.yml`、`rustcrypto.nimble`、`test.sh` に対する
  `grep -RInEi 'node|npm|npx|playwright|chromium|wasm-bindgen|pocket'`:
  **0 件**。
- `ci/*.sh`、`ci/*.py`、`ci/*.nim` に対する同 grep: **10 件**。
  内訳はすべてコメント、scope 文字列、または Python の Cargo metadata graph
  変数名であり、コマンド実行ではない:
  - `ci/benchmarks_branch88.sh`: コメント 1（WASM/PocketIC を実行しない説明）
  - `ci/build_wasm.sh`: コメント/JSON 文字列 2（S3 は Browser/Node/Wasmer/PocketIC で
    実行しない説明。新 gate なので未変更）
  - `ci/test_fail_closed_contract.sh`: コメント 1（旧 Node report parser からの
    置換説明。新 gate なので未変更）
  - `ci/test_plonky3_framework_boundary.sh`: Python metadata graph の `node` 変数と
    `node_modules` 除外 6
- 実行コマンド用パターン
  `node|npm|npx|playwright|chromium|wasm-bindgen|pocket-ic` の実行形式、
  `setup-node`、`taiki-e/install-action`、`.mjs`/`.cjs` 参照は
  workflow/nimble/test.sh/ci 実行経路に **0 件**（上記 Python 変数名の
  一部が lexical に一致するのみ）。
- リポジトリ内に残る JS/CJS/MJS は 5 ファイルのみ:
  - `web/plonky3-external-air/client.mjs`
  - `web/plonky3-external-air/worker.mjs`
  - `web/zakura-external-circuit/client.mjs`
  - `web/zakura-external-circuit/worker.mjs`
  - `rustcrypto-ffi/tools/groth16_bls12381_snarkjs_convert.cjs`
- `web/` の `package.json` / `package-lock.json` / `node_modules` / `target` / `pkg`: **0 件**。
- 新 gate script は原則未変更。ただし実 CI で `/tmp/opencode` が自動作成されない
  環境では `mktemp -d "${TMPDIR:-/tmp/opencode}/..."` が失敗する実 integration bug を
  発見したため、`ci/test_native.sh`、`ci/test_wasi.sh`、
  `ci/build_test_archives.sh` の temp base 直前に `mkdir -p "$temp_base"` を追加した
  （3 ファイル、各 2 行の最小修正）。`ci/lib/`、`ci/wasi/`、`ci/wasm/` は未変更。

### 6.2 削除 script 参照

- workflow/nimble/test.sh/ci から削除済み `test_*_web.sh` 等への実行参照なし。
- `ci/test_migration_priority.sh` の旧 `ci/test_groth16_web.sh` 参照を削除。

## 7. 検証結果

### 7.1 構文・設定

- `bash -n test.sh ci/*.sh`: PASS（全 script）。
- PyYAML による workflow parse:
  - `.github/workflows/test.yml`: PASS。jobs 17 件
    (`s1-native-linux`, `s2-wasi`, `s3-bare-wasm`, `archive-split-native`,
    `release-consumer`, `lean-pq`, `zakura`, `zkp-halo2`, `zkp-poseidon2`,
    `zkp-plonky3`, `zkp-plonky3-application`, `zkp-bulletproofs`,
    `zkp-groth16-bls12381`, `zkp-halo2-axiom-lint`, `zkp-benchmarks`,
    `linux-x86_64-docker-compose`, `macos-arm64-smoke`)。
  - `.github/workflows/release.yml`: PASS。jobs 2 件
    (`build-release-asset-linux`, `build-release-macos-arm64`)。
- `nimble tasks`: PASS（33 tasks）。`testWasi` / `buildWasm` を認識し、
  削除対象の旧 JS/ICP task は一覧に存在しない。

### 7.2 実行結果（ローカル、実 Wasmer/WASI SDK）

環境: `WASI_SDK_PATH=/tmp/opencode/wasi-sdk`
`WASMER=/tmp/opencode/wasmer-extract/bin/wasmer`
（Nim 2.2.12、Rust 1.99.1、WASI SDK 35.0+m、Wasmer 7.6.0）

| コマンド | 結果 |
|---|---|
| `bash ci/test_native.sh` | PASS: `test_native: PASS profile=release modules=6 suites=32 passed=240 failed=0` |
| `RUSTCRYPTO_TEST_PROFILE=field-only bash ci/test_native.sh` | PASS: `test_native: PASS profile=field-only modules=6 suites=36 passed=262 failed=0` |
| `bash ci/test_wasi.sh --suite algorithm --no-prepare-archives` | PASS: `PASS algorithm: tests_executed=220 failures=0 wasmer_exit=0` |
| `bash ci/test_wasi.sh --suite roots --no-prepare-archives` | PASS: `PASS roots: tests_executed=20 failures=0 wasmer_exit=0` |
| `nimble testWasi` | PASS: wasm32-wasip1 archive を 1 回準備後、algorithm 220 tests / roots 20 tests ともに PASS |
| `bash ci/build_wasm.sh --out-dir build/wasm/wasm32-unknown-unknown/release` | PASS: probe.wasm 145382 bytes、imports 0、exports `memory, nim_probe_sha256, nim_probe_ed25519, nim_probe_bls`、required symbols 5、verify-only forbidden hit 0 |
| `nimble buildWasm` | PASS（`ci/build_wasm.sh` と同一結果） |
| `bash ci/test_fail_closed_contract.sh` | PASS: `ALL FAIL-CLOSED CONTRACT TESTS PASSED`（32 ケース、R01〜R07 の追加負例含む） |
| `RUN_PROFILE_TESTS=1 bash ci/test_migration_priority.sh` | PASS: exit 0（standard/legacy/field-only native bundle/consumer/tarball、wasm feature closure/check、3 profile KAT suites） |
| `TMPDIR=<新規未作成パス> bash ci/test_native.sh` | PASS: temp base を脚本が作成し `passed=240 failed=0` |
| `TMPDIR=<新規未作成パス> bash ci/test_wasi.sh --suite roots --no-prepare-archives` | PASS: temp base を脚本が作成し `tests_executed=20 failures=0` |

integration bug 修正: `ci/test_native.sh`、`ci/test_wasi.sh`、
`ci/build_test_archives.sh` は `${TMPDIR:-/tmp/opencode}` 配下へ `mktemp -d` するが、
親ディレクトリを作成していなかった。GitHub Actions 等で `/tmp/opencode` が存在しない
場合に失敗するため、各 script の temp base 直前に `mkdir -p "$temp_base"` を追加し、
未作成の `TMPDIR` を指定した再実行で PASS を確認した。

補足（正直な記録）: 上記のうち WASI 2 suite・S3・fail-closed contract を 1 回
並列実行した際、fail-closed contract の最初の共有 suite 実行が一時的に
`rustcrypto FFI archive 'aes_gcm' is not present in the wasm32-wasip1/release manifest`
で失敗した。直後に同じコマンドを逐次実行したところ当時の 17 ケースすべて PASS し、
その後の `nimble testWasi` も PASS した。並列実行時の一時的な競合と見られるが、
原因は未特定であり、CI で同種の並列実行をする場合は vendor bundle の準備と
contract test を同一 job 内で直列化する本 workflow 構成を使う必要がある。

### 7.3 未実行の検証

- GitHub Actions 上での workflow/release 実行はこの環境では実行できないため、
  **実行していない**。YAML parse と local script 検証のみ。
- 削除・trim 以外の多数の opt-in script（Bulletproofs、Halo2、Poseidon、Plonky3、
  Zakura、Groth16/BLS12381、release consumer 等）の完全実行は本タスクの検証時間では
  実施していない。構文チェック（`bash -n`）のみ実施。特に `ci/test_release_consumer.sh`
  は CI/release に接続したが、このレポート作成時点ではローカル未実行。
  （2026-12-15 追記: その後の追加検証で Plonky3 application / Groth16/BLS12-381 prover /
  Bulletproofs R1CS の WASI gate、Plonky3 application / Bulletproofs の Bare gate、
  BN254 legacy / BN254 field-only / Groth16/BLS12-381 verifier / Zakura の Bare build-only
  gate、`ci/test_release_consumer.sh` 等を確認済み。最新状況は branch rule と
  `docs/engineering/wasi-capability-table.md` を参照。）

## 8. 残件・ブロッカー

1. **GitHub branch protection / ruleset の required check 名**:
   旧 job `ci-strict-gate-contract`、`zkp-groth16`、`zkp-groth16-bls12381-web`、
   `zkp-halo2-ipa-web`、`zkp-plonky3-application-ic` を削除し、新 job
   `s1-native-linux`、`s2-wasi`、`s3-bare-wasm`、`release-consumer` を追加した。
   リポジトリ管理者権限がないため branch protection/ruleset の確認・更新はできていない。
   移行前に旧 required check を新 check 名へ更新する必要がある（未更新の場合 PR が
   pending のままになる）。
2. **opt-in profile の WASI/Bare 状況**:
   `docs/engineering/wasi-capability-table.md` の通り、Plonky3 application
   （WASI 26/13/9/3/2/3 tests PASS、Bare prover/verify-only final link PASS）、
   Groth16/BLS12-381 prover（WASI 21 tests PASS、Bare は CSPRNG 不在で Unsupported）、
   Bulletproofs R1CS（WASI 12 tests PASS、Bare final link PASS）、
   BN254 legacy/field-only（WASI 312/242 tests PASS、Bare Build-only PASS）、
   Groth16/BLS12-381 verifier（WASI 15 tests PASS、Bare Build-only PASS）、
   Zakura（WASI 11 tests PASS、Bare Build-only PASS）は検証済み。
   実装可能なアルゴリズム profile の Bare gate はすべて Build-only で、明示的
   Unsupported は Groth16/BLS12-381 prover（unknown-unknown CSPRNG 不在）と
   lean-pq（Native-only）のみ。`tests/optin/test_bulletproofs_r1cs.nim` は default
   discovery から除外され、missing define は明示 compile error、Native/WASI 12 tests
   と fresh interop 2 cases 両方向が PASS。旧 JS/ICP gate 削除により、Browser/Node WASI/PocketIC 実行保証は
   主張しない。Native Nim/Rust/build gate は維持。
3. **GitHub Actions 未実行**: workflow の実環境動作（WASI SDK / Wasmer の
   checksum 付き download、runner 上での `clang`/LLVM、macOS `test.sh` ->
   `ci/test_native.sh`、release upload）は未確認。
4. **release consumer の実行**: `ci/test_release_consumer.sh` は CI と release に
   接続済みで、その後のローカル検証で PASS を確認済み（branch rule / capability table 参照）。
5. **削除した JS 固有保証**: Browser Worker、Web Crypto、wasm-bindgen adapter、
   PocketIC/ICP host API、旧 Node WASI 実行はテスト保証から外れた。これは ADR-0126 の
   決定事項であり、Nim/WASI/Bare で代替したとは主張しない。
