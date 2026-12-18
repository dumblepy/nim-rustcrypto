# テストプラットフォーム runbook（Native / Wasmer WASI / Bare Wasm build）

> **0.4.0 breaking cutover（#129、2026-12-18）追補:** 現行の独立 BN254 profile は
> **bn254 standalone**（`-d:rustcryptoBn254`、Cargo `--no-default-features --features
> minimal,bn254`、bundle profile label `bn254`、archives `bn254` + `bn254_field`、
> Nimble `fetchRustFfiBn254` / `buildRustFfiBn254` / `testBn254`）である。本文中の
> `--profile legacy` / `--profile field-only`、`--policy legacy` / `--policy field-only`、
> `-d:rustcryptoBn254Legacy` / `-d:rustcryptoBn254FieldOnly`、`full,bn254-legacy` /
> `bn254-field-only`、旧 probe / 旧 suite / 旧件数・PASS 記録は **Historical /
> superseded** であり、現行 task として利用できない（退役 API/feature/define/archive は
> fail closed で拒否される）。現行結果は
> [bn254-stage-d-evidence.md](bn254-stage-d-evidence.md) と
> [wasi-capability-table.md](wasi-capability-table.md) を参照する。WASI は Wasmer 実行、
> Bare は build/link-only で、Browser / JS / Node / Web Crypto / ICP / PocketIC 実行は
> 現在の保証ではない。

- 対象ブランチ: #128 Nim 中心のテスト基盤再設計
- 根拠方針: [`docs/adr/ADR-0126-nim-centered-test-platform.md`](../adr/ADR-0126-nim-centered-test-platform.md)、
  [`.agent/rules/project.mdc`](../../.agent/rules/project.mdc) 6 章
- 正規テストソース: `tests/test_algorithm.nim`、`tests/algorithm/test_*.nim`、`tests/test_*.nim`
- 共有 inventory: `tests/wasi/root_tests.txt`、`tests/wasi/default_suites.txt`、
  `tests/wasi/inventory.nim`
- 実測環境: Nim 2.2.12 / Rust・Cargo 1.99.1 / WASI SDK 35（clang `23.1.6-wasi-sdk`）/
  Wasmer 7.6.0（2026-12-15）
- 状態: 本書は T09 の文書化である。`nimble testWasi` / `nimble buildWasm` /
  `nimble testProofInterop` / `nimble testBareArchiveCoverage` は `rustcrypto.nimble`
  の正規 task として実装済みで、対応する `ci/` script を呼ぶ。追加実装フェーズ
  R01〜R07 の実測は §10 と branch rule を参照する。未実装・未検証の gate を
  PASS 済みとして扱わない。GitHub Actions 実実行・branch protection 更新（R09）は
  本環境では未実施の blocker である。

## 1. 検証シナリオと非保証

| Scenario | 対象 | 検証内容 | 実行 | 必須 |
|---|---|---|---|---|
| S1 Native functional | Linux x86_64 / macOS arm64 | Nim unittest、FFI、KAT、異常系、必要な Rust 内部テスト | 実行・assert | MUST |
| S2 WASI functional | `wasm32-wasip1` + Wasmer | 同じ Nim テストの compile/link/run/assert | Wasmer で実行・assert | MUST |
| S3 Bare Wasm build | `wasm32-unknown-unknown` | 方式別 archive 分割、manifest、Nim consumer final link、Wasm validation | **実行しない**（build/link 検証のみ） | MUST |
| Release contract | 配布対象 | tarball、checksum、manifest、隔離 Nimble install、consumer、feature/symbol closure | build-time / consumer gate | MUST |
| Bench/fuzz long-run | Native または WASI | 非日常の手動タスク | 手動 | MAY |

S2 の成功は WASI Preview 1（`wasm32-wasip1`）の実行結果であり、Browser、
Web Crypto、ICP host API、PocketIC canister、`wasm32-unknown-unknown` の実行を
保証しない。S3 は build/link compatibility のみであり、Bare Wasm の機能実行
PASS ではない。JavaScript/Node/npm/npx/Playwright/Chromium/Node WASI/
wasm-bindgen CLI/PocketIC はテスト実行経路に含めない（SYW-TEST-005）。

機能ごとの対応・非対応と代替検証は
[`docs/engineering/wasi-capability-table.md`](wasi-capability-table.md) を参照する。
既存の experimental / NOT PRODUCTION / 未監査の注意は維持される。

## 2. 固定ツールチェーンとチェックサム

ローカルと CI で同じ固定バージョンを使用する。バージョン更新は ADR 改訂または
後続 ADR で行い、未固定の latest を使わない。

| Tool | 固定バージョン | 備考 |
|---|---|---|
| Nim | 2.2.12 | `ci/toolchain.env` の `NIM_TEST_VERSION` と `ci/lib/wasi_toolchain.sh` の完全一致検査 |
| Rust / Cargo | 1.99.1 | `rust-toolchain.toml` / `ci/toolchain.env` の `RUST_TEST_VERSION` と一致。`rustc --version` / `cargo --version` で確認 |
| Rust targets | `wasm32-wasip1`, `wasm32-unknown-unknown` | `rust-toolchain.toml` の `targets`、Dockerfile、workflow で固定 |
| WASI SDK | 35（`35.0+m`、clang `23.1.6-wasi-sdk`） | `ci/toolchain.env` のバージョン・LLVM・SHA-256 を検査。`wasi-sdk-35.0-x86_64-linux.tar.gz` |
| Wasmer | 7.6.0 | `ci/toolchain.env` のバージョン・SHA-256 を検査。`wasmer-linux-amd64.tar.gz` |
| Host tool policy | clang / LLVM / wasm-ld / nm | `ci/toolchain.env` の許可範囲を `ci/lib/test_toolchain.sh` が検査。SDK の clang/LLVM と同一視しない |
| その他 | Bash、Python 3、`sha256sum` または `shasum`、`timeout`、`clang` | S1/S2/S3 script が事前検査 |

`ci/toolchain.env` が toolchain 固定値の正規情報源であり、`python3 ci/check_toolchain.py`
が `rust-toolchain.toml`・`docker/app/develop.Dockerfile`・workflow の toolchain/target/
checksum/cache key・`ci/lib/*.sh` の整合を検査する。ローカルの実験 override は明示した
警告付きの場合のみ許可され、正式 gate の PASS とは区別する。`ci/test_toolchain_contract.sh`
が固定値の正例と mismatch/欠落/missing tool の負例を検証する。

固定ダウンロードと SHA-256:

| Asset | URL | SHA-256 |
|---|---|---|
| WASI SDK 35 | `https://github.com/WebAssembly/wasi-sdk/releases/download/wasi-sdk-35/wasi-sdk-35.0-x86_64-linux.tar.gz` | `92848e3c1e3ba924d88489232ab916af7e7ff143ae9dd5f0e437ee0ba4e88d72` |
| Wasmer 7.6.0 | `https://github.com/wasmerio/wasmer/releases/download/v7.6.0/wasmer-linux-amd64.tar.gz` | `82f7efcd2af16a79498d2edde4ea1b6588440c88e7ec82560feea92f6fd5c417` |

`docker/app/develop.Dockerfile` と同じ SHA-256 である。

## 3. インストールと再現手順

Ubuntu の例:

```bash
# WASI SDK 35
curl -fsSL -o /tmp/wasi-sdk.tar.gz \
  https://github.com/WebAssembly/wasi-sdk/releases/download/wasi-sdk-35/wasi-sdk-35.0-x86_64-linux.tar.gz
echo "92848e3c1e3ba924d88489232ab916af7e7ff143ae9dd5f0e437ee0ba4e88d72  /tmp/wasi-sdk.tar.gz" \
  | sha256sum -c -
mkdir -p /opt/wasi-sdk
tar -xzf /tmp/wasi-sdk.tar.gz -C /opt/wasi-sdk --strip-components=1
export WASI_SDK_PATH=/opt/wasi-sdk
/opt/wasi-sdk/bin/clang --version

# Wasmer 7.6.0
curl -fsSL -o /tmp/wasmer.tar.gz \
  https://github.com/wasmerio/wasmer/releases/download/v7.6.0/wasmer-linux-amd64.tar.gz
echo "82f7efcd2af16a79498d2edde4ea1b6588440c88e7ec82560feea92f6fd5c417  /tmp/wasmer.tar.gz" \
  | sha256sum -c -
mkdir -p /opt/wasmer
tar -xzf /tmp/wasmer.tar.gz -C /opt/wasmer
export WASMER_DIR=/opt/wasmer
export PATH="$PATH:$WASMER_DIR/bin"

# Rust targets
rustup target add wasm32-wasip1 wasm32-unknown-unknown
rustc --version
cargo --version
nim --version
wasmer --version   # wasmer 7.6.0
```

macOS arm64 は既存の Native 対象を維持する。WASI/S3 の cross build を強制しない。
Linux x86_64 を先行実装とする。

## 4. ローカル実行と正規 script

開発者向けの正規エントリポイントは次の 3 つである。CI とローカルで同じ `ci/`
script を使う。

| 入口 | 対応 script | 目的 |
|---|---|---|
| `nimble test -y` | CI は `ci/test_native.sh` | 準備済み native archive に対する既存 Nim 単体テスト（S1） |
| `nimble testWasi` | `ci/test_wasi.sh` | Wasmer/WASI でのテスト実行（S2） |
| `nimble buildWasm` | `ci/build_wasm.sh` | Bare Wasm の build/link validation（S3、実行しない） |
| `nimble testProofInterop` | `ci/test_proof_interop.sh --profile all` | Native↔WASI の fresh proof 交換（実装済み全 profile） |
| `nimble testBareArchiveCoverage` | `ci/test_bare_archive_coverage.sh` | 全適用 Bare profile の archive coverage 100% を検証（実行しない） |
| `nimble fetchRustFfiBn254` / `buildRustFfiBn254` / `testBn254` | 独立 BN254 standalone bundle 取得 / ローカル build / Native・WASI・Bare 検証 | Fr codec + G1/G2 validation のみ（`-d:rustcryptoBn254`、`--features minimal,bn254`、profile label `bn254`）。結果は [bn254-stage-d-evidence.md](bn254-stage-d-evidence.md) |
| `nimble testHalo2KzgMigration` | `ci/test_halo2_kzg_migration.sh` | opt-in Halo2 KZG→Pasta IPA 移行例（S1/S2/S3 link-only）。旧 `ci/test_halo2_kzg_migration_legacy.sh` は 0.4.0 #129 で削除済み Historical |
| `nimble testHalo2KzgMigrationFri` | `ci/test_halo2_kzg_migration_fri.sh` | opt-in Plonky3 FRI AIR `(10,2)` rev2 移行例（S1/S2/S3 link-only） |
| `nimble benchHalo2KzgMigration` | `ci/bench_halo2_kzg_migration.sh` | 手動の IPA/FRI Native/WASI benchmark（基準 `runs>=20`/`warmup>=2`） |

### 4.1 方式別 archive の準備

`ci/build_test_archives.sh` は Rust build → staging staticlib → 方式別 archive 分割 →
manifest/checksum/root ownership 検証 → vendor/cache 同期を一元化する。集約
`librust_crypto_ffi.a` は staging 入力に限定され、Nim へ渡されず配布もしない。

```bash
# 標準 native bundle
bash ci/build_test_archives.sh \
  --target linux-x86_64 --profile release \
  --profile-label release --policy standard

# WASI（wasm32-wasip1）
bash ci/build_test_archives.sh \
  --target wasm32-wasip1 --profile release \
  --profile-label release --policy standard

# Bare Wasm（wasm32-unknown-unknown）
bash ci/build_test_archives.sh \
  --target wasm32-unknown-unknown --profile release \
  --profile-label release --policy standard

# 独立 BN254 standalone bundle（標準 bundle とは別 label/policy）
bash ci/build_test_archives.sh \
  --target linux-x86_64 --features minimal,bn254 \
  --profile-label bn254 --policy bn254
```

- 対応 `--target`: `linux-x86_64`、`macos-arm64`、`wasm32-unknown-unknown`、`wasm32-wasip1`。
- 対応 `--profile`: `release`（既定）または `debug`。
- `--profile-label` は manifest/vendor/cache の profile 名。opt-in の `--features` や
  `--no-default-features` は必ず標準と異なる label を要求し、標準 bundle を上書きしない。
- `--policy`: `standard`（既定）、`bn254`、`any`。旧 `legacy` / `field-only` は削除済み（歴史的記録は残すが現行では使用不可）。
- `--no-sync` は検証までで vendor/cache へ導入しない。`--allow-missing-roots` と
  `--extra-config FILE` は限定用途。
- 同一 workspace の build は lock で直列化される。並列 CI は別 workspace /
  `CARGO_TARGET_DIR` を使う。`CARGO_TARGET_DIR` の相対パスは `rustcrypto-ffi/` 基準。

### 4.2 Native（S1）

```bash
# 準備済み native archive に対する既存単体テスト
nimble test -y

# CI と同じ入口。必要なら native archive を source から build/validate する
bash ci/test_native.sh

# 独立 BN254 standalone opt-in（現行）
nimble testBn254
# または RUSTCRYPTO_TEST_PROFILE=bn254 bash ci/test_native.sh
# 旧 field-only / legacy profile は 0.4.0 #129 で REMOVED（上記は現行手順ではない）
```

`ci/test_native.sh` は `nim nimble python3`、`sha256sum`/`shasum`、bundle validator、
共有 inventory の存在、対象 host（Linux x86_64 / macOS arm64）を検査する。
`ci/build_test_archives.sh` があれば native vendor bundle を source から作り、
なければ既存 vendor bundle を検証する（集約 `.a` への fallback はしない）。
その後 manifest/checksum、Nim resolver の target/profile、link table、`nimble test -y`
の実行ログ（root module と必須 suite の一致、非 0 tests/suites、`[FAILED]` 不在）を
確認する。

### 4.3 WASI（S2）

`nimble testWasi` は `ci/test_wasi.sh` を呼ぶ正規入口である。共有 Nim suite は
`tests/wasi/shared_suite.nim`（`tests/test_algorithm.nim` と summary formatter）と
`tests/wasi/root_suite.nim`（bitcoin / ethereum / jwt / lightning）で構成され、
Native と同じテストソース・fixture・期待値を実行する。

```bash
# 共有 Nim suite（既定。2026-12-15 実測: 220 tests / 28 suites PASS）
bash ci/test_wasi.sh --suite algorithm

# root Nim suite（実測: 20 tests PASS）
bash ci/test_wasi.sh --suite roots --no-prepare-archives

# 独立 BN254 standalone（現行: -d:rustcryptoBn254 / minimal,bn254 / suite bn254_suite）
# 正規入口は nimble testWasi（bn254 profile を含む）または nimble testBn254。
# 旧 R10.5 の BN254 legacy / field-only delta コマンド
# （tests/wasi/bn254_legacy_suite.nim / bn254_field_suite.nim,
#   full,bn254-legacy / bn254-field-only, rustcryptoBn254Legacy / FieldOnly）は
#   0.4.0 #129 で REMOVED された Historical 記録であり、現行手順ではない。
bash ci/test_wasi.sh --source tests/wasi/bn254_suite.nim \
  --features minimal,bn254 --profile-label bn254 \
  --policy bn254 --nim-define rustcryptoBn254

bash ci/test_wasi.sh --source tests/wasi/groth16_bls12381_suite.nim \
  --features full,groth16-bls12381 --profile-label bls-verifier --policy any

bash ci/test_wasi.sh --source tests/wasi/groth16_bls12381_prover_suite.nim \
  --features full,groth16-bls12381-prover --profile-label bls-prover \
  --policy any --timeout 600

bash ci/test_wasi.sh --source tests/wasi/zakura_suite.nim \
  --features full,zakura --profile-label zakura \
  --policy any --nim-define rustcryptoZakura

# Plonky3 application（fixtures 生成 + prover/verify-only bundle + 全 suite + 実 prove/verify。
#   実測: plonky3_app_suite 26 / typed 13 / provider 17 / coexistence 3 / verify_only 2 /
#   air_prf_smoke 3 tests PASS）
bash ci/test_plonky3_app_wasi.sh

# Bulletproofs R1CS（Rust example の fixture 生成 + 書込み可能 preopen + guest パス引数。
#   実測: 12 tests PASS）
bash ci/test_bulletproofs_wasi.sh

# 決定的 SHA-256 smoke
bash ci/test_wasi.sh --suite smoke

# T02 exec smoke（SHA-256("abc") KAT）
bash ci/test_wasi.sh --suite exec-smoke

# fail-closed 契約確認: 意図的失敗が Wasmer の非 0 exit になること
bash ci/test_wasi.sh --suite failure

# custom suite（WASI_TESTS_EXECUTED <n> と WASI_TESTS_FAILED <m> を 1 回ずつ出力）
bash ci/test_wasi.sh --source relative/or/absolute/suite.nim
```

`ci/test_wasi.sh` は固定バージョンの `WASI_SDK_PATH` / `WASMER` / `NIM` を検証し、
必要なら `ci/build_test_archives.sh` で `wasm32-wasip1` bundle を準備する。
`--nim-define`、`--require-symbol`、`--env KEY=VALUE`、`--app-arg VALUE`、
`WASI_PREOPEN=host:guest` を追加で渡せる。既定 suite は `algorithm`/`roots`。
profile bundle は resolver ベースの manifest 解決で dist bundle も扱える（vendor 限定ではない）。
Nim 2.2 は `--os:wasi` を持たないため、`--os:linux --cpu:wasm32 --cc:clang`、
WASI SDK の clang/sysroot、`--mm:arc --threads:off --exceptions:goto -d:useMalloc
-d:noSignalHandler -d:rustcryptoWasi` と `--noMain` + WASI C entry shim で
`.wasm` を生成する。`wasmer validate` / `wasmer inspect` で import allowlist
（`wasi_snapshot_preview1` のみ）と `_start`、`llvm-nm` で `rustcrypto_sha256`
定義と unresolved weak stub 不在を確認し、timeout 付きで Wasmer を実行する。
suite 出力の `WASI_TESTS_EXECUTED` / `WASI_TESTS_FAILED` が欠落・重複・0 件・失敗
なら非 0 終了する。代替 runtime や native への fallback はない。

### 4.4 Bare Wasm build/link（S3）

`nimble buildWasm` は `ci/build_wasm.sh` を呼ぶ正規入口である。これは build/link
validation のみで、生成物を実行して PASS とはしない。

```bash
bash ci/build_wasm.sh
# 明示指定の例
bash ci/build_wasm.sh --target wasm32-unknown-unknown --profile release \
  --out-dir build/wasm/wasm32-unknown-unknown/release

# profile 別 probe の例（Plonky3 application prover / verify-only）
bash ci/build_plonky3_application_bundle.sh wasm32-unknown-unknown prover
bash ci/build_plonky3_application_bundle.sh wasm32-unknown-unknown verify-only
bash ci/build_wasm.sh --profile plonky3-app \
  --out-dir build/wasm/wasm32-unknown-unknown/plonky3-app \
  --probe ci/wasm/plonky3_app_probe.nim --export nim_probe_plonky3_app \
  --require-archive-id plonky3_app --require-archive-id common \
  --require-symbol rustcrypto_plonky3_app_profile_id \
  --require-symbol rustcrypto_plonky3_app_profile_revision \
  --require-symbol rustcrypto_plonky3_app_header_len \
  --require-symbol rustcrypto_plonky3_app_digest_len \
  --require-symbol rustcrypto_plonky3_app_max_proof_len
python3 ci/wasm/verify_report.py \
  build/wasm/wasm32-unknown-unknown/plonky3-app/report.json \
  --target wasm32-unknown-unknown --profile plonky3-app \
  --export nim_probe_plonky3_app \
  --require-symbol rustcrypto_plonky3_app_profile_id \
  --require-symbol rustcrypto_plonky3_app_profile_revision \
  --require-symbol rustcrypto_plonky3_app_header_len \
  --require-symbol rustcrypto_plonky3_app_digest_len \
  --require-symbol rustcrypto_plonky3_app_max_proof_len

bash ci/build_wasm.sh --profile plonky3-app-verify-only \
  --out-dir build/wasm/wasm32-unknown-unknown/plonky3-app-verify-only \
  --probe ci/wasm/plonky3_app_probe.nim --export nim_probe_plonky3_app \
  --require-archive-id plonky3_app --require-archive-id common \
  --require-symbol rustcrypto_plonky3_app_profile_id \
  --require-symbol rustcrypto_plonky3_app_profile_revision \
  --require-symbol rustcrypto_plonky3_app_header_len \
  --require-symbol rustcrypto_plonky3_app_digest_len \
  --require-symbol rustcrypto_plonky3_app_max_proof_len
python3 ci/wasm/verify_report.py \
  build/wasm/wasm32-unknown-unknown/plonky3-app-verify-only/report.json \
  --target wasm32-unknown-unknown --profile plonky3-app-verify-only \
  --export nim_probe_plonky3_app \
  --require-symbol rustcrypto_plonky3_app_profile_id \
  --require-symbol rustcrypto_plonky3_app_profile_revision \
  --require-symbol rustcrypto_plonky3_app_header_len \
  --require-symbol rustcrypto_plonky3_app_digest_len \
  --require-symbol rustcrypto_plonky3_app_max_proof_len

# Bulletproofs R1CS final link gate
bash ci/build_test_archives.sh --target wasm32-unknown-unknown \
  --features full,bulletproofs-r1cs-poc --profile-label bulletproofs_r1cs --policy any
bash ci/build_wasm.sh --profile bulletproofs_r1cs \
  --out-dir build/wasm/wasm32-unknown-unknown/bulletproofs_r1cs \
  --probe ci/wasm/bulletproofs_probe.nim \
  --nim-define rustcryptoBulletproofsR1csPoc \
  --export nim_probe_bulletproofs \
  --require-archive-id bulletproofs_r1cs --require-archive-id common \
  --require-symbol rustcrypto_bulletproofs_r1cs_validate
python3 ci/wasm/verify_report.py \
  build/wasm/wasm32-unknown-unknown/bulletproofs_r1cs/report.json \
  --target wasm32-unknown-unknown --profile bulletproofs_r1cs \
  --export nim_probe_bulletproofs \
  --require-symbol rustcrypto_bulletproofs_r1cs_validate

# 独立 BN254 standalone final link gate（現行は nimble testBn254 / nimble buildWasm の
#   bn254 profile。旧 bn254_legacy_probe.nim / bn254_field_probe.nim と
#   full,bn254-legacy / full,bn254-field-only 手順は 0.4.0 #129 で REMOVED）
nimble testBn254
# 代表的に直接呼ぶ場合:
# bash ci/build_test_archives.sh --target wasm32-unknown-unknown \
#   --features minimal,bn254 --profile-label bn254 --policy bn254
# bash ci/build_wasm.sh --profile bn254 \
#   --probe ci/wasm/bn254_probe.nim --nim-define rustcryptoBn254 \
#   --require-archive-id bn254 --require-archive-id bn254_field \
#   --require-archive-id field_profile --require-archive-id common

# Groth16/BLS12-381 verifier final link gate
bash ci/build_test_archives.sh --target wasm32-unknown-unknown \
  --features full,groth16-bls12381 --profile-label bls-verifier --policy any
bash ci/build_wasm.sh --profile bls-verifier \
  --out-dir build/wasm/wasm32-unknown-unknown/bls-verifier \
  --probe ci/wasm/groth16_bls12381_verifier_probe.nim \
  --export nim_probe_groth16_bls12381_verifier \
  --require-archive-id groth16_bls12381 --require-archive-id common \
  --require-symbol rustcrypto_groth16_bls12381_verify \
  --require-symbol rustcrypto_groth16_bls12381_vk_validate \
  --require-symbol rustcrypto_groth16_bls12381_proof_validate \
  --require-symbol rustcrypto_groth16_bls12381_vk_digest \
  --require-symbol rustcrypto_groth16_bls12381_codec_version \
  --forbid-symbol-file ci/wasm/verify_only_forbidden_symbols.txt
python3 ci/wasm/verify_report.py \
  build/wasm/wasm32-unknown-unknown/bls-verifier/report.json \
  --target wasm32-unknown-unknown --profile bls-verifier \
  --export nim_probe_groth16_bls12381_verifier \
  --require-symbol rustcrypto_groth16_bls12381_verify \
  --require-symbol rustcrypto_groth16_bls12381_vk_validate \
  --require-symbol rustcrypto_groth16_bls12381_proof_validate \
  --require-symbol rustcrypto_groth16_bls12381_vk_digest \
  --require-symbol rustcrypto_groth16_bls12381_codec_version

# Zakura final link gate
bash ci/build_test_archives.sh --target wasm32-unknown-unknown \
  --features full,zakura --profile-label zakura --policy any
bash ci/build_wasm.sh --profile zakura \
  --out-dir build/wasm/wasm32-unknown-unknown/zakura \
  --probe ci/wasm/zakura_probe.nim --export nim_probe_zakura \
  --require-archive-id zakura --require-archive-id common \
  --require-symbol rustcrypto_zakura_profile_info \
  --require-symbol rustcrypto_zakura_circuit_info \
  --require-symbol rustcrypto_zakura_digest_len \
  --require-symbol rustcrypto_zakura_cubic_output \
  --require-symbol rustcrypto_zakura_poseidon_preimage_digest \
  --require-symbol rustcrypto_zakura_u64_to_field \
  --require-symbol rustcrypto_zakura_field_to_u64
python3 ci/wasm/verify_report.py \
  build/wasm/wasm32-unknown-unknown/zakura/report.json \
  --target wasm32-unknown-unknown --profile zakura \
  --export nim_probe_zakura \
  --require-symbol rustcrypto_zakura_profile_info \
  --require-symbol rustcrypto_zakura_circuit_info \
  --require-symbol rustcrypto_zakura_digest_len \
  --require-symbol rustcrypto_zakura_cubic_output \
  --require-symbol rustcrypto_zakura_poseidon_preimage_digest \
  --require-symbol rustcrypto_zakura_u64_to_field \
  --require-symbol rustcrypto_zakura_field_to_u64
```

`ci/build_wasm.sh` は manifest resolver で `wasm32-unknown-unknown` bundle を解決し、
集約 archive/legacy 名の混入を拒否し、manifest schema/target/profile/archive 名と
checksum を検証する。`--probe`、`--nim-define`、`--nim-path`、`--export`、
`--require-archive-id`、`--require-symbol`、`--forbid-symbol-file` で probe /
compile define / export / 必須 archive / symbol closure / 禁止 symbol file を指定できる。
Nim probe（既定 `ci/wasm/probe.nim`）を compileOnly した後、`ci/wasm/link_probe.py` が
rust-lld/wasm-ld で final `.wasm` を link する（`--no-entry`、明示 export、section GC）。
`ci/wasm/validate_wasm.py` が imports allowlist、exports、必須 symbol closure、
verify-only profile の prover symbol 不在を静的に検査する。別 archive object 由来の同名
LOCAL symbol（mangled monomorphization 等）は重複として許容するが、GLOBAL/external
symbol の重複は引き続き拒否する。出力は `probe.wasm` と `report.json`（default:
`build/wasm/wasm32-unknown-unknown/<profile>/`）。`ci/wasm/verify_report.py` で
report の status/imports/exports/symbols を追検証できる。Browser/Node/Wasmer/PocketIC では
実行しない。

実測済み Bare profile gate（いずれも **実行しない**、`verify_report.py` OK）:

| Profile | 実測結果 | 必須 symbols / 備考 |
|---|---|---|
| default（SHA-256/Ed25519/BLS） | 145,382 bytes、imports 0 | 必須 exports/symbols 検証 PASS |
| Plonky3 application prover/verify-only | imports 0、必須 symbols 5 | verify-only prover symbol 0 |
| Bulletproofs R1CS | imports 0 | `rustcrypto_bulletproofs_r1cs_validate` |
| BN254 legacy（34 archives / 159 roots） | 961,304 bytes、imports 0（#121 K5 で `halo2_kzg` archive + Halo2 KZG 4 symbols 追加後） | exports `memory` + `nim_probe_bn254_legacy`、`rustcrypto_bn254_g1_validate` + Halo2 KZG 4 roots |
| BN254 field-only（28 archives / 135 roots） | 30,436 bytes、imports 0 | `rustcrypto_bn254_field_fr_validate` + `rustcrypto_bn254_field_codec_version`（`profile_id` は ICF alias） |
| Groth16/BLS12-381 verifier | 455,558 bytes、imports 0 | 必須 5 symbols、forbidden symbol hit 0、`profile_id` は `codec_version` の ICF alias |
| Zakura（26 archives / 159 roots） | 75,210 bytes、imports 0 | 必須 7 symbols（`field_len`/`digest_len` は ICF alias） |

lean-pq は Native-only（WASI/Bare Unsupported）、Groth16/BLS12-381 prover の Bare は
unknown-unknown の CSPRNG 不在により Unsupported と明記する。

Groth16/BLS12-381 prover は Native と WASI で利用できる。`hostRandom` は native で
`std/sysrand`、wasm32-wasip1 で `common.urandomBytes` 経由の `__wasi_random_get` を
使用し、`wasm32-unknown-unknown` には OS/WASI の CSPRNG がなく fail closed するため、
Bare は Unsupported と明記し実行保証を主張しない。umbrella は native または
`defined(rustcryptoWasi)` で prover を許可する。

### 4.5 Halo2 KZG/BN254 → Pasta IPA / Plonky3 FRI migration example（opt-in）

Halo2 KZG/BN254 廃止・移行例（`examples/halo2-kzg-migration`、`examples/plonky3-external-air`
の AIR `(10,2)` rev2）は opt-in の example-local gate であり、標準 bundle の一部でも
`nimble test -y` / `nimble testWasi` / `nimble buildWasm` の既定 inventory でもない。
専用 task は同じ `ci/` helper を呼ぶだけで、suite を複製しない。`RUSTCRYPTO_TEST_PROFILE`
は §5 のとおり `release` / `default` / `bn254` のみを受け付け、IPA/FRI の
切替には使えない（旧 `field-only` / `legacy` は 0.4.0 #129 で削除済み）。`BUILD_WASM_PROFILE` も標準 `ci/build_wasm.sh` の profile label 用で、
移行例の profile は専用 script が内部で固定する。未対応の env flag は追加しない。

| 入口 | 実行内容 | profile / target |
|---|---|---|
| `nimble testHalo2KzgMigration` | `bash ci/test_halo2_kzg_migration.sh`（移行例 IPA `single_v1` / `multi_v2`）。旧 legacy 回帰 `test_halo2_kzg_migration_legacy.sh` / `full,bn254-legacy` は 0.4.0 #129 で REMOVED のため historical |
| `nimble testHalo2KzgMigrationFri` | `bash ci/test_halo2_kzg_migration_fri.sh` | FRI AIR `(10,2)` rev2、Plonky3 app `plonky3-app`（prover）/ `plonky3-app-verify-only`（verify-only） |
| `nimble benchHalo2KzgMigration` | `bash ci/bench_halo2_kzg_migration.sh` | 手動 Native `RAYON_NUM_THREADS=1` / WASI serial、IPA v1/single + multi v2 + FRI rev2 |

```bash
cd /application
# IPA migration gate（既定は source から example-local archive を build）
WASI_SDK_PATH=/tmp/opencode/wasi-sdk \
WASMER=/tmp/opencode/wasmer-extract/bin/wasmer \
  bash ci/test_halo2_kzg_migration.sh
# 既に準備済みの core Zakura bundle を再利用する明示指定（example archive は再検証）
bash ci/test_halo2_kzg_migration.sh --reuse-prepared

# 旧 legacy Rust 回帰は 0.4.0 #129 で REMOVED（以下の行は Historical / superseded）
bash ci/test_halo2_kzg_migration_legacy.sh

# FRI AIR (10,2) rev2 gate（S1/S2 prover+verify-only、interop、S3 verify-only Bare final link）
WASI_SDK_PATH=/tmp/opencode/wasi-sdk \
WASMER=/tmp/opencode/wasmer-extract/bin/wasmer \
  bash ci/test_halo2_kzg_migration_fri.sh
bash ci/test_proof_interop.sh --profile halo2-kzg-migration-fri

# T12 fixture preflight 単体（Git checkout は auto/git、非 Git snapshot は tracked inventory）
python3 ci/halo2_kzg_migration_fri_fixture_preflight.py --repo-root "$PWD" --mode git
# git ls-files tests/fixtures/halo2_kzg_migration/fri > /tmp/fri-tracked-inventory.txt
HALO2_KZG_MIGRATION_FRI_PREFLIGHT_MODE=snapshot \
HALO2_KZG_MIGRATION_FRI_TRACKED_INVENTORY=/tmp/fri-tracked-inventory.txt \
  bash ci/test_halo2_kzg_migration_fri.sh

# 手動 benchmark（HALO2_KZG_BENCH_RUNS は 20 未満、WARMUP は 2 未満を拒否）
WASI_SDK_PATH=/tmp/opencode/wasi-sdk \
WASMER=/tmp/opencode/wasmer-extract/bin/wasmer \
HALO2_KZG_BENCH_RUNS=20 \
HALO2_KZG_BENCH_WARMUP=2 \
  bash ci/bench_halo2_kzg_migration.sh
```

T11 共有 archive lock 契約: `ci/lib/shared_archive_lock.sh` は共有出力
`rustcrypto-ffi/dist/.shared-archive.lock` を key に再入可能・refcounted flock
（`mkdir` fallback、wait timeout、stale PID recovery）と staging → validate → atomic
publish / rollback / recovery を提供する。#121 の IPA/FRI/Plonky3/interop/WASI/Bare 各
gate は prepare から consumer compile/link/closure/audit 完了まで lock を保持するため、
同一 workspace では**逐次実行**する。`ci/test_contract.sh`、`ci/test_bn254_standalone.sh`、
`ci/test_retired_bn254_rejection.sh`、`ci/test_migration_priority.sh` は共有 lock を取得し、
Contract は各 helper を lock 下で順次実行する（standalone/retired/migration の cleanup は
共有 bn254 bundle/vendor/identity を削除しない）。一方 `ci/test_archive_split.sh` /
`ci/test_feature_contract.sh` / `ci/test_field_profiles*.sh` / `ci/test_release_consumer.sh` /
`ci/test_release_archive_staging.sh` の単独呼び出しは lock を取らないため、これらとの
無制御並列は依然 unsafe である。完全な immutable gate snapshot 隔離は resolver/provider/example/dist path の再設計が
必要なため **DEFERRED**（別の共通基盤 Issue 向け）であり、完全並列安全性は PASS と主張
しない。`rustcrypto-ffi/dist/.shared-archive.lock` は 0-byte の flock placeholder で
active/stale lock ではない（`.shared-archive.lock.dir` / owner / pid 等が残る場合は別の
stale 状態として調査する）。

主要な環境変数（既定値は script 実装と一致）:

| 変数 | 既定 | 意味 |
|---|---|---|
| `HALO2_KZG_MIGRATION_TIMEOUT` | `900` | IPA consumer 1 実行の timeout 秒（正の整数） |
| `HALO2_KZG_MIGRATION_BUILD_TIMEOUT` | `1800` | IPA cargo/rustc build timeout 秒 |
| `HALO2_KZG_MIGRATION_VERIFYONLY_MIN_CHECKS` | `250` | IPA verify-only の下限 guard（実測件数は下記の 360/372） |
| `HALO2_KZG_MIGRATION_FRI_PREFLIGHT_MODE` | `auto` | FRI fixture preflight の tracked-source 検査 mode。`auto`（Git checkout は `git ls-files`、非 Git snapshot は内容のみ）/ `git`（Git tracked 必須）/ `snapshot`（`HALO2_KZG_MIGRATION_FRI_TRACKED_INVENTORY` 必須） |
| `HALO2_KZG_MIGRATION_FRI_TRACKED_INVENTORY` | 未設定 | snapshot mode で検証する tracked inventory file（`git ls-files tests/fixtures/halo2_kzg_migration/fri` の 9 paths）。`snapshot` mode では必須 |
| `PROOF_INTEROP_REUSE_PREPARED` | `0` | `ci/test_proof_interop.sh` の準備済み bundle identity 再利用（`0`/`1` のみ） |
| `PROOF_INTEROP_ARTIFACT_DIR` | 未設定 | interop の診断 log/summary 保存先 |
| `HALO2_KZG_BENCH_RUNS` | `20` | benchmark 実測回数（20 未満は exit 1） |
| `HALO2_KZG_BENCH_WARMUP` | `2` | benchmark warmup 回数（2 未満は exit 1） |
| `HALO2_KZG_BENCH_TIMEOUT` | `7200` | benchmark 1 process の timeout 秒 |
| `HALO2_KZG_BENCH_BUILD_TIMEOUT` | `1800` | benchmark build timeout 秒 |
| `HALO2_KZG_BENCH_OUT` | `docs/engineering/halo2-kzg-migration-benchmark.jsonl` | JSONL 出力先 override |
| `WASI_SDK_PATH` / `WASMER` / `WASMER_BIN` / `NIM` | §8 の固定値 | 固定 toolchain（Nim 2.2.12 / Rust・Cargo 1.99.1 / WASI SDK 35 / Wasmer 7.6.0） |

期待される inventory・実測（2026-12-17 再監査、新 revision。旧値は履歴）:

- **IPA `multi_v2` / `single_v1`**（fixture revision
  `halo2-kzg-migration-pasta-ipa-fixtures-v2`）:
  - Rust example tests **20 passed**（verify-only **14 passed**）。fixture manifest は
    現行 2 circuits（`single_v1` / `multi_v2`）と historical 4 files を検証し、
    witness/PK/旧 `RCH2*` magic を含まない。core archive に `zakura_halo2_kzg_` roots なし。
  - Native/WASI prover staticlib は各 **10 C ABI roots**、同一 Nim consumer は
    `--emit` **各 356 checks**、cross-target verify **各 354 checks**（failed 0）。
    Native↔WASI の single/multi proof を両方向で交換・検証。
  - verify-only は 3 target archive（Native/WASI/Bare）各 **10 roots / prove stubs 2**
    （status 27）で禁止 prover/PK/secret-RNG symbol 不在。Native/WASI verify-only は
    pinned fixtures **各 360 checks**、fresh prover proofs **各 372 checks**（failed 0）。
  - Bare Wasm: Nim verify-only final link（**link-only、実行しない**）
    **1,301,833 B / SHA-256 `61abc6be668ac34346947c10ffd5064328450a34d2223e87816f6adda1c6e287`**、
    imports 0 / exports 2、required roots 9、final prove stubs 0、forbidden symbol 不在。
    archive 17,451,644 B（`c1a2bc66...`）は consumer roots 10 / prove stubs 2。
    supplemental Rust Bare probe 1,276,884 B は補助証跡。prover-enabled Bare は未構築・
    PASS 主張なし。
  - 混入/欠落負例: wrong target/profile、missing/empty archive、size/checksum mismatch、
    forbidden flags、旧集約 archive、wrong prover archive/features、missing root、
    schema v1 Bare 拒否の **20 cases** PASS。legacy gate は `lib_halo2` 117 /
    `halo2_multi_fixture` 1 / `halo2_robustness` 12 / `halo2_kzg_migration` 3 tests。
  - 履歴（2026-12-16 v1）: Rust 11 tests、Native/WASI 333/331 checks、Bare 1,265,863 B は
    旧 revision の値であり現行 v2 の PASS 証跡に流用しない。
- **FRI AIR `(10,2)` rev2**（fixture revision `halo2-kzg-migration-fri-fixtures-v1`、
  current revision 2、descriptor manifest 334 B / digest
  `35ef189838515e8df3e99c7116bec10ebcd82ed6fe2cd579d1c6bb9c15ad003d`）:
  - Rust example `halo2_kzg_migration` **14 passed**（verify-only **6 passed**）、
    raw FFI `halo2_kzg_migration_ffi` **8**（verify-only **5**）。
  - prover suite は Native/WASI **各 11 cases**（WASI wasm 6,482,034 B）、proof interop は
    **3 cases × 両方向**。verify-only suite は Native/WASI **各 9 cases**、Native は
    2 回反復で structured events 完全一致、verify-only の `prove` は compile-negative
    （undeclared routine）で prover では compile exit 0。WASI verify-only wasm
    5,191,552 B（`526ecadf...`）、Native final artifact 8,154,352 B（`355e6ef2...`）。
  - manifest/archive/feature/symbol closure は prover と verify-only を分離し、
    verify-only に prover/PK/secret-RNG roots 不在。Bare は verify-only Nim final link
    （**link-only、実行しない**）**1,921,876 B / SHA-256
    `7b54fcaf81c411bac454891d459bcb08d66cc611117bb26516e536efe6741061`**、imports 0 /
    exports 2（`memory` + `nim_probe_halo2_kzg_migration_fri`）、required roots 10、
    defined 531 / undefined 0 / sections 13。Bare manifest 負例 **39 cases**、report
    負例 **15 cases** PASS。Bare prover profile の final link は主張しない。
  - inventory は **69 modules / 545 cases**、`python3 ci/test_validate_test_cases.py`
    10 tests OK、`cd ci/wasm && python3 -m unittest` 78 tests OK。標準
    `ci/build_wasm.sh` core-manifest route smoke は `plonky3-app-verify-only` /
    `plonky3_app_probe` 25,682 B（`07bd2a57...`）。
- **benchmark**: `halo2-kzg-migration-benchmark.jsonl` は履歴 v1 4 records + T07 v2
  baseline 6 records を byte-for-byte 保持 + T10 追補 v2 6 records = **16 records**。
  T07 baseline の IPA multi v2 warm prove p50/p95 は Native 233.580/265.494 ms、WASI
  1,179.405/1,460.031 ms、FRI rev2 は Native 10,329.503/11,713.828 ms、WASI
  15,879.491/18,959.847 ms で warm p95 が 5 s 設計参考値を超過していた（履歴・原因は
  `warm_p95_over_5s_note` と benchmark 文書 §1–§6）。T10 追補（単発 prove / bounded
  allocation）の同一条件再測定では FRI rev2 が Native p50/p95 1,501.219/1,835.291 ms、
  WASI 2,079.302/3,001.274 ms となり `warm_p95_over_5s_count=0`（5 s は参考値、
  SLO / 保証ではない）。新規 record は `benchmark_revision="t10-single-call-prove-v1"`、
  `initial_buffer_capacity_bytes=1048576`、`provider_max_proof_len_bytes=1048576`、
  `prove_calls_per_invocation=1`、`invocation_count_evidence` を記録し、検証済み
  `maxProofLen`（1 MiB 上限）を 1 回確保して `providerProve` を 1 回だけ呼ぶ契約と
  synthetic provider suite 17 cases（Native/WASI）を根拠とする。旧 4096 B grow との
  一時 allocation 増（最大 +786,432 B、<= 1 MiB）を disclosure として数値記録する
  （詳細は benchmark 文書 T10 追補と evidence §8。benchmark は `f842131` + dirty
  30-path worktree 実測で clean commit の性能証明ではない）。
- **T12 候補 snapshot 検証（2026-12-17、候補・履歴。正式判定は次項）**:
  base `f842131a4896d30fb245b27fb11009a17904e395` + reviewed 36 paths（modified 32 +
  new 4、candidate patch hash sha256 `8818042ccfcce23e5df71623d4221689652bacf9a37b7063b1aaa55c1394a19b`）
  の `.git` なし候補 snapshot を、T11 契約に従い全 gate sequential 実行し全 exit 0。
  preflight は build 前に `mode=snapshot tracking=inventory` で PASS（44 tests OK）。
  IPA: Rust 20 / verify-only 14、legacy 117/1/12/3、verify-only archive roots=10 / prove
  stubs=2、Bare Nim final **1,301,945 B / SHA-256 `3501fd77...`**（imports 0 / exports 2 /
  required roots 9 / final prove stubs 0 / forbidden absent、**link-only、未実行**）、
  manifest negatives 20。FRI: prover Native/WASI 各 11、interop 3×両方向、verify-only
  各 9（determinism runs=2 identical）、closure verify-only roots=12 / prover roots=13、
  manifest negatives 39 / report negatives 15、Bare Nim final **1,922,114 B / SHA-256
  `335b1e16...`**（T10 dirty 記録 1,921,876 B と 238 B 差、link-only、未実行）。proof
  interop `--profile all`: implemented=6/6 directions=9（`groth16-bn254` WASI producer は
  明示 unsupported）、Plonky3 application PASS 20 / SKIP 1（`external-git-consumer`）、
  provider 17、WASI suites 26/13/17/3/2/3。S3 永続 artifact は IPA archive 17,450,208 B
  (`96717ea5...`) / manifest `2788e937...` / report `337fe19a...` / verify_report symbols=9、
  FRI app archive 3,898,664 B (`5aa407ef...`) / common 11,724,688 B (`a68923e9...`) /
  manifest `ea4ba419...` / report `bfc5387e...` / verify_report symbols=10、policy と
  `audit_summary.json`（all_checks_pass=true）を含め PASS。helper / local distribution
  回帰（test_validate 10 tests、audit modules=69 cases=545 entries=28、consolidation+cleanup
  22、prepared bundle contract 30、shared concurrency 10、ci/wasm 78、fail-closed contract、
  archive split 25 archives/129 roots no BN254、release consumer 3 targets、release staging
  20 cases + real 3 targets、migration priority（任意 KAT は明示 SKIP）、halo2 IPA codec
  14+11、zakura entropy 3+3+3+3）もすべて exit 0。source baseline 1,288 files と
  fixture 9 paths は不変、生成物 31,020 は許可領域のみ、lock は 0-byte placeholder で
  stale なし。上記 IPA Bullet の Bare 1,301,833 B は T08、FRI Bullet の 1,921,876 B は
  T08/T10 時点の履歴値である。透明化: `.git` なし snapshot は `ci/lib/prepared_bundle.py` の identity 用に
  一時 `/application/.git` metadata（`GIT_DIR`/`GIT_WORK_TREE`）を要した（source 起因の
  失敗ではない）。詳細ログは `/tmp/opencode/t12/T12_RESULTS.md` / `provenance.json` /
  `logs/` / `artifacts/`（tmp のみ、未コミット）。**候補時点の pending は次項の正式
  committed clean checkout 検証（commit `c98b6cb`）で解消済み**であり、候補 snapshot の
  値・手順は履歴として保持する（evidence §9 / §10、branch rule 現行判定節）。
- **T12 正式 committed clean checkout 検証（2026-12-17、最終 PASS）**:
  commit `c98b6cbe95fb03f001ca570d99e1407b01b89d22` を対象に、clone
  `/tmp/opencode/t12-formal/repo` を実 Git の full local clone（`git clone --no-hardlinks
  --no-checkout`）で作成し remote 削除・detached HEAD・実 `.git` として実行した。初期・最終
  `git status --porcelain --untracked-files=all` は空、repo-local `target/dist/vendor/build`
  は初期に存在せず、`/application` の build artifact / worktree は入力にせず
  `GIT_DIR`/`GIT_WORK_TREE` workaround を使用していない。FRI tracked inventory は
  `/tmp/opencode/t12-formal/fri-tracked-inventory.txt` の **9 paths**、baseline は
  **1,288 tracked files** で全 sha256 不変。固定 env は
  `WASI_SDK_PATH=/tmp/opencode/wasi-sdk`、`WASMER=/tmp/opencode/wasmer-extract/bin/wasmer`、
  `TMPDIR=/tmp/opencode/t12-formal/tmp`、`PATH` の wasmer extract prefix、
  `HALO2_KZG_MIGRATION_FRI_PREFLIGHT_MODE=snapshot`、
  `HALO2_KZG_MIGRATION_FRI_TRACKED_INVENTORY=/tmp/opencode/t12-formal/fri-tracked-inventory.txt`、
  `CARGO_TARGET_DIR` / reuse 系 / `GIT_DIR` / `GIT_WORK_TREE` 系は unset。toolchain は
  Rust/Cargo 1.99.1、Nim 2.2.12、Wasmer 7.6.0、WASI SDK 35.0+m / LLVM 23.1.6、Python 3.14.4。
  T11 契約に従い全 gate を sequential 実行（`timeout --signal=TERM --kill-after=30 5400`）し、
  全必須 gate exit 0。ログは `/tmp/opencode/t12-formal/logs/`（`*.log/.status/.duration`）、
  成果物は `/tmp/opencode/t12-formal/artifacts/`、provenance は
  `/tmp/opencode/t12-formal/provenance.json`、正本結果は
  `/tmp/opencode/t12-formal/T12_FORMAL_RESULTS.md`（tmp のみ・未コミット）。
  T12a は preflight PASS（`mode=snapshot tracking=inventory`、files=8+manifest、v1
  historical / V2 current air10 rev1/2）、unittest **44 tests OK**、fixture 9 paths と
  `.gitignore`（sha256 `0b0e2bf3...`）不変・拡張子なし FRI file 0。T12b: IPA
  `nimble testHalo2KzgMigration`（1086s）Rust prover 20 / verify-only 14、legacy
  117/1/12/3、Native/WASI consumer checks emit 356 / cross 354、verify-only archives roots 10 /
  prove_stubs 2、pinned 360 / fresh prover proofs 372 Native/WASI、Bare final **1,301,875 B** /
  SHA-256 `4c98dc1c828e11f538ab39a44b571ca2f8edc20ca8f43785edaae3a8688ab8d1`（imports 0 /
  exports 2 / required roots 9 / final prove stubs 0 / forbidden absent、**link-only、未実行**）、
  manifest negatives 20、supplemental Rust Bare probe 1,276,918 B `5f508deb...`; FRI
  `nimble testHalo2KzgMigrationFri`（506s）preflight PASS before build、prover Native/WASI 各 11、
  interop 3×両方向、verify-only 各 9（determinism runs=2 identical、structured_events=9）、
  compile-negative PASS、closure feature/archive 3 targets（verify roots 12 / prover roots 13）/
  closure audit PASS、manifest negatives 39 / report negatives 15、Bare final **1,921,975 B** /
  SHA-256 `c4a3bec24a1936df190f5c8bd68ed5241410ce9a6fb56fb41dbd00d9cbcda3ff`（imports 0 /
  exports 2 / required roots 10 / forbidden・getrandom・random_cb absent、**link-only、未実行**）;
  proof interop `--profile all`（1326s）implemented=6/6 directions=9（bls 4 / zakura 12 /
  plonky3-app 3 / bulletproofs-r1cs 2 / halo2-ipa 2 各両方向、groth16-bn254 2 native→wasi、
  wasi→native は明示 unsupported）+ FRI supplement（57s）3×両方向; Plonky3 application（896s）
  PASS 20 / SKIP 1（`external-git-consumer` は `PLONKY3_EXTERNAL_GIT_SHA` unset の既存明示
  SKIP、local fresh consumer 実行）・provider Native 17・app 26 / typed 13 / coexistence 3 /
  verify-only 2 / air smoke 3; WASI（200s）suites 26/13/17/3/2/3・prepared identity strict PASS。
  T12c S3 永続成果物: IPA archive 17,450,842 B sha256
  `47de5a10eb7b9070c81fe3ba25fe16ea38465446e44f3629476830b0160800dd` / manifest 2,977 B sha256
  `38728d3f...` / final wasm 1,301,875 B `4c98dc1c...` / report 6,489 B `57cd883e...` /
  audit_summary 3,461 B `d5dab89a...` all_checks_pass=true / `verify_report: OK symbols=9` /
  policy `158e59f5...`（defined_symbols_full 602 / nm lines 924 / undefined 0）; FRI app archive
  3,901,316 B `7b5ade40...` / common 11,724,928 B `9bf322b7...` / manifest 4,156 B `6c39dd82...` /
  final wasm 1,921,975 B `c4a3bec2...` / report 6,869 B `cd5bc88e...` / audit_summary 3,921 B
  `1cc14208...` all true / `verify_report: OK symbols=10` / policy `e3aaea5f...` / FRI bare audit
  PASS（defined_symbols_full 531 / nm lines 847 / undefined 0） / closure PASS。helper / local
  distribution 13 gates 全 exit 0（test_validate 10、audit modules=69 cases=545 entries=28、
  consolidation+cleanup 22、prepared bundle 30、shared concurrency 10、ci/wasm 78、fail-closed
  ALL PASS、archive split 25 archives/129 roots no BN254、release consumer 3 targets 25/129
  isolated install verification true legacy BN254 rejected、release staging 20 + real 3 targets、
  migration priority PASS（任意 KAT 明示 SKIP）、halo2 IPA codec 14+11、zakura entropy
  3+3+3+3 + 6 targets nm ok）。source integrity / lock: HEAD 不変、clean status、baseline 1,288
  files・FRI 9 paths 不変、ignored generated 31,020 は許可領域のみ、logs に `/application/`
  参照 0、lock は 0-byte placeholder のみで stale なし `flock_free=yes`。明示 SKIP / 非対応 /
  対象外は `groth16-bn254` WASI producer unsupported、`external-git-consumer` SKIP 1、
  migration priority 任意 KAT SKIP、Bare IPA/FRI link-only 未実行、および外部監査・本番承認・
  公開 release・GitHub Actions/macOS/Browser/JS/ICP で、いずれも PASS に数えない。正式 PASS
  により T12a–T12d / T12 はすべて完了、T09–T12 全完了、**#121 最終ローカル受入は完了**、
  **Gate A–D 最終ローカル完了**を最新正式 source commit `c98b6cb` で確認した（ローカル受入
  のみ、experimental / 未監査 / production-blocked を維持）。詳細・再現手順・証跡は
  [evidence §10](halo2-kzg-migration-evidence.md) と branch rule 最終現行判定節を参照。

fail-closed 負例の期待: 上記の missing tool/toolchain/target、wrong target/profile、
missing/empty archive/fixture/report、size/checksum mismatch、旧集約 `.a`/旧 `RCH2*`/
historical revision の受理、forbidden link flag、missing required root、schema v1 Bare、
verify-only への prover/PK/secret-RNG symbol 混入、0 checks/summary 欠落・重複、
Wasmer trap/nonzero/timeout、Bare report/wasm/profile 不一致、benchmark の
`RUNS<20` / `WARMUP<2` はすべて非 0 終了になる。Bare Wasm の PASS は final link /
静的検証のみを意味し、実行 PASS ではない。

## 5. optional profile と `-d:rustCryptoProfile`

Nim の profile は `-d:rustCryptoProfile=<profile-label>` で manifest/vendor の
profile を選ぶ。Native の `RUSTCRYPTO_TEST_PROFILE` は次のいずれか:

| `RUSTCRYPTO_TEST_PROFILE` | profile label | Cargo features / 追加 define |
|---|---|---|
| `release`（既定）または `default` | `release` | 標準（`full`、BN254 backend なし） |
| `bn254` | `bn254` | `--no-default-features --features minimal,bn254`、`-d:rustcryptoBn254`（独立 BN254 bundle。旧 `field-only` / `legacy` profile は削除済み） |

その他の opt-in profile（例: Groth16/BLS12-381 prover）は、標準 bundle を上書き
しないよう固有の label を付けて build し、同じ label を Nim に渡す:

```bash
bash ci/build_test_archives.sh \
  --target linux-x86_64 --profile release --profile-label blsprover \
  --features full,groth16-bls12381-prover --policy standard
nim c -r -d:rustCryptoProfile=blsprover tests/algorithm/test_groth16_bls12381_prover.nim
```

- `ci/build_test_archives.sh` は opt-in `--features`（`full` 以外）または
  `--no-default-features` に `--profile` と異なる `--profile-label` を必須とする。
- `ci/test_wasi.sh` の `--features` / `--profile-label` / `--policy` も同じ規則で、
  opt-in `--features` に標準と異なる label を要求する。
- `ci/build_wasm.sh` の `--profile` または `BUILD_WASM_PROFILE` に label を渡す。
  label に `verify-only` / `verifyonly` を含む場合は prover symbol 不在検査を追加する。
- 対象 profile ごとの Native/WASI/Bare 対応は
  [`wasi-capability-table.md`](wasi-capability-table.md) と
  [`test-migration.md`](test-migration.md) を参照し、未検証 profile を supported と
  扱わない。
- Halo2 KZG→IPA / FRI の移行例は上記 `RUSTCRYPTO_TEST_PROFILE` の値ではなく、§4.5 の
  専用 opt-in task / `ci/test_halo2_kzg_migration*.sh` で実行する。標準 bundle を
  上書きせず、`nimble test -y` / `testWasi` / `buildWasm` の既定動作も変更しない。

## 6. fixture の扱い

- Native/WASI は `tests/fixtures/` の同じ fixture と期待値を共有する。
- compile-time embedding（`staticRead`）は Wasmer の preopen 不要。
- 実行時 `readFile` を使うテストは、絶対 guest path に一致する最小権限の preopen
  が必要である。共有 suite と `tests/algorithm/test_hpke.nim` は `staticRead` で
  fixture を埋め込むため preopen 不要。runtime I/O の例は Bulletproofs R1CS
  （`ci/test_bulletproofs_wasi.sh` が書込み可能 preopen と `--app-arg /wasi/bulletproofs`
  を設定）と Plonky3 application（`ci/test_plonky3_app_wasi.sh` が preopen と
  `--env PLONKY3_APP_FIXTURES=/wasi/plonky3` / `PLONKY3_APP_WITNESSES=/wasi/plonky3`
  を設定）。`ci/test_wasi.sh` の `--source` に渡す suite は
  `WASI_TESTS_EXECUTED <n>` / `WASI_TESTS_FAILED <m>` を 1 回ずつ出力する契約なので、
  preopen 指定の例は次のとおり:

  ```bash
  WASI_PREOPEN=/application/tests/fixtures:/application/tests/fixtures \
    bash ci/test_wasi.sh --suite smoke
  WASI_PREOPEN=/path/to/fixtures:/wasi/bulletproofs \
    bash ci/test_wasi.sh --source tests/wasi/bulletproofs_suite.nim \
    --features full,bulletproofs-r1cs-poc --profile-label bulletproofs_r1cs \
    --policy any --nim-define rustcryptoBulletproofsR1csPoc \
    --app-arg /wasi/bulletproofs --timeout 300
  ```

- `WASI_FIXTURE_ROOT`（既定 `tests/fixtures`）は compile 前に存在検査される。
  `WASI_REQUIRED_FIXTURES` は fixture root 相対のカンマ区切りパスで、欠落・`..`・
  絶対パスを fail closed に拒否する。
- working directory の違いで結果が変わってはならない。fixture 欠落や I/O 失敗を
  skip で成功扱いしない。

## 7. failure diagnosis

まず exit status と stderr を確認する。WASI の build/stdout/stderr/summary は
`WASI_ARTIFACT_DIR` を設定すると保存される。

```bash
WASI_ARTIFACT_DIR=build/wasi-artifacts bash ci/test_wasi.sh --suite smoke
```

| 症状 / メッセージ | 確認点 |
|---|---|
| `required tool not found on PATH` | `nim`、`nimble`、`cargo`、`rustc`、`python3`、`timeout`、`sha256sum`/`shasum` |
| `WASI SDK not found at WASI_SDK_PATH` / version mismatch | `WASI_SDK_PATH`、`VERSION`、`WASI_SDK_EXPECTED_VERSION` |
| `Wasmer version mismatch` | `WASMER` の実体が `wasmer 7.6.0` か、`WASMER_EXPECTED_VERSION` |
| `Nim version mismatch` | `NIM` が Nim `2.2.12` か、`NIM_EXPECTED_VERSION` |
| `Rust target is not installed` | `rustup target add wasm32-wasip1 wasm32-unknown-unknown` |
| archive bundle/manifest missing または resolver mismatch | `ci/build_test_archives.sh` で対象 target/profile-label を再生成し、Nim define/環境変数の label を一致させる |
| `legacy aggregate archive is forbidden` | 集約 `librust_crypto_ffi.a` を削除し、方式別 bundle を使う |
| checksum mismatch | bundle を再生成し、manifest と `.a` の不一致を残さない |
| `undefined weak` / `_start` trap | WASI entry shim（`--noMain`）と WASI SDK clang/sysroot を確認 |
| `unexpected host import` | import は `wasi_snapshot_preview1` のみ。JS import/未解決 symbol を許容しない |
| `0 tests` / `0 suites` / summary 欠落 | suite が実際に inventory を実行し、WASI summary を 1 回だけ出力するか確認 |
| `timed out` / trap / nonzero | timeout、stack size、失敗 assertion。`--suite failure` は意図的に非 0 になるのが正常 |
| fixture missing / `IOError` | `WASI_FIXTURE_ROOT`、`WASI_REQUIRED_FIXTURES`、`WASI_PREOPEN`、`staticRead` 化 |
| Bare Wasm の final link/validation 失敗 | `build/wasm/.../report.json`、manifest target/profile、required archive IDs、`--forbid-symbol-file` の forbidden symbols、linker/llvm-nm。同名 LOCAL symbol は別 object 由来なら許容、GLOBAL/external 重複は失敗 |

## 8. fail-closed 契約と環境変数

次の事象はすべて非 0 終了として扱われる。`|| true`、`set +e` による握り潰し、
未インストールを成功扱いする分岐、代替 runtime への fallback、未実行 suite の
PASS、旧 JSON report 形式だけを再現した PASS は禁止する。

- runner/toolchain/target 欠落・バージョン不一致
- archive/manifest/fixture/report 欠落、stale または wrong target/profile の archive、
  checksum mismatch、集約 `.a` の混入
- 必須 symbol 欠落、final Wasm link 失敗、想定外 host import、
  verify-only profile への prover symbol 混入、`--forbid-symbol-file` 指定 symbol の混入、
  GLOBAL/external symbol の重複（別 object 由来の同名 LOCAL symbol は許容）
- 0 tests/0 suites、suite inventory の空・必須ケース未実行、`[FAILED]`、
  summary 欠落・重複、Wasmer trap/nonzero/timeout、乱数供給失敗
- 意図的失敗 fixture（`--suite failure`）が exit 0 になる場合

主な環境変数:

| 変数 | 既定 | 意味 |
|---|---|---|
| `WASI_SDK_PATH` | `/opt/wasi-sdk` | WASI SDK 35 の配置。clang と `share/wasi-sysroot` を検査 |
| `WASI_SDK_EXPECTED_VERSION` | `35` | `ci/toolchain.env` の `WASI_SDK_TEST_VERSION` と一致を要求 |
| `WASI_CLANG` / `WASI_SYSROOT` | 導出 | toolchain 検証で設定・export される |
| `WASMER` | `wasmer`（PATH） | Wasmer 実行ファイルパス |
| `WASMER_EXPECTED_VERSION` | `7.6.0` | `wasmer --version` の完全一致要求 |
| `NIM` | `nim`（PATH） | Nim コンパイラ |
| `NIM_EXPECTED_VERSION` | `2.2.12` | `ci/toolchain.env` の `NIM_TEST_VERSION` と完全一致を要求（明示 override 時のみ警告付きで変更可） |
| `RUST_EXPECTED_VERSION` | `1.99.1` | `ci/toolchain.env` の `RUST_TEST_VERSION` と完全一致を要求（明示 override 時のみ警告付きで変更可） |
| `WASI_ARTIFACT_DIR` | 未設定 | 設定時に wasm/log/summary を成功・失敗・timeout 共通の一意ディレクトリへ保存 |
| `NATIVE_ARTIFACT_DIR` | 未設定 | `ci/test_native.sh` の nimble/archive log、manifest hash、summary を保存（未設定は no-op） |
| `BARE_ARTIFACT_DIR` | 未設定 | `ci/build_wasm.sh` の build/link/validate log、report、生成済み wasm を保存（未設定は no-op） |
| `PROOF_INTEROP_ARTIFACT_DIR` | 未設定 | interop runner の診断 log・summary を保存（未設定は no-op） |
| `RUSTCRYPTO_TEST_PROFILE` | `release` | `ci/test_native.sh` の profile（`release`/`default`/`bn254`。旧 `field-only`/`legacy` は REMOVED） |
| `WASI_FIXTURE_ROOT` | `tests/fixtures` | fixture root |
| `WASI_REQUIRED_FIXTURES` | 未設定 | 必須 fixture のカンマ区切り相対パス |
| `WASI_PREOPEN` | 未設定 | `host:guest` の Wasmer `--volume` 指定 |
| `WASI_TIMEOUT` | `60` | Wasmer 実行 timeout 秒（CLI `--timeout` で上書き可） |
| `WASI_STACK_SIZE` | `1048576` | Wasmer `--stack-size` バイト |
| `WASI_PREPARE_ARCHIVES` | `1` | `0` または `--no-prepare-archives` で既存 bundle を検証のみ |
| `BUILD_WASM_TARGET` | `wasm32-unknown-unknown` | S3 の既定 target（他 target は拒否） |
| `BUILD_WASM_PROFILE` | `release` | S3 の既定 profile label |
| `BUILD_WASM_OUT_DIR` | `build/wasm/<target>/<profile>` | S3 出力先 |
| `CARGO_TARGET_DIR` | `rustcrypto-ffi/target` | 相対パスは `rustcrypto-ffi/` 基準。並列用途は分離する |
| `TMPDIR` | `/tmp/opencode`（script 既定） | 一時 work directory の親 |

## 9. 非対応・サポート範囲の参照先

- WASI/Native/Bare の capability と理由・代替検証:
  [`wasi-capability-table.md`](wasi-capability-table.md)
- 旧テストから新 gate への移行表と coverage mapping:
  [`test-migration.md`](test-migration.md)
- 生の棚卸し:
  [`test-execution-inventory.md`](test-execution-inventory.md)
- 決定と非保証:
  [`ADR-0126`](../adr/ADR-0126-nim-centered-test-platform.md)

Wasmer/WASI の成功を Browser、Web Crypto、ICP host API、PocketIC 実行の代替と
して主張しない。S3 は build/link validation であり実行 PASS ではない。

## 10. 追加契約の確認コマンド（実測済み）

```bash
python3 ci/check_toolchain.py
bash ci/test_toolchain_contract.sh
python3 ci/test_validate_test_cases.py
python3 ci/test_audit_test_entrypoints.py
python3 ci/audit_test_entrypoints.py
python3 ci/wasm/test_verify_only_policy.py
python3 ci/wasm/test_verify_report.py
python3 ci/wasm/test_archive_coverage.py
bash ci/test_wasi_artifacts.sh
bash ci/test_artifact_lib.sh
bash ci/test_proof_interop_contract.sh

# 実機: 全実装 profile の Native<->WASI fresh proof 交換と negative 検査
WASI_SDK_PATH=/opt/wasi-sdk WASMER=/opt/wasmer/bin/wasmer \
  PROOF_INTEROP_ARTIFACT_DIR=build/interop-artifacts \
  bash ci/test_proof_interop.sh --profile all

# 実機: 全適用 Bare profile の archive coverage 100%（Wasm は実行しない）
# 先に ci/build_test_archives.sh / ci/build_plonky3_application_bundle.sh で各 bundle を生成する。
bash ci/test_bare_archive_coverage.sh
```

- 以下の 2026-12-15/16 実測に含まれる field-only / legacy の値は 0.4.0 #129 で削除済みの
  Historical 記録である。**#129 現行 inventory は 58 modules / 484 cases / 28 entries**、
  独立 BN254 は Native/WASI 各 35 cases + Bare final link（最終結果は
  [bn254-stage-d-evidence.md](bn254-stage-d-evidence.md)）。
- 2026-12-15 実測: inventory は 65 modules / 494 cases、`audit_test_entrypoints.py`
  は `PASS modules=65 cases=494 entries=24`。`ci/wasm/test_verify_only_policy.py` 43 tests /
  `ci/wasm/test_verify_report.py` 12 tests / `ci/wasm/test_archive_coverage.py` 17 tests PASS。
- Native: `ci/test_native.sh` は release 240 cases（`native-root`: algorithm 202 +
  field-profile 12 + inventory 6 + roots 20）、field-only delta 40 cases
  （`bn254_field_suite`）、legacy delta 114 cases（`bn254_legacy_suite`）PASS。
  WASI: `nimble testWasi` は algorithm 220 tests / roots 20 tests PASS。
- WASI opt-in 再検証（R10.5 delta 適用後）: Bulletproofs R1CS 12 / Plonky3 application
  （26/13/9/3/2 と AIR 6/8/9 smoke 3）/ Zakura 11 / Groth16/BLS verifier 15 / prover 21 /
  BN254 legacy 110 / field-only 40 tests がすべて failures=0、structured validator PASS。
- `ci/test_fail_closed_contract.sh` は 35 項目すべて PASS（toolchain/verify_report/
  proof interop/artifact 契約、CI 集約・contract cleanup・prepared bundle identity 契約、
  missing tool/target/fixture、timeout、strict validator の SKIP/改ざん/重複/欠落/件数偽装、
  Bare link 等。2026-12-16 ローカル実測）。
- `ci/test_proof_interop.sh --profile all` は実装済み 6 profile（BLS12-381、Zakura、
  Plonky3 application、Bulletproofs R1CS、BN254 legacy Groth16 は Native→WASI のみ、
  Halo2 IPA）を実行し、11 方向・延べ 30 case の validator ログと negative 検査が PASS。
  BLS 単独 `ci/test_groth16_bls12381_interop.sh` も 4 cases 各方向 PASS。
  詳細と非対応理由は [`proof-interop-coverage.md`](proof-interop-coverage.md)。
- `ci/test_bare_archive_coverage.sh` は release 25/25 / legacy 34/34 / field-only 28/28 /
  bls-verifier 26/26 / bulletproofs_r1cs 26/26 / plonky3-app 26/26 /
  plonky3-app-verify-only 26/26 / zakura 26/26 の全 8 適用 profile（計 217 probe）で
  missing/exempt 0、imports 0、manifest/report/wasm hash 整合 PASS を再確認した
  （非適用の bls-prover / plonky3 は fail closed）。Bare は実行しない。
- `ci/test_zakura_verifyonly.sh` は `verify_only_policy.py --profile zakura-verify-only`
  を実 manifest/archive に適用して PASS（sha256 `f339d26831edc52d...`、cargo graph default）。
  `ci/test_wasi.sh` / `ci/build_wasm.sh` は policy 適用 ID/hash を report に記録する。
- artifact: `ci/test_artifact_lib.sh` / `ci/test_wasi_artifacts.sh` PASS。Native/WASI/
  interop runner の成功 run で `NATIVE_ARTIFACT_DIR` / `WASI_ARTIFACT_DIR` /
  `PROOF_INTEROP_ARTIFACT_DIR` に一意ディレクトリと summary/log が保存されることを実測。
  失敗/timeout(124)/compile failure/summary mismatch/保存失敗/警告なし秘密非コピーは
  契約テストと runner 実測で確認済み。
- `test.yml` / `release.yml` は上記 interop、Bare archive coverage、toolchain/proof
  interop contract を呼び、成功/失敗/timeout/compile failure の artifact を
  `if: always()` で upload する。YAML parse と `ci/check_toolchain.py` はローカル PASS。
  GitHub Actions 上の実実行、Docker build、branch protection の required check 更新は
  この環境では未実施（R09 の blocker）。
- 詳細は [`test-platform-completion-design.md`](test-platform-completion-design.md) と
  branch rule を参照する。


### CI 集約（#128 T08 / R10、2026-12-16 追補）

- PR の通常実行は 6 logical jobs（`s1-native-linux` matrix `core`/`zkp-a`/`zkp-b`、`macos-arm64-smoke`、`s2-wasi`、`s3-bare-wasm`、`contract`、`linux-x86_64-docker-compose`）に集約し、手動 `zkp-benchmarks` は workflow_dispatch 専用のまま維持する。旧独立 job（archive-split-native / release-consumer / lean-pq / zakura / zkp-*）は `ci/test_native_profiles.sh` と `ci/test_contract.sh` に移管した。旧→新対応・assertion 分類・未測定項目は [`ci-consolidation-ledger.md`](ci-consolidation-ledger.md) を参照する。
- S1 は `ci/test_native_profiles.sh` を共有し、native-only 指定（`--native-only`）で Halo2/Poseidon の native fixture smoke を実行しつつ旧 wasm build-only は S2/S3 に委譲する。Zakura の旧 wasm archive build-only は S2 WASI suite + S3 zakura profile/coverage + release 3 target archive 契約で置換する。
- S2 は `ci/test_wasi_profiles.sh`、S3 は `ci/build_bare_wasm_profiles.sh` を PR/release で共用する。S2 は profile ごとの wasm32-wasip1 bundle を一度だけ build/split/validate して `ci/lib/prepared_bundle.py` の identity sidecar（bundle 外）を記録し、機能 suite・proof interop・Plonky3/Bulletproofs fixture を strict 検証付きで再利用する。release Linux は S1/S2/S3 が生成した standard 3 target bundle を `ci/test_release_consumer.sh --no-prepare-archives` と `ci/verify_release_dist_identity.sh` で検証し、最終 tarball と pre-staging archive のバイト一致を確認する。
- Contract job は `ci/test_contract.sh` で archive split、field profiles、C header、feature contract、独立 BN254 contract-only（`ci/test_bn254_standalone.sh --contract-only`）、退役 BN254 拒否、Plonky3 boundary compat、isolated release consumer、3 Linux target の実 staging を 1 回の順序付き gate として実行する。Docker PR job は image build/start、Native SHA-256 KAT、WASI SHA-256 KAT smoke、always cleanup のみを必須とし、フル S1/S2/S3/fail-closed/staging を再実行しない。
- `ci/test_release_archive_staging.sh` は既定で synthetic 回帰を維持し、`RUSTCRYPTO_STAGE_SKIP_SYNTHETIC=1` を `RUSTCRYPTO_STAGE_REQUIRE_REAL=1` かつ明示 target 指定時のみ許可する（不正組合せは staging 前に fail closed）。synthetic target は Linux/macOS の OS 別既定と上書きに対応する。
- 静的契約テストは `python3 ci/test_ci_consolidation.py`、`python3 ci/test_contract_cleanup.py`、`bash ci/test_prepared_bundle_contract.sh`。GitHub Actions 実実行・actionlint・Docker 実機・macOS 実機・branch protection/ruleset 更新はこの環境では未実施のため、ledger / branch rule に blocker として記録する。旧 job 撤去に伴う required check 名の移行は管理者確認後に実施する。
- 2026-12-17 #121 再監査（IPA multi v2 / FRI AIR `(10,2)` rev2）: §4.5 の専用 task / script で
  Native/WASI/Bare link-only gate と benchmark を実行し、inventory は 69 modules / 545 cases。
  詳細な件数・SHA-256・profile 別結果は §4.5、evidence、benchmark 文書を参照する。T10
  追補（generic prove の単発化）で inventory は provider suite 17 cases を含む 545 cases と
  なり、benchmark は先頭 10 records（4 v1 + 6 T07 v2）を保持した 16 records を記録する。旧
  2026-12-16 の IPA v1 値（Rust 11 tests、333/331 checks、1,265,863 B 等）は履歴であり
  現行 revision の PASS 値ではない。
- 2026-12-17 #121 T09–T12 追補: T09 は commit `a0975c4` の静的修正、T10 は provider 17 /
  inventory 69 modules 545 cases と T10 再測定（FRI warm prove p50/p95 Native
  1,501.219/1,835.291 ms、WASI 2,079.302/3,001.274 ms、5 s 参考値未満、capacity 1 MiB・
  1 call・一時 allocation 増最大 +786,432 B を開示）、T11 は shared archive lock の逐次
  実行契約 + atomic publish を採用（完全 immutable snapshot 隔離は DEFERRED、未更新 script
  との無制御並列は unsafe）、T12 は preflight（44 tests、`HALO2_KZG_MIGRATION_FRI_PREFLIGHT_MODE` /
  `HALO2_KZG_MIGRATION_FRI_TRACKED_INVENTORY`）と候補 snapshot（履歴、evidence §9）の
  S1/S2/interop/S3/helper/local distribution 回帰が全 PASS、さらに commit `c98b6cb` の
  正式 committed clean checkout 検証も全必須 gate PASS した（evidence §10）。T12a–T12d /
  T12 はすべて完了、T09–T12 全完了、**#121 最終ローカル受入は完了**、**Gate A–D 最終
  ローカル完了**（ローカル受入のみ、experimental / 未監査 / production-blocked を維持し、
  外部監査・本番承認・公開 release・GitHub Actions/macOS/Browser/JS/ICP は対象外で PASS
  ではない）。詳細・再現コマンド・証跡は evidence §10 と branch rule を参照する。
