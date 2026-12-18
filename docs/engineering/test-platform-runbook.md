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

## 4. 正規の実行入口

| コマンド | 検証 |
|---|---|
| `nimble test -y` | 準備済み native archive に対する Nim テスト |
| `bash ci/test_native.sh` | archive 準備を含む Native |
| `nimble testWasi` | Wasmer/WASI 実行 |
| `nimble buildWasm` | Bare Wasm final link / 静的検査 |
| `nimble testProofInterop` | Native↔WASI proof 交換 |
| `nimble testBareArchiveCoverage` | Bare archive coverage |
| `nimble testBn254` | 独立 BN254 の検証 |
| `bash ci/test_contract.sh` | 配布・feature・archive 契約 |
| `bash ci/test_migration_priority.sh` | BN254 依存境界と退役拒否 |

標準 bundle と opt-in bundle は profile label を分離する。
`ci/build_test_archives.sh --help` と各 runner の引数を参照する。
共有 archive の再利用時は identity と checksum を検査する。

## 5. 対応範囲

[capability table](wasi-capability-table.md) と
`tests/wasi/inventory.nim` を参照する。Bare は実行しない。
JS/Browser/ICP の実行保証は含まない。

## 6. 障害診断

toolchain、target、manifest、profile、checksum、fixture、必須 symbol を確認する。
0 tests、skip、timeout、trap、想定外 import、verify-only への prover symbol 混入は失敗。
乱数失敗時に固定 seed へ切り替えない。
ログ保存には runner の `*_ARTIFACT_DIR` を使用する。
`ci/toolchain.env` と `ci/lib/wasi_toolchain.sh` が toolchain 設定を管理する。

[旧手順と測定記録](https://github.com/dumblepy/nim-rustcrypto/blob/eb3cb10980fc580143a85f2a5448ec319ea4362c/docs/engineering/test-platform-runbook.md)
