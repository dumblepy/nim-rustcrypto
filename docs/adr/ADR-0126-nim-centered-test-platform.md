# ADR-0126: Nim 中心のテスト基盤（Native + Wasmer/WASI + Bare Wasm build）

> **0.4.0 追補（#129、2026-12-18）:** BN254 は独立 opt-in standalone（`-d:rustcryptoBn254` / Cargo `minimal,bn254` / archives `bn254` + `bn254_field` / `testBn254`）に置換され、旧 `bn254-legacy` / `bn254-field-only` profile と BN254 proof/hash backend は REMOVED された。本文中の旧 legacy 行・件数は historical。

- Status: Accepted（#128 PR scope、experimental）
- Date: 2026-12-15
- Related: ADR-0097, ADR-0110, ADR-0118, ADR-0125,
  `docs/engineering/test-migration.md`,
  `.agent/rules/project.mdc` 6章

## Context

本リポジトリの品質保証は、RustCrypto 実装を C ABI の方式別静的アーカイブとして
提供し、Nim 公開 API から利用できることを中心に据える。しかし現行 CI は Nim/Rust
に加えて Node.js、Chromium Worker、Playwright、wasm-bindgen、Node WASI、PocketIC
および方式別の JS adapter/外部回路を横断している。

この構成には次の問題がある。

- 同じ暗号・API 契約を複数言語・複数 runtime で重複検証しており、新機能ごとに
  JS/ICP 用の harness が肥大化する。
- JS テストの green が Nim 公開 API の品質保証と混同され、Browser/Web Crypto/
  ICP host API の実行保証とライブラリ本体の保証の境界が曖昧になる。
- PocketIC は外部 runtime と大きな導入コストを要求するが、本ライブラリの公開契約
  （C ABI、Nim API、archive/manifest、暗号 KAT）の検証には必須ではない。
- WASI は Node WASI に依存せず、固定した runner で実行できる。

## Decision

公開 API の機能検証を **Nim に集約**し、次の 3 シナリオを必須とする。

| Scenario | 対象 | 検証内容 | 必須 |
|---|---|---|---|
| S1 Native functional | Linux x86_64 / macOS arm64 | Nim unittest、FFI、KAT、異常系、必要な Rust 内部テスト | MUST |
| S2 WASI functional | wasm32-wasip1 + Wasmer | S1 と同じ Nim テストの compile/link/run/assert | MUST |
| S3 Bare Wasm build | wasm32-unknown-unknown | 方式別 archive 分割、manifest、Nim consumer final link、Wasm validation（実行しない） | MUST |
| Release contract | 配布対象 | tarball、checksum、manifest、隔離 Nimble install、consumer、feature/symbol closure | MUST |
| Bench/fuzz long-run | Native または WASI | 非日常の手動タスク | MAY |

- S2 の runner は **Wasmer** とし、バージョンを固定する。Node WASI は使用しない。
- S1 と S2 は同じ Nim テストモジュール、fixture、期待値を共有する。target 別に
  同等の assertion を再実装しない。
- S3 は build/link compatibility の検証であり、Bare Wasm の機能実行 PASS では
  ない。import だけして DCE で FFI symbol が落ちた空モジュールを合格にしない。
- Rust 固有の内部不変条件、FFI raw pointer 安全性、panic 境界、secret
  zeroization、codec/property/fuzz、feature/symbol closure は Rust テストまたは
  build-time gate として維持する。
- Node.js、npm/npx、Playwright、Chromium、JS/TS テスト、wasm-bindgen CLI、
  PocketIC 実行を PR/release/手動 workflow/Nimble task/shell のテスト実行経路から
  除去する。別 workflow への退避は認めない。
- 旧 gate は T01 の coverage mapping と S1/S2/S3 の代替検証が確立するまで削除
  しない。未分類・未移植の安全性検証を残したまま削除しない。

## Toolchain

ローカルと CI で同一の固定バージョンを使用する。更新は本 ADR の改訂または
後続 ADR で行う。

| Tool | Version | 備考 |
|---|---|---|
| Nim | 2.2.12（`ci/toolchain.env` の `NIM_TEST_VERSION` で固定） | 実測環境も 2.2.12 |
| Rust | 1.99.1 | 実測環境。CI は固定 toolchain を使用する |
| WASI SDK | 35 | `wasi-sdk-35.0-x86_64-linux.tar.gz`、SHA-256 固定。実測は `35.0+m` / clang `23.1.6-wasi-sdk` |
| Wasmer | 7.6.0 | `wasmer-linux-amd64.tar.gz`、SHA-256 固定 |
| wasm32 targets | `wasm32-wasip1`, `wasm32-unknown-unknown` | `rustup target add` |

Nim 2.2.12 は `--os:wasi` を持たないため、S2 は `--os:linux --cpu:wasm32`、
WASI SDK の clang/sysroot、`-d:rustcryptoWasi` を使ってビルドする。正確な
flags は `ci/test_wasi.sh` と `docs/engineering/test-migration.md` に記録する。

## Support matrix

| Profile / feature | Native | WASI | Bare Wasm | 備考 |
|---|---|---|---|---|
| default（SHA-256 等の標準暗号） | MUST | MUST | MUST（link のみ） | 最初の必須経路 |
| BN254 standalone（独立 opt-in。旧 legacy / field-only は 0.4.0 #129 で REMOVED） | MUST | capability table に従う（`-d:rustcryptoBn254` / `testBn254`） | MUST（link のみ、実行しない） | 既存 Fr/G1/G2 サポートを無断で縮小しない。旧 retired backend は substitute しない |
| Plonky3 / Plonky3 application | MUST | capability table に従う | MUST（link のみ） | 既存の native/JS 実績を Nim へ移す |
| Groth16 / BLS12-381 | MUST | capability table に従う | MUST（link のみ） | prover は Nim で実測済み |
| Zakura / Pasta | MUST | capability table に従う | MUST（link のみ） | 既存 native を維持 |
| leanSPHINCS / XMSS / VM | MUST | 非対応を明示 | 非対応を明示 | Native-only を維持 |

WASI で実行不能な機能は `docs/engineering/wasi-capability-table.md` に理由と
代替検証を明記する。既存 supported 機能の失敗を skip で回避しない。

## Consequences

### 得られるもの

- 公開 API の機能検証が Nim の 1 つの suite に集約され、target 追加時の重複実装が
  減る。
- WASI 実行を Node/Chromium から分離でき、runtime の供給元とバージョンを固定
  できる。
- JS/ICP 固有の実行保証とライブラリ本体の保証を明確に区別できる。
- Bare Wasm は final link と symbol/import closure まで検証され、archive split の
  破損を早期に検出できる。

### 失うもの・主張しないこと

- Browser Worker、Web Crypto、ICP host API、PocketIC canister の実行保証は
  本テスト基盤の対象外となる。Wasmer/WASI の成功をこれらの代替とは主張しない。
- JavaScript SDK の互換性・配布保証は本リポジトリの品質保証に含めない。
- S3 は実行検証ではない。`wasm32-unknown-unknown` の runtime 動作を保証しない。
- production-ready、監査承認、ceremony/key provenance の保証は従来どおりない。

### 維持する契約

- 方式別 archive（`librust_crypto_ffi_<id>.a` + `librust_crypto_ffi_common.a`）と
  manifest schema/target/profile、checksum、root symbol ownership。
- 集約 `.a` を配布・Nim リンクに使用しないこと（SYW-BUILD-001/005）。
- C ABI、Nim 公開 API、wire format、KAT、改ざん拒否、RNG fail-closed、
  secret zeroization、feature/symbol closure。
- 既存 release の対象 OS・配布物名・隔離 consumer 契約。縮小する場合は理由と
  サポート範囲の変更を明記する。

### Migration / rollback

1. T01 の coverage mapping を完成させる。
2. T02 の実 Wasmer SHA-256 smoke と failure propagation を確立する。
3. T03–T06 の build/run/link gate を実装する。
4. T07 で JS/ICP 実行経路を撤去する。撤去前に代替 gate の PASS を必須とする。
5. T08 で `nimble test` / `testWasi` / `buildWasm` と CI/release を統合する。
6. T09 で README、docs、runbook、サポート表を同期する。

問題発生時の rollback は、旧 workflow/task を git 履歴から復元し、新 gate を
無効化したうえで旧 gate を再启用する。ただし旧 JS gate の復活は一時的な
rollback に限定し、恒久的な二重運用にしない。

## Evidence

- 2026-12-15: Native Nim からの ZKP proof 生成を実測。
  - Groth16/BLS12-381 canonical prover: setup/prove/verify、Poseidon、Merkle32、
    PRF、prepared key を含む 21 tests PASS。
  - Halo2 IPA: prepare/prove/verify を含む 15 tests PASS。
  - 履歴（#129 で REMOVED）: Groth16/BN254 legacy opt-in の setup/prove/verify 4 tests は旧記録。現行 replacement は独立 BN254 standalone（`testBn254`）＋新 API（Plonky3/Zakura/BLS v2）で、実行結果は Stage D evidence を参照。
  - circom/snarkjs は proof 生成に不要。外部実装ベクトルの再生成専用である。
- 2026-12-15: T02 WASI PoC 実測（Nim 2.2.12 / WASI SDK 35.0+m / Wasmer 7.6.0）。
  - SHA-256 KAT smoke を wasm32-wasip1 へ compile/link し、Wasmer で
    `tests_executed=3 failures=0` / exit 0 を確認。
  - 故意の assertion failure が Wasmer exit 1 になることを確認。
  - Wasmer/WASI SDK/fixture 欠落、0 tests、summary 欠落はすべて nonzero。
  - Nim 2.2 の `main` シグネチャ不一致は `--noMain` + C の `main(int, char**)`
    shim から `NimMain()` を呼ぶ方式で解決した。
- 2026-12-15: T06 Bare Wasm gate 実測。
  - `wasm32-unknown-unknown` の方式別 archive を manifest 解決し、Nim 公開 API
    （SHA-256 / Ed25519 / BLS）を実参照する probe を final `.wasm` へ link。
  - 145,381 bytes、imports 0、必須 export/symbol 到達を確認。
  - 必須 symbol 欠落、想定外 import、対象外 target はすべて nonzero。
  - verify-only profile で prover symbol 混入 0 を確認。
- T03/T04/T05/T07/T08/T09 の実測結果は進行に合わせて
  `docs/engineering/test-migration.md` と
  `docs/engineering/wasi-capability-table.md` に追記する。

## R10 CI consolidation（2026-12-16）

R10 では CI の重複 build/実行を削減するため、通常 PR の論理 job を 6 に集約した。
`test.yml` の通常 PR logical jobs は `s1-native-linux`（matrix `core` / `zkp-a` /
`zkp-b`）、`macos-arm64-smoke`、`s2-wasi`、`s3-bare-wasm`、`contract`、
`linux-x86_64-docker-compose` の 6 つ。旧 `zkp-benchmarks` job は退役 backend とともに 0.4.0 #129 で削除し、保持する benchmark は明示 opt-in Nimble task として維持する。
S3 Bare Wasm は従来どおり Build-only であり実行しない。

- 旧独立 job（`archive-split-native`, `release-consumer`, `lean-pq`, `zakura`,
  `zkp-halo2`, `zkp-poseidon2`, `zkp-plonky3`, `zkp-plonky3-application`,
  `zkp-bulletproofs`, `zkp-groth16-bls12381`, `zkp-halo2-axiom-lint` 等）は
  `ci/test_native_profiles.sh` と `ci/test_contract.sh` へ移管した。
- S2/S3 は PR/release 共通の driver `ci/test_wasi_profiles.sh` /
  `ci/build_bare_wasm_profiles.sh` で同じ profile 列を実行する。
- R10.5 profile delta suite: release standard は Native 240 / WASI 240 cases
  （WASI は `algorithm` 220 + `roots` 20）を実行し、BN254 field-only delta は
  Native/WASI とも 40 tests、BN254 legacy delta は Native 114 / WASI 110 tests
  （Native-only prover 4 tests を wasm で除外）。未変更の共通 assertion は
  release standard 240 cases の実行を代替証跡とし、共有 source を再実装しない。
- R10.6 build reuse: prepared-bundle identity を bundle 外の sidecar に記録し、
  `ci/test_release_consumer.sh --no-prepare-archives` は source revision/target/
  profile/features/policy/version/checksum を厳格検証して再利用する（欠落・stale・
  wrong-profile・tamper は fallback なしで fail closed）。
- Docker job は image build/start、Native/WASI SHA-256 smoke、cleanup に最小化し、
  フル S1/S2/S3・fail-closed・staging の再実行を除去した。3 Linux target の実 staging
  は standard bundle を生成する Contract/release 経路へ移した。
- release standard tarball は `ci/verify_release_dist_identity.sh` により、Linux 3 target
  （`linux-x86_64`, `wasm32-unknown-unknown`, `wasm32-wasip1`）と macOS arm64 の
  検証済み archive との identity を hash で確認する。
- 詳細な coverage 対応・実測値・未測定/外部 blocker（GitHub Actions 実実行、Docker、
  actionlint、branch protection/ruleset）は
  [`docs/engineering/ci-consolidation-ledger.md`](../engineering/ci-consolidation-ledger.md)
  を参照する。未測定・未実施項目を PASS として扱わない。

## Status of this ADR

本 ADR はテスト基盤の移行方針を確定するものであり、暗号アルゴリズム、回路、
パラメータ、Proof wire format、FFI ABI、Nim 公開 API の再設計ではない。
実装途中の gate を PASS 済みと表示しない。未実装・未検証の項目は
ブランチルールと移行表に残す。
