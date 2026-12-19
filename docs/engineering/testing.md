# テスト・検証契約

現行の規範は [project.mdc §6](../../.agent/rules/project.mdc)、テスト方式の判断は
[ADR-0126](../adr/ADR-0126-nim-centered-test-platform.md)、機能ごとの実行範囲は
[tests/wasi/inventory.nim](../../tests/wasi/inventory.nim)、必須ケースは
`tests/inventory/` と `tests/wasi/` を正とする。ここにケース一覧や実行結果を複製しない。

## 実行モデル

| Gate | 対象 | 成功条件 |
|---|---|---|
| S1 Native | Nim公開APIをNativeで実行 | 同一suiteの必須caseが全件PASS。Rust unit/integration testと内部契約gateも維持 |
| S2 WASI | 同じNim suiteを `wasm32-wasip1` + Wasmer で実行 | compile/link/run/assertが成功。S1とsuite、fixture、期待値を共有 |
| S3 Bare | `wasm32-unknown-unknown` consumer | 各profileの archive coverage、manifest、実APIを参照するfinal link、Wasm静的検査。実行PASSを主張しない |
| Release build | 4 target matrix | 方式別archiveを一度build/splitし、manifest、product identity、feature/symbol closure、tar/checksumを検品 |

機能・回帰・consumer・contract suite は PR CI と開発時 runner で実行する。
release workflow は suite を再実行せず、Linux x86_64、Bare Wasm、WASI、macOS arm64
の4 targetを並列に build / split / validate / stage し、検品済み asset を単一 publish
jobへ渡す。release固有だった検証の対応関係は次のとおり。

| 検証 | 正規実行場所 |
|---|---|
| Rust unit/integration と S1/S2/S3 | PR の S1/S2/S3 job。releaseから実行を削除 |
| Plonky3 公開 Git SHA consumer | `plonky3-published-git-consumer` PR job。PR head SHAを検証し、dispatchは明示SHA必須 |
| macOS removed Nim API / install consumer / staging regression | `macos-arm64-smoke` と共通 contract gate |
| archive split、BN254 standalone / retired rejection、Zakura/feature contract | PR contract / S1 job |
| release bundleの実物、target/version/product identity、tar/checksum、asset集合 | target別 release build job と publish前collector |

PR側のsuiteは `.github/workflows/test.yml`、release build-only経路は
`.github/workflows/release.yml` と `ci/build_release_assets.sh` を参照する。

Nim公開APIから観測できる機能の合否はNative/WASI NimからFFI経由で判定する。Rust側には
Nimから見えない raw pointer/FFI panic 安全性、zeroization、lifecycle、codec/property/fuzz、
entropy fail-closed、feature/symbol/archive closureを残す。両者を代替扱いしない。

## 正規入口と固定環境

開発者入口は `nimble test -y`、`nimble testWasi`、`nimble buildWasm`。
CIとローカルはそれぞれ `ci/test_native.sh`、`ci/test_wasi.sh`、`ci/build_wasm.sh` の
正規runnerを共有し、profile/contract gateは対応する `ci/` script を使う。
Proof interop は `nimble testProofInterop` / `ci/test_proof_interop.sh`、
独立BN254は `nimble testBn254` と `ci/test_migration_priority.sh` 等の現行contract gateを使う。

固定値の正規情報源は `ci/toolchain.env`、整合検査は `python3 ci/check_toolchain.py`。
Nim 2.2.12、Rust/Cargo 1.99.1、WASI SDK 35、Wasmer 7.6.0、Rust target
`wasm32-wasip1` / `wasm32-unknown-unknown` を使用する。更新時は関連設定とlock/identity検査も
同期する。archiveの再利用は target/profile/features/policy、source revision、Cargo.lock、
toolchain、manifestとarchive checksumを検証し、共有archive lockを取る。

## Fail-closed

toolchain/runner/target、fixture、archive、manifest、必須symbolまたはinventoryの欠落、
wrong target/profile、stale identity、checksum mismatch、0 tests、skip、重複/欠落case、
WASI trap/nonzero/timeout、想定外Wasm import、verify-onlyへのprover symbol混入は失敗とする。
検証失敗を成功扱いにするfallbackや固定seed fallbackを設けない。負例runnerは意図したassertion
failureやtrapがnonzeroになることを検証する。成果物ログはrunnerのartifact directory契約に従う。

## Proof interop

`tests/inventory/optin-roots.json` の interop entrypointと
`ci/validate_test_cases.py` がcase契約の正規情報源。`nimble testProofInterop` は
Native/WASI producerが各実行でfresh proofを作成し、同じNim driver sourceからなる別targetの
consumerが独立検証する。proof改ざん、切り詰め、wrong public input/statement、適用される
key/profile mismatchを拒否する。交換ディレクトリは新規作成し、sidecarとSHA-256を照合する。
secret、witness、proving keyをexchangeへ出さない。既存proofやrelease archiveへfallbackしない。

現行profileと各必須negativeは `tests/interop/`、`tests/fixtures/`、
`ci/test_proof_interop.sh` および各専用runnerを参照する。retired BN254 proof/hash backendは
interop対象へ戻さず、拒否をcontract gateで検査する。標準bundleはBN254 backend非依存。
独立BN254は standalone profileに限定し、Cargo closure matrixとretired rejection gateを保つ。

## 非対応と実行基盤

機能ごとの Native/WASI/Bare status、明示的unsupported理由と代替検証は
[capabilities.md](capabilities.md) と `CapabilityRows` を参照する。WASI成功はBrowser/Web Crypto/
ICPの保証ではなく、Bareは実行しない。Node/npm/npx/Playwright/Chromium/Node WASI/
wasm-bindgen CLI/PocketICをテスト実行経路へ含めない。
