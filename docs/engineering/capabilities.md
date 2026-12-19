# 実行 capability と非対応範囲

profile/featureごとの完全な機械可読情報は [`CapabilityRows`](../../tests/wasi/inventory.nim) が正規。
このページは解釈規則と重要な境界だけを示し、ケース数・一覧は転記しない。

| Status | 意味 |
|---|---|
| Supported | 対象runnerで公開APIの機能テストを実行する |
| Build-only | Bare Wasmでarchive coverage、consumer final link、静的検査を行う。実行保証なし |
| Unsupported | 意図して対象外。理由と代替検証を各inventory rowに記録する |
| Not verified | 保証を主張しない。実行可能な機能をunsupported/skipへ落としてはならない |

S1はNative Nim、S2は同一suiteのWasmer/WASI実行、S3はBare final-link/static validation。
各runnerは`tests/wasi/inventory.nim`と `tests/inventory/` を参照し、0件・欠落・skipを失敗にする。
詳細入口とfail-closed条件は[テスト契約](testing.md)を参照。

## 固定境界

- `default-core` を含む各profileの実際の状態はCapabilityRowsを参照する。標準bundleはBN254 backendを含まない。
- BN254は独立standalone opt-in (`minimal,bn254`, `-d:rustcryptoBn254`, `bn254`と`bn254_field` archive) に限る。retired proof/hash backendは復活させず、reject gateで拒否する。
- Groth16/BLS12-381 proverのBare実行はCSPRNG非対応のためunsupported。その他の非対応理由と代替gateはrowに記録する。
- WASI Preview 1の成功はBrowser、Node、Web Crypto、ICP/PocketIC実行を保証しない。Bare Wasmは実行対象外。
- JS/Node系実行基盤をCI、Nimble task、shellのテスト経路へ含めない。
