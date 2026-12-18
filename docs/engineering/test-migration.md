# 現行テスト対応

検証方針は [ADR-0126](../adr/ADR-0126-nim-centered-test-platform.md)、
実行手順は [runbook](test-platform-runbook.md)、対象と非対応は
[capability table](wasi-capability-table.md) を参照する。

## 正規の検証面

- S1 は Native Nim、S2 は同じ Nim suite を Wasmer/WASI で実行する。
- S3 は Bare Wasm の consumer final link と静的検査まで。実行保証はない。
- Rust は Nim から観測できない内部不変条件、FFI 安全性、codec、feature/symbol closure を検証する。
- ケースと必須対象は `tests/inventory/`、`tests/wasi/` および runner を参照する。
- 欠落、skip、0 tests、timeout、誤った archive/target は成功扱いしない。
- JS/Node/Browser/ICP の旧実行経路は対象外。WASI の成功はそれらの実行保証にならない。

## BN254

独立 opt-in の `testBn254` と `ci/test_bn254_standalone.sh` を使用する。
退役 proof/hash backend は拒否し、Cargo 依存境界は
[closure matrix](bn254-cargo-closure-matrix.md) と
`ci/test_migration_priority.sh` を参照する。
実行可能な旧 legacy gate は復活させない。
