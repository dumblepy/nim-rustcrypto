# Engineering 資料

現行の内部設計・保守・検証契約だけを管理する。公開 API・wire/profile は [`docs/README.md`](../README.md) と個別の公開仕様、設計判断は [ADR 索引](../adr/README.md)、機械可読 case/profile inventory は現行 runner と `tests/` を参照する。同じケース表や過去の実行記録を複製しない。

## 現行の横断資料

- [テスト・検証契約](testing.md): S1 Native / S2 Wasmer-WASI / S3 Bare link-only、fail-closed、proof interop と runner の正規入口。
- [対応範囲と非対応](capabilities.md): Native/WASI/Bare の capability 判定と非保証境界。
- [Build / FFI / archive](build.md): manifest identity、方式別 archive 分割、Nim link resolver、FFI ownership。
- [暗号安全性境界](crypto-safety.md): 共通の秘密取扱い、KAT、entropy、方式別の安全性制約と未監査事項。
- [証明方式の実装境界](proof-systems.md): Groth16、BN254 standalone、Plonky3、Zakura の内部契約と検証 provenance。

## 再現可能な性能資料

各数値は記録された対象 revision、target、toolchain、profile、単位、母数の範囲でのみ有効。現行 HEAD の PASS や性能保証を意味しない。JSONL は CI benchmark のデータとして別管理し、対象文書から参照する。

- [Bulletproofs R1CS](benchmarks-bulletproofs-r1cs.md)
- [lean PQ](benchmarks-lean-pq-106.md)
- [Plonky3](benchmarks-plonky3.md) / [Plonky3 application](benchmarks-plonky3-application.md)
- [Groth16/BLS12-381](groth16-bls12381-benchmark.md) / [target measurements](groth16-bls12381-target-benchmark.md)
- [Halo2 IPA](halo2-ipa-performance.md) / [retired Halo2 KZG migration](halo2-kzg-migration-benchmark.md)
- [Zakura](zakura-performance.md), [benchmark 122](zakura-benchmark-122.md), [expanded](zakura-benchmark-122-expanded.md), [matrix](zakura-benchmark-matrix.md)

履歴・完了済み作業の詳細は [基準 commit `129c1dd`](https://github.com/dumblepy/nim-rustcrypto/tree/129c1ddc1e2452efe2ff759bfdbbc36b8484af47/docs/engineering) と Git 履歴を参照する。保持する測定 JSONL は `ci/bench_*` scripts と Zakura profiling example の入力・出力であるため、編集・削除しない。
